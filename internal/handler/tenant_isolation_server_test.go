package handler

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/clavex-eu/clavex/internal/oidc"
	"github.com/clavex-eu/clavex/internal/repository"
	managementjwt "github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/stretchr/testify/require"
)

// Opt-in actual cmd/server acceptance, with owned fixtures and loopback listeners.
// It is not a browser test, licensing acceptance or production deployment.
func TestParityActualPrivateServer(t *testing.T) {
	binary := os.Getenv("PARITY_SERVER_BINARY")
	if binary == "" {
		t.Skip("actual private cmd/server binary opt-in required")
	}
	require.True(t, filepath.IsAbs(binary))
	f := newParityHTTPFixture(t)
	ctx := context.Background()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := listener.Addr().String()
	require.NoError(t, listener.Close())
	base := "http://" + addr
	redisURL, err := url.Parse(os.Getenv("TEST_REDIS_URL"))
	require.NoError(t, err)
	var redisDB int
	_, err = fmt.Sscan(strings.TrimPrefix(redisURL.Path, "/"), &redisDB)
	require.NoError(t, err)
	dsn := os.Getenv("PARITY_SERVER_DATABASE_URL")
	if dsn == "" {
		dsn = os.Getenv("TEST_DATABASE_URL")
	}
	cfg := map[string]any{"http": map[string]any{"addr": addr, "base_domain": "localhost"}, "database": map[string]any{"dsn": dsn, "mode": "external"}, "redis": map[string]any{"addr": redisURL.Host, "db": redisDB}, "auth": map[string]any{"admin_secret": f.h.cfg.Auth.AdminSecret, "issuer_base": base, "key_backend": "file", "signing_key_file": f.signerPath, "access_token_ttl": 300, "refresh_token_ttl": 3600}, "usage_reporting": map[string]any{"enabled": false}, "telemetry": map[string]any{"enabled": false}}
	b, err := json.Marshal(cfg)
	require.NoError(t, err)
	configPath := filepath.Join(t.TempDir(), "server.json")
	require.NoError(t, os.WriteFile(configPath, b, 0600))
	logdir := os.Getenv("PARITY_SERVER_LOG_DIR")
	require.True(t, filepath.IsAbs(logdir))
	log, err := os.OpenFile(filepath.Join(logdir, "server-"+uuid.NewString()+".log"), os.O_CREATE|os.O_WRONLY, 0600)
	require.NoError(t, err)
	cmd := exec.Command(binary, "--config", configPath)
	cmd.Dir = t.TempDir()
	for _, v := range os.Environ() {
		if !strings.HasPrefix(v, "CLAVEX_") {
			cmd.Env = append(cmd.Env, v)
		}
	}
	cmd.Env = append(cmd.Env, "CLAVEX_RUN_MIGRATIONS=false")
	cmd.Stdout = log
	cmd.Stderr = log
	require.NoError(t, cmd.Start())
	done := make(chan struct{})
	var processErr error
	go func() { processErr = cmd.Wait(); close(done) }()
	t.Cleanup(func() {
		_ = cmd.Process.Signal(os.Interrupt)
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			_ = cmd.Process.Kill()
			<-done
		}
		_ = log.Close()
	})
	client := &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for deadline := time.Now().Add(30 * time.Second); ; {
		response, err := client.Get(base + "/healthz")
		if err == nil {
			_ = response.Body.Close()
			if response.StatusCode == 200 {
				break
			}
		}
		select {
		case <-done:
			t.Fatalf("private cmd/server exited before readiness: %v; inspect protected log", processErr)
		default:
		}
		require.True(t, time.Now().Before(deadline), "private server startup timeout; inspect protected log")
		time.Sleep(100 * time.Millisecond)
	}
	request := func(method, path string, form url.Values, cookies []*http.Cookie, header map[string]string, basicID, basicSecret string) (int, []byte, []*http.Cookie) {
		req, err := http.NewRequest(method, base+path, strings.NewReader(form.Encode()))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		for _, cookie := range cookies {
			req.AddCookie(cookie)
		}
		for k, v := range header {
			req.Header.Set(k, v)
		}
		if basicID != "" {
			req.SetBasicAuth(basicID, basicSecret)
		}
		response, err := client.Do(req)
		require.NoError(t, err)
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		require.NoError(t, err)
		return response.StatusCode, body, response.Cookies()
	}
	cl, secret, err := f.h.clients.Create(ctx, f.org.ID, "", "actual private device", []string{"https://rp.invalid/cb"}, nil, []string{"urn:ietf:params:oauth:grant-type:device_code"}, nil, nil, false)
	require.NoError(t, err)
	bc, _, err := f.h.clients.Create(ctx, f.other.ID, "", "actual private B device", []string{"https://rp.invalid/cb"}, nil, []string{"urn:ietf:params:oauth:grant-type:device_code"}, nil, nil, false)
	require.NoError(t, err)
	au, err := f.h.users.Create(ctx, f.org.ID, uuid.NewString()+"@example.invalid", nil, nil)
	require.NoError(t, err)
	bu, err := f.h.users.Create(ctx, f.other.ID, uuid.NewString()+"@example.invalid", nil, nil)
	require.NoError(t, err)
	require.NoError(t, f.h.users.SetPassword(ctx, au.ID, "owned-parity-password"))
	require.NoError(t, f.h.users.SetPassword(ctx, bu.ID, "owned-parity-password"))
	dc, raw, err := f.h.deviceCodes.Create(ctx, f.org.ID, cl.ClientID, "openid", time.Minute)
	require.NoError(t, err)
	foreign, _, err := f.h.deviceCodes.Create(ctx, f.org.ID, cl.ClientID, "openid", time.Minute)
	require.NoError(t, err)
	bdc, _, err := f.h.deviceCodes.Create(ctx, f.other.ID, bc.ClientID, "openid", time.Minute)
	require.NoError(t, err)
	status, _, bcookies := request("POST", "/"+f.other.Slug+"/device/login", url.Values{"dc_id": {bdc.ID.String()}, "email": {bu.Email}, "password": {"owned-parity-password"}}, nil, nil, "", "")
	require.Equal(t, 302, status)
	status, _, acookies := request("POST", "/"+f.org.Slug+"/device/login", url.Values{"dc_id": {dc.ID.String()}, "email": {au.Email}, "password": {"owned-parity-password"}}, nil, nil, "", "")
	require.Equal(t, 302, status)
	t.Run("SEC002 foreign consent no durable approval", func(t *testing.T) {
		before := f.authority(t)
		status, _, _ := request("POST", "/"+f.other.Slug+"/device/consent", url.Values{"dc_id": {foreign.ID.String()}, "action": {"allow"}}, bcookies, nil, "", "")
		stored, err := f.h.deviceCodes.GetByID(ctx, foreign.ID)
		require.NoError(t, err)
		t.Logf("ACTUAL_PRIVATE SEC-002 HTTP=%d foreign_device_authorized=%v", status, stored.IsAuthorized != nil)
		require.Equal(t, 404, status)
		require.Nil(t, stored.IsAuthorized)
		require.Nil(t, stored.UserID)
		require.Equal(t, before, f.authority(t))
	})
	t.Run("same tenant device login consent and verified token", func(t *testing.T) {
		status, _, _ := request("POST", "/"+f.org.Slug+"/device/consent", url.Values{"dc_id": {dc.ID.String()}, "action": {"allow"}}, acookies, nil, "", "")
		require.Equal(t, 200, status)
		status, body, _ := request("POST", "/"+f.org.Slug+"/token", url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:device_code"}, "device_code": {raw}}, nil, nil, cl.ClientID, secret)
		require.Equal(t, 200, status)
		var tokens map[string]any
		require.NoError(t, json.Unmarshal(body, &tokens))
		require.NotEmpty(t, tokens["access_token"])
		status, keys, _ := request("GET", "/"+f.org.Slug+"/.well-known/jwks.json", nil, nil, nil, "", "")
		require.Equal(t, 200, status)
		ks, err := jwk.Parse(keys)
		require.NoError(t, err)
		verified, err := managementjwt.Parse(tokens["access_token"].(string), func(token *managementjwt.Token) (any, error) {
			kid, ok := token.Header["kid"].(string)
			if !ok {
				return nil, fmt.Errorf("missing kid")
			}
			key, ok := ks.LookupKeyID(kid)
			if !ok {
				return nil, fmt.Errorf("unpublished kid")
			}
			var native any
			if err := key.Raw(&native); err != nil {
				return nil, err
			}
			public, ok := native.(*rsa.PublicKey)
			if !ok {
				return nil, fmt.Errorf("not RSA public key")
			}
			return public, nil
		}, managementjwt.WithValidMethods([]string{"PS256"}), managementjwt.WithIssuer(base+"/"+f.org.Slug), managementjwt.WithAudience(cl.ClientID))
		require.NoError(t, err)
		require.True(t, verified.Valid)
		require.Equal(t, au.ID.String(), verified.Claims.(managementjwt.MapClaims)["sub"])
		access := tokens["access_token"].(string)
		jti := verified.Claims.(managementjwt.MapClaims)["jti"].(string)
		other, _, err := f.h.clients.Create(ctx, f.org.ID, "", "other revocation client", []string{}, nil, nil, nil, nil, true)
		require.NoError(t, err)
		before := f.authority(t)
		status, _, _ = request("POST", "/"+f.org.Slug+"/revoke", url.Values{"client_id": {other.ClientID}, "token": {access}}, nil, nil, "", "")
		require.Equal(t, 200, status)
		revoked, err := f.h.store.IsRevoked(ctx, jti)
		require.NoError(t, err)
		require.False(t, revoked)
		require.Equal(t, before, f.authority(t))
		status, _, _ = request("POST", "/"+f.org.Slug+"/revoke", url.Values{"token": {access}}, nil, nil, "", "")
		require.Equal(t, 401, status)
		require.Equal(t, before, f.authority(t))
		status, _, _ = request("POST", "/"+f.org.Slug+"/revoke", url.Values{"token": {access}, "token_type_hint": {"refresh_token"}}, nil, nil, cl.ClientID, secret)
		require.Equal(t, 200, status)
		revoked, err = f.h.store.IsRevoked(ctx, jti)
		require.NoError(t, err)
		require.True(t, revoked)

	})
	t.Run("RFC7009-real-code-PKCE-rotation-and-revocation", func(t *testing.T) {
		codeClient, codeSecret, err := f.h.clients.Create(ctx, f.org.ID, "", "real code consumer", []string{"https://rp.invalid/cb"}, nil, []string{"authorization_code", "refresh_token"}, nil, nil, false)
		require.NoError(t, err)
		_, err = f.h.pool.Exec(ctx, `UPDATE identity.oidc_clients SET require_pkce=true WHERE client_id=$1`, codeClient.ClientID)
		require.NoError(t, err)
		verifier := strings.Repeat("v", 64)
		sum := sha256.Sum256([]byte(verifier))
		q := url.Values{"client_id": {codeClient.ClientID}, "redirect_uri": {"https://rp.invalid/cb"}, "response_type": {"code"}, "scope": {"openid"}, "state": {"isolated-a2d5c"}, "nonce": {"isolated-nonce"}, "code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"}}
		status, body, _ := request("GET", "/"+f.org.Slug+"/authorize?"+q.Encode(), nil, nil, nil, "", "")
		require.Equal(t, 200, status, string(body))
		_, tail, ok := strings.Cut(string(body), `name="login_session_id" value="`)
		require.True(t, ok, "expected existing server login form")
		sid, _, ok := strings.Cut(tail, `"`)
		require.True(t, ok)
		login := url.Values{"login_session_id": {sid}, "email": {au.Email}, "password": {"owned-parity-password"}}
		req, err := http.NewRequest("POST", base+"/"+f.org.Slug+"/authorize", strings.NewReader(login.Encode()))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		res, err := client.Do(req)
		require.NoError(t, err)
		require.NoError(t, res.Body.Close())
		require.Equal(t, 302, res.StatusCode)
		location, err := url.Parse(res.Header.Get("Location"))
		require.NoError(t, err)
		require.Empty(t, location.Query().Get("error"))
		code := location.Query().Get("code")
		require.NotEmpty(t, code)
		status, body, _ = request("POST", "/"+f.org.Slug+"/token", url.Values{"grant_type": {"authorization_code"}, "redirect_uri": {"https://rp.invalid/cb"}, "code": {code}, "code_verifier": {verifier}}, nil, nil, codeClient.ClientID, codeSecret)
		require.Equal(t, 200, status, string(body))
		var initial oidc.TokenSet
		require.NoError(t, json.Unmarshal(body, &initial))
		require.NotEmpty(t, initial.RefreshToken)
		verified, err := managementjwt.Parse(initial.AccessToken, func(*managementjwt.Token) (any, error) { return f.h.tc.Keys.PublicKey(), nil }, managementjwt.WithValidMethods([]string{"PS256"}), managementjwt.WithIssuer(base+"/"+f.org.Slug), managementjwt.WithAudience(codeClient.ClientID))
		require.NoError(t, err)
		require.True(t, verified.Valid)
		old, err := f.h.tokens.GetByHash(ctx, oidc.HashToken(initial.RefreshToken))
		require.NoError(t, err)
		status, body, _ = request("POST", "/"+f.org.Slug+"/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {initial.RefreshToken}}, nil, nil, codeClient.ClientID, codeSecret)
		require.Equal(t, 200, status, string(body))
		var next oidc.TokenSet
		require.NoError(t, json.Unmarshal(body, &next))
		require.NotEmpty(t, next.RefreshToken)
		var rotated, denied bool
		require.NoError(t, f.h.pool.QueryRow(ctx, `SELECT delegation_rotation_consumed FROM sessions.refresh_tokens WHERE id=$1`, old.ID).Scan(&rotated))
		require.True(t, rotated)
		require.NoError(t, f.h.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM identity.delegation_family_revocations WHERE family_id=$1)`, old.FamilyID).Scan(&denied))
		require.False(t, denied, "normal rotation is not durable source revocation")
		status, _, _ = request("POST", "/"+f.org.Slug+"/revoke", url.Values{"token": {next.RefreshToken}}, nil, nil, codeClient.ClientID, codeSecret)
		require.Equal(t, 200, status)
		require.NoError(t, f.h.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM identity.delegation_family_revocations WHERE family_id=$1)`, old.FamilyID).Scan(&denied))
		require.True(t, denied, "explicit owned refresh revoke must retain source-family denial")
	})
	// Fresh real cmd/server admission and token ownership checks.
	public, _, err := f.h.clients.Create(ctx, f.org.ID, "", "revocation public", []string{"https://rp.invalid/cb"}, nil, nil, nil, nil, true)
	require.NoError(t, err)
	for _, mode := range []string{"missing", "invalid", "other-client", "same-client", "public"} {
		t.Run("RFC7009-"+mode, func(t *testing.T) {
			owner := cl.ClientID
			if mode == "public" {
				owner = public.ClientID
			}
			raw := uuid.NewString()
			hash := oidc.HashToken(raw)
			require.NoError(t, f.h.tokens.Create(ctx, repository.CreateRefreshTokenParams{OrgID: f.org.ID, ClientID: owner, FamilyID: uuid.New(), TokenHash: hash, Scope: "openid", ExpiresAt: time.Now().Add(time.Hour)}))
			form := url.Values{"token": {raw}}
			id, pw := cl.ClientID, secret
			want := 200
			revoked := false
			switch mode {
			case "missing":
				id, pw = "", ""
				want = 401
			case "invalid":
				pw = "wrong"
				want = 401
			case "other-client":
				id, pw = "", ""
				form.Set("client_id", public.ClientID)
			case "same-client":
				revoked = true
			case "public":
				id, pw = "", ""
				form.Set("client_id", public.ClientID)
				revoked = true
			}
			before := f.authority(t)
			status, body, _ := request("POST", "/"+f.org.Slug+"/revoke", form, nil, nil, id, pw)
			require.Equal(t, want, status, string(body))
			row, err := f.h.tokens.GetByHash(ctx, hash)
			require.NoError(t, err)
			require.Equal(t, revoked, row.RevokedAt != nil)
			if !revoked {
				require.Equal(t, before, f.authority(t))
			}
		})
	}
	for _, tenant := range []struct {
		name, slug  string
		wantRevoked bool
	}{{"foreign", f.other.Slug, false}, {"same tenant authenticated RFC7009", f.org.Slug, true}} {
		t.Run(tenant.name, func(t *testing.T) {
			raw := uuid.NewString()
			hash := oidc.HashToken(raw)
			require.NoError(t, f.h.tokens.Create(ctx, repository.CreateRefreshTokenParams{OrgID: f.org.ID, ClientID: cl.ClientID, FamilyID: uuid.New(), TokenHash: hash, Scope: "openid", ExpiresAt: time.Now().Add(time.Hour)}))
			caller, callerSecret := cl.ClientID, secret
			if !tenant.wantRevoked {
				foreign, foreignSecret, err := f.h.clients.Create(ctx, f.other.ID, "", "foreign caller", []string{"https://rp.invalid/cb"}, nil, nil, nil, nil, false)
				require.NoError(t, err)
				caller, callerSecret = foreign.ClientID, foreignSecret
			}
			status, _, _ := request("POST", "/"+tenant.slug+"/revoke", url.Values{"token": {raw}, "token_type_hint": {"refresh_token"}}, nil, nil, caller, callerSecret)
			after, err := f.h.tokens.GetByHash(ctx, hash)
			require.NoError(t, err)
			t.Logf("ACTUAL_PRIVATE revoke case=%s HTTP=%d revoked=%v client_credentials_absent=true", tenant.name, status, after.RevokedAt != nil)
			require.Equal(t, 200, status)
			require.Equal(t, tenant.wantRevoked, after.RevokedAt != nil)
		})
	}
	scopes := repository.NewClientScopeRepository(f.h.pool)
	scope, err := scopes.Create(ctx, f.org.ID, "actual-private-scope", nil, "openid-connect", false)
	require.NoError(t, err)
	require.NoError(t, scopes.AssignToClient(ctx, cl.ClientID, scope.ID))
	admin := func(org string) string {
		raw, err := managementjwt.NewWithClaims(managementjwt.SigningMethodHS256, managementjwt.MapClaims{"sub": bu.ID.String(), "exp": time.Now().Add(time.Minute).Unix(), "org_id": org, "is_admin": true, "permissions": []string{"clients:read", "federation:write"}}).SignedString([]byte(f.h.cfg.Auth.AdminSecret))
		require.NoError(t, err)
		return raw
	}
	keyRepo := repository.NewAdminAPIKeyRepository(f.h.pool)
	_, key, err := keyRepo.Create(ctx, "parity actual key", "read-only", &f.other.ID, []string{"clients:read"}, nil, nil)
	require.NoError(t, err)
	for _, profile := range []struct {
		name   string
		header map[string]string
	}{{"management JWT", map[string]string{"Authorization": "Bearer " + admin(f.other.ID.String())}}, {"verified API key", map[string]string{"X-API-Key": key}}} {
		t.Run("SEC003 "+profile.name, func(t *testing.T) {
			status, body, _ := request("GET", "/api/v1/organizations/"+f.other.ID.String()+"/clients/"+cl.ClientID+"/scopes", nil, nil, profile.header, "", "")
			t.Logf("ACTUAL_PRIVATE SEC-003 profile=%s HTTP=%d scope_disclosed=%v", profile.name, status, bytes.Contains(body, []byte(scope.Name)))
			require.Equal(t, 404, status)
			require.NotContains(t, string(body), scope.Name)
		})
	}
	status, body, _ := request("GET", "/api/v1/organizations/"+f.org.ID.String()+"/clients/"+cl.ClientID+"/scopes", nil, nil, map[string]string{"Authorization": "Bearer " + admin(f.org.ID.String())}, "", "")
	require.Equal(t, 200, status)
	require.Contains(t, string(body), scope.Name)
	t.Run("federation parameter defect remains characterised", func(t *testing.T) {
		before := f.authority(t)
		status, body, _ := request("GET", "/api/v1/organizations/"+f.other.ID.String()+"/federation/subordinates", nil, nil, map[string]string{"Authorization": "Bearer " + admin(f.other.ID.String())}, "", "")
		require.Equal(t, 400, status)
		require.Contains(t, string(body), "invalid UUID: id")
		require.Equal(t, before, f.authority(t))
	})
}
