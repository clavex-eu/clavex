package handler

import (
	"context"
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

	"github.com/clavex-eu/clavex/internal/models"
	"github.com/clavex-eu/clavex/internal/oidc"
	"github.com/clavex-eu/clavex/internal/repository"
	managementjwt "github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

// Two actual native cmd/server processes share owned SQL/Redis and canonical
// issuer configuration. There is no VM, reverse proxy, browser or deployment.
func startOwnershipReplica(t *testing.T, f h1Fixture, binary string) string {
	t.Helper()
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
	dsn := os.Getenv("H1_SERVER_DATABASE_URL")
	if dsn == "" {
		dsn = os.Getenv("TEST_DATABASE_URL")
	}
	cfg := map[string]any{"http": map[string]any{"addr": addr, "base_domain": "localhost"}, "database": map[string]any{"dsn": dsn, "mode": "external"}, "redis": map[string]any{"addr": redisURL.Host, "db": redisDB}, "auth": map[string]any{"admin_secret": f.h.cfg.Auth.AdminSecret, "issuer_base": f.h.cfg.Auth.IssuerBase, "key_backend": "file", "signing_key_file": f.signerPath, "access_token_ttl": 300, "refresh_token_ttl": 3600}, "usage_reporting": map[string]any{"enabled": false}, "telemetry": map[string]any{"enabled": false}}
	b, err := json.Marshal(cfg)
	require.NoError(t, err)
	configPath := filepath.Join(t.TempDir(), "server.json")
	require.NoError(t, os.WriteFile(configPath, b, 0600))
	logdir := os.Getenv("H1_SERVER_LOG_DIR")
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
	return base
}

func TestRevocationActualServerOwnershipCutoverAcrossReplicas(t *testing.T) {
	binary := os.Getenv("H1_SERVER_BINARY")
	if binary == "" {
		t.Skip("actual private cmd/server binary opt-in required")
	}
	require.True(t, filepath.IsAbs(binary))
	f := newH1HTTPFixture(t)
	ctx := context.Background()
	owner, secret, err := f.h.clients.Create(ctx, f.org.ID, "", "issuer owner", []string{}, nil, []string{"client_credentials", "urn:ietf:params:oauth:grant-type:token-exchange"}, nil, nil, false)
	require.NoError(t, err)
	other, otherSecret, err := f.h.clients.Create(ctx, f.org.ID, "", "not resource owner", []string{}, nil, []string{"client_credentials", "urn:ietf:params:oauth:grant-type:token-exchange"}, nil, nil, false)
	require.NoError(t, err)
	for _, cl := range []string{owner.ClientID, other.ClientID} {
		_, err = f.h.pool.Exec(ctx, `UPDATE oidc_clients SET scopes=ARRAY['read'] WHERE client_id=$1`, cl)
		require.NoError(t, err)
	}
	bases := []string{startOwnershipReplica(t, f, binary), startOwnershipReplica(t, f, binary)}
	client := &http.Client{Timeout: 5 * time.Second}
	request := func(base, path string, form url.Values, id, secret string) []byte {
		req, err := http.NewRequest("POST", base+"/"+f.org.Slug+path, strings.NewReader(form.Encode()))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth(id, secret)
		response, err := client.Do(req)
		require.NoError(t, err)
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		require.NoError(t, err)
		require.Equal(t, 200, response.StatusCode, string(body))
		return body
	}
	var issued oidc.TokenSet
	require.NoError(t, json.Unmarshal(request(bases[0], "/token", url.Values{"grant_type": {"client_credentials"}, "scope": {"read"}}, owner.ClientID, secret), &issued))
	issuer := f.h.cfg.Auth.IssuerBase + "/" + f.org.Slug
	// Independent JWT library verifies the real server signature and issuer.
	checked, err := managementjwt.Parse(issued.AccessToken, func(*managementjwt.Token) (any, error) { return f.h.tc.Keys.PublicKey(), nil }, managementjwt.WithValidMethods([]string{"PS256"}), managementjwt.WithIssuer(issuer), managementjwt.WithAudience(owner.ClientID))
	require.NoError(t, err)
	require.True(t, checked.Valid)
	tc, err := f.h.verificationTC(ctx, issuer, f.org.Slug)
	require.NoError(t, err)
	tok, jti, _, err := tc.VerifyClientOwnedAccessToken(issued.AccessToken)
	require.NoError(t, err)
	claim, _ := tok.Get(oidc.OAuthClientOwnerClaim)
	require.Equal(t, owner.ClientID, claim)

	// Actual public ExchangeToken: admitted A and resource B are independent.
	_, err = f.h.pool.Exec(ctx, `UPDATE oidc_clients SET allowed_audiences=ARRAY[$2] WHERE client_id=$1`, owner.ClientID, other.ClientID)
	require.NoError(t, err)
	user, err := f.h.users.Create(ctx, f.org.ID, uuid.NewString()+"@example.invalid", nil, nil)
	require.NoError(t, err)
	source, _, err := tc.IssueAccessToken(owner.ClientID, "read", &oidc.UserClaims{UserID: user.ID.String(), OrgID: f.org.ID.String()}, nil, nil)
	require.NoError(t, err)
	for _, name := range []string{"aud", oidc.OAuthClientOwnerClaim, "jti", "sub", "org_id", "scope"} {
		_, err = repository.NewMapperRepository(f.h.pool).Create(ctx, &models.ProtocolMapper{OrgID: f.org.ID, ClientID: owner.ClientID, Name: name, MapperType: "hardcoded", ClaimName: name, ClaimValue: &other.ClientID, AddToAccessToken: true})
		require.NoError(t, err)
	}
	var exchanged oidc.TokenExchangeResponse
	body := request(bases[0], "/token", url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:token-exchange"}, "subject_token": {source}, "subject_token_type": {"urn:ietf:params:oauth:token-type:access_token"}, "audience": {other.ClientID}, "scope": {"read"}}, owner.ClientID, secret)
	require.NoError(t, json.Unmarshal(body, &exchanged))
	exchangeTok, exchangeJTI, _, err := tc.VerifyClientOwnedAccessToken(exchanged.AccessToken)
	require.NoError(t, err)
	actualOwner, _ := exchangeTok.Get(oidc.OAuthClientOwnerClaim)
	require.Equal(t, owner.ClientID, actualOwner)
	require.Equal(t, []string{other.ClientID}, exchangeTok.Audience())
	require.Equal(t, user.ID.String(), exchangeTok.Subject())
	require.NotEqual(t, other.ClientID, exchangeJTI)
	request(bases[1], "/revoke", url.Values{"token": {exchanged.AccessToken}}, other.ClientID, otherSecret)
	exchangeDenied, err := f.h.store.IsRevoked(ctx, exchangeJTI)
	require.NoError(t, err)
	require.False(t, exchangeDenied)
	request(bases[1], "/revoke", url.Values{"token": {exchanged.AccessToken}}, owner.ClientID, secret)
	exchangeDenied, err = f.h.store.IsRevoked(ctx, exchangeJTI)
	require.NoError(t, err)
	require.True(t, exchangeDenied)
	historical := signAdversarialAccessClaims(t, tc, issued.AccessToken, map[string]any{"jti": "historical-" + uuid.NewString(), "azp": owner.ClientID})
	_, historicalJTI, _, err := tc.VerifyAccessToken(historical)
	require.NoError(t, err)
	snapshot := func(id string) bool {
		denied, err := f.h.store.IsRevoked(ctx, id)
		require.NoError(t, err)
		return denied
	}

	for _, base := range bases {
		request(base, "/revoke", url.Values{"token": {historical}}, owner.ClientID, secret)
		require.False(t, snapshot(historicalJTI))
		request(base, "/revoke", url.Values{"token": {issued.AccessToken}}, other.ClientID, otherSecret)
		require.False(t, snapshot(jti))
	}
	// The new owner succeeds on replica 2; shared durable SQL and Redis agree.
	request(bases[1], "/revoke", url.Values{"token": {issued.AccessToken}}, owner.ClientID, secret)
	require.True(t, snapshot(jti))
	revoked, err := f.h.store.IsRevoked(ctx, jti)
	require.NoError(t, err)
	require.True(t, revoked)
	request(bases[0], "/revoke", url.Values{"token": {issued.AccessToken}}, owner.ClientID, secret)
	require.True(t, snapshot(jti))
	// Rejection at revocation is not an instant kill of legacy resource JWTs.
	_, _, _, err = tc.VerifyAccessToken(historical)
	require.NoError(t, err)
	require.False(t, snapshot(historicalJTI))
}
