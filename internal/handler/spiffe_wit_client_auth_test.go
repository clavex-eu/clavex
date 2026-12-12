package handler

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/redis/go-redis/v9"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/clavex-eu/clavex/internal/middleware"
	"github.com/clavex-eu/clavex/internal/nhi/spiffe"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/labstack/echo/v4"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/stretchr/testify/require"
)

// Inject loss of the Lua reply after Redis has durably reserved the proof.
// Other Redis commands retain their actual implementation.
type witLostReplyRedis struct{ redis.UniversalClient }

func (r witLostReplyRedis) Eval(ctx context.Context, script string, keys []string, args ...interface{}) *redis.Cmd {
	result := r.UniversalClient.Eval(ctx, script, keys, args...)
	if script == witReplayScript {
		if _, err := result.Result(); err == nil {
			return redis.NewCmdResult(nil, errors.New("injected lost reply after reservation"))
		}
	}
	return result
}

func TestSPIFFEWITHTTPAndSharedReplay(t *testing.T) {
	f := newDelegationFixture(t)
	ctx := context.Background()
	e := f.server.Config.Handler.(*echo.Echo)
	e.POST("/:org_slug/register", f.handler.Register)
	id := "spiffe://wit.test.invalid/service/test"
	raw, _ := json.Marshal(map[string]any{"client_name": "wit-test", "redirect_uris": []string{"https://rp.invalid/cb"}, "grant_types": []string{"client_credentials"}, "token_endpoint_auth_method": spiffe.WITMethod, "spiffe_id": id, "scope": "openid"})
	r, err := f.http.Post(f.server.URL+"/"+f.org.Slug+"/register", "application/json", strings.NewReader(string(raw)))
	require.NoError(t, err)
	var reg map[string]any
	require.NoError(t, json.NewDecoder(r.Body).Decode(&reg))
	r.Body.Close()
	require.Equal(t, 201, r.StatusCode)
	require.NotContains(t, reg, "client_secret")
	clientID := reg["client_id"].(string)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	holder, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	k, err := jwk.FromRaw(&key.PublicKey)
	require.NoError(t, err)
	require.NoError(t, k.Set(jwk.KeyUsageKey, "wit-svid"))
	require.NoError(t, k.Set(jwk.KeyIDKey, "wit-key"))
	bundle, _ := json.Marshal(map[string]any{"keys": []any{k}})
	hk, err := jwk.FromRaw(&holder.PublicKey)
	require.NoError(t, err)
	require.NoError(t, hk.Set(jwk.AlgorithmKey, "ES256"))
	signer := func(key any, typ string, claims jwt.MapClaims) string {
		j := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
		j.Header["typ"] = typ
		j.Header["kid"] = "wit-key"
		s, err := j.SignedString(key)
		require.NoError(t, err)
		return s
	}
	wit := signer(key, "wit+jwt", jwt.MapClaims{"sub": id, "exp": time.Now().Add(5 * time.Minute).Unix(), "cnf": map[string]any{"jwk": hk}, "agent_id": "forged", "mission_id": "forged"})
	issuer := "https://issuer.example/" + f.org.Slug
	proof := func() string {
		return signer(holder, "oauth-client-attestation-pop+jwt", jwt.MapClaims{"aud": issuer, "iat": time.Now().Unix(), "jti": uuid.NewString()})
	}
	info, err := f.handler.rdb.Info(ctx, "server").Result()
	require.NoError(t, err)
	runID := regexp.MustCompile(`run_id:([a-f0-9]{40})`).FindStringSubmatch(info)[1]
	policy := spiffe.Policy{Version: 3, Revision: uuid.New(), IssuedAt: time.Now().Add(-time.Minute), ExpiresAt: time.Now().Add(time.Hour), MaxRemainingSeconds: 600, ReplayProfile: "bearer", WITReplayRunID: runID, Authorities: []spiffe.Authority{{ID: "wit-authority", Domain: "wit.test.invalid", Bundle: bundle}}, Bindings: []spiffe.Binding{{OrganizationID: f.org.ID, ClientID: clientID, SPIFFEID: id, AuthorityID: "wit-authority", Enabled: true, AuthenticationMethods: []string{spiffe.WITMethod}}}}
	path := filepath.Join(t.TempDir(), "policy.json")
	activate := func() {
		b, err := json.Marshal(policy)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(path, b, 0600))
		h := sha256.Sum256(b)
		pin := hex.EncodeToString(h[:])
		f.handler.cfg.Auth.SPIFFEClientAuthFile = path
		f.handler.cfg.Auth.SPIFFEClientAuthSHA256 = pin
		_, err = f.pool.Exec(ctx, `UPDATE identity.organizations SET settings=settings||jsonb_build_object($2::text,$3::text) WHERE id=$1`, f.org.ID, spiffe.TenantPin, pin)
		require.NoError(t, err)
	}
	e.POST("/:org_slug/token", func(c echo.Context) error {
		err := f.handler.Token(c)
		if err == nil && c.Response().Status == 200 && c.FormValue("client_id") == clientID {
			require.True(t, middleware.SPIFFEClientAdmitted(c, f.org.ID, clientID))
			require.Nil(t, middleware.GetClaims(c))
			require.False(t, middleware.IsHumanManagement(c))
			require.False(t, middleware.IsMachineManagement(c))
			require.False(t, middleware.AdmitManagementOperation(c, "P.approve", false))
		}
		return err
	})
	form := func() url.Values {
		return url.Values{"client_id": {clientID}, "grant_type": {"client_credentials"}, "scope": {"openid"}}
	}
	request := func(org string, v url.Values, headers http.Header) (int, map[string]any) {
		req, err := http.NewRequest("POST", f.server.URL+"/"+org+"/token", strings.NewReader(v.Encode()))
		require.NoError(t, err)
		req.Header = headers.Clone()
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := f.http.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}
	headers := func() http.Header {
		return http.Header{"Oauth-Client-Attestation": {wit}, "Oauth-Client-Attestation-Pop": {proof()}}
	}
	deny := func(org string, v url.Values, h http.Header) {
		code, out := request(org, v, h)
		require.Contains(t, []int{400, 401, 403, 503}, code)
		require.NotContains(t, out, "access_token")
	}
	deny(f.org.Slug, form(), headers())
	activate()
	h := headers()
	code, out := request(f.org.Slug, form(), h)
	require.Equal(t, 200, code, out)
	deny(f.org.Slug, form(), h)
	token := out["access_token"].(string)
	jwksResponse, err := f.http.Get(f.server.URL + "/" + f.org.Slug + "/jwks")
	require.NoError(t, err)
	set, err := jwk.ParseReader(jwksResponse.Body)
	require.NoError(t, err)
	jwksResponse.Body.Close()
	claims := jwt.MapClaims{}
	_, err = jwt.ParseWithClaims(token, claims, func(j *jwt.Token) (any, error) {
		k, ok := set.LookupKeyID(j.Header["kid"].(string))
		require.True(t, ok)
		var pub any
		err := k.Raw(&pub)
		return pub, err
	}, jwt.WithValidMethods([]string{"PS256", "RS256"}), jwt.WithAudience(clientID))
	require.NoError(t, err)
	require.Equal(t, clientID, claims["sub"])
	for _, name := range []string{"cnf", "act", "agent_id", "mission_id"} {
		require.NotContains(t, claims, name)
	}
	h = headers()
	for _, name := range []string{"X-Client-Cert", "X-Forwarded-Client-Cert", "X-SPIFFE-ID"} {
		h.Set(name, "forged")
	}
	code, out = request(f.org.Slug, form(), h)
	require.Equal(t, 200, code, out) // headers grant no authority; actual proof still required
	for _, name := range []string{"OAuth-Client-Attestation", "OAuth-Client-Attestation-PoP"} {
		h = headers()
		h.Del(name)
		deny(f.org.Slug, form(), h)
		h = headers()
		h.Add(name, "duplicate")
		deny(f.org.Slug, form(), h)
		h = headers()
		h.Set(name, strings.Repeat("x", 16385))
		deny(f.org.Slug, form(), h)
	}
	deny(f.other.Slug, form(), headers())
	for _, pair := range [][2]string{{"client_id", "unknown"}, {"grant_type", "authorization_code"}, {"grant_type", tokenExchangeGrantType}, {"scope", "unknown-admin"}, {"client_secret", "fallback"}, {"client_assertion_type", spiffe.AssertionType}} {
		v := form()
		v.Set(pair[0], pair[1])
		deny(f.org.Slug, v, headers())
	}
	v := form()
	v.Add("client_id", clientID)
	deny(f.org.Slug, v, headers())
	// Independent replay-store adapters contend against the same Redis authority.
	same := proof()
	a := spiffe.Authority{ID: "wit-authority", Domain: "wit.test.invalid", Bundle: bundle}
	var wg sync.WaitGroup
	var mu sync.Mutex
	accepted := 0
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := spiffe.VerifyWIT(ctx, wit, same, a, id, issuer, clientID, 600, time.Now(), witReplayStore{f.handler.rdb, runID})
			if err == nil {
				mu.Lock()
				accepted++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	require.Equal(t, 1, accepted)
	// An ambiguous write denies even when the reservation actually succeeded.
	originalRedis := f.handler.rdb
	f.handler.rdb = witLostReplyRedis{originalRedis}
	ambiguousHeaders := headers()
	deny(f.org.Slug, form(), ambiguousHeaders)
	f.handler.rdb = originalRedis
	deny(f.org.Slug, form(), ambiguousHeaders) // protected state survived the lost reply
	code, out = request(f.org.Slug, form(), headers())
	require.Equal(t, 200, code, out)
	f.handler.rdb = nil
	deny(f.org.Slug, form(), headers())
	f.handler.rdb = originalRedis
	// Redis process divergence, missing trust and disabled registration fail closed.
	policy.WITReplayRunID = strings.Repeat("0", 40)
	activate()
	deny(f.org.Slug, form(), headers())
	policy.WITReplayRunID = runID
	activate()
	policy.Bindings[0].Enabled = false
	activate()
	deny(f.org.Slug, form(), headers())
	policy.Bindings[0].Enabled = true
	activate()
	require.NoError(t, os.Remove(path))
	deny(f.org.Slug, form(), headers())
	activate()
	_, err = f.pool.Exec(ctx, `UPDATE identity.oidc_clients SET is_active=false WHERE client_id=$1`, clientID)
	require.NoError(t, err)
	deny(f.org.Slug, form(), headers())
}
