package handler

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/clavex-eu/clavex/internal/models"
	"github.com/clavex-eu/clavex/internal/oidc"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/labstack/echo/v4"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jws"
	"github.com/stretchr/testify/require"
)

const wagResource = "https://api.example.test/work"
const wagPartition = "test-provider-partition"

type wagFixture struct {
	vciIssuanceFixture
	h      *OIDCHandler
	cache  *oidc.OrgSignerCache
	key    *ecdsa.PrivateKey
	issuer string
	reg    *models.JWTBearerTrustedIssuer
	policy *models.WAGPolicy
}

func newWAGFixture(t *testing.T, enabled bool) wagFixture {
	t.Helper()
	f := vciFixture(t)
	h, _, _ := confidentialWallet(t, f)
	cache := oidc.NewOrgSignerCacheFromKEK(f.pool, [32]byte{29}, h.tc.Keys)
	_, err := cache.GenerateForOrg(context.Background(), f.org.ID)
	require.NoError(t, err)
	h.WithOrgSigners(cache)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	issuer := "https://widp.example.test/" + uuid.NewString()
	policy := &models.WAGPolicy{Partition: wagPartition, Resources: map[string][]string{wagResource: {"read", "write"}}}
	reg, err := h.jwtBearerIssuers.CreateWAG(context.Background(), f.org.ID, issuer, "test",
		repository.WAGRegistration{Policy: policy, JWKS: wagTestJWKS(t, key), Enabled: enabled})
	require.NoError(t, err)
	return wagFixture{f, h, cache, key, issuer, reg, policy}
}

func wagTestJWKS(t *testing.T, key *ecdsa.PrivateKey) json.RawMessage {
	t.Helper()
	public, err := jwk.FromRaw(&key.PublicKey)
	require.NoError(t, err)
	require.NoError(t, public.Set(jwk.KeyIDKey, "provider-key"))
	set := jwk.NewSet()
	require.NoError(t, set.AddKey(public))
	keys, err := json.Marshal(set)
	require.NoError(t, err)
	return keys
}

func (f wagFixture) assertion(t *testing.T, subject, typ, id string, mutate func(map[string]any)) string {
	t.Helper()
	if id == "" {
		id = uuid.NewString()
	}
	now := time.Now().Unix()
	claims := map[string]any{
		"iss": f.issuer, "sub": subject, "aud": "https://issuer.example/" + f.org.Slug,
		"iat": now, "exp": now + 45, "jti": id, "scope": "read",
		"tenant": wagPartition, "aud_tenant": f.org.ID.String(), "nickname": "ignored",
		"roles": []string{"platform-admin"},
	}
	if mutate != nil {
		mutate(claims)
	}
	body, err := json.Marshal(claims)
	require.NoError(t, err)
	headers := jws.NewHeaders()
	if typ != "" {
		require.NoError(t, headers.Set(jws.TypeKey, typ))
	}
	require.NoError(t, headers.Set(jws.KeyIDKey, "provider-key"))
	signed, err := jws.Sign(body, jws.WithKey(jwa.ES256, f.key, jws.WithProtectedHeaders(headers)))
	require.NoError(t, err)
	return string(signed)
}

func wagForm(raw string) url.Values {
	return url.Values{"grant_type": {jwtBearerGrantType}, "assertion": {raw}, "resource": {wagResource}, "scope": {"read"}}
}

func wagResponse(t *testing.T, rec *httptest.ResponseRecorder, status int, code string) map[string]any {
	t.Helper()
	require.Equal(t, status, rec.Code, rec.Body.String())
	var body map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	require.NotContains(t, body, "refresh_token")
	if code != "" {
		require.Equal(t, code, body["error"])
		require.NotContains(t, body, "access_token")
	}
	return body
}

func wagAfterActivation(t *testing.T, start time.Time) {
	t.Helper()
	require.Eventually(t, func() bool {
		return time.Now().Unix() > start.Unix()
	}, 2*time.Second, 20*time.Millisecond)
}

func TestWAGReceiverAndProfileIsolation(t *testing.T) {
	f := newWAGFixture(t, true)
	ctx := context.Background()
	for _, raw := range []string{"", strings.Repeat("x", jwtBearerMaxAssertionBytes+1)} {
		wagResponse(t, m2mHTTP(f.h, f.org.Slug, wagForm(raw), "", "", nil), 400, "invalid_request")
	}
	wagAfterActivation(t, time.Now())
	raw := f.assertion(t, "autonomous-a", oidc.WAGAssertionType, "", nil)
	_, err := f.h.jwtBearerIssuers.GetActiveByIssuer(ctx, f.org.ID, f.issuer)
	require.Error(t, err)
	for _, tc := range []struct {
		name, typ, code string
		mutateJWT       func(map[string]any)
		mutateForm      func(url.Values)
	}{
		{name: "unknown issuer", typ: oidc.WAGAssertionType, code: "invalid_grant", mutateJWT: func(m map[string]any) { m["iss"] = "https://foreign.example.test" }},
		{name: "missing typ", code: "invalid_grant"},
		{name: "wrong typ", typ: "JWT", code: "invalid_grant"},
		{name: "token endpoint audience", typ: oidc.WAGAssertionType, code: "invalid_grant", mutateJWT: func(m map[string]any) { m["aud"] = "https://issuer.example/" + f.org.Slug + "/token" }},
		{name: "extra audience", typ: oidc.WAGAssertionType, code: "invalid_grant", mutateJWT: func(m map[string]any) { m["aud"] = []string{m["aud"].(string), wagResource} }},
		{name: "wrong partition", typ: oidc.WAGAssertionType, code: "invalid_grant", mutateJWT: func(m map[string]any) { m["tenant"] = "another-partition" }},
		{name: "wrong tenant", typ: oidc.WAGAssertionType, code: "invalid_grant", mutateJWT: func(m map[string]any) { m["aud_tenant"] = uuid.NewString() }},
		{name: "max ttl", typ: oidc.WAGAssertionType, code: "invalid_grant", mutateJWT: func(m map[string]any) { m["exp"] = time.Now().Unix() + 61 }},
		{name: "expired", typ: oidc.WAGAssertionType, code: "invalid_grant", mutateJWT: func(m map[string]any) { m["iat"], m["exp"] = time.Now().Unix()-25, time.Now().Unix()-1 }},
		{name: "proof claim", typ: oidc.WAGAssertionType, code: "invalid_grant", mutateJWT: func(m map[string]any) { m["cnf"] = map[string]string{"jkt": "unsupported"} }},
		{name: "missing resource", typ: oidc.WAGAssertionType, code: "invalid_target", mutateForm: func(v url.Values) { v.Del("resource") }},
		{name: "wrong resource", typ: oidc.WAGAssertionType, code: "invalid_target", mutateForm: func(v url.Values) { v.Set("resource", "https://other.example.test") }},
		{name: "ungranted scope", typ: oidc.WAGAssertionType, code: "invalid_scope", mutateForm: func(v url.Values) { v.Set("scope", "admin") }},
		{name: "beyond signed ceiling", typ: oidc.WAGAssertionType, code: "invalid_scope", mutateForm: func(v url.Values) { v.Set("scope", "write") }},
		{name: "multiple resources", typ: oidc.WAGAssertionType, code: "invalid_request", mutateForm: func(v url.Values) { v.Add("resource", wagResource) }},
		{name: "client credentials", typ: oidc.WAGAssertionType, code: "invalid_request", mutateForm: func(v url.Values) { v.Set("client_id", "client") }},
		{name: "credential field", typ: oidc.WAGAssertionType, code: "invalid_request", mutateForm: func(v url.Values) { v.Set("client_assertion", "client") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			form := wagForm(f.assertion(t, "autonomous-a", tc.typ, "", tc.mutateJWT))
			if tc.mutateForm != nil {
				tc.mutateForm(form)
			}
			wagResponse(t, m2mHTTP(f.h, f.org.Slug, form, "", "", nil), 400, tc.code)
		})
	}
	wagResponse(t, m2mHTTP(f.h, f.org.Slug, wagForm(raw), "client", "secret", nil), 400, "invalid_request")
	foreign, err := f.h.orgs.Create(ctx, "WAG foreign", "wag-other-"+uuid.NewString(), nil)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, err := f.pool.Exec(ctx, "DELETE FROM identity.organizations WHERE id=$1", foreign.ID)
		require.NoError(t, err)
	})
	wagResponse(t, m2mHTTP(f.h, foreign.Slug, wagForm(raw), "", "", nil), 400, "invalid_grant")
	_, err = f.h.jwtBearerIssuers.CreateWAG(ctx, foreign.ID, f.issuer, "test",
		repository.WAGRegistration{Policy: f.policy, JWKS: wagTestJWKS(t, f.key), Enabled: true})
	require.Error(t, err, "an ambiguous issuer must not be registered")

	statuses := make(chan *httptest.ResponseRecorder, 2)
	for range 2 {
		go func() { statuses <- m2mHTTP(f.h, f.org.Slug, wagForm(raw), "", "", nil) }()
	}
	var issued, denied int
	for range 2 {
		rec := <-statuses
		if rec.Code != 200 {
			wagResponse(t, rec, 400, "invalid_grant")
			denied++
			continue
		}
		issued++
		body := wagResponse(t, rec, 200, "")
		token, ok := body["access_token"].(string)
		require.True(t, ok)
		require.LessOrEqual(t, body["expires_in"].(float64), float64(45))
		_, _, _, err := f.h.tc.VerifyAccessToken(token)
		require.Error(t, err, "WAG output is outside the ordinary access-token profile")
		tenant, err := f.cache.ResolveManaged(ctx, f.org.ID)
		require.NoError(t, err)
		var claims map[string]any
		compact, err := jws.Verify([]byte(token), jws.WithKey(jwa.PS256, tenant.PrivateKey().Public()))
		require.NoError(t, err)
		require.NoError(t, json.Unmarshal(compact, &claims))
		require.Equal(t, "wag_workload", claims["clavex_principal_type"])
		require.Equal(t, oidc.WAGSubject(f.org.ID, f.reg.ID, "autonomous-a"), claims["sub"])
		require.NotContains(t, claims, "roles")
		require.Equal(t, []any{wagResource}, claims["aud"])
	}
	require.Equal(t, 1, issued)
	require.Equal(t, 1, denied)
	raw = f.assertion(t, "autonomous-b", oidc.WAGAssertionType, "", nil)
	wagResponse(t, m2mHTTP(f.h, f.org.Slug, wagForm(raw), "", "", nil), 200, "")
}

func TestWAGIssuerLifecycleAndRecovery(t *testing.T) {
	f := newWAGFixture(t, false)
	ctx := context.Background()
	wait := func() { wagAfterActivation(t, time.Now()) }
	post := func(raw string) *httptest.ResponseRecorder {
		return m2mHTTP(f.h, f.org.Slug, wagForm(raw), "", "", nil)
	}
	discovery := func() map[string]any {
		e := echo.New()
		e.GET("/:org_slug/.well-known/openid-configuration", f.h.Discovery)
		rec := httptest.NewRecorder()
		e.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/"+f.org.Slug+"/.well-known/openid-configuration", nil))
		require.Equal(t, 200, rec.Code)
		var body map[string]any
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
		return body
	}
	require.NotContains(t, discovery(), "authorization_grant_profiles_supported")
	preActivation := f.assertion(t, "subject", oidc.WAGAssertionType, "", nil)
	wagResponse(t, post(preActivation), 400, "invalid_grant")
	update := func(enabled bool, keys json.RawMessage) {
		t.Helper()
		var err error
		f.reg, err = f.h.jwtBearerIssuers.UpdateWAG(ctx, f.org.ID, f.reg.ID, *f.reg.WAGRevision,
			repository.WAGRegistration{Policy: f.policy, JWKS: keys, Enabled: enabled})
		require.NoError(t, err)
	}
	update(true, wagTestJWKS(t, f.key))
	if wagInteroperabilityVerified {
		require.Equal(t, []any{oidc.WAGProfile}, discovery()["authorization_grant_profiles_supported"])
	}
	wait()
	wagResponse(t, post(preActivation), 400, "invalid_grant")
	wagResponse(t, post(f.assertion(t, "subject", oidc.WAGAssertionType, "", nil)), 200, "")
	oldKey := f.key
	var err error
	f.key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	update(true, wagTestJWKS(t, f.key))
	wait()
	nowKey := f.key
	f.key = oldKey
	wagResponse(t, post(f.assertion(t, "subject", oidc.WAGAssertionType, "", nil)), 400, "invalid_grant")
	f.key = nowKey
	f.policy.SuspendedSubjects = []string{oidc.WAGSubject(f.org.ID, f.reg.ID, "subject")}
	update(true, wagTestJWKS(t, f.key))
	wait()
	wagResponse(t, post(f.assertion(t, "subject", oidc.WAGAssertionType, "", nil)), 400, "invalid_grant")
	wagResponse(t, post(f.assertion(t, "not-suspended", oidc.WAGAssertionType, "", nil)), 200, "")

	// A stale verified revision must fail even with a valid tenant key.
	oldRevision := *f.reg.WAGRevision
	update(false, wagTestJWKS(t, f.key))
	managed, err := f.cache.ResolveManaged(ctx, f.org.ID)
	require.NoError(t, err)
	now := time.Now()
	attempt := repository.WAGRedemption{Org: f.org.ID, TenantSlug: f.org.Slug, Provider: f.reg.ID, Revision: oldRevision,
		IssuedAt: now, ExpiresAt: now.Add(30 * time.Second), JTIHash: sha256.Sum256([]byte("jti")),
		KID: managed.KID(), MaxTTL: time.Minute}
	neverSign := func(time.Time) (string, error) {
		t.Error("denied admission reached signing")
		return "", errors.New("unexpected signing")
	}
	_, _, err = f.h.jwtBearerIssuers.RedeemWAG(ctx, attempt, neverSign)
	require.ErrorIs(t, err, repository.ErrWAGAdmission)

	// A mismatched database incarnation stands in for a restored snapshot.
	update(true, wagTestJWKS(t, f.key))
	wait()
	tx, err := f.pool.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	_, err = tx.Exec(ctx, "ALTER TABLE identity.jwt_bearer_trusted_issuers DISABLE TRIGGER wag_registration_guard")
	require.NoError(t, err)
	_, err = tx.Exec(ctx, "UPDATE identity.jwt_bearer_trusted_issuers SET wag_db_started_at=now()-interval '1 day' WHERE id=$1", f.reg.ID)
	require.NoError(t, err)
	_, err = tx.Exec(ctx, "ALTER TABLE identity.jwt_bearer_trusted_issuers ENABLE TRIGGER wag_registration_guard")
	require.NoError(t, err)
	require.NoError(t, tx.Commit(ctx))
	require.NotContains(t, discovery(), "authorization_grant_profiles_supported")
	wagResponse(t, post(f.assertion(t, "not-suspended", oidc.WAGAssertionType, "", nil)), 400, "invalid_grant")
}

func TestWAGGuardedIssuanceAndRestrictedRole(t *testing.T) {
	f := newWAGFixture(t, true)
	ctx := context.Background()
	const function = "identity.wag_consume(uuid,text,uuid,bigint,text,timestamptz,timestamptz,bytea,interval)"
	role := pgx.Identifier{"wag_test_" + uuid.New().String()}.Sanitize()
	_, err := f.pool.Exec(ctx, "CREATE ROLE "+role+" NOLOGIN")
	require.NoError(t, err)
	t.Cleanup(func() {
		_, err := f.pool.Exec(ctx, "DROP OWNED BY "+role+"; DROP ROLE "+role)
		require.NoError(t, err)
	})
	cfg := f.pool.Config()
	cfg.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		_, err := conn.Exec(ctx, "SET ROLE "+role)
		return err
	}
	restricted, err := pgxpool.NewWithConfig(ctx, cfg)
	require.NoError(t, err)
	t.Cleanup(restricted.Close)
	_, err = f.pool.Exec(ctx, "GRANT USAGE ON SCHEMA identity TO "+role)
	require.NoError(t, err)
	repo := repository.NewJWTBearerTrustedIssuerRepository(restricted)
	managed, err := f.cache.ResolveManaged(ctx, f.org.ID)
	require.NoError(t, err)
	wagAfterActivation(t, time.Now())
	now := time.Now().Truncate(time.Second)
	p := repository.WAGRedemption{Org: f.org.ID, TenantSlug: f.org.Slug, Provider: f.reg.ID, Revision: *f.reg.WAGRevision,
		IssuedAt: now, ExpiresAt: now.Add(30 * time.Second), JTIHash: sha256.Sum256([]byte("race")),
		KID: managed.KID(), MaxTTL: time.Minute}
	signFailure := errors.New("synthetic signing failure")
	sign := func(time.Time) (string, error) { return "", signFailure }
	_, _, err = repo.RedeemWAG(ctx, p, sign)
	var denied *pgconn.PgError
	require.ErrorAs(t, err, &denied)
	require.Equal(t, "42501", denied.Code, "no token can be released without replay admission permission")
	_, err = f.pool.Exec(ctx, "GRANT EXECUTE ON FUNCTION "+function+" TO "+role)
	require.NoError(t, err)
	_, err = restricted.Exec(ctx, "SELECT jti_hash FROM identity.wag_assertion_receipts")
	require.ErrorAs(t, err, &denied)
	require.Equal(t, "42501", denied.Code, "the restricted role cannot inspect or alter receipts")
	_, _, err = repo.RedeemWAG(ctx, p, sign)
	require.ErrorIs(t, err, signFailure)

	locked, unblock := make(chan struct{}), make(chan struct{})
	afterSign, afterDisable := make(chan error, 1), make(chan error, 1)
	go func() {
		_, _, err := repo.RedeemWAG(ctx, p, func(time.Time) (string, error) {
			close(locked)
			<-unblock
			return "test-released-token", nil
		})
		afterSign <- err
	}()
	select {
	case <-locked:
	case err := <-afterSign:
		t.Fatalf("redemption never acquired guarded authority: %v", err)
	case <-time.After(5 * time.Second):
		close(unblock)
		t.Fatal("redemption did not reach signing")
	}
	updateStarted := make(chan struct{})
	go func() {
		close(updateStarted)
		_, err := f.h.jwtBearerIssuers.UpdateWAG(ctx, f.org.ID, f.reg.ID, *f.reg.WAGRevision,
			repository.WAGRegistration{Policy: f.policy, JWKS: *f.reg.JWKS, Enabled: false})
		afterDisable <- err
	}()
	<-updateStarted
	select {
	case err := <-afterDisable:
		close(unblock)
		t.Fatalf("disable must wait for the guarded release transaction: %v", err)
	case <-time.After(75 * time.Millisecond):
	}
	close(unblock)
	require.NoError(t, <-afterSign)
	require.NoError(t, <-afterDisable)
	p.JTIHash = sha256.Sum256([]byte("new"))
	_, _, err = repo.RedeemWAG(ctx, p, sign)
	require.ErrorIs(t, err, repository.ErrWAGAdmission, "new receipts cannot use the superseded authority")
}

func TestWAGIndependentReceiver(t *testing.T) {
	script := os.Getenv("TEST_WAG_INDEPENDENT_SCRIPT")
	if script == "" {
		t.Skip("independent WAG client and resource verifier are exercised separately")
	}
	f := newWAGFixture(t, false)
	e := echo.New()
	e.POST("/:org_slug/token", f.h.Token)
	e.GET("/:org_slug/jwks", f.h.JWKS)
	// Test-only adapter registers the public key generated by the independent issuer.
	e.POST("/enroll", func(c echo.Context) error {
		var keys json.RawMessage
		if err := c.Bind(&keys); err != nil {
			return echo.ErrBadRequest
		}
		if _, err := oidc.WAGJWKS(keys); err != nil {
			return echo.ErrBadRequest
		}
		_, err := f.h.jwtBearerIssuers.UpdateWAG(c.Request().Context(), f.org.ID, f.reg.ID, *f.reg.WAGRevision,
			repository.WAGRegistration{Policy: f.policy, JWKS: keys, Enabled: true})
		if err != nil {
			return err
		}
		return c.NoContent(http.StatusNoContent)
	})
	server := httptest.NewServer(e)
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", script, server.URL, "https://issuer.example/"+f.org.Slug, f.issuer, f.org.ID.String(), wagResource, wagPartition)
	var output bytes.Buffer
	cmd.Stdout, cmd.Stderr = &output, &output
	require.NoError(t, cmd.Run(), output.String())
	t.Log(output.String())
}
