package handler

import (
	"context"
	"crypto/rsa"
	"encoding/json"
	"github.com/clavex-eu/clavex/internal/middleware"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/clavex-eu/clavex/internal/audit"
	"github.com/clavex-eu/clavex/internal/config"
	"github.com/clavex-eu/clavex/internal/federation"
	"github.com/clavex-eu/clavex/internal/merkle"
	"github.com/clavex-eu/clavex/internal/models"
	"github.com/clavex-eu/clavex/internal/oid4w"
	"github.com/clavex-eu/clavex/internal/oidc"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/clavex-eu/clavex/internal/session"
	"github.com/google/uuid"
	"github.com/labstack/echo/v4"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jws"
	"github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/stretchr/testify/require"
)

func tenantKeysHTTP(fn echo.HandlerFunc, org *models.Organization, body, token string) *httptest.ResponseRecorder {
	e := echo.New()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "https://issuer.example/", strings.NewReader(body))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	if token != "" {
		req.Header.Set(echo.HeaderAuthorization, "Bearer "+token)
	}
	c := e.NewContext(req, rec)
	c.SetParamNames("org_id", "org_slug", "sub")
	c.SetParamValues(org.ID.String(), org.Slug, uuid.NewString())
	if err := fn(c); err != nil {
		e.HTTPErrorHandler(err, c)
	}
	return rec
}

func TestTenantKeysAgentAuthZenElevateAndConsumers(t *testing.T) {
	f := vciFixture(t)
	ctx := context.Background()
	cfg := &config.Config{}
	cfg.Auth.IssuerBase = "https://issuer.example"
	cache := oidc.NewOrgSignerCacheFromKEK(f.pool, [32]byte{71}, f.h.keys).DisableAutoProvision()
	resolver := oidc.NewTenantKeyResolver(f.pool, f.h.keys, cache)
	agent := NewAgentTokenHandler(cfg, f.pool, f.h.keys, nil)
	agent.SetTenantKeys(resolver)
	az := NewAuthZenHandler(cfg, f.pool, session.NewStore(f.h.rdb), f.h.keys)
	az.SetTenantKeys(resolver)
	elevated := NewElevateHandler(cfg, f.pool, f.h.rdb, f.h.keys, nil)
	elevated.SetTenantKeys(resolver)
	pam := NewPAMSSHCARotationHandler(cfg, f.pool, nil, f.h.keys, nil)
	pam.SetTenantKeys(resolver)
	device := NewDevicePKIRotationHandler(cfg, f.pool, nil, f.h.keys, nil)
	device.SetTenantKeys(resolver)
	user, err := repository.NewUserRepository(f.pool).Create(ctx, f.org.ID, "tenant-keys-"+uuid.NewString()+"@example.test", nil, nil)
	require.NoError(t, err)
	issuer := cfg.Auth.IssuerBase + "/" + f.org.Slug
	authorizedIssue := func(c echo.Context) error {
		c.Set("claims", middleware.APIKeyClaims(uuid.New(), &f.org.ID, []string{middleware.PermUsersWrite, middleware.PermAgentDelegate}, "org"))
		return agent.Issue(c)
	}
	issue := func() string {
		body := `{"user_id":"` + user.ID.String() + `","agent_id":"a1-agent","agent_name":"Test Agent","scope":"` + ScopeSSHCARotationManage + ` ` + ScopeDeviceCARotationManage + `","ttl_seconds":600}`
		rec := tenantKeysHTTP(authorizedIssue, f.org, body, "")
		require.Equal(t, 201, rec.Code, rec.Body.String())
		var result struct {
			Token string `json:"token"`
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &result))
		require.NotEmpty(t, result.Token)
		return result.Token
	}
	consumer := func(token string, status int) {
		next := func(c echo.Context) error { return c.NoContent(http.StatusNoContent) }
		for _, fn := range []echo.HandlerFunc{pam.RequireAgentScope(ScopeSSHCARotationManage)(next), device.RequireAgentScope(ScopeDeviceCARotationManage)(next)} {
			require.Equal(t, status, tenantKeysHTTP(fn, f.org, "", token).Code)
		}
	}
	check := func(raw string, expectedKey string) {
		signer, err := resolver.ForOrg(ctx, f.org.ID)
		require.NoError(t, err)
		tc := &oidc.TokenConfig{Keys: signer, Issuer: issuer, AccessTokenTTL: time.Minute}
		_, _, _, err = tc.VerifyAccessToken(raw)
		require.NoError(t, err)
		parsed, err := jws.Parse([]byte(raw))
		require.NoError(t, err)
		require.Equal(t, expectedKey, parsed.Signatures()[0].ProtectedHeaders().KeyID())
		require.Equal(t, 200, tenantKeysHTTP(az.Evaluate, f.org, `{"subject":{"type":"user","id":"`+user.ID.String()+`"},"action":{"name":"read"},"resource":{"type":"document","id":"test"}}`, raw).Code)
		consumer(raw, 204)
	}
	inherited := issue()
	check(inherited, f.h.keys.KID())
	kid, err := cache.GenerateForOrg(ctx, f.org.ID)
	require.NoError(t, err)
	overridden := issue()
	check(overridden, kid)
	// A global signature is not accepted for an active tenant override.
	require.Equal(t, 401, tenantKeysHTTP(az.Evaluate, f.org, `{}`, inherited).Code)
	consumer(inherited, 401)
	raw, err := elevated.issueElevatedToken(ctx, issuer, user.ID, f.org.ID, user.Email, "test")
	require.NoError(t, err)
	signer, err := resolver.ForOrg(ctx, f.org.ID)
	require.NoError(t, err)
	tc := &oidc.TokenConfig{Keys: signer, Issuer: issuer, AccessTokenTTL: time.Minute}
	_, _, _, err = tc.VerifyAccessToken(raw)
	require.NoError(t, err)
	// An OIDC tenant token reaches MFA validation (no MFA enrolled), not a wrong-key rejection.
	access, _, err := tc.IssueAccessToken("client", "openid", &oidc.UserClaims{UserID: user.ID.String(), OrgID: f.org.ID.String()}, nil, nil)
	require.NoError(t, err)
	require.Equal(t, 422, tenantKeysHTTP(elevated.Create, f.org, `{"bearer_token":"`+access+`","reason":"test","allowed_methods":["totp"]}`, "").Code)
	_, err = cache.RotateForOrg(ctx, f.org.ID)
	require.NoError(t, err)
	check(overridden, kid) // verification sees grace keys although issuance uses the new key
	consumer(overridden, 204)
	// Wrong issuer with correct tenant signing key is rejected by all consumers.
	signer, err = resolver.ForOrg(ctx, f.org.ID)
	require.NoError(t, err)
	invalid, err := jwt.NewBuilder().Issuer("https://wrong.example").Subject(user.ID.String()).JwtID(uuid.NewString()).Expiration(time.Now().Add(time.Minute)).Claim("token_type", "agent").Claim("org_id", f.org.ID.String()).Claim("scope", ScopeSSHCARotationManage+" "+ScopeDeviceCARotationManage).Build()
	require.NoError(t, err)
	wrong, err := oidc.SignJWT(invalid, signer, jwa.PS256)
	require.NoError(t, err)
	consumer(wrong, 401)
	// Broken explicit overrides must not be bypassed by a working installation key.
	_, err = f.pool.Exec(ctx, `UPDATE signing_keys SET key_enc=$2 WHERE org_id=$1 AND status='active' AND pqc_algorithm IS NULL`, f.org.ID, []byte("invalid ciphertext"))
	require.NoError(t, err)
	require.Equal(t, 503, tenantKeysHTTP(az.Evaluate, f.org, `{}`, overridden).Code)
	require.Equal(t, 503, tenantKeysHTTP(authorizedIssue, f.org, `{"user_id":"`+user.ID.String()+`","agent_id":"test","agent_name":"test"}`, "").Code)
	consumer(overridden, 503)
}

func TestTenantKeysWalletLegacyIssuanceAndVerification(t *testing.T) {
	f := vciFixture(t)
	ctx := context.Background()
	cache := oidc.NewOrgSignerCacheFromKEK(f.pool, [32]byte{72}, f.h.keys).DisableAutoProvision()
	_, err := cache.GenerateForOrg(ctx, f.org.ID)
	require.NoError(t, err)
	resolver := oidc.NewTenantKeyResolver(f.pool, f.h.keys, cache)
	f.h.SetTenantKeys(resolver)
	_, token := f.offer(t)
	issuer := "https://issuer.example/" + f.org.Slug
	nonce, err := f.h.issueCredentialNonce(ctx, f.org.Slug)
	require.NoError(t, err)
	proof := vciTestProof(t, vciTestHolder(t), issuer, nonce, nil)
	rec := f.request(t, f.h.Credential, token, map[string]any{"proofs": map[string]any{"jwt": []string{proof}}})
	require.Equal(t, 200, rec.Code, rec.Body.String())
	var response struct {
		Credentials []struct {
			Credential string `json:"credential"`
		} `json:"credentials"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &response))
	require.Len(t, response.Credentials, 1)
	raw := response.Credentials[0].Credential
	_, err = f.h.verifyLocalIssuedSDJWTForOrg(ctx, f.org.ID, raw)
	require.NoError(t, err)
	_, err = cache.RotateForOrg(ctx, f.org.ID)
	require.NoError(t, err)
	_, err = f.h.verifyLocalIssuedSDJWTForOrg(ctx, f.org.ID, raw)
	require.NoError(t, err, "legacy credential verification follows tenant grace keys")
	// A tenant override must not validate a same-issuer credential signed globally.
	global, _, err := oid4w.IssueSDJWT(oid4w.SDJWTParams{Issuer: issuer, Subject: "test", VCT: f.cfg.VCT, TTL: time.Minute, Signer: f.h.keys.CryptoSigner(), Alg: jwa.PS256})
	require.NoError(t, err)
	_, err = f.h.verifyLocalIssuedSDJWTForOrg(ctx, f.org.ID, global)
	require.Error(t, err)
}

func TestTenantKeysFederationUsesSelectedKey(t *testing.T) {
	f := vciFixture(t)
	ctx := context.Background()
	cfg := &config.Config{}
	cfg.Auth.IssuerBase = "https://issuer.example"
	cfg.Federation.Enabled = true
	cache := oidc.NewOrgSignerCacheFromKEK(f.pool, [32]byte{73}, f.h.keys).DisableAutoProvision()
	resolver := oidc.NewTenantKeyResolver(f.pool, f.h.keys, cache)
	h := federation.NewHandler(cfg, f.pool, f.h.keys)
	h.SetTenantKeys(resolver)
	check := func(expected string) {
		rec := tenantKeysHTTP(h.EntityConfiguration, f.org, "", "")
		require.Equal(t, 200, rec.Code, rec.Body.String())
		signer, err := resolver.ForOrg(ctx, f.org.ID)
		require.NoError(t, err)
		_, err = jwt.Parse(rec.Body.Bytes(), jwt.WithKey(jwa.RS256, signer.PublicKey()), jwt.WithValidate(true))
		require.NoError(t, err)
		msg, err := jws.Parse(rec.Body.Bytes())
		require.NoError(t, err)
		require.Equal(t, expected, msg.Signatures()[0].ProtectedHeaders().KeyID())
	}
	check(f.h.keys.KID())
	kid, err := cache.GenerateForOrg(ctx, f.org.ID)
	require.NoError(t, err)
	check(kid)
	_, err = f.pool.Exec(ctx, `UPDATE signing_keys SET key_enc=$2 WHERE org_id=$1 AND status='active' AND pqc_algorithm IS NULL`, f.org.ID, []byte("invalid ciphertext"))
	require.NoError(t, err)
	require.Equal(t, 503, tenantKeysHTTP(h.EntityConfiguration, f.org, "", "").Code)
}

func TestTenantKeysAuditCheckpointFollowsEffectiveSigner(t *testing.T) {
	f := vciFixture(t)
	ctx := context.Background()
	cache := oidc.NewOrgSignerCacheFromKEK(f.pool, [32]byte{74}, f.h.keys).DisableAutoProvision()
	resolver := oidc.NewTenantKeyResolver(f.pool, f.h.keys, cache)
	repo := repository.NewAuditRepository(f.pool)
	sealer := merkle.NewSealer(repo, merkle.SealOptions{BatchSize: 1, ResolveKey: func(ctx context.Context, org uuid.UUID) (*rsa.PrivateKey, string, error) {
		signer, err := resolver.ForOrg(ctx, org)
		if err != nil {
			return nil, "", err
		}
		signer = oidc.SigningSnapshot(signer)
		return signer.PrivateKey(), signer.KID(), nil
	}})
	emit := audit.NewEmitter("https://issuer.example", repo)
	check := func(expected string) {
		emit.Emit(ctx, audit.EmitParams{OrgID: f.org.ID, Action: "keys.test", Status: "success"})
		n, err := sealer.SealOrg(ctx, f.org.ID)
		require.NoError(t, err)
		require.Equal(t, 1, n)
		cp, err := repo.LatestCheckpoint(ctx, f.org.ID)
		require.NoError(t, err)
		require.Equal(t, expected, cp.KID)
		signer, err := resolver.ForOrg(ctx, f.org.ID)
		require.NoError(t, err)
		require.NoError(t, merkle.Verify(&merkle.Proof{MerkleRoot: cp.MerkleRoot, PrevRoot: cp.PrevRoot, ChainHash: cp.ChainHash, Signature: cp.Signature, KID: cp.KID}, signer.PublicKey()))
	}
	check(f.h.keys.KID())
	kid, err := cache.GenerateForOrg(ctx, f.org.ID)
	require.NoError(t, err)
	check(kid)
	require.NoError(t, cache.RemoveForOrg(ctx, f.org.ID))
	check(f.h.keys.KID())
}
