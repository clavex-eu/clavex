package handler

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/clavex-eu/clavex/internal/models"
	"github.com/clavex-eu/clavex/internal/oid4w"
	"github.com/clavex-eu/clavex/internal/oidc"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/labstack/echo/v4"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jws"
	"github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/stretchr/testify/require"
)

func trustedAttesterSettings(t *testing.T, key *ecdsa.PrivateKey) map[string]interface{} {
	t.Helper()
	public, err := jwk.FromRaw(&key.PublicKey)
	require.NoError(t, err)
	require.NoError(t, public.Set(jwk.KeyIDKey, "attester"))
	return map[string]interface{}{"credential_key_attesters": []any{map[string]any{"issuer": "https://attester.example", "jwks": map[string]any{"keys": []any{public}}}}}
}

func attestedProof(t *testing.T, holder, attester *ecdsa.PrivateKey, issuer, nonce string, mutate func(map[string]any, jws.Headers)) string {
	t.Helper()
	public, err := jwk.FromRaw(&holder.PublicKey)
	require.NoError(t, err)
	claims := map[string]any{"iss": "https://attester.example", "iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix(), "nonce": nonce, "attested_keys": []any{public}}
	headers := jws.NewHeaders()
	require.NoError(t, headers.Set(jws.TypeKey, "key-attestation+jwt"))
	require.NoError(t, headers.Set(jws.KeyIDKey, "attester"))
	// Self-declared header keys must not establish trust.
	attesterPublic, err := jwk.FromRaw(&attester.PublicKey)
	require.NoError(t, err)
	require.NoError(t, headers.Set(jws.JWKKey, attesterPublic))
	if mutate != nil {
		mutate(claims, headers)
	}
	payload, err := json.Marshal(claims)
	require.NoError(t, err)
	ka, err := jws.Sign(payload, jws.WithKey(jwa.ES256, attester, jws.WithProtectedHeaders(headers)))
	require.NoError(t, err)
	return vciTestProof(t, holder, issuer, nonce, func(_ map[string]any, h jws.Headers) {
		require.NoError(t, h.Remove(jws.JWKKey))
		require.NoError(t, h.Set(jws.KeyIDKey, "0"))
		require.NoError(t, h.Set("key_attestation", string(ka)))
	})
}

func TestVCIAttestationTrustNonceAndHolderBinding(t *testing.T) {
	issuer, nonce := "https://issuer.example/org", "challenge"
	holder, attester := vciTestHolder(t), vciTestHolder(t)
	org := &models.Organization{Settings: trustedAttesterSettings(t, attester)}
	cfg := &models.CredentialConfig{RequireKeyAttestation: true}
	check := func(t *testing.T, raw string, org *models.Organization) error {
		req := &credentialRequest{Proofs: &credentialProofs{JWT: []string{raw}}}
		proofs, err := validateCredentialProofs(req, issuer, "dc+sd-jwt", time.Now())
		if err != nil {
			return err
		}
		return validateCredentialAttestations(org, cfg, req, proofs, time.Now())
	}
	raw := attestedProof(t, holder, attester, issuer, nonce, nil)
	require.NoError(t, check(t, raw, org))
	require.NoError(t, check(t, attestedProof(t, holder, attester, issuer, nonce, func(c map[string]any, _ jws.Headers) { delete(c, "iss") }), org))
	strict := &models.Organization{Settings: trustedAttesterSettings(t, attester)}
	strict.Settings["key_attestation_issuer_required"] = true
	require.Error(t, check(t, attestedProof(t, holder, attester, issuer, nonce, func(c map[string]any, _ jws.Headers) { delete(c, "iss") }), strict))
	require.Error(t, check(t, raw, &models.Organization{}))
	require.Error(t, check(t, vciTestProof(t, holder, issuer, nonce, nil), org))
	require.Error(t, check(t, attestedProof(t, holder, vciTestHolder(t), issuer, nonce, nil), org))
	for _, tc := range []struct {
		name   string
		mutate func(map[string]any, jws.Headers)
	}{
		{"wrong issuer", func(c map[string]any, _ jws.Headers) { c["iss"] = "https://untrusted.example" }},
		{"wrong nonce", func(c map[string]any, _ jws.Headers) { c["nonce"] = "other" }},
		{"expired", func(c map[string]any, _ jws.Headers) { c["exp"] = time.Now().Add(-time.Hour).Unix() }},
		{"missing expiration", func(c map[string]any, _ jws.Headers) { delete(c, "exp") }},
		{"wrong type", func(_ map[string]any, h jws.Headers) { require.NoError(t, h.Set(jws.TypeKey, "JWT")) }},
		{"different holder", func(c map[string]any, _ jws.Headers) {
			key, err := jwk.FromRaw(&vciTestHolder(t).PublicKey)
			require.NoError(t, err)
			c["attested_keys"] = []any{key}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Error(t, check(t, attestedProof(t, holder, attester, issuer, nonce, tc.mutate), org))
		})
	}
}

func TestVCICredentialAuthorizationRequiresExplicitGrant(t *testing.T) {
	for _, tc := range []struct {
		name    string
		scope   string
		details any
		allow   bool
	}{
		{"ordinary OIDC", "openid profile", nil, false},
		{"exact credential scope", "openid identity", nil, true},
		{"scope prefix", "identity_other", nil, false},
		{"RAR", "openid", []any{map[string]any{"type": "openid_credential", "credential_configuration_id": "identity"}}, true},
		{"RAR wrong config overrides scope", "identity", []any{map[string]any{"type": "openid_credential", "credential_configuration_id": "other"}}, false},
		{"RAR wrong issuer location", "identity", []any{map[string]any{"type": "openid_credential", "credential_configuration_id": "identity", "locations": []string{"https://other.example"}}}, false},
		{"unimplemented dataset selectors", "identity", []any{map[string]any{"type": "openid_credential", "credential_configuration_id": "identity", "credential_identifiers": []string{"restricted-dataset"}}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			builder := jwt.NewBuilder().Claim("scope", tc.scope)
			if tc.details != nil {
				builder = builder.Claim("authorization_details", tc.details)
			}
			token, err := builder.Build()
			require.NoError(t, err)
			require.Equal(t, tc.allow, credentialConfigurationAuthorized(token, "identity", "https://issuer.example"))
		})
	}
}

func TestVCIConcurrentOfferDifferentNoncesOnlyOneIssuance(t *testing.T) {
	f := vciFixture(t)
	_, token := f.offer(t)
	issuer := "https://issuer.example/" + f.org.Slug
	var wg sync.WaitGroup
	var successes atomic.Int32
	start := make(chan struct{})
	for i := 0; i < 8; i++ {
		nonce, err := f.h.issueCredentialNonce(context.Background(), f.org.Slug)
		require.NoError(t, err)
		raw := vciTestProof(t, vciTestHolder(t), issuer, nonce, nil)
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			rec := f.request(t, f.h.Credential, token, map[string]any{"proofs": map[string]any{"jwt": []string{raw}}})
			if rec.Code == 200 {
				successes.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()
	require.EqualValues(t, 1, successes.Load())
	var count int
	require.NoError(t, f.pool.QueryRow(context.Background(), `SELECT count(*) FROM issued_credentials WHERE org_id=$1`, f.org.ID).Scan(&count))
	require.Equal(t, 1, count)
}

func TestVCITransactionalBatchRollsBackOnSecondInsertFailure(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL_FAULT_DDL")
	if dsn == "" {
		t.Skip("isolated fault DDL owner required; not verified")
	}
	f := vciFixture(t)
	owner, err := pgx.Connect(t.Context(), dsn)
	require.NoError(t, err)
	t.Cleanup(func() { owner.Close(context.Background()) })
	var same bool
	require.NoError(t, owner.QueryRow(t.Context(), "SELECT EXISTS(SELECT FROM identity.organizations WHERE id=$1) AND current_user=pg_get_userbyid(relowner) FROM pg_class WHERE oid='identity.issued_credentials'::regclass", f.org.ID).Scan(&same))
	require.True(t, same)
	offer, token := f.offer(t)
	name := "test_vci_fail_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	identifier := pgx.Identifier{"identity", name}.Sanitize()
	sql := fmt.Sprintf(`CREATE FUNCTION %s() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
	 IF NEW.org_id='%s'::uuid AND (SELECT count(*) FROM identity.issued_credentials WHERE org_id=NEW.org_id)>0 THEN RAISE EXCEPTION 'test issuance failure'; END IF; RETURN NEW; END $$;
	 CREATE TRIGGER %s BEFORE INSERT ON identity.issued_credentials FOR EACH ROW EXECUTE FUNCTION %s()`, identifier, f.org.ID, pgx.Identifier{name}.Sanitize(), identifier)
	_, err = owner.Exec(context.Background(), sql)
	require.NoError(t, err)
	cleanup := func() {
		_, err := owner.Exec(context.Background(), fmt.Sprintf(`DROP TRIGGER IF EXISTS %s ON identity.issued_credentials; DROP FUNCTION IF EXISTS %s()`, pgx.Identifier{name}.Sanitize(), identifier))
		require.NoError(t, err)
	}
	t.Cleanup(cleanup)
	nonce, err := f.h.issueCredentialNonce(context.Background(), f.org.Slug)
	require.NoError(t, err)
	issuer := "https://issuer.example/" + f.org.Slug
	proofs := []string{vciTestProof(t, vciTestHolder(t), issuer, nonce, nil), vciTestProof(t, vciTestHolder(t), issuer, nonce, nil)}
	rec := f.request(t, f.h.Credential, token, map[string]any{"proofs": map[string]any{"jwt": proofs}})
	require.Equal(t, 500, rec.Code, rec.Body.String())
	var count int
	require.NoError(t, f.pool.QueryRow(context.Background(), `SELECT count(*) FROM issued_credentials WHERE org_id=$1`, f.org.ID).Scan(&count))
	require.Zero(t, count)
	stored, err := f.h.repo.GetOfferByID(context.Background(), offer.ID)
	require.NoError(t, err)
	require.Equal(t, "pending", stored.Status)
	cleanup()
	nonce, err = f.h.issueCredentialNonce(context.Background(), f.org.Slug)
	require.NoError(t, err)
	rec = f.request(t, f.h.Credential, token, map[string]any{"proofs": map[string]any{"jwt": []string{vciTestProof(t, vciTestHolder(t), issuer, nonce, nil)}}})
	// The signer ran before the second insert failed. Rolling back SQL
	// cannot prove non-signing or release the original reservation.
	require.Equal(t, 400, rec.Code, rec.Body.String())
	var state string
	var reserved, fulfilled int
	require.NoError(t, f.pool.QueryRow(t.Context(), `SELECT q.state,t.reserved,t.fulfilled FROM identity.issuance_requests q JOIN identity.issuance_terms t USING(org_id,authority_id) WHERE q.org_id=$1`, f.org.ID).Scan(&state, &reserved, &fulfilled))
	require.Equal(t, "uncertain", state)
	require.Equal(t, 2, reserved)
	require.Zero(t, fulfilled)
	require.NoError(t, f.pool.QueryRow(t.Context(), "SELECT count(*) FROM identity.issued_credentials WHERE org_id=$1", f.org.ID).Scan(&count))
	require.Zero(t, count)
}

func TestVCIUnsignedBatchRecovery(t *testing.T) {
	op, ddl := os.Getenv("TEST_DATABASE_URL_OPERATOR"), os.Getenv("TEST_DATABASE_URL_FAULT_DDL")
	if op == "" || ddl == "" || os.Getenv("TEST_DATABASE_URL_RUNTIME") == "" {
		t.Skip("isolated operator, owner and runtime required; not verified")
	}
	ctx := t.Context()
	f := vciFixture(t)
	offer, token := f.offer(t)
	owner, err := pgx.Connect(ctx, ddl)
	require.NoError(t, err)
	defer owner.Close(ctx)
	operator, err := pgx.Connect(ctx, op)
	require.NoError(t, err)
	defer operator.Close(ctx)
	var login string
	require.NoError(t, operator.QueryRow(ctx, "select current_user").Scan(&login))
	var distinct bool
	require.NoError(t, owner.QueryRow(ctx, "SELECT current_user<>$1 AND EXISTS(SELECT FROM identity.credential_offers WHERE id=$2)", login, offer.ID).Scan(&distinct))
	require.True(t, distinct)
	// Exercise the real pre-sign transaction, once rolled back and once
	// interrupted immediately after commit. Neither path invokes a signer.
	digest := sha256.Sum256([]byte(offer.ID.String()))
	for _, commit := range []bool{false, true} {
		repo, tx, e := f.h.repo.BeginIssuance(ctx)
		require.NoError(t, e)
		defer tx.Rollback(ctx)
		hold, e := repo.ReserveResponse(ctx, f.org.ID, offer.ID, f.cfg.ID, "final_batch", digest[:], 2, nil)
		require.NoError(t, e)
		if !commit {
			require.NoError(t, tx.Rollback(ctx))
			var n int
			require.NoError(t, owner.QueryRow(ctx, "select count(*) from identity.issuance_authorities where offer_id=$1", offer.ID).Scan(&n))
			require.Zero(t, n)
			continue
		}
		require.NoError(t, tx.Commit(ctx))
		require.NoError(t, f.h.repo.FlagUncertain(ctx, hold))
	}
	var a, q uuid.UUID
	require.NoError(t, owner.QueryRow(ctx, "select authority_id,request_id from identity.issuance_requests where org_id=$1 and state='uncertain'", f.org.ID).Scan(&a, &q))
	evidence := sha256.Sum256([]byte("test stopped before signer dispatch " + q.String()))
	resolve := func() error {
		_, e := operator.Exec(ctx, "select identity.reconcile_proven_unsigned($1,$2,$3,$4)", f.org.ID, a, q, evidence[:])
		return e
	}
	require.Error(t, resolve())
	_, err = owner.Exec(ctx, "insert into identity.issuance_operators(org_id,principal) values($1,$2)", f.org.ID, login)
	require.NoError(t, err)
	defer owner.Exec(context.Background(), "delete from identity.issuance_operators where org_id=$1 and principal=$2", f.org.ID, login)
	require.NoError(t, resolve())
	require.Error(t, resolve())
	nonce, err := f.h.issueCredentialNonce(ctx, f.org.Slug)
	require.NoError(t, err)
	proof := func() string {
		return vciTestProof(t, vciTestHolder(t), "https://issuer.example/"+f.org.Slug, nonce, nil)
	}
	rec := f.request(t, f.h.Credential, token, map[string]any{"proofs": map[string]any{"jwt": []string{proof(), proof()}}})
	require.Equal(t, 200, rec.Code, rec.Body.String())
	var receipts, issued int
	require.NoError(t, owner.QueryRow(ctx, `SELECT (SELECT count(*) FROM identity.issuance_resolutions WHERE org_id=$1 AND request_id=$2 AND evidence_sha256=$3 AND operator_name=$4),(SELECT count(*) FROM identity.issued_credentials WHERE org_id=$1)`, f.org.ID, q, evidence[:], login).Scan(&receipts, &issued))
	require.Equal(t, 1, receipts)
	require.Equal(t, 2, issued)
}

func TestVCIConcurrentPreauthorizedTokenSingleUse(t *testing.T) {
	f := vciFixture(t)
	offer, err := f.h.repo.CreateCredentialOffer(context.Background(), f.org.ID, nil, f.cfg.VCT, uuid.NewString(), nil, nil, time.Now().Add(time.Hour))
	require.NoError(t, err)
	var successes atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			e := echo.New()
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("grant_type=urn:ietf:params:oauth:grant-type:pre-authorized_code&pre-authorized_code="+offer.PreAuthCode))
			req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationForm)
			c := e.NewContext(req, rec)
			c.SetParamNames("org_slug")
			c.SetParamValues(f.org.Slug)
			if err := f.h.Token(c); err != nil {
				e.HTTPErrorHandler(err, c)
			}
			if rec.Code == 200 {
				successes.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()
	require.EqualValues(t, 1, successes.Load())
}

func TestVCIAttestationPolicyHTTPAndMetadata(t *testing.T) {
	f := vciFixture(t)
	require.NoError(t, f.h.repo.SetRequireKeyAttestation(context.Background(), f.cfg.ID, f.org.ID, true))
	_, token := f.offer(t)
	issuer := "https://issuer.example/" + f.org.Slug
	nonce, err := f.h.issueCredentialNonce(context.Background(), f.org.Slug)
	require.NoError(t, err)
	holder, attester := vciTestHolder(t), vciTestHolder(t)
	rec := f.request(t, f.h.Credential, token, map[string]any{"proofs": map[string]any{"jwt": []string{vciTestProof(t, holder, issuer, nonce, nil)}}})
	require.Equal(t, 400, rec.Code, rec.Body.String())
	settings, err := json.Marshal(trustedAttesterSettings(t, attester))
	require.NoError(t, err)
	_, err = f.pool.Exec(context.Background(), `UPDATE organizations SET settings=$1 WHERE id=$2`, settings, f.org.ID)
	require.NoError(t, err)
	rec = f.request(t, f.h.Credential, token, map[string]any{"proofs": map[string]any{"jwt": []string{attestedProof(t, holder, attester, issuer, nonce, nil)}}})
	require.Equal(t, 200, rec.Code, rec.Body.String())
	metadata := func() *httptest.ResponseRecorder {
		e := echo.New()
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("Accept", "application/json")
		c := e.NewContext(req, rec)
		c.SetParamNames("org_slug")
		c.SetParamValues(f.org.Slug)
		if err := f.h.IssuerMetadata(c); err != nil {
			e.HTTPErrorHandler(err, c)
		}
		return rec
	}
	rec = metadata()
	require.Equal(t, 200, rec.Code, rec.Body.String())
	var meta map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &meta))
	config := meta["credential_configurations_supported"].(map[string]any)[oid4w.CredentialConfigID(f.cfg.VCT)].(map[string]any)
	proofType := config["proof_types_supported"].(map[string]any)["jwt"].(map[string]any)
	required := proofType["key_attestations_required"].(map[string]any)
	encoded, err := json.Marshal(required["key_attestation_jwks"])
	require.NoError(t, err)
	set, err := jwk.Parse(encoded)
	require.NoError(t, err)
	require.Equal(t, 1, set.Len())
	actual, _ := set.Key(0)
	expected, err := jwk.FromRaw(&attester.PublicKey)
	require.NoError(t, err)
	require.True(t, jwk.Equal(actual, expected))
	_, err = f.pool.Exec(context.Background(), `UPDATE organizations SET settings='{}'::jsonb WHERE id=$1`, f.org.ID)
	require.NoError(t, err)
	rec = metadata()
	require.Equal(t, 503, rec.Code, rec.Body.String())
}

func TestVCIOrdinaryOIDCTokenAndExpiredOpaqueTokenCannotIssue(t *testing.T) {
	f := vciFixture(t)
	user, err := f.h.users.Create(context.Background(), f.org.ID, "ordinary@example.test", nil, nil)
	require.NoError(t, err)
	token, err := jwt.NewBuilder().IssuedAt(time.Now()).Issuer("https://issuer.example/"+f.org.Slug).Subject(user.ID.String()).Claim("scope", "openid profile").Expiration(time.Now().Add(time.Minute)).Build()
	require.NoError(t, err)
	signed, err := jwt.Sign(token, jwt.WithKey(jwa.PS256, f.h.keys.PrivateKey()))
	require.NoError(t, err)
	nonce, err := f.h.issueCredentialNonce(context.Background(), f.org.Slug)
	require.NoError(t, err)
	body := map[string]any{"credential_configuration_id": oid4w.CredentialConfigID(f.cfg.VCT), "proofs": map[string]any{"jwt": []string{vciTestProof(t, vciTestHolder(t), "https://issuer.example/"+f.org.Slug, nonce, nil)}}}
	rec := f.request(t, f.h.Credential, string(signed), body)
	require.Equal(t, 403, rec.Code, rec.Body.String())
	offer, opaque := f.offer(t)
	_, err = f.pool.Exec(context.Background(), `UPDATE credential_offers SET access_token_expires_at=NOW()-INTERVAL '1 minute' WHERE id=$1`, offer.ID)
	require.NoError(t, err)
	rec = f.request(t, f.h.Credential, opaque, body)
	require.Equal(t, 401, rec.Code, rec.Body.String())
}

func TestVCIConcurrentDeferredApprovalCommitsOnce(t *testing.T) {
	f := vciFixture(t)
	_, err := f.pool.Exec(context.Background(), `UPDATE credential_configs SET deferred_issuance=true WHERE id=$1`, f.cfg.ID)
	require.NoError(t, err)
	_, token := f.offer(t)
	nonce, err := f.h.issueCredentialNonce(context.Background(), f.org.Slug)
	require.NoError(t, err)
	raw := vciTestProof(t, vciTestHolder(t), "https://issuer.example/"+f.org.Slug, nonce, nil)
	rec := f.request(t, f.h.Credential, token, map[string]any{"proofs": map[string]any{"jwt": []string{raw}}})
	require.Equal(t, 202, rec.Code, rec.Body.String())
	var response struct {
		TransactionID string `json:"transaction_id"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &response))
	var successes atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			e := echo.New()
			rec := httptest.NewRecorder()
			c := e.NewContext(httptest.NewRequest(http.MethodPost, "/", nil), rec)
			c.SetParamNames("org_id", "txn_id")
			c.SetParamValues(f.org.ID.String(), response.TransactionID)
			if err := f.h.ApproveDeferredCredential(c); err != nil {
				e.HTTPErrorHandler(err, c)
			}
			if rec.Code == 200 {
				successes.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()
	require.EqualValues(t, 1, successes.Load())
	var count int
	require.NoError(t, f.pool.QueryRow(context.Background(), `SELECT count(*) FROM issued_credentials WHERE org_id=$1`, f.org.ID).Scan(&count))
	require.Equal(t, 1, count)
}

func TestVCIIssuanceUsesOneDatabaseConnection(t *testing.T) {
	f := vciFixture(t)
	config := f.pool.Config()
	config.MaxConns = 1
	config.MinConns = 0
	pool, err := pgxpool.NewWithConfig(context.Background(), config)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	f.h = NewOID4VCIHandler(pool, f.h.keys, f.h.cfg).WithRedis(f.h.rdb)
	_, token := f.offer(t)
	nonce, err := f.h.issueCredentialNonce(context.Background(), f.org.Slug)
	require.NoError(t, err)
	raw := vciTestProof(t, vciTestHolder(t), "https://issuer.example/"+f.org.Slug, nonce, nil)
	body, err := json.Marshal(map[string]any{"proofs": map[string]any{"jwt": []string{raw}}})
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(string(body))).WithContext(ctx)
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	req.Header.Set(echo.HeaderAuthorization, "Bearer "+token)
	e := echo.New()
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)
	c.SetParamNames("org_slug")
	c.SetParamValues(f.org.Slug)
	if err := f.h.Credential(c); err != nil {
		e.HTTPErrorHandler(err, c)
	}
	require.Equal(t, 200, rec.Code, rec.Body.String())
}

func TestVCILegacyOfferCannotIssueAnotherTenantsUser(t *testing.T) {
	f := vciFixture(t)
	other, err := f.h.orgs.Create(context.Background(), "Other tenant", "vci-other-"+uuid.NewString(), nil)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, err := f.pool.Exec(context.Background(), `DELETE FROM organizations WHERE id=$1`, other.ID)
		require.NoError(t, err)
	})
	u, err := f.h.users.Create(context.Background(), other.ID, "other-tenant@example.test", nil, nil)
	require.NoError(t, err)
	// A legacy malformed row must not bypass the handler's creation check.
	offer, err := f.h.repo.CreateCredentialOffer(context.Background(), f.org.ID, &u.ID, f.cfg.VCT, uuid.NewString(), nil, nil, time.Now().Add(time.Hour))
	require.NoError(t, err)
	token, hash := generateOpaqueToken()
	require.NoError(t, f.h.repo.SetOfferAccessToken(context.Background(), offer.ID, hash))
	nonce, err := f.h.issueCredentialNonce(context.Background(), f.org.Slug)
	require.NoError(t, err)
	raw := vciTestProof(t, vciTestHolder(t), "https://issuer.example/"+f.org.Slug, nonce, nil)
	rec := f.request(t, f.h.Credential, token, map[string]any{"proofs": map[string]any{"jwt": []string{raw}}})
	require.Equal(t, 400, rec.Code, rec.Body.String())
	require.Contains(t, rec.Body.String(), "credential_request_denied")
	var count int
	require.NoError(t, f.pool.QueryRow(context.Background(), `SELECT count(*) FROM issued_credentials WHERE org_id=$1`, f.org.ID).Scan(&count))
	require.Zero(t, count)
}

func TestVCIAccessTokenLifetimeAndCertificateBinding(t *testing.T) {
	now := time.Now()
	short, err := jwt.NewBuilder().IssuedAt(now).Expiration(now.Add(5 * time.Minute)).Build()
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, "/", nil)
	require.True(t, credentialAccessTokenValid(short, req, now))
	long, err := jwt.NewBuilder().IssuedAt(now).Expiration(now.Add(time.Hour)).Build()
	require.NoError(t, err)
	require.False(t, credentialAccessTokenValid(long, req, now))
	cert := &x509.Certificate{Raw: []byte("test TLS peer certificate")}
	bound, err := jwt.NewBuilder().IssuedAt(now).Expiration(now.Add(time.Hour)).Claim("cnf", map[string]any{"x5t#S256": oidc.CertThumbprint(cert)}).Build()
	require.NoError(t, err)
	req.Header.Set("X-Forwarded-Client-Cert", "an untrusted forwarded header")
	require.False(t, credentialAccessTokenValid(bound, req, now))
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}
	require.True(t, credentialAccessTokenValid(bound, req, now))
	req.TLS.PeerCertificates = []*x509.Certificate{{Raw: []byte("other certificate")}}
	require.False(t, credentialAccessTokenValid(bound, req, now))
}

func TestVCIAttestedProofKeyIndex(t *testing.T) {
	issuer, nonce := "https://issuer.example/org", "challenge"
	holder, attester := vciTestHolder(t), vciTestHolder(t)
	raw := attestedProof(t, holder, attester, issuer, nonce, nil)
	for _, tc := range []struct {
		name  string
		edit  func(jws.Headers)
		valid bool
	}{
		{"index zero", func(jws.Headers) {}, true},
		{"embedded jwk without index", func(h jws.Headers) {
			require.NoError(t, h.Remove(jws.KeyIDKey))
			p, e := jwk.FromRaw(&holder.PublicKey)
			require.NoError(t, e)
			require.NoError(t, h.Set(jws.JWKKey, p))
		}, true},
		{"out of range", func(h jws.Headers) { require.NoError(t, h.Set(jws.KeyIDKey, "1")) }, false},
		{"negative", func(h jws.Headers) { require.NoError(t, h.Set(jws.KeyIDKey, "-1")) }, false},
		{"non canonical", func(h jws.Headers) { require.NoError(t, h.Set(jws.KeyIDKey, "00")) }, false},
		{"DID", func(h jws.Headers) { require.NoError(t, h.Set(jws.KeyIDKey, "did:example:key")) }, false},
		{"missing index", func(h jws.Headers) { require.NoError(t, h.Remove(jws.KeyIDKey)) }, false},
		{"missing attestation", func(h jws.Headers) { require.NoError(t, h.Remove("key_attestation")) }, false},
		{"malformed attestation", func(h jws.Headers) { require.NoError(t, h.Set("key_attestation", "invalid")) }, false},
		{"ambiguous jwk", func(h jws.Headers) {
			p, e := jwk.FromRaw(&holder.PublicKey)
			require.NoError(t, e)
			require.NoError(t, h.Set(jws.JWKKey, p))
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			msg, e := jws.Parse([]byte(raw))
			require.NoError(t, e)
			h := msg.Signatures()[0].ProtectedHeaders()
			tc.edit(h)
			proof, e := jws.Sign(msg.Payload(), jws.WithKey(jwa.ES256, holder, jws.WithProtectedHeaders(h)))
			require.NoError(t, e)
			_, e = validateCredentialProofs(&credentialRequest{Proofs: &credentialProofs{JWT: []string{string(proof)}}}, issuer, "dc+sd-jwt", time.Now())
			if tc.valid {
				require.NoError(t, e)
			} else {
				require.Error(t, e)
			}
		})
	}
	// The selected key must be public even when an attester signs the payload.
	private, e := jwk.FromRaw(holder)
	require.NoError(t, e)
	raw = attestedProof(t, holder, attester, issuer, nonce, func(c map[string]any, _ jws.Headers) { c["attested_keys"] = []any{private} })
	_, e = validateCredentialProofs(&credentialRequest{Proofs: &credentialProofs{JWT: []string{raw}}}, issuer, "dc+sd-jwt", time.Now())
	require.Error(t, e)
}

// Pause only the reservation owner's second transaction. This is a pgx
// observer in the test client, never a hook in the application.
type approvalTrace struct {
	locks   atomic.Int32
	second  chan uint32
	proceed chan struct{}
}

func (a *approvalTrace) TraceQueryStart(ctx context.Context, c *pgx.Conn, d pgx.TraceQueryStartData) context.Context {
	if strings.Contains(d.SQL, "SELECT status,expires_at FROM deferred_credentials") && a.locks.Add(1) == 2 {
		a.second <- c.PgConn().PID()
		select {
		case <-a.proceed:
		case <-ctx.Done():
		case <-time.After(10 * time.Second):
		}
	}
	return ctx
}
func (*approvalTrace) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func TestVCIDeferredOwnerProgress(t *testing.T) {
	f := vciFixture(t)
	ctx := t.Context()
	_, err := f.pool.Exec(ctx, "UPDATE credential_configs SET deferred_issuance=true WHERE id=$1", f.cfg.ID)
	require.NoError(t, err)
	offer, token := f.offer(t)
	nonce, err := f.h.issueCredentialNonce(ctx, f.org.Slug)
	require.NoError(t, err)
	raw := vciTestProof(t, vciTestHolder(t), "https://issuer.example/"+f.org.Slug, nonce, nil)
	initial := f.executeCall(t, issuanceCall{Access: token, Proofs: []string{raw}})
	require.Equal(t, 202, initial.HTTPStatus)
	cfg := f.pool.Config()
	trace := &approvalTrace{second: make(chan uint32, 1), proceed: make(chan struct{})}
	cfg.ConnConfig.Tracer = trace
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	require.NoError(t, err)
	defer pool.Close()
	f.h.repo = repository.NewOID4WRepository(pool)
	result := make(chan int, 1)
	go func() { result <- approveWalletDeferred(t, f, initial.Transaction).Code }()
	var pid uint32
	select {
	case pid = <-trace.second:
	case code := <-result:
		t.Fatalf("before reservation: HTTP %d", code)
	case <-time.After(10 * time.Second):
		t.Fatal("missing second transaction")
	}
	blocker, err := f.pool.Begin(ctx)
	require.NoError(t, err)
	defer blocker.Rollback(ctx)
	var state string
	require.NoError(t, blocker.QueryRow(ctx, `SELECT q.state FROM identity.deferred_credentials d JOIN identity.issuance_requests q ON q.deferred_id=d.id WHERE d.offer_id=$1 AND d.org_id=$2 FOR UPDATE OF d`, offer.ID, f.org.ID).Scan(&state))
	require.Equal(t, "reserved", state)
	close(trace.proceed)
	var blocked bool
	deadline := time.Now().Add(3 * time.Second)
	for !blocked && time.Now().Before(deadline) && len(result) == 0 {
		require.NoError(t, blocker.QueryRow(ctx, "SELECT pg_backend_pid()=ANY(pg_blocking_pids($1))", int(pid)).Scan(&blocked))
		time.Sleep(10 * time.Millisecond)
	}
	require.NoError(t, blocker.Rollback(ctx))
	code := <-result
	var n int
	require.NoError(t, f.pool.QueryRow(ctx, `SELECT q.state,count(s.issued_id) FROM identity.issuance_requests q JOIN identity.issuance_slots s USING(org_id,authority_id,request_id) WHERE q.org_id=$1 GROUP BY q.state`, f.org.ID).Scan(&state, &n))
	t.Logf("reserved before competing lock, waited=%t HTTP=%d final=%s outputs=%d", blocked, code, state, n)
	require.True(t, blocked)
	require.Equal(t, 200, code)
	require.Equal(t, "committed", state)
	require.Equal(t, 1, n)
}

func TestVCIReservedOfferRecheck(t *testing.T) {
	for _, consumed := range []bool{false, true} {
		t.Run(fmt.Sprintf("consumed=%t", consumed), func(t *testing.T) {
			f := vciFixture(t)
			ctx := t.Context()
			offer, raw := f.offer(t)
			hash := hashToken(raw)
			h, tx, err := f.h.beginCredentialIssuance(ctx, offer, hash)
			require.NoError(t, err)
			defer tx.Rollback(ctx)
			digest := sha256.Sum256([]byte("test reservation"))
			hold, err := h.repo.ReserveCapacity(ctx, f.org.ID, offer.ID, f.cfg.ID, hash, "immediate", digest[:], 1, false)
			require.NoError(t, err)
			require.NotNil(t, hold)
			require.NoError(t, tx.Commit(ctx))

			other, blocker, err := f.h.beginCredentialIssuance(ctx, offer, hash)
			require.NoError(t, err)
			defer blocker.Rollback(ctx)
			pid := int32(blocker.Conn().PgConn().PID())
			done := make(chan error, 1)
			go func() {
				_, recheck, err := f.h.beginOfferTransaction(ctx, offer, hash, hold)
				if err == nil {
					err = recheck.Rollback(ctx)
				}
				done <- err
			}()
			require.Eventually(t, func() bool {
				var waiting bool
				return f.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)))`, pid).Scan(&waiting) == nil && waiting
			}, 3*time.Second, 10*time.Millisecond)
			if consumed {
				require.NoError(t, other.repo.MarkOfferUsed(ctx, offer.ID))
			}
			require.NoError(t, blocker.Commit(ctx))
			if consumed {
				require.ErrorIs(t, <-done, pgx.ErrNoRows)
			} else {
				require.NoError(t, <-done)
			}
			var n int
			require.NoError(t, f.pool.QueryRow(ctx, `SELECT count(*) FROM identity.issuance_requests WHERE org_id=$1 AND state='reserved'`, f.org.ID).Scan(&n))
			require.Equal(t, 1, n)
		})
	}
}
