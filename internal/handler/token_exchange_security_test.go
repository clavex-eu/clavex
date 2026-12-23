package handler

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/clavex-eu/clavex/internal/config"
	"github.com/clavex-eu/clavex/internal/models"
	"github.com/clavex-eu/clavex/internal/oidc"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/clavex-eu/clavex/internal/session"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jws"
	"github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

type exchangeFixture struct {
	vciIssuanceFixture
	handler *OIDCHandler
	client  *models.OIDCClient
	user    *models.User
}

func newExchangeFixture(t *testing.T) exchangeFixture {
	t.Helper()
	f := vciFixture(t)
	cfg := &config.Config{}
	cfg.Auth.IssuerBase = "https://issuer.example"
	cfg.Auth.AccessTokenTTL = 300
	cfg.Auth.RefreshTokenTTL = 3600
	h := NewOIDCHandler(cfg, f.pool, f.h.rdb, f.h.keys)
	cl, _, err := h.clients.Create(context.Background(), f.org.ID, "exchange-"+uuid.NewString(), "exchange", []string{}, nil, []string{tokenExchangeGrantType}, nil, nil, true)
	require.NoError(t, err)
	_, err = f.pool.Exec(context.Background(), `UPDATE oidc_clients SET scopes=ARRAY['read','write'],allowed_audiences=ARRAY['api-resource'],access_token_ttl=80 WHERE client_id=$1`, cl.ClientID)
	require.NoError(t, err)
	user, err := h.users.Create(context.Background(), f.org.ID, uuid.NewString()+"@example.test", nil, nil)
	require.NoError(t, err)
	return exchangeFixture{f, h, cl, user}
}
func (f exchangeFixture) issue(t *testing.T, mutate func(*oidc.UserClaims)) string {
	t.Helper()
	uc := oidc.UserClaims{UserID: f.user.ID.String(), OrgID: f.org.ID.String(), Email: f.user.Email, Roles: []string{"reader"}, Groups: []string{"engineering"}, ExtraClaims: map[string]any{}}
	if mutate != nil {
		mutate(&uc)
	}
	tc := f.handler.newTC("https://issuer.example/" + f.org.Slug)
	require.NoError(t, f.handler.applyOrgOverrides(context.Background(), tc, f.org, nil))
	tc.AccessTokenTTL = 60 * time.Second
	token, _, err := tc.IssueAccessToken(f.client.ClientID, "read write", &uc, nil, nil)
	require.NoError(t, err)
	if mutate != nil {
		token = signAdversarialAccessClaims(t, tc, token, uc.ExtraClaims)
	}
	return token
}
func (f exchangeFixture) form(token string) url.Values {
	return url.Values{"grant_type": {tokenExchangeGrantType}, "client_id": {f.client.ClientID}, "subject_token_type": {oidc.ExchangeAccessTokenType}, "subject_token": {token}, "scope": {"read"}}
}
func (f exchangeFixture) request(form url.Values) *httptest.ResponseRecorder {
	return m2mHTTP(f.handler, f.org.Slug, form, "", "", nil)
}
func exchangeOutput(t *testing.T, rec *httptest.ResponseRecorder) oidc.TokenExchangeResponse {
	t.Helper()
	require.Equal(t, 200, rec.Code, rec.Body.String())
	var out oidc.TokenExchangeResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
	require.NotEmpty(t, out.AccessToken)
	require.Equal(t, "Bearer", out.TokenType)
	require.Equal(t, oidc.ExchangeAccessTokenType, out.IssuedTokenType)
	return out
}
func TestTokenExchangeSameOrgAndRevocation(t *testing.T) {
	f := newExchangeFixture(t)
	ctx := context.Background()
	cache := oidc.NewOrgSignerCacheFromKEK(f.pool, [32]byte{77}, f.handler.tc.Keys)
	_, err := cache.GenerateForOrg(ctx, f.org.ID)
	require.NoError(t, err)
	f.handler.WithOrgSigners(cache)
	raw := f.issue(t, nil)
	form := f.form(raw)
	form.Set("audience", "api-resource")
	out := exchangeOutput(t, f.request(form))
	require.Equal(t, "read", out.Scope)
	require.LessOrEqual(t, out.ExpiresIn, 60)
	tc, err := f.handler.verificationTC(ctx, "https://issuer.example/"+f.org.Slug, f.org.Slug)
	require.NoError(t, err)
	tok, _, _, err := tc.VerifyAccessToken(out.AccessToken)
	require.NoError(t, err)
	require.Equal(t, []string{"api-resource"}, tok.Audience())
	require.Equal(t, f.user.ID.String(), tok.Subject())
	azp, _ := tok.Get("azp")
	require.Equal(t, f.client.ClientID, azp)
	roles, _ := tok.Get("realm_access")
	require.Equal(t, map[string]interface{}{"roles": []interface{}{"reader"}}, roles)
	// Exchanging a source token is not consumption: re-use remains valid until revocation.
	exchangeOutput(t, f.request(form))
	_, jti, _, err := tc.VerifyAccessToken(raw)
	require.NoError(t, err)
	require.NoError(t, f.handler.store.RevokeToken(ctx, jti, time.Minute))
	assertM2MRejected(t, f.request(form))
	// Parent revocation does not automatically revoke previously derived tokens.
	_, _, _, err = tc.VerifyAccessToken(out.AccessToken)
	require.NoError(t, err)
	var metadata map[string]any
	require.NoError(t, f.pool.QueryRow(ctx, `SELECT metadata FROM audit.audit_logs WHERE org_id=$1 AND action='oauth.token_exchange' AND status='success' ORDER BY created_at DESC LIMIT 1`, f.org.ID).Scan(&metadata))
	require.Equal(t, "allow", metadata["decision"])
	require.Equal(t, f.org.ID.String(), metadata["source_tenant"])
	require.Equal(t, f.user.ID.String(), metadata["source_subject"])
	require.NotEmpty(t, metadata["request_id"])
	b, err := json.Marshal(metadata)
	require.NoError(t, err)
	require.NotContains(t, string(b), raw)
}

func TestTokenExchangeSubjectSecurityNegatives(t *testing.T) {
	f := newExchangeFixture(t)
	foreign, err := f.handler.orgs.Create(context.Background(), "foreign", "x-"+uuid.NewString(), nil)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, err := f.pool.Exec(context.Background(), `DELETE FROM organizations WHERE id=$1`, foreign.ID)
		require.NoError(t, err)
	})
	outsider, _, err := f.handler.clients.Create(context.Background(), foreign.ID, "foreign-"+uuid.NewString(), "foreign", []string{}, nil, []string{tokenExchangeGrantType}, nil, nil, true)
	require.NoError(t, err)
	tests := []struct {
		name   string
		mutate func(*oidc.UserClaims)
		form   func(url.Values)
	}{
		{name: "wrong audience", mutate: func(uc *oidc.UserClaims) { uc.ExtraClaims["aud"] = []string{"another-client"} }},
		{name: "wrong azp", mutate: func(uc *oidc.UserClaims) { uc.ExtraClaims["azp"] = "another-client" }},
		{name: "ambiguous multiple audiences", mutate: func(uc *oidc.UserClaims) { uc.ExtraClaims["aud"] = []string{f.client.ClientID, "another"} }},
		{name: "wrong issuer", mutate: func(uc *oidc.UserClaims) { uc.ExtraClaims["iss"] = "https://external.invalid" }},
		{name: "wrong tenant claim", mutate: func(uc *oidc.UserClaims) { uc.OrgID = foreign.ID.String() }},
		{name: "subject belongs to another tenant", mutate: func(uc *oidc.UserClaims) { uc.ExtraClaims["org_id"] = f.org.ID.String() }, form: func(form url.Values) {}},
		{name: "expired", mutate: func(uc *oidc.UserClaims) { uc.ExtraClaims["exp"] = time.Now().Add(-time.Second) }},
		{name: "not yet valid", mutate: func(uc *oidc.UserClaims) { uc.ExtraClaims["nbf"] = time.Now().Add(time.Minute) }},
		{name: "missing expiry", mutate: func(uc *oidc.UserClaims) { uc.ExtraClaims["exp"] = time.Time{} }},
		{name: "missing jti", mutate: func(uc *oidc.UserClaims) { uc.ExtraClaims["jti"] = "" }},
		{name: "unknown user", mutate: func(uc *oidc.UserClaims) { uc.UserID = uuid.NewString() }},
		{name: "missing sub", mutate: func(uc *oidc.UserClaims) { uc.UserID = "" }},
		{name: "client credentials UUID cannot become user", mutate: func(uc *oidc.UserClaims) { uc.ExtraClaims["client_id"] = f.user.ID.String() }},
		{name: "service account", mutate: func(uc *oidc.UserClaims) { uc.UserID = "sa:" + uuid.NewString() }},
		{name: "A2a namespaced subject", mutate: func(uc *oidc.UserClaims) { uc.UserID = "external:abcdef" }},
		{name: "agent token", mutate: func(uc *oidc.UserClaims) { uc.ExtraClaims["token_type"] = "agent" }},
		{name: "actor source", mutate: func(uc *oidc.UserClaims) { uc.ExtraClaims["act"] = map[string]any{"sub": "actor"} }},
		{name: "cnf DPoP", mutate: func(uc *oidc.UserClaims) { uc.ExtraClaims["cnf"] = map[string]any{"jkt": "key"} }},
		{name: "cnf mTLS", mutate: func(uc *oidc.UserClaims) { uc.ExtraClaims["cnf"] = map[string]any{"x5t#S256": "cert"} }},
		{name: "scope escalation", form: func(form url.Values) { form.Set("scope", "read admin") }},
		{name: "audience escalation", form: func(form url.Values) { form.Set("audience", "arbitrary") }},
		{name: "resource escalation", form: func(form url.Values) { form.Set("resource", "https://arbitrary") }},
		{name: "actor request", form: func(form url.Values) {
			form.Set("actor_token", "opaque")
			form.Set("actor_token_type", oidc.ExchangeAccessTokenType)
		}},
		{name: "actor type alone", form: func(form url.Values) { form.Set("actor_token_type", oidc.ExchangeAccessTokenType) }},
		{name: "requested refresh output", form: func(form url.Values) {
			form.Set("requested_token_type", "urn:ietf:params:oauth:token-type:refresh_token")
		}},
		{name: "JWT external type", form: func(form url.Values) { form.Set("subject_token_type", "urn:ietf:params:oauth:token-type:jwt") }},
		{name: "missing subject type", form: func(form url.Values) { form.Del("subject_token_type") }},
		{name: "foreign client", form: func(form url.Values) { form.Set("client_id", outsider.ClientID) }},
		{name: "multiple audience values", form: func(form url.Values) { form["audience"] = []string{"api-resource", "another"} }},
		{name: "invalid signature", form: func(form url.Values) {
			raw := []byte(form.Get("subject_token"))
			p := len(raw) - 20
			if raw[p] == 'A' {
				raw[p] = 'B'
			} else {
				raw[p] = 'A'
			}
			form.Set("subject_token", string(raw))
		}},
	}
	otherUser, err := f.handler.users.Create(context.Background(), foreign.ID, uuid.NewString()+"@example.test", nil, nil)
	require.NoError(t, err)
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			mutate := test.mutate
			if test.name == "subject belongs to another tenant" {
				mutate = func(uc *oidc.UserClaims) { uc.UserID = otherUser.ID.String() }
			}
			form := f.form(f.issue(t, mutate))
			if test.form != nil {
				test.form(form)
			}
			assertM2MRejected(t, f.request(form))
		})
	}
	idToken, err := f.handler.tc.IssueIDToken(f.client.ClientID, "nonce", oidc.UserClaimsFromModel(f.user))
	require.NoError(t, err)
	assertM2MRejected(t, f.request(f.form(idToken)))
	_, err = f.pool.Exec(context.Background(), `UPDATE users SET is_active=false WHERE id=$1`, f.user.ID)
	require.NoError(t, err)
	assertM2MRejected(t, f.request(f.form(f.issue(t, nil))))
	_, err = f.pool.Exec(context.Background(), `UPDATE users SET is_active=true WHERE id=$1`, f.user.ID)
	require.NoError(t, err)
	// Unknown/unregistered and inactive destination clients must not issue tokens.
	_, err = f.pool.Exec(context.Background(), `UPDATE oidc_clients SET grant_types=ARRAY['authorization_code'] WHERE client_id=$1`, f.client.ClientID)
	require.NoError(t, err)
	assertM2MRejected(t, f.request(f.form(f.issue(t, nil))))
	_, err = f.pool.Exec(context.Background(), `UPDATE oidc_clients SET grant_types=$2,is_active=false WHERE client_id=$1`, f.client.ClientID, []string{tokenExchangeGrantType})
	require.NoError(t, err)
	assertM2MRejected(t, f.request(f.form(f.issue(t, nil))))
}

func TestTokenExchangeRefreshInputsRejectedWithoutMutation(t *testing.T) {
	f := newExchangeFixture(t)
	ctx := context.Background()
	for _, name := range []string{"valid", "foreign client", "foreign tenant", "expired", "revoked", "already rotated", "DPoP bound", "mTLS bound"} {
		t.Run(name, func(t *testing.T) {
			raw := uuid.NewString()
			orgID := f.org.ID
			clientID := f.client.ClientID
			expiry := time.Now().Add(time.Hour)
			if name == "foreign client" {
				clientID = "other-client"
			}
			if name == "foreign tenant" {
				orgID = uuid.New()
			}
			// Use a real existing foreign tenant for the FK; token ownership stays independent of caller.
			if name == "foreign tenant" {
				other, err := f.handler.orgs.Create(ctx, "refresh-other", "rt-"+uuid.NewString(), nil)
				require.NoError(t, err)
				orgID = other.ID
			}

			params := repository.CreateRefreshTokenParams{OrgID: orgID, ClientID: clientID, UserID: &f.user.ID, FamilyID: uuid.New(), TokenHash: exchangeRefreshHash(raw), Scope: "read", ExpiresAt: expiry}
			if name == "DPoP bound" {
				params.DpopJKT = "source-key"
			}
			if name == "mTLS bound" {
				params.MTLSX5TS256 = "source-cert"
			}
			// Refresh schema requires a registered client. Create a real other client where needed.
			if name == "foreign client" || name == "foreign tenant" {
				client, _, err := f.handler.clients.Create(ctx, orgID, "refresh-other-"+uuid.NewString(), "other", []string{}, nil, nil, nil, nil, true)
				require.NoError(t, err)
				params.ClientID = client.ClientID
			}
			if name == "foreign tenant" {
				foreign, err := f.handler.users.Create(ctx, orgID, uuid.NewString()+"@example.test", nil, nil)
				require.NoError(t, err)
				params.UserID = &foreign.ID
			}
			params.Pending = uuid.NewString()
			require.NoError(t, repository.StartHuman(ctx, f.pool, orgID, params.ClientID, params.Pending, time.Minute))
			require.NoError(t, f.handler.tokens.Create(ctx, params))
			// A newly established human lineage must have positive lifetime.
			// Age only the synthetic refresh record, after successful issuance.
			if name == "expired" {
				tag, err := f.pool.Exec(ctx, "UPDATE sessions.refresh_tokens SET expires_at=clock_timestamp()-interval '1 minute' WHERE token_hash=$1 AND org_id=$2 AND family_id=$3", params.TokenHash, orgID, params.FamilyID)
				require.NoError(t, err)
				require.EqualValues(t, 1, tag.RowsAffected())
			}
			row, err := f.handler.tokens.GetByHash(ctx, params.TokenHash)
			require.NoError(t, err)
			if name == "revoked" || name == "already rotated" {
				require.NoError(t, f.handler.tokens.RevokeByID(ctx, row.ID))
			}
			if name == "already rotated" {
				successor := params
				successor.Pending = ""
				successor.TokenHash = exchangeRefreshHash(uuid.NewString())
				successor.ReplacesID = &row.ID
				require.NoError(t, f.handler.tokens.Create(ctx, successor))
			}

			before, err := f.handler.tokens.GetByHash(ctx, params.TokenHash)
			require.NoError(t, err)
			form := f.form(raw)
			form.Set("subject_token_type", "urn:ietf:params:oauth:token-type:refresh_token")
			assertM2MRejected(t, f.request(form))
			after, err := f.handler.tokens.GetByHash(ctx, params.TokenHash)
			require.NoError(t, err)
			require.Equal(t, before, after, "RFC 8693 rejection must not rotate or revoke refresh state")
		})
	}
}

func TestTokenExchangeDependencyFailureClosed(t *testing.T) {
	f := newExchangeFixture(t)
	form := f.form(f.issue(t, nil))
	original := f.handler.store
	for _, store := range []*session.Store{nil, session.NewStore(nil)} {
		f.handler.store = store
		rec := f.request(form)
		assertM2MRejected(t, rec)
		require.Equal(t, 503, rec.Code)
	}
	offline := redis.NewClient(&redis.Options{Addr: "127.0.0.1:1"})
	require.NoError(t, offline.Close())
	f.handler.store = session.NewStore(offline)
	rec := f.request(form)
	assertM2MRejected(t, rec)
	require.Equal(t, 503, rec.Code)
	f.handler.store = original
	closed, err := pgxpool.New(context.Background(), "postgres://unused:unused@127.0.0.1:1/unused")
	require.NoError(t, err)
	closed.Close()
	userRepo := f.handler.users
	f.handler.users = repository.NewUserRepository(closed)
	rec = f.request(form)
	assertM2MRejected(t, rec)
	require.Equal(t, 503, rec.Code)
	f.handler.users = userRepo
	clientRepo := f.handler.clients
	f.handler.clients = repository.NewClientRepository(closed)
	assertM2MRejected(t, f.request(form))
	f.handler.clients = clientRepo
	f.handler.SetTenantKeys(oidc.NewTenantKeyResolver(closed, f.handler.tc.Keys, nil))
	rec = f.request(form)
	assertM2MRejected(t, rec)
	require.Equal(t, 503, rec.Code)
}

func TestTokenExchangeCrossOrgTrustAndIdentity(t *testing.T) {
	f := newExchangeFixture(t)
	ctx := context.Background()
	source, err := f.handler.orgs.Create(ctx, "Source", "source-"+uuid.NewString(), nil)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, err := f.pool.Exec(ctx, `DELETE FROM organizations WHERE id=$1`, source.ID)
		require.NoError(t, err)
	})
	user, err := f.handler.users.Create(ctx, source.ID, uuid.NewString()+"@example.test", nil, nil)
	require.NoError(t, err)
	cache := oidc.NewOrgSignerCacheFromKEK(f.pool, [32]byte{78}, f.handler.tc.Keys)
	_, err = cache.GenerateForOrg(ctx, source.ID)
	require.NoError(t, err)
	_, err = cache.GenerateForOrg(ctx, f.org.ID)
	require.NoError(t, err)
	f.handler.WithOrgSigners(cache)
	// OAuth admission belongs to the source issuer; the directional trust admits
	// f.client in the destination. Resource audience is deliberately distinct
	// from the signed registration owner (the REL-04 ownership contract).
	sourceClient, _, err := f.handler.clients.Create(ctx, source.ID, "source-"+uuid.NewString(), "source resource issuer", []string{}, nil, []string{"authorization_code"}, nil, nil, true)
	require.NoError(t, err)
	_, err = f.pool.Exec(ctx, `UPDATE oidc_clients SET scopes=ARRAY['read','write'],allowed_audiences=$2 WHERE client_id=$1`, sourceClient.ClientID, []string{f.client.ClientID})
	require.NoError(t, err)
	sourceClient, err = f.handler.clients.GetForOrg(ctx, sourceClient.ClientID, source.ID)
	require.NoError(t, err)
	require.Equal(t, []string{f.client.ClientID}, sourceClient.AllowedAudiences)
	issue := func(mutate func(*oidc.UserClaims)) string {
		uc := oidc.UserClaims{UserID: user.ID.String(), OrgID: source.ID.String(), Roles: []string{"source-admin"}, Groups: []string{"source-privileged"}, ExtraClaims: map[string]any{}}
		if mutate != nil {
			mutate(&uc)
		}
		tc := f.handler.newTC("https://issuer.example/" + source.Slug)
		require.NoError(t, f.handler.applyOrgOverrides(ctx, tc, source, nil))
		tc.AccessTokenTTL = 90 * time.Second
		raw, _, err := tc.IssueAccessTokenForClient(sourceClient.ClientID, sourceClient.AllowedAudiences[0], "read write", &uc, nil, nil)
		require.NoError(t, err)
		verified, _, _, err := tc.VerifyClientOwnedAccessToken(raw)
		require.NoError(t, err)
		owner, _ := verified.Get(oidc.OAuthClientOwnerClaim)
		registration, _ := verified.Get(oidc.OAuthClientRegistrationClaim)
		require.Equal(t, sourceClient.ClientID, owner)
		require.Equal(t, sourceClient.CreatedAt.UTC().Format(time.RFC3339Nano), registration)
		require.Equal(t, user.ID.String(), verified.Subject())
		require.Equal(t, "https://issuer.example/"+source.Slug, verified.Issuer())
		return raw
	}
	form := f.form(issue(nil))
	form.Set("resource", "urn:clavex:org:"+source.Slug)
	assertM2MRejected(t, f.request(form))
	maxTTL := 12
	trust, err := f.handler.crossOrgTrusts.Create(ctx, source.ID, f.org.ID, []string{"read"}, []string{f.client.ClientID}, &maxTTL, false, "test")
	require.NoError(t, err)
	out := exchangeOutput(t, f.request(form))
	require.Equal(t, 12, out.ExpiresIn)
	tc, err := f.handler.verificationTC(ctx, "https://issuer.example/"+f.org.Slug, f.org.Slug)
	require.NoError(t, err)
	token, _, _, err := tc.VerifyAccessToken(out.AccessToken)
	require.NoError(t, err)
	require.Equal(t, "https://issuer.example/"+f.org.Slug, token.Issuer())
	require.NotEqual(t, user.ID.String(), token.Subject())
	require.Contains(t, token.Subject(), "external:")
	org, _ := token.Get("org_id")
	require.Equal(t, f.org.ID.String(), org)
	realm, _ := token.Get("realm_access")
	require.Equal(t, map[string]interface{}{"roles": []interface{}{}}, realm)
	groups, _ := token.Get("groups")
	require.Empty(t, groups)
	sourceTC, err := f.handler.verificationTC(ctx, "https://issuer.example/"+source.Slug, source.Slug)
	require.NoError(t, err)
	_, _, _, err = sourceTC.VerifyAccessToken(out.AccessToken)
	require.Error(t, err, "destination token must not verify as a source token")
	// Omitting scope must still apply trust restrictions, not return all source scopes.
	omitted := f.form(issue(nil))
	omitted.Set("resource", "urn:clavex:org:"+source.Slug)
	omitted.Del("scope")
	require.Equal(t, "read", exchangeOutput(t, f.request(omitted)).Scope)
	for _, change := range []string{"inactive trust", "wrong allowed client", "unrestricted client list", "scope outside trust", "source audience belongs to another client", "MFA missing", "source inactive", "trust repository unavailable"} {
		t.Run(change, func(t *testing.T) {
			_, err = f.pool.Exec(ctx, `UPDATE cross_org_trusts SET is_active=true,allowed_client_ids=$2,require_mfa=false WHERE id=$1`, trust.ID, []string{f.client.ClientID})
			require.NoError(t, err)
			_, err = f.pool.Exec(ctx, `UPDATE organizations SET is_active=true WHERE id=$1`, source.ID)
			require.NoError(t, err)
			request := f.form(issue(nil))
			request.Set("resource", "urn:clavex:org:"+source.Slug)
			switch change {
			case "inactive trust":
				_, err = f.pool.Exec(ctx, `UPDATE cross_org_trusts SET is_active=false WHERE id=$1`, trust.ID)
			case "wrong allowed client":
				_, err = f.pool.Exec(ctx, `UPDATE cross_org_trusts SET allowed_client_ids=ARRAY['other'] WHERE id=$1`, trust.ID)
			case "unrestricted client list":
				_, err = f.pool.Exec(ctx, `UPDATE cross_org_trusts SET allowed_client_ids=NULL WHERE id=$1`, trust.ID)
			case "scope outside trust":
				request.Set("scope", "read write")
			case "source audience belongs to another client":
				request.Set("subject_token", issue(func(uc *oidc.UserClaims) { uc.ExtraClaims["aud"] = []string{"source-client"} }))
			case "MFA missing":
				_, err = f.pool.Exec(ctx, `UPDATE cross_org_trusts SET require_mfa=true WHERE id=$1`, trust.ID)
			case "source inactive":
				_, err = f.pool.Exec(ctx, `UPDATE organizations SET is_active=false WHERE id=$1`, source.ID)
			case "trust repository unavailable":
				closed, closeErr := pgxpool.New(ctx, "postgres://unused:unused@127.0.0.1:1/unused")
				require.NoError(t, closeErr)
				closed.Close()
				repo := f.handler.crossOrgTrusts
				f.handler.crossOrgTrusts = repository.NewCrossOrgTrustRepository(closed)
				defer func() { f.handler.crossOrgTrusts = repo }()
			}
			require.NoError(t, err)
			assertM2MRejected(t, f.request(request))
		})
	}
	_, err = f.pool.Exec(ctx, `UPDATE cross_org_trusts SET is_active=true,allowed_client_ids=$2,require_mfa=true WHERE id=$1`, trust.ID, []string{f.client.ClientID})
	require.NoError(t, err)
	verifiedMFA := f.form(issue(func(uc *oidc.UserClaims) { uc.ExtraClaims["amr"] = []string{"otp"} }))
	verifiedMFA.Set("resource", "urn:clavex:org:"+source.Slug)
	exchangeOutput(t, f.request(verifiedMFA))
	// Corrupt only destination signer storage, then instantiate an uncached resolver:
	// the source still verifies, but destination failure must not fall back globally.
	_, err = f.pool.Exec(ctx, `UPDATE signing_keys SET key_enc='\x01' WHERE org_id=$1 AND status='active'`, f.org.ID)
	require.NoError(t, err)
	f.handler.WithOrgSigners(oidc.NewOrgSignerCacheFromKEK(f.pool, [32]byte{78}, f.handler.tc.Keys))
	rec := f.request(verifiedMFA)
	assertM2MRejected(t, rec)
	require.Equal(t, 503, rec.Code)
}

func TestTokenExchangeMachineAndA2aSourcesStayDisabled(t *testing.T) {
	f := newExchangeFixture(t)
	tc := f.handler.newTC("https://issuer.example/" + f.org.Slug)
	m2m, err := oidc.ExchangeClientCredentials(context.Background(), f.client.ClientID, "read", tc, nil, nil)
	require.NoError(t, err)
	assertM2MRejected(t, f.request(f.form(m2m.AccessToken)))
	account, _, err := repository.NewServiceAccountRepository(f.pool).Create(context.Background(), repository.CreateServiceAccountParams{OrgID: f.org.ID, Name: "exchange source", Scopes: []string{"read"}})
	require.NoError(t, err)
	sa, err := oidc.ExchangeClientCredentials(context.Background(), "sa:"+account.ID.String(), "read", tc, nil, nil)
	require.NoError(t, err)
	assertM2MRejected(t, f.request(f.form(sa.AccessToken)))
	workload := newBearerFixture(t)
	_, err = workload.pool.Exec(context.Background(), `UPDATE oidc_clients SET grant_types=$2 WHERE client_id=$1`, workload.client.ClientID, []string{jwtBearerGrantType, tokenExchangeGrantType})
	require.NoError(t, err)
	rec := m2mHTTP(workload.handler, workload.org.Slug, workload.form(workload.assertion(t, nil)), "", "", nil)
	require.Equal(t, 200, rec.Code, rec.Body.String())
	var tokens oidc.TokenSet
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &tokens))
	form := url.Values{"grant_type": {tokenExchangeGrantType}, "client_id": {workload.client.ClientID}, "subject_token_type": {oidc.ExchangeAccessTokenType}, "subject_token": {tokens.AccessToken}, "scope": {"read"}}
	assertM2MRejected(t, m2mHTTP(workload.handler, workload.org.Slug, form, "", "", nil))
}

func TestTokenExchangeTTLAndAuthentication(t *testing.T) {
	f := newExchangeFixture(t)
	ctx := context.Background()
	token := f.issue(t, nil)
	_, err := f.pool.Exec(ctx, `UPDATE organizations SET access_token_ttl=5 WHERE id=$1`, f.org.ID)
	require.NoError(t, err)
	require.Equal(t, 5, exchangeOutput(t, f.request(f.form(token))).ExpiresIn)
	client, secret, err := f.handler.clients.Create(ctx, f.org.ID, "conf-exchange-"+uuid.NewString(), "confidential", []string{}, nil, []string{tokenExchangeGrantType}, nil, nil, false)
	require.NoError(t, err)
	_, err = f.pool.Exec(ctx, `UPDATE oidc_clients SET scopes=ARRAY['read'] WHERE client_id=$1`, client.ClientID)
	require.NoError(t, err)
	f.client = client
	form := f.form(f.issue(t, nil))
	assertM2MRejected(t, f.request(form))
	assertM2MRejected(t, m2mHTTP(f.handler, f.org.Slug, form, client.ClientID, "wrong", nil))
	exchangeOutput(t, m2mHTTP(f.handler, f.org.Slug, form, client.ClientID, secret, nil))
	near := f.form(f.issue(t, func(uc *oidc.UserClaims) {
		uc.ExtraClaims["exp"] = time.Now().Add(500 * time.Millisecond).Truncate(time.Second)
	}))
	assertM2MRejected(t, m2mHTTP(f.handler, f.org.Slug, near, client.ClientID, secret, nil))
}

func exchangeRefreshHash(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// Test-only issuer-key fixture: negative verification cases must remain malformed
// after production issuance starts protecting reserved mapper claims.
func signAdversarialAccessClaims(t *testing.T, tc *oidc.TokenConfig, raw string, claims map[string]any) string {
	t.Helper()
	tok, err := jwt.Parse([]byte(raw), jwt.WithVerify(false), jwt.WithValidate(false))
	require.NoError(t, err)
	for name, value := range claims {
		require.NoError(t, tok.Set(name, value))
	}
	headers := jws.NewHeaders()
	require.NoError(t, headers.Set(jws.KeyIDKey, tc.Keys.KID()))
	signed, err := jwt.Sign(tok, jwt.WithKey(jwa.PS256, tc.Keys.CryptoSigner(), jws.WithProtectedHeaders(headers)))
	require.NoError(t, err)
	return string(signed)
}
