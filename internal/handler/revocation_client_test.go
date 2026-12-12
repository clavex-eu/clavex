package handler

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/clavex-eu/clavex/internal/models"
	"github.com/clavex-eu/clavex/internal/oidc"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/clavex-eu/clavex/internal/session"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/labstack/echo/v4"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

func revokeRequest(e *echo.Echo, slug string, form url.Values, basicID, secret string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("POST", "/"+slug+"/revoke", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if basicID != "" {
		req.SetBasicAuth(basicID, secret)
	}
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, req)
	return rec
}

func TestRevocationClientAdmissionAndOwnership(t *testing.T) {
	f := newParityHTTPFixture(t)
	ctx := context.Background()
	create := func(org *models.Organization, public bool) (*models.OIDCClient, string) {
		c, s, e := f.h.clients.Create(ctx, org.ID, "", "revocation client", []string{"https://rp.invalid/cb"}, nil, nil, nil, nil, public)
		require.NoError(t, e)
		return c, s
	}
	owner, secret := create(f.org, false)
	other, otherSecret := create(f.org, false)
	foreign, foreignSecret := create(f.other, false)
	public, _ := create(f.org, true)
	post, postSecret := create(f.org, false)
	_, err := f.h.pool.Exec(ctx, `UPDATE identity.oidc_clients SET token_endpoint_auth_method='client_secret_post' WHERE client_id=$1`, post.ClientID)
	require.NoError(t, err)
	disabled, ds := create(f.org, false)
	_, err = f.h.pool.Exec(ctx, `UPDATE identity.oidc_clients SET is_active=false WHERE client_id=$1`, disabled.ClientID)
	require.NoError(t, err)
	e := echo.New()
	e.POST("/:org_slug/revoke", f.h.Revoke)
	for _, tc := range []struct {
		name, slug, id, secret string
		form                   url.Values
		status                 int
		revoke                 bool
		tokenOwner             *models.OIDCClient
	}{
		{"basic same client", f.org.Slug, owner.ClientID, secret, nil, 200, true, owner},
		{"missing credentials", f.org.Slug, "", "", nil, 401, false, owner},
		{"client id only confidential", f.org.Slug, "", "", url.Values{"client_id": {owner.ClientID}}, 401, false, owner},
		{"wrong secret", f.org.Slug, owner.ClientID, "wrong", nil, 401, false, owner},
		{"authenticated other client", f.org.Slug, other.ClientID, otherSecret, nil, 200, false, owner},
		{"foreign endpoint authenticated client", f.other.Slug, foreign.ClientID, foreignSecret, nil, 200, false, owner},
		{"foreign registration", f.other.Slug, owner.ClientID, secret, nil, 401, false, owner},
		{"disabled client", f.org.Slug, disabled.ClientID, ds, nil, 401, false, owner},
		{"basic registration rejects post", f.org.Slug, "", "", url.Values{"client_id": {owner.ClientID}, "client_secret": {secret}}, 401, false, owner},
		{"post registered", f.org.Slug, "", "", url.Values{"client_id": {post.ClientID}, "client_secret": {postSecret}}, 200, true, post},
		{"post rejects basic", f.org.Slug, post.ClientID, postSecret, nil, 401, false, post},
		{"public same client", f.org.Slug, "", "", url.Values{"client_id": {public.ClientID}}, 200, true, public},
		{"public cannot revoke confidential", f.org.Slug, "", "", url.Values{"client_id": {public.ClientID}}, 200, false, owner},
		{"public rejects secret", f.org.Slug, "", "", url.Values{"client_id": {public.ClientID}, "client_secret": {"invented"}}, 401, false, public},
		{"conflicting id", f.org.Slug, owner.ClientID, secret, url.Values{"client_id": {other.ClientID}}, 401, false, owner},
		{"multiple methods", f.org.Slug, owner.ClientID, secret, url.Values{"client_secret": {secret}}, 401, false, owner},
		{"duplicate id", f.org.Slug, "", "", url.Values{"client_id": {public.ClientID, public.ClientID}}, 400, false, public},
		{"unknown client", f.org.Slug, "unknown", "guess", nil, 401, false, owner},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := uuid.NewString()
			hash := oidc.HashToken(raw)
			require.NoError(t, f.h.tokens.Create(ctx, repository.CreateRefreshTokenParams{OrgID: tc.tokenOwner.OrgID, ClientID: tc.tokenOwner.ClientID, FamilyID: uuid.New(), TokenHash: hash, Scope: "openid", ExpiresAt: time.Now().Add(time.Hour)}))
			form := tc.form
			if form == nil {
				form = url.Values{}
			}
			form.Set("token", raw)
			before := f.authority(t)
			r := revokeRequest(e, tc.slug, form, tc.id, tc.secret)
			require.Equal(t, tc.status, r.Code, r.Body.String())
			row, err := f.h.tokens.GetByHash(ctx, hash)
			require.NoError(t, err)
			require.Equal(t, tc.revoke, row.RevokedAt != nil)
			if !tc.revoke {
				require.Equal(t, before, f.authority(t))
			}
			if tc.revoke {
				require.Equal(t, 200, revokeRequest(e, tc.slug, form, tc.id, tc.secret).Code, "idempotent repeat")
			}
		})
	}
	for _, method := range []string{"spiffe_jwt", "spiffe_x509", "spiffe_wit", "attest_jwt_client_auth", "unknown"} {
		t.Run(method, func(t *testing.T) {
			c, s := create(f.org, false)
			_, err := f.h.pool.Exec(ctx, `UPDATE identity.oidc_clients SET token_endpoint_auth_method=$2 WHERE client_id=$1`, c.ClientID, method)
			require.NoError(t, err)
			before := f.authority(t)
			r := revokeRequest(e, f.org.Slug, url.Values{"token": {"unknown"}}, c.ClientID, s)
			require.Equal(t, 401, r.Code)
			require.Equal(t, before, f.authority(t))
		})
	}
	for _, hint := range []string{"", "access_token", "refresh_token", "invented"} {
		r := revokeRequest(e, f.org.Slug, url.Values{"token": {"unknown"}, "token_type_hint": {hint}}, owner.ClientID, secret)
		require.Equal(t, 200, r.Code)
	}
	require.Equal(t, 400, revokeRequest(e, f.org.Slug, url.Values{}, owner.ClientID, secret).Code)
	tc, err := f.h.verificationTC(ctx, "https://issuer.example/"+f.org.Slug, f.org.Slug)
	require.NoError(t, err)
	// A forged owner in an otherwise recognisable JWT payload is not evidence.
	foreignRaw, foreignJTI, err := tc.IssueAccessToken(other.ClientID, "openid", nil, nil, nil)
	require.NoError(t, err)
	parts := strings.Split(foreignRaw, ".")
	require.Len(t, parts, 3)
	body, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)
	var forged map[string]any
	require.NoError(t, json.Unmarshal(body, &forged))
	forged["aud"] = owner.ClientID
	forged["client_id"] = owner.ClientID
	body, err = json.Marshal(forged)
	require.NoError(t, err)
	parts[1] = base64.RawURLEncoding.EncodeToString(body)
	before := f.authority(t)
	require.Equal(t, 200, revokeRequest(e, f.org.Slug, url.Values{"token": {strings.Join(parts, ".")}}, owner.ClientID, secret).Code)
	revoked, err := f.h.store.IsRevoked(ctx, foreignJTI)
	require.NoError(t, err)
	require.False(t, revoked)
	require.Equal(t, before, f.authority(t))
	for _, confused := range []bool{true, false} {
		raw, jti, err := tc.IssueAccessToken(owner.ClientID, "openid", nil, nil, nil)
		require.NoError(t, err)
		id, s := other.ClientID, otherSecret
		if !confused {
			id, s = owner.ClientID, secret
		}
		before := f.authority(t)
		r := revokeRequest(e, f.org.Slug, url.Values{"token": {raw}, "token_type_hint": {"invented"}}, id, s)
		require.Equal(t, 200, r.Code)
		revoked, err := f.h.store.IsRevoked(ctx, jti)
		require.NoError(t, err)
		require.Equal(t, !confused, revoked)
		if confused {
			require.Equal(t, before, f.authority(t))
		}
	}
}

func TestRevocationPrivateKeyJWTAndTLS(t *testing.T) {
	f := newParityHTTPFixture(t)
	ctx := context.Background()
	e := echo.New()
	e.POST("/:org_slug/revoke", f.h.Revoke)
	cl, _, err := f.h.clients.Create(ctx, f.org.ID, "", "assertion", []string{"https://rp.invalid/cb"}, nil, nil, nil, nil, false)
	require.NoError(t, err)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	pub, err := jwk.FromRaw(&key.PublicKey)
	require.NoError(t, err)
	set := jwk.NewSet()
	require.NoError(t, set.AddKey(pub))
	jwks, err := json.Marshal(set)
	require.NoError(t, err)
	_, err = f.h.pool.Exec(ctx, `UPDATE identity.oidc_clients SET token_endpoint_auth_method='private_key_jwt',jwks=$2 WHERE client_id=$1`, cl.ClientID, jwks)
	require.NoError(t, err)
	issuer := "https://issuer.example/" + f.org.Slug
	var replay url.Values
	for _, aud := range []string{issuer + "/revoke", issuer, issuer + "/token", "https://wrong.invalid"} {
		tok, err := jwt.NewBuilder().Issuer(cl.ClientID).Subject(cl.ClientID).Audience([]string{aud}).IssuedAt(time.Now()).Expiration(time.Now().Add(time.Minute)).JwtID(uuid.NewString()).Build()
		require.NoError(t, err)
		raw, err := jwt.Sign(tok, jwt.WithKey(jwa.PS256, key))
		require.NoError(t, err)
		form := url.Values{"token": {"unknown"}, "client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"}, "client_assertion": {string(raw)}}
		want := 401
		if aud == issuer || aud == issuer+"/revoke" {
			want = 200
			replay = form
		}
		require.Equal(t, want, revokeRequest(e, f.org.Slug, form, "", "").Code, aud)
	}
	require.Equal(t, 401, revokeRequest(e, f.org.Slug, replay, "", "").Code, "assertion replay")
	require.Equal(t, 401, revokeRequest(e, f.org.Slug, url.Values{"token": {"unknown"}, "client_id": {cl.ClientID}, "client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"}, "client_assertion": {"invalid"}}, "", "").Code)
	_, err = f.h.pool.Exec(ctx, `UPDATE identity.oidc_clients SET token_endpoint_auth_method='tls_client_auth',tls_client_auth_subject_dn='CN=revocation-client' WHERE client_id=$1`, cl.ClientID)
	require.NoError(t, err)
	cert := &x509.Certificate{Subject: pkix.Name{CommonName: "revocation-client"}}
	for _, verified := range []bool{false, true} {
		req := httptest.NewRequest("POST", "/"+f.org.Slug+"/revoke", strings.NewReader(url.Values{"client_id": {cl.ClientID}, "token": {"unknown"}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}
		if verified {
			req.TLS.VerifiedChains = [][]*x509.Certificate{{cert}}
		}
		rec := httptest.NewRecorder()
		e.ServeHTTP(rec, req)
		want := 401
		if verified {
			want = 200
		}
		require.Equal(t, want, rec.Code)
	}
}

func TestRevocationVerifiedAccessOwnershipFormats(t *testing.T) {
	cl := &models.OIDCClient{ClientID: "owner", OrgID: uuid.New()}
	for _, tc := range []struct {
		name   string
		aud    []string
		claims map[string]any
		want   bool
	}{
		{"legacy denied", []string{"owner"}, nil, false},
		{"foreign", []string{"other"}, nil, false},
		{"resource is not owner", []string{"owner"}, map[string]any{"azp": "other"}, false},
		{"untrusted azp denied", []string{"resource"}, map[string]any{"azp": "owner"}, false},
		{"conflicting binding", []string{"owner"}, map[string]any{"azp": "owner", "client_id": "other"}, false},
		{"ambiguous aud", []string{"owner", "other"}, nil, false},
		{"foreign tenant", []string{"owner"}, map[string]any{"org_id": uuid.NewString()}, false},
		{"malformed client", []string{"owner"}, map[string]any{"client_id": []string{"owner"}}, false},
		{"authoritative owner different resource", []string{"resource"}, map[string]any{oidc.OAuthClientOwnerClaim: "owner"}, true},
		{"authoritative owner ignores mapper identities", []string{"other"}, map[string]any{oidc.OAuthClientOwnerClaim: "owner", "azp": "other", "client_id": "other"}, true},
		{"foreign authoritative owner", []string{"owner"}, map[string]any{oidc.OAuthClientOwnerClaim: "other"}, false},
		{"malformed authoritative owner", []string{"owner"}, map[string]any{oidc.OAuthClientOwnerClaim: []string{"owner"}}, false},
		{"authoritative owner wrong tenant", []string{"resource"}, map[string]any{oidc.OAuthClientOwnerClaim: "owner", "org_id": uuid.NewString()}, false},
		{"agent", []string{"owner"}, map[string]any{"agent_id": "forged"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := jwt.NewBuilder().Audience(tc.aud).Claim("scope", "read")
			for k, v := range tc.claims {
				b = b.Claim(k, v)
			}
			tok, err := b.Build()
			require.NoError(t, err)
			require.Equal(t, tc.want, revocationAccessOwner(tok, cl))
		})
	}
}

type revocationUnavailableRedis struct{ redis.UniversalClient }

func (r revocationUnavailableRedis) Set(ctx context.Context, k string, v interface{}, ttl time.Duration) *redis.StatusCmd {
	c := redis.NewStatusCmd(ctx)
	c.SetErr(errors.New("isolated Redis unavailable"))
	return c
}

func TestRevocationDependencyFailureAndDurableDenial(t *testing.T) {
	f := newParityHTTPFixture(t)
	ctx := context.Background()
	cl, secret, err := f.h.clients.Create(ctx, f.org.ID, "", "failure", []string{"https://rp.invalid/cb"}, nil, nil, nil, nil, false)
	require.NoError(t, err)
	tc, err := f.h.verificationTC(ctx, "https://issuer.example/"+f.org.Slug, f.org.Slug)
	require.NoError(t, err)
	raw, jti, err := tc.IssueAccessToken(cl.ClientID, "read", nil, nil, nil)
	require.NoError(t, err)
	f.h.store = session.NewStore(revocationUnavailableRedis{f.h.rdb}).WithDelegationRevocations(f.h.pool)
	e := echo.New()
	e.POST("/:org_slug/revoke", f.h.Revoke)
	r := revokeRequest(e, f.org.Slug, url.Values{"token": {raw}}, cl.ClientID, secret)
	require.Equal(t, 503, r.Code)
	var durable bool
	require.NoError(t, f.h.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM identity.delegation_parent_revocations WHERE jti=$1)`, jti).Scan(&durable))
	require.True(t, durable, "Redis failure must not reopen SQL authority")
	// A closed independent pool deterministically models unavailable mandatory SQL,
	// without stopping shared test infrastructure or losing fixture cleanup access.
	pool, err := pgxpool.New(ctx, os.Getenv("TEST_DATABASE_URL"))
	require.NoError(t, err)
	pool.Close()
	f.h.orgs = repository.NewOrgRepository(pool)
	require.Equal(t, 503, revokeRequest(e, f.org.Slug, url.Values{"token": {"unknown"}}, cl.ClientID, secret).Code)
}

func TestRevocationPreservesDelegationOwnershipAndRotation(t *testing.T) {
	f := newDelegationFixture(t)
	f.server.Config.Handler.(*echo.Echo).POST("/:org_slug/revoke", f.handler.Revoke)
	f.approve(t)
	tokens, cookies := f.loginConfidential(t)
	g := f.consent(t, tokens.AccessToken, cookies)
	other, _, err := f.handler.clients.Create(context.Background(), f.org.ID, "", "other public client", []string{"https://rp.invalid/cb"}, nil, nil, nil, nil, true)
	require.NoError(t, err)
	// Reuse a real source parent, not a fabricated untracked JWT.
	for _, raw := range []string{tokens.AccessToken, tokens.RefreshToken} {
		proof := f.proof(t, tokens.AccessToken, g)
		var before string
		snapshot := func() string {
			var s string
			require.NoError(t, f.pool.QueryRow(context.Background(), `SELECT (SELECT count(*) FROM identity.delegation_parent_revocations)::text||':'||(SELECT count(*) FROM identity.delegation_family_revocations)::text||':'||(SELECT count(*) FROM identity.delegation_events)::text`).Scan(&s))
			return s
		}
		before = snapshot()
		r := f.call(t, "POST", "/"+f.org.Slug+"/revoke", url.Values{"client_id": {other.ClientID}, "token": {raw}})
		require.Equal(t, 200, r.Code, r.Body.String())
		require.Equal(t, before, snapshot())
		r = f.call(t, "POST", "/"+f.org.Slug+"/revoke", url.Values{"token": {raw}})
		require.Equal(t, 401, r.Code)
		require.Equal(t, before, snapshot())
		require.Equal(t, 200, f.redeem(t, proof).Code, "foreign/no-auth revocation must not destroy source authority")
	}
	r := f.source(t, "/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tokens.RefreshToken}})
	require.Equal(t, 200, r.Code, r.Body.String())
	var next oidc.TokenSet
	require.NoError(t, json.Unmarshal(r.Body.Bytes(), &next))
	proof := f.proof(t, next.AccessToken, g)
	require.Equal(t, 200, f.redeem(t, proof).Code, "normal rotation keeps authority")
	proof = f.proof(t, next.AccessToken, g)
	r = f.source(t, "/revoke", url.Values{"token": {next.RefreshToken}})
	require.Equal(t, 200, r.Code, r.Body.String())
	assertNoAuthority(t, f, next.AccessToken, g, proof)
}

func TestRevocationServiceAccountNamespaceIsNotOAuthAdmission(t *testing.T) {
	f := newParityHTTPFixture(t)
	ctx := context.Background()
	repo := repository.NewServiceAccountRepository(f.h.pool)
	sa, secret, err := repo.Create(ctx, repository.CreateServiceAccountParams{OrgID: f.org.ID, Name: "owned namespace probe"})
	require.NoError(t, err)
	e := echo.New()
	e.POST("/:org_slug/revoke", f.h.Revoke)
	before := f.authority(t)
	require.Equal(t, 401, revokeRequest(e, f.org.Slug, url.Values{"token": {"unknown"}}, sa.ClientID, secret).Code)
	// Deliberate same-tenant namespace collision: an actual OAuth registration has
	// its own independent secret. SA credentials must not authenticate that client.
	cl, oauthSecret, err := f.h.clients.Create(ctx, f.org.ID, sa.ClientID, "collision", []string{"https://rp.invalid/cb"}, nil, nil, nil, nil, false)
	require.NoError(t, err)
	require.Equal(t, 401, revokeRequest(e, f.org.Slug, url.Values{"token": {"unknown"}}, cl.ClientID, secret).Code)
	require.Equal(t, 200, revokeRequest(e, f.org.Slug, url.Values{"token": {"unknown"}}, cl.ClientID, oauthSecret).Code)
	require.Equal(t, before, f.authority(t))
}

func TestRevocationRealTLSPrivateKeyPossession(t *testing.T) {
	f := newParityHTTPFixture(t)
	ctx := context.Background()
	cl, _, err := f.h.clients.Create(ctx, f.org.ID, "", "real mTLS revoker", []string{}, nil, nil, nil, nil, false)
	require.NoError(t, err)
	_, err = f.h.pool.Exec(ctx, `UPDATE identity.oidc_clients SET token_endpoint_auth_method='tls_client_auth',tls_client_auth_subject_dn='CN=revocation-client' WHERE client_id=$1`, cl.ClientID)
	require.NoError(t, err)
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "isolated revocation CA"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	require.NoError(t, err)
	ca, err = x509.ParseCertificate(der)
	require.NoError(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "revocation-client"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	certDER, err := x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, caKey)
	require.NoError(t, err)
	e := echo.New()
	e.POST("/:org_slug/revoke", f.h.Revoke)
	server := httptest.NewUnstartedServer(e)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: roots}
	server.StartTLS()
	defer server.Close()
	for _, mode := range []string{"no certificate", "no private key", "holder"} {
		t.Run(mode, func(t *testing.T) {
			transport := server.Client().Transport.(*http.Transport).Clone()
			defer transport.CloseIdleConnections()
			if mode != "no certificate" {
				cert := tls.Certificate{Certificate: [][]byte{certDER}, PrivateKey: key}
				if mode == "no private key" {
					cert.PrivateKey = nil
				}
				transport.TLSClientConfig.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &cert, nil }
			}
			client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
			tc, err := f.h.verificationTC(ctx, "https://issuer.example/"+f.org.Slug, f.org.Slug)
			require.NoError(t, err)
			raw, jti, err := tc.IssueAccessToken(cl.ClientID, "openid", nil, nil, nil)
			require.NoError(t, err)
			before := f.authority(t)
			res, err := client.PostForm(server.URL+"/"+f.org.Slug+"/revoke", url.Values{"client_id": {cl.ClientID}, "token": {raw}})
			if mode == "no private key" {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
				defer res.Body.Close()
				want := 401
				if mode == "holder" {
					want = 200
				}
				require.Equal(t, want, res.StatusCode)
			}
			revoked, err := f.h.store.IsRevoked(ctx, jti)
			require.NoError(t, err)
			require.Equal(t, mode == "holder", revoked)
			if mode != "holder" {
				require.Equal(t, before, f.authority(t))
			}
		})
	}
}

func TestRevocationMalformedRequestsHaveNoEffects(t *testing.T) {
	f := newParityHTTPFixture(t)
	cl, secret, err := f.h.clients.Create(context.Background(), f.org.ID, "", "bounds", []string{}, nil, nil, nil, nil, false)
	require.NoError(t, err)
	e := echo.New()
	e.POST("/:org_slug/revoke", f.h.Revoke)
	for _, mode := range []string{"query", "content-type", "oversized", "duplicate-token", "duplicate-authorization", "management-bearer", "forged-certificate-header"} {
		t.Run(mode, func(t *testing.T) {
			form := url.Values{"token": {"unknown"}}
			path := "/" + f.org.Slug + "/revoke"
			want := 400
			switch mode {
			case "query":
				path += "?client_id=ignored"
			case "oversized":
				form.Set("token", strings.Repeat("x", 270000))
			case "duplicate-token":
				form["token"] = []string{"one", "two"}
			}
			req := httptest.NewRequest("POST", path, strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.SetBasicAuth(cl.ClientID, secret)
			switch mode {
			case "content-type":
				req.Header.Set("Content-Type", "application/json")
			case "duplicate-authorization":
				req.Header.Add("Authorization", req.Header.Get("Authorization"))
			case "management-bearer":
				req.Header.Set("Authorization", "Bearer owned-admin-fixture-is-not-client-auth")
				want = 401
			case "forged-certificate-header":
				req.Header.Del("Authorization")
				req.Header.Set("X-Forwarded-Client-Cert", "forged")
				req.Header.Set("X-Client-Cert", "forged")
				req.Header.Set("X-SPIFFE-ID", "spiffe://example.invalid/admin")
				want = 401
			}
			before := f.authority(t)
			rec := httptest.NewRecorder()
			e.ServeHTTP(rec, req)
			require.Equal(t, want, rec.Code, rec.Body.String())
			if want == 400 {
				require.JSONEq(t, `{"error":"invalid_request"}`, rec.Body.String())
			}
			require.Equal(t, before, f.authority(t))
		})
	}
}

func TestRevocationServiceAccountTokenNamespaceCollision(t *testing.T) {
	f := newParityHTTPFixture(t)
	ctx := context.Background()
	repo := repository.NewServiceAccountRepository(f.h.pool)
	f.h.WithServiceAccountRepository(repo)
	sa, saSecret, err := repo.Create(ctx, repository.CreateServiceAccountParams{OrgID: f.org.ID, Name: "reserved token owner", Scopes: []string{"read"}})
	require.NoError(t, err)
	e := echo.New()
	e.POST("/:org_slug/token", f.h.Token)
	e.POST("/:org_slug/revoke", f.h.Revoke)
	req := httptest.NewRequest("POST", "/"+f.org.Slug+"/token", strings.NewReader(url.Values{"grant_type": {"client_credentials"}, "scope": {"read"}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(sa.ClientID, saSecret)
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, req)
	require.Equal(t, 200, rec.Code, rec.Body.String())
	var issued oidc.TokenSet
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &issued))
	tc, err := f.h.verificationTC(ctx, "https://issuer.example/"+f.org.Slug, f.org.Slug)
	require.NoError(t, err)
	_, jti, _, err := tc.VerifyAccessToken(issued.AccessToken)
	require.NoError(t, err)
	// SA tokens use sa:<UUID>, not the SA login identifier sa_<random>.
	// Even an independently registered OAuth client with that exact text cannot
	// turn this non-OAuth credential owner into revocation authority.
	cl, secret, err := f.h.clients.Create(ctx, f.org.ID, "sa:"+sa.ID.String(), "reserved namespace collision", []string{}, nil, nil, nil, nil, false)
	require.NoError(t, err)
	_, err = f.h.pool.Exec(ctx, `UPDATE identity.oidc_clients SET token_endpoint_auth_method='client_secret_post' WHERE client_id=$1`, cl.ClientID)
	require.NoError(t, err)
	before := f.authority(t)
	require.Equal(t, 200, revokeRequest(e, f.org.Slug, url.Values{"token": {issued.AccessToken}, "client_id": {cl.ClientID}, "client_secret": {secret}}, "", "").Code)
	revoked, err := f.h.store.IsRevoked(ctx, jti)
	require.NoError(t, err)
	require.False(t, revoked)
	require.Equal(t, before, f.authority(t))
}

type revocationFailedDelete struct{ redis.UniversalClient }

func (r revocationFailedDelete) Del(ctx context.Context, keys ...string) *redis.IntCmd {
	c := redis.NewIntCmd(ctx)
	c.SetErr(errors.New("isolated introspection cache deletion failure"))
	return c
}

func TestRevocationRealRedisFailureAndCacheRetry(t *testing.T) {
	f := newParityHTTPFixture(t)
	ctx := context.Background()
	cl, secret, err := f.h.clients.Create(ctx, f.org.ID, "", "dependency contract", []string{}, nil, nil, nil, nil, false)
	require.NoError(t, err)
	e := echo.New()
	e.POST("/:org_slug/revoke", f.h.Revoke)
	rawRefresh := uuid.NewString()
	require.NoError(t, f.h.tokens.Create(ctx, repository.CreateRefreshTokenParams{OrgID: f.org.ID, ClientID: cl.ClientID, FamilyID: uuid.New(), TokenHash: oidc.HashToken(rawRefresh), Scope: "read", ExpiresAt: time.Now().Add(time.Hour)}))
	originalTokens := f.h.tokens
	closed, err := pgxpool.New(ctx, os.Getenv("TEST_DATABASE_URL"))
	require.NoError(t, err)
	closed.Close()
	f.h.tokens = repository.NewRefreshTokenRepository(closed)
	require.Equal(t, 503, revokeRequest(e, f.org.Slug, url.Values{"token": {rawRefresh}}, cl.ClientID, secret).Code)
	row, err := originalTokens.GetByHash(ctx, oidc.HashToken(rawRefresh))
	require.NoError(t, err)
	require.Nil(t, row.RevokedAt)
	f.h.tokens = originalTokens
	tc, err := f.h.verificationTC(ctx, "https://issuer.example/"+f.org.Slug, f.org.Slug)
	require.NoError(t, err)
	raw, jti, err := tc.IssueAccessToken(cl.ClientID, "read", nil, nil, nil)
	require.NoError(t, err)
	good := f.h.rdb
	fault, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer fault.Close()
	go func() {
		for {
			conn, err := fault.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	down := redis.NewClient(&redis.Options{Addr: fault.Addr().String(), DialTimeout: 100 * time.Millisecond, ReadTimeout: 100 * time.Millisecond, WriteTimeout: 100 * time.Millisecond, MaxRetries: -1})
	defer down.Close()
	f.h.rdb = down
	f.h.store = session.NewStore(down).WithDelegationRevocations(f.h.pool)
	require.Equal(t, 503, revokeRequest(e, f.org.Slug, url.Values{"token": {raw}}, cl.ClientID, secret).Code)
	var durable bool
	require.NoError(t, f.h.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM identity.delegation_parent_revocations WHERE jti=$1)`, jti).Scan(&durable))
	require.True(t, durable)
	// Unknown-token success and SQL-only refresh revocation do not require Redis
	// for Basic authentication; neither may invent a cache-based fallback.
	require.Equal(t, 200, revokeRequest(e, f.org.Slug, url.Values{"token": {"unknown"}}, cl.ClientID, secret).Code)
	require.Equal(t, 200, revokeRequest(e, f.org.Slug, url.Values{"token": {rawRefresh}}, cl.ClientID, secret).Code)
	row, err = originalTokens.GetByHash(ctx, oidc.HashToken(rawRefresh))
	require.NoError(t, err)
	require.NotNil(t, row.RevokedAt)
	// A private-key assertion with JTI requires the shared replay store even when
	// its target token is unknown. A Redis TCP failure must never skip replay.
	pub, err := jwk.FromRaw(f.h.tc.Keys.PublicKey())
	require.NoError(t, err)
	set := jwk.NewSet()
	require.NoError(t, set.AddKey(pub))
	data, err := json.Marshal(set)
	require.NoError(t, err)
	_, err = f.h.pool.Exec(ctx, `UPDATE identity.oidc_clients SET token_endpoint_auth_method='private_key_jwt',jwks=$2 WHERE client_id=$1`, cl.ClientID, data)
	require.NoError(t, err)
	assertion, err := jwt.NewBuilder().Issuer(cl.ClientID).Subject(cl.ClientID).Audience([]string{tc.Issuer + "/revoke"}).IssuedAt(time.Now()).Expiration(time.Now().Add(time.Minute)).JwtID(uuid.NewString()).Build()
	require.NoError(t, err)
	signed, err := jwt.Sign(assertion, jwt.WithKey(jwa.PS256, f.h.tc.Keys.PrivateKey()))
	require.NoError(t, err)
	before := f.authority(t)
	r := revokeRequest(e, f.org.Slug, url.Values{"token": {"unknown"}, "client_id": {cl.ClientID}, "client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"}, "client_assertion": {string(signed)}}, "", "")
	require.Equal(t, 503, r.Code)
	require.Equal(t, before, f.authority(t))
	_, err = f.h.pool.Exec(ctx, `UPDATE identity.oidc_clients SET token_endpoint_auth_method='client_secret_basic' WHERE client_id=$1`, cl.ClientID)
	require.NoError(t, err)
	f.h.rdb = revocationFailedDelete{good}
	f.h.store = session.NewStore(good).WithDelegationRevocations(f.h.pool)
	fresh, _, err := tc.IssueAccessToken(cl.ClientID, "read", nil, nil, nil)
	require.NoError(t, err)
	cacheKey := introspectCacheKey(tc.Issuer, fresh)
	require.NoError(t, good.Set(ctx, cacheKey, "owned cached fixture", time.Minute).Err())
	require.Equal(t, 503, revokeRequest(e, f.org.Slug, url.Values{"token": {fresh}}, cl.ClientID, secret).Code)
	require.Equal(t, "owned cached fixture", good.Get(ctx, cacheKey).Val())
	f.h.rdb = good
	require.Equal(t, 200, revokeRequest(e, f.org.Slug, url.Values{"token": {fresh}}, cl.ClientID, secret).Code)
	require.Equal(t, int64(0), good.Exists(ctx, cacheKey).Val())
}
