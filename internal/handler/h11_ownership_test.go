package handler

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/clavex-eu/clavex/internal/oidc"
	"github.com/google/uuid"
	"github.com/labstack/echo/v4"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/stretchr/testify/require"
)

func TestH11PublicClientlessJWTBearerDoesNotInventOwner(t *testing.T) {
	f := newH1HTTPFixture(t)
	ctx := context.Background()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	pub, err := jwk.FromRaw(&key.PublicKey)
	require.NoError(t, err)
	keys := jwk.NewSet()
	require.NoError(t, keys.AddKey(pub))
	b, err := json.Marshal(keys)
	require.NoError(t, err)
	rawKeys := json.RawMessage(b)
	issuer := "https://external.example/" + uuid.NewString()
	_, err = f.h.jwtBearerIssuers.Create(ctx, f.org.ID, issuer, &rawKeys, nil, nil, []string{"read"}, "h11 fixture")
	require.NoError(t, err)
	e := echo.New()
	e.POST("/:org_slug/token", f.h.Token)
	tc, err := f.h.verificationTC(ctx, "https://issuer.example/"+f.org.Slug, f.org.Slug)
	require.NoError(t, err)
	for _, resource := range []string{"", "unverified-client-looking-resource"} {
		assertion, err := jwt.NewBuilder().Issuer(issuer).Subject("external-user").Audience([]string{tc.Issuer + "/token"}).IssuedAt(time.Now()).Expiration(time.Now().Add(time.Minute)).JwtID(uuid.NewString()).Build()
		require.NoError(t, err)
		signed, err := jwt.Sign(assertion, jwt.WithKey(jwa.PS256, key))
		require.NoError(t, err)
		rec := h1Request(e, "POST", "/"+f.org.Slug+"/token", url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"}, "assertion": {string(signed)}, "scope": {"read"}, "client_id": {resource}}, "")
		if resource != "" {
			require.Equal(t, 400, rec.Code, rec.Body.String())
			require.Contains(t, rec.Body.String(), "invalid_client")
			continue
		}
		require.Equal(t, 200, rec.Code, rec.Body.String())
		var out oidc.TokenSet
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
		tok, _, _, err := tc.VerifyAccessToken(out.AccessToken)
		require.NoError(t, err)
		_, present := tok.Get(oidc.OAuthClientOwnerClaim)
		require.False(t, present)
		require.Equal(t, []string{issuer}, tok.Audience())
		_, _, _, err = tc.VerifyClientOwnedAccessToken(out.AccessToken)
		require.Error(t, err)
	}
}

func TestH11ExchangeAuthorizationRestrictions(t *testing.T) {
	f := newH1HTTPFixture(t)
	ctx := context.Background()
	cl, secret, err := f.h.clients.Create(ctx, f.org.ID, "", "exchange", []string{}, nil, []string{"urn:ietf:params:oauth:grant-type:token-exchange"}, nil, nil, false)
	require.NoError(t, err)
	user, err := f.h.users.Create(ctx, f.org.ID, uuid.NewString()+"@example.invalid", nil, nil)
	require.NoError(t, err)
	tc, err := f.h.verificationTC(ctx, "https://issuer.example/"+f.org.Slug, f.org.Slug)
	require.NoError(t, err)
	raw, _, err := tc.IssueAccessToken(cl.ClientID, "read", &oidc.UserClaims{UserID: user.ID.String(), OrgID: f.org.ID.String()}, nil, nil)
	require.NoError(t, err)
	e := echo.New()
	e.POST("/:org_slug/token", f.h.Token)
	for _, kind := range []string{"wrong-secret", "scope", "audience"} {
		form := url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:token-exchange"}, "subject_token": {raw}, "subject_token_type": {"urn:ietf:params:oauth:token-type:access_token"}}
		pass := secret
		if kind == "wrong-secret" {
			pass = "wrong"
		}
		if kind == "scope" {
			form.Set("scope", "admin")
		}
		if kind == "audience" {
			form.Set("audience", "forbidden")
		}
		before := f.authority(t)
		req := httptest.NewRequest("POST", "/"+f.org.Slug+"/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth(cl.ClientID, pass)
		rec := httptest.NewRecorder()
		e.ServeHTTP(rec, req)
		require.Equal(t, 400, rec.Code, rec.Body.String())
		require.Equal(t, before, f.authority(t))
	}
}
