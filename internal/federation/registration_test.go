package federation

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jws"
	"github.com/stretchr/testify/require"
)

func TestFinalFederationRegistration(t *testing.T) {
	newKey := func(t *testing.T) *ecdsa.PrivateKey {
		t.Helper()
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		return key
	}
	public := func(t *testing.T, key *ecdsa.PrivateKey) jwk.Key {
		t.Helper()
		pub, err := jwk.FromRaw(&key.PublicKey)
		require.NoError(t, err)
		require.NoError(t, pub.Set(jwk.KeyIDKey, "fixture"))
		return pub
	}
	makeStatement := func(t *testing.T, key *ecdsa.PrivateKey, target *ecdsa.PrivateKey, issuer, subject string, extra map[string]any) string {
		t.Helper()
		now := time.Now().Unix()
		claims := map[string]any{"iss": issuer, "sub": subject, "iat": now, "exp": now + 300,
			"jwks": map[string]any{"keys": []jwk.Key{public(t, target)}}}
		for k, v := range extra {
			claims[k] = v
		}
		body, err := json.Marshal(claims)
		require.NoError(t, err)
		h := jws.NewHeaders()
		require.NoError(t, h.Set(jws.KeyIDKey, "fixture"))
		require.NoError(t, h.Set(jws.TypeKey, "entity-statement+jwt"))
		raw, err := jws.Sign(body, jws.WithKey(jwa.ES256, key, jws.WithProtectedHeaders(h)))
		require.NoError(t, err)
		return string(raw)
	}

	mux := http.NewServeMux()
	server := httptest.NewTLSServer(mux)
	defer server.Close()
	root, inter, leaf := server.URL+"/anchor", server.URL+"/intermediate", server.URL+"/leaf/"
	anchorKey, interKey, rpKey, protocolKey := newKey(t), newKey(t), newKey(t), newKey(t)
	withFetch := func(route string) map[string]any {
		return map[string]any{"federation_entity": map[string]any{"federation_fetch_endpoint": server.URL + route + "?profile=oidc"}}
	}
	rpMeta := func() map[string]any {
		return map[string]any{rpEntityType: map[string]any{
			"redirect_uris": []string{leaf + "unused"}, "scope": "openid profile",
			"jwks": map[string]any{"keys": []jwk.Key{public(t, protocolKey)}},
		}}
	}
	leafExtra := map[string]any{"authority_hints": []string{server.URL + "/missing", inter}, "metadata": rpMeta()}
	rootEC := makeStatement(t, anchorKey, anchorKey, root, root, map[string]any{"metadata": withFetch("/metadata-custom")})
	interEC := makeStatement(t, interKey, interKey, inter, inter, map[string]any{"authority_hints": []string{root}, "metadata": withFetch("/statements")})
	rpEC := makeStatement(t, rpKey, rpKey, leaf, leaf, leafExtra)
	rootExpiry := time.Now().Unix() + 90
	rootExtra := map[string]any{
		"exp": rootExpiry, "constraints": map[string]any{"max_path_length": 1, "allowed_entity_types": []string{rpEntityType}},
		"metadata_policy": map[string]any{rpEntityType: map[string]any{"scope": map[string]any{"subset_of": []string{"openid"}}}},
	}
	rootStatement := makeStatement(t, anchorKey, interKey, root, inter, rootExtra)
	interExtra := map[string]any{"metadata": map[string]any{rpEntityType: map[string]any{"redirect_uris": []string{leaf + "callback"}, "client_registration_types": []string{"automatic", "explicit"}}}}
	interStatement := makeStatement(t, interKey, rpKey, inter, leaf, interExtra)
	mux.HandleFunc("/anchor/.well-known/openid-federation", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(rootEC)) })
	mux.HandleFunc("/intermediate/.well-known/openid-federation", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(interEC)) })
	mux.HandleFunc("/leaf/.well-known/openid-federation", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(rpEC)) })
	mux.HandleFunc("/metadata-custom", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("sub") != inter || r.URL.Query().Get("profile") != "oidc" {
			http.Error(w, "unexpected fetch query", 400)
			return
		}
		_, _ = w.Write([]byte(rootStatement))
	})
	mux.HandleFunc("/statements", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("sub") != leaf || r.URL.Query().Get("profile") != "oidc" {
			http.Error(w, "unexpected fetch query", 400)
			return
		}
		_, _ = w.Write([]byte(interStatement))
	})

	r := NewResolver([]string{root}).WithHTTPClient(server.Client())
	thumbprint, err := public(t, anchorKey).Thumbprint(crypto.SHA256)
	require.NoError(t, err)
	r.anchorPins = map[string][]string{root: {base64.RawURLEncoding.EncodeToString(thumbprint)}}
	ctx := context.Background()
	data, err := r.ValidateByEntityID(ctx, leaf)
	require.NoError(t, err)
	require.Equal(t, []string{leaf + "callback"}, data.RedirectURIs)
	require.Equal(t, []string{"openid"}, data.Scopes)
	require.Equal(t, rootExpiry, data.ExpiresAt)
	require.Equal(t, root, data.TrustAnchor)
	require.Equal(t, inter, data.ImmediateSuperior)

	op := "https://op.example"
	leafExtra["aud"] = op
	registration := makeStatement(t, rpKey, rpKey, leaf, leaf, leafExtra)
	chain := []string{registration, interStatement, rootStatement, rootEC}
	explicit, err := r.Validate(ctx, []byte(registration), op, chain)
	require.NoError(t, err)
	require.Equal(t, data, explicit)
	_, err = r.Validate(ctx, []byte(registration), "https://other.example", chain)
	require.ErrorContains(t, err, "audience")
	_, err = r.Validate(ctx, []byte(registration), op, nil)
	require.NoError(t, err)

	t.Run("authoritative subordinate keys", func(t *testing.T) {
		otherInterKey := newKey(t)
		admitted := makeStatement(t, anchorKey, otherInterKey, root, inter, rootExtra)
		_, err := r.Validate(ctx, []byte(registration), op, []string{registration, interStatement, admitted, rootEC})
		require.ErrorContains(t, err, "authorized key")
	})
	t.Run("path length constraint", func(t *testing.T) {
		limited := makeStatement(t, anchorKey, interKey, root, inter, map[string]any{"constraints": map[string]any{"max_path_length": 0}})
		_, err := r.Validate(ctx, []byte(registration), op, []string{registration, interStatement, limited, rootEC})
		require.ErrorContains(t, err, "path length constraint")
	})
	t.Run("required policy does not silently expand scopes", func(t *testing.T) {
		denied := makeStatement(t, anchorKey, interKey, root, inter, map[string]any{"metadata_policy": map[string]any{
			rpEntityType: map[string]any{"scope": map[string]any{"subset_of": []string{"profile"}}},
		}})
		_, err := r.Validate(ctx, []byte(registration), op, []string{registration, interStatement, denied, rootEC})
		require.ErrorContains(t, err, "outside the supported")
	})
	t.Run("anchor pin mismatch", func(t *testing.T) {
		untrusted := NewResolver([]string{root}).WithHTTPClient(server.Client())
		untrusted.anchorPins = map[string][]string{root: {strings.Repeat("x", 43)}}
		_, err := untrusted.Validate(ctx, []byte(registration), op, chain)
		require.ErrorContains(t, err, "not current or trusted")
	})
}
