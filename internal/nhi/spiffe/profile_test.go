package spiffe

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/stretchr/testify/require"
)

func bundleFor(t testing.TB, key any, kid, use string) json.RawMessage {
	t.Helper()
	k, err := jwk.FromRaw(key)
	require.NoError(t, err)
	require.NoError(t, k.Set(jwk.KeyIDKey, kid))
	require.NoError(t, k.Set(jwk.KeyUsageKey, use))
	b, err := json.Marshal(map[string]any{"keys": []any{k}})
	require.NoError(t, err)
	return b
}
func sign(t testing.TB, key any, method jwt.SigningMethod, claims jwt.MapClaims, headers map[string]any) string {
	t.Helper()
	token := jwt.NewWithClaims(method, claims)
	token.Header["kid"] = "shared-kid"
	for k, v := range headers {
		token.Header[k] = v
	}
	s, err := token.SignedString(key)
	require.NoError(t, err)
	return s
}
func TestJWTProfileCryptoAndNegativeAcceptance(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	now := time.Now().Truncate(time.Second)
	id := "spiffe://example.org/service/test"
	aud := "https://issuer.example/tenant"
	authority := Authority{ID: "test-authority", Domain: "example.org", Bundle: bundleFor(t, &key.PublicKey, "shared-kid", "jwt-svid")}
	claims := func() jwt.MapClaims {
		return jwt.MapClaims{"sub": id, "aud": []string{aud}, "exp": now.Add(time.Minute).Unix()}
	}
	valid := sign(t, key, jwt.SigningMethodES256, claims(), nil)
	for i := 0; i < 2; i++ {
		e, err := Verify(valid, authority, id, aud, 300, now)
		require.NoError(t, err)
		require.True(t, e.Verified())
		require.Equal(t, id, e.Identity())
	} // bearer reuse and absent jti permitted
	tests := []struct {
		name      string
		mutate    func(jwt.MapClaims)
		headers   map[string]any
		authority *Authority
		key       any
		method    jwt.SigningMethod
	}{
		{name: "invalid signature", key: other},
		{name: "unsigned", key: jwt.UnsafeAllowNoneSignatureType, method: jwt.SigningMethodNone},
		{name: "HMAC", key: []byte("fixture-not-trusted"), method: jwt.SigningMethodHS256},
		{name: "expired", mutate: func(c jwt.MapClaims) { c["exp"] = now.Add(-time.Second).Unix() }},
		{name: "missing expiry", mutate: func(c jwt.MapClaims) { delete(c, "exp") }},
		{name: "expiry wrong type", mutate: func(c jwt.MapClaims) { c["exp"] = "9999999999" }},
		{name: "lifetime cap", mutate: func(c jwt.MapClaims) { c["exp"] = now.Add(time.Hour).Unix() }},
		{name: "original lifetime cap", mutate: func(c jwt.MapClaims) { c["iat"] = now.Add(-time.Hour).Unix() }},
		{name: "future iat", mutate: func(c jwt.MapClaims) { c["iat"] = now.Add(time.Minute).Unix() }},
		{name: "future nbf", mutate: func(c jwt.MapClaims) { c["nbf"] = now.Add(time.Minute).Unix() }},
		{name: "wrong audience", mutate: func(c jwt.MapClaims) { c["aud"] = []string{aud + "/token"} }},
		{name: "multiple audiences", mutate: func(c jwt.MapClaims) { c["aud"] = []string{aud, "other"} }},
		{name: "duplicate audiences", mutate: func(c jwt.MapClaims) { c["aud"] = []string{aud, aud} }},
		{name: "wrong domain", mutate: func(c jwt.MapClaims) { c["sub"] = "spiffe://other.org/service/test" }},
		{name: "wrong identity", mutate: func(c jwt.MapClaims) { c["sub"] = id + "2" }},
		{name: "unknown kid", headers: map[string]any{"kid": "removed"}},
		{name: "token purpose", headers: map[string]any{"typ": "at+jwt"}},
		{name: "untrusted jku", headers: map[string]any{"jku": "http://169.254.169.254/"}},
		{name: "key ID collision other domain", authority: &Authority{ID: "other", Domain: "other.org", Bundle: bundleFor(t, &key.PublicKey, "shared-kid", "jwt-svid")}},
		{name: "missing bundle key ID", authority: &Authority{ID: "test-authority", Domain: "example.org", Bundle: bundleFor(t, &key.PublicKey, "", "jwt-svid")}},
		{name: "untrusted bundle", authority: &Authority{ID: "test-authority", Domain: "example.org", Bundle: bundleFor(t, &other.PublicKey, "shared-kid", "jwt-svid")}},
		{name: "ordinary JWKS wrong purpose", authority: &Authority{ID: "test-authority", Domain: "example.org", Bundle: bundleFor(t, &key.PublicKey, "shared-kid", "sig")}},
		{name: "removed all keys", authority: &Authority{ID: "test-authority", Domain: "example.org", Bundle: json.RawMessage(`{"keys":[]}`)}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := claims()
			if tt.mutate != nil {
				tt.mutate(c)
			}
			a := authority
			if tt.authority != nil {
				a = *tt.authority
			}
			k := tt.key
			if k == nil {
				k = key
			}
			m := tt.method
			if m == nil {
				m = jwt.SigningMethodES256
			}
			raw := sign(t, k, m, c, tt.headers)
			e, err := Verify(raw, a, id, aud, 300, now)
			require.Error(t, err)
			require.Nil(t, e)
		})
	}
	// Optional kid/typ, scalar audience and non-authoritative issuer are valid.
	c := claims()
	c["aud"] = aud
	c["iss"] = "https://not-used-for-key-fetch.invalid"
	token := jwt.NewWithClaims(jwt.SigningMethodES256, c)
	delete(token.Header, "typ")
	raw, err := token.SignedString(key)
	require.NoError(t, err)
	_, err = Verify(raw, authority, id, aud, 300, now)
	require.NoError(t, err)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	for _, m := range []jwt.SigningMethod{jwt.SigningMethodRS256, jwt.SigningMethodPS256} {
		t.Run(m.Alg(), func(t *testing.T) {
			a := authority
			a.Bundle = bundleFor(t, &rsaKey.PublicKey, "shared-kid", "jwt-svid")
			_, err := Verify(sign(t, rsaKey, m, claims(), nil), a, id, aud, 300, now)
			require.NoError(t, err)
		})
	}
	// Duplicate JOSE JSON is rejected before any signature processing.
	parts := strings.Split(valid, ".")
	parts[0] = base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ES256","alg":"HS256"}`))
	_, err = Verify(strings.Join(parts, "."), authority, id, aud, 300, now)
	require.Error(t, err)
}

func TestPolicyPinsExpiryBindingsAndUnavailableSource(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	now := time.Now().Truncate(time.Second)
	org := uuid.New()
	id := "spiffe://example.org/test"
	p := Policy{Version: 1, Revision: uuid.New(), IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour), ReplayProfile: "bearer", MaxRemainingSeconds: 300, Authorities: []Authority{{ID: "operator-root", Domain: "example.org", Bundle: bundleFor(t, &key.PublicKey, "k", "jwt-svid")}}, Bindings: []Binding{{OrganizationID: org, ClientID: "registered", SPIFFEID: id, AuthorityID: "operator-root", Enabled: true}}}
	path := filepath.Join(t.TempDir(), "policy.json")
	put := func(p Policy) string {
		b, e := json.Marshal(p)
		require.NoError(t, e)
		require.NoError(t, os.WriteFile(path, b, 0600))
		sum := sha256.Sum256(b)
		return hex.EncodeToString(sum[:])
	}
	pin := put(p)
	loaded, err := Load(path, pin, now)
	require.NoError(t, err)
	_, _, err = loaded.Resolve(org, "registered", id)
	require.NoError(t, err)
	_, _, err = loaded.Resolve(uuid.New(), "registered", id)
	require.Error(t, err)
	_, _, err = loaded.Resolve(org, "unregistered", id)
	require.Error(t, err)
	_, err = Load(path, strings.Repeat("0", 64), now)
	require.Error(t, err)
	_, err = Load(path, pin, now.Add(2*time.Hour))
	require.Error(t, err)
	p.ReplayProfile = "unique-jti"
	_, err = Load(path, put(p), now)
	require.Error(t, err) // unsupported deployment profile cannot silently degrade
	p.ReplayProfile = "bearer"
	p.Bindings[0].Enabled = false
	loaded, err = Load(path, put(p), now)
	require.NoError(t, err)
	_, _, err = loaded.Resolve(org, "registered", id)
	require.Error(t, err)
	require.NoError(t, os.Remove(path))
	_, err = Load(path, pin, now)
	require.Error(t, err)
	for _, id := range []string{"spiffe://" + strings.Repeat("a", 256) + "/a", "spiffe://UPPER/a", "spiffe://x/a/", "spiffe://x/a/../b", "spiffe://x//b", "spiffe://x/a%2fb", "spiffe://x:443/a", "spiffe://user@x/a", "spiffe://x/a?admin", "spiffe://x/a#admin", "https://x/a", "spiffe://x/*"} {
		_, err := Domain(id)
		require.Error(t, err, id)
	}
}

func BenchmarkVerifyES256(b *testing.B) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(b, err)
	now := time.Now().Truncate(time.Second)
	id := "spiffe://test.invalid/bench"
	aud := "https://issuer.example/tenant"
	a := Authority{ID: "bench", Domain: "test.invalid", Bundle: bundleFor(b, &key.PublicKey, "shared-kid", "jwt-svid")}
	raw := sign(b, key, jwt.SigningMethodES256, jwt.MapClaims{"sub": id, "aud": aud, "exp": now.Add(time.Minute).Unix()}, nil)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := Verify(raw, a, id, aud, 300, now); err != nil {
			b.Fatal(err)
		}
	}
}

func TestJWTBundleRotationKeepsOverlapAndRejectsRetiredKey(t *testing.T) {
	old, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	next, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	var a, b struct {
		Keys []json.RawMessage `json:"keys"`
	}
	require.NoError(t, json.Unmarshal(bundleFor(t, &old.PublicKey, "shared-kid", "jwt-svid"), &a))
	require.NoError(t, json.Unmarshal(bundleFor(t, &next.PublicKey, "next", "jwt-svid"), &b))
	now := time.Now().Truncate(time.Second)
	id := "spiffe://test.invalid/rotate"
	aud := "https://issuer.example/tenant"
	authority := Authority{ID: "rotation", Domain: "test.invalid"}
	overlap, err := json.Marshal(map[string]any{"keys": append(a.Keys, b.Keys...)})
	require.NoError(t, err)
	authority.Bundle = overlap
	claims := jwt.MapClaims{"sub": id, "aud": aud, "exp": now.Add(time.Minute).Unix()}
	oldToken := sign(t, old, jwt.SigningMethodES256, claims, nil)
	newToken := sign(t, next, jwt.SigningMethodES256, claims, map[string]any{"kid": "next"})
	for _, raw := range []string{oldToken, newToken} {
		_, err := Verify(raw, authority, id, aud, 300, now)
		require.NoError(t, err)
	}
	authority.Bundle = bundleFor(t, &next.PublicKey, "next", "jwt-svid")
	_, err = Verify(oldToken, authority, id, aud, 300, now)
	require.Error(t, err)
	_, err = Verify(newToken, authority, id, aud, 300, now)
	require.NoError(t, err)
}

func TestPolicyV2ExplicitMethodsAndLegacyV1Isolation(t *testing.T) {
	now := time.Now()
	org := uuid.New()
	id := "spiffe://test.invalid/service/test"
	policy := Policy{Version: 2, Revision: uuid.New(), IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour), MaxRemainingSeconds: 300, ReplayProfile: "bearer", Authorities: []Authority{{ID: "root", Domain: "test.invalid", Bundle: json.RawMessage(`{"keys":[]}`)}}, Bindings: []Binding{{OrganizationID: org, ClientID: "registered", SPIFFEID: id, AuthorityID: "root", Enabled: true, AuthenticationMethods: []string{X509Method}}}}
	path := filepath.Join(t.TempDir(), "policy.json")
	load := func() (*Policy, error) {
		raw, err := json.Marshal(policy)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(path, raw, 0600))
		sum := sha256.Sum256(raw)
		return Load(path, hex.EncodeToString(sum[:]), now)
	}
	p, err := load()
	require.NoError(t, err)
	_, _, err = p.ResolveMethod(org, "registered", id, X509Method)
	require.NoError(t, err)
	_, _, err = p.Resolve(org, "registered", id)
	require.Error(t, err)
	policy.Bindings[0].AuthenticationMethods = []string{"unregistered-profile"}
	_, err = load()
	require.Error(t, err)
	policy.Version = 1
	policy.Bindings[0].AuthenticationMethods = []string{X509Method}
	_, err = load()
	require.Error(t, err)
	policy.Bindings[0].AuthenticationMethods = nil
	p, err = load()
	require.NoError(t, err)
	_, _, err = p.ResolveMethod(org, "registered", id, X509Method)
	require.Error(t, err)
	_, _, err = p.Resolve(org, "registered", id)
	require.NoError(t, err)
}

func TestJWTOptionalKIDRecordsVerifiedBundleKey(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	now := time.Now()
	token := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{"sub": "spiffe://r1.invalid/service/test", "aud": "https://issuer.example/r1", "exp": now.Add(time.Minute).Unix()})
	raw, err := token.SignedString(key)
	require.NoError(t, err)
	evidence, err := Verify(raw, Authority{ID: "r1", Domain: "r1.invalid", Bundle: bundleFor(t, &key.PublicKey, "actual-bundle-key", "jwt-svid")}, "spiffe://r1.invalid/service/test", "https://issuer.example/r1", 300, now)
	require.NoError(t, err)
	require.Equal(t, "r1:actual-bundle-key", evidence.KeyReference())
}
