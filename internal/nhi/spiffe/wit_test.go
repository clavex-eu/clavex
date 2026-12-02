package spiffe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/stretchr/testify/require"
)

type witTestReplay struct {
	mu    sync.Mutex
	seen  map[string]bool
	err   error
	calls int
}

func (s *witTestReplay) Consume(_ context.Context, k string, _ time.Duration) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	if s.err != nil {
		return false, s.err
	}
	if s.seen[k] {
		return false, nil
	}
	s.seen[k] = true
	return true, nil
}
func witHolder(t testing.TB, key any) json.RawMessage {
	t.Helper()
	k, e := jwk.FromRaw(key)
	require.NoError(t, e)
	require.NoError(t, k.Set(jwk.AlgorithmKey, "ES256"))
	b, e := json.Marshal(k)
	require.NoError(t, e)
	return b
}
func TestWITIndependentVerificationAndNegatives(t *testing.T) {
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, e)
	holder, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, e)
	other, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, e)
	now := time.Now().Truncate(time.Second)
	id := "spiffe://wit.invalid/service/test"
	aud := "https://issuer.invalid/tenant"
	a := Authority{ID: "wit-test", Domain: "wit.invalid", Bundle: bundleFor(t, &key.PublicKey, "shared-kid", "wit-svid")}
	wc := func() jwt.MapClaims {
		return jwt.MapClaims{"sub": id, "exp": now.Add(5 * time.Minute).Unix(), "cnf": map[string]any{"jwk": witHolder(t, &holder.PublicKey)}}
	}
	pc := func() jwt.MapClaims { return jwt.MapClaims{"aud": aud, "iat": now.Unix(), "jti": uuid.NewString()} }
	wit := func(c jwt.MapClaims) string {
		return sign(t, key, jwt.SigningMethodES256, c, map[string]any{"typ": "wit+jwt"})
	}
	proof := func(c jwt.MapClaims) string {
		return sign(t, holder, jwt.SigningMethodES256, c, map[string]any{"typ": "oauth-client-attestation-pop+jwt"})
	}
	verify := func(w, p string, aa Authority, s WITReplay) (*WITEvidence, error) {
		return VerifyWIT(context.Background(), w, p, aa, id, aud, "registered-client", 600, now, s)
	}
	s := &witTestReplay{seen: map[string]bool{}}
	w := wit(wc())
	p := proof(pc())
	evidence, e := verify(w, p, a, s)
	require.NoError(t, e)
	require.True(t, evidence.Verified())
	_, e = verify(w, p, a, s)
	require.ErrorIs(t, e, ErrDenied)
	_, e = verify(w, proof(pc()), a, s)
	require.NoError(t, e) // same issued WIT, fresh proof
	tests := []struct {
		name       string
		w          func(jwt.MapClaims)
		p          func(jwt.MapClaims)
		rawW, rawP string
		authority  *Authority
	}{
		{name: "absent WIT", rawW: "!"}, {name: "absent proof", rawP: "!"},
		{name: "malformed WIT", rawW: "bad.bad.bad"}, {name: "malformed proof", rawP: "bad.bad.bad"},
		{name: "expired WIT", w: func(c jwt.MapClaims) { c["exp"] = now.Add(-time.Second).Unix() }},
		{name: "future nbf", w: func(c jwt.MapClaims) { c["nbf"] = now.Add(time.Second).Unix() }},
		{name: "wrong sub", w: func(c jwt.MapClaims) { c["sub"] = "spiffe://other.invalid/service/test" }},
		{name: "audience forbidden on WIT", w: func(c jwt.MapClaims) { c["aud"] = aud }},
		{name: "missing cnf", w: func(c jwt.MapClaims) { delete(c, "cnf") }},
		{name: "wrong holder key", w: func(c jwt.MapClaims) { c["cnf"] = map[string]any{"jwk": witHolder(t, &other.PublicKey)} }},
		{name: "private cnf", w: func(c jwt.MapClaims) { c["cnf"] = map[string]any{"jwk": witHolder(t, holder)} }},
		{name: "missing exp", w: func(c jwt.MapClaims) { delete(c, "exp") }},
		{name: "string exp", w: func(c jwt.MapClaims) { c["exp"] = "9999999999" }},
		{name: "lifetime", w: func(c jwt.MapClaims) { c["exp"] = now.Add(time.Hour).Unix() }},
		{name: "stale proof", p: func(c jwt.MapClaims) { c["iat"] = now.Add(-61 * time.Second).Unix() }},
		{name: "future proof", p: func(c jwt.MapClaims) { c["iat"] = now.Add(6 * time.Second).Unix() }},
		{name: "missing iat", p: func(c jwt.MapClaims) { delete(c, "iat") }},
		{name: "missing jti", p: func(c jwt.MapClaims) { delete(c, "jti") }},
		{name: "wrong audience", p: func(c jwt.MapClaims) { c["aud"] = "https://wrong.invalid" }},
		{name: "multiple audiences", p: func(c jwt.MapClaims) { c["aud"] = []string{aud, "https://other.invalid"} }},
		{name: "invalid attester signature", rawW: sign(t, other, jwt.SigningMethodES256, wc(), map[string]any{"typ": "wit+jwt"})},
		{name: "invalid holder signature", rawP: sign(t, other, jwt.SigningMethodES256, pc(), map[string]any{"typ": "oauth-client-attestation-pop+jwt"})},
		{name: "JWT-SVID type", rawW: sign(t, key, jwt.SigningMethodES256, wc(), map[string]any{"typ": "JWT"})},
		{name: "unsigned", rawW: sign(t, jwt.UnsafeAllowNoneSignatureType, jwt.SigningMethodNone, wc(), map[string]any{"typ": "wit+jwt"})},
		{name: "HMAC", rawP: sign(t, []byte("not-a-holder"), jwt.SigningMethodHS256, pc(), map[string]any{"typ": "oauth-client-attestation-pop+jwt"})},
	}
	wrong := a
	wrong.Bundle = bundleFor(t, &key.PublicKey, "shared-kid", "jwt-svid")
	tests = append(tests, struct {
		name       string
		w          func(jwt.MapClaims)
		p          func(jwt.MapClaims)
		rawW, rawP string
		authority  *Authority
	}{name: "wrong bundle purpose", authority: &wrong})
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, d := wc(), pc()
			if tt.w != nil {
				tt.w(c)
			}
			if tt.p != nil {
				tt.p(d)
			}
			w, p := wit(c), proof(d)
			if tt.rawW != "" {
				w = tt.rawW
			}
			if tt.rawP != "" {
				p = tt.rawP
			}
			aa := a
			if tt.authority != nil {
				aa = *tt.authority
			}
			store := &witTestReplay{seen: map[string]bool{}}
			out, e := verify(w, p, aa, store)
			require.Error(t, e)
			require.Nil(t, out)
			require.Zero(t, store.calls)
		})
	}
	_, e = verify(w, proof(pc()), a, &witTestReplay{seen: map[string]bool{}, err: errors.New("ambiguous write")})
	require.ErrorIs(t, e, ErrUnavailable)
	// A different client registration must not reset replay for the same holder/JTI.
	crossProof := proof(pc())
	_, e = verify(w, crossProof, a, s)
	require.NoError(t, e)
	_, e = VerifyWIT(context.Background(), w, crossProof, a, id, aud, "another-client", 600, now, s)
	require.ErrorIs(t, e, ErrDenied)
	// A second explicitly trusted domain must not reset the same holder proof.
	otherDomain := a
	otherDomain.ID = "other-authority"
	otherDomain.Domain = "other.invalid"
	crossClaims := wc()
	crossClaims["sub"] = "spiffe://other.invalid/service/test"
	_, e = VerifyWIT(context.Background(), wit(crossClaims), crossProof, otherDomain, "spiffe://other.invalid/service/test", aud, "cross-domain-client", 600, now, s)
	require.ErrorIs(t, e, ErrDenied)
	// Credential iat is audit-only; unlike proof iat it is not an nbf substitute.
	c := wc()
	c["iat"] = now.Add(time.Hour).Unix()
	_, e = verify(wit(c), proof(pc()), a, s)
	require.NoError(t, e)
}

func TestGenuineSPIREWITCredential(t *testing.T) {
	path := os.Getenv("TEST_SPIRE_WIT_JSON")
	if path == "" {
		t.Skip("requires isolated SPIRE 1.16 FetchWITSVID output")
	}
	b, e := os.ReadFile(path)
	require.NoError(t, e)
	var result []struct {
		SVIDs []struct {
			ID    string `json:"spiffe_id"`
			Token string `json:"wit_svid"`
			Key   string `json:"wit_svid_key"`
		} `json:"svids"`
	}
	require.NoError(t, json.Unmarshal(b, &result))
	require.NotEmpty(t, result[0].SVIDs)
	v := result[0].SVIDs[0]
	key, e := jwk.ParseKey([]byte(v.Key))
	require.NoError(t, e)
	var signer any
	require.NoError(t, key.Raw(&signer))
	bundle, e := os.ReadFile(os.Getenv("TEST_SPIRE_WIT_BUNDLE"))
	require.NoError(t, e)
	a := Authority{ID: "genuine-spire-116", Domain: "a5b.lab.invalid", Bundle: bundle}
	now := time.Now()
	p := sign(t, signer, jwt.SigningMethodES256, jwt.MapClaims{"aud": "https://as.invalid/test", "iat": now.Unix(), "jti": uuid.NewString()}, map[string]any{"typ": "oauth-client-attestation-pop+jwt"})
	ev, e := VerifyWIT(context.Background(), v.Token, p, a, v.ID, "https://as.invalid/test", "registered", 600, now, &witTestReplay{seen: map[string]bool{}})
	require.NoError(t, e)
	require.True(t, ev.Verified())
}
