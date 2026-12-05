package license

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// Independent compact-JWS utility: no production signer or verifier override.
// The ephemeral public key is used only to prove the fixture signature locally.
func independentFixture(t *testing.T, key *ecdsa.PrivateKey, header, payload string) string {
	t.Helper()
	enc := base64.RawURLEncoding
	input := enc.EncodeToString([]byte(header)) + "." + enc.EncodeToString([]byte(payload))
	digest := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	signature := make([]byte, 64)
	r.FillBytes(signature[:32])
	s.FillBytes(signature[32:])
	return input + "." + enc.EncodeToString(signature)
}
func verifyIndependentFixture(key *ecdsa.PublicKey, token string) bool {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return false
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != 64 {
		return false
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	return ecdsa.Verify(key, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:]))
}

func TestR4IndependentSignedClaimBoundary(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	future := now + 3600
	valid := func() map[string]any {
		return map[string]any{"exp": future, "tier": "business", "org_limit": 5, "sub": "owned-installation"}
	}
	cases := []struct {
		name   string
		change func(map[string]any)
		ok     bool
	}{
		{"absent-exp", func(m map[string]any) { delete(m, "exp") }, false},
		{"null-exp", func(m map[string]any) { m["exp"] = nil }, false},
		{"malformed-exp-string", func(m map[string]any) { m["exp"] = "not-a-date" }, false},
		{"malformed-exp-object", func(m map[string]any) { m["exp"] = map[string]int{"value": 1} }, false},
		{"malformed-exp-array", func(m map[string]any) { m["exp"] = []int{1} }, false},
		{"malformed-exp-bool", func(m map[string]any) { m["exp"] = true }, false},
		{"expired", func(m map[string]any) { m["exp"] = now - 60 }, false},
		{"zero-exp", func(m map[string]any) { m["exp"] = 0 }, false},
		{"negative-exp", func(m map[string]any) { m["exp"] = -1 }, false},
		{"future-nbf", func(m map[string]any) { m["nbf"] = now + 600 }, false},
		{"malformed-nbf", func(m map[string]any) { m["nbf"] = "not-a-date" }, false},
		{"null-nbf", func(m map[string]any) { m["nbf"] = nil }, true},
		{"future-iat-remains-informational", func(m map[string]any) { m["iat"] = now + 600 }, true},
		{"malformed-iat", func(m map[string]any) { m["iat"] = false }, false},
		{"null-iat", func(m map[string]any) { m["iat"] = nil }, true},
		{"overflow-org-limit", func(m map[string]any) { m["org_limit"] = json.Number("9223372036854775808") }, false},
		{"wrong-type-org-limit", func(m map[string]any) { m["org_limit"] = "5" }, false},
		{"fractional-org-limit", func(m map[string]any) { m["org_limit"] = 1.5 }, false},
		{"null-org-limit-compatible", func(m map[string]any) { m["org_limit"] = nil }, true},
		{"null-tier-compatible", func(m map[string]any) { m["tier"] = nil }, true},
		{"null-optional-plan-compatible", func(m map[string]any) { m["plan"] = nil }, true},
		{"zero-org-limit-compatible", func(m map[string]any) { m["org_limit"] = 0 }, true},
		{"negative-org-limit-compatible", func(m map[string]any) { m["org_limit"] = -1 }, true},
		{"missing-org-limit-compatible", func(m map[string]any) { delete(m, "org_limit") }, true},
		{"enterprise-compatible", func(m map[string]any) { m["tier"] = "enterprise" }, true},
		{"community-tier-compatible", func(m map[string]any) { m["tier"] = "community" }, true},
		{"cloud-tier-compatible", func(m map[string]any) { m["tier"] = "cloud" }, true},
		{"plan-cannot-infer-tier", func(m map[string]any) { delete(m, "tier"); m["plan"] = "business" }, true},
		{"missing-tier-compatible", func(m map[string]any) { delete(m, "tier") }, true},
		{"unknown-tier-compatible", func(m map[string]any) { m["tier"] = "unrecognised" }, true},
		{"wrong-type-tier", func(m map[string]any) { m["tier"] = 1 }, false},
		{"absent-plan-historical-shape", func(m map[string]any) { delete(m, "plan") }, true},
		{"informational-plan", func(m map[string]any) { m["plan"] = "business_trial" }, true},
		{"wrong-type-plan", func(m map[string]any) { m["plan"] = true }, false},
		{"unknown-optional-claims", func(m map[string]any) { m["future_optional"] = map[string]any{"nested": []int{1, 2}} }, true},
		{"issuer-not-newly-required", func(m map[string]any) { delete(m, "iss") }, true},
		{"issuer-not-newly-constrained", func(m map[string]any) { m["iss"] = "historical-shape-issuer" }, true},
		{"audience-not-newly-constrained", func(m map[string]any) { m["aud"] = []string{"historical-resource"} }, true},
		{"wrong-type-issuer", func(m map[string]any) { m["iss"] = 1 }, false},
		{"wrong-type-subject", func(m map[string]any) { m["sub"] = 1 }, false},
		{"empty-site-subject-compatible", func(m map[string]any) { m["sub"] = "" }, true},
		{"wildcard-site-subject-compatible", func(m map[string]any) { m["sub"] = "*" }, true},
		{"missing-subject-compatible", func(m map[string]any) { delete(m, "sub") }, true},
		{"numeric-string-date-compatible", func(m map[string]any) { m["exp"] = json.Number("1999999999").String() }, true},
		{"fractional-date-compatible", func(m map[string]any) { m["exp"] = float64(future) + .5 }, true},
		{"int64-upper-exp-boundary", func(m map[string]any) { m["exp"] = json.Number("9223372036854775808") }, false},
		{"int64-lower-nbf-overflow", func(m map[string]any) { m["nbf"] = json.Number("-9223372036854775809") }, false},
		{"ambiguous-int64-min-iat", func(m map[string]any) { m["iat"] = json.Number("-9223372036854775808") }, false},
		{"future-nbf-native-time-overflow", func(m map[string]any) { m["nbf"] = json.Number("9223372036854774000") }, false},
		{"exp-native-time-overflow", func(m map[string]any) { m["exp"] = json.Number("9223372036854774000") }, false},
		{"iat-native-time-overflow", func(m map[string]any) { m["iat"] = json.Number("9223372036854774000") }, false},
		{"overflow-exp", func(m map[string]any) { m["exp"] = json.Number("1e100") }, false},
		{"overflow-nbf", func(m map[string]any) { m["nbf"] = json.Number("1e100") }, false},
		{"overflow-iat", func(m map[string]any) { m["iat"] = json.Number("-1e100") }, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			input := valid()
			tc.change(input)
			data, err := json.Marshal(input)
			if err != nil {
				t.Fatal(err)
			}
			token := independentFixture(t, key, `{"alg":"ES256","typ":"JWT"}`, string(data))
			if !verifyIndependentFixture(&key.PublicKey, token) {
				t.Fatal("independent fixture signature invalid")
			}
			// Proof of fixture signature occurs BEFORE pure claim decoding/validation.
			var claims licenseClaims
			err = json.Unmarshal(data, &claims)
			if err == nil {
				err = jwt.NewValidator().Validate(&claims)
			}
			var lic *License
			if err == nil {
				lic, err = licenseFromVerifiedClaims(claims)
			}
			if (err == nil) != tc.ok {
				t.Fatalf("claim decision=%v, want=%v", err == nil, tc.ok)
			}
			if err != nil && lic != nil {
				t.Fatal("invalid claims produced licence")
			}
			if lic != nil {
				s := State{Valid: true, Tier: lic.Tier, LicenseExpiresAt: lic.ExpiresAt}
				inputTier, _ := input["tier"].(string)
				wantBusiness := inputTier == "business" || inputTier == "enterprise"
				if lic.Tier != inputTier {
					t.Fatal("legacy tier was normalised or inferred")
				}
				inputPlan, _ := input["plan"].(string)
				if lic.Plan != inputPlan {
					t.Fatal("optional plan changed")
				}
				inputSub, _ := input["sub"].(string)
				if lic.InstallationID != inputSub {
					t.Fatal("subject changed")
				}
				if s.HasBusinessEntitlement() != wantBusiness {
					t.Fatal("tier inferred Business authority")
				}
				value, _ := input["org_limit"].(int)
				if lic.OrgLimit != value {
					t.Fatal("legacy limit changed")
				}
				if sub, ok := input["sub"].(string); ok && (sub == "" || sub == "*") && !licenseBindingOK(lic.InstallationID, "other-installation") {
					t.Fatal("site binding semantics changed")
				}
				if lic.InstallationID == "owned-installation" && licenseBindingOK(lic.InstallationID, "other-installation") {
					t.Fatal("binding weakened")
				}
			}
			// These signatures MUST NOT authenticate to the compiled production key.
			if production, err := ParseLicenseToken(token); err == nil || production != nil {
				t.Fatal("ephemeral key became production trust")
			}
			d := goodAuthorityFixture()
			c := authorityChecker(d)
			before := c.snapshot.Load()
			if c.Reload(context.Background(), token) == nil || d.updates != 0 || d.commits != 0 || c.snapshot.Load() != before {
				t.Fatal("untrusted upload changed authority")
			}
		})
	}
}

func TestR4RequiredExpirationCannotPanic(t *testing.T) {
	for _, data := range []string{`{}`, `{"exp":null}`, `{"exp": null , "tier":"business"}`} {
		var claims licenseClaims
		if err := json.Unmarshal([]byte(data), &claims); err != nil {
			t.Fatal(err)
		}
		if claims.Validate() == nil {
			t.Fatal("missing/null exp allowed")
		}
		if lic, err := licenseFromVerifiedClaims(claims); err == nil || lic != nil {
			t.Fatal("defensive conversion missing")
		}
	}
}

func TestR4JOSEAdmissionAndInvalidPayloads(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	payload := `{"exp":1999999999,"tier":"business","org_limit":5}`
	for _, header := range []string{`{`, `null`, `[]`, `{"alg":null}`, `{"alg":7}`, `{"alg":"none"}`, `{"alg":"HS256"}`, `{"alg":"ES384"}`, `{"alg":"ES256","kid":"untrusted","jku":"http://127.0.0.1:1/untrusted","jwk":{"kty":"EC"}}`} {
		token := independentFixture(t, key, header, payload)
		if lic, err := ParseLicenseToken(token); err == nil || lic != nil {
			t.Fatal("untrusted/unsupported JOSE accepted")
		}
	}
	valid := independentFixture(t, key, `{"alg":"ES256"}`, payload)
	parts := strings.Split(valid, ".")
	parts[1] = base64.RawURLEncoding.EncodeToString([]byte(`{"exp":1999999999,"tier":"enterprise"}`))
	if verifyIndependentFixture(&key.PublicKey, strings.Join(parts, ".")) {
		t.Fatal("tampered payload verified")
	}
	if lic, err := ParseLicenseToken(strings.Join(parts, ".")); err == nil || lic != nil {
		t.Fatal("tampered token accepted")
	}
	for _, data := range []string{`null`, `[]`, `{"exp":1e999}`, `{"exp":1999999999,"org_limit":-9223372036854775809}`, `{"exp":1999999999,"org_limit":true}`} {
		token := independentFixture(t, key, `{"alg":"ES256"}`, data)
		if !verifyIndependentFixture(&key.PublicKey, token) {
			t.Fatal("signature not established before claims")
		}
		var claims licenseClaims
		err := json.Unmarshal([]byte(data), &claims)
		if err == nil {
			err = jwt.NewValidator().Validate(&claims)
		}
		if err == nil {
			t.Fatal("invalid signed payload shape accepted by claim boundary")
		}
	}
}

func TestR4HeaderKeysCannotSelectTrust(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding
	jwk := map[string]any{"kty": "EC", "crv": "P-256", "kid": "attacker", "x": enc.EncodeToString(key.X.FillBytes(make([]byte, 32))), "y": enc.EncodeToString(key.Y.FillBytes(make([]byte, 32)))}
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{jwk}})
	}))
	defer server.Close()
	for _, extra := range []map[string]any{{"jwk": jwk}, {"jku": server.URL}, {"x5u": server.URL}} {
		header := map[string]any{"alg": "ES256", "kid": "attacker"}
		for k, v := range extra {
			header[k] = v
		}
		data, _ := json.Marshal(header)
		token := independentFixture(t, key, string(data), `{"exp":1999999999,"tier":"business","org_limit":5}`)
		if !verifyIndependentFixture(&key.PublicKey, token) {
			t.Fatal("independent signature failed")
		}
		if lic, err := ParseLicenseToken(token); err == nil || lic != nil {
			t.Fatal("untrusted header key selected")
		}
	}
	if calls.Load() != 0 {
		t.Fatal("untrusted JOSE URL fetched")
	}
	// A real HMAC made with the publicly known EC verification PEM must never
	// convert that public material into a symmetric licence verification secret.
	token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"exp": 1999999999, "tier": "business"}).SignedString([]byte(licensePublicKeyPEM))
	if err != nil {
		t.Fatal(err)
	}
	if lic, err := ParseLicenseToken(token); err == nil || lic != nil {
		t.Fatal("algorithm confusion accepted")
	}
}
