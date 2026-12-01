package handler

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/clavex-eu/clavex/internal/models"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/golang-jwt/jwt/v5"
)

func TestNationalBrokerVerifiedExchange(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, scheme := range []string{"cie", "bundid"} {
		t.Run(scheme, func(t *testing.T) {
			started := time.Now().Add(-20 * time.Second)
			policy := repository.NationalBrokerPolicy{Issuer: "https://idp.example.invalid/" + scheme, Algorithm: "ES256", RequiredACR: "approved",
				PublicKeyPEM: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))}
			type sample struct{ wrongIssuer, wrongNonce, wrongAudience, wrongSubject, staleAuth, expired, redirect, azp, wrongACR bool }
			cases := []struct {
				name   string
				change sample
			}{
				{"valid", sample{}}, {"wrong-issuer", sample{wrongIssuer: true}}, {"wrong-nonce", sample{wrongNonce: true}},
				{"wrong-audience", sample{wrongAudience: true}}, {"userinfo-subject-mismatch", sample{wrongSubject: true}},
				{"stale-authentication", sample{staleAuth: true}}, {"expired", sample{expired: true}}, {"blocked-redirect", sample{redirect: true}},
				{"wrong-authorized-party", sample{azp: true}}, {"wrong-assurance", sample{wrongACR: true}},
			}
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					claims := jwt.MapClaims{"iss": policy.Issuer, "aud": "registered-client", "nonce": "browser-nonce", "acr": "approved",
						"sub": "synthetic-subject", "iat": started.Unix(), "auth_time": started.Unix(), "exp": started.Add(time.Minute).Unix()}
					if tc.change.wrongIssuer {
						claims["iss"] = "https://other.example.invalid"
					}
					if tc.change.wrongNonce {
						claims["nonce"] = "other-nonce"
					}
					if tc.change.wrongAudience {
						claims["aud"] = "other-client"
					}
					if tc.change.staleAuth {
						claims["auth_time"] = started.Add(-10 * time.Minute).Unix()
					}
					if tc.change.expired {
						claims["exp"] = started.Add(-time.Second).Unix()
					}
					if tc.change.azp {
						claims["azp"] = "other-client"
					}
					if tc.change.wrongACR {
						claims["acr"] = "other"
					}
					signed, err := jwt.NewWithClaims(jwt.SigningMethodES256, claims).SignedString(key)
					if err != nil {
						t.Fatal(err)
					}
					var redirectHits atomic.Int32
					server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						switch r.URL.Path {
						case "/token":
							if r.Method != http.MethodPost || r.ParseForm() != nil || r.Form.Get("code_verifier") != "transaction-verifier" ||
								r.Form.Get("redirect_uri") != "https://sp.example.invalid/callback" || r.Form.Get("client_secret") != "fixture" {
								t.Error("actual token request did not preserve the code exchange contract")
							}
							if tc.change.redirect {
								http.Redirect(w, r, "/other", http.StatusTemporaryRedirect)
								return
							}
							_ = json.NewEncoder(w).Encode(map[string]string{"id_token": signed, "access_token": "fixture-access", "token_type": "Bearer"})
						case "/userinfo":
							if r.Header.Get("Authorization") != "Bearer fixture-access" {
								t.Error("missing UserInfo authorization")
							}
							subject := "synthetic-subject"
							if tc.change.wrongSubject {
								subject = "other-subject"
							}
							_ = json.NewEncoder(w).Encode(map[string]string{"sub": subject})
						default:
							redirectHits.Add(1)
							w.WriteHeader(http.StatusNotFound)
						}
					}))
					defer server.Close()
					profileURL := server.URL + "/userinfo"
					registration := &models.IdentityProvider{ProviderType: scheme, ClientID: "registered-client", TokenURL: server.URL + "/token", UserinfoURL: &profileURL}
					identity, _, err := verifiedNationalBrokerResponse(context.Background(), server.Client(), registration, policy, "fixture-code", "fixture",
						"https://sp.example.invalid/callback", "transaction-verifier", "browser-nonce", started, true)
					if tc.name == "valid" {
						if err != nil || identity.Subject != "synthetic-subject" {
							t.Fatalf("valid subject proof not recovered: %v", err)
						}
					} else if !errors.Is(err, errNationalBrokerProof) {
						t.Fatalf("expected proof rejection, got %v", err)
					}
					if redirectHits.Load() != 0 {
						t.Fatal("credential-bearing redirect was followed")
					}
				})
			}
		})
	}
}

func TestNationalBrokerRejectsDuplicateJSONProperties(t *testing.T) {
	var dst map[string]json.RawMessage
	for _, raw := range []string{`{"sub":"first","sub":"second"}`, `{"nonce":"first","Nonce":"second"}`, `{"x":1}{"x":2}`} {
		if !errors.Is(brokerJSON([]byte(raw), &dst), errNationalBrokerProof) {
			t.Fatal("ambiguous JSON was accepted")
		}
	}
}
