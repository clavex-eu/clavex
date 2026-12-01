package federation

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/stretchr/testify/require"
)

func TestRequiredTrustMarkDelegationAndStatus(t *testing.T) {
	mux := http.NewServeMux()
	server := httptest.NewTLSServer(mux)
	defer server.Close()
	anchor, issuer, owner := server.URL+"/anchor", server.URL+"/issuer", server.URL+"/owner"
	entity, kind := server.URL+"/rp", server.URL+"/marks/approved"
	key := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		return k
	}
	anchorKey, issuerKey, ownerKey, rpKey := key(), key(), key(), key()
	keys := func(k *ecdsa.PrivateKey) map[string]any {
		pub, err := jwk.FromRaw(&k.PublicKey)
		require.NoError(t, err)
		require.NoError(t, pub.Set(jwk.KeyIDKey, "key"))
		return map[string]any{"keys": []jwk.Key{pub}}
	}
	sign := func(k *ecdsa.PrivateKey, typ string, claims jwt.MapClaims) string {
		token := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
		token.Header["typ"], token.Header["kid"] = typ, "key"
		raw, err := token.SignedString(k)
		if err != nil {
			panic(err)
		}
		return raw
	}
	now := time.Now().Unix()
	statement := func(k, target *ecdsa.PrivateKey, iss, sub string, extra jwt.MapClaims) string {
		claims := jwt.MapClaims{"iss": iss, "sub": sub, "iat": now, "exp": now + 300, "jwks": keys(target)}
		for k, v := range extra {
			claims[k] = v
		}
		return sign(k, "entity-statement+jwt", claims)
	}
	delegation := func(subject, markType string, signer *ecdsa.PrivateKey) string {
		return sign(signer, "trust-mark-delegation+jwt", jwt.MapClaims{
			"iss": owner, "sub": subject, "trust_mark_type": markType, "iat": now - 1, "exp": now + 90,
		})
	}
	makeMark := func(iss, sub, markType, delegate string) string {
		return sign(issuerKey, "trust-mark+jwt", jwt.MapClaims{
			"iss": iss, "sub": sub, "trust_mark_type": markType, "iat": now, "delegation": delegate,
		})
	}
	rpStatement := statement(anchorKey, rpKey, anchor, entity, nil)
	issuerStatement := statement(anchorKey, issuerKey, anchor, issuer, nil)
	issuerConfig := statement(issuerKey, issuerKey, issuer, issuer, jwt.MapClaims{
		"authority_hints": []string{anchor},
		"metadata":        map[string]any{"federation_entity": map[string]any{"federation_trust_mark_status_endpoint": server.URL + "/status"}},
	})
	mux.HandleFunc("/issuer/.well-known/openid-federation", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(issuerConfig))
	})
	mux.HandleFunc("/fetch", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("sub") {
		case issuer:
			_, _ = w.Write([]byte(issuerStatement))
		case entity:
			_, _ = w.Write([]byte(rpStatement))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	for _, tc := range []struct {
		name, issuer, subject, kind, delegation, status string
		stale, mismatch, remoteFailure, wrongSignature  bool
		wantOK                                          bool
	}{
		{name: "active delegated", wantOK: true},
		{name: "unauthorized issuer", issuer: owner},
		{name: "wrong subject", subject: owner},
		{name: "wrong type", kind: kind + "/other"},
		{name: "bad delegation", delegation: delegation(owner, kind, ownerKey)},
		{name: "wrong owner key", delegation: delegation(issuer, kind, issuerKey)},
		{name: "inactive", status: "revoked"},
		{name: "stale", stale: true},
		{name: "different instance", mismatch: true},
		{name: "wrong status signer", wrongSignature: true},
		{name: "remote failure", remoteFailure: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fallback := func(value, def string) string {
				if value == "" {
					return def
				}
				return value
			}
			mark := makeMark(fallback(tc.issuer, issuer), fallback(tc.subject, entity), fallback(tc.kind, kind),
				fallback(tc.delegation, delegation(issuer, kind, ownerKey)))
			anchorConfig := statement(anchorKey, anchorKey, anchor, anchor, jwt.MapClaims{
				"trust_mark_issuers": map[string][]string{kind: {issuer}},
				"trust_mark_owners":  map[string]any{kind: map[string]any{"sub": owner, "jwks": keys(ownerKey)}},
				"metadata":           map[string]any{"federation_entity": map[string]any{"federation_fetch_endpoint": server.URL + "/fetch"}},
			})
			rpConfig := statement(rpKey, rpKey, entity, entity, jwt.MapClaims{
				"authority_hints": []string{anchor},
				"trust_marks":     []map[string]string{{"trust_mark_type": kind, "trust_mark": mark}},
				"metadata": map[string]any{rpEntityType: map[string]any{
					"redirect_uris": []string{entity + "/callback"}, "scope": "openid", "jwks": keys(rpKey),
				}},
			})
			// Route each subtest against its own immutable handler and fixture
			// responses without replacing handlers serving concurrent requests.
			client := server.Client()
			direct := client.Transport
			fixture := *client
			fixture.Transport = markRoundTripper(func(req *http.Request) (*http.Response, error) {
				switch req.URL.Path {
				case "/anchor/.well-known/openid-federation", "/rp/.well-known/openid-federation", "/status":
					rec := httptest.NewRecorder()
					switch req.URL.Path {
					case "/anchor/.well-known/openid-federation":
						_, _ = rec.WriteString(anchorConfig)
					case "/rp/.well-known/openid-federation":
						_, _ = rec.WriteString(rpConfig)
					case "/status":
						if tc.remoteFailure {
							rec.WriteHeader(http.StatusServiceUnavailable)
							break
						}
						require.Equal(t, http.MethodPost, req.Method)
						require.NoError(t, req.ParseForm())
						require.Equal(t, mark, req.Form.Get("trust_mark"))
						issued, subject, signer := now, mark, issuerKey
						if tc.stale {
							issued -= 90
						}
						if tc.mismatch {
							subject = "different-mark"
						}
						if tc.wrongSignature {
							signer = ownerKey
						}
						rec.Header().Set("Content-Type", "application/trust-mark-status-response+jwt")
						_, _ = rec.WriteString(sign(signer, "trust-mark-status-response+jwt", jwt.MapClaims{
							"iss": issuer, "iat": issued, "trust_mark": subject, "status": fallback(tc.status, "active"),
						}))
					}
					return rec.Result(), nil
				default:
					return direct.RoundTrip(req)
				}
			})
			resolver := NewResolver([]string{anchor}).WithHTTPClient(&fixture)
			resolver.requiredRPMarks = []string{kind}
			resolved, resolveErr := resolver.resolveEntity(t.Context(), entity, []string{anchor}, []string{rpEntityType}, nil, nil)
			require.NoError(t, resolveErr)
			if tc.wantOK {
				require.Len(t, resolved.Marks, 1)
				require.Equal(t, mark, resolved.Marks[0]["trust_mark"])
				require.LessOrEqual(t, resolved.Chain.ExpiresAt, now+60)
			} else {
				require.Empty(t, resolved.Marks)
				_, resolveErr = resolver.resolveEntity(t.Context(), entity, []string{anchor}, []string{rpEntityType}, []string{kind}, nil)
				require.ErrorContains(t, resolveErr, "required Trust Mark")
			}
			data, err := resolver.ValidateByEntityID(t.Context(), entity)
			if !tc.wantOK {
				require.ErrorContains(t, err, "required Trust Mark")
				return
			}
			require.NoError(t, err)
			require.LessOrEqual(t, data.ExpiresAt, now+60)
			_, err = json.Marshal(data)
			require.NoError(t, err)
		})
	}
}

type markRoundTripper func(*http.Request) (*http.Response, error)

func (f markRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
