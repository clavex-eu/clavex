package handler

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"encoding/json"
	"testing"

	"github.com/clavex-eu/clavex/internal/models"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/stretchr/testify/require"
)

func TestEnterpriseBrokerEntraTenantBoundaries(t *testing.T) {
	const tenant = "11111111-1111-4111-8111-111111111111"
	const base = "https://login.microsoftonline.com/" + tenant
	endpoint := "https://graph.microsoft.com/oidc/userinfo"
	p := models.IdentityProvider{ProviderType: "microsoft", AuthorizationURL: base + "/oauth2/v2.0/authorize", TokenURL: base + "/oauth2/v2.0/token", UserinfoURL: &endpoint}
	policy := repository.NationalBrokerPolicy{Issuer: base + "/v2.0"}
	require.True(t, brokerTrustCompatible(&p, policy))
	require.True(t, brokerTenantClaimMatches("microsoft", policy.Issuer, tenant))
	require.False(t, brokerTenantClaimMatches("microsoft", policy.Issuer, "22222222-2222-4222-8222-222222222222"))
	require.False(t, brokerTenantClaimMatches("microsoft", policy.Issuer, ""))
	p.TokenURL = "https://login.microsoftonline.com/common/oauth2/v2.0/token"
	require.False(t, brokerTrustCompatible(&p, policy))
}

func TestEnterpriseBrokerStableOAuthIdentifiers(t *testing.T) {
	for _, sample := range []struct{ scheme, doc, subject string }{
		{"github", `{"id":9007199254740993,"login":"mutable"}`, "9007199254740993"},
		{"twitter", `{"data":{"id":"8123456","username":"mutable"}}`, "8123456"},
		{"bitbucket", `{"account_id":"immutable","uuid":"unrelated"}`, "immutable"},
		{"naver", `{"response":{"id":"scoped-account","nickname":"mutable"}}`, "scoped-account"},
	} {
		t.Run(sample.scheme, func(t *testing.T) {
			var raw map[string]any
			require.NoError(t, brokerJSON([]byte(sample.doc), &raw))
			subject, err := oauthAccountSubject(raw, oauthAccounts[sample.scheme].path)
			require.NoError(t, err)
			require.Equal(t, sample.subject, subject)
		})
	}
	_, err := oauthAccountSubject(map[string]any{"id": json.Number("1e10")}, []string{"id"})
	require.ErrorIs(t, err, errNationalBrokerProof)
	_, err = oauthAccountSubject(map[string]any{"login": "mutable"}, []string{"id"})
	require.ErrorIs(t, err, errNationalBrokerProof)
	var raw map[string]any
	require.ErrorIs(t, brokerJSON([]byte(`{"data":{"id":"first","id":"second"}}`), &raw), errNationalBrokerProof)
}

func TestEnterpriseBrokerLegacyClaimAndRolePolicy(t *testing.T) {
	field := "groups"
	reg := &models.IdentityProvider{ProviderType: "oidc", EmailClaim: "email", RolesClaim: &field, RoleClaimMappings: map[string]string{"upstream-group": "application-role"}}
	profile := map[string]any{"email": "person@example.test", "groups": []any{"unknown", "upstream-group", "upstream-group", 42}}
	require.Empty(t, verifiedBrokerEmail(reg, profile, nationalBrokerClaims{}))
	signed := nationalBrokerClaims{Signed: map[string]any{"email": "person@example.test", "email_verified": true}}
	require.Equal(t, "person@example.test", verifiedBrokerEmail(reg, profile, signed))
	signed.Signed["email"] = "other@example.test"
	require.Empty(t, verifiedBrokerEmail(reg, profile, signed))
	require.Equal(t, []string{"application-role"}, brokerMappedRoles(reg, profile))
}

func TestEnterpriseBrokerNotionOwner(t *testing.T) {
	p := &models.IdentityProvider{ProviderType: "notion", ClientID: "fixture-connector", TokenURL: "https://api.notion.com/v1/oauth/token"}
	owner := `{"id":"fixture-bot","type":"bot","bot":{"owner":{"type":"user","user":{"id":"immutable-owner","type":"person","person":{"email":"current@example.test"}}}}}`
	for _, sample := range []struct {
		name, profile string
		valid         bool
	}{
		{"person", owner, true},
		{"wrong-bot", strings.Replace(owner, "fixture-bot", "second-bot", 1), false},
		{"workspace-owner", strings.Replace(owner, `"type":"user"`, `"type":"workspace"`, 1), false},
	} {
		t.Run(sample.name, func(t *testing.T) {
			client := &http.Client{Transport: brokerFixtureTransport(func(req *http.Request) (*http.Response, error) {
				var body string
				switch req.URL.Path {
				case "/v1/oauth/token":
					id, secret, ok := req.BasicAuth()
					require.True(t, ok && id == p.ClientID && secret == "fixture-secret")
					var exchange map[string]string
					require.NoError(t, json.NewDecoder(req.Body).Decode(&exchange))
					require.Equal(t, "authorization_code", exchange["grant_type"])
					body = `{"access_token":"fixture-access","token_type":"bearer","bot_id":"fixture-bot"}`
				case "/v1/users/me":
					require.Equal(t, "Bearer fixture-access", req.Header.Get("Authorization"))
					body = sample.profile
				default:
					t.Fatal("unexpected upstream endpoint")
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
			})}
			claims, _, err := authenticateOAuthAccount(t.Context(), client, p, oauthAccounts["notion"], "fixture-code", "fixture-secret", "https://sp.example.test/cb", "")
			if sample.valid {
				require.NoError(t, err)
				require.Equal(t, "immutable-owner", claims.Subject)
			} else {
				require.ErrorIs(t, err, errNationalBrokerProof)
			}
		})
	}
}

func TestEnterpriseBrokerAppleUsesVerifiedTokenOnly(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)
	now := time.Now()
	token, err := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{"sub": "apple-pairwise-account", "iss": "https://appleid.apple.com",
		"aud": "apple-service-id", "nonce": "fresh", "iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "email": "account@example.test", "email_verified": "true"}).SignedString(key)
	require.NoError(t, err)
	client := &http.Client{Transport: brokerFixtureTransport(func(req *http.Request) (*http.Response, error) {
		require.Equal(t, "/auth/token", req.URL.Path)
		require.NoError(t, req.ParseForm())
		require.Equal(t, "fixture-secret", req.Form.Get("client_secret"))
		raw, err := json.Marshal(map[string]string{"id_token": token, "access_token": "fixture-token", "token_type": "bearer"})
		require.NoError(t, err)
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(raw)), Header: make(http.Header)}, nil
	})}
	reg := &models.IdentityProvider{ProviderType: "apple", TokenURL: "https://appleid.apple.com/auth/token", ClientID: "apple-service-id", EmailClaim: "email"}
	policy := repository.NationalBrokerPolicy{Issuer: "https://appleid.apple.com", Algorithm: "ES256", PublicKeyPEM: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))}
	claims, profile, err := verifiedNationalBrokerResponse(t.Context(), client, reg, policy, "fixture-code", "fixture-secret", "https://sp.example.test/cb", "verifier", "fresh", now, false)
	require.NoError(t, err)
	require.Equal(t, "apple-pairwise-account", claims.Subject)
	require.Equal(t, "account@example.test", verifiedBrokerEmail(reg, profile, claims))
}
