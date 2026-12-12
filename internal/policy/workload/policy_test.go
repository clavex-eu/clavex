package workload

import (
	"encoding/json"
	"github.com/clavex-eu/clavex/internal/models"
	"github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/stretchr/testify/require"
	"testing"
)

func TestWorkloadExactBindings(t *testing.T) {
	p := &models.JWTBearerWorkloadPolicy{MaxAssertionLifetimeSeconds: 300, MaxTokenTTLSeconds: 120, Bindings: []models.JWTBearerWorkloadBinding{
		{Subject: "repo:owner/project:environment:prod", ClientID: "deploy", Claims: map[string]string{"repository": "owner/project", "ref": "refs/heads/main", "environment": "prod"}, Scopes: []string{"read"}},
		{Subject: "other", ClientID: "deploy", Scopes: []string{"admin"}},
	}}
	require.NoError(t, ValidateWorkloadTrust(nil, p))
	tok, err := jwt.NewBuilder().Subject(p.Bindings[0].Subject).Claim("repository", "owner/project").Claim("ref", "refs/heads/main").Claim("environment", "prod").Build()
	require.NoError(t, err)
	require.True(t, AuthoriseWorkload(p, tok, "deploy", "read"))
	require.False(t, AuthoriseWorkload(p, tok, "deploy", "read admin"), "bindings must not combine permissions")
	require.False(t, AuthoriseWorkload(p, tok, "other-client", "read"))
	for _, claim := range []string{"repository", "ref", "environment"} {
		original, _ := tok.Get(claim)
		require.NoError(t, tok.Set(claim, "other"))
		require.False(t, AuthoriseWorkload(p, tok, "deploy", "read"))
		require.NoError(t, tok.Set(claim, original))
	}
	require.NoError(t, tok.Remove("environment"))
	require.False(t, AuthoriseWorkload(p, tok, "deploy", "read"))
	p.Bindings[0].Subject = "*"
	require.Error(t, ValidateWorkloadTrust(nil, p))
}

func TestWorkloadMappingAndIdentity(t *testing.T) {
	for _, target := range []string{"iss", "sub", "aud", "exp", "nbf", "iat", "jti", "org_id", "client_id", "token_type", "scope", "azp", "act", "cnf", "roles", "realm_access", "is_admin", "email_verified"} {
		require.Error(t, ValidateWorkloadTrust(map[string]string{"attacker": target}, nil), target)
	}
	require.NoError(t, ValidateWorkloadTrust(map[string]string{"repository": "ext_repository"}, nil))
	require.Error(t, ValidateWorkloadTrust(map[string]string{"a": "ext_same", "b": "ext_same"}, nil))
	require.NotEqual(t, ExternalSubject("org", "issuer-a", "same"), ExternalSubject("org", "issuer-b", "same"))
	require.NotEqual(t, ExternalSubject("org", "issuer-a", "same"), ExternalSubject("other-org", "issuer-a", "same"))
	require.NotEqual(t, "user-uuid", ExternalSubject("org", "issuer-a", "user-uuid"))
	require.Equal(t, ExternalSubject("org", "issuer-a", "same"), ExternalSubject("org", "issuer-a", "same"))
}

func TestWorkloadPolicyRejectsUnknownFields(t *testing.T) {
	for _, raw := range []string{
		`{"max_assertion_lifetime_seconds":300,"max_token_ttl_seconds":120,"bindingz":[]}`,
		`{"max_assertion_lifetime_seconds":300,"max_token_ttl_seconds":120,"bindings":[{"subject":"exact","client_id":"deploy","repository":"owner/project"}]}`,
	} {
		var p models.JWTBearerWorkloadPolicy
		require.Error(t, json.Unmarshal([]byte(raw), &p))
	}
}
