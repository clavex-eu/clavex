package oidc

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func TestTokenExchangeScopeBounds(t *testing.T) {
	cases := []struct {
		name, source, request string
		client, trust         []string
		want                  string
		ok                    bool
	}{
		{"narrow", "read write", "read", []string{"read", "write"}, nil, "read", true},
		{"source escalation", "read", "read admin", []string{"read", "admin"}, nil, "", false},
		{"client escalation", "read write", "write", []string{"read"}, nil, "", false},
		{"trust escalation", "read write", "write", []string{"read", "write"}, []string{"read"}, "", false},
		{"omitted scope respects trust", "read write", "", []string{"read", "write"}, []string{"read"}, "read", true},
		{"empty client denies scopes", "read", "read", nil, nil, "", false},
		{"empty source cannot grant", "", "read", []string{"read"}, nil, "", false},
		{"empty inferred scope", "read", "", nil, nil, "", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			scope, err := ConstrainExchangeScope(c.source, c.request, c.client, c.trust)
			if c.ok {
				require.NoError(t, err)
				require.Equal(t, c.want, scope)
			} else {
				require.Error(t, err)
			}
		})
	}
}

func TestTokenExchangeRejectsUnsupportedProfilesBeforeDependencies(t *testing.T) {
	for _, typ := range []string{"", "urn:ietf:params:oauth:token-type:refresh_token", "urn:ietf:params:oauth:token-type:id_token", "urn:ietf:params:oauth:token-type:jwt"} {
		out, err := ExchangeToken(context.Background(), "client", "token", typ, "", "", nil, nil, nil, nil, nil, TokenExchangeConstraints{})
		require.Error(t, err)
		require.Nil(t, out)
	}

}

func TestTokenExchangeRequiresExplicitSecurityContext(t *testing.T) {
	tc := newTestTokenConfig(t)
	tc.AccessTokenTTL = time.Minute
	out, err := ExchangeToken(context.Background(), "client", "token", ExchangeAccessTokenType, "", "", nil, tc, tc, nil, nil, TokenExchangeConstraints{SourceOrgID: uuid.New(), TargetOrgID: uuid.New()})
	require.ErrorIs(t, err, ErrTokenExchangeUnavailable)
	require.Nil(t, out)
}
