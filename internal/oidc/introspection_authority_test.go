package oidc

import (
	"context"
	"errors"
	"testing"

	"github.com/clavex-eu/clavex/internal/session"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

type introspectionAuthority struct {
	redis.UniversalClient
	revoked int64
	err     error
}

func (a introspectionAuthority) Exists(ctx context.Context, keys ...string) *redis.IntCmd {
	return redis.NewIntResult(a.revoked, a.err)
}

func TestIntrospectRequiresAvailableRevocationAuthority(t *testing.T) {
	tc := newTestTokenConfig(t)
	raw, _, err := tc.IssueAccessToken("owned-client", "read", nil, nil, nil)
	require.NoError(t, err)
	for _, tt := range []struct {
		name    string
		revoked int64
		err     error
		active  bool
	}{
		{"available", 0, nil, true},
		{"revoked", 1, nil, false},
		{"unavailable", 0, errors.New("isolated authority failure"), false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := Introspect(context.Background(), raw, tc, session.NewStore(introspectionAuthority{revoked: tt.revoked, err: tt.err}))
			require.Equal(t, tt.active, got.Active)
		})
	}
}
