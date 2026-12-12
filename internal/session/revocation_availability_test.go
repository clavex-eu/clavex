package session

import (
	"context"
	"github.com/stretchr/testify/require"
	"testing"
)

func TestRevocationUnavailableReturnsError(t *testing.T) {
	for _, store := range []*Store{nil, NewStore(nil)} {
		revoked, err := store.IsRevoked(context.Background(), "jti")
		require.Error(t, err)
		require.False(t, revoked)
	}
}
