package ssf

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"testing"

	"github.com/clavex-eu/clavex/internal/models"
	"github.com/google/uuid"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/stretchr/testify/require"
)

type tenantConfigQueue struct {
	tokens []string
	org    uuid.UUID
}

func (q *tenantConfigQueue) ListPushEnabled(context.Context, uuid.UUID) ([]*models.SSFStream, error) {
	return nil, nil
}
func (q *tenantConfigQueue) ListPollEnabled(context.Context, uuid.UUID) ([]*models.SSFStream, error) {
	return []*models.SSFStream{{ID: uuid.New(), OrgID: q.org, ClientID: "receiver", EventsRequested: []string{EventCredentialChange}}}, nil
}
func (q *tenantConfigQueue) EnqueueSET(_ context.Context, _ uuid.UUID, _, token, _ string) error {
	q.tokens = append(q.tokens, token)
	return nil
}

func TestDispatcherResolvesTenantKeyForEveryEventAndFailsClosed(t *testing.T) {
	first, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	second, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	q := &tenantConfigQueue{org: uuid.New()}
	current := first
	kid := "first"
	unavailable := false
	d := NewDynamicDispatcher(q, &SETConfig{}, func(slug string) string { return "https://issuer.test/" + slug }).WithConfigResolver(func(_ context.Context, org uuid.UUID, slug string) (*SETConfig, error) {
		require.Equal(t, q.org, org)
		require.Equal(t, "tenant", slug)
		if unavailable {
			return nil, errors.New("override unavailable")
		}
		return &SETConfig{Issuer: "https://issuer.test/" + slug, PrivateKey: current, KID: kid}, nil
	})
	d.dispatch(context.Background(), q.org, "tenant", "user", EventCredentialChange, nil)
	require.Len(t, q.tokens, 1)
	_, err = jwt.Parse([]byte(q.tokens[0]), jwt.WithKey(jwa.RS256, &first.PublicKey), jwt.WithValidate(false))
	require.NoError(t, err)
	current = second
	kid = "second"
	d.dispatch(context.Background(), q.org, "tenant", "user", EventCredentialChange, nil)
	require.Len(t, q.tokens, 2)
	_, err = jwt.Parse([]byte(q.tokens[1]), jwt.WithKey(jwa.RS256, &second.PublicKey), jwt.WithValidate(false))
	require.NoError(t, err)
	_, err = jwt.Parse([]byte(q.tokens[1]), jwt.WithKey(jwa.RS256, &first.PublicKey), jwt.WithValidate(false))
	require.Error(t, err)
	unavailable = true
	d.dispatch(context.Background(), q.org, "tenant", "user", EventCredentialChange, nil)
	require.Len(t, q.tokens, 2, "failed resolution must enqueue no SET and must not reuse a cached key")
}
