package customdomain

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/clavex-eu/clavex/internal/capability"
	cryptoutil "github.com/clavex-eu/clavex/internal/crypto"
	"github.com/clavex-eu/clavex/internal/license"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

// Typed post-verification snapshots test commercial admission, never official
// signature acceptance. No trust key or production checker is replaced.
type memoryStore struct {
	mu   sync.Mutex
	rows map[uuid.UUID]repository.CustomDomain
}

func (m *memoryStore) Create(_ context.Context, org uuid.UUID, host string) (*repository.CustomDomain, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d := repository.CustomDomain{ID: uuid.New(), OrgID: org, Domain: host, Status: "pending"}
	m.rows[d.ID] = d
	return &d, nil
}
func (m *memoryStore) GetForOrg(_ context.Context, id, org uuid.UUID) (*repository.CustomDomain, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.rows[id]
	if !ok || d.OrgID != org {
		return nil, pgx.ErrNoRows
	}
	return &d, nil
}
func (m *memoryStore) MutateLocked(_ context.Context, id, org uuid.UUID, host string, f func(*repository.CustomDomain) (repository.DomainMutation, error)) (*repository.CustomDomain, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.rows[id]
	if !ok || d.OrgID != org || d.Domain != host {
		return nil, pgx.ErrNoRows
	}
	v, err := f(&d)
	if err != nil {
		return nil, err
	}
	switch v.Kind {
	case "activate":
		d.Status = "active"
	case "failed":
		d.Status = "failed"
	case "delete":
		delete(m.rows, id)
		return &d, nil
	}
	m.rows[id] = d
	return &d, nil
}

type resolveFunc func(context.Context, string) (string, error)

func (f resolveFunc) LookupCNAME(ctx context.Context, h string) (string, error) { return f(ctx, h) }
func paid(tier string) license.State {
	return license.State{Valid: true, Tier: tier, LicenseExpiresAt: time.Now().Add(time.Hour)}
}
func TestR5CPolicyStates(t *testing.T) {
	ctx := context.Background()
	org := uuid.New()
	for _, tc := range []struct {
		name string
		s    license.State
		want bool
	}{
		{"community", license.State{Tier: "community"}, false}, {"business", paid("business"), true}, {"enterprise", paid("enterprise"), true},
		{"invalid signed state", license.State{Tier: "business", Valid: false}, false}, {"expired", license.State{Tier: "business", Valid: true, LicenseExpiresAt: time.Now().Add(-time.Second)}, false},
		{"confirmed clear", license.State{Tier: "community", Authority: "cleared"}, false}, {"stale restrictive", license.State{Tier: "community", Stale: true, AuthBlocked: true}, false},
		{"stale verified paid", func() license.State { s := paid("business"); s.Stale = true; return s }(), true},
		{"SQL failure no accepted authority", license.State{Stale: true, Authority: "unknown"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := &memoryStore{rows: map[uuid.UUID]repository.CustomDomain{}}
			svc := New(m, capability.New(func() license.State { return tc.s }), resolveFunc(func(context.Context, string) (string, error) { return "edge.example.invalid", nil }), "edge.example.invalid", nil)
			_, err := svc.Create(ctx, org, "owned.example.invalid")
			if tc.want {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, ErrBusinessRequired)
				require.Empty(t, m.rows)
			}
		})
	}
}
func TestR5CHostnames(t *testing.T) {
	for _, host := range []string{"", "localhost", "127.0.0.1", "*.example.invalid", "https://x.example.invalid", "x.example.invalid/path", "x..invalid", "-x.example.invalid", "x-.example.invalid", "x.example.invalid.", "x@host.invalid", "x\\host.invalid", "x.example.invalid\nother"} {
		_, err := NormalizeHostname(host)
		require.ErrorIs(t, err, ErrHostname)
	}
	got, err := NormalizeHostname("  AUTH.Example.Invalid ")
	require.NoError(t, err)
	require.Equal(t, "auth.example.invalid", got)
}
func TestR5CDowngradeDuringDNS(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	org := uuid.New()
	m := &memoryStore{rows: map[uuid.UUID]repository.CustomDomain{}}
	d, _ := m.Create(ctx, org, "owned.example.invalid")
	var state atomic.Pointer[license.State]
	s := paid("business")
	state.Store(&s)
	started, release := make(chan struct{}), make(chan struct{})
	svc := New(m, capability.New(func() license.State { return *state.Load() }), resolveFunc(func(ctx context.Context, _ string) (string, error) {
		close(started)
		select {
		case <-release:
			return "edge.example.invalid", nil
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}), "edge.example.invalid", nil)
	done := make(chan error, 1)
	go func() { _, err := svc.Verify(ctx, org, d.ID); done <- err }()
	<-started
	state.Store(&license.State{Tier: "community", Authority: "cleared"})
	close(release)
	require.ErrorIs(t, <-done, ErrBusinessRequired)
	current, _ := m.GetForOrg(ctx, d.ID, org)
	require.Equal(t, "pending", current.Status)
}
func TestR5CExpiryBeforeAdmission(t *testing.T) {
	ctx := context.Background()
	org := uuid.New()
	m := &memoryStore{rows: map[uuid.UUID]repository.CustomDomain{}}
	d, _ := m.Create(ctx, org, "owned.example.invalid")
	s := paid("business")
	s.LicenseExpiresAt = time.Now().Add(80 * time.Millisecond)
	svc := New(m, capability.New(func() license.State { return s }), resolveFunc(func(context.Context, string) (string, error) {
		<-time.After(time.Until(s.LicenseExpiresAt) + time.Millisecond)
		return "edge.example.invalid", nil
	}), "edge.example.invalid", nil)
	_, err := svc.Verify(ctx, org, d.ID)
	require.ErrorIs(t, err, ErrBusinessRequired)
	current, _ := m.GetForOrg(ctx, d.ID, org)
	require.Equal(t, "pending", current.Status)
}
func TestR5CContinuityAndRecovery(t *testing.T) {
	ctx := context.Background()
	org := uuid.New()
	m := &memoryStore{rows: map[uuid.UUID]repository.CustomDomain{}}
	d, _ := m.Create(ctx, org, "owned.example.invalid")
	m.rows[d.ID] = repository.CustomDomain{ID: d.ID, OrgID: org, Domain: d.Domain, Status: "active"}
	var state atomic.Pointer[license.State]
	state.Store(&license.State{Tier: "community"})
	resolver := resolveFunc(func(context.Context, string) (string, error) { return "edge.example.invalid", nil })
	svc := New(m, capability.New(func() license.State { return *state.Load() }), resolver, "edge.example.invalid", nil)
	_, err := svc.Verify(ctx, org, d.ID)
	require.NoError(t, err)
	_, err = svc.Verify(ctx, uuid.New(), d.ID)
	require.ErrorIs(t, err, pgx.ErrNoRows)
	require.ErrorIs(t, svc.Delete(ctx, org, d.ID, nil), ErrFallbackRequired)
	require.NoError(t, svc.Delete(ctx, org, d.ID, func(*repository.CustomDomain) error { return nil }))
	_, err = svc.Verify(ctx, org, d.ID)
	require.ErrorIs(t, err, pgx.ErrNoRows)
	s := paid("business")
	state.Store(&s)
	_, err = svc.Create(ctx, org, "new.example.invalid")
	require.NoError(t, err)
}
func TestR5CWorkerDoesNotResurrectFailed(t *testing.T) {
	ctx := context.Background()
	org := uuid.New()
	m := &memoryStore{rows: map[uuid.UUID]repository.CustomDomain{}}
	d, _ := m.Create(ctx, org, "owned.example.invalid")
	m.rows[d.ID] = repository.CustomDomain{ID: d.ID, OrgID: org, Domain: d.Domain, Status: "failed"}
	svc := New(m, capability.New(func() license.State { return paid("business") }), resolveFunc(func(context.Context, string) (string, error) {
		return "", errors.New("must not resolve deliberately inactive host")
	}), "edge.example.invalid", nil)
	out, err := svc.VerifyPending(ctx, org, d.ID)
	require.NoError(t, err)
	require.Equal(t, "failed", out.Status)
}

func TestR5CTLSOwnershipRevocation(t *testing.T) {
	for _, mode := range []string{"replace", "revert", "resolver unavailable"} {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			org := uuid.New()
			m := &memoryStore{rows: map[uuid.UUID]repository.CustomDomain{}}
			d, _ := m.Create(ctx, org, "owned.example.invalid")
			d.Status = "active"
			m.rows[d.ID] = *d
			svc := New(m, capability.New(func() license.State { return license.State{Tier: "community"} }), resolveFunc(func(context.Context, string) (string, error) {
				if mode == "resolver unavailable" {
					return "", errors.New("owned resolver unavailable")
				}
				return "other.example.invalid", nil
			}), "edge.example.invalid", nil)
			var err error
			if mode == "revert" {
				err = svc.RevertCertificate(ctx, org, d.ID)
			} else {
				cert, key := ownedCert(t, d.Domain)
				_, err = svc.StoreCertificate(ctx, org, d.ID, cert, key, cryptoutil.NewEncryptor(uuid.NewString()))
			}
			current, readErr := m.GetForOrg(ctx, d.ID, org)
			require.NoError(t, readErr)
			if mode == "resolver unavailable" {
				require.ErrorIs(t, err, ErrOwnershipUnavailable)
				require.Equal(t, "active", current.Status)
			} else {
				require.ErrorIs(t, err, ErrOwnership)
				require.Equal(t, "failed", current.Status)
			}
		})
	}
}
