package customdomain

import (
	"context"
	"encoding/json"
	"github.com/clavex-eu/clavex/internal/capability"
	"github.com/clavex-eu/clavex/internal/license"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"os"
	"testing"
)

// This is a typed-policy, owned DNS-fixture setup, not official native licence acceptance.
func TestR5C1PrepareAvailabilityFixture(t *testing.T) {
	file := os.Getenv("R5C1_PERF_FIXTURE")
	if file == "" {
		t.Skip("owned performance fixture output required")
	}
	ctx, pool, _ := ownedDB(t)
	org, err := repository.NewOrgRepository(pool).Create(ctx, "Owned availability fixture", "r5c1-"+uuid.NewString(), nil)
	require.NoError(t, err)
	svc := New(repository.NewCustomDomainRepository(pool), capability.New(func() license.State { return paid("business") }), resolveFunc(func(context.Context, string) (string, error) { return "edge.example.invalid", nil }), "edge.example.invalid", nil)
	d, err := svc.Create(ctx, org.ID, "r5c1-"+uuid.NewString()+".example.invalid")
	require.NoError(t, err)
	d, err = svc.Verify(ctx, org.ID, d.ID)
	require.NoError(t, err)
	require.Equal(t, "active", d.Status)
	raw, err := json.Marshal(map[string]string{"host": d.Domain, "org": org.ID.String(), "domain": d.ID.String(), "boundary": "typed policy; owned DNS fixture; real service creation/verification"})
	require.NoError(t, err)
	f, err := os.OpenFile(file, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	require.NoError(t, err)
	defer f.Close()
	_, err = f.Write(raw)
	require.NoError(t, err)
}
