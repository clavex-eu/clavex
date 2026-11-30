package worker

import (
	"context"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/clavex-eu/clavex/internal/capability"
	"github.com/clavex-eu/clavex/internal/license"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

type policyResolver struct{ before func() }

func (r policyResolver) LookupCNAME(context.Context, string) (string, error) {
	if r.before != nil {
		r.before()
	}
	return "edge.example.invalid", nil
}
func TestR5CPendingWorkerPolicy(t *testing.T) {
	dsn := os.Getenv("R5C_WORKER_DSN")
	if dsn == "" {
		t.Skip("separate owned R5C worker schema195 database required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cfg, err := pgxpool.ParseConfig(dsn)
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(cfg.ConnConfig.Database, "clavex_r5c_worker"))
	cfg.ConnConfig.RuntimeParams["search_path"] = "identity,sessions,audit,public"
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	require.NoError(t, err)
	defer pool.Close()
	var v int
	var dirty bool
	require.NoError(t, pool.QueryRow(ctx, `SELECT version,dirty FROM public.schema_migrations`).Scan(&v, &dirty))
	require.Equal(t, 195, v)
	require.False(t, dirty)
	org, err := repository.NewOrgRepository(pool).Create(ctx, "Owned worker", "r5c-"+uuid.NewString(), nil)
	require.NoError(t, err)
	defer pool.Exec(context.Background(), `DELETE FROM organizations WHERE id=$1`, org.ID)
	repo := repository.NewCustomDomainRepository(pool)
	d, err := repo.Create(ctx, org.ID, "worker-"+uuid.NewString()+".example.invalid")
	require.NoError(t, err)
	var state atomic.Pointer[license.State]
	state.Store(&license.State{Tier: "community"})
	policy := capability.New(func() license.State { return *state.Load() })
	verifyPendingDomains(ctx, pool, policyResolver{}, "edge.example.invalid", policy, nil)
	got, err := repo.GetForOrg(ctx, d.ID, org.ID)
	require.NoError(t, err)
	require.Equal(t, "pending", got.Status)
	state.Store(&license.State{Tier: "business", Valid: true, LicenseExpiresAt: time.Now().Add(time.Hour)})
	verifyPendingDomains(ctx, pool, policyResolver{before: func() { state.Store(&license.State{Tier: "community", Authority: "cleared"}) }}, "edge.example.invalid", policy, nil)
	got, err = repo.GetForOrg(ctx, d.ID, org.ID)
	require.NoError(t, err)
	require.Equal(t, "pending", got.Status)
	state.Store(&license.State{Tier: "business", Valid: true, LicenseExpiresAt: time.Now().Add(time.Hour)})
	var invalidated atomic.Int32
	verifyPendingDomains(ctx, pool, policyResolver{}, "edge.example.invalid", policy, func(context.Context, string) { invalidated.Add(1) })
	got, err = repo.GetForOrg(ctx, d.ID, org.ID)
	require.NoError(t, err)
	require.Equal(t, "active", got.Status)
	require.EqualValues(t, 1, invalidated.Load())
	// A failed/inactive row is never a candidate even on licence recovery.
	require.NoError(t, repo.SetFailed(ctx, d.ID))
	verifyPendingDomains(ctx, pool, policyResolver{}, "edge.example.invalid", policy, nil)
	got, err = repo.GetForOrg(ctx, d.ID, org.ID)
	require.NoError(t, err)
	require.Equal(t, "failed", got.Status)
}
