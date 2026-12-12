package handler

import (
	"context"
	"encoding/json"
	"os"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/clavex-eu/clavex/internal/oidc"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

// Small local comparison, not an SLA or a remote-signer benchmark. This same
// test source can be copied into a disposable h0 snapshot for the baseline.
func TestDelegationGuardPerformance(t *testing.T) {
	out := os.Getenv("TEST_DELEGATION_BENCH_OUTPUT")
	if out == "" {
		t.Skip("explicit measurement output required; SKIP is not PASS")
	}
	f := newDelegationFixture(t)
	ctx := context.Background()
	cfg, err := pgxpool.ParseConfig(os.Getenv("TEST_DATABASE_URL_RUNTIME"))
	require.NoError(t, err)
	cfg.MaxConns = 4
	cfg.ConnConfig.RuntimeParams["search_path"] = "identity,sessions,audit,public"
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	require.NoError(t, err)
	defer pool.Close()
	h := NewOIDCHandler(f.handler.cfg, pool, f.handler.rdb, f.handler.tc.Keys)
	h.WithOrgSigners(oidc.NewOrgSignerCacheFromKEK(pool, [32]byte{91}, f.handler.tc.Keys))
	f.installHandler(h)
	f.approve(t)
	parent, cookies := f.loginConfidential(t)
	grant := f.consent(t, parent.AccessToken, cookies)
	var mu sync.Mutex
	issue, redeem := []float64{}, []float64{}
	sample := func() {
		start := time.Now()
		p := f.proof(t, parent.AccessToken, grant)
		d := time.Since(start).Seconds() * 1000
		start = time.Now()
		exchangeOutput(t, f.redeem(t, p))
		r := time.Since(start).Seconds() * 1000
		mu.Lock()
		issue = append(issue, d)
		redeem = append(redeem, r)
		mu.Unlock()
	}
	start := time.Now()
	for n := 0; n < 20; n++ {
		sample()
	}
	serial := time.Since(start).Seconds()
	start = time.Now()
	var wg sync.WaitGroup
	for n := 0; n < 4; n++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 5; j++ {
				sample()
			}
		}()
	}
	wg.Wait()
	concurrent := time.Since(start).Seconds()
	percentile := func(values []float64) map[string]any {
		sort.Float64s(values)
		return map[string]any{"samples": len(values), "p50_ms": values[(len(values)-1)*50/100], "p95_ms": values[(len(values)-1)*95/100], "p99_ms": values[(len(values)-1)*99/100]}
	}
	stats := pool.Stat()
	// Isolated storage-operation measurement, not HTTP RFC7009 latency.
	// Synthetic unique JTIs exercise additive denial without exposing JWTs.
	revocations := []float64{}
	for n := 0; n < 40; n++ {
		start := time.Now()
		require.NoError(t, f.handler.store.RevokeToken(ctx, uuid.NewString(), time.Minute))
		revocations = append(revocations, float64(time.Since(start).Microseconds())/1000)
	}
	result := map[string]any{"fixture": "one binding, local cached software RSA, 20 serial + 4x5 concurrent pairs", "issue": percentile(issue), "parent_revocation_store": percentile(revocations), "revocation_measurement": "40 unique synthetic JTIs; SQL/Redis store operation, excludes HTTP and JWT verification", "redeem": percentile(redeem), "serial_pairs_per_second": 20 / serial, "concurrent_pairs_per_second": 20 / concurrent, "pool_max": 4, "pool_acquire_wait_seconds": stats.AcquireDuration().Seconds(), "empty_acquires": stats.EmptyAcquireCount(), "cancelled_acquires": stats.CanceledAcquireCount(), "percentile_method": "lower-order statistic floor((n-1)*p/100)", "remote_signer": "NOT_RUN", "close_ms": "NOT_APPLICABLE_BASELINE"}
	var exists bool
	require.NoError(t, f.pool.QueryRow(ctx, `SELECT to_regclass('identity.delegation_fences') IS NOT NULL`).Scan(&exists))
	if exists {
		start = time.Now()
		_, err = f.pool.Exec(ctx, `SELECT identity.delegation_close(installation_id,lineage,epoch) FROM identity.delegation_fences WHERE epoch=$1`, f.gate.Epoch)
		require.NoError(t, err)
		result["close_ms"] = time.Since(start).Seconds() * 1000
	}
	data, err := json.MarshalIndent(result, "", "  ")
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(out, append(data, '\n'), 0600))
}
