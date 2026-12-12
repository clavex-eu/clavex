package metrics

import (
	"context"
	"errors"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

type fixedRedisStats struct{ stats redis.PoolStats }

func (f fixedRedisStats) PoolStats() *redis.PoolStats { s := f.stats; return &s }
func TestPoolCollectorTypesUnitsAndBoundedLabels(t *testing.T) {
	cfg, err := pgxpool.ParseConfig("postgres://localhost:1/unused?pool_max_conns=2&pool_min_conns=0")
	require.NoError(t, err)
	pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
	require.NoError(t, err)
	defer pool.Close()
	registry := prometheus.NewRegistry()
	registry.MustRegister(NewPoolCollector(pool, fixedRedisStats{redis.PoolStats{Hits: 4, Misses: 2, WaitCount: 3, WaitDurationNs: 1500000, TotalConns: 2, IdleConns: 1, PendingRequests: 1}}))
	families, err := registry.Gather()
	require.NoError(t, err)
	found := map[string]bool{}
	for _, f := range families {
		require.Len(t, f.Metric, 1)
		require.Empty(t, f.Metric[0].Label)
		found[f.GetName()] = true
		switch f.GetName() {
		case "clavex_postgres_pool_connections_max":
			require.Equal(t, 2., f.Metric[0].Gauge.GetValue())
		case "clavex_redis_pool_wait_seconds_total":
			require.InDelta(t, .0015, f.Metric[0].Counter.GetValue(), 1e-10)
		case "clavex_redis_pool_pending_requests":
			require.Equal(t, 1., f.Metric[0].Gauge.GetValue())
		}
		require.NotContains(t, f.GetName(), "p95")
	}
	require.True(t, found["clavex_postgres_pool_empty_wait_seconds_total"])
	require.True(t, found["clavex_redis_pool_timeouts_total"])
}
func TestPoolAcquireTracerRecordsObservedDurationsAndOutcomes(t *testing.T) {
	tracer := PoolAcquireTracer{}
	for _, entry := range []struct {
		err     error
		outcome string
	}{{nil, "success"}, {context.Canceled, "cancelled"}, {context.DeadlineExceeded, "cancelled"}, {errors.New("private error detail"), "error"}} {
		observer := postgresAcquire.WithLabelValues(entry.outcome)
		ctx := tracer.TraceAcquireStart(context.Background(), nil, pgxpool.TraceAcquireStartData{})
		tracer.TraceAcquireEnd(ctx, nil, pgxpool.TraceAcquireEndData{Err: entry.err})
		require.NotNil(t, observer)
	}
	families, err := Registry().Gather()
	require.NoError(t, err)
	for _, f := range families {
		if f.GetName() == "clavex_postgres_pool_acquire_seconds" {
			require.Len(t, f.Metric, 3)
			for _, m := range f.Metric {
				require.Len(t, m.Label, 1)
				require.Positive(t, m.Histogram.GetSampleCount())
				require.GreaterOrEqual(t, m.Histogram.GetSampleSum(), 0.)
			}
			return
		}
	}
	t.Fatal("observed acquisition histogram absent")
}
func TestRedisDialHookPreservesConnectionAndError(t *testing.T) {
	first, second := net.Pipe()
	defer first.Close()
	defer second.Close()
	expected := errors.New("dial refused")
	for _, entry := range []struct {
		conn net.Conn
		err  error
	}{{first, nil}, {nil, expected}} {
		got, err := (RedisPoolHook{}).DialHook(func(context.Context, string, string) (net.Conn, error) { return entry.conn, entry.err })(context.Background(), "tcp", "private.invalid:6379")
		if entry.conn == nil {
			require.Nil(t, got)
		} else {
			require.Same(t, entry.conn, got)
		}
		require.ErrorIs(t, err, entry.err)
	}
}
func TestPoolAcquisitionCancellationIntegration(t *testing.T) {
	// This is a focused acquisition test only; no schema or fixture data changes.
	dsn := testPoolDSN(t)
	cfg, err := pgxpool.ParseConfig(dsn)
	require.NoError(t, err)
	cfg.MaxConns = 1
	cfg.MinConns = 0
	cfg.ConnConfig.Tracer = PoolAcquireTracer{}
	pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
	require.NoError(t, err)
	defer pool.Close()
	held, err := pool.Acquire(context.Background())
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	_, err = pool.Acquire(ctx)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.EqualValues(t, 1, pool.Stat().CanceledAcquireCount())
	held.Release()
	require.Zero(t, pool.Stat().AcquiredConns())
}

func testPoolDSN(t *testing.T) string {
	t.Helper()
	inCI := os.Getenv("CI") == "true" || os.Getenv("GITHUB_ACTIONS") == "true"
	dsn := os.Getenv("TEST_POOL_DATABASE_URL")
	if dsn == "" && inCI {
		dsn = os.Getenv("TEST_DATABASE_URL")
	}
	if dsn == "" {
		t.Skip("explicit PostgreSQL fixture required; skipped is not verified")
	}
	require.True(t, strings.Contains(dsn, "127.0.0.1:35432/") || inCI, "only explicit owned fixture or existing CI database")
	return dsn
}
