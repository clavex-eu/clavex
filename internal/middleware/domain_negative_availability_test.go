package middleware

import (
	"context"
	"encoding/json"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/labstack/echo/v4"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
	"net/http"
	"net/http/httptest"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Read-only application resolver probes; only isolated Redis hints are written.
func TestDomainAvailNegativeLookups(t *testing.T) {
	out := os.Getenv("DOMAIN_AVAIL_NEGATIVE_OUTPUT")
	if out == "" {
		t.Skip("owned negative-lookup measurement output required")
	}
	cfg, err := pgxpool.ParseConfig(os.Getenv("R5C_TEST_DSN"))
	require.NoError(t, err)
	require.Equal(t, "clavex_r5c_perf", cfg.ConnConfig.Database)
	cfg.MaxConns = 8
	cfg.ConnConfig.RuntimeParams["search_path"] = "identity,public"
	pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
	require.NoError(t, err)
	defer pool.Close()
	rdb := redis.NewClient(&redis.Options{Addr: os.Getenv("R5C_REDIS_ADDR")})
	defer rdb.Close()
	host := "absent-" + uuid.NewString() + ".example.invalid"
	key := "clavex:custom_domain:" + host
	defer rdb.Del(context.Background(), key)
	e := echo.New()
	resolver := NewCustomDomainResolver(repository.NewCustomDomainRepository(pool), rdb)
	if closer, ok := any(resolver).(interface{ Close() }); ok {
		defer closer.Close()
	}
	e.Use(resolver.Middleware())
	e.GET("/probe", func(c echo.Context) error {
		if GetCustomDomainOrgID(c) != uuid.Nil {
			return c.NoContent(500)
		}
		return c.NoContent(204)
	})
	server := httptest.NewServer(e)
	defer server.Close()
	client := http.Client{Timeout: time.Second}
	defer client.CloseIdleConnections()
	stats := func() (int64, float64) {
		var calls int64
		var ms float64
		err := pool.QueryRow(context.Background(), `SELECT COALESCE(sum(calls),0)::bigint,COALESCE(sum(total_exec_time),0)::double precision FROM pg_stat_statements WHERE dbid=(SELECT oid FROM pg_database WHERE datname=current_database()) AND query LIKE '%FROM org_custom_domains WHERE domain%' AND query NOT LIKE '%pg_stat_statements%'`).Scan(&calls, &ms)
		require.NoError(t, err)
		return calls, ms
	}
	measure := func(name string, n, concurrency int, cold bool) map[string]any {
		require.NoError(t, rdb.Set(context.Background(), key, "__not_found__", 30*time.Second).Err())
		calls, ms := stats()
		before := pool.Stat()
		var index, success, failed atomic.Int64
		var mu sync.Mutex
		var latency []float64
		var wg sync.WaitGroup
		start := time.Now()
		for i := 0; i < concurrency; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					if index.Add(1) > int64(n) {
						return
					}
					if cold {
						_ = rdb.Del(context.Background(), key).Err()
					}
					req, _ := http.NewRequest("GET", server.URL+"/probe", nil)
					req.Host = host
					at := time.Now()
					res, err := client.Do(req)
					duration := float64(time.Since(at).Microseconds()) / 1000
					if err != nil {
						failed.Add(1)
					} else {
						if res.StatusCode == 204 {
							success.Add(1)
						} else {
							failed.Add(1)
						}
						res.Body.Close()
					}
					mu.Lock()
					latency = append(latency, duration)
					mu.Unlock()
				}
			}()
		}
		wg.Wait()
		elapsed := time.Since(start)
		afterCalls, afterMS := stats()
		sort.Float64s(latency)
		percentile := func(p float64) float64 { return latency[int(float64(len(latency)-1)*p)] }
		delta := afterCalls - calls
		mean := 0.0
		if delta > 0 {
			mean = (afterMS - ms) / float64(delta)
		}
		return map[string]any{"name": name, "samples": n, "concurrency": concurrency, "cold": cold, "p50_ms": percentile(.5), "p95_ms": percentile(.95), "p99_ms": percentile(.99), "success": success.Load(), "errors": failed.Load(), "successful_rps": float64(success.Load()) / elapsed.Seconds(), "sql_calls": delta, "sql_mean_execution_ms": mean, "pool_empty_acquires": pool.Stat().EmptyAcquireCount() - before.EmptyAcquireCount(), "pool_acquire_wait_ms": float64((pool.Stat().AcquireDuration() - before.AcquireDuration()).Microseconds()) / 1000}
	}
	results := []map[string]any{measure("warm negative serial", 500, 1, false), measure("warm negative concurrent", 1000, 16, false), measure("cold negative serial", 100, 1, true)}
	for _, r := range results {
		require.Equal(t, int64(0), r["errors"])
	}
	data, err := json.MarshalIndent(map[string]any{"source_label": os.Getenv("R5C1_SOURCE_LABEL"), "results": results, "negative_ttl_seconds": 30, "scope": "actual middleware; unknown host returns no tenant context, probe204 is not a global product status", "query_filter": strings.TrimSpace("FROM org_custom_domains WHERE domain")}, "", "  ")
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(out, data, 0600))
}
