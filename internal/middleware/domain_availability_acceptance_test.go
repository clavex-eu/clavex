package middleware

import (
	"context"
	"encoding/json"
	"github.com/clavex-eu/clavex/internal/license"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/labstack/echo/v4"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Same driver is run against both accepted trees. Probe HTTP503 means unresolved
// custom-domain context in this probe only, not a claim about every real endpoint.
func TestR5C1DomainAvailability(t *testing.T) {
	file, out := os.Getenv("R5C1_PERF_FIXTURE"), os.Getenv("R5C1_PERF_OUTPUT")
	if file == "" || out == "" {
		t.Skip("owned fixture and measurement output required")
	}
	raw, err := os.ReadFile(file)
	require.NoError(t, err)
	var f map[string]string
	require.NoError(t, json.Unmarshal(raw, &f))
	cfg, err := pgxpool.ParseConfig(os.Getenv("R5C_TEST_DSN"))
	require.NoError(t, err)
	require.True(t, (strings.HasPrefix(cfg.ConnConfig.Database, "clavex_r5c_") || (strings.HasPrefix(cfg.ConnConfig.Database, "clavex_r5c1_") || cfg.ConnConfig.Database == "clavex_r5c_perf")))
	cfg.MaxConns = 8
	cfg.ConnConfig.RuntimeParams["search_path"] = "identity,public"
	pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
	require.NoError(t, err)
	defer pool.Close()
	rdb := redis.NewClient(&redis.Options{Addr: os.Getenv("R5C_REDIS_ADDR")})
	defer rdb.Close()
	e := echo.New()
	resolver := NewCustomDomainResolver(repository.NewCustomDomainRepository(pool), rdb)
	if closer, ok := any(resolver).(interface{ Close() }); ok {
		defer closer.Close()
	}
	e.Use(resolver.Middleware())
	e.GET("/probe", func(c echo.Context) error {
		id := GetCustomDomainOrgID(c)
		if id.String() != f["org"] {
			return c.NoContent(503)
		}
		return c.NoContent(204)
	})
	app := httptest.NewServer(e)
	defer app.Close()
	client := &http.Client{Timeout: 500 * time.Millisecond}
	defer client.CloseIdleConnections()
	key := "clavex:custom_domain:" + f["host"]
	call := func() int {
		req, _ := http.NewRequest("GET", app.URL+"/probe", nil)
		req.Host = f["host"]
		res, err := client.Do(req)
		if err != nil {
			return 0
		}
		defer res.Body.Close()
		return res.StatusCode
	}
	require.NoError(t, rdb.Set(context.Background(), key, f["org"], time.Minute).Err())
	require.Equal(t, 204, call())
	var sqlCalls func() int64
	sqlCalls = func() int64 {
		var n int64
		err := pool.QueryRow(context.Background(), `SELECT COALESCE(sum(calls),0)::bigint FROM pg_stat_statements WHERE dbid=(SELECT oid FROM pg_database WHERE datname=current_database()) AND query LIKE '%FROM org_custom_domains WHERE domain%'`).Scan(&n)
		if err != nil {
			return -1
		}
		return n
	}
	redisCounts := func() map[string]int64 {
		text, _ := rdb.Info(context.Background(), "stats").Result()
		m := map[string]int64{}
		for _, line := range strings.Split(text, "\n") {
			parts := strings.SplitN(strings.TrimSpace(line), ":", 2)
			if len(parts) == 2 {
				m[parts[0]], _ = strconv.ParseInt(parts[1], 10, 64)
			}
		}
		return m
	}
	measure := func(name string, n, c int, cold bool, block time.Duration) map[string]any {
		require.NoError(t, rdb.Set(context.Background(), key, f["org"], time.Minute).Err())
		before := sqlCalls()
		beforeRedis := redisCounts()
		stat := pool.Stat()
		goroutinesBefore := runtime.NumGoroutine()
		var memBefore runtime.MemStats
		runtime.ReadMemStats(&memBefore)
		start := time.Now()
		var lat []float64
		var mu sync.Mutex
		var index atomic.Int64
		var successes, failed, unavailable, transport atomic.Int64
		var peak atomic.Int32
		var lock *pgxpool.Conn
		var unlocked chan struct{}
		if block > 0 {
			var err error
			lock, err = pool.Acquire(context.Background())
			require.NoError(t, err)
			_, err = lock.Exec(context.Background(), "BEGIN; LOCK TABLE org_custom_domains IN ACCESS EXCLUSIVE MODE")
			require.NoError(t, err)
			defer lock.Release()
			unlocked = make(chan struct{})
			go func() {
				time.Sleep(block)
				_, _ = lock.Exec(context.Background(), "ROLLBACK")
				close(unlocked)
			}()
		}
		var wg sync.WaitGroup
		for j := 0; j < c; j++ {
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
					s := time.Now()
					code := call()
					ms := float64(time.Since(s).Microseconds()) / 1000
					if code == 204 {
						successes.Add(1)
					} else {
						failed.Add(1)
						if code == 503 {
							unavailable.Add(1)
						}
						if code == 0 {
							transport.Add(1)
						}
					}
					mu.Lock()
					lat = append(lat, ms)
					mu.Unlock()
					a := pool.Stat().AcquiredConns()
					for {
						old := peak.Load()
						if a <= old || peak.CompareAndSwap(old, a) {
							break
						}
					}
				}
			}()
		}
		wg.Wait()
		elapsed := time.Since(start)
		if unlocked != nil {
			<-unlocked
		}
		sort.Float64s(lat)
		pct := func(p float64) float64 { return lat[int(float64(len(lat)-1)*p)] }
		after := sqlCalls()
		delta := int64(-1)
		if before >= 0 && after >= 0 {
			delta = after - before
		}
		afterRedis := redisCounts()
		var memAfter runtime.MemStats
		runtime.ReadMemStats(&memAfter)
		return map[string]any{"goroutines_before": goroutinesBefore, "goroutines_after": runtime.NumGoroutine(), "allocation_bytes": memAfter.TotalAlloc - memBefore.TotalAlloc, "redis_keyspace_hits": afterRedis["keyspace_hits"] - beforeRedis["keyspace_hits"], "redis_keyspace_misses": afterRedis["keyspace_misses"] - beforeRedis["keyspace_misses"], "name": name, "samples": n, "concurrency": c, "cold": cold, "table_lock_ms": block.Milliseconds(), "p50_ms": pct(.50), "p95_ms": pct(.95), "p99_ms": pct(.99), "success": successes.Load(), "failure_or_timeout": failed.Load(), "http_503": unavailable.Load(), "transport_error": transport.Load(), "elapsed_s": elapsed.Seconds(), "successful_rps": float64(successes.Load()) / elapsed.Seconds(), "sql_domain_calls": delta, "pool_peak_sampled_acquired": peak.Load(), "pool_empty_acquires": pool.Stat().EmptyAcquireCount() - stat.EmptyAcquireCount(), "pool_acquire_wait_ms": float64((pool.Stat().AcquireDuration() - stat.AcquireDuration()).Microseconds()) / 1000}
	}
	results := []map[string]any{measure("warm serial", 500, 1, false, 0), measure("warm concurrent", 1000, 16, false, 0), measure("cold serial", 100, 1, true, 0), measure("warm lock200ms", 32, 16, false, 200*time.Millisecond), measure("warm lock800ms client500ms", 16, 16, false, 800*time.Millisecond)}
	// Let the independent lock goroutine release before closing its connection.
	time.Sleep(900 * time.Millisecond)
	info, _ := rdb.Info(context.Background(), "stats").Result()
	data, err := json.MarshalIndent(map[string]any{"runtime": runtime.Version(), "gomaxprocs": runtime.GOMAXPROCS(0), "pool_max": 8, "http_client_timeout_ms": 500, "results": results, "redis_stats_end": info, "source_label": os.Getenv("R5C1_SOURCE_LABEL")}, "", "  ")
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(out, data, 0600))
}

// Parent harness pauses only its labelled disposable PostgreSQL container.
// Client deadlines are reported as client bounds, never server timeout guarantees.
func TestR5C1UnavailableDomainSQL(t *testing.T) {
	file, out := os.Getenv("R5C1_PERF_FIXTURE"), os.Getenv("R5C1_OUTAGE_OUTPUT")
	if file == "" || out == "" {
		t.Skip("owned outage fixture/output required")
	}
	raw, err := os.ReadFile(file)
	require.NoError(t, err)
	var f map[string]string
	require.NoError(t, json.Unmarshal(raw, &f))
	cfg, err := pgxpool.ParseConfig(os.Getenv("R5C_TEST_DSN"))
	require.NoError(t, err)
	require.True(t, (strings.HasPrefix(cfg.ConnConfig.Database, "clavex_r5c1_") || cfg.ConnConfig.Database == "clavex_r5c_perf"))
	cfg.MaxConns = 8
	cfg.ConnConfig.RuntimeParams["search_path"] = "identity,public"
	pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
	require.NoError(t, err)
	defer pool.Close()
	rdb := redis.NewClient(&redis.Options{Addr: os.Getenv("R5C_REDIS_ADDR")})
	defer rdb.Close()
	require.NoError(t, rdb.Set(context.Background(), "clavex:custom_domain:"+f["host"], f["org"], time.Minute).Err())
	checker := license.NewChecker(nil, nil, true)
	start := time.Now()
	for i := 0; i < 100000; i++ {
		require.False(t, checker.State().HasBusinessEntitlement())
	}
	stateDuration := time.Since(start)
	e := echo.New()
	resolver := NewCustomDomainResolver(repository.NewCustomDomainRepository(pool), rdb)
	if closer, ok := any(resolver).(interface{ Close() }); ok {
		defer closer.Close()
	}
	e.Use(resolver.Middleware())
	var wrong atomic.Int64
	e.GET("/probe", func(c echo.Context) error {
		id := GetCustomDomainOrgID(c)
		if id.String() == f["org"] {
			return c.NoContent(204)
		}
		if id != uuid.Nil {
			wrong.Add(1)
		}
		return c.NoContent(503)
	})
	app := httptest.NewServer(e)
	defer app.Close()
	client := &http.Client{Timeout: 500 * time.Millisecond}
	defer client.CloseIdleConnections()
	start = time.Now()
	var wg sync.WaitGroup
	var success, timeout, unresolved atomic.Int64
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req, _ := http.NewRequest("GET", app.URL+"/probe", nil)
			req.Host = f["host"]
			res, err := client.Do(req)
			if err != nil {
				timeout.Add(1)
				return
			}
			defer res.Body.Close()
			switch res.StatusCode {
			case 204:
				success.Add(1)
			case 503:
				unresolved.Add(1)
			}
		}()
	}
	wg.Wait()
	require.Zero(t, wrong.Load())
	b, err := json.MarshalIndent(map[string]any{"checker_state_reads": 100000, "checker_state_total_ms": float64(stateDuration.Microseconds()) / 1000, "request_concurrency": 16, "http_client_timeout_ms": 500, "elapsed_ms": float64(time.Since(start).Microseconds()) / 1000, "success_cached_host": success.Load(), "client_timeout": timeout.Load(), "probe_unresolved": unresolved.Load(), "wrong_tenant": wrong.Load(), "source_label": os.Getenv("R5C1_SOURCE_LABEL")}, "", "  ")
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(out, b, 0600))
}
