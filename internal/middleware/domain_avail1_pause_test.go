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
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// External owned-resource controller pauses only its labelled PostgreSQL after
// readiness. No cluster service, shared database or production identity is used.
func TestDomainAvail1WarmSQLPause(t *testing.T) {
	prefix := os.Getenv("DOMAIN_AVAIL1_PAUSE_PREFIX")
	if prefix == "" {
		t.Skip("owned pause controller required")
	}
	raw, e := os.ReadFile(os.Getenv("DOMAIN_AVAIL1_PAUSE_FIXTURE"))
	require.NoError(t, e)
	var f map[string]string
	require.NoError(t, json.Unmarshal(raw, &f))
	cfg, e := pgxpool.ParseConfig(os.Getenv("R5C_TEST_DSN"))
	require.NoError(t, e)
	require.True(t, strings.HasPrefix(cfg.ConnConfig.Database, "clavex_r5c_"))
	cfg.MaxConns = 2
	cfg.ConnConfig.RuntimeParams["search_path"] = "identity,public"
	pool, e := pgxpool.NewWithConfig(context.Background(), cfg)
	require.NoError(t, e)
	defer pool.Close()
	cache := redis.NewClient(&redis.Options{Addr: os.Getenv("R5C_REDIS_ADDR")})
	defer cache.Close()
	r := NewCustomDomainResolver(repository.NewCustomDomainRepository(pool), cache)
	defer r.Close()
	want := uuid.MustParse(f["org"])
	id, e := r.resolve(context.Background(), f["host"])
	require.NoError(t, e)
	require.Equal(t, want, id)
	// Warm both connections before the pause; this differs from acquisition-only outage tests.
	a, e := pool.Acquire(context.Background())
	require.NoError(t, e)
	b, e := pool.Acquire(context.Background())
	require.NoError(t, e)
	require.NoError(t, a.Ping(context.Background()))
	require.NoError(t, b.Ping(context.Background()))
	b.Release()
	a.Release()
	write := func(suffix string, v any) {
		file, e := os.OpenFile(prefix+suffix, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		require.NoError(t, e)
		defer file.Close()
		require.NoError(t, json.NewEncoder(file).Encode(v))
	}
	wait := func(suffix string) {
		require.Eventually(t, func() bool { _, e := os.Stat(prefix + suffix); return e == nil }, 20*time.Second, 10*time.Millisecond)
	}
	write(".ready", true)
	wait(".paused")
	echos := echo.New()
	echos.Use(r.Middleware())
	echos.GET("/probe", func(c echo.Context) error { return c.NoContent(204) })
	server := httptest.NewServer(echos)
	defer server.Close()
	client := &http.Client{Timeout: time.Second}
	defer client.CloseIdleConnections()
	type result struct {
		Code           int     `json:"code"`
		MS             float64 `json:"ms"`
		TransportError bool    `json:"transport_error"`
	}
	var wg sync.WaitGroup
	out := make(chan result, 32)
	start := make(chan struct{})
	before := runtime.NumGoroutine()
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			req, err := http.NewRequest("GET", server.URL+"/probe", nil)
			if err != nil {
				out <- result{TransportError: true}
				return
			}
			req.Host = f["host"]
			at := time.Now()
			res, err := client.Do(req)
			r := result{MS: float64(time.Since(at)) / float64(time.Millisecond), TransportError: err != nil}
			if err == nil {
				r.Code = res.StatusCode
				res.Body.Close()
			}
			out <- r
		}()
	}
	close(start)
	wg.Wait()
	close(out)
	rows := []result{}
	for r := range out {
		rows = append(rows, r)
	}
	write(".results", rows)
	// Resume before asserting so a failed expectation cannot leave SQL paused.
	wait(".resumed")
	for _, r := range rows {
		require.False(t, r.TransportError)
		require.Equal(t, 503, r.Code)
		require.Less(t, r.MS, 650.0)
	}
	id, e = r.resolve(context.Background(), f["host"])
	require.NoError(t, e)
	require.Equal(t, want, id)
	require.Eventually(t, func() bool { return pool.Stat().AcquiredConns() == 0 && runtime.NumGoroutine() <= before+12 }, 5*time.Second, 20*time.Millisecond)
	write(".recovered", map[string]any{"tenant_correct": true, "pool_acquired": pool.Stat().AcquiredConns(), "goroutine_delta": runtime.NumGoroutine() - before})
}
