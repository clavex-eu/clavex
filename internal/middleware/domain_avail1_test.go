package middleware

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/labstack/echo/v4"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

type domainLookupFunc func(context.Context, string, time.Duration, time.Duration) (*repository.CustomDomain, error)

func (f domainLookupFunc) ResolveByDomain(c context.Context, h string, a, q time.Duration) (*repository.CustomDomain, error) {
	return f(c, h, a, q)
}

func TestDomainAvail1FailClosedAndCancellation(t *testing.T) {
	for _, failure := range []error{context.DeadlineExceeded, context.Canceled, errors.New("SQL unavailable")} {
		t.Run(failure.Error(), func(t *testing.T) {
			r := &CustomDomainResolver{budgets: DomainResolutionBudgets{}.defaults(), repo: domainLookupFunc(func(context.Context, string, time.Duration, time.Duration) (*repository.CustomDomain, error) {
				return nil, failure
			})}
			e := echo.New()
			called := false
			e.Use(r.Middleware())
			e.GET("/", func(c echo.Context) error { called = true; return c.NoContent(204) })
			out := httptest.NewRecorder()
			req := httptest.NewRequest("GET", "https://qa.example.invalid/", nil)
			e.ServeHTTP(out, req)
			require.Equal(t, 503, out.Code)
			require.False(t, called)
			require.NotContains(t, out.Body.String(), failure.Error())
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := &CustomDomainResolver{budgets: DomainResolutionBudgets{}.defaults(), repo: domainLookupFunc(func(context.Context, string, time.Duration, time.Duration) (*repository.CustomDomain, error) {
		t.Fatal("canceled call must not reach SQL")
		return nil, nil
	})}
	_, err := r.resolve(ctx, "qa.example.invalid")
	require.ErrorIs(t, err, context.Canceled)
}

// A TCP peer accepts but never replies: this checks real Redis socket deadlines,
// not a fake client that happens to respect context cancellation.
func TestDomainAvail1UnresponsiveRedis(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	var wg sync.WaitGroup
	var mu sync.Mutex
	var conns []net.Conn
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, e := l.Accept()
			if e != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
		}
	}()
	defer func() {
		l.Close()
		wg.Wait()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range conns {
			c.Close()
		}
	}()
	shared := redis.NewClient(&redis.Options{Addr: l.Addr().String(), ReadTimeout: time.Second, WriteTimeout: time.Second})
	defer shared.Close()
	r := NewCustomDomainResolver(nil, shared)
	defer r.Close()
	id := uuid.New()
	r.repo = domainLookupFunc(func(context.Context, string, time.Duration, time.Duration) (*repository.CustomDomain, error) {
		return &repository.CustomDomain{OrgID: id, Status: "active"}, nil
	})
	at := time.Now()
	got, err := r.resolve(context.Background(), "owned.example.invalid")
	require.NoError(t, err)
	require.Equal(t, id, got)
	require.Less(t, time.Since(at), 250*time.Millisecond)
	require.Equal(t, time.Second, shared.Options().ReadTimeout)
}

func TestDomainAvail1OwnedSQL(t *testing.T) {
	file := os.Getenv("R5C1_PERF_FIXTURE")
	if file == "" {
		t.Skip("owned service-created domain fixture required")
	}
	raw, err := os.ReadFile(file)
	require.NoError(t, err)
	var f map[string]string
	require.NoError(t, json.Unmarshal(raw, &f))
	cfg, err := pgxpool.ParseConfig(os.Getenv("R5C_TEST_DSN"))
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(cfg.ConnConfig.Database, "clavex_r5c_"))
	cfg.MaxConns = 2
	cfg.ConnConfig.RuntimeParams["search_path"] = "identity,public"
	cfg.ConnConfig.RuntimeParams["application_name"] = "domain-avail1-test"
	pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
	require.NoError(t, err)
	defer pool.Close()
	rdb := redis.NewClient(&redis.Options{Addr: os.Getenv("R5C_REDIS_ADDR")})
	defer rdb.Close()
	r := NewCustomDomainResolver(repository.NewCustomDomainRepository(pool), rdb)
	defer r.Close()
	ctx := context.Background()
	key := "clavex:custom_domain:" + f["host"]
	expected := uuid.MustParse(f["org"])
	t.Run("poisoned cache cannot select foreign tenant", func(t *testing.T) {
		require.NoError(t, rdb.Set(ctx, key, uuid.NewString(), time.Minute).Err())
		id, e := r.resolve(ctx, f["host"])
		require.NoError(t, e)
		require.Equal(t, expected, id)
	})
	t.Run("pool acquisition bounded and recoverable", func(t *testing.T) {
		a, e := pool.Acquire(ctx)
		require.NoError(t, e)
		b, e := pool.Acquire(ctx)
		require.NoError(t, e)
		at := time.Now()
		id, e := r.resolve(ctx, f["host"])
		elapsed := time.Since(at)
		b.Release()
		a.Release()
		require.Error(t, e)
		require.Equal(t, uuid.Nil, id)
		require.Less(t, elapsed, 300*time.Millisecond)
		id, e = r.resolve(ctx, f["host"])
		require.NoError(t, e)
		require.Equal(t, expected, id)
	})
	t.Run("table lock query deadline cancellation and recovery", func(t *testing.T) {
		blocker, e := pool.Acquire(ctx)
		require.NoError(t, e)
		defer blocker.Release()
		_, e = blocker.Exec(ctx, "BEGIN; LOCK TABLE org_custom_domains IN ACCESS EXCLUSIVE MODE")
		require.NoError(t, e)
		defer blocker.Exec(ctx, "ROLLBACK")
		at := time.Now()
		id, e := r.resolve(ctx, f["host"])
		require.Error(t, e)
		require.Equal(t, uuid.Nil, id)
		require.Less(t, time.Since(at), 600*time.Millisecond)
		// No error may replace the existing positive hint with a negative.
		cached, e := rdb.Get(ctx, key).Result()
		require.NoError(t, e)
		require.NotEqual(t, customDomainNotFound, cached)
		// Server statement_timeout / closed socket must release lock waiters.
		require.Eventually(t, func() bool {
			var n int
			err := blocker.QueryRow(ctx, "SELECT count(*) FROM pg_stat_activity WHERE application_name='domain-avail1-test' AND wait_event_type='Lock'").Scan(&n)
			return err == nil && n == 0
		}, time.Second, 10*time.Millisecond)
		_, e = blocker.Exec(ctx, "ROLLBACK")
		require.NoError(t, e)
		id, e = r.resolve(ctx, f["host"])
		require.NoError(t, e)
		require.Equal(t, expected, id)
	})
	t.Run("caller cancellation interrupts blocked SQL", func(t *testing.T) {
		blocker, e := pool.Acquire(ctx)
		require.NoError(t, e)
		defer blocker.Release()
		_, e = blocker.Exec(ctx, "BEGIN; LOCK TABLE org_custom_domains IN ACCESS EXCLUSIVE MODE")
		require.NoError(t, e)
		defer blocker.Exec(ctx, "ROLLBACK")
		c, cancel := context.WithCancel(ctx)
		done := make(chan error, 1)
		go func() { _, e := r.resolve(c, f["host"]); done <- e }()
		require.Eventually(t, func() bool {
			var n int
			err := blocker.QueryRow(ctx, "SELECT count(*) FROM pg_stat_activity WHERE application_name='domain-avail1-test' AND wait_event_type='Lock'").Scan(&n)
			return err == nil && n > 0
		}, time.Second, time.Millisecond)
		cancel()
		select {
		case e := <-done:
			require.Error(t, e)
		case <-time.After(300 * time.Millisecond):
			t.Fatal("request cancellation did not release resolver")
		}
	})

	t.Run("concurrent saturation fails bounded without leaked pool slots", func(t *testing.T) {
		blocker, e := pool.Acquire(ctx)
		require.NoError(t, e)
		_, e = blocker.Exec(ctx, "BEGIN; LOCK TABLE org_custom_domains IN ACCESS EXCLUSIVE MODE")
		require.NoError(t, e)
		before := runtime.NumGoroutine()
		var wg sync.WaitGroup
		type result struct {
			id  uuid.UUID
			err error
		}
		results := make(chan result, 32)
		start := make(chan struct{})
		for i := 0; i < 32; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				id, e := r.resolve(ctx, f["host"])
				results <- result{id, e}
			}()
		}
		at := time.Now()
		close(start)
		wg.Wait()
		close(results)
		elapsed := time.Since(at)
		_, e = blocker.Exec(ctx, "ROLLBACK")
		require.NoError(t, e)
		blocker.Release()
		require.Less(t, elapsed, 650*time.Millisecond)
		for got := range results {
			require.Equal(t, uuid.Nil, got.id)
			require.Error(t, got.err)
		}
		require.Eventually(t, func() bool { return pool.Stat().AcquiredConns() == 0 && runtime.NumGoroutine() <= before+8 }, 2*time.Second, 10*time.Millisecond)
		id, e := r.resolve(ctx, f["host"])
		require.NoError(t, e)
		require.Equal(t, expected, id)
	})
	t.Run("committed state overrides stale positive hints", func(t *testing.T) {
		// Controlled owned-row fault injection models out-of-band writers; it is
		// not a substitute for service ownership/activation or official licences.
		for _, status := range []string{"pending", "failed"} {
			_, e := pool.Exec(ctx, "UPDATE org_custom_domains SET status=$1 WHERE id=$2", status, f["domain"])
			require.NoError(t, e)
			require.NoError(t, rdb.Set(ctx, key, expected.String(), time.Minute).Err())
			id, e := r.resolve(ctx, f["host"])
			require.NoError(t, e)
			require.Equal(t, uuid.Nil, id)
			var wg sync.WaitGroup
			for n := 0; n < 24; n++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					got, err := r.resolve(ctx, f["host"])
					require.NoError(t, err)
					require.Equal(t, uuid.Nil, got)
				}()
			}
			wg.Wait()
		}
		_, e := pool.Exec(ctx, "UPDATE org_custom_domains SET status='active' WHERE id=$1", f["domain"])
		require.NoError(t, e)
		require.NoError(t, rdb.Del(ctx, key).Err())
		// Reassignment changes the authoritative answer despite the old hint.
		foreign, e := repository.NewOrgRepository(pool).Create(ctx, "Owned reassignment", "avail1-"+uuid.NewString(), nil)
		require.NoError(t, e)
		defer pool.Exec(ctx, "DELETE FROM organizations WHERE id=$1", foreign.ID)
		_, e = pool.Exec(ctx, "UPDATE org_custom_domains SET org_id=$1 WHERE id=$2", foreign.ID, f["domain"])
		require.NoError(t, e)
		require.NoError(t, rdb.Set(ctx, key, expected.String(), time.Minute).Err())
		id, e := r.resolve(ctx, f["host"])
		require.NoError(t, e)
		require.Equal(t, foreign.ID, id)
		_, e = pool.Exec(ctx, "UPDATE org_custom_domains SET org_id=$1 WHERE id=$2", expected, f["domain"])
		require.NoError(t, e)
		// A transactionally deleted row must never be resurrected from Redis.
		_, e = pool.Exec(ctx, "DELETE FROM org_custom_domains WHERE id=$1", f["domain"])
		require.NoError(t, e)
		require.NoError(t, rdb.Set(ctx, key, expected.String(), time.Minute).Err())
		id, e = r.resolve(ctx, f["host"])
		require.NoError(t, e)
		require.Equal(t, uuid.Nil, id)
	})
}

func TestProcessProbeDomainIndependence(t *testing.T) {
	r := &CustomDomainResolver{budgets: DomainResolutionBudgets{}.defaults(), repo: domainLookupFunc(func(context.Context, string, time.Duration, time.Duration) (*repository.CustomDomain, error) {
		return nil, errors.New("SQL unavailable")
	})}
	e := echo.New()
	e.Use(r.Middleware())
	for _, path := range []string{"/healthz", "/readyz", "/healthz/child", "/admin"} {
		e.GET(path, func(c echo.Context) error { return c.NoContent(204) })
		out := httptest.NewRecorder()
		e.ServeHTTP(out, httptest.NewRequest("GET", "https://qa.example.invalid"+path, nil))
		want := 503
		if path == "/healthz" || path == "/readyz" {
			want = 204
		}
		require.Equal(t, want, out.Code, path)
	}
}
