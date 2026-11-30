package middleware

import (
	"context"
	"encoding/json"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

func TestDomainAvail1RedisUnavailableRealSQL(t *testing.T) {
	file := os.Getenv("DOMAIN_AVAIL1_REDIS_FIXTURE")
	if file == "" {
		t.Skip("owned service-created fixture required")
	}
	raw, err := os.ReadFile(file)
	require.NoError(t, err)
	var f map[string]string
	require.NoError(t, json.Unmarshal(raw, &f))
	cfg, err := pgxpool.ParseConfig(os.Getenv("R5C_TEST_DSN"))
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(cfg.ConnConfig.Database, "clavex_r5c_"))
	cfg.ConnConfig.RuntimeParams["search_path"] = "identity,public"
	pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
	require.NoError(t, err)
	defer pool.Close()
	// An owned listening socket is closed before use; no unrelated service is targeted.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := listener.Addr().String()
	require.NoError(t, listener.Close())
	shared := redis.NewClient(&redis.Options{Addr: addr})
	defer shared.Close()
	resolver := NewCustomDomainResolver(repository.NewCustomDomainRepository(pool), shared)
	defer resolver.Close()
	samples := make([]float64, 0, 100)
	for i := 0; i < 100; i++ {
		at := time.Now()
		got, e := resolver.resolve(context.Background(), f["host"])
		samples = append(samples, float64(time.Since(at))/float64(time.Millisecond))
		require.NoError(t, e)
		require.Equal(t, uuid.MustParse(f["org"]), got)
	}
	if path := os.Getenv("DOMAIN_AVAIL1_REDIS_OUTPUT"); path != "" {
		out, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		require.NoError(t, e)
		defer out.Close()
		require.NoError(t, json.NewEncoder(out).Encode(map[string]any{"samples_ms": samples, "errors": 0, "boundary": "Redis refused TCP; primary SQL retained"}))
	}
}
