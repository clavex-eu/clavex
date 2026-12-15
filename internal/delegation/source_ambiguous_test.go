package delegation_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"github.com/clavex-eu/clavex/internal/delegation"
	"github.com/clavex-eu/clavex/internal/session"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
	"io"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"
)

func TestDelegationAmbiguousSourceRevocationRetainsDenial(t *testing.T) {
	s, _, admin := delegation.FenceFixtureForTest(t)
	ctx := context.Background()
	address := os.Getenv("TEST_REDIS_URL")
	if address == "" {
		t.Skip("isolated Redis required; SKIP is not PASS")
	}
	opts, e := redis.ParseURL(address)
	require.NoError(t, e)
	rdb := redis.NewClient(opts)
	defer rdb.Close()
	target := net.JoinHostPort(s.Pool.Config().ConnConfig.Host, fmt.Sprint(s.Pool.Config().ConnConfig.Port))
	ln, e := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, e)
	defer ln.Close()
	go func() {
		down, err := ln.Accept()
		if err != nil {
			return
		}
		up, err := net.Dial("tcp", target)
		if err != nil {
			_ = down.Close()
			return
		}
		defer down.Close()
		defer up.Close()
		var committing atomic.Bool
		go func() {
			defer up.Close()
			defer down.Close()
			n := make([]byte, 4)
			if _, err := io.ReadFull(down, n); err != nil {
				return
			}
			size := binary.BigEndian.Uint32(n)
			if size < 8 || size > 65536 {
				return
			}
			b := make([]byte, size-4)
			if _, err := io.ReadFull(down, b); err != nil {
				return
			}
			if _, err := up.Write(append(n, b...)); err != nil {
				return
			}
			for {
				h := make([]byte, 5)
				if _, err := io.ReadFull(down, h); err != nil {
					return
				}
				size := binary.BigEndian.Uint32(h[1:])
				if size < 4 || size > 1<<20 {
					return
				}
				b := make([]byte, size-4)
				if _, err := io.ReadFull(down, b); err != nil {
					return
				}
				if h[0] == 'Q' && bytes.EqualFold(bytes.TrimRight(b, "\x00"), []byte("commit")) {
					committing.Store(true)
				}
				if _, err := up.Write(append(h, b...)); err != nil {
					return
				}
			}
		}()
		for {
			h := make([]byte, 5)
			if _, err := io.ReadFull(up, h); err != nil {
				return
			}
			size := binary.BigEndian.Uint32(h[1:])
			if size < 4 || size > 1<<20 {
				return
			}
			b := make([]byte, size-4)
			if _, err := io.ReadFull(up, b); err != nil {
				return
			}
			if committing.Load() {
				if h[0] == 'Z' {
					return
				}
				continue
			}
			if _, err := down.Write(append(h, b...)); err != nil {
				return
			}
		}
	}()
	cfg := s.Pool.Config().Copy()
	cfg.ConnConfig.Host = "127.0.0.1"
	cfg.ConnConfig.Port = uint16(ln.Addr().(*net.TCPAddr).Port)
	cfg.ConnConfig.TLSConfig = nil
	proxy, e := pgxpool.NewWithConfig(ctx, cfg)
	require.NoError(t, e)
	defer proxy.Close()

	jti := uuid.NewString()
	throughProxy := session.NewStore(rdb).WithDelegationRevocations(proxy)
	require.Error(t, throughProxy.RevokeToken(ctx, jti, time.Minute), "lost SQL acknowledgement cannot confirm revocation")
	var n int
	require.NoError(t, admin.QueryRow(ctx, `SELECT count(*) FROM identity.delegation_parent_revocations WHERE jti=$1`, jti).Scan(&n))
	require.Equal(t, 1, n, "R really committed")
	cached, err := session.NewStore(rdb).IsRevoked(ctx, jti)
	require.NoError(t, err)
	require.False(t, cached, "no cache-only success after unknown SQL outcome")
	require.NoError(t, session.NewStore(rdb).WithDelegationRevocations(s.Pool).RevokeToken(ctx, jti, time.Minute))
	require.NoError(t, admin.QueryRow(ctx, `SELECT count(*) FROM identity.delegation_parent_revocations WHERE jti=$1`, jti).Scan(&n))
	require.Equal(t, 1, n, "retry is additive, not a second authority")
}
