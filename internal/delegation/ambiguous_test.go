package delegation

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

// Actual PostgreSQL COMMIT is forwarded, its ReadyForQuery response is lost.
// No runtime hook fakes the result and no JWT is logged or saved.
func TestDelegationAmbiguousCommitDoesNotRepeatEffect(t *testing.T) {
	s, g, admin := fenceFixture(t)
	ctx := context.Background()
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
	id := uuid.NewString()
	throughProxy := s
	throughProxy.Pool = proxy
	require.Error(t, throughProxy.Transaction(ctx, g, id, testEffect), "ambiguous commit must not return success")
	var count int
	require.NoError(t, admin.QueryRow(ctx, `SELECT count(*) FROM identity.delegation_events WHERE request_id=$1`, id).Scan(&count))
	require.Equal(t, 1, count, "server really committed")
	require.Error(t, s.Transaction(ctx, g, id, testEffect), "same operation cannot produce another effect/output")
	require.NoError(t, admin.QueryRow(ctx, `SELECT count(*) FROM identity.delegation_events WHERE request_id=$1`, id).Scan(&count))
	require.Equal(t, 1, count)
}
