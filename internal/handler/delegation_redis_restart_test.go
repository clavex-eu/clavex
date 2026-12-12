package handler

import (
	"context"
	"github.com/stretchr/testify/require"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// Never restart the shared/production Redis. The runner must supply a separate
// disposable service reserved exclusively for this opt-in test.
func TestDelegationSourceAuthorityRedisRestartDoesNotReactivate(t *testing.T) {
	if os.Getenv("TEST_DELEGATION_REDIS_RESTART") != "isolated-only" {
		t.Skip("reserved disposable Redis restart opt-in required; SKIP is not PASS")
	}
	container := os.Getenv("TEST_DELEGATION_REDIS_CONTAINER")
	require.True(t, strings.HasPrefix(container, "clavex-a2d2-h1-redis-restart-"))
	f := newDelegationFixture(t)
	f.approve(t)
	parent, cookies := f.loginConfidential(t)
	g := f.consent(t, parent.AccessToken, cookies)
	d := f.proof(t, parent.AccessToken, g)
	before := authorityEvents(t, f)
	gate, err := f.handler.delegationStore().CurrentGate(context.Background())
	require.NoError(t, err)
	output, err := exec.Command("docker", "restart", container).CombinedOutput()
	require.NoError(t, err, string(output))
	require.Eventually(t, func() bool { return f.handler.rdb.Ping(context.Background()).Err() == nil }, 8*time.Second, 100*time.Millisecond)
	info, err := f.handler.rdb.Info(context.Background(), "server").Result()
	require.NoError(t, err)
	require.NotContains(t, info, "run_id:"+strings.SplitN(gate.RedisMarker, ":", 2)[0], "new Redis process incarnation")
	assertNoAuthority(t, f, parent.AccessToken, g, d)
	require.Equal(t, before, authorityEvents(t, f), "healthy Redis reconnect cannot reopen delegation authority")
}
