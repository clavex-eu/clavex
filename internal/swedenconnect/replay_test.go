package swedenconnect

import (
	"crypto/rand"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

func TestRedisReplayStore(t *testing.T) {
	addr := os.Getenv("SWEDENCONNECT_TEST_REDIS_ADDR")
	if addr == "" {
		t.Skip("disposable owned Redis required")
	}
	client := redis.NewClient(&redis.Options{Addr: addr})
	defer client.Close()
	store := RedisReplayStore{Client: client}
	const issuer = "https://idp.example.test/idp"
	entityID := fmt.Sprintf("https://sp.example.test/%x", rand.Text())
	deadline := time.Now().Add(time.Minute)
	var successes atomic.Int32
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() {
			if store.Claim(t.Context(), issuer, entityID, "_shared_request", "_shared_assertion", deadline) == nil {
				successes.Add(1)
			}
		})
	}
	wg.Wait()
	if n := successes.Load(); n != 1 {
		t.Fatalf("got %d accepted replay reservations, want 1", n)
	}
	if store.Claim(t.Context(), issuer, entityID, "_shared_request", "_new_assertion", deadline) == nil {
		t.Fatal("existing request reservation lost")
	}
	if store.Claim(t.Context(), issuer, entityID, "_new_request", "_shared_assertion", deadline) == nil {
		t.Fatal("existing assertion reservation lost")
	}
	if err := store.Claim(t.Context(), issuer, entityID, "_new_request", "_new_assertion", deadline); err != nil {
		t.Fatal("rejected reservation changed independent replay keys")
	}
}
