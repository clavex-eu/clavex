package middleware

import (
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"os"
	"testing"
	"time"
)

func TestSEC09CounterBound(t *testing.T) {
	if os.Getenv("SEC08_LAB") != "1" || os.Getenv("SEC08_REDIS") == "" {
		t.Skip("requires isolated Redis")
	}
	ctx := t.Context()
	key := "sec09:counter:" + uuid.NewString()
	for n := 0; n < 12; n++ {
		c := redis.NewClient(&redis.Options{Addr: os.Getenv("SEC08_REDIS")})
		l := &OrgRateLimiter{rdb: c}
		ok, left, err := l.slidingWindow(ctx, key, 3)
		size, sizeErr := c.ZCard(ctx, key).Result()
		ttl, ttlErr := c.TTL(ctx, key).Result()
		c.Close()
		if err != nil || sizeErr != nil || ttlErr != nil || ok != (n < 3) || left != max(2-n, 0) || size != min(int64(n+1), 3) || ttl <= 0 || ttl > windowSecs*time.Second {
			t.Fatalf("step %d admitted=%v left=%d size=%d ttl=%v", n, ok, left, size, ttl)
		}
	}
}
