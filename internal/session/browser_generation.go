package session

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
)

// An opaque generation binds both browser session classes to the subject.
// Missing or evicted generations fail closed, including pre-upgrade cookies.
func browserKey(org, user string) string { return "clavex:browser-generation:" + org + ":" + user }

var openBrowser = redis.NewScript(`
local v=redis.call('GET',KEYS[1])
if not v then
 v=ARGV[1]
 redis.call('SET',KEYS[1],v,'EX',ARGV[2])
elseif string.sub(v,1,1) ~= '!' then
 redis.call('EXPIRE',KEYS[1],ARGV[2])
end
return v`)

func (s *Store) browserGeneration(ctx context.Context, org, user string) (string, error) {
	if s == nil || s.rdb == nil || org == "" || user == "" {
		return "", errors.New("missing browser session authority")
	}
	v, err := openBrowser.Run(ctx, s.rdb, []string{browserKey(org, user)}, uuid.NewString(), int(SSOSessionTTL.Seconds())+60).Text()
	if err != nil {
		return "", err
	}
	if strings.HasPrefix(v, "!") {
		return "", errors.New("browser revocation in progress")
	}
	return v, nil
}

func (s *Store) currentBrowser(ctx context.Context, org, user, generation string) (bool, error) {
	if generation == "" {
		return false, nil
	}
	v, err := s.rdb.Get(ctx, browserKey(org, user)).Result()
	if errors.Is(err, redis.Nil) {
		return false, nil
	}
	return v == generation && !strings.HasPrefix(v, "!"), err
}

var finishBrowser = redis.NewScript(`if redis.call('GET',KEYS[1])==ARGV[1] then return redis.call('DEL',KEYS[1]) end return 0`)

// BeginBrowserRevocation invalidates existing handles before SQL commit.
// A crash leaves a bounded sign-in pause. Never restore a previous generation.
func (s *Store) BeginBrowserRevocation(ctx context.Context, org, user uuid.UUID) (func(), error) {
	if s == nil || s.rdb == nil || org == uuid.Nil || user == uuid.Nil {
		return nil, errors.New("browser revocation unavailable")
	}
	key, marker := browserKey(org.String(), user.String()), "!"+uuid.NewString()
	if err := s.rdb.Set(ctx, key, marker, time.Minute).Err(); err != nil {
		return nil, err
	}
	return func() {
		release, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = finishBrowser.Run(release, s.rdb, []string{key}, marker).Err()
	}, nil
}
