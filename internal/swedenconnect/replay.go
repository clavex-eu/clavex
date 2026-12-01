package swedenconnect

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"time"

	"github.com/redis/go-redis/v9"
)

type RedisReplayStore struct {
	Client redis.Scripter
}

var claimReplay = redis.NewScript(`
if redis.call("EXISTS", KEYS[1], KEYS[2]) ~= 0 then
  return 0
end
redis.call("MSET", KEYS[1], "1", KEYS[2], "1")
redis.call("PEXPIRE", KEYS[1], ARGV[1])
redis.call("PEXPIRE", KEYS[2], ARGV[1])
return 1
`)

func replayHash(values ...string) string {
	h := sha256.New()
	for _, value := range values {
		h.Write([]byte(value))
		h.Write([]byte{0}) // Validated XML identifiers and HTTPS URLs cannot contain NUL.
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Claim reserves the request and assertion atomically across replicas. Redis
// must have an HA/persistence and no-eviction policy that preserves live claims.
func (r RedisReplayStore) Claim(ctx context.Context, issuer, entityID, requestID, assertionID string, until time.Time) error {
	ttl := time.Until(until).Milliseconds()
	if r.Client == nil || ttl <= 0 || ttl > (maxAge+skew).Milliseconds() {
		return errors.New("invalid SAML replay lifetime or store")
	}
	prefix := "sweden:saml:{" + replayHash(issuer, entityID) + "}:"
	reserved, err := claimReplay.Run(ctx, r.Client, []string{
		prefix + "request:" + replayHash(requestID), prefix + "assertion:" + replayHash(assertionID),
	}, ttl).Int()
	if err != nil || reserved != 1 {
		return errors.New("cannot reserve SAML replay claim")
	}
	return nil
}
