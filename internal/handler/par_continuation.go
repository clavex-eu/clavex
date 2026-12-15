package handler

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/clavex-eu/clavex/internal/session"
	"github.com/google/uuid"
	"github.com/labstack/echo/v4"
	"github.com/redis/go-redis/v9"
)

// RFC 9126 `4. Only one request can start authorization. Preserve the
// original expiry even while the handler is constructing the login form.
var claimPAR = redis.NewScript(`
if redis.call("PTTL",KEYS[1]) <= 0 or redis.call("TYPE",KEYS[1]).ok ~= "hash"
 or ARGV[1] == "" or redis.call("HGET",KEYS[1],"client_id") ~= ARGV[1] then return {} end
local fields = redis.call("HGETALL",KEYS[1])
redis.call("SET",KEYS[1],ARGV[2],"KEEPTTL")
return fields`)

var bindPAR = redis.NewScript(`
if redis.call("GET",KEYS[1]) == ARGV[1] then
 redis.call("SET",KEYS[1],ARGV[2],"KEEPTTL")
 return 1
end
return 0`)

type parVisit struct{ key, claim string }

func (v parVisit) start(ctx context.Context, db redis.UniversalClient, client string) (map[string]string, error) {
	fields, err := claimPAR.Run(ctx, db, []string{v.key}, client, v.claim).StringSlice()
	if err != nil || len(fields) == 0 || len(fields)%2 != 0 {
		return nil, err
	}
	p := make(map[string]string, len(fields)/2)
	for i := 0; i < len(fields); i += 2 {
		p[fields[i]] = fields[i+1]
	}
	return p, nil
}

func (v parVisit) cookieName() string {
	return fmt.Sprintf("__Host-par-%x", sha256.Sum256([]byte(v.key)))
}

type pendingPAR struct {
	ID      string
	Binding [32]byte
}

func pendingBinding(secret string, s *session.LoginSession) ([32]byte, error) {
	b, err := json.Marshal(s)
	return sha256.Sum256(append([]byte(secret), b...)), err
}

func (v parVisit) bind(c echo.Context, db redis.UniversalClient, s *session.LoginSession) {
	secret := uuid.NewString()
	digest, err := pendingBinding(secret, s)
	if err != nil {
		return
	}
	data, err := json.Marshal(pendingPAR{s.ID, digest})
	if err != nil {
		return
	}
	ok, err := bindPAR.Run(c.Request().Context(), db, []string{v.key}, v.claim, data).Int()
	if err == nil && ok == 1 {
		c.SetCookie(&http.Cookie{Name: v.cookieName(), Value: secret, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: int(parTTL.Seconds())})
	}
}

// A reload can only render an unchanged pending form. No session write,
// redirect, automatic login or new authorization is allowed on this path.
func (v parVisit) pending(c echo.Context, h *OIDCHandler, org, slug, client string) *session.LoginSession {
	cookie, err := c.Cookie(v.cookieName())
	if err != nil || client == "" || len(cookie.Value) != 36 {
		return nil
	}
	ctx := c.Request().Context()
	b, err := h.rdb.Get(ctx, v.key).Bytes()
	var p pendingPAR
	if err != nil || json.Unmarshal(b, &p) != nil || p.ID == "" {
		return nil
	}
	s, err := h.store.GetLoginSession(ctx, p.ID)
	if err != nil || s == nil || s.ID != p.ID || s.OrgID != org || s.OrgSlug != slug || s.ClientID != client {
		return nil
	}
	digest, err := pendingBinding(cookie.Value, s)
	if err != nil || digest != p.Binding {
		return nil
	}
	return s
}
