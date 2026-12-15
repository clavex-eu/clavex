package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/clavex-eu/clavex/internal/session"
	"github.com/google/uuid"
	"github.com/labstack/echo/v4"
	"github.com/redis/go-redis/v9"
)

func TestPARPendingContinuation(t *testing.T) {
	addr := os.Getenv("CLAVEX_TEST_ISOLATED_PAR_REDIS")
	if addr == "" {
		t.Skip("requires disposable CLAVEX_TEST_ISOLATED_PAR_REDIS")
	}
	ctx := context.Background()
	db := redis.NewClient(&redis.Options{Addr: addr})
	defer db.Close()
	h := &OIDCHandler{rdb: db, store: session.NewStore(db)}
	for _, step := range []string{"advance", "consume", "expiry"} {
		t.Run(step, func(t *testing.T) {
			key := "par:lab:" + uuid.NewString()
			if err := db.HSet(ctx, key, "client_id", "wallet", "state", "original").Err(); err != nil {
				t.Fatal(err)
			}
			if err := db.Expire(ctx, key, time.Minute).Err(); err != nil {
				t.Fatal(err)
			}
			ttl := db.PTTL(ctx, key).Val()
			v := parVisit{key, uuid.NewString()}
			for _, id := range []string{"", "other"} {
				if p, err := v.start(ctx, db, id); err != nil || p != nil {
					t.Fatal("invalid client claimed PAR", err)
				}
			}
			wins := make(chan parVisit, 2)
			for i := 0; i < 2; i++ {
				go func() {
					a := parVisit{key, uuid.NewString()}
					p, err := a.start(ctx, db, "wallet")
					if err != nil {
						t.Error(err)
					}
					if p == nil {
						wins <- parVisit{}
						return
					}
					if p["state"] != "original" {
						t.Error("wrong PAR parameters")
					}
					wins <- a
				}()
			}
			a, b := <-wins, <-wins
			if (a.key == "") == (b.key == "") {
				t.Fatal("expected one initial authorization")
			}
			if a.key == "" {
				a = b
			}
			s := &session.LoginSession{ID: uuid.NewString(), OrgSlug: "lab", OrgID: "tenant", ClientID: "wallet", CreatedAt: time.Now()}
			save := func() {
				if err := h.store.SaveLoginSession(ctx, s, time.Minute); err != nil {
					t.Fatal(err)
				}
			}
			save()
			rec := httptest.NewRecorder()
			c := echo.New().NewContext(httptest.NewRequest(http.MethodGet, "https://issuer.test/authorize", nil), rec)
			a.bind(c, db, s)
			cookies := rec.Result().Cookies()
			if len(cookies) != 1 || !cookies[0].HttpOnly || !cookies[0].Secure || cookies[0].Path != "/" || cookies[0].SameSite != http.SameSiteLaxMode {
				t.Fatal("missing protected continuation cookie")
			}
			resume := func() *session.LoginSession { return v.pending(c, h, "tenant", "lab", "wallet") }
			if resume() != nil {
				t.Fatal("continued without cookie")
			}
			c.Request().AddCookie(cookies[0])
			if v.pending(c, h, "other", "lab", "wallet") != nil || v.pending(c, h, "tenant", "lab", "other") != nil {
				t.Fatal("wrong context")
			}
			if got := resume(); got == nil || got.ID != s.ID {
				t.Fatal("lost pending form")
			}
			if p, err := v.start(ctx, db, "wallet"); err != nil || p != nil {
				t.Fatal("second initiation", err)
			}
			if left := db.PTTL(ctx, key).Val(); left <= 0 || left > ttl {
				t.Fatal("invalid expiry")
			}
			switch step {
			case "advance":
				s.State = "changed"
				save()
			case "consume":
				if got, err := h.store.ConsumeLoginSession(ctx, s.ID); err != nil || got == nil {
					t.Fatal("consume", err)
				}
			case "expiry":
				if err := db.PExpire(ctx, key, time.Millisecond).Err(); err != nil {
					t.Fatal(err)
				}
				time.Sleep(10 * time.Millisecond)
			}
			if resume() != nil {
				t.Fatal("restored unavailable form")
			}
		})
	}
}
