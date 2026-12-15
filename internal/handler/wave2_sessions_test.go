package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/clavex-eu/clavex/internal/oidc"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/clavex-eu/clavex/internal/session"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/require"
)

// Administrative handlers are invoked after routing. These tests exercise
// lifecycle and tenant binding, not admission of administrators by middleware.
func TestHumanSessionTransitions(t *testing.T) {
	ctx := context.Background()
	if org := os.Getenv("CLAVEX_TEST_SESSION_ORG"); org != "" {
		cfg, err := pgxpool.ParseConfig(os.Getenv("TEST_DATABASE_URL_RUNTIME"))
		require.NoError(t, err)
		cfg.ConnConfig.RuntimeParams["search_path"] = "identity,sessions,audit,public"
		pool, err := pgxpool.NewWithConfig(ctx, cfg)
		require.NoError(t, err)
		defer pool.Close()
		h := NewSessionHandler(pool, session.NewStore(vciTestRedis(t)))
		rec := httptest.NewRecorder()
		c := echo.New().NewContext(httptest.NewRequest("DELETE", "/", nil), rec)
		c.SetParamNames("org_id", "user_id")
		c.SetParamValues(org, os.Getenv("CLAVEX_TEST_SESSION_USER"))
		require.NoError(t, h.RevokeAllUserSessions(c))
		require.Equal(t, 204, rec.Code)
		return
	}
	for _, op := range []string{"voluntary", "reset", "recovery", "invitation", "logout", "global", "selected", "rotation"} {
		t.Run(op, func(t *testing.T) {
			f := newRestrictedLoginFixture(t, false)
			h := f.handler
			portal := NewAccountHandler(h.cfg, h.pool, h.rdb, h.store)
			admin := NewSessionHandler(h.pool, h.store)
			first, one := f.loginConfidential(t)
			second, two := f.loginConfidential(t)
			require.NotEmpty(t, first.RefreshToken)
			require.NotEmpty(t, second.RefreshToken)
			check := func(cookies []*http.Cookie, valid bool) {
				rec := f.authorize(t, f.org, f.client.ClientID, "none", cookies...)
				require.Equal(t, 302, rec.Code)
				loc, err := url.Parse(rec.Header().Get("Location"))
				require.NoError(t, err)
				if valid {
					require.NotEmpty(t, loc.Query().Get("code"))
				} else {
					require.Equal(t, "login_required", loc.Query().Get("error"))
				}
			}
			check(one, true)
			check(two, true)
			post := func(handler echo.HandlerFunc, form url.Values, cookies ...*http.Cookie) *httptest.ResponseRecorder {
				r := httptest.NewRequest("POST", "/", strings.NewReader(form.Encode()))
				r.Header.Set(echo.HeaderContentType, echo.MIMEApplicationForm)
				for _, cookie := range cookies {
					r.AddCookie(cookie)
				}
				rec := httptest.NewRecorder()
				c := echo.New().NewContext(r, rec)
				c.SetParamNames("org_slug")
				c.SetParamValues(f.org.Slug)
				require.NoError(t, handler(c))
				return rec
			}
			rec := post(portal.LoginSubmit, url.Values{"email": {f.user.Email}, "password": {f.password}})
			require.Equal(t, 302, rec.Code)
			var cookie *http.Cookie
			for _, c := range rec.Result().Cookies() {
				if c.Name == accountCookie {
					cookie = c
				}
			}
			require.NotNil(t, cookie)
			next := "Test-Pass-" + uuid.NewString()
			rt, err := h.tokens.GetByHash(ctx, oidc.HashToken(first.RefreshToken))
			require.NoError(t, err)
			refresh := func(raw string) *httptest.ResponseRecorder {
				return f.source(t, "/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {raw}})
			}
			revoked := func(want int) {
				var count int
				require.NoError(t, f.pool.QueryRow(ctx, `SELECT count(*) FROM refresh_tokens WHERE org_id=$1 AND user_id=$2 AND revoked_at IS NOT NULL`, f.org.ID, f.user.ID).Scan(&count))
				t.Logf("SQL revoked rows=%d", count)
				require.Equal(t, want, count)
			}
			revoked(0)
			switch op {
			case "voluntary":
				rec = post(portal.RequireAccountSession(portal.ChangePassword), url.Values{"current_password": {f.password}, "new_password": {next}, "confirm_password": {next}}, cookie)
				require.Equal(t, 302, rec.Code)
			case "reset":
				r := httptest.NewRequest("PATCH", "/", strings.NewReader(`{"password":"`+next+`"}`))
				r.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
				c := echo.New().NewContext(r, httptest.NewRecorder())
				c.SetParamNames("org_id", "id")
				users := NewUserHandler(h.pool, h.rdb, NewWebhookHandler(h.pool).Dispatcher())
				c.SetParamValues(f.other.ID.String(), f.user.ID.String())
				require.ErrorIs(t, users.Update(c), echo.ErrNotFound)
				check(one, true)
				c.SetParamValues(f.org.ID.String(), f.user.ID.String())
				require.NoError(t, users.Update(c))
			case "invitation":
				ih := NewInvitationHandler(h.pool, h.store)
				for _, email := range []string{uuid.NewString() + "@example.invalid", f.user.Email} {
					_, raw, err := ih.invitations.Create(ctx, f.org.ID, email, nil, nil)
					require.NoError(t, err)
					rec = post(ih.Accept, url.Values{"token": {raw}, "password": {next}})
					require.Equal(t, 200, rec.Code)
					if email != f.user.Email {
						check(one, true)
						revoked(0)
					}
				}
			case "recovery":
				token := uuid.NewString()
				require.NoError(t, h.store.SavePWResetToken(ctx, token, f.user.ID.String()))
				post(h.ResetPasswordSubmit, url.Values{"token": {token}, "password": {next}, "confirm": {next}})
			case "logout":
				require.Equal(t, 302, post(portal.Logout, nil, append(one, cookie)...).Code)
			case "global":
				cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestHumanSessionTransitions$")
				cmd.Env = append(os.Environ(), "CLAVEX_TEST_SESSION_ORG="+f.org.ID.String(), "CLAVEX_TEST_SESSION_USER="+f.user.ID.String())
				require.NoError(t, cmd.Run())
				t.Logf("login PID %d revocation PID %d", os.Getpid(), cmd.Process.Pid)
			case "selected":
				c := echo.New().NewContext(httptest.NewRequest("DELETE", "/", nil), httptest.NewRecorder())
				c.SetParamNames("org_id", "id")
				c.SetParamValues(f.org.ID.String(), rt.ID.String())
				require.NoError(t, admin.RevokeSession(c))
			case "rotation":
				rec = refresh(first.RefreshToken)
				require.Equal(t, 200, rec.Code)
				var successor oidc.TokenSet
				require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &successor))
				require.NotEmpty(t, successor.RefreshToken)
				require.NoError(t, h.tokens.RevokeHumanSessions(ctx, f.org.ID, f.user.ID, h.store))
				revoked(3)
				require.Equal(t, 400, refresh(successor.RefreshToken).Code)
			}
			check(one, op == "selected")
			check(two, op == "selected" || op == "logout")
			portalSession, err := h.store.GetAccountSession(ctx, cookie.Value)
			require.NoError(t, err)
			require.Equal(t, op == "selected", portalSession != nil)
			switch op {
			case "reset", "recovery", "invitation", "global":
				revoked(2)
				for _, tok := range []string{first.RefreshToken, second.RefreshToken} {
					rec = refresh(tok)
					require.Equal(t, 400, rec.Code)
					require.Contains(t, rec.Body.String(), "invalid_grant")
				}
			case "selected":
				revoked(1)
				require.Equal(t, 400, refresh(first.RefreshToken).Code)
				require.Equal(t, 200, refresh(second.RefreshToken).Code)
			case "voluntary":
				revoked(2)
				require.Equal(t, 400, refresh(first.RefreshToken).Code)
				require.Equal(t, 400, refresh(second.RefreshToken).Code)
			case "logout":
				revoked(1)
				require.Equal(t, 400, refresh(first.RefreshToken).Code)
				require.Equal(t, 200, refresh(second.RefreshToken).Code)
			}
			if op == "invitation" || op == "reset" || op == "voluntary" || op == "recovery" {
				f.password = next
			}
			_, fresh := f.loginConfidential(t)
			check(fresh, true)
			check(one, op == "selected")
		})
	}
}

func TestPortalChangeBrowser(t *testing.T) {
	chrome := os.Getenv("CHROME")
	if chrome == "" {
		t.Skip("requires isolated Playwright and CHROME")
	}
	f := newRestrictedLoginFixture(t, false)
	h := f.handler
	portal := NewAccountHandler(h.cfg, h.pool, h.rdb, h.store)
	e := echo.New()
	e.GET("/:org_slug/account/login", portal.LoginPage)
	e.POST("/:org_slug/account/login", portal.LoginSubmit)
	e.GET("/:org_slug/account", portal.RequireAccountSession(portal.Profile))
	e.POST("/:org_slug/account/password", portal.RequireAccountSession(portal.ChangePassword))
	srv := httptest.NewTLSServer(e)
	defer srv.Close()
	cmd := exec.CommandContext(t.Context(), "python3", "../../scripts/session-change-browser.py")
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir(), "CHROME=" + chrome}
	data, err := json.Marshal([]string{srv.URL + "/" + f.org.Slug + "/account", f.user.Email, f.password, "Test-Pass-" + uuid.NewString()})
	require.NoError(t, err)
	cmd.Stdin = strings.NewReader(string(data))
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	require.NoError(t, err)
	t.Log(string(out))
}

// A compromise response comprises separate authorized actions. Observe the
// distinction between offline signature verification and an online decision.
func TestHumanCompromiseAndRollback(t *testing.T) {
	f := newRestrictedLoginFixture(t, false)
	h := f.handler
	ctx := t.Context()
	f.server.Config.Handler.(*echo.Echo).POST("/:org_slug/revoke", h.Revoke)
	tok, cookies := f.loginConfidential(t)
	rt, err := h.tokens.GetByHash(ctx, oidc.HashToken(tok.RefreshToken))
	require.NoError(t, err)
	online := func() int {
		req, err := http.NewRequestWithContext(ctx, "GET", f.server.URL+"/"+f.org.Slug+"/userinfo", nil)
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer "+tok.AccessToken)
		res, err := f.http.Do(req)
		require.NoError(t, err)
		defer res.Body.Close()
		return res.StatusCode
	}
	require.Equal(t, 200, online())
	tc, err := h.verificationTC(ctx, "https://issuer.example/"+f.org.Slug, f.org.Slug)
	require.NoError(t, err)
	active := func(want bool) {
		var got bool
		require.NoError(t, f.pool.QueryRow(ctx, `SELECT revoked_at IS NULL FROM refresh_tokens WHERE id=$1 AND org_id=$2`, rt.ID, f.org.ID).Scan(&got))
		require.Equal(t, want, got)
	}
	// No browser authority means no partial SQL commit.
	require.Error(t, h.tokens.RevokeHumanSessions(ctx, f.org.ID, f.user.ID, session.NewStore(nil)))
	active(true)
	rec := f.authorize(t, f.org, f.client.ClientID, "none", cookies...)
	require.Contains(t, rec.Header().Get("Location"), "code=")
	require.NoError(t, h.tokens.RevokeHumanSessions(ctx, f.org.ID, f.user.ID, h.store))
	active(false)
	rec = f.authorize(t, f.org, f.client.ClientID, "none", cookies...)
	require.Contains(t, rec.Header().Get("Location"), "login_required")
	// An object observed before global revocation cannot start a successor.
	err = h.tokens.Rotate(ctx, rt, func(context.Context) error { t.Fatal("unexpected successor write"); return nil })
	require.ErrorIs(t, err, repository.ErrRotationUnavailable)
	rec = f.source(t, "/revoke", url.Values{"token": {tok.AccessToken}, "token_type_hint": {"access_token"}})
	require.Equal(t, 200, rec.Code)
	require.Equal(t, 401, online())
	_, _, _, err = tc.VerifyAccessToken(tok.AccessToken)
	require.NoError(t, err)
	t.Log("SQL rollback, stale rotation denied, UserInfo 200 then 401, offline signature still valid")
}
