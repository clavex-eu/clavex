package handler

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/clavex-eu/clavex/internal/session"
	"github.com/google/uuid"
	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/require"
)

type unavailableMaintenanceStore struct{}

func (unavailableMaintenanceStore) BeginBrowserRevocation(context.Context, uuid.UUID, uuid.UUID) (func(), error) {
	return nil, errors.New("session service unavailable")
}

func TestMaintenancePasswordReplacement(t *testing.T) {
	for _, path := range []string{"forced", "admin", "rollback"} {
		t.Run(path, func(t *testing.T) {
			f := vciFixture(t)
			h, client, _ := confidentialWallet(t, f)
			ctx := t.Context()
			u, err := h.users.Create(ctx, f.org.ID, uuid.NewString()+"@example.invalid", nil, nil)
			require.NoError(t, err)
			require.NoError(t, h.users.SetRequiredActions(ctx, u.ID, []string{"UPDATE_PASSWORD"}))
			initial := uuid.NewString()
			require.NoError(t, h.users.SetPassword(ctx, u.ID, initial))
			before, err := h.users.GetByIDWithHash(ctx, u.ID)
			require.NoError(t, err)
			refresh := repository.NewRefreshTokenRepository(f.pool)
			for range 2 {
				require.NoError(t, refresh.Create(ctx, repository.CreateRefreshTokenParams{OrgID: f.org.ID, UserID: &u.ID, ClientID: client, FamilyID: uuid.New(), TokenHash: uuid.NewString(), Scope: "openid", ExpiresAt: time.Now().Add(time.Hour)}))
			}
			sso := &session.SSOSession{ID: uuid.NewString(), OrgID: f.org.ID.String(), OrgSlug: f.org.Slug, UserID: u.ID.String(), CreatedAt: time.Now()}
			other := *sso
			other.ID = uuid.NewString()
			other.UserID = uuid.NewString()
			account := &session.AccountSession{ID: uuid.NewString(), OrgID: sso.OrgID, UserID: sso.UserID, OrgSlug: sso.OrgSlug, CreatedAt: time.Now()}
			require.NoError(t, h.store.SaveSSOSession(ctx, sso))
			require.NoError(t, h.store.SaveSSOSession(ctx, &other))
			require.NoError(t, h.store.SaveAccountSession(ctx, account))
			verify := func(active bool) {
				t.Helper()
				got, err := h.store.GetSSOSession(ctx, sso.ID)
				require.NoError(t, err)
				require.Equal(t, active, got != nil)
				acct, err := h.store.GetAccountSession(ctx, account.ID)
				require.NoError(t, err)
				require.Equal(t, active, acct != nil)
				untouched, err := h.store.GetSSOSession(ctx, other.ID)
				require.NoError(t, err)
				require.NotNil(t, untouched)
				var n int
				require.NoError(t, f.pool.QueryRow(ctx, "SELECT COUNT(*) FROM sessions.refresh_tokens WHERE org_id=$1 AND user_id=$2 AND revoked_at IS NULL", f.org.ID, u.ID).Scan(&n))
				if active {
					require.Equal(t, 2, n)
				} else {
					require.Zero(t, n)
				}
			}
			verify(true)
			next := uuid.NewString()
			rec := httptest.NewRecorder()
			switch path {
			case "admin":
				users := NewUserHandler(f.pool, f.h.rdb, NewWebhookHandler(f.pool).Dispatcher())
				req := httptest.NewRequest(http.MethodPatch, "/", strings.NewReader(`{"password":"`+next+`"}`))
				req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
				c := echo.New().NewContext(req, rec)
				c.SetParamNames("org_id", "id")
				c.SetParamValues(f.org.ID.String(), u.ID.String())
				require.NoError(t, users.Update(c))
				require.Equal(t, http.StatusOK, rec.Code)
			case "forced":
				ls := &session.LoginSession{ID: uuid.NewString(), UserID: u.ID.String(), OrgID: f.org.ID.String(), OrgSlug: f.org.Slug}
				require.NoError(t, h.store.SaveLoginSession(ctx, ls, time.Minute))
				form := url.Values{"login_session_id": {ls.ID}, "password": {next}, "confirm": {next}}
				req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(form.Encode()))
				req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationForm)
				c := echo.New().NewContext(req, rec)
				c.SetParamNames("org_slug")
				c.SetParamValues(f.org.Slug)
				require.NoError(t, h.UpdatePasswordSubmit(c))
				require.Equal(t, http.StatusFound, rec.Code)
			case "rollback":
				require.ErrorContains(t, h.users.ReplacePassword(ctx, f.org.ID, u.ID, next, unavailableMaintenanceStore{}), "session service unavailable")
			}
			after, err := h.users.GetByIDWithHash(ctx, u.ID)
			require.NoError(t, err)
			if path == "rollback" {
				require.True(t, *before.PasswordHash == *after.PasswordHash)
				verify(true)
				return
			}
			require.True(t, h.users.CheckPassword(*after.PasswordHash, next))
			if path == "forced" {
				require.NotContains(t, after.RequiredActions, "UPDATE_PASSWORD")
			}
			verify(false)
			fresh := &session.SSOSession{ID: uuid.NewString(), OrgID: sso.OrgID, UserID: sso.UserID, OrgSlug: sso.OrgSlug, CreatedAt: time.Now()}
			require.NoError(t, h.store.SaveSSOSession(ctx, fresh))
			got, err := h.store.GetSSOSession(ctx, fresh.ID)
			require.NoError(t, err)
			require.NotNil(t, got)
		})
	}
}

func TestMaintenanceRefreshSerialization(t *testing.T) {
	f := vciFixture(t)
	h, client, _ := confidentialWallet(t, f)
	ctx := t.Context()
	u, err := h.users.Create(ctx, f.org.ID, uuid.NewString()+"@example.invalid", nil, nil)
	require.NoError(t, err)
	repo := repository.NewRefreshTokenRepository(f.pool)
	grant := repository.CreateRefreshTokenParams{OrgID: f.org.ID, UserID: &u.ID, ClientID: client, FamilyID: uuid.New(), TokenHash: uuid.NewString(), Scope: "openid", ExpiresAt: time.Now().Add(time.Hour)}
	require.NoError(t, repo.Create(ctx, grant))
	rt, err := repo.GetByHash(ctx, grant.TokenHash)
	require.NoError(t, err)
	interrupted := errors.New("interrupted issuance")
	require.ErrorIs(t, repo.Rotate(ctx, rt, func(context.Context) error { return interrupted }), interrupted)
	successor := grant
	successor.TokenHash = uuid.NewString()
	successor.ReplacesID = &rt.ID
	require.NoError(t, repo.Rotate(ctx, rt, func(tx context.Context) error { return repo.Create(tx, successor) }))
	current, err := repo.GetByHash(ctx, successor.TokenHash)
	require.NoError(t, err)
	require.NoError(t, h.users.ReplacePassword(ctx, f.org.ID, u.ID, uuid.NewString(), h.store))
	called := false
	require.ErrorIs(t, repo.Rotate(ctx, current, func(context.Context) error { called = true; return nil }), repository.ErrRotationUnavailable)
	require.False(t, called)
}
