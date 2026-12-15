package handler

import (
	"github.com/jackc/pgx/v5"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/require"
)

func TestSSOCookieSecurityIndependentOfProxyHeaders(t *testing.T) {
	for _, name := range []string{ssoCookie, isolatedCookieName("client-a")} {
		for _, proto := range []string{"", "http", "https"} {
			t.Run(name+"/"+proto, func(t *testing.T) {
				req := httptest.NewRequest(http.MethodPost, "http://internal/login", nil)
				req.Header.Set("X-Forwarded-Proto", proto)
				req.Header.Set("X-Forwarded-Host", "attacker.invalid")
				rec := httptest.NewRecorder()
				setSSOCookieNamed(echo.New().NewContext(req, rec), name, "synthetic-session")
				cs := rec.Result().Cookies()
				require.Len(t, cs, 2)
				require.Equal(t, name, cs[0].Name)
				for _, c := range cs {
					require.True(t, c.Secure)
					require.Equal(t, "/", c.Path)
					require.Empty(t, c.Domain)
				}
				require.True(t, cs[0].HttpOnly)
				require.Equal(t, http.SameSiteLaxMode, cs[0].SameSite)
				require.False(t, cs[1].HttpOnly)
				require.Equal(t, bsCookie, cs[1].Name)
				require.NotEqual(t, cs[0].Value, cs[1].Value)
				require.Equal(t, browserStateForSSO(cs[0].Value), cs[1].Value)
				require.Equal(t, http.SameSiteNoneMode, cs[1].SameSite)
			})
		}
	}
	require.NotEqual(t, isolatedCookieName("client-a"), isolatedCookieName("client-b"))
}

func TestSSOBrowserStateIsNotSessionCredential(t *testing.T) {
	if os.Getenv("CLAVEX_REQUIRE_RESTRICTED_SSO") == "1" {
		var setup string
		for _, key := range []string{"TEST_DATABASE_URL", "TEST_DATABASE_URL_RUNTIME"} {
			dsn := os.Getenv(key)
			require.NotEmpty(t, dsn)
			conn, err := pgx.Connect(t.Context(), dsn)
			require.NoError(t, err)
			defer conn.Close(t.Context())
			var name string
			var runtime, protected bool
			err = conn.QueryRow(t.Context(), `SELECT current_user, pg_has_role(current_user,'clavex_delegation_runtime','member'),
NOT has_table_privilege('identity.delegation_operations','INSERT')
FROM pg_roles WHERE rolname=current_user AND NOT (rolsuper OR rolcreaterole OR rolcreatedb OR rolbypassrls)
AND NOT pg_has_role(current_user,(SELECT relowner FROM pg_class WHERE oid='identity.users'::regclass),'member')`).Scan(&name, &runtime, &protected)
			require.NoError(t, err)
			if key == "TEST_DATABASE_URL" {
				setup = name
				require.False(t, runtime)
			} else {
				require.NotEqual(t, setup, name)
				require.True(t, runtime && protected)
			}
		}
	}
	f := newRestrictedLoginFixture(t, false)
	_, cookies := f.loginConfidential(t)
	var sessionValue, stateValue string
	for _, c := range cookies {
		if c.Name == ssoCookie {
			sessionValue = c.Value
		}
		if c.Name == bsCookie {
			stateValue = c.Value
		}
	}
	require.NotEmpty(t, sessionValue)
	require.NotEmpty(t, stateValue)
	require.Equal(t, browserStateForSSO(sessionValue), stateValue)
	require.NotEqual(t, sessionValue, stateValue)
	// The iframe cookie cannot be replayed as the HttpOnly session handle.
	bad := f.authorize(t, f.org, f.client.ClientID, "none", &http.Cookie{Name: ssoCookie, Value: stateValue})
	require.Equal(t, http.StatusFound, bad.Code)
	require.Contains(t, bad.Header().Get("Location"), "login_required")
	good := f.authorize(t, f.org, f.client.ClientID, "none", cookies...)
	require.Equal(t, http.StatusFound, good.Code)
	require.NotContains(t, good.Header().Get("Location"), "login_required")
	// An authenticated A session cannot serve as a B session.
	foreign := f.authorize(t, f.other, f.b.ClientID, "none", cookies...)
	require.Equal(t, http.StatusFound, foreign.Code)
	require.Contains(t, foreign.Header().Get("Location"), "login_required")
}
