package handler

import (
	"net/http"
	"net/http/httptest"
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
