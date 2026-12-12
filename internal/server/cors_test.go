package server

import (
	"github.com/clavex-eu/clavex/internal/config"
	"github.com/labstack/echo/v4"
	echomw "github.com/labstack/echo/v4/middleware"
	"github.com/stretchr/testify/require"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestBrowserCORSDelegationDPoPAndNonce(t *testing.T) {
	cfg := &config.Config{}
	cfg.HTTP.CORSAllowedOrigins = []string{"https://app.example"}
	e := echo.New()
	e.Use(echomw.CORSWithConfig(browserCORSConfig(cfg)))
	e.POST("/a/delegation/assertions", func(c echo.Context) error {
		c.Response().Header().Set("DPoP-Nonce", "challenge")
		return c.JSON(400, map[string]string{"error": "use_dpop_nonce"})
	})
	req := httptest.NewRequest("OPTIONS", "/a/delegation/assertions", nil)
	req.Header.Set("Origin", "https://app.example")
	req.Header.Set("Access-Control-Request-Method", "POST")
	req.Header.Set("Access-Control-Request-Headers", "content-type,dpop,if-match,idempotency-key")
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, req)
	require.Equal(t, 204, rec.Code)
	require.Equal(t, "https://app.example", rec.Header().Get("Access-Control-Allow-Origin"))
	require.Contains(t, strings.ToLower(rec.Header().Get("Access-Control-Allow-Headers")), "dpop")
	require.Contains(t, strings.ToLower(rec.Header().Get("Access-Control-Allow-Headers")), "if-match")
	require.Contains(t, strings.ToLower(rec.Header().Get("Access-Control-Allow-Headers")), "idempotency-key")
	req = httptest.NewRequest("POST", "/a/delegation/assertions", nil)
	req.Header.Set("Origin", "https://app.example")
	rec = httptest.NewRecorder()
	e.ServeHTTP(rec, req)
	require.Equal(t, 400, rec.Code)
	require.Contains(t, strings.ToLower(rec.Header().Get("Access-Control-Expose-Headers")), "dpop-nonce")
	require.Equal(t, "challenge", rec.Header().Get("DPoP-Nonce"))
	require.Contains(t, strings.ToLower(rec.Header().Get("Access-Control-Expose-Headers")), "etag")
	req = httptest.NewRequest("OPTIONS", "/a/delegation/assertions", nil)
	req.Header.Set("Origin", "https://attacker.invalid")
	req.Header.Set("Access-Control-Request-Method", http.MethodPost)
	rec = httptest.NewRecorder()
	e.ServeHTTP(rec, req)
	require.Empty(t, rec.Header().Get("Access-Control-Allow-Origin"))
}
