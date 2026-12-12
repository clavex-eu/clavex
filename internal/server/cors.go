package server

import (
	"github.com/clavex-eu/clavex/internal/config"
	"github.com/clavex-eu/clavex/internal/middleware"
	"github.com/labstack/echo/v4"
	echomw "github.com/labstack/echo/v4/middleware"
	"net/http"
)

// DPoP requests and nonce challenges must be visible to explicitly allowed
// browser origins. This does not add origins or authenticate a public client.
func browserCORSConfig(cfg *config.Config) echomw.CORSConfig {
	return echomw.CORSConfig{
		AllowOriginFunc: cfg.HTTP.CORSAllowOrigin,
		AllowMethods:    []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete},
		AllowHeaders:    []string{echo.HeaderAuthorization, echo.HeaderContentType, echo.HeaderAccept, middleware.CSRFHeaderName, "DPoP", "If-Match", "Idempotency-Key"},
		// The browser console authenticates with the HttpOnly session cookie;
		// credentialed CORS is required for cross-origin (subdomain) deploys.
		// echo echoes the specific request origin (never "*") when this is set.
		AllowCredentials: true,
		ExposeHeaders:    []string{"DPoP-Nonce", "ETag", echo.HeaderXRequestID},
	}
}
