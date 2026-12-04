package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/clavex-eu/clavex/internal/config"
	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/require"
)

func TestPQCDisabledClassicalJWKS(t *testing.T) {
	f := vciFixture(t)
	cfg := &config.Config{}
	require.False(t, cfg.Auth.PQCEnabled)
	h := NewOIDCHandler(cfg, f.pool, f.h.rdb, f.h.keys)
	rec := httptest.NewRecorder()
	c := echo.New().NewContext(httptest.NewRequest(http.MethodGet, "/jwks", nil), rec)
	c.SetParamNames("org_slug")
	c.SetParamValues(f.org.Slug)
	require.NoError(t, h.JWKS(c))
	require.Equal(t, http.StatusOK, rec.Code)
	require.JSONEq(t, string(f.h.keys.JWKS()), rec.Body.String())
	var set struct{ Keys []map[string]any }
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &set))
	for _, key := range set.Keys {
		require.NotEqual(t, "AKP", key["kty"])
		require.NotContains(t, key, "priv")
	}
}
