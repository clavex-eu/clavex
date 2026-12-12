package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/clavex-eu/clavex/internal/capability"
	"github.com/clavex-eu/clavex/internal/config"
	"github.com/clavex-eu/clavex/internal/distribution"
	"github.com/clavex-eu/clavex/internal/license"
	"github.com/clavex-eu/clavex/internal/oidc"
	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/require"
)

func TestTenantImmediateRotationAndBYOKProtection(t *testing.T) {
	f := vciFixture(t)
	ctx := context.Background()
	cache := oidc.NewOrgSignerCacheFromKEK(f.pool, [32]byte{47}, f.h.keys)
	_, err := cache.GenerateForOrg(ctx, f.org.ID)
	require.NoError(t, err)
	before, err := cache.Resolve(ctx, f.org.ID)
	require.NoError(t, err)
	h := NewKeyRotationHandler(&config.Config{}, f.pool).WithOrgRotators(cache, nil)
	call := func(fn echo.HandlerFunc, kind string) *httptest.ResponseRecorder {
		e := echo.New()
		rec := httptest.NewRecorder()
		c := e.NewContext(httptest.NewRequest(http.MethodPost, "/", nil), rec)
		c.SetParamNames("org_id", "kind")
		c.SetParamValues(f.org.ID.String(), kind)
		if err := fn(c); err != nil {
			e.HTTPErrorHandler(err, c)
		}
		return rec
	}
	require.Equal(t, 200, call(h.Rotate, "oidc").Code)
	after, err := cache.Resolve(ctx, f.org.ID)
	require.NoError(t, err)
	require.NotEqual(t, before.KID(), after.KID())
	require.Contains(t, string(after.JWKS()), before.KID())
	require.Equal(t, 409, call(h.Rotate, "pqc").Code, "disabled backend must not expose a fake operation")
	_, err = f.pool.Exec(ctx, `UPDATE signing_keys SET key_source='imported' WHERE org_id=$1 AND status='active' AND pqc_algorithm IS NULL`, f.org.ID)
	require.NoError(t, err)
	require.Equal(t, 409, call(h.Rotate, "oidc").Code)
	unchanged, err := cache.Resolve(ctx, f.org.ID)
	require.NoError(t, err)
	require.Equal(t, after.KID(), unchanged.KID())
	require.Equal(t, 400, call(h.Rotate, "enc").Code)
}

func TestOIDCRotationLifecycleMatchesDistribution(t *testing.T) {
	f := vciFixture(t)
	ctx := context.Background()
	cache := oidc.NewOrgSignerCacheFromKEK(f.pool, [32]byte{48}, f.h.keys)
	h := NewKeyRotationHandler(&config.Config{}, f.pool).WithOrgRotators(cache, nil)
	call := func(fn echo.HandlerFunc, method, body string) *httptest.ResponseRecorder {
		e := echo.New()
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(method, "/", strings.NewReader(body))
		req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
		c := e.NewContext(req, rec)
		c.SetParamNames("org_id", "kind")
		c.SetParamValues(f.org.ID.String(), "oidc")
		if err := fn(c); err != nil {
			e.HTTPErrorHandler(err, c)
		}
		return rec
	}
	rec := call(h.Status, http.MethodGet, "")
	require.Equal(t, 200, rec.Code)
	var state struct {
		Keys []keyRotationEntry `json:"keys"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &state))
	require.Equal(t, "oidc", state.Keys[0].KeyKind)
	if distribution.AutoTenantKeys {
		// Public lazy provisioning is an intentional supported lifecycle.
		require.True(t, state.Keys[0].Rotatable)
		require.True(t, state.Keys[0].Schedulable)
		require.Equal(t, 200, call(h.Rotate, http.MethodPost, "").Code)
		require.Equal(t, 200, call(h.SetPolicy, http.MethodPut, `{"rotation_policy":"scheduled","rotation_interval_days":30}`).Code)
	} else {
		// Keep the private inherited-key restrictions, without global rotation.
		require.False(t, state.Keys[0].Rotatable)
		require.False(t, state.Keys[0].Schedulable)
		require.Equal(t, 409, call(h.Rotate, http.MethodPost, "").Code)
		require.Equal(t, 409, call(h.SetPolicy, http.MethodPut, `{"rotation_policy":"scheduled","rotation_interval_days":30}`).Code)
	}
	_, err := cache.GenerateForOrg(ctx, f.org.ID)
	require.NoError(t, err)
	require.Equal(t, 200, call(h.Rotate, http.MethodPost, "").Code)
	require.Equal(t, 200, call(h.SetPolicy, http.MethodPut, `{"rotation_policy":"scheduled","rotation_interval_days":30}`).Code)
	signing := NewOrgSigningKeyHandler(f.pool, cache, nil).WithCommercialPolicy(capability.New(func() license.State {
		return license.State{Tier: "business", Valid: true, LicenseExpiresAt: time.Now().Add(time.Hour)}
	}))
	beforeDelete, err := cache.Resolve(ctx, f.org.ID)
	require.NoError(t, err)
	require.Equal(t, 204, call(signing.Delete, http.MethodDelete, "").Code)
	signer, err := cache.Resolve(ctx, f.org.ID)
	require.NoError(t, err)
	require.Contains(t, string(signer.JWKS()), beforeDelete.KID(), "deletion preserves the retired tenant key during grace")
	if distribution.AutoTenantKeys {
		require.NotEqual(t, f.h.keys.KID(), signer.KID())
		require.NotEqual(t, beforeDelete.KID(), signer.KID(), "public deletion generates a replacement")
		require.Equal(t, 200, call(h.Rotate, http.MethodPost, "").Code)
		require.Equal(t, 200, call(signing.Get, http.MethodGet, "").Code)
	} else {
		require.Equal(t, f.h.keys.KID(), signer.KID())
		require.Equal(t, 409, call(h.Rotate, http.MethodPost, "").Code)
		require.Equal(t, 404, call(signing.Get, http.MethodGet, "").Code)
	}
}
