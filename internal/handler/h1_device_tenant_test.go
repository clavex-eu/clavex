package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/clavex-eu/clavex/internal/session"
	"github.com/google/uuid"
	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/require"
)

func TestPublicBaselineDeviceTenantBoundariesAndLegitimateExchange(t *testing.T) {
	f := newH1HTTPFixture(t)
	ctx := context.Background()
	client, secret, err := f.h.clients.Create(ctx, f.org.ID, "", "isolated device", []string{"https://rp.invalid/cb"}, nil, []string{"urn:ietf:params:oauth:grant-type:device_code"}, nil, nil, false)
	require.NoError(t, err)
	dc, raw, err := f.h.deviceCodes.Create(ctx, f.org.ID, client.ClientID, "openid", time.Minute)
	require.NoError(t, err)
	user, err := f.h.users.Create(ctx, f.org.ID, uuid.NewString()+"@example.invalid", nil, nil)
	require.NoError(t, err)
	other, err := f.h.users.Create(ctx, f.other.ID, uuid.NewString()+"@example.invalid", nil, nil)
	require.NoError(t, err)
	saveSSO := func(uid, orgID, slug string) string {
		pending, err := f.h.store.BeginBrowser(ctx, uuid.MustParse(orgID))
		require.NoError(t, err)
		lineage, err := f.h.store.CompleteBrowser(ctx, uuid.MustParse(orgID), uuid.MustParse(uid), pending, session.SSOSessionTTL)
		require.NoError(t, err)
		sid := uuid.NewString()
		require.NoError(t, f.h.store.SaveSSOSession(ctx, &session.SSOSession{Lineage: lineage, ID: sid, UserID: uid, OrgID: orgID, OrgSlug: slug, CreatedAt: time.Now()}))
		t.Cleanup(func() { _ = f.h.store.DeleteSSOSession(ctx, sid) })
		return sid
	}
	require.NoError(t, f.h.users.SetPassword(ctx, user.ID, "isolated-device-login-password"))
	ownSSO := saveSSO(user.ID.String(), f.org.ID.String(), f.org.Slug)
	otherSSO := saveSSO(other.ID.String(), f.other.ID.String(), f.other.Slug)
	e := echo.New()
	e.POST("/:org_slug/device", f.h.DeviceUserSubmit)
	e.GET("/:org_slug/device/login", f.h.DeviceLoginPage)
	e.POST("/:org_slug/device/login", f.h.DeviceLoginSubmit)
	e.GET("/:org_slug/device/consent", f.h.DeviceConsentPage)
	e.POST("/:org_slug/device/consent", f.h.DeviceConsentSubmit)
	e.POST("/:org_slug/token", f.h.Token)
	call := func(method, slug, path, sid string, form url.Values, basic bool) *httptest.ResponseRecorder {
		u := "/" + slug + path
		if method == http.MethodGet {
			u += "?" + form.Encode()
		}
		req := httptest.NewRequest(method, u, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if sid != "" {
			req.AddCookie(&http.Cookie{Name: ssoCookie, Value: sid})
		}
		if basic {
			req.SetBasicAuth(client.ClientID, secret)
		}
		rec := httptest.NewRecorder()
		e.ServeHTTP(rec, req)
		return rec
	}
	before := f.authority(t)
	for _, tc := range []struct {
		method, path string
		form         url.Values
		want         int
	}{
		{"POST", "/device", url.Values{"user_code": {dc.UserCode}}, 422},
		{"GET", "/device/login", url.Values{"dc_id": {dc.ID.String()}}, 404},
		{"POST", "/device/login", url.Values{"dc_id": {dc.ID.String()}, "email": {other.Email}, "password": {"irrelevant"}}, 404},
		{"GET", "/device/consent", url.Values{"dc_id": {dc.ID.String()}}, 404},
		{"POST", "/device/consent", url.Values{"dc_id": {dc.ID.String()}, "action": {"allow"}}, 404},
		{"POST", "/device/consent", url.Values{"dc_id": {dc.ID.String()}, "action": {"deny"}}, 404},
	} {
		t.Run(tc.method+tc.path+tc.form.Get("action"), func(t *testing.T) {
			rec := call(tc.method, f.other.Slug, tc.path, otherSSO, tc.form, false)
			require.Equal(t, tc.want, rec.Code, rec.Body.String())
			require.NotContains(t, rec.Body.String(), client.Name)
			after, err := f.h.deviceCodes.GetByID(ctx, dc.ID)
			require.NoError(t, err)
			require.Nil(t, after.IsAuthorized)
			require.Nil(t, after.UserID)
			require.Equal(t, before, f.authority(t))
		})
	}
	// A restored/inconsistent SSO cannot substitute a user from another tenant.
	badSSO := saveSSO(other.ID.String(), f.other.ID.String(), f.org.Slug)
	rec := call("POST", f.org.Slug, "/device/consent", badSSO, url.Values{"dc_id": {dc.ID.String()}, "action": {"allow"}}, false)
	require.Equal(t, 403, rec.Code)
	after, err := f.h.deviceCodes.GetByID(ctx, dc.ID)
	require.NoError(t, err)
	require.Nil(t, after.IsAuthorized)
	// Existing same-tenant user-code, login display, consent and token flow works.
	rec = call("POST", f.org.Slug, "/device/login", "", url.Values{"dc_id": {dc.ID.String()}, "email": {user.Email}, "password": {"isolated-device-login-password"}}, false)
	require.Equal(t, 302, rec.Code, rec.Body.String())
	for _, cookie := range rec.Result().Cookies() {
		if cookie.Name == ssoCookie {
			t.Cleanup(func() { _ = f.h.store.DeleteSSOSession(ctx, cookie.Value) })
		}
	}
	require.Equal(t, 302, call("POST", f.org.Slug, "/device", ownSSO, url.Values{"user_code": {dc.UserCode}}, false).Code)
	require.Equal(t, 200, call("GET", f.org.Slug, "/device/login", ownSSO, url.Values{"dc_id": {dc.ID.String()}}, false).Code)
	require.Equal(t, 200, call("GET", f.org.Slug, "/device/consent", ownSSO, url.Values{"dc_id": {dc.ID.String()}}, false).Code)
	require.Equal(t, 200, call("POST", f.org.Slug, "/device/consent", ownSSO, url.Values{"dc_id": {dc.ID.String()}, "action": {"allow"}}, false).Code)
	rec = call("POST", f.org.Slug, "/token", "", url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:device_code"}, "device_code": {raw}}, true)
	require.Equal(t, 200, rec.Code, rec.Body.String())
	var body map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	token, _, _, err := f.h.newTC("https://issuer.example/" + f.org.Slug).VerifyAccessToken(body["access_token"].(string))
	require.NoError(t, err)
	require.Equal(t, user.ID.String(), token.Subject())
	// Historical corrupt approvals also fail at the issuance boundary.
	corrupt, rawCorrupt, err := f.h.deviceCodes.Create(ctx, f.org.ID, client.ClientID, "openid", time.Minute)
	require.NoError(t, err)
	require.Error(t, f.h.deviceCodes.Authorize(ctx, corrupt.ID, other.ID))
	// Simulate an existing inconsistent approval, which new authorization now rejects.
	tag, err := f.h.pool.Exec(ctx, "UPDATE identity.device_codes SET user_id=$1,is_authorized=true WHERE id=$2", other.ID, corrupt.ID)
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected())
	before = f.authority(t)
	rec = call("POST", f.org.Slug, "/token", "", url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:device_code"}, "device_code": {rawCorrupt}}, true)
	require.Equal(t, 400, rec.Code, rec.Body.String())
	require.NotContains(t, rec.Body.String(), "access_token")
	require.Equal(t, before, f.authority(t))
}
