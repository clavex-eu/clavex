package handler

import (
	"crypto/tls"
	"encoding/json"
	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/require"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// m2mHTTP exercises the real Echo token route, including error serialisation.
func m2mHTTP(h *OIDCHandler, slug string, form url.Values, id, secret string, tlsState *tls.ConnectionState) *httptest.ResponseRecorder {
	e := echo.New()
	e.POST("/:org_slug/token", h.Token)
	req := httptest.NewRequest(http.MethodPost, "https://attacker.invalid/"+slug+"/token", strings.NewReader(form.Encode()))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationForm)
	req.Header.Set("X-Forwarded-Host", "attacker.invalid")
	req.Header.Set("X-Forwarded-Proto", "http")
	if id != "" {
		req.SetBasicAuth(id, secret)
	}
	req.TLS = tlsState
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, req)
	return rec
}

func assertM2MRejected(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	require.GreaterOrEqual(t, rec.Code, 400)
	var body map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	for _, field := range []string{"access_token", "id_token", "refresh_token", "token"} {
		require.NotContains(t, body, field, "a rejected request must not issue tokens")
	}
}
