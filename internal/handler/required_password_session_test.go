package handler

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/clavex-eu/clavex/internal/session"
	"github.com/labstack/echo/v4"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

type requiredSessionReader struct {
	redis.UniversalClient
	result string
	err    error
}

func (s requiredSessionReader) Get(context.Context, string) *redis.StringCmd {
	return redis.NewStringResult(s.result, s.err)
}

func TestRequiredPasswordSessionUnavailable(t *testing.T) {
	for _, tc := range []struct {
		name, result string
		err          error
	}{
		{"absent", "", redis.Nil},
		{"store error", "", errors.New("store unavailable")},
		{"missing subject", "{}", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := OIDCHandler{store: session.NewStore(requiredSessionReader{result: tc.result, err: tc.err})}
			form := url.Values{"login_session_id": {"synthetic"}, "password": {"example-input"}, "confirm": {"example-input"}}
			req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(form.Encode()))
			req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationForm)
			rec := httptest.NewRecorder()
			c := echo.New().NewContext(req, rec)
			var e *echo.HTTPError
			require.ErrorAs(t, h.UpdatePasswordSubmit(c), &e)
			require.Equal(t, http.StatusBadRequest, e.Code)
			require.Equal(t, "invalid or expired session", e.Message)
			require.Empty(t, rec.Body.String())
		})
	}
}
