package middleware

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"github.com/clavex-eu/clavex/internal/nhi/spiffe"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/labstack/echo/v4"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/stretchr/testify/require"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestSPIFFEContextCannotEnterManagementOrCreateEntity(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	public, err := jwk.FromRaw(&key.PublicKey)
	require.NoError(t, err)
	require.NoError(t, public.Set(jwk.KeyUsageKey, "jwt-svid"))
	require.NoError(t, public.Set(jwk.KeyIDKey, "fixture-key"))
	bundle, err := json.Marshal(map[string]any{"keys": []any{public}})
	require.NoError(t, err)
	id := "spiffe://test.invalid/workload"
	aud := "https://issuer.example/a"
	raw, err := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{"sub": id, "aud": aud, "exp": time.Now().Add(time.Minute).Unix()}).SignedString(key)
	require.NoError(t, err)
	evidence, err := spiffe.Verify(raw, spiffe.Authority{ID: "test", Domain: "test.invalid", Bundle: bundle}, id, aud, 300, time.Now())
	require.NoError(t, err)
	c := echo.New().NewContext(httptest.NewRequest("POST", "/a/token", nil), httptest.NewRecorder())
	org := uuid.New()
	require.False(t, AdmitSPIFFEClient(c, &spiffe.Evidence{}, org, "registered", strings.Repeat("a", 64)))
	require.True(t, AdmitSPIFFEClient(c, evidence, org, "registered", strings.Repeat("a", 64)))
	require.Nil(t, GetClaims(c))
	require.Empty(t, ManagementActor(c))
	require.False(t, IsHumanManagement(c))
	require.False(t, IsMachineManagement(c))
	require.False(t, AdmitManagementOperation(c, "P.approve", false))
	require.False(t, SPIFFEClientAdmitted(c, uuid.New(), "registered"))
	require.False(t, SPIFFEClientAdmitted(c, org, "different"))
	a := c.Request().Context().Value(oauthAuthenticationKey{}).(*authenticationContext)
	require.Nil(t, a.entity)
	require.Nil(t, a.decision)
	for _, guard := range []echo.MiddlewareFunc{RequireOrgAccess(), RequireSuperAdmin(), RequireResourcePermission("security")} {
		require.Error(t, guard(func(echo.Context) error { t.Fatal("SPIFFE entered management effect"); return nil })(c))
	}
	a.profile = 255
	require.False(t, SPIFFEClientAdmitted(c, org, "registered"))
}
