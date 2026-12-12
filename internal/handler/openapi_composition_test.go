package handler

import (
	"encoding/json"
	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/require"
	"net/http/httptest"
	"testing"
)

func TestPublicPilotEmbeddedOpenAPIExcludesReservedContracts(t *testing.T) {
	e := echo.New()
	e.GET("/api/v1/openapi.json", OpenAPI)
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, httptest.NewRequest("GET", "/api/v1/openapi.json", nil))
	require.Equal(t, 200, rec.Code)
	var doc map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &doc))
	require.NotContains(t, doc["paths"], "/api/v1/system/cloud/provision")
	require.NotContains(t, doc["paths"], "/api/v1/system/cloud/billing-event")
	require.NotContains(t, doc["paths"], "/api/v1/organizations/{org_id}/billing")
	components := doc["components"].(map[string]any)
	require.NotContains(t, components["schemas"], "CloudProvisionRequest")
	require.NotContains(t, components["schemas"], "CloudProvisionResponse")
	require.NotContains(t, components["securitySchemes"], "cloudProvisionBearer")
	files, err := openapiFS.ReadDir("spec")
	require.NoError(t, err)
	require.Len(t, files, 1)
	require.Equal(t, "openapi.json", files[0].Name())
}
