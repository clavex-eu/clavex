package handler

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/google/uuid"
	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/require"
)

// Guards the actual mounted parameter name and the repository's capitalized
// wire fields; neither route coverage nor TypeScript fixtures establish these.
func TestFederationTAAdministrativeContracts(t *testing.T) {
	raw, err := os.ReadFile("spec/openapi.json")
	require.NoError(t, err)
	var spec struct {
		Paths      map[string]map[string]json.RawMessage `json:"paths"`
		Components struct {
			Schemas map[string]struct {
				Properties map[string]json.RawMessage `json:"properties"`
			} `json:"schemas"`
		} `json:"components"`
	}
	require.NoError(t, json.Unmarshal(raw, &spec))
	for _, row := range []struct{ path, method, success string }{
		{"subordinates", "get", "200"}, {"subordinates", "post", "201"}, {"subordinates", "put", "200"}, {"subordinates", "delete", "204"},
		{"subordinates/detail", "get", "200"}, {"trust-mark-types", "get", "200"}, {"trust-mark-types", "post", "201"}, {"trust-marks", "delete", "204"},
	} {
		var op struct {
			Responses   map[string]json.RawMessage `json:"responses"`
			Unavailable bool                       `json:"x-clavex-currently-unavailable"`
		}
		require.NoError(t, json.Unmarshal(spec.Paths["/api/v1/organizations/{org_id}/federation/"+row.path][row.method], &op))
		require.False(t, op.Unavailable)
		require.Contains(t, op.Responses, row.success)
	}
	data, err := json.Marshal(repository.FederationTrustMarkType{})
	require.NoError(t, err)
	var wire map[string]any
	require.NoError(t, json.Unmarshal(data, &wire))
	properties := spec.Components.Schemas["FederationTrustMarkTypeRecord"].Properties
	require.Len(t, properties, len(wire))
	for name := range wire {
		require.Contains(t, properties, name)
	}
	c := echo.New().NewContext(httptest.NewRequest("GET", "/", nil), httptest.NewRecorder())
	id := uuid.New()
	c.SetParamNames("org_id")
	c.SetParamValues(id.String())
	got, err := fedUUIDParam(c, "org_id")
	require.NoError(t, err)
	require.Equal(t, id, got)
	_, err = fedUUIDParam(c, "id")
	require.Error(t, err)
}
