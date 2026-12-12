package handler

import (
	"encoding/json"
	"github.com/stretchr/testify/require"
	"testing"
)

func TestOpenAPILoginIsCookieMetadataOnly(t *testing.T) {
	raw, err := openAPIDocument()
	require.NoError(t, err)
	var d map[string]any
	require.NoError(t, json.Unmarshal(raw, &d))
	paths := d["paths"].(map[string]any)
	op := paths["/api/v1/auth/login"].(map[string]any)["post"].(map[string]any)
	response := op["responses"].(map[string]any)["200"].(map[string]any)
	schema := response["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	props := schema["properties"].(map[string]any)
	require.NotContains(t, props, "token")
	require.Contains(t, props, "permissions")
	require.Contains(t, response["headers"].(map[string]any), "Set-Cookie")
}
