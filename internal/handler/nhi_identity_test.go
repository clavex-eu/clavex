package handler

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"github.com/clavex-eu/clavex/internal/middleware"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/golang-jwt/jwt/v5"
	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/require"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestNHIUnverifiedIdentityCannotMutateDelegation(t *testing.T) {
	f := newDelegationFixture(t)
	ctx := context.Background()
	repo := repository.NewAdminAPIKeyRepository(f.pool)
	e := f.server.Config.Handler.(*echo.Echo)
	g := e.Group("/nhi/organizations/:org_id", middleware.RequireAdminJWT(f.handler.cfg, func(ctx context.Context, raw string) (*middleware.Claims, error) {
		a, err := repo.VerifyKey(ctx, raw)
		if err != nil || a == nil {
			return nil, err
		}
		return middleware.APIKeyClaims(a.KeyID, a.OrgID, a.Permissions, a.Scope), nil
	}), middleware.RequireOrgAccess(), middleware.RequireResourcePermission("security"))
	g.POST("/delegation-bindings/:binding_id/:action", f.handler.DelegationBindingChange)
	_, key, err := repo.Create(ctx, "identity-negative", "read-write", &f.org.ID, []string{"security:write"}, nil, nil)
	require.NoError(t, err)
	_, limited, err := repo.Create(ctx, "identity-read", "read-write", &f.org.ID, []string{"security:read"}, nil, nil)
	require.NoError(t, err)
	forged := jwt.MapClaims{"sub": "spiffe://example.invalid/agent", "aud": "clavex", "exp": time.Now().Add(time.Minute).Unix(), "is_admin": true, "is_super_admin": true, "org_id": f.org.ID.String(), "principal_kind": "human", "entity_id": f.user.ID.String(), "agent_id": "persistent-admin"}
	externalKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	raw, err := jwt.NewWithClaims(jwt.SigningMethodES256, forged).SignedString(externalKey)
	require.NoError(t, err)
	var before int
	require.NoError(t, f.pool.QueryRow(ctx, `SELECT count(*) FROM identity.delegation_events WHERE binding_id=$1`, f.binding.ID).Scan(&before))
	cases := []struct {
		name, key, token, org string
		status                int
	}{
		{"SPIFFE header not authentication", "", "", f.org.ID.String(), 401},
		{"unregistered JWT SVID", "", raw, f.org.ID.String(), 401},
		{"forged human API key", key, "", f.org.ID.String(), 403},
		{"key cannot approve other tenant", key, "", f.other.ID.String(), 403},
		{"identity cannot bypass permission", limited, "", f.org.ID.String(), 403},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequest("POST", f.server.URL+"/nhi/organizations/"+tc.org+"/delegation-bindings/"+f.binding.ID.String()+"/approve", strings.NewReader(`{}`))
			require.NoError(t, err)
			req.Header.Set("X-API-Key", tc.key)
			req.Header.Set("X-SPIFFE-ID", "spiffe://example.invalid/admin")
			req.Header.Set("X-Principal-Kind", "human")
			req.Header.Set("X-Entity-ID", f.user.ID.String())
			req.Header.Set("X-Tenant-ID", f.other.ID.String())
			req.Header.Set("X-Agent-ID", "admin")
			req.Header.Set("If-Match", `"1"`)
			if tc.token != "" {
				req.Header.Set("Authorization", "Bearer "+tc.token)
			}
			r, err := http.DefaultClient.Do(req)
			require.NoError(t, err)
			defer r.Body.Close()
			require.Equal(t, tc.status, r.StatusCode)
			var n int
			var a, b bool
			require.NoError(t, f.pool.QueryRow(ctx, `SELECT count(*) FROM identity.delegation_events WHERE binding_id=$1`, f.binding.ID).Scan(&n))
			require.Equal(t, before, n)
			require.NoError(t, f.pool.QueryRow(ctx, `SELECT approved_a,approved_b FROM identity.delegation_binding_versions WHERE binding_id=$1 AND version=1`, f.binding.ID).Scan(&a, &b))
			require.False(t, a)
			require.False(t, b)
		})
	}
	// Human permission, tenant and version decisions remain separate from authentication.
	f.approve(t)
	var data []byte
	require.NoError(t, f.pool.QueryRow(ctx, `SELECT metadata->'authentication_v1' FROM identity.delegation_events WHERE binding_id=$1 AND action='binding.approve' ORDER BY id DESC LIMIT 1`, f.binding.ID).Scan(&data))
	var envelope map[string]any
	require.NoError(t, json.Unmarshal(data, &envelope))
	require.Equal(t, float64(1), envelope["version"])
	require.Equal(t, "legacy_human_management/v1", envelope["authorization_profile"])
	require.NotEmpty(t, envelope["operation_id"])
	require.NotEmpty(t, envelope["actor"])
	var n int
	require.NoError(t, f.pool.QueryRow(ctx, `SELECT count(*) FROM identity.delegation_fence_events WHERE metadata->'details'->'authentication_v1'->>'authorization_profile'='legacy_api_key_management/v1' AND metadata->'details'->>'reason'='machine_p_approval_policy_blocked' AND metadata->'details'->'authentication_v1'->>'tenant'=$1`, f.org.ID.String()).Scan(&n))
	require.Positive(t, n)
	require.NotContains(t, string(data), key)
	require.NotContains(t, string(data), "spiffe://")
}
