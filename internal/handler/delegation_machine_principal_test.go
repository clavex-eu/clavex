package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/clavex-eu/clavex/internal/middleware"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/google/uuid"
	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/require"
)

func TestDelegationMachinePolicyDeniedDurably(t *testing.T) {
	f := newDelegationFixture(t)
	ctx := context.Background()
	repo := repository.NewAdminAPIKeyRepository(f.pool)
	verify := middleware.APIKeyVerifyFunc(func(ctx context.Context, raw string) (*middleware.Claims, error) {
		a, err := repo.VerifyKey(ctx, raw)
		if err != nil || a == nil {
			return nil, err
		}
		return middleware.APIKeyClaims(a.KeyID, a.OrgID, a.Permissions, a.Scope), nil
	})
	e := f.server.Config.Handler.(*echo.Echo)
	g := e.Group("/machine/organizations/:org_id", middleware.RequireAdminJWT(f.handler.cfg, verify), middleware.RequireOrgAccess(), middleware.RequireResourcePermission("security"))
	g.POST("/delegation-bindings/:binding_id/:action", f.handler.DelegationBindingChange)
	g.POST("/delegation-bindings", f.handler.DelegationBindingCreate)
	trustHandler := NewCrossOrgTrustHandler(f.handler.pool)
	g.DELETE("/cross-org-trusts/:trust_id", trustHandler.Revoke)
	key, raw, err := repo.Create(ctx, "restricted-management", "read-write", &f.org.ID, []string{"security:write"}, nil, nil)
	require.NoError(t, err)
	actor := "api_key:" + f.org.ID.String() + ":" + key.ID.String()
	path := "/machine/organizations/" + f.org.ID.String() + "/delegation-bindings/" + f.binding.ID.String() + "/approve"
	var before int
	require.NoError(t, f.pool.QueryRow(ctx, `SELECT count(*) FROM identity.delegation_events WHERE binding_id=$1`, f.binding.ID).Scan(&before))
	call := func(raw, path string) int {
		req, _ := http.NewRequest("POST", f.server.URL+path, nil)
		req.Header.Set("X-API-Key", raw)
		req.Header.Set("X-Owner", uuid.NewString())
		req.Header.Set("If-Match", `"1"`)
		res, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		defer res.Body.Close()
		var data map[string]any
		require.NoError(t, json.NewDecoder(res.Body).Decode(&data))
		return res.StatusCode
	}
	require.Equal(t, 403, call(raw, path))
	var n int
	require.NoError(t, f.pool.QueryRow(ctx, `SELECT count(*) FROM identity.delegation_fence_events WHERE action='request.denied' AND metadata->'details'->>'authenticated_owner'=$1 AND metadata->'details'->>'principal_kind'='api_key' AND metadata->'details'->>'reason'='machine_p_approval_policy_blocked'`, actor).Scan(&n))
	require.Equal(t, 1, n)
	require.Equal(t, 403, call(raw, "/machine/organizations/"+f.other.ID.String()+"/delegation-bindings/"+f.binding.ID.String()+"/approve"))
	_, readKey, err := repo.Create(ctx, "read-only", "read-only", &f.org.ID, []string{"security:read"}, nil, nil)
	require.NoError(t, err)
	require.Equal(t, 403, call(readKey, path))
	expired := time.Now().Add(-time.Minute).Format(time.RFC3339)
	_, expiredKey, err := repo.Create(ctx, "expired", "read-write", &f.org.ID, []string{"security:write"}, nil, &expired)
	require.NoError(t, err)
	require.Equal(t, 401, call(expiredKey, path))
	require.NoError(t, repo.RevokeForOrg(ctx, key.ID, f.org.ID))
	require.Equal(t, 401, call(raw, path))
	require.NoError(t, f.pool.QueryRow(ctx, `SELECT count(*) FROM identity.delegation_fence_events WHERE metadata->'details'->>'authenticated_owner'=$1`, actor).Scan(&n))
	require.Equal(t, 1, n)
	_, newKey, err := repo.Create(ctx, "replacement", "read-write", &f.org.ID, []string{"security:write"}, nil, nil)
	require.NoError(t, err)
	require.Equal(t, 403, call(newKey, path))
	var after int
	var a, b bool
	require.NoError(t, f.pool.QueryRow(ctx, `SELECT count(*) FROM identity.delegation_events WHERE binding_id=$1`, f.binding.ID).Scan(&after))
	require.Equal(t, before, after)
	require.NoError(t, f.pool.QueryRow(ctx, `SELECT approved_a,approved_b FROM identity.delegation_binding_versions WHERE binding_id=$1 AND version=1`, f.binding.ID).Scan(&a, &b))
	require.False(t, a)
	require.False(t, b)
	// Existing separate human administrators still approve through original HTTP routes.
	f.approve(t)
	req, _ := http.NewRequest("DELETE", f.server.URL+"/machine/organizations/"+f.org.ID.String()+"/cross-org-trusts/"+f.binding.TrustID.String(), nil)
	req.Header.Set("X-API-Key", newKey)
	res, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	require.NoError(t, res.Body.Close())
	require.Equal(t, 204, res.StatusCode)
	verified, err := repo.VerifyKey(ctx, newKey)
	require.NoError(t, err)
	newActor := "api_key:" + f.org.ID.String() + ":" + verified.KeyID.String()
	var recorded string
	require.NoError(t, f.pool.QueryRow(ctx, `SELECT actor FROM identity.delegation_events WHERE binding_id=$1 AND action='trust.revoked' ORDER BY id DESC LIMIT 1`, f.binding.ID).Scan(&recorded))
	require.Equal(t, newActor, recorded)
	require.NoError(t, f.pool.QueryRow(ctx, `SELECT authenticated_owner FROM identity.delegation_operations WHERE operation_kind='trust.invalidate' AND authenticated_owner=$1 ORDER BY created_at DESC LIMIT 1`, newActor).Scan(&recorded))
	require.Equal(t, newActor, recorded)
}
