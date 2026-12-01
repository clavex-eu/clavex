package server

import (
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/clavex-eu/clavex/internal/config"
	"github.com/clavex-eu/clavex/internal/models"
	"github.com/clavex-eu/clavex/internal/oidc"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/golang-jwt/jwt/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

func TestMountedSCIMAndGovernanceContracts(t *testing.T) {
	dsn, addr := os.Getenv("PUBLIC_VCT_TEST_DSN"), os.Getenv("PUBLIC_VCT_TEST_REDIS")
	if dsn == "" || addr == "" {
		t.Skip("isolated public schema and Redis required")
	}
	db, err := pgxpool.ParseConfig(dsn)
	require.NoError(t, err)
	require.Equal(t, "127.0.0.1", db.ConnConfig.Host)
	require.Equal(t, "clavex_rel03_consumer", db.ConnConfig.Database)
	require.True(t, strings.HasPrefix(addr, "127.0.0.1:"))
	db.ConnConfig.RuntimeParams["search_path"] = "identity,sessions,audit,public"
	ctx := t.Context()
	pool, err := pgxpool.NewWithConfig(ctx, db)
	require.NoError(t, err)
	defer pool.Close()
	cache := redis.NewClient(&redis.Options{Addr: addr})
	defer cache.Close()
	cfg := &config.Config{}
	cfg.Auth.IssuerBase = "https://issuer.example"
	cfg.Auth.AdminSecret = rand.Text() + rand.Text()
	keys, err := oidc.LoadKeySet(newSwedenTestKey(t, t.TempDir(), "scim", x509.KeyUsageDigitalSignature, false).keyPath)
	require.NoError(t, err)
	srv := New(cfg, pool, cache, keys)
	orgs := repository.NewOrgRepository(pool)
	org, err := orgs.Create(ctx, "SCIM fixture", "scim-"+strings.ToLower(rand.Text()[:8]), nil)
	require.NoError(t, err)
	user, err := repository.NewUserRepository(pool).Create(ctx, org.ID, "operator@example.invalid", nil, nil)
	require.NoError(t, err)
	admin, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"sub": user.ID.String(), "org_id": org.ID.String(), "is_admin": true, "exp": time.Now().Add(time.Hour).Unix()}).SignedString([]byte(cfg.Auth.AdminSecret))
	require.NoError(t, err)
	call := func(method, path, authorization, body string, want int) []byte {
		t.Helper()
		req := httptest.NewRequest(method, cfg.Auth.IssuerBase+path, strings.NewReader(body))
		if authorization != "" {
			req.Header.Set("Authorization", authorization)
		}
		req.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		srv.echo.ServeHTTP(response, req)
		require.Equal(t, want, response.Code, "%s %s", method, path)
		if want != http.StatusNoContent {
			require.True(t, strings.HasPrefix(response.Header().Get("Content-Type"), "application/json"))
		}
		return response.Body.Bytes()
	}
	root := "/api/v1/organizations/" + org.ID.String() + "/scim/tokens"
	raw := call("POST", root, "Bearer "+admin, `{"label":"fixture"}`, 201)
	var credential struct {
		ID    string `json:"id"`
		Token string `json:"token"`
	}
	require.NoError(t, json.Unmarshal(raw, &credential))
	require.NotEmpty(t, credential.Token)
	listed := call("GET", root, "Bearer "+admin, "", 200)
	require.NotContains(t, string(listed), credential.Token)
	base := "/" + org.Slug + "/scim/v2"
	bearer := "Bearer " + credential.Token
	call("GET", base+"/ServiceProviderConfig", "", "", 401)
	call("GET", base+"/ServiceProviderConfig", bearer, "", 200)
	call("GET", base+"/Schemas", bearer, "", 200)
	call("GET", base+"/Schemas/urn:ietf:params:scim:schemas:core:2.0:User", bearer, "", 200)
	resources := call("GET", base+"/Users?startIndex=9223372036854775807&count=9223372036854775807", bearer, "", 200)
	require.JSONEq(t, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:ListResponse"],"startIndex":9223372036854775807,"itemsPerPage":200,"totalResults":1,"Resources":[]}`, string(resources))
	created := call("POST", base+"/Users", bearer, `{"userName":"member@example.invalid","active":true}`, 201)
	var member struct {
		ID     string `json:"id"`
		Active bool   `json:"active"`
	}
	require.NoError(t, json.Unmarshal(created, &member))
	require.True(t, member.Active)
	userPath := base + "/Users/" + member.ID
	call("GET", userPath, bearer, "", 200)
	call("PUT", userPath, bearer, `{"active":true,"name":{"givenName":"Fixture"}}`, 200)
	call("PATCH", userPath, bearer, `{"Operations":[{"op":"replace","path":"name.familyName","value":"Member"}]}`, 200)
	created = call("POST", base+"/Groups", bearer, `{"displayName":"Fixture Group","members":[{"value":"`+member.ID+`"}]}`, 201)
	var group struct {
		ID string `json:"id"`
	}
	require.NoError(t, json.Unmarshal(created, &group))
	groupPath := base + "/Groups/" + group.ID
	call("GET", base+"/Groups", bearer, "", 200)
	call("GET", groupPath, bearer, "", 200)
	call("PUT", groupPath, bearer, `{"members":[]}`, 200)
	call("PATCH", groupPath, bearer, `{"Operations":[{"op":"add","path":"members","value":[{"value":"`+member.ID+`"}]}]}`, 200)
	call("DELETE", groupPath, bearer, "", 204)
	call("DELETE", userPath, bearer, "", 204)
	call("DELETE", root+"/"+credential.ID, "Bearer "+admin, "", 204)
	call("GET", base+"/Users", bearer, "", 401)
	// Tenant widget settings share the same saved configuration in both views.
	account := "/api/v1/organizations/" + org.ID.String() + "/account-center"
	call("GET", account, "Bearer "+admin, "", 200)
	call("PUT", account, "Bearer "+admin, `{"page_title":"Fixture account"}`, 200)
	publicConfig := call("GET", "/"+org.Slug+"/account-center/config", "", "", 200)
	require.Contains(t, string(publicConfig), "Fixture account")

	review := "/api/v1/organizations/" + org.ID.String() + "/access-reviews"
	created = call("POST", review, "Bearer "+admin, `{"name":"Fixture review","starts_at":"2030-01-01T00:00:00Z","ends_at":"2030-02-01T00:00:00Z"}`, 201)
	var campaign models.AccessReviewCampaign
	require.NoError(t, json.Unmarshal(created, &campaign))
	require.Equal(t, "pending", campaign.Status)
	role, err := repository.NewUserRepository(pool).CreateRole(ctx, org.ID, "fixture-role", nil)
	require.NoError(t, err)
	reviews := repository.NewAccessReviewRepository(pool)
	require.NoError(t, reviews.BulkCreateItems(ctx, []repository.CreateItemParams{{
		CampaignID: campaign.ID, OrgID: org.ID, UserID: user.ID, RoleID: role.ID, ReviewerID: user.ID,
	}}))
	campaignURL := review + "/" + campaign.ID.String()
	call("GET", review, "Bearer "+admin, "", 200)
	call("GET", campaignURL, "Bearer "+admin, "", 200)
	response := call("GET", campaignURL+"/items", "Bearer "+admin, "", 200)
	var items []models.AccessReviewItem
	require.NoError(t, json.Unmarshal(response, &items))
	require.Len(t, items, 1)
	require.Equal(t, org.ID, items[0].OrgID)
	require.NotContains(t, string(response), `"token"`)
	call("GET", campaignURL+"/report", "Bearer "+admin, "", 200)
	call("DELETE", campaignURL, "Bearer "+admin, "", 204)

	ciba := "/api/v1/organizations/" + org.ID.String() + "/ciba"
	notifications := ciba + "/notification-config"
	cibaConfig := call("GET", notifications, "Bearer "+admin, "", 200)
	require.Contains(t, string(cibaConfig), `"webhook_secret":null`)
	testSecret := rand.Text()
	cibaConfig = call("PUT", notifications, "Bearer "+admin, `{"webhook_secret":"`+testSecret+`"}`, 200)
	require.Contains(t, string(cibaConfig), `"webhook_secret_set":true`)
	require.NotContains(t, string(cibaConfig), testSecret)
	call("DELETE", notifications, "Bearer "+admin, "", 204)
	require.JSONEq(t, "[]", string(call("GET", ciba+"/pending", "Bearer "+admin, "", 200)))
	deviceToken := call("POST", ciba+"/device-tokens", "Bearer "+admin, `{"user_id":"`+user.ID.String()+`","platform":"fcm","device_token":"fixture-token"}`, 200)
	var registeredDevice struct{ ID string }
	require.NoError(t, json.Unmarshal(deviceToken, &registeredDevice))
	require.NotEmpty(t, registeredDevice.ID)
	devices := call("GET", ciba+"/device-tokens?user_id="+user.ID.String(), "Bearer "+admin, "", 200)
	require.Contains(t, string(devices), registeredDevice.ID)
	call("DELETE", ciba+"/device-tokens/"+registeredDevice.ID, "Bearer "+admin, "", 204)

}
