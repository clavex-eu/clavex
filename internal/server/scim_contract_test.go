package server

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/clavex-eu/clavex/internal/config"
	"github.com/clavex-eu/clavex/internal/forwardauth"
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
	// Verify the mounted outbound delivery log with a synthetic record. No
	// request is sent to the configured endpoint.
	pushRoot := "/api/v1/organizations/" + org.ID.String() + "/scim-push"
	pushToken := rand.Text()
	pushBody, err := json.Marshal(map[string]any{
		"name": "Fixture outbound", "endpoint_url": "https://directory.example.invalid",
		"bearer_token": pushToken, "enabled_events": []string{"user.created"},
	})
	require.NoError(t, err)
	pushResponse := call("POST", pushRoot, "Bearer "+admin, string(pushBody), 201)
	require.NotContains(t, string(pushResponse), pushToken)
	var outbound models.ScimPushConfig
	require.NoError(t, json.Unmarshal(pushResponse, &outbound))
	state := repository.NewScimPushDeliveryRepository(pool)
	status := http.StatusCreated
	require.NoError(t, state.RecordAttempt(ctx, pool, repository.ScimDeliveryParams{
		ConfigID: outbound.ID, Event: "user.created", SubjectID: &user.ID,
		SubjectType: "user", HTTPStatus: &status,
	}))
	logResponse := call("GET", pushRoot+"/"+outbound.ID.String()+"/deliveries", "Bearer "+admin, "", 200)
	var deliveries []models.ScimPushDelivery
	require.NoError(t, json.Unmarshal(logResponse, &deliveries))
	require.Len(t, deliveries, 1)
	require.Equal(t, outbound.ID, deliveries[0].ConfigID)
	require.Equal(t, "user.created", deliveries[0].Event)
	require.True(t, deliveries[0].Success)
	savedDelivery, err := state.GetDelivery(ctx, org.ID, outbound.ID, deliveries[0].ID)
	require.NoError(t, err)
	require.Equal(t, deliveries[0].ID, savedDelivery.ID)
	retryPath := pushRoot + "/" + outbound.ID.String() + "/deliveries/" + strconv.FormatInt(savedDelivery.ID, 10) + "/retry"
	call("POST", retryPath, "Bearer "+admin, "", http.StatusAccepted)
	var pending bool
	require.NoError(t, pool.QueryRow(ctx, `
		SELECT EXISTS(SELECT 1 FROM identity.scim_push_pending WHERE config_id=$1 AND subject_id=$2)
	`, outbound.ID, user.ID).Scan(&pending))
	require.True(t, pending)

	call("DELETE", pushRoot+"/"+outbound.ID.String(), "Bearer "+admin, "", 204)

	// Exercise verification and revocation as the owner of the browser session.
	sessionToken := rand.Text()
	sessionHash := sha256.Sum256([]byte(sessionToken))
	browserSessions := forwardauth.NewBrowserSessionRepository(pool)
	require.NoError(t, browserSessions.Create(ctx, org.ID, user.ID, hex.EncodeToString(sessionHash[:]), "fixture", "127.0.0.1", time.Hour))
	forwardRequest := func(action string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, cfg.Auth.IssuerBase+"/"+org.Slug+"/auth/"+action, nil)
		req.AddCookie(&http.Cookie{Name: "_clavex_session", Value: sessionToken})
		resp := httptest.NewRecorder()
		srv.echo.ServeHTTP(resp, req)
		return resp
	}
	verify := forwardRequest("verify")
	require.Equal(t, http.StatusOK, verify.Code)
	require.Empty(t, verify.Body.String())
	require.Equal(t, user.ID.String(), verify.Header().Get("X-Auth-User-Id"))
	require.Equal(t, org.ID.String(), verify.Header().Get("X-Auth-Org-Id"))
	require.Equal(t, http.StatusFound, forwardRequest("sign-out?rd=/").Code)
	require.Equal(t, http.StatusUnauthorized, forwardRequest("verify").Code)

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

	adminRoot := "/api/v1/organizations/" + org.ID.String()
	client, _, err := repository.NewClientRepository(pool).RegisterClient(ctx, repository.RegisterClientParams{
		OrgID: org.ID, Name: "Family contract fixture", TokenEndpointAuthMethod: "none",
		RedirectURIs: []string{"https://fixture.example.invalid/callback"}, GrantTypes: []string{"authorization_code"},
	})
	require.NoError(t, err)
	families := adminRoot + "/app-families"
	familyBody := call("POST", families, "Bearer "+admin, `{"name":"Fixture family"}`, 201)
	var family models.AppFamily
	require.NoError(t, json.Unmarshal(familyBody, &family))
	memberPath := families + "/" + family.ID.String() + "/members"
	payload, err := json.Marshal(map[string]string{"client_id": client.ClientID})
	require.NoError(t, err)
	memberBody := call("POST", memberPath, "Bearer "+admin, string(payload), 201)
	require.Contains(t, string(memberBody), client.ClientID)
	call("DELETE", memberPath+"/"+client.ClientID, "Bearer "+admin, "", 204)

	entityReviews := adminRoot + "/entity-review-campaigns"
	campaignInput, err := json.Marshal(map[string]any{
		"name": "Role fixture", "entity_type": "role", "reviewer_id": user.ID,
		"starts_at": time.Now().Add(time.Hour), "ends_at": time.Now().Add(2 * time.Hour),
	})
	require.NoError(t, err)
	rawCampaign := call("POST", entityReviews, "Bearer "+admin, string(campaignInput), 201)
	var entityCampaign models.EntityReviewCampaign
	require.NoError(t, json.Unmarshal(rawCampaign, &entityCampaign))
	entityItem, err := repository.NewEntityReviewRepository(pool).CreateItem(ctx, repository.CreateEntityReviewItemParams{
		CampaignID: entityCampaign.ID, OrgID: org.ID, EntityType: "role", EntityID: role.ID.String(),
		EntityName: role.Name, ReviewerID: user.ID,
	})
	require.NoError(t, err)
	require.NotEmpty(t, entityItem.Token)
	listedItems := call("GET", entityReviews+"/"+entityCampaign.ID.String()+"/items", "Bearer "+admin, "", 200)
	require.Contains(t, string(listedItems), entityItem.ID.String())
	require.NotContains(t, string(listedItems), entityItem.Token)
	decision, err := json.Marshal(map[string]string{"token": entityItem.Token, "decision": "confirmed"})
	require.NoError(t, err)
	decided := call("POST", adminRoot+"/entity-review/decide", "Bearer "+admin, string(decision), 200)
	require.Contains(t, string(decided), `"decision":"confirmed"`)
	require.NotContains(t, string(decided), entityItem.Token)

	rpc := call("POST", adminRoot+"/mcp", "Bearer "+admin, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, 200)
	require.Contains(t, string(rpc), `"name":"clavex_audit_copilot"`)
	pollRepo := repository.NewSSFStreamRepository(pool)
	pollStream, err := pollRepo.Create(ctx, &models.SSFStream{
		OrgID: org.ID, ClientID: client.ClientID, DeliveryMethod: "poll", Status: "enabled",
		EventsRequested: []string{"fixture.event"},
	})
	require.NoError(t, err)
	tc := &oidc.TokenConfig{Keys: keys, Issuer: cfg.Auth.IssuerBase + "/" + org.Slug, AccessTokenTTL: time.Hour}
	pollToken, _, err := tc.IssueAccessToken(client.ClientID, "openid", nil, nil, nil)
	require.NoError(t, err)
	pollURL := "/" + org.Slug + "/ssf/poll"
	call("POST", pollURL, "", "{}", 401)
	require.NoError(t, pollRepo.EnqueueSET(ctx, pollStream.ID, "fixture-event", "fixture-signed-set", "fixture.event"))
	polled := call("POST", pollURL, "Bearer "+pollToken, `{"maxEvents":1}`, 200)
	require.Contains(t, string(polled), "fixture-event")
	acked := call("POST", pollURL, "Bearer "+pollToken, `{"ack":["fixture-event"]}`, 200)
	require.NotContains(t, string(acked), "fixture-signed-set")
	pollStream.Status = "disabled"
	_, err = pollRepo.Update(ctx, pollStream)
	require.NoError(t, err)
	call("POST", pollURL, "Bearer "+pollToken, "{}", 409)

}
