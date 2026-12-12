package server

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/clavex-eu/clavex/internal/audit"
	"github.com/clavex-eu/clavex/internal/config"
	"github.com/clavex-eu/clavex/internal/license"
	"github.com/clavex-eu/clavex/internal/oidc"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

func TestREL01ElasticMounted(t *testing.T) {
	dsn, redisAddr := os.Getenv("REL01_TEST_DSN"), os.Getenv("REL01_REDIS_ADDR")
	if dsn == "" || redisAddr == "" {
		t.Skip("owned REL-01 schema216 PostgreSQL and Redis required")
	}
	elasticMounted(t, dsn, redisAddr)
}

func elasticMounted(t *testing.T, dsn, redisAddr string) {
	t.Helper()
	ctx := context.Background()
	pc, err := pgxpool.ParseConfig(dsn)
	require.NoError(t, err)
	if pc.ConnConfig.Host != "127.0.0.1" || !strings.HasPrefix(pc.ConnConfig.Database, "clavex_rel01_") {
		t.Fatal("refusing non-fixture database")
	}
	pc.ConnConfig.RuntimeParams["search_path"] = "identity,sessions,audit,public"
	pool, err := pgxpool.NewWithConfig(ctx, pc)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	var version int
	var dirty bool
	require.NoError(t, pool.QueryRow(ctx, `SELECT version,dirty FROM public.schema_migrations`).Scan(&version, &dirty))
	if version != 216 || dirty {
		t.Fatal("requires authentic clean schema 216")
	}
	rdb := redis.NewClient(&redis.Options{Addr: redisAddr})
	t.Cleanup(func() { _ = rdb.Close() })
	require.NoError(t, rdb.Ping(ctx).Err())
	orgRepo := repository.NewOrgRepository(pool)
	a, err := orgRepo.Create(ctx, "Owned R5B A", "r5b-a-"+uuid.NewString(), nil)
	require.NoError(t, err)
	b, err := orgRepo.Create(ctx, "Owned R5B B", "r5b-b-"+uuid.NewString(), nil)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM organizations WHERE id=ANY($1)`, []uuid.UUID{a.ID, b.ID})
	})
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	keyFile := filepath.Join(t.TempDir(), "owned-oidc.pem")
	require.NoError(t, os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), 0600))
	keys, err := oidc.LoadKeySet(keyFile)
	require.NoError(t, err)
	cfg := &config.Config{}
	cfg.Auth.AdminSecret = "owned-r5b-administration-secret-at-least-32chars"
	cfg.Auth.IssuerBase = "https://issuer.example.invalid"
	var tier atomic.Int32
	now := time.Now()
	signers := oidc.NewOrgSignerCacheFromKEK(pool, [32]byte{71}, keys)
	srv := newServer(cfg, pool, rdb, keys, func() license.State {
		switch tier.Load() {
		case 1:
			return license.State{Tier: "business", Valid: true, LicenseExpiresAt: now.Add(time.Hour)}
		case 2:
			return license.State{Tier: "enterprise", Valid: true, LicenseExpiresAt: now.Add(time.Hour)}
		case 3:
			return license.State{Tier: "enterprise", Valid: true, LicenseExpiresAt: now.Add(-time.Second)}
		default:
			return license.State{Tier: "community"}
		}
	}, signers)
	t.Cleanup(func() { repository.SetDispatcher(nil) })
	// Use the actual Echo routes with controlled license snapshots.
	app := httptest.NewServer(srv.echo)
	t.Cleanup(app.Close)
	client := &http.Client{Timeout: 10 * time.Second}
	credential := func(org uuid.UUID) string {
		raw, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"sub": uuid.NewString(), "org_id": org.String(), "is_admin": true, "is_super_admin": false, "iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix()}).SignedString([]byte(cfg.Auth.AdminSecret))
		require.NoError(t, err)
		return raw
	}
	adminA, adminB := credential(a.ID), credential(b.ID)
	call := func(method, path, body, bearer string) (int, []byte) {
		req, err := http.NewRequest(method, app.URL+path, strings.NewReader(body))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/json")
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		res, err := client.Do(req)
		require.NoError(t, err)
		defer res.Body.Close()
		data, err := io.ReadAll(io.LimitReader(res.Body, 32768))
		require.NoError(t, err)
		return res.StatusCode, data
	}
	path := "/api/v1/organizations/" + b.ID.String() + "/audit/sinks"
	body := `{"name":"owned ECS","sink_type":"elastic_ecs","config":{"url":"http://127.0.0.1:1","index":"owned-r5b"}}`
	for _, tc := range []struct {
		name, auth string
		code       int
	}{{"missing authentication", "", 401}, {"foreign tenant", adminA, 403}} {
		t.Run(tc.name, func(t *testing.T) {
			code, data := call("POST", path, body, tc.auth)
			if code != tc.code || strings.Contains(string(data), "elastic_ecs") {
				t.Fatal("authentication/tenant boundary failed or disclosed resource")
			}
		})
	}
	repo := repository.NewAuditRepository(pool)
	var namespace, constraint, definition string
	require.NoError(t, pool.QueryRow(ctx, `SELECT n.nspname,c.conname,pg_get_constraintdef(c.oid) FROM pg_constraint c JOIN pg_class r ON r.oid=c.conrelid JOIN pg_namespace n ON n.oid=r.relnamespace WHERE c.conrelid='audit_sinks'::regclass AND c.conname='audit_sinks_sink_type_check'`).Scan(&namespace, &constraint, &definition))
	require.Contains(t, definition, "elastic_ecs")
	t.Run("authorized ECS create reload test and remove", func(t *testing.T) {
		var requests atomic.Int32
		collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/_bulk" || r.Header.Get("Authorization") != "ApiKey rotated-fixture" {
				t.Error("unexpected Elasticsearch fixture request")
			}
			requests.Add(1)
			_, _ = io.WriteString(w, `{"errors":false,"items":[{"index":{"status":201}}]}`)
		}))
		defer collector.Close()
		payload := strings.ReplaceAll(body, "http://127.0.0.1:1", collector.URL)
		payload = strings.ReplaceAll(payload, `"index":"owned-r5b"`, `"index":"owned-r5b","api_key":"synthetic-fixture"`)
		code, _ := call("POST", path, payload, adminB)
		require.Equal(t, 402, code)
		tier.Store(1)
		code, data := call("POST", path, payload, adminB)
		require.Equal(t, 201, code)
		require.NotContains(t, string(data), "synthetic-fixture")
		var created repository.AuditSink
		require.NoError(t, json.Unmarshal(data, &created))
		path := path + "/" + created.ID.String()
		sinks, err := repo.ActiveSinksForOrg(ctx, b.ID)
		require.NoError(t, err)
		require.Len(t, sinks, 1)
		require.Equal(t, "elastic_ecs", sinks[0].SinkType)
		code, data = call("GET", path, "", adminB)
		require.Equal(t, 200, code)
		require.NotContains(t, string(data), "synthetic-fixture")
		tier.Store(3)
		code, data = call("GET", path, "", adminB)
		require.Equal(t, 200, code)
		require.Contains(t, string(data), `"native_delivery_mode":"continuity"`)
		require.Contains(t, string(data), `"native_entitlement_expired":true`)
		code, _ = call("PATCH", path, `{"config":{"url":"https://different.example.invalid"},"is_active":false}`, adminB)
		require.Equal(t, 402, code)
		code, _ = call("PATCH", path, `{"config":{"api_key":"rotated-fixture"}}`, adminB)
		require.Equal(t, 200, code)

		code, _ = call("POST", path+"/test", "", adminA)
		require.Equal(t, 403, code)
		code, data = call("POST", path+"/test", "", adminB)
		require.Equal(t, 200, code)
		require.JSONEq(t, `{"success":true}`, string(data))
		require.EqualValues(t, 1, requests.Load())
		code, _ = call("PATCH", path, `{"is_active":false}`, adminB)
		require.Equal(t, 200, code)
		code, _ = call("PATCH", path, `{"is_active":true}`, adminB)
		require.Equal(t, 402, code)
		tier.Store(2)
		code, _ = call("PATCH", path, `{"is_active":true}`, adminB)
		require.Equal(t, 200, code)
		tier.Store(0)

		code, _ = call("DELETE", path, "", adminB)
		require.Equal(t, 200, code)
	})

	t.Run("BYOK and WS-Fed follow paid admission without removing existing state", func(t *testing.T) {
		prefix := "/api/v1/organizations/" + b.ID.String()
		keyPath := prefix + "/signing-key"
		customerKey, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)
		payload, err := json.Marshal(map[string]string{"action": "import", "pem": string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(customerKey)}))})
		require.NoError(t, err)
		callCode := func(method, path, body, token string, expected int) {
			t.Helper()
			status, _ := call(method, path, body, token)
			require.Equal(t, expected, status, "%s %s", method, path)
		}
		callCode("PUT", keyPath, string(payload), adminA, 403)
		callCode("PUT", keyPath, string(payload), adminB, 402)
		callCode("PUT", keyPath, `{"action":"generate"}`, adminB, 200)
		tier.Store(1)
		callCode("PUT", keyPath, string(payload), adminB, 200)
		imported, err := repository.NewSigningKeyRepository(pool).GetActiveForOrg(ctx, b.ID)
		require.NoError(t, err)
		tier.Store(3)
		callCode("PUT", keyPath, string(payload), adminB, 402)
		effective, err := repository.NewSigningKeyRepository(pool).GetActiveForOrg(ctx, b.ID)
		require.NoError(t, err)
		require.Equal(t, imported.KID, effective.KID)
		callCode("GET", keyPath, "", adminB, 200)
		callCode("DELETE", keyPath, "", adminB, 204)
		recovered, err := signers.Resolve(ctx, b.ID)
		require.NoError(t, err)
		require.NotEqual(t, imported.KID, recovered.KID())

		rpPath := prefix + "/wsfed/relying-parties"
		reply := "https://rp.example.invalid/return"
		params := `{"name":"test","realm":"urn:rel01:wsfed","wreply_uris":["` + reply + `"],"token_lifetime_seconds":300}`
		callCode("POST", rpPath, params, adminB, 402)
		tier.Store(2)
		code, data := call("POST", rpPath, params, adminB)
		require.Equal(t, 201, code)
		var rp struct {
			ID uuid.UUID `json:"id"`
		}
		require.NoError(t, json.Unmarshal(data, &rp))
		rpPath += "/" + rp.ID.String()
		endpoint := "/" + b.Slug + "/wsfed"
		signIn := endpoint + "?wa=wsignin1.0&wtrealm=urn:rel01:wsfed"
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		defer func() { client.CheckRedirect = nil }()
		callCode("GET", signIn, "", "", 302)
		tier.Store(3)
		callCode("GET", signIn, "", "", 503)
		callCode("POST", signIn, "", "", 503)
		callCode("GET", rpPath, "", adminB, 200)
		callCode("PUT", rpPath, params, adminA, 403)
		callCode("PUT", rpPath, params, adminB, 402)
		callCode("GET", endpoint+"/metadata", "", "", 200)
		callCode("GET", endpoint+"?wa=wsignout1.0&wtrealm=urn:rel01:wsfed&wreply="+reply, "", "", 302)
		callCode("PATCH", rpPath+"/status", `{"is_active":false}`, adminB, 204)
		callCode("GET", endpoint+"?wa=wsignout1.0", "", "", 200)
		callCode("PATCH", rpPath+"/status", `{"is_active":true}`, adminB, 402)
		tier.Store(1)
		callCode("PATCH", rpPath+"/status", `{"is_active":true}`, adminB, 204)
		tier.Store(0)
	})

	t.Run("existing HTTP sink persists reloads and remains tenant scoped", func(t *testing.T) {
		code, data := call("POST", path, strings.ReplaceAll(body, "elastic_ecs", "http"), adminB)
		if code != 201 {
			t.Fatal("existing Community HTTP sink creation regressed")
		}
		var created struct {
			ID uuid.UUID `json:"id"`
		}
		require.NoError(t, json.Unmarshal(data, &created))
		stored, err := repo.GetSink(ctx, b.ID, created.ID)
		require.NoError(t, err)
		if stored.SinkType != "http" {
			t.Fatal("reload lost sink type")
		}
		code, _ = call("GET", path+"/"+created.ID.String(), "", adminB)
		if code != 200 {
			t.Fatal("authorized reload failed")
		}
		code, _ = call("GET", path+"/"+created.ID.String(), "", adminA)
		if code != 403 {
			t.Fatal("foreign tenant read admitted")
		}
		active, err := repo.ActiveSinksForOrg(ctx, b.ID)
		require.NoError(t, err)
		if len(active) != 1 || active[0].SinkType != "http" {
			t.Fatal("dispatcher loader differs from stored type")
		}
	})
	t.Run("mandatory local audit remains available", func(t *testing.T) {
		var before, after int
		require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM audit_logs WHERE org_id=$1`, b.ID).Scan(&before))
		audit.NewEmitter("https://owned.example.invalid", repo).Emit(ctx, audit.EmitParams{OrgID: b.ID, Action: "owned.r5b", Status: "success"})
		require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM audit_logs WHERE org_id=$1`, b.ID).Scan(&after))
		if after != before+1 {
			t.Fatal("mandatory local audit persistence regressed")
		}
	})
	var sends atomic.Int32
	t.Run("factory mapping independently supports ECS", func(t *testing.T) {
		collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/_bulk" {
				t.Error("unexpected ECS endpoint")
			}
			sends.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"errors":false,"items":[{"index":{"status":201}}]}`)
		}))
		defer collector.Close()
		sink, err := audit.BuildSink(audit.SinkConfig{OrgID: b.ID, SinkType: "elastic_ecs", Config: map[string]interface{}{"url": collector.URL, "index": "owned-r5b"}})
		require.NoError(t, err)
		if sink.Type() != "elastic_ecs" {
			t.Fatal("factory type mapping changed")
		}
		require.NoError(t, sink.Send(ctx, &audit.Event{ID: uuid.NewString(), OrgID: b.ID.String(), Time: time.Now(), Data: json.RawMessage(`{"action":"owned.fixture","status":"success"}`)}))
		if sends.Load() != 1 {
			t.Fatal("local ECS factory control was not sent")
		}
	})
}
