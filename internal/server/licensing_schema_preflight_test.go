package server

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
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
	"github.com/clavex-eu/clavex/internal/oidc"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

// Only an explicitly owned, authentically migrated database is admitted.
// No constraint is dropped, disabled or modified to make the sink persist.
func TestR5BElasticMountedSchemaPreflight(t *testing.T) {
	dsn, redisAddr := os.Getenv("R5B_TEST_DSN"), os.Getenv("R5B_REDIS_ADDR")
	if dsn == "" || redisAddr == "" {
		t.Skip("owned R5B schema195 PostgreSQL and Redis required")
	}
	ctx := context.Background()
	pc, err := pgxpool.ParseConfig(dsn)
	require.NoError(t, err)
	if !strings.HasPrefix(pc.ConnConfig.Database, "clavex_r5b_") {
		t.Fatal("refusing non-R5B database")
	}
	pc.ConnConfig.RuntimeParams["search_path"] = "identity,sessions,audit,public"
	pool, err := pgxpool.NewWithConfig(ctx, pc)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	var version int
	var dirty bool
	require.NoError(t, pool.QueryRow(ctx, `SELECT version,dirty FROM public.schema_migrations`).Scan(&version, &dirty))
	if version != 195 || dirty {
		t.Fatal("requires authentic clean schema195")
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
	srv := New(cfg, pool, rdb, keys)
	t.Cleanup(func() { repository.SetDispatcher(nil) })
	// Use the actual mounted Echo routes/middleware, with no policy attachment.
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
	if strings.Contains(definition, "elastic_ecs") {
		t.Fatal("schema differs from the reviewed mismatch; reassess instead of changing constraints")
	}
	t.Run("authorized API reaches incompatible persistence", func(t *testing.T) {
		code, _ := call("POST", path, body, adminB)
		if code != 500 {
			t.Fatalf("expected recorded schema incompatibility500, got %d", code)
		}
		items, err := repo.ListSinks(ctx, b.ID)
		require.NoError(t, err)
		if len(items) != 0 {
			t.Fatal("failed ECS API created durable configuration")
		}
		_, err = pool.Exec(ctx, `INSERT INTO audit_sinks(org_id,name,sink_type,config) VALUES($1,'owned ECS direct','elastic_ecs','{}')`, b.ID)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "23514" || pgErr.ConstraintName != constraint {
			t.Fatal("did not independently reproduce the expected CHECK violation")
		}
		code, _ = call("POST", path, strings.ReplaceAll(body, "elastic_ecs", "unknown_type"), adminB)
		if code != 400 {
			t.Fatal("API unsupported type control did not deny before SQL")
		}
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
	auditRecorded := false
	t.Run("mandatory local audit remains available", func(t *testing.T) {
		var before, after int
		require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM audit_logs WHERE org_id=$1`, b.ID).Scan(&before))
		audit.NewEmitter("https://owned.example.invalid", repo).Emit(ctx, audit.EmitParams{OrgID: b.ID, Action: "owned.r5b", Status: "success"})
		require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM audit_logs WHERE org_id=$1`, b.ID).Scan(&after))
		if after != before+1 {
			t.Fatal("mandatory local audit persistence regressed")
		}
		auditRecorded = true
	})
	var sends atomic.Int32
	t.Run("factory mapping independently supports ECS", func(t *testing.T) {
		collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/_bulk" {
				t.Error("unexpected ECS endpoint")
			}
			sends.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"errors":false}`)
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
	if file := os.Getenv("R5B_RESULT_FILE"); file != "" {
		result := map[string]any{"schema_version": version, "dirty": dirty, "table_schema": namespace, "constraint": constraint, "definition": definition, "classification": "CONFIRMED_SCHEMA_MISMATCH", "api_authorized_elastic_status": 500, "sqlstate": "23514", "elastic_durable_rows": 0, "elastic_reload": "NOT_POSSIBLE_WITH_CURRENT_CONSTRAINT", "http_create_reload": true, "tenant_auth_negatives": true, "factory_type": "elastic_ecs", "factory_local_send_count": sends.Load(), "schema_changed": false, "commercial_gates_activated": false}
		result["mandatory_audit_recorded"] = auditRecorded
		data, err := json.MarshalIndent(result, "", "  ")
		require.NoError(t, err)
		f, err := os.OpenFile(file, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		require.NoError(t, err)
		_, err = f.Write(data)
		require.NoError(t, err)
		require.NoError(t, f.Close())
	}
}
