package server

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/clavex-eu/clavex/internal/audit"
	"github.com/clavex-eu/clavex/internal/config"
	"github.com/clavex-eu/clavex/internal/oidc"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

func TestR5CRealMountedCommunity(t *testing.T) {
	dsn, addr := os.Getenv("R5C_TEST_DSN"), os.Getenv("R5C_REDIS_ADDR")
	if dsn == "" || addr == "" {
		t.Skip("owned R5C schema195 PostgreSQL and Redis required")
	}
	ctx := context.Background()
	pc, err := pgxpool.ParseConfig(dsn)
	require.NoError(t, err)
	require.True(t, (strings.HasPrefix(pc.ConnConfig.Database, "clavex_r5c_") || strings.HasPrefix(pc.ConnConfig.Database, "clavex_r5c1_")))
	pc.ConnConfig.RuntimeParams["search_path"] = "identity,sessions,audit,public"
	pool, err := pgxpool.NewWithConfig(ctx, pc)
	require.NoError(t, err)
	defer pool.Close()
	rdb := redis.NewClient(&redis.Options{Addr: addr})
	defer rdb.Close()
	org, err := repository.NewOrgRepository(pool).Create(ctx, "Owned mounted R5C", "r5c-"+uuid.NewString(), nil)
	require.NoError(t, err)
	defer pool.Exec(ctx, `DELETE FROM organizations WHERE id=$1`, org.ID)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	file := filepath.Join(t.TempDir(), "owned.pem")
	require.NoError(t, os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), 0600))
	keys, err := oidc.LoadKeySet(file)
	require.NoError(t, err)
	cfg := &config.Config{}
	cfg.Auth.AdminSecret = uuid.NewString() + uuid.NewString()
	cfg.Auth.IssuerBase = "https://canonical.example.invalid"
	srv := New(cfg, pool, rdb, keys)
	defer repository.SetDispatcher(nil)
	app := httptest.NewServer(srv.echo)
	defer app.Close()
	cred := func(orgID string) string {
		raw, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"sub": uuid.NewString(), "org_id": orgID, "is_admin": true, "iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix()}).SignedString([]byte(cfg.Auth.AdminSecret))
		require.NoError(t, err)
		return raw
	}
	path := "/api/v1/organizations/" + org.ID.String() + "/custom-domains"
	body := `{"domain":"mounted.example.invalid","recovery":true}`
	for _, tc := range []struct {
		name, bearer string
		want         int
	}{{"anonymous", "", 401}, {"foreign", cred(uuid.NewString()), 403}, {"Community with no checker", cred(org.ID.String()), 402}} {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequest("POST", app.URL+path, strings.NewReader(body))
			require.NoError(t, err)
			req.Header.Set("Content-Type", "application/json")
			if tc.bearer != "" {
				req.Header.Set("Authorization", "Bearer "+tc.bearer)
			}
			res, err := app.Client().Do(req)
			require.NoError(t, err)
			defer res.Body.Close()
			data, err := io.ReadAll(res.Body)
			require.NoError(t, err)
			require.Equal(t, tc.want, res.StatusCode)
			if tc.want == 402 {
				require.Contains(t, string(data), `"capability":"custom_domain"`)
			}
		})
	}
	var count int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM org_custom_domains WHERE org_id=$1`, org.ID).Scan(&count))
	require.Zero(t, count)
	var before, after int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM audit_logs WHERE org_id=$1`, org.ID).Scan(&before))
	audit.NewEmitter(cfg.Auth.IssuerBase, repository.NewAuditRepository(pool)).Emit(ctx, audit.EmitParams{OrgID: org.ID, Action: "owned.r5c", Status: "success"})
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM audit_logs WHERE org_id=$1`, org.ID).Scan(&after))
	require.Equal(t, before+1, after)
}
