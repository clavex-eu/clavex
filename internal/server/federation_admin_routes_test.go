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
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/clavex-eu/clavex/internal/config"
	"github.com/clavex-eu/clavex/internal/oidc"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jws"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

func TestPublicFederationAdminMountedOrgContract(t *testing.T) {
	dsn, redisURL := os.Getenv("TEST_DATABASE_URL"), os.Getenv("TEST_REDIS_URL")
	if dsn == "" || redisURL == "" {
		t.Skip("requires isolated PostgreSQL and Redis")
	}
	dbConfig, err := pgxpool.ParseConfig(dsn)
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(dbConfig.ConnConfig.Database, "clavex_rel03_"))
	dbConfig.ConnConfig.RuntimeParams["search_path"] = "identity,sessions,audit,public"
	pool, err := pgxpool.NewWithConfig(t.Context(), dbConfig)
	require.NoError(t, err)
	defer pool.Close()
	opts, err := redis.ParseURL(redisURL)
	require.NoError(t, err)
	rdb := redis.NewClient(opts)
	defer rdb.Close()
	org, err := repository.NewOrgRepository(pool).Create(t.Context(), "Federation admin fixture", "rel03-"+uuid.NewString(), nil)
	require.NoError(t, err)
	defer pool.Exec(t.Context(), "DELETE FROM identity.organizations WHERE id=$1", org.ID)
	cfg := &config.Config{}
	cfg.Auth.AdminSecret = uuid.NewString() + uuid.NewString()
	cfg.Auth.IssuerBase = "https://iam.example.invalid"
	cfg.Federation.Enabled = true
	cfg.Federation.TrustAnchorMode = true
	actor, err := repository.NewUserRepository(pool).Create(t.Context(), org.ID, "federation-admin-fixture@example.invalid", nil, nil)
	require.NoError(t, err)
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	keyFile := filepath.Join(t.TempDir(), "test.pem")
	require.NoError(t, os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{
		Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(privateKey),
	}), 0600))
	keys, err := oidc.LoadKeySet(keyFile)
	require.NoError(t, err)
	srv := New(cfg, pool, rdb, keys)
	defer repository.SetDispatcher(nil)
	app := httptest.NewServer(srv.echo)
	defer app.Close()

	credential := func(orgID uuid.UUID) string {
		bearer, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
			"sub": actor.ID.String(), "org_id": orgID.String(), "is_admin": true,
			"iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix(),
		}).SignedString([]byte(cfg.Auth.AdminSecret))
		require.NoError(t, err)
		return bearer
	}
	base := app.URL + "/api/v1/organizations/" + org.ID.String() + "/federation"
	bearer := credential(org.ID)
	call := func(method, path, body, token string, want int) string {
		t.Helper()
		req, err := http.NewRequest(method, base+path, strings.NewReader(body))
		require.NoError(t, err)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		res, err := app.Client().Do(req)
		require.NoError(t, err)
		defer res.Body.Close()
		data, err := io.ReadAll(res.Body)
		require.NoError(t, err)
		require.Equal(t, want, res.StatusCode, "%s %s: %s", method, path, data)
		return string(data)
	}
	call(http.MethodGet, "/subordinates", "", "", http.StatusUnauthorized)
	call(http.MethodGet, "/subordinates", "", credential(uuid.New()), http.StatusForbidden)

	const entityID = "https://rp.example.invalid"
	const selector = "?entity_id=" + entityID
	subordinate := `{"entity_id":"` + entityID + `","name":"Owned RP","entity_types":["openid_relying_party"],"jwks":` + string(keys.JWKS()) + `,"status":"active"}`
	call(http.MethodPost, "/subordinates", `{"entity_id":"`+entityID+`","jwks":{"keys":[]}}`, bearer, http.StatusBadRequest)
	require.Contains(t, call(http.MethodPost, "/subordinates", subordinate, bearer, http.StatusCreated), entityID)
	require.Contains(t, call(http.MethodGet, "/subordinates", "", bearer, http.StatusOK), entityID)
	require.Contains(t, call(http.MethodGet, "/subordinates/detail"+selector, "", bearer, http.StatusOK), entityID)
	call(http.MethodPut, "/subordinates"+selector, subordinate, bearer, http.StatusOK)
	const mark = "https://profile.example.invalid/marks/member"
	call(http.MethodPost, "/trust-mark-types", `{"trust_mark_id":"`+mark+`","name":"Member"}`, bearer, http.StatusCreated)
	require.Contains(t, call(http.MethodGet, "/trust-mark-types", "", bearer, http.StatusOK), mark)
	request := `{"trust_mark_id":"` + mark + `","sub":"` + entityID + `"}`
	call(http.MethodPost, "/trust-marks", request, "", http.StatusUnauthorized)
	call(http.MethodPost, "/trust-marks", request, credential(uuid.New()), http.StatusForbidden)
	issued := call(http.MethodPost, "/trust-marks", request, bearer, http.StatusOK)
	payload, err := jws.Verify([]byte(issued), jws.WithKey(jwa.PS256, &privateKey.PublicKey))
	require.NoError(t, err)
	require.Contains(t, string(payload), entityID)
	var events int
	require.NoError(t, pool.QueryRow(t.Context(), `SELECT count(*) FROM audit.audit_logs
		WHERE org_id=$1 AND user_id=$2 AND action='federation.trust_mark.issue'`, org.ID, actor.ID).Scan(&events))
	require.Equal(t, 1, events)

	public := app.URL + "/" + org.Slug + "/federation/trust-mark"
	legacy, err := app.Client().Post(public, "application/json", http.NoBody)
	require.NoError(t, err)
	legacy.Body.Close()
	require.Equal(t, http.StatusMethodNotAllowed, legacy.StatusCode)
	retrieve := func(want int) {
		t.Helper()
		query := url.Values{"trust_mark_type": {mark}, "sub": {entityID}}
		res, err := app.Client().Get(public + "?" + query.Encode())
		require.NoError(t, err)
		defer res.Body.Close()
		require.Equal(t, want, res.StatusCode)
		if want == http.StatusOK {
			raw, err := io.ReadAll(res.Body)
			require.NoError(t, err)
			require.True(t, string(raw) == issued, "retrieval must return the already issued mark")
		}
	}
	retrieve(http.StatusOK)
	call(http.MethodDelete, "/trust-marks", request, bearer, http.StatusNoContent)
	retrieve(http.StatusNotFound)
	call(http.MethodPost, "/trust-marks", request, bearer, http.StatusConflict)
	// Exercise the actual issuance transaction, including row fences, without
	// changing the already-issued/revoked credential or an external authority.
	fed := repository.NewFederationRepository(pool)
	authority, err := fed.ReadOpenIDAuthority(t.Context(), org.ID)
	require.NoError(t, err)
	err = fed.WithTrustMarkIssuance(t.Context(), org.ID, authority.Version(), "fixture", mark, entityID, func(ctx context.Context, kind *repository.FederationTrustMarkType) error {
		require.Equal(t, mark, kind.TrustMarkID)
		// A second connection cannot change the active subordinate while the
		// decision callback holds the issuance row locks.
		blocked, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
		defer cancel()
		_, updateErr := pool.Exec(blocked, "UPDATE identity.federation_subordinates SET status='suspended' WHERE org_id=$1 AND entity_id=$2", org.ID, entityID)
		require.ErrorIs(t, updateErr, context.DeadlineExceeded)
		return nil
	})
	require.NoError(t, err)
	_, err = pool.Exec(t.Context(), "UPDATE identity.federation_subordinates SET status='suspended' WHERE org_id=$1 AND entity_id=$2", org.ID, entityID)
	require.NoError(t, err)
	err = fed.WithTrustMarkIssuance(t.Context(), org.ID, authority.Version(), "fixture", mark, entityID, func(context.Context, *repository.FederationTrustMarkType) error {
		t.Error("inactive subordinate must not reach issuance")
		return nil
	})
	require.ErrorIs(t, err, pgx.ErrNoRows)
	call(http.MethodDelete, "/subordinates"+selector, "", bearer, http.StatusNoContent)
}
