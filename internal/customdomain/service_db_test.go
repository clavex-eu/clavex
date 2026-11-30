package customdomain

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/clavex-eu/clavex/internal/capability"
	cryptoutil "github.com/clavex-eu/clavex/internal/crypto"
	"github.com/clavex-eu/clavex/internal/license"
	"github.com/clavex-eu/clavex/internal/middleware"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/labstack/echo/v4"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

func ownedDB(t *testing.T) (context.Context, *pgxpool.Pool, *redis.Client) {
	t.Helper()
	dsn, addr := os.Getenv("R5C_TEST_DSN"), os.Getenv("R5C_REDIS_ADDR")
	if dsn == "" || addr == "" {
		t.Skip("owned R5C schema195 PostgreSQL and Redis required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	t.Cleanup(cancel)
	cfg, err := pgxpool.ParseConfig(dsn)
	require.NoError(t, err)
	require.True(t, (strings.HasPrefix(cfg.ConnConfig.Database, "clavex_r5c_") || strings.HasPrefix(cfg.ConnConfig.Database, "clavex_r5c1_")))
	cfg.ConnConfig.RuntimeParams["search_path"] = "identity,sessions,audit,public"
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	var v int
	var dirty bool
	require.NoError(t, pool.QueryRow(ctx, `SELECT version,dirty FROM public.schema_migrations`).Scan(&v, &dirty))
	require.Equal(t, 195, v)
	require.False(t, dirty)
	rdb := redis.NewClient(&redis.Options{Addr: addr})
	t.Cleanup(func() { _ = rdb.Close() })
	require.NoError(t, rdb.Ping(ctx).Err())
	return ctx, pool, rdb
}
func ownedCert(t *testing.T, host string) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	c := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{host}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &key.PublicKey, key)
	require.NoError(t, err)
	priv, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: priv}))
}
func TestR5CDomainSQLRedis(t *testing.T) {
	ctx, pool, rdb := ownedDB(t)
	orgs := repository.NewOrgRepository(pool)
	org, err := orgs.Create(ctx, "Owned R5C", "r5c-"+uuid.NewString(), nil)
	require.NoError(t, err)
	foreign, err := orgs.Create(ctx, "Foreign R5C", "r5c-"+uuid.NewString(), nil)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM organizations WHERE id=ANY($1)`, []uuid.UUID{org.ID, foreign.ID})
	})
	repo := repository.NewCustomDomainRepository(pool)
	var state atomic.Pointer[license.State]
	state.Store(&license.State{Tier: "community"})
	var dnsOK atomic.Bool
	dnsOK.Store(true)
	resolver := resolveFunc(func(context.Context, string) (string, error) {
		if dnsOK.Load() {
			return "edge.example.invalid", nil
		}
		return "other.example.invalid", nil
	})
	invalidate := func(ctx context.Context, host string) {
		require.NoError(t, rdb.Del(ctx, "clavex:custom_domain:"+host).Err())
	}
	svc := New(repo, capability.New(func() license.State { return *state.Load() }), resolver, "edge.example.invalid", invalidate)
	host := "r5c-" + uuid.NewString() + ".example.invalid"
	var active, pending, inactive *repository.CustomDomain
	t.Run("Community create has no durable effect", func(t *testing.T) {
		_, err := svc.Create(ctx, org.ID, host)
		require.ErrorIs(t, err, ErrBusinessRequired)
		_, err = repo.GetByDomain(ctx, host)
		require.ErrorIs(t, err, pgx.ErrNoRows)
	})
	t.Run("Business and Enterprise configure", func(t *testing.T) {
		for _, tier := range []string{"business", "enterprise"} {
			s := paid(tier)
			state.Store(&s)
			d, err := svc.Create(ctx, org.ID, tier+"-"+host)
			require.NoError(t, err)
			require.Equal(t, "pending", d.Status)
		}
		s := paid("business")
		state.Store(&s)
		active, err = svc.Create(ctx, org.ID, host)
		require.NoError(t, err)
		_, err = svc.Verify(ctx, org.ID, active.ID)
		require.NoError(t, err)
		pending, err = svc.Create(ctx, org.ID, "pending-"+host)
		require.NoError(t, err)
		inactive, err = svc.Create(ctx, org.ID, "inactive-"+host)
		require.NoError(t, err)
		require.NoError(t, repo.SetFailed(ctx, inactive.ID))
	})
	state.Store(&license.State{Tier: "community", Authority: "cleared"})
	t.Run("clear blocks pending and inactive activation", func(t *testing.T) {
		for _, d := range []*repository.CustomDomain{pending, inactive} {
			_, err := svc.Verify(ctx, org.ID, d.ID)
			require.ErrorIs(t, err, ErrBusinessRequired)
			got, err := repo.GetForOrg(ctx, d.ID, org.ID)
			require.NoError(t, err)
			require.NotEqual(t, "active", got.Status)
		}
	})
	t.Run("active exact host continues including TLS", func(t *testing.T) {
		_, err := svc.Verify(ctx, org.ID, active.ID)
		require.NoError(t, err)
		cert, key := ownedCert(t, host)
		enc := cryptoutil.NewEncryptor(uuid.NewString() + uuid.NewString())
		_, err = svc.StoreCertificate(ctx, org.ID, active.ID, cert, key, enc)
		require.NoError(t, err)
		mats, err := repo.ListActiveForReconcile(ctx)
		require.NoError(t, err)
		found := false
		for _, m := range mats {
			if m.Domain == host {
				found = true
				plain, err := enc.DecryptBytes(m.CertKeyEnc)
				require.NoError(t, err)
				require.True(t, string(plain) == key)
				require.Equal(t, "byo", m.CertSource)
				require.Equal(t, org.ID, m.OrgID)
			}
		}
		require.True(t, found)
		require.NoError(t, svc.RevertCertificate(ctx, org.ID, active.ID))
		got, err := repo.GetForOrg(ctx, active.ID, org.ID)
		require.NoError(t, err)
		require.Equal(t, "active", got.Status)
		require.Equal(t, "acme", got.CertSource)
	})
	t.Run("foreign tenant precedes commercial denial", func(t *testing.T) {
		_, err := svc.Verify(ctx, foreign.ID, active.ID)
		require.ErrorIs(t, err, pgx.ErrNoRows)
	})
	t.Run("inactive TLS is not continuity", func(t *testing.T) {
		cert, key := ownedCert(t, inactive.Domain)
		_, err := svc.StoreCertificate(ctx, org.ID, inactive.ID, cert, key, cryptoutil.NewEncryptor(uuid.NewString()))
		require.ErrorIs(t, err, ErrBusinessRequired)
		require.ErrorIs(t, svc.RevertCertificate(ctx, org.ID, inactive.ID), ErrBusinessRequired)
	})
	// Real resolver middleware must ignore stale/misbound positive Redis hints.
	e := echo.New()
	e.Use(middleware.NewCustomDomainResolver(repo, rdb).Middleware())
	e.GET("/", func(c echo.Context) error { return c.String(200, middleware.GetCustomDomainOrgID(c).String()) })
	app := httptest.NewServer(e)
	t.Cleanup(app.Close)
	route := func() string {
		req, err := http.NewRequestWithContext(ctx, "GET", app.URL+"/", nil)
		require.NoError(t, err)
		req.Host = host
		res, err := app.Client().Do(req)
		require.NoError(t, err)
		defer res.Body.Close()
		buf := make([]byte, 100)
		n, _ := res.Body.Read(buf)
		return string(buf[:n])
	}
	t.Run("stale positive cannot choose another tenant", func(t *testing.T) {
		require.NoError(t, rdb.Set(ctx, "clavex:custom_domain:"+host, foreign.ID.String(), time.Hour).Err())
		require.Equal(t, org.ID.String(), route())
	})
	t.Run("ownership revocation defeats cached active route", func(t *testing.T) {
		dnsOK.Store(false)
		_, err := svc.Verify(ctx, org.ID, active.ID)
		require.ErrorIs(t, err, ErrOwnership)
		require.NoError(t, rdb.Set(ctx, "clavex:custom_domain:"+host, org.ID.String(), time.Hour).Err())
		require.Equal(t, uuid.Nil.String(), route())
		got, err := repo.GetForOrg(ctx, active.ID, org.ID)
		require.NoError(t, err)
		require.Equal(t, "failed", got.Status)
	})
	t.Run("paid recovery is not automatic resurrection", func(t *testing.T) {
		s := paid("business")
		state.Store(&s)
		got, err := repo.GetForOrg(ctx, active.ID, org.ID)
		require.NoError(t, err)
		require.Equal(t, "failed", got.Status)
		dnsOK.Store(true)
		_, err = svc.Verify(ctx, org.ID, active.ID)
		require.NoError(t, err)
		require.Equal(t, org.ID.String(), route())
		_, err = svc.VerifyPending(ctx, org.ID, inactive.ID)
		require.NoError(t, err)
		got, err = repo.GetForOrg(ctx, inactive.ID, org.ID)
		require.NoError(t, err)
		require.Equal(t, "failed", got.Status)
	})
	t.Run("TLS ownership mismatch revokes before continuity", func(t *testing.T) {
		state.Store(&license.State{Tier: "community", Authority: "cleared"})
		dnsOK.Store(false)
		cert, key := ownedCert(t, host)
		_, err := svc.StoreCertificate(ctx, org.ID, active.ID, cert, key, cryptoutil.NewEncryptor(uuid.NewString()))
		require.ErrorIs(t, err, ErrOwnership)
		require.NoError(t, rdb.Set(ctx, "clavex:custom_domain:"+host, org.ID.String(), time.Hour).Err())
		require.Equal(t, uuid.Nil.String(), route())
		got, err := repo.GetForOrg(ctx, active.ID, org.ID)
		require.NoError(t, err)
		require.Equal(t, "failed", got.Status)
		require.Equal(t, "acme", got.CertSource)
		require.Equal(t, org.ID, got.OrgID)
		// Recovery requires both a new eligible snapshot and normal DNS proof.
		s := paid("business")
		state.Store(&s)
		dnsOK.Store(true)
		_, err = svc.Verify(ctx, org.ID, active.ID)
		require.NoError(t, err)
	})
	t.Run("safe delete and stale cache", func(t *testing.T) {
		state.Store(&license.State{Tier: "community"})
		require.ErrorIs(t, svc.Delete(ctx, org.ID, active.ID, nil), ErrFallbackRequired)
		require.NoError(t, svc.Delete(ctx, org.ID, pending.ID, nil))
		require.NoError(t, svc.Delete(ctx, org.ID, active.ID, func(*repository.CustomDomain) error { return nil }))
		require.NoError(t, rdb.Set(ctx, "clavex:custom_domain:"+host, org.ID.String(), time.Hour).Err())
		require.Equal(t, uuid.Nil.String(), route())
		_, err = repo.GetForOrg(ctx, active.ID, org.ID)
		require.ErrorIs(t, err, pgx.ErrNoRows)
	})
	t.Cleanup(func() { _ = rdb.Del(context.Background(), "clavex:custom_domain:"+host).Err() })
}
func TestR5CAdmittedWriteMayFinishAfterClear(t *testing.T) {
	ctx, pool, _ := ownedDB(t)
	org, err := repository.NewOrgRepository(pool).Create(ctx, "Owned admission", "r5c-"+uuid.NewString(), nil)
	require.NoError(t, err)
	t.Cleanup(func() { _, _ = pool.Exec(context.Background(), `DELETE FROM organizations WHERE id=$1`, org.ID) })
	tx, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer tx.Rollback(ctx)
	_, err = tx.Exec(ctx, `LOCK TABLE org_custom_domains IN ACCESS EXCLUSIVE MODE`)
	require.NoError(t, err)
	var state atomic.Pointer[license.State]
	s := paid("business")
	state.Store(&s)
	observed := make(chan struct{}, 1)
	svc := New(repository.NewCustomDomainRepository(pool), capability.New(func() license.State { old := *state.Load(); observed <- struct{}{}; return old }), nil, "", nil)
	done := make(chan error, 1)
	go func() { _, err := svc.Create(ctx, org.ID, "race-"+uuid.NewString()+".example.invalid"); done <- err }()
	select {
	case <-observed:
	case <-ctx.Done():
		t.Fatal("admission not reached")
	}
	state.Store(&license.State{Tier: "community", Authority: "cleared"})
	require.NoError(t, tx.Commit(ctx))
	require.NoError(t, <-done)
	// The successful admission was before clear; subsequent admissions deny.
	_, err = svc.Create(ctx, org.ID, "later-"+uuid.NewString()+".example.invalid")
	require.ErrorIs(t, err, ErrBusinessRequired)
}
