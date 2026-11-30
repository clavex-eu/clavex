package license

import (
	"context"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func ownedAuthorityPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	dsn := os.Getenv("R3_TEST_DSN")
	if dsn == "" {
		t.Skip("R3_TEST_DSN disposable schema195 database not configured")
	}
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal("invalid owned DSN")
	}
	if !strings.HasPrefix(cfg.ConnConfig.Database, "clavex_r3_") {
		t.Fatal("requires dedicated clavex_r3_ database")
	}
	cfg.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		_, err := conn.Exec(ctx, `SET search_path=identity,sessions,audit,public`)
		return err
	}
	pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	var version int
	var dirty bool
	if err := pool.QueryRow(context.Background(), `SELECT version,dirty FROM public.schema_migrations`).Scan(&version, &dirty); err != nil || version != 195 || dirty {
		t.Fatal("authentic clean schema195 required")
	}
	return pool
}

func TestAuthorityPostgresConcurrencyRecovery(t *testing.T) {
	pool := ownedAuthorityPool(t)
	ctx := context.Background()
	if _, err := pool.Exec(ctx, `UPDATE installation SET license_token=NULL,first_violation_at=NULL WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	c1 := NewChecker(pool, nil, true)
	c2 := NewChecker(pool, nil, true)
	c1.refresh(ctx)
	c2.refresh(ctx)
	if c1.State().Authority != "legacy" || c2.State().Authority != "legacy" {
		t.Fatal("legacy not observed")
	}
	// Competing explicit Community bootstrap operations serialize on the actual
	// installation row and are idempotent, not last-file-wins.
	start := make(chan struct{})
	var wg sync.WaitGroup
	for _, c := range []*Checker{c1, c2} {
		wg.Add(1)
		go func(c *Checker) {
			defer wg.Done()
			<-start
			if err := c.Bootstrap(ctx, "", true); err != nil {
				t.Error(err)
			}
		}(c)
	}
	close(start)
	wg.Wait()
	if err := c1.Clear(ctx); err != nil {
		t.Fatal(err)
	}
	c2.refresh(ctx)
	if c2.State().Authority != "cleared" {
		t.Fatal("other replica failed to converge")
	}
	if err := c2.Bootstrap(ctx, "", true); err != ErrConflict {
		t.Fatal("cleared state reinitialized", err)
	}
	restarted := NewChecker(pool, paidFixture("business"), true)
	restarted.refresh(ctx)
	if restarted.State().Authority != "cleared" || restarted.State().HasBusinessEntitlement() {
		t.Fatal("restart trusted non-SQL input")
	}
	// Committed state survives a process crash between commit and publication:
	// direct commit here models that boundary, then a fresh Checker observes it.
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `UPDATE installation SET license_token='' WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	recovered := NewChecker(pool, nil, true)
	recovered.refresh(ctx)
	if recovered.State().Authority != "community" {
		t.Fatal("committed authority lost before publication")
	}
	// A read-only writer connection cannot establish authority.
	cfg := pool.Config()
	cfg.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		_, err := conn.Exec(ctx, `SET search_path=identity,sessions,audit,public; SET default_transaction_read_only=on`)
		return err
	}
	readOnly, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer readOnly.Close()
	denied := NewChecker(readOnly, nil, true)
	denied.refresh(ctx)
	if !denied.State().Stale || denied.State().Authority != "unknown" || denied.State().HasBusinessEntitlement() {
		t.Fatal("read-only source trusted")
	}
	if _, err := pool.Exec(ctx, `UPDATE installation SET license_token=$1 WHERE id=1`, clearedToken); err != nil {
		t.Fatal(err)
	}
	recovered.refresh(ctx)
	if recovered.State().Authority != "cleared" {
		t.Fatal("final committed state not observed")
	}
}

func TestAuthorityPostgresGrace(t *testing.T) {
	pool := ownedAuthorityPool(t)
	ctx := context.Background()
	// Owned test organizations only; preserve any preexisting fixture organization.
	ids := []string{}
	for _, slug := range []string{"r3-grace-a", "r3-grace-b"} {
		var id string
		err := pool.QueryRow(ctx, `INSERT INTO organizations(name,slug) VALUES($1,$2) RETURNING id::text`, slug, slug).Scan(&id)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	t.Cleanup(func() {
		for _, id := range ids {
			_, _ = pool.Exec(ctx, `DELETE FROM organizations WHERE id=$1::uuid`, id)
		}
	})
	if _, err := pool.Exec(ctx, `UPDATE installation SET license_token='',first_violation_at=NOW()-INTERVAL '29 days' WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	c := NewChecker(pool, nil, true)
	c.refresh(ctx)
	if c.State().AuthBlocked || !c.State().ExceedsLimit {
		t.Fatal("Community grace changed")
	}
	if _, err := pool.Exec(ctx, `UPDATE installation SET first_violation_at=NOW()-INTERVAL '31 days' WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	c.refresh(ctx)
	if !c.State().AuthBlocked {
		t.Fatal("Community grace expiry not enforced")
	}
	// Context cancellation must retain a previously known denial.
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	c.refresh(cancelled)
	if !c.State().AuthBlocked || !c.State().Stale {
		t.Fatal("cancelled observation erased block")
	}
	c.refresh(ctx)
	if c.State().Stale || !c.State().AuthBlocked {
		t.Fatal("recovery changed policy")
	}
	if _, err := pool.Exec(ctx, `UPDATE installation SET license_token=$1,first_violation_at=NULL WHERE id=1`, clearedToken); err != nil {
		t.Fatal(err)
	}
}

func TestAuthorityTickerLifecycle(t *testing.T) {
	// Actual five-minute execution is tested by the optional two-native-server
	// acceptance driver. Here cancellation exercises lifecycle without changing cadence.
	d := goodAuthorityFixture()
	c := authorityChecker(d)
	ctx, cancel := context.WithCancel(context.Background())
	c.Start(ctx)
	cancel()
	if c.State().Authority != "legacy" || checkInterval != 5*time.Minute {
		t.Fatal("Start did not observe immediately at approved cadence")
	}
}
