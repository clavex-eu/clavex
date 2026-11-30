package license

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// These fault tests use no licence-verification override. Typed prior paid
// snapshots model an already verified state; no fabricated JWT is accepted.
type authorityFixture struct {
	*fixtureDB
	raw                                                  *string
	beginFail, readFail, commitFail, ambiguous, recovery bool
	readOnly                                             string
	rows                                                 int64
	commits, updates                                     int
}
type fixtureTx struct {
	pgx.Tx
	db      *authorityFixture
	pending *string
}

func (d *authorityFixture) BeginTx(context.Context, pgx.TxOptions) (pgx.Tx, error) {
	if d.beginFail {
		return nil, errors.New("owned begin fault")
	}
	return &fixtureTx{db: d}, nil
}
func (x *fixtureTx) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	if contains(sql, "FOR UPDATE") {
		return fixtureRow{func(v ...any) error {
			if x.db.readFail {
				return errors.New("owned binding/authority read fault")
			}
			*v[0].(*string) = "local"
			*v[1].(**string) = x.db.raw
			*v[2].(*bool) = x.db.recovery
			ro := x.db.readOnly
			if ro == "" {
				ro = "off"
			}
			*v[3].(*string) = ro
			return nil
		}}
	}
	return x.db.fixtureDB.QueryRow(ctx, sql, args...)
}
func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
func (x *fixtureTx) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	if contains(sql, "license_token=") {
		x.db.updates++
		v := args[0].(string)
		x.pending = &v
		if x.db.rows == 0 {
			return pgconn.NewCommandTag("UPDATE 0"), nil
		}
	}
	return x.db.fixtureDB.Exec(ctx, sql, args...)
}
func (x *fixtureTx) Commit(context.Context) error {
	x.db.commits++
	if x.db.commitFail {
		if x.db.ambiguous && x.pending != nil {
			x.db.raw = x.pending
		}
		return errors.New("owned ambiguous commit fault")
	}
	if x.pending != nil {
		x.db.raw = x.pending
	}
	return nil
}
func (x *fixtureTx) Rollback(context.Context) error { return nil }
func authorityChecker(d *authorityFixture) *Checker {
	c := NewChecker(nil, nil, true)
	c.pool = d
	return c
}
func goodAuthorityFixture() *authorityFixture {
	return &authorityFixture{fixtureDB: &fixtureDB{count: 1, binding: "local"}, rows: 1}
}

func TestAuthorityStatesAndBootstrap(t *testing.T) {
	d := goodAuthorityFixture()
	c := authorityChecker(d)
	c.refresh(context.Background())
	if c.State().Authority != "legacy" || c.State().HasBusinessEntitlement() {
		t.Fatal("legacy state grants paid")
	}
	if err := c.Bootstrap(context.Background(), "", true); err != nil {
		t.Fatal(err)
	}
	if d.raw == nil || *d.raw != "" || c.State().Authority != "community" {
		t.Fatal("Community init missing")
	}
	if err := c.Bootstrap(context.Background(), "", true); err != nil {
		t.Fatal("idempotent init failed", err)
	}
	if err := c.Clear(context.Background()); err != nil {
		t.Fatal(err)
	}
	if *d.raw != clearedToken || c.State().Authority != "cleared" {
		t.Fatal("clear not durable")
	}
	if !errors.Is(c.Bootstrap(context.Background(), "", true), ErrConflict) {
		t.Fatal("clear allowed rebootstrap")
	}
	restarted := authorityChecker(d)
	restarted.refresh(context.Background())
	if restarted.State().Authority != "cleared" || restarted.State().HasBusinessEntitlement() {
		t.Fatal("restart restored old state")
	}
}

func TestAuthorityInvalidCredentialsHaveNoWrites(t *testing.T) {
	for _, token := range []string{"", clearedToken, "not-a-signature"} {
		d := goodAuthorityFixture()
		c := authorityChecker(d)
		if !errors.Is(c.Reload(context.Background(), token), ErrInvalidToken) {
			t.Fatal("invalid upload accepted")
		}
		if !errors.Is(c.Bootstrap(context.Background(), token, false), ErrInvalidToken) {
			t.Fatal("invalid bootstrap accepted")
		}
		if d.commits != 0 || d.updates != 0 || d.raw != nil {
			t.Fatal("unauthorized durable effect")
		}
	}
	d := goodAuthorityFixture()
	c := authorityChecker(d)
	if !errors.Is(c.Bootstrap(context.Background(), "conflicting", true), ErrInvalidToken) {
		t.Fatal("conflicting input accepted")
	}
}

func TestAuthorityCommitAndPersistenceFailures(t *testing.T) {
	for _, fault := range []string{"begin", "read", "count", "violation-read", "violation-write", "clear-write", "zero-rows", "commit", "ambiguous", "standby", "readonly"} {
		t.Run(fault, func(t *testing.T) {
			d := goodAuthorityFixture()
			c := authorityChecker(d)
			first := time.Now().Add(-31 * 24 * time.Hour)
			// Model a restrictive previously accepted licence decision. It is not a signed fixture.
			prior := State{Valid: true, Tier: "business", OrgLimit: 10, AuthBlocked: true, GracePeriodExpired: true, FirstViolationAt: &first, LicenseExpiresAt: time.Now().Add(time.Hour), Authority: "licensed"}
			c.snapshot.Store(&acceptedSnapshot{lic: paidFixture("business"), state: prior})
			switch fault {
			case "begin":
				d.beginFail = true
			case "read":
				d.readFail = true
			case "count":
				d.fail = "COUNT(*)"
			case "violation-read":
				d.count = 2
				d.fail = "first_violation_at"
			case "violation-write":
				d.count = 2
				d.first = nil
				d.fail = "UPDATE"
			case "clear-write":
				d.fail = "UPDATE"
			case "zero-rows":
				d.rows = 0
			case "commit":
				d.commitFail = true
			case "ambiguous":
				d.commitFail = true
				d.ambiguous = true
			case "standby":
				d.recovery = true
			case "readonly":
				d.readOnly = "on"
			}
			err := c.Clear(context.Background())
			if !errors.Is(err, ErrAuthorityUnavailable) {
				t.Fatal("unconfirmed mutation returned success", err)
			}
			if !c.State().AuthBlocked || !c.State().Stale || c.State().Authority != "licensed" {
				t.Fatal("mutation failure reset previous decision")
			}
			if fault != "ambiguous" && d.raw != nil {
				t.Fatal("failed mutation changed authority")
			}
			// A successful later observation resolves an ambiguous commit; it cannot
			// manufacture Business when SQL actually contains a tombstone.
			if fault == "ambiguous" {
				d.commitFail = false
				d.ambiguous = false
				c.refresh(context.Background())
				if c.State().Authority != "cleared" || c.State().HasBusinessEntitlement() {
					t.Fatal("ambiguous commit recovery failed")
				}
			}
		})
	}
}

func TestAuthorityRestrictiveObservationDominatesPaidCache(t *testing.T) {
	for _, raw := range []string{"", clearedToken, "invalid-signed-input"} {
		d := goodAuthorityFixture()
		d.raw = &raw
		d.fail = "COUNT(*)"
		c := authorityChecker(d)
		c.snapshot.Store(&acceptedSnapshot{lic: paidFixture("business"), state: State{Valid: true, Tier: "business", LicenseExpiresAt: time.Now().Add(time.Hour), AuthBlocked: true, Authority: "licensed"}})
		c.refresh(context.Background())
		if c.State().HasBusinessEntitlement() || !c.State().AuthBlocked || !c.State().Stale {
			t.Fatal("restrictive observation lost to old paid state")
		}
		if c.RawToken() != "" {
			t.Fatal("unverified credential exposed as accepted token")
		}
	}
}

func TestAuthorityStartupCannotTrustConstructorLicence(t *testing.T) {
	c := NewChecker(nil, paidFixture("enterprise"), true)
	if c.State().HasBusinessEntitlement() || c.State().Authority != "unknown" {
		t.Fatal("startup granted non-SQL entitlement")
	}
	c.refresh(context.Background())
	if c.State().HasBusinessEntitlement() || !c.State().Stale {
		t.Fatal("outage granted initial entitlement")
	}
	if checkInterval != 5*time.Minute || observationBudget != 10*time.Second {
		t.Fatal("approved cadence/budget changed")
	}
}
