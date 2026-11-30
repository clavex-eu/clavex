package license

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Typed fixtures exercise post-verification snapshot transitions only. They are
// NOT signed licences and do not demonstrate production-verifier Business acceptance.
type fixtureDB struct {
	count   int
	first   *time.Time
	fail    string
	binding string
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}
type fixtureRow struct{ scan func(...any) error }

func (r fixtureRow) Scan(v ...any) error { return r.scan(v...) }
func (d *fixtureDB) QueryRow(ctx context.Context, sql string, _ ...any) pgx.Row {
	return fixtureRow{func(v ...any) error {
		if strings.Contains(sql, "COUNT(*)") && d.entered != nil {
			d.once.Do(func() {
				close(d.entered)
				select {
				case <-d.release:
				case <-ctx.Done():
				}
			})
		}
		if d.fail != "" && strings.Contains(sql, d.fail) {
			return errors.New("synthetic SQL failure")
		}
		switch {
		case strings.Contains(sql, "COUNT(*)"):
			*v[0].(*int) = d.count
		case strings.Contains(sql, "installation_uuid"):
			*v[0].(*string) = d.binding
		default:
			*v[0].(**time.Time) = d.first
		}
		return nil
	}}
}
func (d *fixtureDB) Exec(_ context.Context, sql string, _ ...any) (pgconn.CommandTag, error) {
	if d.fail == "UPDATE" {
		return pgconn.CommandTag{}, errors.New("synthetic write failure")
	}
	return pgconn.NewCommandTag("UPDATE 1"), nil
}
func paidFixture(tier string) *License {
	return &License{Tier: tier, OrgLimit: 10, ExpiresAt: time.Now().Add(time.Hour)}
}

// R2 post-verification fixtures seed only an internal snapshot, not production
// startup or signature verification. R3 SQL acceptance is tested separately.
func testChecker(d *fixtureDB, lic *License) *Checker {
	c := NewChecker(nil, nil, false)
	c.pool = d
	s := State{Valid: lic != nil, Tier: "community", OrgLimit: communityOrgLimit}
	if lic != nil {
		s.Tier = lic.Tier
		s.OrgLimit = lic.OrgLimit
		s.Plan = lic.Plan
		s.LicenseExpiresAt = lic.ExpiresAt
	}
	c.snapshot.Store(&acceptedSnapshot{lic: cloneLicense(lic), state: s})
	return c
}
func fixtureRefresh(c *Checker, ctx context.Context) {
	c.transition.Lock()
	defer c.transition.Unlock()
	p := c.snapshot.Load()
	s, err := c.computeState(ctx, p.lic)
	c.publishResult(p, p.lic, p.rawToken, s, err, false)
}
func fixtureAccept(c *Checker, ctx context.Context, lic *License, raw string) {
	c.transition.Lock()
	defer c.transition.Unlock()
	p := c.snapshot.Load()
	s, err := c.computeState(ctx, lic)
	c.publishResult(p, lic, raw, s, err, true)
}

func TestSnapshotSerializedRefreshAndReplacement(t *testing.T) {
	d := &fixtureDB{count: 1, entered: make(chan struct{}), release: make(chan struct{})}
	c := testChecker(d, paidFixture("business"))
	refreshed := make(chan struct{})
	go func() { fixtureRefresh(c, context.Background()); close(refreshed) }()
	<-d.entered
	// The old SQL observation is now in flight under transition. Readers must
	// still complete, and replacement must wait until this observation finishes.
	if !c.State().HasBusinessEntitlement() {
		t.Fatal("reader lost accepted state")
	}
	replacementStarted := make(chan struct{})
	replaced := make(chan struct{})
	go func() {
		close(replacementStarted)
		fixtureAccept(c, context.Background(), paidFixture("enterprise"), "fixture-two")
		close(replaced)
	}()
	<-replacementStarted
	if c.transition.TryLock() {
		c.transition.Unlock()
		t.Fatal("refresh did not serialize observation")
	}
	close(d.release)
	<-refreshed
	<-replaced
	s := c.snapshot.Load()
	if s.generation != 2 || s.state.Tier != "enterprise" || s.rawToken != "fixture-two" {
		t.Fatal("stale refresh overwrote replacement")
	}
	fixtureAccept(c, context.Background(), paidFixture("business"), "fixture-three")
	if c.snapshot.Load().generation != 3 || c.State().Tier != "business" || c.RawToken() != "fixture-three" {
		t.Fatal("second replacement not coherent")
	}
}

func TestSnapshotCopiesAndConcurrentReaders(t *testing.T) {
	first := time.Now().Add(-31 * 24 * time.Hour)
	d := &fixtureDB{count: 20, first: &first}
	lic := paidFixture("business")
	c := testChecker(d, lic)
	lic.Tier = "caller-mutated"
	lic.OrgLimit = 999
	fixtureRefresh(c, context.Background())
	s := c.State()
	*s.FirstViolationAt = time.Now()
	if c.State().Tier != "business" || !c.State().AuthBlocked || !c.State().FirstViolationAt.Equal(first) {
		t.Fatal("mutable alias escaped")
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				s := c.State()
				if s.Tier != "business" && s.Tier != "enterprise" {
					t.Error("torn state")
				}
				if s.OrgLimit != 10 || s.LicenseExpiresAt.IsZero() {
					t.Error("incoherent state")
				}
				if s.FirstViolationAt != nil {
					*s.FirstViolationAt = time.Time{}
				}
				_ = c.RawToken()
			}
		}()
	}
	for i := 0; i < 100; i++ {
		tier := "business"
		if i%2 == 0 {
			tier = "enterprise"
		}
		fixtureAccept(c, context.Background(), paidFixture(tier), "typed-fixture")
	}
	wg.Wait()
}

func TestSnapshotFailureRetainsDenial(t *testing.T) {
	for _, failure := range []string{"COUNT(*)", "first_violation_at", "UPDATE", "installation_uuid"} {
		t.Run(failure, func(t *testing.T) {
			first := time.Now().Add(-31 * 24 * time.Hour)
			d := &fixtureDB{count: 20, first: &first, binding: "local"}
			c := testChecker(d, nil)
			fixtureRefresh(c, context.Background())
			if !c.State().AuthBlocked {
				t.Fatal("fixture not blocked")
			}
			d.fail = failure
			if failure == "UPDATE" {
				d.count = 1
			}
			if failure == "installation_uuid" {
				c.enforceBinding = true
				fixtureAccept(c, context.Background(), paidFixture("business"), "fixture")
			} else {
				fixtureRefresh(c, context.Background())
			}
			s := c.State()
			if !s.Stale || !s.AuthBlocked || !s.GracePeriodExpired {
				t.Fatal("SQL failure erased known denial")
			}
			// A new candidate cannot acquire paid entitlement on failed recomputation.
			fixtureAccept(c, context.Background(), paidFixture("enterprise"), "new-fixture")
			if c.State().HasBusinessEntitlement() || !c.State().AuthBlocked {
				t.Fatal("failed replacement granted entitlement/cleared denial")
			}
			d.fail = ""
			d.count = 1
			fixtureRefresh(c, context.Background())
			if c.State().Stale || c.State().AuthBlocked {
				t.Fatal("successful recovery did not clear denial")
			}
		})
	}
}

func TestSnapshotExpiryWithoutRefresh(t *testing.T) {
	d := &fixtureDB{count: 1}
	lic := paidFixture("business")
	c := testChecker(d, lic)
	// Deterministic boundary evaluation, no sleeps. A previously returned State
	// also enforces its own signed expiration via HasBusinessEntitlement.
	future := lic.ExpiresAt.Add(time.Nanosecond)
	expired := effectiveState(c.State(), future)
	if expired.HasBusinessEntitlement() || expired.Tier != "community" || expired.OrgLimit != 1 {
		t.Fatal("expiry failed")
	}
	c.snapshot.Store(&acceptedSnapshot{lic: &License{Tier: "business", OrgLimit: 10, ExpiresAt: time.Now().Add(-time.Hour)}, state: State{Valid: true, Tier: "business", OrgLimit: 10, LicenseExpiresAt: time.Now().Add(-time.Hour), AuthBlocked: true}})
	d.fail = "COUNT(*)"
	fixtureRefresh(c, context.Background())
	if c.State().HasBusinessEntitlement() || !c.State().AuthBlocked || !c.State().Stale {
		t.Fatal("stale expiry gained entitlement/lost denial")
	}
	if (State{Valid: true, Tier: "business", LicenseExpiresAt: time.Now().Add(-time.Second)}).HasBusinessEntitlement() {
		t.Fatal("detached expired state grants paid")
	}
	if (State{Valid: true, Tier: "business"}).HasBusinessEntitlement() {
		t.Fatal("missing expiry grants paid")
	}
}

func TestSnapshotCommunityGraceAndBindingRestriction(t *testing.T) {
	first := time.Now().Add(-29 * 24 * time.Hour)
	d := &fixtureDB{count: 2, first: &first}
	c := testChecker(d, nil)
	fixtureRefresh(c, context.Background())
	if c.State().AuthBlocked || !c.State().ExceedsLimit || c.State().HasBusinessEntitlement() {
		t.Fatal("Community grace changed")
	}
	first = time.Now().Add(-31 * 24 * time.Hour)
	fixtureRefresh(c, context.Background())
	if !c.State().AuthBlocked {
		t.Fatal("Community grace not enforced")
	}
	d.count = 1
	fixtureRefresh(c, context.Background())
	if c.State().AuthBlocked {
		t.Fatal("compliance not restored")
	}
	fixtureAccept(c, context.Background(), paidFixture("enterprise"), "fixture")
	c.enforceBinding = true
	d.binding = "foreign"
	d.fail = "COUNT(*)"
	next := *c.snapshot.Load().lic
	next.InstallationID = "local"
	fixtureAccept(c, context.Background(), &next, "bound-fixture")
	if c.State().HasBusinessEntitlement() || !c.State().InstallationMismatch {
		t.Fatal("observed mismatch not restrictive")
	}
}

func TestSnapshotInvalidReloadHasNoEffect(t *testing.T) {
	c := testChecker(&fixtureDB{}, nil)
	before := c.snapshot.Load()
	if c.Reload(context.Background(), "not-a-signed-licence") == nil {
		t.Fatal("invalid signature accepted")
	}
	if c.snapshot.Load() != before {
		t.Fatal("rejected token changed snapshot")
	}
}

func TestSnapshotReplacementInFlightKeepsOldView(t *testing.T) {
	d := &fixtureDB{count: 1, entered: make(chan struct{}), release: make(chan struct{})}
	c := testChecker(d, paidFixture("business"))
	before := c.snapshot.Load()
	done := make(chan struct{})
	go func() { fixtureAccept(c, context.Background(), paidFixture("enterprise"), "second"); close(done) }()
	<-d.entered
	if c.snapshot.Load() != before || c.State().Tier != "business" || c.RawToken() != "" {
		t.Fatal("partial replacement visible before recomputation")
	}
	queued := make(chan struct{})
	go func() { fixtureRefresh(c, context.Background()); close(queued) }()
	close(d.release)
	<-done
	<-queued
	after := c.snapshot.Load()
	if after.generation != 2 || after.lic.Tier != "enterprise" || after.state.Tier != "enterprise" || after.rawToken != "second" {
		t.Fatal("queued refresh lost accepted licence")
	}
	if before.lic.Tier != "business" || before.state.Tier != "business" {
		t.Fatal("published snapshot mutated")
	}
}

func TestSnapshotHealthyPaidStateRetainedOnSQLFailure(t *testing.T) {
	d := &fixtureDB{count: 1}
	c := testChecker(d, paidFixture("business"))
	fixtureRefresh(c, context.Background())
	d.fail = "COUNT(*)"
	fixtureRefresh(c, context.Background())
	if !c.State().Stale || !c.State().HasBusinessEntitlement() {
		t.Fatal("bounded last verified state not retained")
	}
}
