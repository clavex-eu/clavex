package capability

import (
	"encoding/json"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/clavex-eu/clavex/internal/license"
)

// These are post-verification snapshot fixtures, not signed licences and not
// acceptance of Business by the fixed production JWT verification key.
func paid(tier string) license.State {
	return license.State{Valid: true, Tier: tier, OrgLimit: 9999, LicenseExpiresAt: time.Now().Add(time.Hour), Authority: "licensed"}
}

func TestR5BOperationMatrix(t *testing.T) {
	for _, tc := range []struct {
		name  string
		op    Operation
		class Class
		paid  bool
	}{
		{"WS configure", WSFedConfigure(), PaidConfiguration, true},
		{"WS issue", WSFedIssue(), PaidConsumption, true},
		{"WS read", WSFedReadMetadata(), ReadExport, false},
		{"WS logout", WSFedLogout(), SafetyContinuity, false},
		{"WS disable", WSFedDisableDelete(), DisableDelete, false},
		{"WS recover", WSFedRecoverConfigured(), Recovery, true},
		{"domain configure", DomainConfigure(), PaidConfiguration, true},
		{"domain activate", DomainActivate(), PaidConfiguration, true},
		{"domain existing", DomainServeActive(), SafetyContinuity, false},
		{"domain TLS", DomainMaintainActiveTLS(), SafetyContinuity, false},
		{"domain read", DomainReadExport(), ReadExport, false},
		{"domain disable", DomainDisableDelete(), DisableDelete, false},
		{"domain recovery", DomainRecoverActiveTLS(), Recovery, false},
		{"key import", BYOKImportReplace(), PaidConfiguration, true},
		{"key public", BYOKReadPublic(), ReadExport, false},
		{"key existing", BYOKUseExisting(), SafetyContinuity, false},
		{"key generated", BYOKGenerateTenant(), CommunityOperation, false},
		{"key rotation", BYOKRotateGenerated(), SafetyContinuity, false},
		{"key remove", BYOKRemoveCustomerControl(), DisableDelete, false},
		{"key recovery", BYOKRecoverGenerated(), Recovery, false},
		{"SIEM configure", NativeSIEMConfigure(), PaidConfiguration, true},
		{"SIEM send", NativeSIEMSend(), PaidConsumption, true},
		{"SIEM read", NativeSIEMRead(), ReadExport, false},
		{"SIEM disable", NativeSIEMDisableDelete(), DisableDelete, false},
		{"SIEM recover", NativeSIEMRecoverConfigured(), Recovery, true},
		{"mandatory audit", AuditRecord(), SafetyContinuity, false},
		{"audit export", AuditExport(), ReadExport, false},
		{"generic configure", CommunitySinkConfigure(), CommunityOperation, false},
		{"generic send", CommunitySinkSend(), CommunityOperation, false},
		{"default routing", DefaultTenantRouting(), CommunityOperation, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, tier := range []string{"community", "business", "enterprise"} {
				s := paid(tier)
				if tier == "community" {
					s = license.State{Tier: tier, OrgLimit: 1}
				}
				d := New(func() license.State { return s }).Evaluate(tc.op)
				if d.Class != tc.class || d.Permitted != (tier != "community" || !tc.paid) {
					t.Fatal("operation/tier matrix mismatch")
				}
			}
		})
	}
}

func TestR5BLicenceLifecycle(t *testing.T) {
	for _, tc := range []struct {
		name    string
		s       license.State
		allowed bool
	}{
		{"Community", license.State{Tier: "community", OrgLimit: 1}, false},
		{"Business", paid("business"), true},
		{"Enterprise", paid("enterprise"), true},
		{"trial is signed Business not plan", func() license.State { s := paid("business"); s.Plan = "informational_trial"; return s }(), true},
		{"unknown tier", paid("unknown"), false},
		{"Cloud unchanged", paid("cloud"), false},
		{"plan does not grant", license.State{Valid: true, Plan: "business", LicenseExpiresAt: time.Now().Add(time.Hour)}, false},
		{"invalid", license.State{Tier: "business", LicenseExpiresAt: time.Now().Add(time.Hour)}, false},
		{"no signed expiration", license.State{Valid: true, Tier: "business"}, false},
		{"expired despite cached Valid", func() license.State {
			s := paid("business")
			s.LicenseExpiresAt = time.Now().Add(-time.Second)
			return s
		}(), false},
		{"stale verified paid", func() license.State { s := paid("business"); s.Stale = true; return s }(), true},
		{"stale expired", func() license.State {
			s := paid("business")
			s.Stale = true
			s.LicenseExpiresAt = time.Now().Add(-time.Second)
			return s
		}(), false},
		{"SQL failure without verified paid", license.State{Stale: true, Authority: "unknown"}, false},
		{"confirmed clear", license.State{Authority: "cleared", Tier: "community", OrgLimit: 1}, false},
		{"stale restrictive clear", license.State{Authority: "cleared", Tier: "community", Stale: true, AuthBlocked: true}, false},
		{"stale invalid cannot grant", license.State{Authority: "invalid", Tier: "business", Stale: true, AuthBlocked: true, LicenseExpiresAt: time.Now().Add(time.Hour)}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := tc.s
			d := New(func() license.State { return tc.s }).Evaluate(WSFedIssue())
			if d.Permitted != tc.allowed || tc.s != before {
				t.Fatal("lifecycle decision or snapshot mutation")
			}
		})
	}
	if New(nil).Evaluate(NativeSIEMSend()).Permitted {
		t.Fatal("nil provider granted paid eligibility")
	}
}

func TestR5BAuthorizationPrecedesCommercialDisclosure(t *testing.T) {
	var calls atomic.Int32
	p := New(func() license.State { calls.Add(1); return paid("enterprise") })
	for _, op := range []Operation{WSFedIssue(), DomainServeActive(), BYOKRecoverGenerated(), AuditExport(), Operation{}} {
		denied := errors.New("original foreign-tenant or missing permission denial")
		d, err := p.AfterAuthorization(func() error { return denied }, op)
		if err != denied || d.Permitted || calls.Load() != 0 {
			t.Fatal("commercial policy bypassed or disclosed before IAM")
		}
	}
	if d, err := p.AfterAuthorization(nil, WSFedIssue()); err != ErrAuthorizationRequired || d.Permitted {
		t.Fatal("missing authorizer admitted")
	}
	d, err := p.AfterAuthorization(func() error { return nil }, WSFedIssue())
	if err != nil || !d.Permitted || calls.Load() != 1 {
		t.Fatal("admitted operation did not read one coherent snapshot")
	}
	// Existing AuthBlocked is an independent denial, never reset by eligibility.
	s := paid("business")
	s.AuthBlocked = true
	s.Stale = true
	p = New(func() license.State { return s })
	denied := errors.New("existing AuthBlocked denial")
	d, err = p.AfterAuthorization(func() error {
		if s.AuthBlocked {
			return denied
		}
		return nil
	}, BYOKUseExisting())
	if err != denied || d.Permitted || !s.AuthBlocked {
		t.Fatal("known restrictive state overridden")
	}
}

func TestR5BUnknownAndUntrustedClassification(t *testing.T) {
	p := New(func() license.State { return paid("enterprise") })
	for _, op := range []Operation{{}, {code: 255}} {
		if d := p.Evaluate(op); d.Permitted || d.Reason != UnknownOperation {
			t.Fatal("unknown operation admitted")
		}
	}
	for _, raw := range []string{`"recovery"`, `1`, `{"safety":true}`, `{"code":9}`, `{}`} {
		var op Operation
		if json.Unmarshal([]byte(raw), &op) == nil || p.Evaluate(op).Permitted {
			t.Fatal("request metadata selected safety exception")
		}
	}
	var op Operation
	if op.UnmarshalText([]byte("disable")) != ErrUntrustedOperation {
		t.Fatal("query input selected operation")
	}
	// Fundamental audit and generated tenant crypto never need a licence read.
	p = New(func() license.State { t.Fatal("safety path performed licence/SQL observation"); return license.State{} })
	for _, op := range []Operation{AuditRecord(), AuditExport(), BYOKGenerateTenant(), BYOKRotateGenerated(), BYOKUseExisting(), CommunitySinkSend()} {
		if !p.Evaluate(op).Permitted {
			t.Fatal("mandatory safety or Community operation denied")
		}
	}
}

func TestR5BReloadReadsAndConcurrency(t *testing.T) {
	var snapshot atomic.Pointer[license.State]
	s := paid("business")
	snapshot.Store(&s)
	p := New(func() license.State { return *snapshot.Load() })
	if !p.Evaluate(WSFedIssue()).Permitted {
		t.Fatal("initial paid state denied")
	}
	clear := license.State{Tier: "community", Authority: "cleared"}
	snapshot.Store(&clear)
	if p.Evaluate(WSFedIssue()).Permitted {
		t.Fatal("cached paid decision survived accepted clear")
	}
	enterprise := paid("enterprise")
	snapshot.Store(&enterprise)
	if !p.Evaluate(WSFedIssue()).Permitted {
		t.Fatal("new accepted licence ignored")
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 1000; i++ {
			if i%2 == 0 {
				snapshot.Store(&clear)
			} else {
				snapshot.Store(&enterprise)
			}
		}
	}()
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 1000; j++ {
				d := p.Evaluate(WSFedIssue())
				if d.Class != PaidConsumption || (d.Reason != PaidEligible && d.Reason != BusinessRequired) {
					t.Error("incoherent decision")
				}
			}
		}()
	}
	wg.Wait()
}
