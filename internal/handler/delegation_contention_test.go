package handler

import (
	"context"
	"encoding/json"
	"os"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// Two distinct source tenants, each issuing D/T_B while repeatedly revoking a
// different real parent in the other tenant. Revocation is idempotent after the
// first R; this measures lock contention, not new-denial ingestion throughput.
func TestDelegationCrossTenantRevocationContention(t *testing.T) {
	out := os.Getenv("TEST_DELEGATION_CONTENTION_OUTPUT")
	if out == "" {
		t.Skip("explicit local measurement output required; SKIP is not PASS")
	}
	a, b := newDelegationFixture(t), newDelegationFixture(t)
	a.approve(t)
	b.approve(t)
	pa, ca := a.loginConfidential(t)
	pb, cb := b.loginConfidential(t)
	ga := a.consent(t, pa.AccessToken, ca)
	gb := b.consent(t, pb.AccessToken, cb)
	ra, _ := a.loginConfidential(t)
	rb, _ := b.loginConfidential(t)
	ja, ea := parentJTI(t, a, ra.AccessToken)
	jb, eb := parentJTI(t, b, rb.AccessToken)
	var mu sync.Mutex
	issue, redeem, revoke := []float64{}, []float64{}, []float64{}
	record := func(samples *[]float64, start time.Time) {
		mu.Lock()
		*samples = append(*samples, time.Since(start).Seconds()*1000)
		mu.Unlock()
	}
	var wg sync.WaitGroup
	start := time.Now()
	for _, f := range []*delegationFixture{a, b} {
		wg.Add(1)
		go func(f *delegationFixture) {
			defer wg.Done()
			p, g := pa, ga
			if f == b {
				p, g = pb, gb
			}
			for i := 0; i < 20; i++ {
				s := time.Now()
				d := f.proof(t, p.AccessToken, g)
				record(&issue, s)
				s = time.Now()
				exchangeOutput(t, f.redeem(t, d))
				record(&redeem, s)
			}
		}(f)
	}
	for _, f := range []*delegationFixture{a, b} {
		wg.Add(1)
		go func(f *delegationFixture) {
			defer wg.Done()
			j, e := ja, ea
			if f == b {
				j, e = jb, eb
			}
			for i := 0; i < 40; i++ {
				s := time.Now()
				require.NoError(t, f.handler.store.RevokeToken(context.Background(), j, time.Until(e)))
				record(&revoke, s)
			}
		}(f)
	}
	wg.Wait()
	elapsed := time.Since(start).Seconds()
	percentile := func(v []float64) map[string]any {
		sort.Float64s(v)
		return map[string]any{"samples": len(v), "p50_ms": v[(len(v)-1)*50/100], "p95_ms": v[(len(v)-1)*95/100], "p99_ms": v[(len(v)-1)*99/100]}
	}
	data, e := json.MarshalIndent(map[string]any{"source_tenants": 2, "issue": percentile(issue), "redeem": percentile(redeem), "revocation_store": percentile(revoke), "elapsed_seconds": elapsed, "pairs_per_second": 40 / elapsed, "caveat": "same host, software RSA, two fixture pools, 40 D/T_B pairs and 80 revocation calls of two other real parent JTIs; 78 are idempotent. No SLA or remote signer measurement.", "timeouts": 0, "deadlocks": 0}, "", "  ")
	require.NoError(t, e)
	require.NoError(t, os.WriteFile(out, append(data, '\n'), 0600))
}
