package handler

import (
	"context"
	"crypto"
	"io"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/clavex-eu/clavex/internal/delegation"
	"github.com/clavex-eu/clavex/internal/oidc"
	"github.com/stretchr/testify/require"
)

type fenceBlockingSigner struct {
	oidc.Signer
	entered, release chan struct{}
	once             sync.Once
}

func (s *fenceBlockingSigner) CryptoSigner() crypto.Signer {
	return &fenceBlockingCrypto{s.Signer.CryptoSigner(), s}
}

type fenceBlockingCrypto struct {
	crypto.Signer
	owner *fenceBlockingSigner
}

func (s *fenceBlockingCrypto) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	s.owner.once.Do(func() { close(s.owner.entered); <-s.owner.release })
	return s.Signer.Sign(r, digest, opts)
}
func TestDelegationCloseDuringActualSigning(t *testing.T) {
	f := newDelegationFixture(t)
	ctx := context.Background()
	// Explicitly test the preserved global-inheritance configuration. No tenant
	// override is ignored; the test removes its own generated override rows.
	_, err := f.pool.Exec(ctx, `DELETE FROM identity.signing_keys WHERE org_id=$1 OR org_id=$2`, f.org.ID, f.other.ID)
	require.NoError(t, err)
	f.handler.SetTenantKeys(oidc.NewTenantKeyResolver(f.handler.pool, f.handler.tc.Keys, nil))
	f.approve(t)
	parent, cookies := f.loginConfidential(t)
	grant := f.consent(t, parent.AccessToken, cookies)
	blocker := &fenceBlockingSigner{Signer: f.handler.tc.Keys, entered: make(chan struct{}), release: make(chan struct{})}
	f.handler.SetTenantKeys(oidc.NewTenantKeyResolver(f.handler.pool, blocker, nil))
	result := make(chan *httptest.ResponseRecorder, 1)
	form := url.Values{"binding_id": {f.binding.ID.String()}, "grant_id": {grant.String()}, "parent_token": {parent.AccessToken}, "scope": {"read"}}
	go func() { result <- f.source(t, "/delegation/assertions", form) }()
	select {
	case <-blocker.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("did not reach actual crypto.Signer.Sign")
	}
	var release sync.Once
	defer release.Do(func() { close(blocker.release) })
	short, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	require.Error(t, (delegation.Store{Pool: f.pool}).Close(short, f.gate.InstallationID, f.gate.Lineage, f.gate.Epoch), "close cannot confirm while Sign holds the transaction guard")
	done := make(chan error, 1)
	go func() {
		done <- (delegation.Store{Pool: f.pool}).Close(ctx, f.gate.InstallationID, f.gate.Lineage, f.gate.Epoch)
	}()
	select {
	case e := <-done:
		t.Fatalf("close passed a signing transaction: %v", e)
	case <-time.After(50 * time.Millisecond):
	}
	release.Do(func() { close(blocker.release) })
	require.NoError(t, <-done)
	rec := <-result
	if rec.Code != 200 {
		assertDelegationRejected(t, rec)
	} // response may be suppressed
	var count int
	require.NoError(t, f.pool.QueryRow(ctx, `SELECT count(*) FROM identity.delegation_proofs WHERE binding_id=$1`, f.binding.ID).Scan(&count))
	require.Equal(t, 1, count, "the authorized in-flight effect committed BEFORE close confirmation")
	assertDelegationRejected(t, f.source(t, "/delegation/assertions", form))
}

func TestDelegationSourceRevocationDuringActualSigning(t *testing.T) {
	f := newDelegationFixture(t)
	ctx := context.Background()
	_, err := f.pool.Exec(ctx, `DELETE FROM identity.signing_keys WHERE org_id=$1 OR org_id=$2`, f.org.ID, f.other.ID)
	require.NoError(t, err)
	f.handler.SetTenantKeys(oidc.NewTenantKeyResolver(f.handler.pool, f.handler.tc.Keys, nil))
	f.approve(t)
	parent, cookies := f.loginConfidential(t)
	g := f.consent(t, parent.AccessToken, cookies)
	jti, exp := parentJTI(t, f, parent.AccessToken)
	blocker := &fenceBlockingSigner{Signer: f.handler.tc.Keys, entered: make(chan struct{}), release: make(chan struct{})}
	f.handler.SetTenantKeys(oidc.NewTenantKeyResolver(f.handler.pool, blocker, nil))
	out := make(chan *httptest.ResponseRecorder, 1)
	form := url.Values{"binding_id": {f.binding.ID.String()}, "grant_id": {g.String()}, "parent_token": {parent.AccessToken}, "scope": {"read"}}
	go func() { out <- f.source(t, "/delegation/assertions", form) }()
	select {
	case <-blocker.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("did not enter real signer")
	}
	var once sync.Once
	defer once.Do(func() { close(blocker.release) })
	short, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	require.Error(t, f.handler.store.RevokeToken(short, jti, time.Until(exp)), "cannot acknowledge R while I holds source authority")
	var n int
	require.NoError(t, f.pool.QueryRow(ctx, `SELECT count(*) FROM identity.delegation_parent_revocations WHERE jti=$1`, jti).Scan(&n))
	require.Zero(t, n)
	done := make(chan error, 1)
	go func() { done <- f.handler.store.RevokeToken(ctx, jti, time.Until(exp)) }()
	select {
	case e := <-done:
		t.Fatalf("revocation crossed actual signing transaction: %v", e)
	case <-time.After(50 * time.Millisecond):
	}
	once.Do(func() { close(blocker.release) })
	issued := <-out
	require.Equal(t, 200, issued.Code)
	require.NoError(t, <-done)
	before := authorityEvents(t, f)
	assertDelegationRejected(t, f.source(t, "/delegation/assertions", form))
	require.Equal(t, before, authorityEvents(t, f))
}
