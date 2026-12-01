package delegation

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestDelegationLifetimeSeparatesRedemptionAndAuthority(t *testing.T) {
	start := time.Now().Truncate(time.Second)
	p := Proof{IssuedAt: start, ExpiresAt: start.Add(60 * time.Second), AuthorityNotAfter: start.Add(600 * time.Second), MaxOutputTTL: 300}
	exp, e := OutputExpiry(start.Add(10*time.Second), p, start.Add(600*time.Second), 300)
	require.NoError(t, e)
	require.Equal(t, start.Add(310*time.Second), exp)
	_, e = OutputExpiry(start.Add(61*time.Second), p, start.Add(600*time.Second), 300)
	require.Error(t, e)
	exp, e = OutputExpiry(start.Add(10*time.Second), p, start.Add(25*time.Second), 300)
	require.NoError(t, e)
	require.Equal(t, start.Add(25*time.Second), exp)
	exp, e = OutputExpiry(start.Add(10*time.Second), p, start.Add(600*time.Second), 180)
	require.NoError(t, e)
	require.Equal(t, start.Add(190*time.Second), exp)
}
func TestDelegationFutureModesDeny(t *testing.T) {
	s := Spec{SourceClient: "a", ActorClient: "b", Resource: "r", Scopes: []string{"read"}, ExpiresAt: time.Now().Add(time.Hour), MaxTokenTTL: 300, ProofTTL: 60, MaxGrantTTL: 3600, AuthorityMode: FreshParent, AuthorizationBasis: UserConsent}
	require.NoError(t, s.Validate())
	for _, mode := range []string{"", "grant_backed_offline", "other"} {
		s.AuthorityMode = mode
		require.Error(t, s.Validate())
	}
	s.AuthorityMode = FreshParent
	s.AuthorizationBasis = "admin_pre_authorized"
	require.Error(t, s.Validate())
}
func TestDelegationExternalGateFailsClosed(t *testing.T) {
	_, e := ReadGate("")
	require.Error(t, e)
	p := filepath.Join(t.TempDir(), "gate.json")
	require.NoError(t, os.WriteFile(p, []byte(`{"installation_id":"8457ffb0-8d0d-47fe-91c4-754629207dbc","lineage":"0cc2d6d5-60a9-4b7e-8122-9b22a3b31a40","enabled":true,"epoch":"0123456789012345","not_before":"2026-01-01T00:00:00Z"}`), 0600))
	g, e := ReadGate(p)
	require.NoError(t, e)
	require.NotEmpty(t, g.Epoch)
	require.NoError(t, os.Chmod(p, 0666))
	_, e = ReadGate(p)
	require.Error(t, e)
	require.NoError(t, os.Chmod(p, 0600))
	require.NoError(t, os.WriteFile(p, []byte(`{"enabled":false}`), 0600))
	_, e = ReadGate(p)
	require.Error(t, e)
}
func TestDelegationScopeDenyAllAndNoUnion(t *testing.T) {
	_, e := Narrow("read", nil)
	require.Error(t, e)
	_, e = Narrow("read write", []string{"read"}, []string{"write"})
	require.Error(t, e)
	v, e := Narrow("read read", []string{"read"})
	require.NoError(t, e)
	require.Equal(t, "read", v)
}

func TestDelegationSourceProfileExplicitOptIn(t *testing.T) {
	s := Spec{SourceClient: "a", ActorClient: "b", Resource: "r", Scopes: []string{"read"}, ExpiresAt: time.Now().Add(time.Hour), MaxTokenTTL: 300, ProofTTL: 60, MaxGrantTTL: 3600, AuthorityMode: FreshParent, AuthorizationBasis: UserConsent}
	require.NoError(t, s.Validate())
	s.SourceProfile = PublicDPoP
	require.NoError(t, s.Validate())
	for _, profile := range []string{"public", "bearer", "offline", "public_dpop ", "none"} {
		s.SourceProfile = profile
		require.Error(t, s.Validate())
	}
}
