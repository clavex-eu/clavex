package spid

import (
	"testing"
	"time"

	"github.com/crewjam/saml"
	"github.com/stretchr/testify/require"
)

func TestPrivateSPIDReuseAuthenticationTimeDoesNotUseLevelFallback(t *testing.T) {
	a := &saml.Assertion{}
	require.True(t, extractSPIDAttributes(a).VerifiedL3AuthTime.IsZero())
	now := time.Now().UTC()
	a.AuthnStatements = []saml.AuthnStatement{{AuthnInstant: now, AuthnContext: saml.AuthnContext{
		AuthnContextClassRef: &saml.AuthnContextClassRef{Value: SpidL2},
	}}}
	require.True(t, extractSPIDAttributes(a).VerifiedL3AuthTime.IsZero())
	a.AuthnStatements[0].AuthnContext.AuthnContextClassRef.Value = SpidL3
	require.Equal(t, now, extractSPIDAttributes(a).VerifiedL3AuthTime)
	a.AuthnStatements = append(a.AuthnStatements, a.AuthnStatements[0])
	require.True(t, extractSPIDAttributes(a).VerifiedL3AuthTime.IsZero())
}
