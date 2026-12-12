package repository

import (
	"github.com/clavex-eu/clavex/internal/models"
	"github.com/stretchr/testify/require"
	"testing"
)

func TestCrossOrgTrustHelperMatchesRuntimeContract(t *testing.T) {
	for _, tc := range []struct {
		name   string
		trust  *models.CrossOrgTrust
		client string
		ok     bool
	}{
		{"nil", nil, "client", false},
		{"inactive", &models.CrossOrgTrust{AllowedClientIDs: []string{"client"}}, "client", false},
		{"legacy empty is deny", &models.CrossOrgTrust{IsActive: true}, "client", false},
		{"other client", &models.CrossOrgTrust{IsActive: true, AllowedClientIDs: []string{"other"}}, "client", false},
		{"explicit", &models.CrossOrgTrust{IsActive: true, AllowedClientIDs: []string{"client"}, AllowedScopes: []string{"read"}}, "client", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ok, scope := IsTrustAllowed(tc.trust, tc.client, "read write")
			require.Equal(t, tc.ok, ok)
			if ok {
				require.Equal(t, "read", scope)
			} else {
				require.Empty(t, scope)
			}
		})
	}
}
