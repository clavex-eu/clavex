package distribution

import "os"

// The public lineage auto-provisions tenant OIDC/PQC keys and retains its
// installation signer for the non-OIDC protocol consumers that historically
// used it. PQC construction remains explicitly opt-in at startup.
const AutoTenantKeys = true
const TenantProtocolKeys = false

const Public = true

// Preserve the historical DCR registration contract without changing token-use checks.
const RequireExplicitSPIFFEScopes = true

// TestEvidenceRoot never grants runtime authority or creates a directory.
func TestEvidenceRoot() string {
	if root := os.Getenv("CLAVEX_TEST_EVIDENCE_ROOT"); root != "" {
		return root
	}
	return ""
}
