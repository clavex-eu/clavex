package models

import (
	"time"

	"github.com/google/uuid"
)

// FederatedCodeProvenance is server-created state. Code issuance and redemption
// both recheck it against the current PostgreSQL authority.
type FederatedCodeProvenance struct {
	ProviderID              uuid.UUID
	BindingID               uuid.UUID
	ClientCreatedAt         time.Time
	SecurityEpoch           int64
	SigningFingerprint      string
	EncryptionFingerprint   string
	IdPSigningFingerprint   string
	IdPAssertionFingerprint string
	SPID                    *SPIDCodeAuthority `json:",omitempty"`
}

// SPIDCodeAuthority pins the SPID tenant settings and the actual IdP registry
// material used for verification. SPID trust remains in its own registry.
type SPIDCodeAuthority struct {
	Issuer         string
	EntityID       string
	MetadataSHA256 string
	SettingsAt     time.Time
	RegistrationAt time.Time
}
