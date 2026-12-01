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
	SPID                    *SPIDCodeAuthority         `json:",omitempty"`
	NationalSAML            *NationalSAMLCodeAuthority `json:",omitempty"`
	Broker                  *BrokerCodeAuthority       `json:",omitempty"`
}

// SPIDCodeAuthority pins the SPID tenant settings and the actual IdP registry
// material used for verification. SPID trust remains in its own registry.
type SPIDCodeAuthority struct {
	Issuer         string
	EntityID       string
	MetadataSHA256 string
	SettingsAt     time.Time
	RegistrationAt time.Time
	CredentialID   *uuid.UUID `json:",omitempty"`
}

// NationalSAMLCodeAuthority captures the registered SAML SP configuration, signing
// credential and issuer used by an accepted callback.
type NationalSAMLCodeAuthority struct {
	Scheme                string
	IdpSigningFingerprint string
	RegistrationID        uuid.UUID
	SigningID             *uuid.UUID
	SigningFingerprint    string
	SettingsAt            time.Time
	Issuer                string
	EntityID              string
}

// BrokerCodeAuthority binds a verified OIDC result to its upstream registration.
type UpstreamFederationProof struct {
	AuthorityVersion    string
	ExpiresAt           time.Time
	SigningCredentialID uuid.UUID
	ClientID            string
	Mode                string
	MetadataDigest      string
	SecurityEpoch       int64
}

type BrokerCodeAuthority struct {
	Federation     *UpstreamFederationProof `json:",omitempty"`
	RegistrationID uuid.UUID
	Scheme         string
	SettingsAt     time.Time
	Issuer         string
	Audience       string
	Protocol       string   `json:",omitempty"`
	Legacy         bool     `json:",omitempty"`
	RoleNames      []string `json:",omitempty"`
}

func (p BrokerCodeAuthority) IdentityProtocol() string {
	if p.Protocol == "" {
		return "oidc"
	}
	return p.Protocol
}

// EnterpriseSAMLTrust records only verified public trust evidence for enrollment.
type EnterpriseSAMLTrust struct {
	Issuer, ResponseSigner, AssertionSigner, SigningFingerprint, EncryptionFingerprint string
}
