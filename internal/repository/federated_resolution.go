package repository

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/clavex-eu/clavex/internal/models"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

type FederatedIdentityPolicy string

const (
	FederationBindingOnly FederatedIdentityPolicy = "binding-only"
	FederationJIT         FederatedIdentityPolicy = "jit"
)

func (p FederatedIdentityPolicy) Valid() bool {
	return p == FederationBindingOnly || p == FederationJIT
}

// VerifiedFederatedIdentity is produced by a protocol adapter after verification.
// Durable resolution uses the scoped, keyed digest. The raw subject is never
// carried into enrollment evidence or persisted by this repository.
type VerifiedFederatedIdentity struct {
	EnterpriseSAMLTrust     *models.EnterpriseSAMLTrust `json:",omitempty"`
	Issuer                  string
	Protocol                string
	Format                  string
	Scope                   string
	NameQualifier           string
	SPNameQualifier         string
	Digest                  []byte
	Assurance               string
	AuthenticatedAt         time.Time
	VerifiedAttributeDigest []byte                            `json:",omitempty"`
	SPIDTrust               *models.SPIDCodeAuthority         `json:",omitempty"`
	NationalSAMLTrust       *models.NationalSAMLCodeAuthority `json:",omitempty"`
	BrokerTrust             *models.BrokerCodeAuthority       `json:",omitempty"`
}

// DigestSubject preserves the FID-01 version-one wire encoding. The tenant,
// provider, issuer, protocol and subject scope are all part of the namespace.
func (i *VerifiedFederatedIdentity) DigestSubject(key []byte, org, provider uuid.UUID, subject string) error {
	i.Digest = nil
	if len(key) != sha256.Size || org == uuid.Nil || provider == uuid.Nil || subject == "" || len(subject) > 1024 ||
		!i.durableNamespace() {
		return ErrFederationAuthority
	}
	canonical, err := json.Marshal([]string{org.String(), provider.String(), i.Protocol, i.Issuer, i.Format,
		i.Scope, i.NameQualifier, i.SPNameQualifier, subject})
	if err != nil {
		return err
	}
	defer clear(canonical)
	mac := hmac.New(sha256.New, key)
	mac.Write(canonical)
	i.Digest = mac.Sum(nil)
	return nil
}

func (i VerifiedFederatedIdentity) durableNamespace() bool {
	return i.Issuer != "" && i.Protocol != "" && i.Format != "" && i.Scope != "" &&
		i.Format != "urn:oasis:names:tc:SAML:2.0:nameid-format:transient"
}

func (i VerifiedFederatedIdentity) validBindingSubject() bool {
	return i.durableNamespace() && len(i.Digest) == sha256.Size
}

func InsertFederatedBinding(ctx context.Context, tx pgx.Tx, org, provider, user, actor uuid.UUID, identity VerifiedFederatedIdentity) (uuid.UUID, error) {
	if !identity.validBindingSubject() {
		return uuid.Nil, ErrFederationAuthority
	}
	var id uuid.UUID
	err := tx.QueryRow(ctx, `INSERT INTO federated_identity_bindings
		(org_id,provider_id,user_id,created_by,issuer,protocol,subject_format,sp_scope,name_qualifier,sp_name_qualifier,digest_version,subject_digest,verified_attribute_digest)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,1,$11,$12) RETURNING id`,
		org, provider, user, actor, identity.Issuer, identity.Protocol, identity.Format, identity.Scope,
		identity.NameQualifier, identity.SPNameQualifier, identity.Digest, identity.VerifiedAttributeDigest).Scan(&id)
	return id, err
}

type FederatedBinding struct {
	ID     uuid.UUID
	UserID uuid.UUID
}

func (r *FederatedIdentityRepository) ResolveBinding(ctx context.Context, p *FederationProvider, identity VerifiedFederatedIdentity) (FederatedBinding, error) {
	if !identity.validBindingSubject() || p == nil || !p.Enabled || p.Tombstoned {
		return FederatedBinding{}, ErrFederationAuthority
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	return r.binding(ctx, p, identity)
}

func (r *FederatedIdentityRepository) binding(ctx context.Context, p *FederationProvider, identity VerifiedFederatedIdentity) (FederatedBinding, error) {
	var bind FederatedBinding
	var active bool
	err := queryForContext(ctx, r.pool).QueryRow(ctx, `SELECT b.id,b.user_id,
		b.revoked_at IS NULL AND u.is_active AND o.is_active
		FROM federated_identity_bindings b
		JOIN users u ON (u.org_id,u.id)=(b.org_id,b.user_id)
		JOIN organizations o ON o.id=b.org_id
		WHERE b.org_id=$1 AND b.provider_id=$2 AND b.digest_version=1 AND b.subject_digest=$3`,
		p.OrgID, p.ID, identity.Digest).Scan(&bind.ID, &bind.UserID, &active)
	if err == nil && !active {
		return FederatedBinding{}, ErrFederationAuthority
	}
	return bind, err
}

// ProvisionBinding rechecks lifecycle policy in the same transaction that
// creates the user, binding and audit event. The provider row lock serialises
// first logins and policy changes across instances.
func (r *FederatedIdentityRepository) ProvisionBinding(ctx context.Context, p *FederationProvider, identity VerifiedFederatedIdentity) (FederatedBinding, error) {
	return r.provisionBinding(ctx, p, identity, "")
}

func (r *FederatedIdentityRepository) ProvisionBrokerBinding(ctx context.Context, p *FederationProvider, identity VerifiedFederatedIdentity, legacyAlias string) (FederatedBinding, error) {
	if identity.BrokerTrust == nil || identity.Protocol != identity.BrokerTrust.IdentityProtocol() || legacyAlias == "" {
		return FederatedBinding{}, ErrFederationAuthority
	}
	return r.provisionBinding(ctx, p, identity, legacyAlias)
}

func (r *FederatedIdentityRepository) provisionBinding(ctx context.Context, p *FederationProvider, identity VerifiedFederatedIdentity, legacyAlias string) (FederatedBinding, error) {
	if !identity.validBindingSubject() || p == nil || !p.Enabled || p.Tombstoned {
		return FederatedBinding{}, ErrFederationAuthority
	}
	var bind FederatedBinding
	err := r.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var allowed bool
		policyKey := "identity_policy"
		if proof := identity.BrokerTrust; proof != nil {
			if legacyAlias == "" || proof.RegistrationID != p.UpstreamRegistrationID || proof.Issuer != identity.Issuer || proof.Audience != identity.Scope {
				return ErrFederationAuthority
			}
			if err := lockBrokerProvider(ctx, tx, p.OrgID, p.ID, proof.RegistrationID, p.SecurityEpoch); err != nil {
				return err
			}
			if err := lockBrokerTrust(ctx, tx, p.OrgID, p.ID, *proof); err != nil {
				return err
			}
			policyKey = "policy"
		} else if err := LockFederationProvider(ctx, tx, p.OrgID, p.ID, p.ClientID, p.SecurityEpoch); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT COALESCE(p.configuration->>$4 = $3,false)
			AND o.is_active AND NOT o.mfa_required
			FROM federation_providers p JOIN organizations o ON o.id=p.org_id
			WHERE p.org_id=$1 AND p.id=$2`, p.OrgID, p.ID, FederationJIT, policyKey).Scan(&allowed); err != nil {
			return err
		}
		if !allowed {
			return ErrFederationAuthority
		}
		if strings.HasPrefix(p.Selector, EnterpriseSAMLPrefix) {
			if err := lockEnterpriseSAMLEvidence(ctx, tx, p, identity); err != nil {
				return err
			}
		}

		var err error
		bind, err = r.binding(ctx, p, identity)
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if legacyAlias != "" {
			var exists bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM users WHERE org_id=$1 AND lower(email)=lower($2))`,
				p.OrgID, legacyAlias).Scan(&exists); err != nil {
				return err
			}
			if exists {
				return ErrFederationAuthority
			}
		}

		// This reserved address has no mailbox and conveys no upstream
		// attributes. Provisioning never looks up an account by email.
		user, err := createUser(ctx, tx, p.OrgID, uuid.NewString()+"@federated.invalid", nil, nil)
		if err != nil {
			return err
		}
		bind.UserID = user.ID
		// No local actor exists yet. A zero UUID denotes a provider-created binding.
		bind.ID, err = InsertFederatedBinding(ctx, tx, p.OrgID, p.ID, user.ID, uuid.Nil, identity)
		if err != nil {
			return err
		}
		return r.Audit(ctx, p.OrgID, uuid.Nil, bind.ID, "binding.provisioned")
	})
	if err != nil {
		return FederatedBinding{}, err
	}
	return bind, nil
}

// ResolveVerifiedAttribute uses only a digest from the adapter's verified
// attribute evidence. Explicit enrollment attaches it to one existing binding.
func (r *FederatedIdentityRepository) ResolveVerifiedAttribute(ctx context.Context, p *FederationProvider, identity VerifiedFederatedIdentity) (FederatedBinding, error) {
	if !identity.validBindingSubject() || p == nil || !p.Enabled || p.Tombstoned || len(identity.VerifiedAttributeDigest) != sha256.Size {
		return FederatedBinding{}, ErrFederationAuthority
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var found FederatedBinding
	var active bool
	err := r.pool.QueryRow(ctx, `SELECT b.id,b.user_id,b.revoked_at IS NULL AND u.is_active AND o.is_active
		FROM federated_identity_bindings b
		JOIN users u ON (u.org_id,u.id)=(b.org_id,b.user_id)
		JOIN organizations o ON o.id=b.org_id
		JOIN federation_providers p ON (p.org_id,p.id)=(b.org_id,b.provider_id)
		WHERE b.org_id=$1 AND b.provider_id=$2 AND b.digest_version=1 AND b.verified_attribute_digest=$3
		  AND b.issuer=$4 AND b.sp_scope=$5 AND b.protocol=$6 AND p.security_epoch=$7 AND p.enabled AND NOT p.tombstoned
		  AND p.configuration @> '{"verified_attribute_matching":true}'`,
		p.OrgID, p.ID, identity.VerifiedAttributeDigest, identity.Issuer, identity.Scope, identity.Protocol, p.SecurityEpoch).
		Scan(&found.ID, &found.UserID, &active)
	if err == nil && !active {
		return FederatedBinding{}, ErrFederationAuthority
	}
	return found, err
}
