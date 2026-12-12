package oidc

import (
	"context"
	"crypto"
	"crypto/rsa"
	"errors"
	"fmt"
	"github.com/jackc/pgx/v5"

	"github.com/clavex-eu/clavex/internal/models"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jwt"
)

// TenantKeyResolver is the common installation/organisation signing policy.
// Only absence of an override permits inheritance; resolution failures propagate.
// It is configured once at startup and resolves fresh key state per operation.
type TenantKeyResolver struct {
	global  Signer
	tenants *OrgSignerCache
	orgs    *repository.OrgRepository
	pool    *pgxpool.Pool
}

func NewTenantKeyResolver(pool *pgxpool.Pool, global Signer, tenants *OrgSignerCache) *TenantKeyResolver {
	return &TenantKeyResolver{global: global, tenants: tenants, orgs: repository.NewOrgRepository(pool), pool: pool}
}
func (r *TenantKeyResolver) ForOrg(ctx context.Context, id uuid.UUID) (Signer, error) {
	org, err := r.orgs.GetByID(ctx, id)
	if err != nil || !org.IsActive {
		return nil, fmt.Errorf("signing tenant unavailable")
	}
	if r.tenants != nil {
		return r.tenants.Resolve(ctx, id)
	}
	// A backend without a tenant cache must not silently ignore stored overrides.
	if _, err := repository.NewSigningKeyRepository(r.pool).GetActiveForOrg(ctx, id); err == nil {
		return nil, fmt.Errorf("tenant override configured but key resolver unavailable")
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	if db, ok := r.global.(*DBSigner); ok {
		if err := db.load(ctx); err != nil {
			return nil, err
		}
	}
	if r.global == nil {
		return nil, fmt.Errorf("installation signer unavailable")
	}
	return r.global, nil
}
func (r *TenantKeyResolver) ForSlug(ctx context.Context, slug string) (Signer, error) {
	org, err := r.orgs.GetBySlug(ctx, slug)
	if err != nil {
		return nil, fmt.Errorf("signing tenant unavailable")
	}
	return r.ForOrg(ctx, org.ID)
}

// SignJWT uses a single key/kid snapshot, including during global rotation.
func SignJWT(tok jwt.Token, signer Signer, alg jwa.SignatureAlgorithm) (string, error) {
	if signer == nil {
		return "", fmt.Errorf("signer unavailable")
	}
	return signTokenWithAlg(tok, signer, alg)
}

// SigningSnapshot pins the selected key and kid for protocols that construct
// their own JOSE envelopes. It retains the selected verification JWKS.
func SigningSnapshot(signer Signer) Signer {
	key, kid := activeSigningKey(signer)
	return &signingSnapshot{Signer: signer, key: key, kid: kid}
}

type signingSnapshot struct {
	Signer
	key crypto.Signer
	kid string
}

func (s *signingSnapshot) CryptoSigner() crypto.Signer { return s.key }
func (s *signingSnapshot) PublicKey() *rsa.PublicKey {
	key, _ := s.key.Public().(*rsa.PublicKey)
	return key
}
func (s *signingSnapshot) PrivateKey() *rsa.PrivateKey { key, _ := s.key.(*rsa.PrivateKey); return key }
func (s *signingSnapshot) KID() string                 { return s.kid }

func (r *TenantKeyResolver) Organization(ctx context.Context, id uuid.UUID) (*models.Organization, error) {
	org, err := r.orgs.GetByID(ctx, id)
	if err != nil || !org.IsActive {
		return nil, fmt.Errorf("signing tenant unavailable")
	}
	return org, nil
}

// VerificationPublicKeys returns only the selected scope's accepted signature
// keys, including grace keys. It never takes key material from token headers.
func VerificationPublicKeys(signer Signer) ([]crypto.PublicKey, error) {
	data := signer.JWKS()
	if provider, ok := signer.(interface{ VerificationJWKS() []byte }); ok {
		data = provider.VerificationJWKS()
	}
	set, err := jwk.Parse(data)
	if err != nil {
		return nil, err
	}
	var keys []crypto.PublicKey
	for i := 0; i < set.Len(); i++ {
		key, ok := set.Key(i)
		if !ok || key.KeyUsage() == "enc" {
			continue
		}
		var raw any
		if err := key.Raw(&raw); err != nil {
			return nil, err
		}
		keys = append(keys, raw)
	}
	return keys, nil
}

// AuditJWKS retains historical verification keys for audit checkpoints only.
// Expired keys are never reintroduced into OAuth or Agent-token validation.
func (r *TenantKeyResolver) AuditJWKS(ctx context.Context, org uuid.UUID) ([]byte, error) {
	current, err := r.ForOrg(ctx, org)
	if err != nil {
		return nil, err
	}
	if r.tenants == nil {
		return current.JWKS(), nil
	}
	rows, err := r.tenants.repo.GetAuditKeysForOrg(ctx, org)
	if err != nil {
		return nil, err
	}
	var keys []rsaKeyEntry
	decoder := &OrgDBSigner{enc: r.tenants.enc}
	for _, row := range rows {
		key, err := decoder.decryptKey(row.KeyEnc)
		if err != nil {
			return nil, err
		}
		keys = append(keys, rsaKeyEntry{pub: &key.PublicKey, kid: row.KID})
	}
	if len(keys) == 0 {
		return current.JWKS(), nil
	}
	return marshalJWKS(keys), nil
}

func (s *signingSnapshot) VerificationJWKS() []byte {
	if provider, ok := s.Signer.(interface{ VerificationJWKS() []byte }); ok {
		return provider.VerificationJWKS()
	}
	return s.JWKS()
}
