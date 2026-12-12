package oidc

// org_pqc_signer.go — per-organisation Post-Quantum (ML-DSA-65) signing keys.
//
// This is the PQC mirror of OrgDBSigner / OrgSignerCache (org_signer.go): the
// same fresh resolution and explicit-override behaviour, the same
// shared signing_keys table (pqc_algorithm IS NOT NULL, org_id scoping). Every
// organisation inherits the global PQC key unless an override is configured.
//
// Like the global PQCSigner it stays "passive": JWKObject publishes the org's
// single active PQC public key for discovery. It does not sign real tokens yet
// (profile negotiation is out of scope — see docs/PQC-ROADMAP.md). The
// per-org isolation is orthogonal to when signing becomes "real".

import (
	"context"
	"errors"
	"fmt"
	"github.com/clavex-eu/clavex/internal/distribution"
	"sync"
	"sync/atomic"

	"crypto/mldsa"
	clavexcrypto "github.com/clavex-eu/clavex/internal/crypto"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/rs/zerolog/log"
)

// PQCKeyProvider is the read surface shared by the global *PQCSigner and a
// per-org *OrgPQCSigner, so the cache can return either interchangeably.
type PQCKeyProvider interface {
	KID() string
	JWKObject() []byte
	Sign(ctx context.Context, msg []byte) ([]byte, error)
	Verify(msg, sig []byte) bool
	PublicKeyBytes() []byte
}

// ── OrgPQCSigner ──────────────────────────────────────────────────────────────

// OrgPQCSigner implements PQCKeyProvider for a single organisation's ML-DSA-65
// key stored in the signing_keys table (org_id IS NOT NULL, pqc_algorithm set).
type OrgPQCSigner struct {
	mu     sync.RWMutex
	repo   *repository.SigningKeyRepository
	enc    *clavexcrypto.Encryptor
	orgID  uuid.UUID
	priv   *mldsa.PrivateKey
	pub    *mldsa.PublicKey
	kid    string
	jwkObj []byte
}

func newOrgPQCSigner(ctx context.Context, repo *repository.SigningKeyRepository, enc *clavexcrypto.Encryptor, orgID uuid.UUID) (*OrgPQCSigner, error) {
	s := &OrgPQCSigner{repo: repo, enc: enc, orgID: orgID}
	if err := s.load(ctx); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *OrgPQCSigner) load(ctx context.Context) error {
	row, err := s.repo.GetActivePQCForOrg(ctx, s.orgID)
	if err != nil {
		return err // pgx.ErrNoRows if no org PQC key
	}

	priv, pub, err := decryptPQCRow(s.enc, row)
	if err != nil {
		return fmt.Errorf("org pqc signer (org=%s): decrypt key (kid=%s): %w", s.orgID, row.KID, err)
	}

	s.mu.Lock()
	s.priv = priv
	s.pub = pub
	s.kid = row.KID
	s.jwkObj = buildPQCJWKObject(pub, row.KID)
	s.mu.Unlock()
	return nil
}

func (s *OrgPQCSigner) KID() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.kid
}

func (s *OrgPQCSigner) JWKObject() []byte {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.jwkObj
}

func (s *OrgPQCSigner) Sign(_ context.Context, msg []byte) ([]byte, error) {
	s.mu.RLock()
	priv := s.priv
	s.mu.RUnlock()
	if priv == nil {
		return nil, errors.New("org pqc signer: no private key loaded")
	}
	return priv.Sign(nil, msg, &mldsa.Options{})
}

func (s *OrgPQCSigner) Verify(msg, sig []byte) bool {
	s.mu.RLock()
	pub := s.pub
	s.mu.RUnlock()
	return pub != nil && mldsa.Verify(pub, msg, sig, &mldsa.Options{}) == nil
}

func (s *OrgPQCSigner) PublicKeyBytes() []byte {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.pub.Bytes()
}

func (s *OrgPQCSigner) generateAndEncrypt() (*mldsa.PublicKey, *mldsa.PrivateKey, string, []byte, error) {
	return (&PQCSigner{enc: s.enc}).generateAndEncrypt()
}

// Ensure both PQC signers satisfy the shared interface at compile time.
var (
	_ PQCKeyProvider = (*OrgPQCSigner)(nil)
	_ PQCKeyProvider = (*PQCSigner)(nil)
)

// ── OrgPQCSignerCache ─────────────────────────────────────────────────────────

// OrgPQCSignerCache lazily loads and caches per-org OrgPQCSigners.
//
// An absent override inherits the global PQC signer; loading errors fail closed.
type OrgPQCSignerCache struct {
	autoProvision atomic.Bool
	global        *PQCSigner
	repo          *repository.SigningKeyRepository
	enc           *clavexcrypto.Encryptor
}

// NewOrgPQCSignerCache creates a cache backed by the given repository and
// encryptor. Overrides must be created explicitly.
func NewOrgPQCSignerCache(global *PQCSigner, repo *repository.SigningKeyRepository, enc *clavexcrypto.Encryptor) *OrgPQCSignerCache {
	c := &OrgPQCSignerCache{global: global, repo: repo, enc: enc}
	c.autoProvision.Store(distribution.AutoTenantKeys)
	return c
}

// NewOrgPQCSignerCacheFromKEK builds the cache from a raw KEK.
func NewOrgPQCSignerCacheFromKEK(pool *pgxpool.Pool, kek [32]byte, global *PQCSigner) *OrgPQCSignerCache {
	return NewOrgPQCSignerCache(
		global,
		repository.NewSigningKeyRepository(pool),
		clavexcrypto.NewEncryptorFromKey(kek),
	)
}

// DisableAutoProvision is retained for source compatibility; resolution never provisions keys.
func (c *OrgPQCSignerCache) DisableAutoProvision() *OrgPQCSignerCache {
	c.autoProvision.Store(false)
	return c
}

// For is retained for older internal callers. Request handlers use Resolve to
// propagate errors. A load error never selects the installation key.
func (c *OrgPQCSignerCache) For(ctx context.Context, orgID uuid.UUID) PQCKeyProvider {
	signer, err := c.Resolve(ctx, orgID)
	if err != nil {
		log.Error().Err(err).Msg("org PQC signer unavailable")
		return nil
	}
	return signer
}

// Resolve observes database rotations on every request and fails closed.
func (c *OrgPQCSignerCache) Resolve(ctx context.Context, orgID uuid.UUID) (PQCKeyProvider, error) {
	signer, err := newOrgPQCSigner(ctx, c.repo, c.enc, orgID)
	if err == nil {
		return signer, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	if c.autoProvision.Load() {
		tmp := &OrgPQCSigner{repo: c.repo, enc: c.enc, orgID: orgID}
		pub, _, kid, keyEnc, err := tmp.generateAndEncrypt()
		if err != nil {
			return nil, err
		}
		if _, err = c.repo.ReplaceForOrg(ctx, orgID, repository.OrgKeyReplacement{KID: kid, Algorithm: PQCJWAAlgorithm, PQCAlgorithm: PQCAlgorithmMLDSA65, KeyEnc: keyEnc, PQCPublicKey: pub.Bytes(), ProvisionOnly: true}); err != nil {
			return nil, err
		}
		return newOrgPQCSigner(ctx, c.repo, c.enc, orgID)
	}
	if c.global == nil {
		return nil, fmt.Errorf("global PQC key unavailable")
	}
	if c.global.repo != nil {
		if err := c.global.load(ctx); err != nil {
			return nil, err
		}
	}
	return c.global, nil
}

// GenerateForOrg mints a fresh ML-DSA-65 key for orgID, retiring any existing
// one atomically. Returns the new kid.
//
// Private-JWK import/export and PQC token issuance remain out of scope.
func (c *OrgPQCSignerCache) GenerateForOrg(ctx context.Context, orgID uuid.UUID) (string, error) {
	return c.generateForOrg(ctx, orgID, false)
}
func (c *OrgPQCSignerCache) generateForOrg(ctx context.Context, orgID uuid.UUID, requireExisting bool) (string, error) {
	tmp := &OrgPQCSigner{repo: c.repo, enc: c.enc, orgID: orgID}
	pub, _, kid, keyEnc, err := tmp.generateAndEncrypt()
	if err != nil {
		return "", err
	}

	if _, err = c.repo.ReplaceForOrg(ctx, orgID, repository.OrgKeyReplacement{KID: kid, Algorithm: PQCJWAAlgorithm, PQCAlgorithm: PQCAlgorithmMLDSA65, KeyEnc: keyEnc, PQCPublicKey: pub.Bytes(), RejectImported: true, RequireExisting: requireExisting}); err != nil {
		return "", err
	}

	return kid, nil
}

// RotateForOrg rotates an org's PQC key (generate + retire old). Used by the
// scheduled key-rotation worker.
func (c *OrgPQCSignerCache) RotateForOrg(ctx context.Context, orgID uuid.UUID) (string, error) {
	return c.generateForOrg(ctx, orgID, !c.autoProvision.Load())
}
