// Package oidc provides experimental passive RFC 9964 ML-DSA-65 public keys.
// Keys use Go crypto/mldsa, encrypted seed custody and no ML-DSA token issuance.
package oidc

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sync"

	"crypto/mldsa"
	clavexcrypto "github.com/clavex-eu/clavex/internal/crypto"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	// PQCAlgorithmMLDSA65 is the NIST FIPS 204 algorithm identifier stored in DB.
	PQCAlgorithmMLDSA65 = "ml-dsa-65"

	// PQCJWAAlgorithm is the RFC 9964 JOSE algorithm identifier.
	PQCJWAAlgorithm = "ML-DSA-65"

	// PQCKeyType is the RFC 9964 algorithm key pair type.
	PQCKeyType = "AKP"
)

// PQCSigner holds an ML-DSA-65 key pair and exposes the public key as a JWK
// for inclusion in the JWKS endpoint.  It is safe for concurrent use.
//
// The private key is stored in PostgreSQL encrypted with AES-256-GCM using the
// same Key Encryption Key (KEK) as the classical DBSigner.
type PQCSigner struct {
	mu   sync.RWMutex
	pool *pgxpool.Pool
	enc  *clavexcrypto.Encryptor
	repo *repository.SigningKeyRepository

	priv   *mldsa.PrivateKey
	pub    *mldsa.PublicKey
	kid    string
	jwkObj []byte // pre-serialised single PQC JWK object (not a JWKS set)
}

// NewPQCSigner creates a PQCSigner backed by pool, using kek (32 raw bytes) to
// encrypt/decrypt the ML-DSA-65 private key stored in the database.
//
// If no active PQC key is found, a fresh ML-DSA-65 key pair is generated and
// persisted so the server can start without manual key provisioning.
func NewPQCSigner(ctx context.Context, pool *pgxpool.Pool, kek [32]byte) (*PQCSigner, error) {
	if err := PreparePQCUpgrade(ctx, pool, base64.RawURLEncoding.EncodeToString(kek[:])); err != nil {
		return nil, err
	}
	s := &PQCSigner{
		pool: pool,
		enc:  clavexcrypto.NewEncryptorFromKey(kek),
		repo: repository.NewSigningKeyRepository(pool),
	}
	// Complete only remembered active legacy scopes, without changing ordinary
	// missing-org inheritance/provisioning policy. Each scope is claimed atomically.
	scopes, err := s.repo.PendingPQCResetScopes(ctx)
	if err != nil {
		return nil, err
	}
	for _, scope := range scopes {
		pub, _, kid, encrypted, err := s.generateAndEncrypt()
		if err != nil {
			return nil, err
		}
		replacement := repository.OrgKeyReplacement{KID: kid, Algorithm: PQCJWAAlgorithm, PQCAlgorithm: PQCAlgorithmMLDSA65, KeyEnc: encrypted, PQCPublicKey: pub.Bytes(), ProvisionOnly: true, CompleteLegacyReset: true}
		if scope == nil {
			_, err = s.repo.ReplaceInstallationKey(ctx, replacement)
		} else {
			_, err = s.repo.ReplaceForOrg(ctx, *scope, replacement)
		}
		if err != nil {
			return nil, err
		}
	}
	if err := s.load(ctx); err != nil {
		return nil, err
	}
	return s, nil
}

// KID returns the key identifier for the active PQC key.
func (s *PQCSigner) KID() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.kid
}

// JWKObject returns a pre-serialisd JSON object representing the PQC public key
// in JWK format.  This is a single object (not a JWKS set); callers merge it into
// an existing JWKS document via MergeJWKS.
//
// Format (RFC 9964):
//
//	{"kty":"AKP","alg":"ML-DSA-65","kid":"…","use":"sig","pub":"<base64url>"}
func (s *PQCSigner) JWKObject() []byte {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.jwkObj
}

// Sign signs msg with ML-DSA-65 and returns the raw signature bytes.
// ctx is currently unused.
func (s *PQCSigner) Sign(_ context.Context, msg []byte) ([]byte, error) {
	s.mu.RLock()
	priv := s.priv
	s.mu.RUnlock()
	if priv == nil {
		return nil, errors.New("pqc signer: no private key loaded")
	}
	// ML-DSA-65 is an append-style (not message-recovery) signature scheme: the
	// signature is returned separately from msg. ctx=nil (empty context string);
	// randomised=true selects hedged signing per FIPS 204 §3.4 for side-channel
	// margin over the deterministic mode.
	return priv.Sign(nil, msg, &mldsa.Options{})
}

// Verify verifies a raw ML-DSA-65 signature against msg using the active public key.
func (s *PQCSigner) Verify(msg, sig []byte) bool {
	s.mu.RLock()
	pub := s.pub
	s.mu.RUnlock()
	return pub != nil && mldsa.Verify(pub, msg, sig, &mldsa.Options{}) == nil
}

// PublicKeyBytes returns the raw bytes of the active ML-DSA-65 public key.
func (s *PQCSigner) PublicKeyBytes() []byte {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.pub.Bytes()
}

// ── internal ──────────────────────────────────────────────────────────────────

func (s *PQCSigner) load(ctx context.Context) error {
	row, err := s.repo.GetActivePQC(ctx)
	if errors.Is(err, pgx.ErrNoRows) {
		return s.bootstrap(ctx)
	}
	if err != nil {
		return fmt.Errorf("pqc signer: load active key: %w", err)
	}

	priv, pub, err := decryptPQCRow(s.enc, row)
	if err != nil {
		return fmt.Errorf("pqc signer: decrypt active key (kid=%s): %w", row.KID, err)
	}

	s.mu.Lock()
	s.priv = priv
	s.pub = pub
	s.kid = row.KID
	s.jwkObj = buildPQCJWKObject(pub, row.KID)
	s.mu.Unlock()
	return nil
}

func (s *PQCSigner) bootstrap(ctx context.Context) error {
	pub, _, kid, keyEnc, err := s.generateAndEncrypt()
	if err != nil {
		return err
	}
	if _, err = s.repo.ReplaceInstallationKey(ctx, repository.OrgKeyReplacement{KID: kid, Algorithm: PQCJWAAlgorithm, PQCAlgorithm: PQCAlgorithmMLDSA65, KeyEnc: keyEnc, PQCPublicKey: pub.Bytes(), ProvisionOnly: true}); err != nil {
		return err
	}
	return s.load(ctx)
}

// Rotate retires the current active ML-DSA-65 key and promotes a freshly
// generated one. The retired row persists in the DB until its grace period
// elapses (RetireActivePQC sets expires_at). Note: in this passive release
// JWKObject only publishes the single active key, so a multi-key grace-period
// JWKS would require building the JWK set from all non-expired DB rows — wire
// that alongside dual-signing. Safe for concurrent use.
func (s *PQCSigner) Rotate(ctx context.Context) error {
	pub, priv, kid, keyEnc, err := s.generateAndEncrypt()
	if err != nil {
		return fmt.Errorf("pqc signer: rotate generate key: %w", err)
	}

	if _, err := s.repo.ReplaceInstallationKey(ctx, repository.OrgKeyReplacement{KID: kid, Algorithm: PQCJWAAlgorithm, PQCAlgorithm: PQCAlgorithmMLDSA65, KeyEnc: keyEnc, PQCPublicKey: pub.Bytes()}); err != nil {
		return fmt.Errorf("pqc signer: rotate insert new key: %w", err)
	}

	s.mu.Lock()
	s.priv = priv
	s.pub = pub
	s.kid = kid
	s.jwkObj = buildPQCJWKObject(pub, kid)
	s.mu.Unlock()
	return nil
}

func (s *PQCSigner) generateAndEncrypt() (*mldsa.PublicKey, *mldsa.PrivateKey, string, []byte, error) {
	priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, nil, "", nil, fmt.Errorf("generate ML-DSA-65 key: %w", err)
	}

	pub := priv.PublicKey()
	kid := computePQCKID(pub)
	privBytes := priv.Bytes()
	defer clear(privBytes)

	keyEnc, err := s.enc.EncryptBytes(privBytes)
	if err != nil {
		return nil, nil, "", nil, fmt.Errorf("encrypt PQC key: %w", err)
	}

	return pub, priv, kid, keyEnc, nil
}

func (s *PQCSigner) decryptKey(keyEnc []byte) (*mldsa.PrivateKey, *mldsa.PublicKey, error) {
	raw, err := s.enc.DecryptBytes(keyEnc)
	if err != nil {
		return nil, nil, fmt.Errorf("decrypt: %w", err)
	}

	defer clear(raw)
	priv, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), raw)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid native ML-DSA-65 seed: %w", err)
	}
	return priv, priv.PublicKey(), nil
}

// ── helpers ───────────────────────────────────────────────────────────────────

// computePQCKID derives a stable key ID from the raw public key bytes.
// RFC 9964 / RFC 7638 canonical AKP thumbprint (SHA-256).
func computePQCKID(pub *mldsa.PublicKey) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf(`{"alg":"ML-DSA-65","kty":"AKP","pub":%q}`, base64.RawURLEncoding.EncodeToString(pub.Bytes()))))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// buildPQCJWKObject serializses a ML-DSA-65 public key as a single JWK JSON object.
// Only the RFC 9964 public parameters are published; private seeds never leave custody.
func buildPQCJWKObject(pub *mldsa.PublicKey, kid string) []byte {
	pubB64 := base64.RawURLEncoding.EncodeToString(pub.Bytes())
	return []byte(fmt.Sprintf(
		`{"kty":%q,"alg":%q,"kid":%q,"use":"sig","pub":%q}`,
		PQCKeyType, PQCJWAAlgorithm, kid, pubB64,
	))
}

// MergeJWKS appends a PQC JWK object into an existing JWKS JSON document.
//
//	classical: {"keys":[…existing keys…]}
//	pqcKey:    {"kty":"AKP",…} — a single JWK object
//	result:    {"keys":[…existing keys…,{"kty":"AKP",…}]}
//
// Returns classical unchanged if it is nil or malformed.
func MergeJWKS(classical, pqcKey []byte) []byte {
	if len(classical) == 0 || len(pqcKey) == 0 {
		return classical
	}

	// Validate pqcKey is a JSON object.
	var probe json.RawMessage
	if err := json.Unmarshal(pqcKey, &probe); err != nil {
		return classical
	}

	// classical ends with ]} — insert pqcKey before the closing bracket.
	suffix := []byte("]}")
	if len(classical) < len(suffix) {
		return classical
	}
	base := classical[:len(classical)-len(suffix)]

	// If there are already keys, add a comma separator.
	sep := byte(',')
	if len(base) > 0 && base[len(base)-1] == '[' {
		sep = 0 // empty keys array — no comma
	}

	result := make([]byte, 0, len(classical)+len(pqcKey)+2)
	result = append(result, base...)
	if sep != 0 {
		result = append(result, sep)
	}
	result = append(result, pqcKey...)
	result = append(result, suffix...)
	return result
}
