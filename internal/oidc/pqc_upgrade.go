package oidc

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"fmt"

	clavexcrypto "github.com/clavex-eu/clavex/internal/crypto"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/jackc/pgx/v5/pgxpool"
)

const nativePQCFormat = "mldsa65-seed-v1"

// PreparePQCUpgrade authenticates and invalidates only historical experimental
// expanded keys. It never generates keys, including when PQC is disabled. A KEK
// is required only if there are legacy records to authenticate. Call after SQL
// migrations and before constructing any signer; old replicas must be drained.
func PreparePQCUpgrade(ctx context.Context, pool *pgxpool.Pool, kek string) error {
	return repository.NewSigningKeyRepository(pool).InvalidateLegacyPQC(ctx, func(row *repository.PQCSigningKeyRow) error {
		if row.PQCAlgorithm != PQCAlgorithmMLDSA65 || row.KeyUse != "sig" {
			return fmt.Errorf("unsupported PQC family/purpose")
		}
		switch row.KeyFormat {
		case "circl-invalidated-v0":
			if row.Algorithm != "CV-ML-DSA-65" || row.Status != "expired" {
				return fmt.Errorf("invalid PQC tombstone")
			}
			return nil
		case nativePQCFormat:
			if row.Algorithm != PQCJWAAlgorithm {
				return fmt.Errorf("native PQC algorithm mismatch")
			}
			// Authentication failures are never interpreted as an upgrade request.
			if kek != "" {
				key, err := DecodeKEK(kek)
				if err != nil {
					return err
				}
				_, _, err = decryptPQCRow(clavexcrypto.NewEncryptorFromKey(key), row)
				return err
			}
			return nil
		case "circl-expanded-v0":
			if row.Algorithm != "CV-ML-DSA-65" {
				return fmt.Errorf("legacy PQC algorithm mismatch")
			}
			key, err := DecodeKEK(kek)
			if err != nil {
				return fmt.Errorf("legacy PQC reset requires existing KEK: %w", err)
			}
			raw, err := clavexcrypto.NewEncryptorFromKey(key).DecryptBytes(row.KeyEnc)
			if err != nil {
				return fmt.Errorf("legacy PQC ciphertext authentication: %w", err)
			}
			defer clear(raw)
			if len(raw) != 4032 || (len(row.PQCPublicKey) != 0 && len(row.PQCPublicKey) != 1952) {
				return fmt.Errorf("invalid legacy PQC material length")
			}
			return nil
		default:
			return fmt.Errorf("unknown PQC key format")
		}
	})
}

func decryptPQCRow(enc *clavexcrypto.Encryptor, row *repository.PQCSigningKeyRow) (*mldsa.PrivateKey, *mldsa.PublicKey, error) {
	if row.PQCAlgorithm != PQCAlgorithmMLDSA65 || row.Algorithm != PQCJWAAlgorithm || row.KeyUse != "sig" || row.KeyFormat != nativePQCFormat {
		return nil, nil, fmt.Errorf("unsupported PQC key metadata")
	}
	s := &PQCSigner{enc: enc}
	priv, pub, err := s.decryptKey(row.KeyEnc)
	if err != nil {
		return nil, nil, err
	}
	if !bytes.Equal(row.PQCPublicKey, pub.Bytes()) {
		return nil, nil, fmt.Errorf("PQC cached public key mismatch")
	}
	if row.KID != computePQCKID(pub) {
		return nil, nil, fmt.Errorf("PQC thumbprint mismatch")
	}
	return priv, pub, nil
}
