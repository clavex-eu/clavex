package federation

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"math/big"
	"time"

	clavexcrypto "github.com/clavex-eu/clavex/internal/crypto"
	"github.com/clavex-eu/clavex/internal/oidc"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/google/uuid"
)

var ErrCredential = errors.New("invalid federation credential material or purpose")

func CredentialEncryptor(kek string) (*clavexcrypto.Encryptor, error) {
	raw, err := oidc.DecodeKEK(kek)
	if err != nil {
		return nil, errors.New("installation key encryption is unavailable")
	}
	defer clear(raw[:])
	return clavexcrypto.NewEncryptorFromKey(raw), nil
}

func GenerateCredential(enc *clavexcrypto.Encryptor, org *uuid.UUID, purpose repository.FederationKeyPurpose) (repository.FederationCredential, error) {
	if !purpose.Valid() || (purpose == repository.BundIDLegacyPair || purpose == repository.SPIDPlatformCredential) {
		return repository.FederationCredential{}, ErrCredential
	}
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		return repository.FederationCredential{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return repository.FederationCredential{}, err
	}
	now := time.Now()
	template := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "Clavex Federation Credential"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.AddDate(1, 0, 0), KeyUsage: credentialUsage(purpose), BasicConstraintsValid: true}
	raw, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return repository.FederationCredential{}, err
	}
	return SealCredential(enc, org, purpose, "generated", key, raw)
}

func credentialUsage(purpose repository.FederationKeyPurpose) x509.KeyUsage {
	if purpose == repository.SAMLDecryption {
		return x509.KeyUsageKeyEncipherment
	}
	return x509.KeyUsageDigitalSignature
}

func validateCredential(key *rsa.PrivateKey, raw []byte, purpose repository.FederationKeyPurpose) (*x509.Certificate, error) {
	if !purpose.Valid() || key == nil || key.N == nil || key.N.BitLen() < 2048 || key.N.BitLen() > 4096 || key.Validate() != nil {
		return nil, ErrCredential
	}
	cert, err := x509.ParseCertificate(raw)
	if err != nil || cert.IsCA || !key.PublicKey.Equal(cert.PublicKey) ||
		cert.KeyUsage != 0 && cert.KeyUsage&credentialUsage(purpose) == 0 {
		return nil, ErrCredential
	}
	return cert, nil
}

func SealCredential(enc *clavexcrypto.Encryptor, org *uuid.UUID, purpose repository.FederationKeyPurpose, source string, key *rsa.PrivateKey, raw []byte) (repository.FederationCredential, error) {
	cert, err := validateCredential(key, raw, purpose)
	now := time.Now()
	if err != nil || now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
		return repository.FederationCredential{}, ErrCredential
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return repository.FederationCredential{}, ErrCredential
	}
	defer clear(der)
	ciphertext, err := enc.EncryptBytes(der)
	if err != nil {
		return repository.FederationCredential{}, err
	}
	fingerprint := sha256.Sum256(cert.Raw)
	spki := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return repository.FederationCredential{ID: uuid.New(), OrgID: org, Purpose: purpose, Source: source, State: "ready",
		Certificate: cert.Raw, Fingerprint: hex.EncodeToString(fingerprint[:]), NotBefore: cert.NotBefore, NotAfter: cert.NotAfter,
		PublicKeyDigest: spki[:], EncryptedKey: ciphertext}, nil
}

func OpenCredential(enc *clavexcrypto.Encryptor, c repository.FederationCredential) (*rsa.PrivateKey, *x509.Certificate, error) {
	der, err := enc.DecryptBytes(c.EncryptedKey)
	if err != nil {
		return nil, nil, ErrCredential
	}
	defer clear(der)
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, nil, ErrCredential
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, nil, ErrCredential
	}
	cert, err := validateCredential(key, c.Certificate, c.Purpose)
	return key, cert, err
}
