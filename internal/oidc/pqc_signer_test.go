package oidc_test

import (
	"encoding/json"
	"testing"

	"crypto/mldsa"
	"github.com/clavex-eu/clavex/internal/oidc"
)

func generateTestKeyPair(t *testing.T) (*mldsa.PublicKey, *mldsa.PrivateKey) {
	t.Helper()
	priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	return priv.PublicKey(), priv
}

// TestPQCSigner_SignAndVerify verifies the ML-DSA-65 sign/verify cycle works correctly.
func TestPQCSigner_SignAndVerify(t *testing.T) {
	pub, priv := generateTestKeyPair(t)

	msg := []byte("test message for ML-DSA-65 signing — NIST FIPS 204")

	sig, err := priv.Sign(nil, msg, &mldsa.Options{})
	if err != nil {
		t.Fatalf("SignTo: %v", err)
	}

	if mldsa.Verify(pub, msg, sig, &mldsa.Options{}) != nil {
		t.Fatal("Verify: expected true, got false")
	}

	// Tampered signature must fail.
	sig[0] ^= 0xFF
	if (mldsa.Verify(pub, msg, sig, &mldsa.Options{}) == nil) {
		t.Fatal("Verify with tampered signature: expected false, got true")
	}
}

// TestPQCSigner_KeySerializeRoundtrip verifies private key bytes can be round-tripped.
func TestPQCSigner_KeySerializeRoundtrip(t *testing.T) {
	pub, priv := generateTestKeyPair(t)

	priv2, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), priv.Bytes())
	if err != nil {
		t.Fatalf("UnmarshalBinary: %v", err)
	}

	if !pub.Equal(priv2.Public()) {
		t.Fatal("round-tripped private key yields different public key")
	}

	msg := []byte("roundtrip test")
	sig, err := priv.Sign(nil, msg, &mldsa.Options{})
	if err != nil {
		t.Fatalf("SignTo: %v", err)
	}

	pub2, ok := priv2.Public().(*mldsa.PublicKey)
	if !ok {
		t.Fatal("priv2.Public() is not *mldsa.PublicKey")
	}
	if mldsa.Verify(pub2, msg, sig, &mldsa.Options{}) != nil {
		t.Fatal("Verify with round-tripped key: expected true")
	}
}

// TestPQCSigner_HybridJWKS verifies that MergeJWKS produces a valid JWKS
// containing both the classical RSA key and the PQC ML-DSA-65 key.
func TestPQCSigner_HybridJWKS(t *testing.T) {
	classicalJWKS := []byte(`{"keys":[{"kty":"RSA","use":"sig","kid":"rsakid","n":"abcdef","e":"AQAB"}]}`)
	pqcJWK := []byte(`{"kty":"AKP","alg":"ML-DSA-65","kid":"pqckid","use":"sig","pub":"xyz"}`)

	merged := oidc.MergeJWKS(classicalJWKS, pqcJWK)

	var result struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(merged, &result); err != nil {
		t.Fatalf("merged JWKS is not valid JSON: %v\nraw: %s", err, merged)
	}

	if len(result.Keys) != 2 {
		t.Fatalf("expected 2 keys in merged JWKS, got %d\nraw: %s", len(result.Keys), merged)
	}

	var first, second map[string]string
	if err := json.Unmarshal(result.Keys[0], &first); err != nil {
		t.Fatalf("parse first key: %v", err)
	}
	if err := json.Unmarshal(result.Keys[1], &second); err != nil {
		t.Fatalf("parse second key: %v", err)
	}

	if first["kty"] != "RSA" {
		t.Errorf("first key kty: got %q, want RSA", first["kty"])
	}
	if second["kty"] != "AKP" {
		t.Errorf("second key kty: got %q, want AKP", second["kty"])
	}
	if second["alg"] != "ML-DSA-65" {
		t.Errorf("second key alg: got %q, want ML-DSA-65", second["alg"])
	}
}

// TestMergeJWKS_EmptyClassical verifies nil classical returns nil.
func TestMergeJWKS_EmptyClassical(t *testing.T) {
	pqcJWK := []byte(`{"kty":"AKP","kid":"k1"}`)
	if result := oidc.MergeJWKS(nil, pqcJWK); result != nil {
		t.Errorf("expected nil for nil classical, got %s", result)
	}
}

// TestMergeJWKS_EmptyKeysArray verifies merging into an empty keys array works.
func TestMergeJWKS_EmptyKeysArray(t *testing.T) {
	classical := []byte(`{"keys":[]}`)
	pqcJWK := []byte(`{"kty":"AKP","kid":"k1","alg":"ML-DSA-65","use":"sig","pub":"xyz"}`)

	merged := oidc.MergeJWKS(classical, pqcJWK)

	var result struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(merged, &result); err != nil {
		t.Fatalf("merged JWKS is not valid JSON: %v\nraw: %s", err, merged)
	}
	if len(result.Keys) != 1 {
		t.Fatalf("expected 1 key, got %d\nraw: %s", len(result.Keys), merged)
	}
}

// TestPQCSigner_AlgorithmConstants verifies the exported constant values.
func TestPQCSigner_AlgorithmConstants(t *testing.T) {
	if oidc.PQCAlgorithmMLDSA65 != "ml-dsa-65" {
		t.Errorf("PQCAlgorithmMLDSA65 = %q, want ml-dsa-65", oidc.PQCAlgorithmMLDSA65)
	}
	if oidc.PQCJWAAlgorithm != "ML-DSA-65" {
		t.Errorf("PQCJWAAlgorithm = %q, want ML-DSA-65", oidc.PQCJWAAlgorithm)
	}
	if oidc.PQCKeyType != "AKP" {
		t.Errorf("PQCKeyType = %q, want AKP", oidc.PQCKeyType)
	}
}

func TestMergeJWKSPreservesPublishedKeys(t *testing.T) {
	source := []byte(`{"keys":[{"kid":"one"},{"kid":"two"}]}`)
	original := string(source)
	merged := oidc.MergeJWKS(source, []byte(`{"kid":"three","kty":"AKP"}`))
	if string(source) != original || string(merged) != `{"keys":[{"kid":"one"},{"kid":"two"},{"kid":"three","kty":"AKP"}]}` {
		t.Fatal("JWKS order or source changed")
	}
}
