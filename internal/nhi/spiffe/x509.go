package spiffe

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"
)

// X509Evidence records verification of the actual TLS peer, not forwarded bytes.
// It confers no client, tenant, entity or operation authorization by itself.
type X509Evidence struct {
	identity, authority, digest string
	expiry                      time.Time
	verified                    bool
}

func (e *X509Evidence) Verified() bool       { return e != nil && e.verified }
func (e *X509Evidence) Identity() string     { return e.identity }
func (e *X509Evidence) Authority() string    { return e.authority }
func (e *X509Evidence) KeyReference() string { return e.authority + ":sha256:" + e.digest }
func (e *X509Evidence) Expiry() time.Time    { return e.expiry }

func criticalExtension(cert *x509.Certificate, oid asn1.ObjectIdentifier) bool {
	for _, ext := range cert.Extensions {
		if ext.Id.Equal(oid) {
			return ext.Critical
		}
	}
	return false
}

func supportedX509Key(cert *x509.Certificate) bool {
	switch key := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		return key.N.BitLen() >= 2048
	case *ecdsa.PublicKey:
		return key.Curve.Params().Name == "P-256" || key.Curve.Params().Name == "P-384" || key.Curve.Params().Name == "P-521"
	case ed25519.PublicKey:
		return len(key) == ed25519.PublicKeySize
	}
	return false
}

func signingCertificate(cert *x509.Certificate) bool {
	if !supportedX509Key(cert) || !cert.BasicConstraintsValid || !cert.IsCA || cert.KeyUsage&x509.KeyUsageCertSign == 0 || !criticalExtension(cert, asn1.ObjectIdentifier{2, 5, 29, 15}) || len(cert.URIs) > 1 {
		return false
	}
	if len(cert.URIs) == 1 {
		id := cert.URIs[0].String()
		domain, err := Domain(id)
		if err != nil || id != "spiffe://"+domain {
			return false
		}
	}
	return true
}

// X509Roots consumes only x509-svid elements. JWT keys never become CA anchors.
// Per X509-SVID 6.2 missing/empty x5c is ignored and only its first value is used.
func X509Roots(a Authority) (*x509.CertPool, error) {
	if strictJSON(a.Bundle) != nil {
		return nil, ErrUnavailable
	}
	var bundle struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if json.Unmarshal(a.Bundle, &bundle) != nil || bundle.Keys == nil || len(bundle.Keys) > 32 {
		return nil, ErrUnavailable
	}
	roots := x509.NewCertPool()
	count := 0
	for _, raw := range bundle.Keys {
		var key map[string]json.RawMessage
		if json.Unmarshal(raw, &key) != nil {
			return nil, ErrUnavailable
		}
		var use, kty string
		if json.Unmarshal(key["use"], &use) != nil || use != "x509-svid" {
			continue
		}
		if json.Unmarshal(key["kty"], &kty) != nil || (kty != "RSA" && kty != "EC" && kty != "OKP") {
			continue
		}
		if _, exists := key["kid"]; exists {
			return nil, ErrUnavailable
		}
		if _, exists := key["d"]; exists {
			return nil, ErrUnavailable
		}
		var chain []string
		if value, exists := key["x5c"]; !exists {
			continue
		} else if json.Unmarshal(value, &chain) != nil {
			return nil, ErrUnavailable
		}
		if len(chain) == 0 {
			continue
		}
		der, err := base64.StdEncoding.DecodeString(chain[0])
		if err != nil {
			return nil, ErrUnavailable
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil || !signingCertificate(cert) {
			return nil, ErrUnavailable
		}
		roots.AddCert(cert)
		count++
	}
	if count == 0 {
		return nil, ErrUnavailable
	}
	return roots, nil
}

// VerifyX509 revalidates current domain trust and certificate validity on every
// request, including resumed TLS sessions. Go's server handshake proves possession;
// VerifiedChains from a listener's generic CA pool is deliberately not authority.
func VerifyX509(state *tls.ConnectionState, a Authority, expectedID string, now time.Time) (*X509Evidence, error) {
	if state == nil || !state.HandshakeComplete || state.Version < tls.VersionTLS12 || len(state.PeerCertificates) == 0 || len(state.PeerCertificates) > 16 {
		return nil, ErrDenied
	}
	domain, err := Domain(expectedID)
	if err != nil || a.Domain != domain || a.ID == "" {
		return nil, ErrDenied
	}
	leaf := state.PeerCertificates[0]
	if leaf == nil || !supportedX509Key(leaf) || !leaf.BasicConstraintsValid || leaf.IsCA || len(leaf.URIs) != 1 || leaf.URIs[0].String() != expectedID || !strings.HasPrefix(expectedID, "spiffe://"+domain+"/") {
		return nil, ErrDenied
	}
	allowed := x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageKeyAgreement
	if leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 || leaf.KeyUsage & ^allowed != 0 || !criticalExtension(leaf, asn1.ObjectIdentifier{2, 5, 29, 15}) {
		return nil, ErrDenied
	}
	if len(leaf.Subject.Names) == 0 && !criticalExtension(leaf, asn1.ObjectIdentifier{2, 5, 29, 17}) {
		return nil, ErrDenied
	}
	if len(leaf.ExtKeyUsage) > 0 || len(leaf.UnknownExtKeyUsage) > 0 {
		client, server := false, false
		for _, use := range leaf.ExtKeyUsage {
			client = client || use == x509.ExtKeyUsageClientAuth
			server = server || use == x509.ExtKeyUsageServerAuth
		}
		if !client || !server {
			return nil, ErrDenied
		}
	}
	roots, err := X509Roots(a)
	if err != nil {
		return nil, err
	}
	intermediates := x509.NewCertPool()
	for _, cert := range state.PeerCertificates[1:] {
		if cert == nil {
			return nil, ErrDenied
		}
		intermediates.AddCert(cert)
	}
	chains, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	if err != nil {
		return nil, ErrDenied
	}
	valid := false
	for _, chain := range chains {
		ok := true
		for _, cert := range chain[1:] {
			ok = ok && signingCertificate(cert)
		}
		valid = valid || ok
	}
	if !valid {
		return nil, ErrDenied
	}
	digest := sha256.Sum256(leaf.Raw)
	return &X509Evidence{identity: expectedID, authority: a.ID, digest: hex.EncodeToString(digest[:]), expiry: leaf.NotAfter, verified: true}, nil
}
