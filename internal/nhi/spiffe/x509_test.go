package spiffe

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func testX509Key(t testing.TB) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return key
}
func testX509Cert(t testing.TB, template, parent *x509.Certificate, key, signer *ecdsa.PrivateKey) *x509.Certificate {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, signer)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert
}
func testX509Bundle(t testing.TB, certs ...*x509.Certificate) json.RawMessage {
	t.Helper()
	keys := []any{}
	for _, cert := range certs {
		keys = append(keys, map[string]any{"use": "x509-svid", "kty": "EC", "x5c": []string{base64.StdEncoding.EncodeToString(cert.Raw)}})
	}
	b, err := json.Marshal(map[string]any{"keys": keys})
	require.NoError(t, err)
	return b
}
func testX509Templates() (*x509.Certificate, *x509.Certificate) {
	now := time.Now().Truncate(time.Second)
	id, _ := url.Parse("spiffe://test.invalid/service/test")
	root := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "isolated test CA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "non-authoritative label"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Minute), BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}, URIs: []*url.URL{id}}
	return root, leaf
}

func TestX509ProfileSecurityAndRotation(t *testing.T) {
	rootT, leafT := testX509Templates()
	rootKey := testX509Key(t)
	leafKey := testX509Key(t)
	root := testX509Cert(t, rootT, rootT, rootKey, rootKey)
	a := Authority{ID: "isolated", Domain: "test.invalid", Bundle: testX509Bundle(t, root)}
	id := leafT.URIs[0].String()
	now := time.Now()
	state := func(leaf *x509.Certificate) *tls.ConnectionState {
		return &tls.ConnectionState{Version: tls.VersionTLS13, HandshakeComplete: true, PeerCertificates: []*x509.Certificate{leaf}}
	}
	valid := testX509Cert(t, leafT, root, leafKey, rootKey)
	e, err := VerifyX509(state(valid), a, id, now)
	require.NoError(t, err)
	require.True(t, e.Verified())
	require.Contains(t, e.KeyReference(), "sha256:")
	for _, tc := range []struct {
		name   string
		mutate func(*x509.Certificate)
	}{
		{"expired", func(c *x509.Certificate) { c.NotAfter = now.Add(-time.Second) }},
		{"not yet valid", func(c *x509.Certificate) { c.NotBefore = now.Add(time.Second) }},
		{"ordinary client cert", func(c *x509.Certificate) { c.URIs = nil }},
		{"wrong ID", func(c *x509.Certificate) { c.URIs[0], _ = url.Parse("spiffe://test.invalid/service/other") }},
		{"two URI SANs", func(c *x509.Certificate) { c.URIs = append(c.URIs, c.URIs[0]) }},
		{"wrong domain", func(c *x509.Certificate) { c.URIs[0], _ = url.Parse("spiffe://other.invalid/service/test") }},
		{"root path", func(c *x509.Certificate) { c.URIs[0], _ = url.Parse("spiffe://test.invalid") }},
		{"CA as workload", func(c *x509.Certificate) { c.IsCA = true; c.KeyUsage |= x509.KeyUsageCertSign }},
		{"CRL signer as workload", func(c *x509.Certificate) { c.KeyUsage |= x509.KeyUsageCRLSign }},
		{"missing signature usage", func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageKeyEncipherment }},
		{"missing constraints", func(c *x509.Certificate) { c.BasicConstraintsValid = false }},
		{"missing server EKU", func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth} }},
		{"noncritical key usage", func(c *x509.Certificate) {
			c.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 15}, Critical: false, Value: []byte{3, 2, 7, 128}}}
		}},
		{"empty subject noncritical SAN", func(c *x509.Certificate) {
			c.Subject = pkix.Name{}
			san, err := asn1.Marshal([]asn1.RawValue{{Class: 2, Tag: 6, Bytes: []byte(id)}})
			require.NoError(t, err)
			c.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Value: san}}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, template := testX509Templates()
			tc.mutate(template)
			cert := testX509Cert(t, template, root, leafKey, rootKey)
			e, err := VerifyX509(state(cert), a, id, now)
			require.Error(t, err)
			require.Nil(t, e)
		})
	}
	for _, s := range []*tls.ConnectionState{nil, {}, {HandshakeComplete: true, Version: tls.VersionTLS13}, {PeerCertificates: []*x509.Certificate{valid}, Version: tls.VersionTLS13}, {HandshakeComplete: true, Version: tls.VersionTLS11, PeerCertificates: []*x509.Certificate{valid}}} {
		_, err := VerifyX509(s, a, id, now)
		require.Error(t, err)
	}
	// Trust source rotation and domain isolation, with independent signing keys.
	nextKey := testX509Key(t)
	nextRoot := testX509Cert(t, rootT, rootT, nextKey, nextKey)
	nextLeaf := testX509Cert(t, leafT, nextRoot, leafKey, nextKey)
	a.Bundle = testX509Bundle(t, root, nextRoot)
	for _, cert := range []*x509.Certificate{valid, nextLeaf} {
		_, err = VerifyX509(state(cert), a, id, now)
		require.NoError(t, err)
	}
	a.Bundle = testX509Bundle(t, nextRoot)
	_, err = VerifyX509(state(valid), a, id, now)
	require.Error(t, err)
	_, err = VerifyX509(state(nextLeaf), a, id, now)
	require.NoError(t, err)
	a.Domain = "other.invalid"
	_, err = VerifyX509(state(nextLeaf), a, id, now)
	require.Error(t, err)
	a.Domain = "test.invalid"
	a.Bundle = testX509Bundle(t)
	_, err = VerifyX509(state(nextLeaf), a, id, now)
	require.Error(t, err)
	// An intermediate is supplied by the peer, but only the configured root
	// anchors trust. Removing that root denies the same previously valid chain.
	interT, _ := testX509Templates()
	interT.SerialNumber = big.NewInt(3)
	interKey := testX509Key(t)
	inter := testX509Cert(t, interT, root, interKey, rootKey)
	chained := testX509Cert(t, leafT, inter, leafKey, interKey)
	s := state(chained)
	s.PeerCertificates = append(s.PeerCertificates, inter)
	a.Bundle = testX509Bundle(t, root)
	_, err = VerifyX509(s, a, id, now)
	require.NoError(t, err)
	s.PeerCertificates = s.PeerCertificates[:1]
	_, err = VerifyX509(s, a, id, now)
	require.Error(t, err)
	// System trust and generic VerifiedChains are not consulted.
	s.VerifiedChains = [][]*x509.Certificate{{chained, inter, root}}
	a.Bundle = testX509Bundle(t, nextRoot)
	_, err = VerifyX509(s, a, id, now)
	require.Error(t, err)
}

func BenchmarkVerifyX509(b *testing.B) {
	r, l := testX509Templates()
	rk := testX509Key(b)
	lk := testX509Key(b)
	root := testX509Cert(b, r, r, rk, rk)
	leaf := testX509Cert(b, l, root, lk, rk)
	a := Authority{ID: "bench", Domain: "test.invalid", Bundle: testX509Bundle(b, root)}
	state := &tls.ConnectionState{Version: tls.VersionTLS13, HandshakeComplete: true, PeerCertificates: []*x509.Certificate{leaf}}
	now := time.Now()
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if _, err := VerifyX509(state, a, l.URIs[0].String(), now); err != nil {
			b.Fatal(err)
		}
	}
}

// A child process gives crypto/x509 a clean system-root cache. No host CA
// configuration is edited; only this child sees the temporary SSL_CERT_FILE.
func TestX509SystemRootOnlyDenied(t *testing.T) {
	if os.Getenv("CLAVEX_TEST_X509_SYSTEM_ROOT") == "isolated-only" {
		der, err := os.ReadFile(os.Getenv("CLAVEX_TEST_X509_LEAF"))
		require.NoError(t, err)
		leaf, err := x509.ParseCertificate(der)
		require.NoError(t, err)
		_, err = leaf.Verify(x509.VerifyOptions{KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
		require.NoError(t, err)
		rootT, _ := testX509Templates()
		key := testX509Key(t)
		other := testX509Cert(t, rootT, rootT, key, key)
		state := &tls.ConnectionState{HandshakeComplete: true, Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{leaf}}
		_, err = VerifyX509(state, Authority{ID: "configured-domain", Domain: "test.invalid", Bundle: testX509Bundle(t, other)}, leaf.URIs[0].String(), time.Now())
		require.Error(t, err)
		return
	}
	r, l := testX509Templates()
	rk := testX509Key(t)
	lk := testX509Key(t)
	root := testX509Cert(t, r, r, rk, rk)
	leaf := testX509Cert(t, l, root, lk, rk)
	dir := t.TempDir()
	rootFile := filepath.Join(dir, "root.pem")
	leafFile := filepath.Join(dir, "leaf.der")
	require.NoError(t, os.WriteFile(rootFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw}), 0600))
	require.NoError(t, os.WriteFile(leafFile, leaf.Raw, 0600))
	cmd := exec.Command(os.Args[0], "-test.run=^TestX509SystemRootOnlyDenied$")
	cmd.Env = append(os.Environ(), "CLAVEX_TEST_X509_SYSTEM_ROOT=isolated-only", "CLAVEX_TEST_X509_LEAF="+leafFile, "SSL_CERT_FILE="+rootFile, "SSL_CERT_DIR="+dir)
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, string(out))
}

func TestX509BundlePurposeAndShape(t *testing.T) {
	r, _ := testX509Templates()
	key := testX509Key(t)
	root := testX509Cert(t, r, r, key, key)
	a := Authority{ID: "test", Domain: "test.invalid", Bundle: testX509Bundle(t, root)}
	for _, raw := range []string{`{"keys":[]}`, `{"keys":[{"use":"jwt-svid","kty":"EC"}]}`, `{"keys":[{"use":"x509-svid","kty":"EC"}]}`, `{"keys":[{"use":"x509-svid","kty":"EC","x5c":["invalid"]}]}`} {
		a.Bundle = json.RawMessage(raw)
		_, err := X509Roots(a)
		require.Error(t, err)
	}
	// Consumer rule: extra x5c values are ignored; they never add more roots.
	raw, err := json.Marshal(map[string]any{"keys": []any{map[string]any{"use": "x509-svid", "kty": "EC", "x5c": []string{base64.StdEncoding.EncodeToString(root.Raw), "ignored invalid data"}}}})
	require.NoError(t, err)
	a.Bundle = raw
	_, err = X509Roots(a)
	require.NoError(t, err)
}

func TestX509IntermediateAnchorOverlapAndRetirement(t *testing.T) {
	r, l := testX509Templates()
	rk := testX509Key(t)
	root := testX509Cert(t, r, r, rk, rk)
	ik1, ik2, lk := testX509Key(t), testX509Key(t), testX509Key(t)
	old := testX509Cert(t, r, root, ik1, rk)
	next := testX509Cert(t, r, root, ik2, rk)
	leafOld := testX509Cert(t, l, old, lk, ik1)
	leafNext := testX509Cert(t, l, next, lk, ik2)
	a := Authority{ID: "intermediate-anchors", Domain: "test.invalid", Bundle: testX509Bundle(t, old, next)}
	state := func(leaf, inter *x509.Certificate) *tls.ConnectionState {
		return &tls.ConnectionState{Version: tls.VersionTLS13, HandshakeComplete: true, PeerCertificates: []*x509.Certificate{leaf, inter, root}}
	}
	for _, s := range []*tls.ConnectionState{state(leafOld, old), state(leafNext, next)} {
		_, err := VerifyX509(s, a, l.URIs[0].String(), time.Now())
		require.NoError(t, err)
	}
	a.Bundle = testX509Bundle(t, next)
	_, err := VerifyX509(state(leafOld, old), a, l.URIs[0].String(), time.Now())
	require.Error(t, err)
	_, err = VerifyX509(state(leafNext, next), a, l.URIs[0].String(), time.Now())
	require.NoError(t, err)
	// Keeping a shared ancestor explicitly trusted also keeps valid descendant
	// paths trusted. Retiring a listed intermediate alone is not CRL/OCSP.
	a.Bundle = testX509Bundle(t, next, root)
	_, err = VerifyX509(state(leafOld, old), a, l.URIs[0].String(), time.Now())
	require.NoError(t, err)
}
