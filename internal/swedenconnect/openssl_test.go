package swedenconnect

import (
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func opensslWrap(t *testing.T, key *rsa.PublicKey, secret []byte) ([]byte, error) {
	t.Helper()
	path, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("OpenSSL required for independent mixed OAEP fixture")
	}
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return nil, err
	}
	file := filepath.Join(t.TempDir(), "sp-public.pem")
	if err := os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0600); err != nil {
		return nil, err
	}
	cmd := exec.Command(path, "pkeyutl", "-encrypt", "-pubin", "-inkey", file, "-pkeyopt", "rsa_padding_mode:oaep",
		"-pkeyopt", "rsa_oaep_md:sha256", "-pkeyopt", "rsa_mgf1_md:sha1")
	cmd.Stdin = bytes.NewReader(secret)
	return cmd.Output()
}

func xmlsecVerify(t *testing.T, cert *x509.Certificate, raw []byte, element string) {
	t.Helper()
	path, err := exec.LookPath("xmlsec1")
	if err != nil {
		t.Skip("xmlsec1 required for independent XMLDSig verification")
	}
	dir := t.TempDir()
	certPath := filepath.Join(dir, "issuer.pem")
	xmlPath := filepath.Join(dir, "wire.xml")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(xmlPath, raw, 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(path, "--verify", "--pubkey-cert-pem", certPath, "--id-attr:ID", element,
		"--enabled-reference-uris", "same-doc", xmlPath)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("xmlsec1 rejected signed %s: %s", element, output)
	}
}

func validateMetadataSchema(t *testing.T, raw []byte) {
	t.Helper()
	schema := os.Getenv("SWEDENCONNECT_TEST_METADATA_XSD")
	tool, err := exec.LookPath("xmllint")
	if schema == "" || err != nil {
		t.Skip("xmllint and trusted local SAML metadata XSD required")
	}
	file := filepath.Join(t.TempDir(), "local-synthetic.xml")
	if err := os.WriteFile(file, raw, 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(tool, "--nonet", "--noout", "--schema", schema, file)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("local metadata schema validation: %s", output)
	}
}
