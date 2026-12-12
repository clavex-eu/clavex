package wsfed

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"github.com/clavex-eu/clavex/internal/testsupport"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
	"github.com/russellhaering/goxmldsig/etreeutils"
	"github.com/stretchr/testify/require"
)

func fixtureKey(t *testing.T) *KeyStore {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Owned XML signature fixture"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return &KeyStore{PrivateKey: key, Certificate: cert}
}
func xmlsecFixture(t *testing.T, ks *KeyStore) (string, func(...string) bool) {
	t.Helper()
	base, container := os.Getenv("WSFED_XMLSEC_SHARED"), os.Getenv("WSFED_XMLSEC_CONTAINER")
	if base == "" || container == "" {
		t.Skip("owned independent xmlsec1 container and shared fixture directory required")
	}
	require.True(t, strings.HasPrefix(container, "clavex-closure-"))
	require.True(t, testsupport.ProtectedEvidenceDirectory(base))
	dir, err := os.MkdirTemp(base, "xmlsig-")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	require.NoError(t, os.WriteFile(filepath.Join(dir, "key.pem"), pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(ks.PrivateKey)}), 0600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "cert.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ks.Certificate.Raw}), 0600))
	inside := "/fixtures/" + filepath.Base(dir)
	run := func(args ...string) bool {
		cmd := exec.Command("docker", append([]string{"exec", container, "xmlsec1"}, args...)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			_ = os.WriteFile(filepath.Join(dir, "last-error.log"), out, 0600)
		}
		return err == nil
	}
	return dir, func(args ...string) bool {
		for i, a := range args {
			args[i] = strings.ReplaceAll(a, "@DIR@", inside)
		}
		return run(args...)
	}
}
func canonicalChecks(t *testing.T, raw string, cert *x509.Certificate) map[string]bool {
	t.Helper()
	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromString(raw))
	root := doc.Root()
	si := root.FindElement(".//SignedInfo")
	require.NotNil(t, si)
	sig := root.FindElement(".//Signature")
	require.NotNil(t, sig)
	ref := si.FindElement("Reference")
	require.NotNil(t, ref)
	canonicalizer := dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
	unsigned := root.Copy()
	unsigned.RemoveChild(unsigned.FindElement("Signature"))
	canonical, err := canonicalizer.Canonicalize(unsigned)
	require.NoError(t, err)
	hash := sha1.Sum(canonical)
	encoded := base64.StdEncoding.EncodeToString(hash[:])
	ns, err := etreeutils.NSBuildParentContext(si)
	require.NoError(t, err)
	detached, err := etreeutils.NSDetatch(ns, si)
	require.NoError(t, err)
	canonSI, err := canonicalizer.Canonicalize(detached)
	require.NoError(t, err)
	siHash := sha1.Sum(canonSI)
	signature, err := base64.StdEncoding.DecodeString(sig.FindElement("SignatureValue").Text())
	require.NoError(t, err)
	validator := dsig.NewDefaultValidationContext(&dsig.MemoryX509CertificateStore{Roots: []*x509.Certificate{cert}})
	validator.IdAttribute = "AssertionID"
	_, verified := validator.Validate(root)
	return map[string]bool{"reference_resolves_root": ref.SelectAttrValue("URI", "") == "#"+root.SelectAttrValue("AssertionID", ""), "reference_digest_valid": encoded == ref.FindElement("DigestValue").Text(), "canonical_signed_info_valid": rsa.VerifyPKCS1v15(cert.PublicKey.(*rsa.PublicKey), crypto.SHA1, siHash[:], signature) == nil, "go_xmlsig_valid": verified == nil}
}
func TestXMLDSigIndependentCalibrationAndIssuance(t *testing.T) {
	ks := fixtureKey(t)
	dir, xmlsec := xmlsecFixture(t, ks)
	template := `<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:1.0:assertion" AssertionID="_known" Issuer="urn:owned:fixture"><saml:Value>known-good &amp; independently signed</saml:Value><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2000/09/xmldsig#rsa-sha1"/><ds:Reference URI="#_known"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2000/09/xmldsig#sha1"/><ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/></ds:Signature></saml:Assertion>`
	require.NoError(t, os.WriteFile(filepath.Join(dir, "template.xml"), []byte(template), 0600))
	require.True(t, xmlsec("--sign", "--privkey-pem", "@DIR@/key.pem,@DIR@/cert.pem", "--id-attr:AssertionID", "Assertion", "--enabled-reference-uris", "same-doc", "--output", "@DIR@/known.xml", "@DIR@/template.xml"), "independent known-good generation must succeed before interpreting verifier rejection")
	require.True(t, xmlsec("--verify", "--pubkey-cert-pem", "@DIR@/cert.pem", "--id-attr:AssertionID", "Assertion", "--enabled-reference-uris", "same-doc", "@DIR@/known.xml"))
	known, err := os.ReadFile(filepath.Join(dir, "known.xml"))
	require.NoError(t, err)
	for stage, ok := range canonicalChecks(t, string(known), ks.Certificate) {
		require.True(t, ok, "known-good calibration failed: "+stage)
	}
	ar, err := IssueAssertion(ks, TokenParams{Issuer: "https://issuer.example.invalid/owned", Realm: "urn:owned:rp", UserEmail: "owned@example.invalid", UserID: "owned-user"})
	require.NoError(t, err)
	checks := canonicalChecks(t, ar.SignedXML, ks.Certificate)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "clavex.xml"), []byte(ar.SignedXML), 0600))
	checks["xmlsec_valid"] = xmlsec("--verify", "--pubkey-cert-pem", "@DIR@/cert.pem", "--id-attr:AssertionID", "Assertion", "--enabled-reference-uris", "same-doc", "@DIR@/clavex.xml")
	if file := os.Getenv("WSFED_XMLSIG_RESULT"); file != "" {
		data, _ := json.MarshalIndent(map[string]any{"calibration": "PASS", "stages": checks, "external_rp": "NOT_TESTED"}, "", "  ")
		require.NoError(t, os.WriteFile(file, data, 0600))
	}
	for stage, ok := range checks {
		require.True(t, ok, "Clavex canonical verification failed: "+stage)
	}
	// Independent implementation must reject claim tampering and a wrong pinned key.
	tampered := strings.Replace(ar.SignedXML, "owned@example.invalid", "changed@example.invalid", 1)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "tampered.xml"), []byte(tampered), 0600))
	require.False(t, xmlsec("--verify", "--pubkey-cert-pem", "@DIR@/cert.pem", "--id-attr:AssertionID", "Assertion", "--enabled-reference-uris", "same-doc", "@DIR@/tampered.xml"))
}

func TestXMLDSigSerializationRegressions(t *testing.T) {
	ks := fixtureKey(t)
	for _, value := range []string{"ordinary", `quoted\" & <markup> '`, "Àda 東京", "line\nfeed\ttab"} {
		t.Run(value, func(t *testing.T) {
			ar, err := IssueAssertion(ks, TokenParams{Issuer: "https://issuer.example.invalid/?a=1&b=2", Realm: "urn:owned:rp&resource", UserEmail: "owned@example.invalid", UserID: "owned", FirstName: value, ExtraAttributes: map[string]string{`custom&\"`: value}})
			require.NoError(t, err)
			for stage, ok := range canonicalChecks(t, ar.SignedXML, ks.Certificate) {
				require.True(t, ok, stage)
			}
			wrapped := etree.NewDocument()
			require.NoError(t, wrapped.ReadFromString(BuildRSTR(ar.SignedXML, "urn:owned:rp&resource")))
			el := wrapped.FindElement(".//Assertion")
			ns, err := etreeutils.NSBuildParentContext(el)
			require.NoError(t, err)
			detached, err := etreeutils.NSDetatch(ns, el)
			require.NoError(t, err)
			validator := dsig.NewDefaultValidationContext(&dsig.MemoryX509CertificateStore{Roots: []*x509.Certificate{ks.Certificate}})
			validator.IdAttribute = "AssertionID"
			_, err = validator.Validate(detached)
			require.NoError(t, err)
			require.Equal(t, value, el.FindElement(".//Attribute[@AttributeName='givenname']/AttributeValue").Text())
			tampered := detached.Copy()
			tampered.FindElement(".//Audience").SetText("urn:foreign")
			_, err = validator.Validate(tampered)
			require.Error(t, err)
			wrong := fixtureKey(t)
			v := dsig.NewDefaultValidationContext(&dsig.MemoryX509CertificateStore{Roots: []*x509.Certificate{wrong.Certificate}})
			v.IdAttribute = "AssertionID"
			_, err = v.Validate(detached)
			require.Error(t, err)
		})
	}
}
func TestXMLDSigRejectsAmbiguousSigningInput(t *testing.T) {
	ks := fixtureKey(t)
	for name, raw := range map[string]string{
		"duplicate": `<s:Assertion xmlns:s="urn:oasis:names:tc:SAML:1.0:assertion" AssertionID="_one"><s:Value ID="_one"/></s:Assertion>`,
		"nested":    `<s:Assertion xmlns:s="urn:oasis:names:tc:SAML:1.0:assertion" AssertionID="_one"><s:Assertion AssertionID="_other"/></s:Assertion>`,
		"signature": `<s:Assertion xmlns:s="urn:oasis:names:tc:SAML:1.0:assertion" AssertionID="_one"><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"/></s:Assertion>`,
		"doctype":   `<!DOCTYPE test [<!ENTITY bad "x">]><s:Assertion xmlns:s="urn:oasis:names:tc:SAML:1.0:assertion" AssertionID="_one"/>`,
		"foreign":   `<Assertion AssertionID="_one"/>`,
		"reference": `<s:Assertion xmlns:s="urn:oasis:names:tc:SAML:1.0:assertion" AssertionID="_other"/>`,
		"malformed": `<broken`,
	} {
		t.Run(name, func(t *testing.T) { out, err := signXML(raw, "_one", ks); require.Error(t, err); require.Empty(t, out) })
	}
	_, err := signXML("", "", nil)
	require.Error(t, err)
	wrong := fixtureKey(t)
	ks.Certificate = wrong.Certificate
	_, err = signXML("", "_one", ks)
	require.Error(t, err)
}
