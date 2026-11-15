package bundidsaml

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/beevik/etree"
	saml "github.com/crewjam/saml"
	dsig "github.com/russellhaering/goxmldsig"
	"github.com/stretchr/testify/require"
)

// These are freshly signed assertions from the configured test IdP. Rejecting
// an unsigned malformed document would not exercise post-signature validation.
func TestSignedSAMLAssertionSecurityBoundary(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	now := time.Now().UTC()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "isolated test IdP"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	sp := &ServiceProvider{cfg: &SPConfig{EntityID: "https://sp.invalid/metadata", ACSURL: "https://sp.invalid/acs"}}
	for _, name := range []string{"valid", "foreign NameID", "missing issuer", "missing subject", "missing conditions", "missing confirmation data", "missing bearer", "missing audience", "invalid signature"} {
		t.Run(name, func(t *testing.T) {
			assertion := &saml.Assertion{ID: "_assertion", Version: "2.0", IssueInstant: now, Issuer: saml.Issuer{Value: "https://idp.invalid"},
				Subject:    &saml.Subject{NameID: &saml.NameID{Value: "legitimate-user"}, SubjectConfirmations: []saml.SubjectConfirmation{{Method: "urn:oasis:names:tc:SAML:2.0:cm:bearer", SubjectConfirmationData: &saml.SubjectConfirmationData{Recipient: sp.cfg.ACSURL, InResponseTo: "_request", NotOnOrAfter: now.Add(time.Minute)}}}},
				Conditions: &saml.Conditions{NotBefore: now.Add(-time.Minute), NotOnOrAfter: now.Add(time.Minute), AudienceRestrictions: []saml.AudienceRestriction{{Audience: saml.Audience{Value: sp.cfg.EntityID}}}},
			}
			el := assertion.Element()
			remove := func(path string) { e := el.FindElement(path); require.NotNil(t, e); e.Parent().RemoveChild(e) }
			switch name {
			case "foreign NameID":
				n := el.FindElement("./saml:Subject/saml:NameID")
				require.NotNil(t, n)
				n.Space = "foreign"
				n.CreateAttr("xmlns:foreign", "urn:untrusted:foreign")
			case "missing issuer":
				remove("./saml:Issuer")
			case "missing subject":
				remove("./saml:Subject")
			case "missing conditions":
				remove("./saml:Conditions")
			case "missing confirmation data":
				remove("./saml:Subject/saml:SubjectConfirmation/saml:SubjectConfirmationData")
			case "missing bearer":
				remove("./saml:Subject/saml:SubjectConfirmation")
			case "missing audience":
				remove("./saml:Conditions/saml:AudienceRestriction")
			}
			signing := dsig.NewDefaultSigningContext(dsig.TLSCertKeyStore(tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}))
			signing.IdAttribute = "ID"
			signing.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
			signed, err := signing.SignEnveloped(el)
			require.NoError(t, err)
			if name == "invalid signature" {
				signed.FindElement("./saml:Issuer").SetText("https://attacker.invalid")
			}
			response := (&saml.Response{ID: "_response", Version: "2.0", IssueInstant: now, InResponseTo: "_request", Destination: sp.cfg.ACSURL, Issuer: &saml.Issuer{Value: "https://idp.invalid"}, Status: saml.Status{StatusCode: saml.StatusCode{Value: saml.StatusSuccess}}}).Element()
			response.AddChild(signed)
			doc := etree.NewDocument()
			doc.SetRoot(response)
			raw, err := doc.WriteToBytes()
			require.NoError(t, err)
			require.NotPanics(t, func() {
				identity, err := sp.ParseResponse(base64.StdEncoding.EncodeToString(raw), "_request", cert, "https://idp.invalid")
				var invalid *saml.InvalidResponseError
				if errors.As(err, &invalid) {
					t.Logf("validation: %v", invalid.PrivateErr)
				}
				switch name {
				case "valid":
					require.NoError(t, err)
					require.Equal(t, "legitimate-user", identity.Sub)
				case "foreign NameID":
					require.NoError(t, err)
					require.Empty(t, identity.Sub, "the HTTP callback rejects an empty verified subject before provisioning")
				default:
					require.Error(t, err)
					require.Nil(t, identity)
				}
			})
		})
	}
}
