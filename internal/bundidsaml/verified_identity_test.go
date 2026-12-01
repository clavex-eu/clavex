package bundidsaml

import (
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/google/uuid"
	dsig "github.com/russellhaering/goxmldsig"
	"github.com/stretchr/testify/require"
)

func TestBundIDVerifiedIdentityFromSignedResponse(t *testing.T) {
	const issuer = "https://fixture.example.test/bundid"
	const audience = "https://sp.example.test/bundidsaml/metadata"
	const acs = "https://sp.example.test/bundidsaml/callback"
	const request = "_owned-request"
	idpKey, idpCert, _, _, err := GenerateCert()
	require.NoError(t, err)
	spKey, spCert, _, _, err := GenerateCert()
	require.NoError(t, err)
	sp, err := New(&SPConfig{EntityID: audience, ACSURL: acs, Certificate: spCert, PrivateKey: spKey, MinLoA: "substantial"})
	require.NoError(t, err)
	sign := func(t *testing.T, format, qualifier, claimed string, attributes int) string {
		t.Helper()
		now := time.Now().UTC().Add(-time.Second)
		timestamp := now.Format(time.RFC3339)
		expiry := now.Add(2 * time.Minute).Format(time.RFC3339)
		attrs := ""
		for range attributes {
			attrs += fmt.Sprintf(`<saml:Attribute Name="%s"><saml:AttributeValue>DE/DE/owned-fixture</saml:AttributeValue></saml:Attribute>`, AttrPersonIdentifier)
		}
		d := etree.NewDocument()
		require.NoError(t, d.ReadFromString(fmt.Sprintf(`<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_%s" Version="2.0" IssueInstant="%s" Destination="%s" InResponseTo="%s">
		  <saml:Issuer>%s</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>
		  <saml:Assertion ID="_%s" Version="2.0" IssueInstant="%s">
		    <saml:Issuer>%s</saml:Issuer><saml:Subject><saml:NameID Format="%s" SPNameQualifier="%s">owned-pseudonym</saml:NameID>
		    <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData Recipient="%s" InResponseTo="%s" NotOnOrAfter="%s"/></saml:SubjectConfirmation></saml:Subject>
		    <saml:Conditions NotBefore="%s" NotOnOrAfter="%s"><saml:AudienceRestriction><saml:Audience>%s</saml:Audience></saml:AudienceRestriction></saml:Conditions>
		    <saml:AuthnStatement AuthnInstant="%s"><saml:AuthnContext><saml:AuthnContextClassRef>%s</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>
		    <saml:AttributeStatement>%s</saml:AttributeStatement>
		  </saml:Assertion></samlp:Response>`, uuid.NewString(), timestamp, acs, request, issuer, uuid.NewString(), timestamp, issuer, format, qualifier,
			acs, request, expiry, timestamp, expiry, audience, timestamp, claimed, attrs)))
		c := dsig.NewDefaultSigningContext(dsig.TLSCertKeyStore(tls.Certificate{Certificate: [][]byte{idpCert.Raw}, PrivateKey: idpKey}))
		c.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
		r, err := c.SignEnveloped(d.Root())
		require.NoError(t, err)
		d.SetRoot(r)
		raw, err := d.WriteToBytes()
		require.NoError(t, err)
		return base64.StdEncoding.EncodeToString(raw)
	}
	for _, test := range []struct {
		name, format, qualifier, loa string
		attributes                   int
		formatWant                   string
	}{
		{"persistent qualified", persistentNameID, audience, LoAHigh, 0, persistentNameID},
		{"single verified person identifier", "urn:oasis:names:tc:SAML:2.0:nameid-format:transient", "", LoASubstantial, 1, AttrPersonIdentifier},
		{"transient", "urn:oasis:names:tc:SAML:2.0:nameid-format:transient", "", LoASubstantial, 0, ""},
		{"other SP qualifier", persistentNameID, "https://other.example.test", LoASubstantial, 0, ""},
		{"ambiguous person identifier", persistentNameID, audience, LoASubstantial, 2, ""},
		{"below requested assurance", persistentNameID, audience, LoALow, 0, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			id, err := sp.ParseResponse(sign(t, test.format, test.qualifier, test.loa, test.attributes), request, idpCert, issuer)
			require.NoError(t, err)
			if test.formatWant == "" {
				require.Nil(t, id.Verified)
				return
			}
			require.NotNil(t, id.Verified)
			require.Equal(t, test.formatWant, id.Verified.Format)
		})
	}
}
