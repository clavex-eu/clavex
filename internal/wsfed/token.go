// Package wsfed implements the WS-Federation Passive Requestor Profile.
// It generates SAML 1.1 security tokens signed with the org's RSA key
// and wraps them in a WS-Trust RequestSecurityTokenResponse (RSTR).
//
// Reference specs:
//   - WS-Federation 1.2 (https://docs.oasis-open.org/wsfed/federation/v1.2)
//   - WS-Trust 1.3 (https://docs.oasis-open.org/ws-sx/ws-trust/200512)
//   - SAML 1.1 (https://www.oasis-open.org/committees/documents/index.php?wg_abbrev=security)
package wsfed

import (
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"encoding/xml"
	"errors"
	"fmt"
	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
	"text/template"
	"time"

	"github.com/google/uuid"
)

// Namespaces used in WS-Federation / WS-Trust / SAML 1.1 XML.
const (
	nsWSFed   = "http://schemas.xmlsoap.org/ws/2006/12/federation"
	nsWSTrust = "http://schemas.xmlsoap.org/ws/2005/02/trust"
	nsWSAddr  = "http://www.w3.org/2005/08/addressing"
	nsWSP     = "http://schemas.xmlsoap.org/ws/2004/09/policy"
	nsSAML    = "urn:oasis:names:tc:SAML:1.0:assertion"
	nsXMLDSig = "http://www.w3.org/2000/09/xmldsig#"
)

// KeyStore adapts an RSA private key + certificate for token signing.
type KeyStore struct {
	PrivateKey  *rsa.PrivateKey
	Certificate *x509.Certificate
}

// TokenParams holds everything needed to issue a WS-Fed token.
type TokenParams struct {
	Issuer               string // IdP entity ID (e.g. https://clavex.eu/myorg)
	Realm                string // wtrealm — audience restriction
	UserEmail            string
	UserID               string
	FirstName            string
	LastName             string
	ExtraAttributes      map[string]string // additional claim attributes
	TokenLifetimeSeconds int
}

// AssertionResult is the signed SAML 1.1 assertion XML and its ID.
type AssertionResult struct {
	SignedXML   string
	AssertionID string
}

// IssueAssertion generates and signs a SAML 1.1 assertion for use in WS-Federation.
func IssueAssertion(ks *KeyStore, p TokenParams) (*AssertionResult, error) {
	if p.TokenLifetimeSeconds <= 0 {
		p.TokenLifetimeSeconds = 3600
	}
	now := time.Now().UTC()
	notAfter := now.Add(time.Duration(p.TokenLifetimeSeconds) * time.Second)
	assertionID := "_" + uuid.New().String()

	// Build the unsigned assertion XML.
	unsigned, err := buildUnsignedAssertion(assertionID, now, notAfter, p)
	if err != nil {
		return nil, fmt.Errorf("wsfed: build assertion: %w", err)
	}

	// Preserve the existing RSA-SHA1 profile in this canonicalization-only repair.
	signed, err := signXML(unsigned, assertionID, ks)
	if err != nil {
		return nil, fmt.Errorf("wsfed: sign assertion: %w", err)
	}

	return &AssertionResult{SignedXML: signed, AssertionID: assertionID}, nil
}

// BuildRSTR wraps a signed assertion in a WS-Trust RSTR envelope.
func BuildRSTR(signedAssertion, realm string) string {
	return fmt.Sprintf(`<wst:RequestSecurityTokenResponse xmlns:wst=%q>
  <wst:TokenType>urn:oasis:names:tc:SAML:1.0:assertion</wst:TokenType>
  <wst:RequestedSecurityToken>%s</wst:RequestedSecurityToken>
  <wsp:AppliesTo xmlns:wsp=%q>
    <wsa:EndpointReference xmlns:wsa=%q>
      <wsa:Address>%s</wsa:Address>
    </wsa:EndpointReference>
  </wsp:AppliesTo>
</wst:RequestSecurityTokenResponse>`,
		nsWSTrust, signedAssertion, nsWSP, nsWSAddr, xmlText(realm))
}

// WsFedResponsePage returns an HTML page that auto-POSTs the WS-Fed token to wreply.
func WsFedResponsePage(wreply, wresult string) (string, error) {
	const tmplStr = `<!DOCTYPE html>
<html><head><title>Working...</title></head>
<body onload="document.forms[0].submit()">
<form method="POST" action="{{.Wreply}}">
<input type="hidden" name="wa" value="wsignin1.0">
<input type="hidden" name="wresult" value="{{.Wresult}}">
<noscript><button type="submit">Click here to continue</button></noscript>
</form>
</body></html>`

	t, err := template.New("wsfed").Parse(tmplStr)
	if err != nil {
		return "", err
	}
	var buf bytes.Buffer
	// This is a text/template, so values are not auto-escaped. wresult is already
	// HTML-escaped by the caller; escape wreply here to close the reflected-XSS
	// vector on the form action attribute (CWE-79).
	if err := t.Execute(&buf, map[string]string{
		"Wreply":  template.HTMLEscapeString(wreply),
		"Wresult": wresult,
	}); err != nil {
		return "", err
	}
	return buf.String(), nil
}

// ── Internal helpers ──────────────────────────────────────────────────────────

var assertionTmpl = template.Must(template.New("saml11").Parse(`<saml:Assertion
  xmlns:saml="urn:oasis:names:tc:SAML:1.0:assertion"
  MajorVersion="1" MinorVersion="1"
  AssertionID="{{.AssertionID}}"
  Issuer="{{.Issuer}}"
  IssueInstant="{{.IssueInstant}}">
  <saml:Conditions NotBefore="{{.NotBefore}}" NotOnOrAfter="{{.NotAfter}}">
    <saml:AudienceRestrictionCondition>
      <saml:Audience>{{.Realm}}</saml:Audience>
    </saml:AudienceRestrictionCondition>
  </saml:Conditions>
  <saml:AttributeStatement>
    <saml:Subject>
      <saml:NameIdentifier Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">{{.Email}}</saml:NameIdentifier>
      <saml:SubjectConfirmation>
        <saml:ConfirmationMethod>urn:oasis:names:tc:SAML:1.0:cm:bearer</saml:ConfirmationMethod>
      </saml:SubjectConfirmation>
    </saml:Subject>
    <saml:Attribute AttributeName="emailaddress" AttributeNamespace="http://schemas.xmlsoap.org/ws/2005/05/identity/claims">
      <saml:AttributeValue>{{.Email}}</saml:AttributeValue>
    </saml:Attribute>{{if .FirstName}}
    <saml:Attribute AttributeName="givenname" AttributeNamespace="http://schemas.xmlsoap.org/ws/2005/05/identity/claims">
      <saml:AttributeValue>{{.FirstName}}</saml:AttributeValue>
    </saml:Attribute>{{end}}{{if .LastName}}
    <saml:Attribute AttributeName="surname" AttributeNamespace="http://schemas.xmlsoap.org/ws/2005/05/identity/claims">
      <saml:AttributeValue>{{.LastName}}</saml:AttributeValue>
    </saml:Attribute>{{end}}
    <saml:Attribute AttributeName="nameidentifier" AttributeNamespace="http://schemas.xmlsoap.org/ws/2005/05/identity/claims">
      <saml:AttributeValue>{{.UserID}}</saml:AttributeValue>
    </saml:Attribute>{{range $k,$v := .Extra}}
    <saml:Attribute AttributeName="{{$k}}" AttributeNamespace="http://schemas.xmlsoap.org/ws/2005/05/identity/claims">
      <saml:AttributeValue>{{$v}}</saml:AttributeValue>
    </saml:Attribute>{{end}}
  </saml:AttributeStatement>
  <saml:AuthenticationStatement
    AuthenticationMethod="urn:oasis:names:tc:SAML:1.0:am:password"
    AuthenticationInstant="{{.IssueInstant}}">
    <saml:Subject>
      <saml:NameIdentifier Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">{{.Email}}</saml:NameIdentifier>
      <saml:SubjectConfirmation>
        <saml:ConfirmationMethod>urn:oasis:names:tc:SAML:1.0:cm:bearer</saml:ConfirmationMethod>
      </saml:SubjectConfirmation>
    </saml:Subject>
  </saml:AuthenticationStatement>
</saml:Assertion>`))

func buildUnsignedAssertion(id string, now, notAfter time.Time, p TokenParams) (string, error) {
	data := map[string]interface{}{
		"AssertionID":  id,
		"Issuer":       xmlText(p.Issuer),
		"IssueInstant": now.Format("2006-01-02T15:04:05Z"),
		"NotBefore":    now.Add(-30 * time.Second).Format("2006-01-02T15:04:05Z"),
		"NotAfter":     notAfter.Format("2006-01-02T15:04:05Z"),
		"Realm":        xmlText(p.Realm),
		"Email":        xmlText(p.UserEmail),
		"UserID":       xmlText(p.UserID),
		"FirstName":    xmlText(p.FirstName),
		"LastName":     xmlText(p.LastName),
		"Extra":        escapedAttributes(p.ExtraAttributes),
	}
	var buf bytes.Buffer
	if err := assertionTmpl.Execute(&buf, data); err != nil {
		return "", err
	}
	return buf.String(), nil
}

// xmlText escapes data, never signed structure or canonicalization.
func xmlText(value string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(value))
	return b.String()
}
func escapedAttributes(values map[string]string) map[string]string {
	out := make(map[string]string, len(values))
	for k, v := range values {
		out[xmlText(k)] = xmlText(v)
	}
	return out
}

// signXML retains the existing algorithm profile while using the pinned XMLDSig
// implementation for namespace-aware canonicalization, references and signing.
func signXML(assertionXML, assertionID string, ks *KeyStore) (string, error) {
	if ks == nil || ks.PrivateKey == nil || ks.Certificate == nil {
		return "", errors.New("wsfed: missing signing material")
	}
	if !ks.PrivateKey.PublicKey.Equal(ks.Certificate.PublicKey) {
		return "", errors.New("wsfed: certificate does not match signing key")
	}
	doc := etree.NewDocument()
	if err := doc.ReadFromString(assertionXML); err != nil {
		return "", fmt.Errorf("wsfed: parse unsigned assertion: %w", err)
	}
	root := doc.Root()
	if root == nil || root.Tag != "Assertion" || root.NamespaceURI() != nsSAML || assertionID == "" || root.SelectAttrValue("AssertionID", "") != assertionID {
		return "", errors.New("wsfed: invalid assertion root or reference")
	}
	for _, child := range doc.Child {
		if _, ok := child.(*etree.Directive); ok {
			return "", errors.New("wsfed: XML directives forbidden")
		}
	}
	ids := 0
	var inspect func(*etree.Element) error
	inspect = func(el *etree.Element) error {
		if el.Tag == "Signature" && el.NamespaceURI() == nsXMLDSig {
			return errors.New("wsfed: pre-existing signature forbidden")
		}
		if el != root && el.Tag == "Assertion" {
			return errors.New("wsfed: nested assertion forbidden")
		}
		for _, attr := range el.Attr {
			if attr.Key == "AssertionID" || attr.Key == "ID" || attr.Key == "Id" || attr.Key == "id" {
				if attr.Value == assertionID {
					ids++
				} else if attr.Key == "AssertionID" {
					return errors.New("wsfed: ambiguous assertion reference")
				}
			}
		}
		for _, child := range el.ChildElements() {
			if err := inspect(child); err != nil {
				return err
			}
		}
		return nil
	}
	if err := inspect(root); err != nil {
		return "", err
	}
	if ids != 1 {
		return "", errors.New("wsfed: duplicate signed reference")
	}
	signing, err := dsig.NewSigningContext(ks.PrivateKey, [][]byte{ks.Certificate.Raw})
	if err != nil {
		return "", err
	}
	signing.IdAttribute = "AssertionID"
	signing.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
	if err := signing.SetSignatureMethod(dsig.RSASHA1SignatureMethod); err != nil {
		return "", err
	}
	signature, err := signing.ConstructSignature(root, true)
	if err != nil {
		return "", fmt.Errorf("wsfed: sign canonical assertion: %w", err)
	}
	// Insert through etree's API so parent/index bookkeeping and the original
	// whitespace node set remain intact. SignEnveloped appends a detached token.
	signed := root.Copy()
	signed.InsertChildAt(0, signature)
	final := etree.NewDocument()
	final.SetRoot(signed)
	return final.WriteToString()
}
