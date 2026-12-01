package swedenconnect

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"net/mail"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/beevik/etree"
	"github.com/crewjam/saml"
	dsig "github.com/russellhaering/goxmldsig"
)

type SP struct {
	// Enterprise selects the generic persistent-NameID profile. Existing
	// national deployments keep the stricter Sweden Connect rules.
	Enterprise                                bool
	RequireEncryption                         bool
	Tenant, Application, EntityID, ACS        string
	SigningKey, EncryptionKey                 *rsa.PrivateKey
	SigningCertificate, EncryptionCertificate *x509.Certificate
	WantAssertionsSigned                      bool
	EntityCategories                          []string
	NextSigningCertificate                    *x509.Certificate
	PreviousEncryptionKey                     *rsa.PrivateKey
	PreviousEncryptionCertificate             *x509.Certificate
	PreviousEncryptionRetireAt                time.Time
}

// IdPTrust is an operator-supplied snapshot from an independently verified
// federation feed. Expiry is the minimum of applicable signed validity bounds.
type IdPTrust struct {
	EntityID, RedirectSSO string
	SigningCertificates   []*x509.Certificate
	ValidUntil            time.Time
}

func (s SP) VerifyResponse(ctx context.Context, raw []byte, request Request, receivingURL string, trust IdPTrust, replay ReplayStore) (Identity, error) {
	if err := s.validate(time.Now()); err != nil {
		return Identity{}, err
	}
	var previous *rsa.PrivateKey
	if time.Now().Before(s.PreviousEncryptionRetireAt) {
		previous = s.PreviousEncryptionKey
	}
	policy := responsePolicy{
		Tenant: s.Tenant, Application: s.Application, EntityID: s.EntityID, ACS: s.ACS, Issuer: trust.EntityID,
		SigningCertificates: trust.SigningCertificates, TrustValidUntil: trust.ValidUntil,
		DecryptionKey: s.EncryptionKey, PreviousDecryptionKey: previous, WantAssertionsSigned: s.WantAssertionsSigned, Replay: replay, Enterprise: s.Enterprise, RequireEncryption: s.RequireEncryption,
	}
	return policy.verifyResponse(ctx, raw, request, receivingURL)
}

func validEntityID(value string, enterprise bool) bool {
	if httpsURL(value) {
		return true
	}
	u, err := url.Parse(value)
	return enterprise && err == nil && u.Scheme == "urn" && u.Opaque != "" && u.Fragment == "" && u.RawQuery == ""
}

func validNameID(format string) bool {
	return format == transient || format == PersistentNameID
}

func httpsURL(value string) bool {
	u, err := url.Parse(value)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil &&
		u.Fragment == "" && !strings.Contains(value, "#")
}

func usableCredential(key *rsa.PrivateKey, cert *x509.Certificate, usage x509.KeyUsage, now time.Time) bool {
	return key != nil && key.N != nil && key.N.BitLen() >= 2048 && cert != nil &&
		key.PublicKey.Equal(cert.PublicKey) && now.After(cert.NotBefore) && now.Before(cert.NotAfter) &&
		(cert.KeyUsage == 0 || cert.KeyUsage&usage != 0)
}

func (s SP) validate(now time.Time) error {
	if s.Tenant == "" || s.Application == "" || !validEntityID(s.EntityID, s.Enterprise) || !httpsURL(s.ACS) {
		return errors.New("incomplete SP tenant, application or HTTPS URLs")
	}
	if !usableCredential(s.SigningKey, s.SigningCertificate, x509.KeyUsageDigitalSignature, now) ||
		!usableCredential(s.EncryptionKey, s.EncryptionCertificate, x509.KeyUsageKeyEncipherment, now) ||
		s.SigningKey.PublicKey.Equal(&s.EncryptionKey.PublicKey) {
		return errors.New("valid distinct SP signing and encryption credentials required")
	}
	if next := s.NextSigningCertificate; next != nil {
		key, ok := next.PublicKey.(*rsa.PublicKey)
		if !ok || !allowedSigningCert(next) || now.Before(next.NotBefore) || !now.Before(next.NotAfter) ||
			key.Equal(s.SigningCertificate.PublicKey) || key.Equal(s.EncryptionCertificate.PublicKey) ||
			s.PreviousEncryptionKey != nil && key.Equal(&s.PreviousEncryptionKey.PublicKey) {
			return errors.New("invalid staged Sweden Connect signing certificate")
		}
	}
	if s.PreviousEncryptionKey != nil || s.PreviousEncryptionCertificate != nil || !s.PreviousEncryptionRetireAt.IsZero() {
		key, cert := s.PreviousEncryptionKey, s.PreviousEncryptionCertificate
		if key == nil || cert == nil || s.PreviousEncryptionRetireAt.IsZero() ||
			key.PublicKey.Equal(s.EncryptionCertificate.PublicKey) || key.PublicKey.Equal(s.SigningCertificate.PublicKey) ||
			s.PreviousEncryptionRetireAt.After(cert.NotAfter) ||
			now.Before(s.PreviousEncryptionRetireAt) && !usableCredential(key, cert, x509.KeyUsageKeyEncipherment, now) {
			return errors.New("invalid retained Sweden Connect encryption credential")
		}
	}

	return nil
}

// RedirectRequest constructs the signed HTTP-Redirect AuthnRequest with a
// POST ACS. RelayState must be an opaque random token generated and stored
// by the local caller with the returned Request; it is never a return URL.
func (s SP) RedirectRequest(trust IdPTrust, authnContext, nameIDFormat, relayState string) (*url.URL, Request, error) {
	if err := s.validate(time.Now()); err != nil {
		return nil, Request{}, err
	}
	endpoint := trust.RedirectSSO
	destination, _ := url.Parse(endpoint)
	if !validEntityID(trust.EntityID, s.Enterprise) || !time.Now().Before(trust.ValidUntil) || len(trust.SigningCertificates) == 0 || !httpsURL(endpoint) || destination.RawQuery != "" || destination.ForceQuery ||
		authnContext == "" || !validNameID(nameIDFormat) || len(relayState) < 16 || len(relayState) > 80 ||
		strings.ContainsFunc(relayState, func(r rune) bool {
			return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_')
		}) {
		return nil, Request{}, errors.New("invalid Sweden Connect request configuration")
	}
	acs, _ := url.Parse(s.ACS)
	force := true
	sp := saml.ServiceProvider{
		EntityID: s.EntityID, AcsURL: *acs, Key: s.SigningKey, Certificate: s.SigningCertificate,
		SignatureMethod: dsig.RSASHA256SignatureMethod, AuthnNameIDFormat: saml.NameIDFormat(nameIDFormat),
		ForceAuthn:            &force,
		RequestedAuthnContext: &saml.RequestedAuthnContext{Comparison: "exact", AuthnContextClassRef: authnContext},
	}
	req, err := sp.MakeAuthenticationRequest(endpoint, saml.HTTPRedirectBinding, saml.HTTPPostBinding)
	if err != nil {
		return nil, Request{}, err
	}
	redirect, err := req.Redirect(relayState, &sp)
	if err != nil {
		return nil, Request{}, err
	}
	return redirect, Request{ID: req.ID, Tenant: s.Tenant, Application: s.Application, EntityID: s.EntityID,
		ACS: s.ACS, Issuer: trust.EntityID, Context: authnContext, NameIDFormat: nameIDFormat, IssuedAt: req.IssueInstant}, nil
}

type MetadataUI struct {
	Organization, OrganizationDisplayName, OrganizationURL     string
	DisplayNameSV, DescriptionSV, DisplayNameEN, DescriptionEN string
	LogoURL                                                    string
	LogoWidth, LogoHeight                                      int
	TechnicalEmail, SupportEmail                               string
}

func addText(parent *etree.Element, tag, value, lang string) *etree.Element {
	el := parent.CreateElement(tag)
	el.SetText(value)
	if lang != "" {
		el.CreateAttr("xml:lang", lang)
	}
	return el
}

func email(value string) bool {
	address, err := mail.ParseAddress(value)
	return err == nil && address.Name == "" && address.Address == value
}

// Metadata emits the XML for this SP configuration. Publication additionally
// requires verification of the operator's real public endpoint and UI values.
func (s SP) Metadata(ui MetadataUI, validUntil time.Time) ([]byte, error) {
	now := time.Now()
	if err := s.validate(now); err != nil {
		return nil, err
	}
	if !validUntil.After(now) || validUntil.After(s.SigningCertificate.NotAfter) || validUntil.After(s.EncryptionCertificate.NotAfter) {
		return nil, errors.New("invalid metadata validity")
	}
	if !s.Enterprise && (!httpsURL(ui.OrganizationURL) || !httpsURL(ui.LogoURL) ||
		!email(ui.TechnicalEmail) || !email(ui.SupportEmail) ||
		ui.LogoWidth <= 0 || ui.LogoHeight <= 0) {
		return nil, errors.New("invalid metadata validity, organization URL or logo")
	}
	for _, value := range []string{ui.Organization, ui.OrganizationDisplayName, ui.DisplayNameSV, ui.DescriptionSV, ui.TechnicalEmail, ui.SupportEmail} {
		if !s.Enterprise && strings.TrimSpace(value) == "" {
			return nil, errors.New("missing operator metadata field")
		}
	}
	doc := etree.NewDocument()
	e := doc.CreateElement("md:EntityDescriptor")
	e.CreateAttr("xmlns:md", "urn:oasis:names:tc:SAML:2.0:metadata")
	e.CreateAttr("xmlns:ds", sigNS)
	e.CreateAttr("xmlns:mdui", "urn:oasis:names:tc:SAML:metadata:ui")
	e.CreateAttr("xmlns:alg", "urn:oasis:names:tc:SAML:metadata:algsupport")
	e.CreateAttr("entityID", s.EntityID)
	e.CreateAttr("validUntil", validUntil.UTC().Format(time.RFC3339))
	ext := e.CreateElement("md:Extensions")
	ext.CreateElement("alg:DigestMethod").CreateAttr("Algorithm", sha256URI)
	ext.CreateElement("alg:SigningMethod").CreateAttr("Algorithm", dsig.RSASHA256SignatureMethod)
	ext.CreateElement("alg:SigningMethod").CreateAttr("Algorithm", dsig.ECDSASHA256SignatureMethod)
	if len(s.EntityCategories) != 0 {
		e.CreateAttr("xmlns:mdattr", "urn:oasis:names:tc:SAML:metadata:attribute")
		e.CreateAttr("xmlns:saml", "urn:oasis:names:tc:SAML:2.0:assertion")
		a := ext.CreateElement("mdattr:EntityAttributes").CreateElement("saml:Attribute")
		a.CreateAttr("Name", "http://macedir.org/entity-category")
		a.CreateAttr("NameFormat", "urn:oasis:names:tc:SAML:2.0:attrname-format:uri")
		for _, category := range s.EntityCategories {
			addText(a, "saml:AttributeValue", category, "")
		}
	}
	sp := e.CreateElement("md:SPSSODescriptor")
	sp.CreateAttr("protocolSupportEnumeration", protocolNS)
	sp.CreateAttr("AuthnRequestsSigned", "true")
	sp.CreateAttr("WantAssertionsSigned", strconv.FormatBool(s.WantAssertionsSigned))
	if !s.Enterprise {
		info := sp.CreateElement("md:Extensions").CreateElement("mdui:UIInfo")
		addText(info, "mdui:DisplayName", ui.DisplayNameSV, "sv")
		if ui.DisplayNameEN != "" {
			addText(info, "mdui:DisplayName", ui.DisplayNameEN, "en")
		}
		addText(info, "mdui:Description", ui.DescriptionSV, "sv")
		if ui.DescriptionEN != "" {
			addText(info, "mdui:Description", ui.DescriptionEN, "en")
		}
		logo := addText(info, "mdui:Logo", ui.LogoURL, "")
		logo.CreateAttr("width", strconv.Itoa(ui.LogoWidth))
		logo.CreateAttr("height", strconv.Itoa(ui.LogoHeight))
	}
	entries := []struct {
		use  string
		cert *x509.Certificate
	}{
		{"signing", s.SigningCertificate}, {"encryption", s.EncryptionCertificate},
	}
	if s.NextSigningCertificate != nil {
		if validUntil.After(s.NextSigningCertificate.NotAfter) {
			return nil, errors.New("metadata validity exceeds staged signing certificate")
		}
		entries = append(entries, struct {
			use  string
			cert *x509.Certificate
		}{"signing", s.NextSigningCertificate})
	}
	for _, entry := range entries {
		kd := sp.CreateElement("md:KeyDescriptor")
		kd.CreateAttr("use", entry.use)
		data := kd.CreateElement("ds:KeyInfo").CreateElement("ds:X509Data")
		addText(data, "ds:X509Certificate", base64.StdEncoding.EncodeToString(entry.cert.Raw), "")
		if entry.use == "encryption" {
			kd.CreateElement("md:EncryptionMethod").CreateAttr("Algorithm", "http://www.w3.org/2009/xmlenc11#aes128-gcm")
			method := kd.CreateElement("md:EncryptionMethod")
			method.CreateAttr("Algorithm", oaepURI)
			method.CreateElement("ds:DigestMethod").CreateAttr("Algorithm", sha256URI)
		}
	}
	if !s.Enterprise {
		addText(sp, "md:NameIDFormat", transient, "")
	}
	addText(sp, "md:NameIDFormat", PersistentNameID, "")
	acs := sp.CreateElement("md:AssertionConsumerService")
	acs.CreateAttr("Binding", saml.HTTPPostBinding)
	acs.CreateAttr("Location", s.ACS)
	acs.CreateAttr("index", "0")
	acs.CreateAttr("isDefault", "true")
	if !s.Enterprise {
		org := e.CreateElement("md:Organization")
		addText(org, "md:OrganizationName", ui.Organization, "sv")
		addText(org, "md:OrganizationDisplayName", ui.OrganizationDisplayName, "sv")
		addText(org, "md:OrganizationURL", ui.OrganizationURL, "sv")
		for _, contact := range []struct{ kind, email string }{{"technical", ui.TechnicalEmail}, {"support", ui.SupportEmail}} {
			person := e.CreateElement("md:ContactPerson")
			person.CreateAttr("contactType", contact.kind)
			addText(person, "md:EmailAddress", contact.email, "")
		}
	}
	return doc.WriteToBytes()
}
