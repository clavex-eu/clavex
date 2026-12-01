package swedenconnect

import (
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"github.com/beevik/etree"
)

const (
	bearer    = "urn:oasis:names:tc:SAML:2.0:cm:bearer"
	transient = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient"
	maxAge    = 5 * time.Minute
	skew      = time.Minute
)

const PersistentNameID = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"

// Request contains server-side correlation state for the initiating tenant and application.
type Request struct {
	ID, Tenant, Application, EntityID, ACS, Issuer, Context, NameIDFormat string
	IssuedAt                                                              time.Time
}

// ReplayStore must atomically reject reuse of either identifier within the
// issuer/SP scope across replicas. The store must fail closed on unavailability.
type ReplayStore interface {
	Claim(ctx context.Context, issuer, entityID, requestID, assertionID string, until time.Time) error
}

type responsePolicy struct {
	Enterprise, RequireEncryption              bool
	Tenant, Application, EntityID, ACS, Issuer string
	// Trust must come from the independently verified federation metadata entry.
	SigningCertificates   []*x509.Certificate
	TrustValidUntil       time.Time
	DecryptionKey         *rsa.PrivateKey
	PreviousDecryptionKey *rsa.PrivateKey
	WantAssertionsSigned  bool
	Replay                ReplayStore
}

// Identity is a verified protocol result. A transient NameID is not a stable
// account key. A consumer must apply a separately approved mapping policy.
type VerifiedAttributes struct{ Values map[string][]string }

type Identity struct {
	Attributes                      *VerifiedAttributes
	NameID, Context, NameIDFormat   string
	NameQualifier, SPNameQualifier  string
	ResponseSigner, AssertionSigner string
	UsedPreviousDecryption          bool
	AuthenticationTime              time.Time
}

func fresh(t, now time.Time) bool {
	return !t.IsZero() && !t.After(now.Add(skew)) && !t.Before(now.Add(-maxAge))
}

func timestamp(el *etree.Element, key string) time.Time {
	t, _ := time.Parse(time.RFC3339Nano, attr(el, key))
	return t
}

func textValue(el *etree.Element) string {
	if el == nil || len(el.ChildElements()) != 0 {
		return ""
	}
	return el.Text()
}

// verifyResponse validates one solicited HTTP-POST response. The caller must
// use a trusted server-side Request and a policy resolved from the same local
// tenant/application, and pass the configured public receiving URL.
func (p responsePolicy) verifyResponse(ctx context.Context, raw []byte, request Request, receivingURL string) (Identity, error) {
	now := time.Now()
	if p.Replay == nil || !now.Before(p.TrustValidUntil) || len(p.SigningCertificates) == 0 ||
		p.Tenant == "" || p.Application == "" || !validEntityID(p.EntityID, p.Enterprise) || !httpsURL(p.ACS) || !validEntityID(p.Issuer, p.Enterprise) ||
		request.Tenant != p.Tenant || request.Application != p.Application ||
		request.EntityID != p.EntityID || request.ACS != p.ACS || request.Issuer != p.Issuer ||
		receivingURL != p.ACS || request.ID == "" || request.Context == "" || !validNameID(request.NameIDFormat) || !fresh(request.IssuedAt, now) {
		return Identity{}, errors.New("invalid SAML correlation or trust configuration")
	}

	root, outerIDs, err := parseXML(raw)
	if err != nil {
		return Identity{}, err
	}
	if !is(root, protocolNS, "Response") {
		return Identity{}, errors.New("expected SAML Response")
	}
	responseID := attr(root, "ID")
	if responseID == "" {
		return Identity{}, errors.New("SAML signature ID missing")
	}
	nestedSignature := p.Enterprise && !p.RequireEncryption && signatureCount(one(root, assertionNS, "Assertion")) == 1
	response, responseCert, err := verifySignedNode(root, p.SigningCertificates, "#"+responseID, nestedSignature)
	if err != nil {
		return Identity{}, err
	}
	if attr(response, "Version") != "2.0" || attr(response, "InResponseTo") != request.ID ||
		attr(response, "Destination") != p.ACS || !fresh(timestamp(response, "IssueInstant"), now) ||
		textValue(one(response, assertionNS, "Issuer")) != p.Issuer ||
		attr(one(one(response, protocolNS, "Status"), protocolNS, "StatusCode"), "Value") != "urn:oasis:names:tc:SAML:2.0:status:Success" {
		return Identity{}, errors.New("invalid SAML response context")
	}
	if len(response.ChildElements()) != 3 {
		return Identity{}, errors.New("expected a single assertion")
	}
	encrypted := one(response, assertionNS, "EncryptedAssertion")
	assertion := one(response, assertionNS, "Assertion")
	usedPrevious := false
	switch {
	case encrypted != nil && assertion == nil:
		plaintext, err := decryptAssertion(encrypted, p.DecryptionKey)
		if err != nil && p.PreviousDecryptionKey != nil {
			plaintext, err = decryptAssertion(encrypted, p.PreviousDecryptionKey)
			usedPrevious = err == nil
		}
		if err != nil {
			return Identity{}, err
		}
		defer clear(plaintext)
		var innerIDs map[string]bool
		assertion, innerIDs, err = parseXML(plaintext)
		if err != nil {
			return Identity{}, err
		}
		for id := range innerIDs {
			if outerIDs[id] {
				return Identity{}, errors.New("ambiguous XML ID across signed response and assertion")
			}
		}
	case p.Enterprise && !p.RequireEncryption && encrypted == nil && assertion != nil:
	default:
		return Identity{}, errors.New("expected a single encrypted assertion")
	}
	if !is(assertion, assertionNS, "Assertion") || attr(assertion, "ID") == "" {
		return Identity{}, errors.New("invalid decrypted assertion")
	}
	var assertionCert *x509.Certificate
	if p.WantAssertionsSigned || signatureCount(assertion) > 0 {
		assertion, assertionCert, err = verifySignedBy(assertion, p.SigningCertificates, "#"+attr(assertion, "ID"))
		if err != nil {
			return Identity{}, err
		}
	}
	identity, expires, err := p.verifyAssertion(assertion, request, now)
	if err != nil {
		return Identity{}, err
	}
	until := expires
	if requestDeadline := request.IssuedAt.Add(maxAge); requestDeadline.After(until) {
		until = requestDeadline
	}
	if err := p.Replay.Claim(ctx, p.Issuer, p.EntityID, request.ID, attr(assertion, "ID"), until); err != nil {
		return Identity{}, errors.New("SAML replay protection refused authentication")
	}
	sum := sha256.Sum256(responseCert.Raw)
	identity.ResponseSigner = hex.EncodeToString(sum[:])
	if assertionCert != nil {
		sum = sha256.Sum256(assertionCert.Raw)
		identity.AssertionSigner = hex.EncodeToString(sum[:])
	}
	identity.UsedPreviousDecryption = usedPrevious
	return identity, nil
}

func (p responsePolicy) verifyAssertion(a *etree.Element, req Request, now time.Time) (Identity, time.Time, error) {
	if attr(a, "Version") != "2.0" || !fresh(timestamp(a, "IssueInstant"), now) ||
		textValue(one(a, assertionNS, "Issuer")) != p.Issuer {
		return Identity{}, time.Time{}, errors.New("invalid SAML assertion issuer, version, or issue time")
	}
	subject := one(a, assertionNS, "Subject")
	name := one(subject, assertionNS, "NameID")
	conf := one(subject, assertionNS, "SubjectConfirmation")
	data := one(conf, assertionNS, "SubjectConfirmationData")
	if value := textValue(name); strings.TrimSpace(value) == "" || len(value) > 1024 ||
		attr(name, "Format") != req.NameIDFormat ||
		attr(name, "NameQualifier") != "" && attr(name, "NameQualifier") != p.Issuer ||
		attr(name, "SPNameQualifier") != "" && attr(name, "SPNameQualifier") != p.EntityID ||
		attr(conf, "Method") != bearer || data == nil ||
		len(subject.ChildElements()) != 2 || len(conf.ChildElements()) != 1 || len(data.ChildElements()) != 0 ||
		attr(data, "Recipient") != p.ACS || attr(data, "InResponseTo") != req.ID ||
		attr(data, "NotBefore") != "" || !now.Before(timestamp(data, "NotOnOrAfter")) {
		return Identity{}, time.Time{}, errors.New("invalid SAML bearer subject or confirmation")
	}
	conditions := one(a, assertionNS, "Conditions")
	earliest := timestamp(conditions, "NotBefore")
	expiry := timestamp(conditions, "NotOnOrAfter")
	audience := one(conditions, assertionNS, "AudienceRestriction")
	if audience == nil || len(conditions.ChildElements()) != 1 ||
		textValue(one(audience, assertionNS, "Audience")) != p.EntityID || len(audience.ChildElements()) != 1 ||
		(earliest.IsZero() && (!p.Enterprise || attr(conditions, "NotBefore") != "")) || earliest.After(now.Add(skew)) || !earliest.Before(expiry) ||
		!now.Before(expiry) || expiry.After(now.Add(maxAge+skew)) {
		return Identity{}, time.Time{}, errors.New("invalid SAML audience or conditions")
	}
	authn := one(a, assertionNS, "AuthnStatement")
	class := textValue(one(one(authn, assertionNS, "AuthnContext"), assertionNS, "AuthnContextClassRef"))
	authnTime := timestamp(authn, "AuthnInstant")
	if class != req.Context || authnTime.IsZero() || authnTime.After(now.Add(skew)) ||
		authnTime.Before(req.IssuedAt.Add(-skew)) ||
		attr(authn, "SessionNotOnOrAfter") != "" && !now.Before(timestamp(authn, "SessionNotOnOrAfter")) ||
		!p.Enterprise && (one(a, assertionNS, "AttributeStatement") == nil || len(a.ChildElements()) != 5) {
		return Identity{}, time.Time{}, errors.New("invalid SAML authentication context or time")
	}
	var attributes *VerifiedAttributes
	if p.Enterprise {
		attributes = &VerifiedAttributes{Values: make(map[string][]string)}
		formats := make(map[string]string)
		for _, statement := range named(a, assertionNS, "AttributeStatement") {
			for _, attribute := range named(statement, assertionNS, "Attribute") {
				name := attr(attribute, "Name")
				format := attr(attribute, "NameFormat")
				values, exists := attributes.Values[name]
				if name == "" || len(name) > 512 || (!exists && len(attributes.Values) >= 32) || (exists && formats[name] != format) {
					return Identity{}, time.Time{}, errors.New("invalid SAML attribute name or format")
				}
				formats[name] = format
				for _, value := range named(attribute, assertionNS, "AttributeValue") {
					if len(value.ChildElements()) != 0 || len(value.Text()) > 1024 || len(values) >= 16 {
						return Identity{}, time.Time{}, errors.New("invalid SAML attribute value structure or size")
					}
					values = append(values, value.Text())
				}
				attributes.Values[name] = values
			}
		}
	}
	return Identity{Attributes: attributes, NameID: textValue(name), Context: class, NameIDFormat: req.NameIDFormat, NameQualifier: attr(name, "NameQualifier"), SPNameQualifier: attr(name, "SPNameQualifier"), AuthenticationTime: authnTime}, expiry, nil
}
