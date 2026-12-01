package eidas

import (
	"strings"
	"time"

	"github.com/beevik/etree"
)

const assertionNamespace = "urn:oasis:names:tc:SAML:2.0:assertion"
const protocolNamespace = "urn:oasis:names:tc:SAML:2.0:protocol"

// VerifiedIdentity is evidence selected from a signature-validated element.
// Legacy claims remain separate because their parser accepts broader profiles.
type VerifiedIdentity struct {
	Issuer           string
	PersonIdentifier string
	Assurance        string
	AuthenticatedAt  time.Time
}

func verifiedChildren(parent *etree.Element, ns, label string) []*etree.Element {
	if parent == nil {
		return nil
	}
	var found []*etree.Element
	for _, child := range parent.ChildElements() {
		if child.Tag == label && child.NamespaceURI() == ns {
			found = append(found, child)
		}
	}
	return found
}

func verifiedChild(parent *etree.Element, ns, label string) *etree.Element {
	rows := verifiedChildren(parent, ns, label)
	if len(rows) != 1 {
		return nil
	}
	return rows[0]
}

func elementText(e *etree.Element) string {
	if e == nil || len(e.ChildElements()) != 0 {
		return ""
	}
	return strings.TrimSpace(e.Text())
}

func (sp *ServiceProvider) verifiedIdentity(root *etree.Element, request string, now time.Time) *VerifiedIdentity {
	const a, p = assertionNamespace, protocolNamespace
	if request == "" || root == nil {
		return nil
	}
	assertion := root
	if root.Tag == "Response" && root.NamespaceURI() == p {
		if root.SelectAttrValue("Destination", "") != sp.cfg.AssertionConsumerServiceURL || root.SelectAttrValue("InResponseTo", "") != request {
			return nil
		}
		status := verifiedChild(verifiedChild(root, p, "Status"), p, "StatusCode")
		if status == nil || status.SelectAttrValue("Value", "") != "urn:oasis:names:tc:SAML:2.0:status:Success" {
			return nil
		}
		assertion = verifiedChild(root, a, "Assertion")
	}
	if assertion == nil || assertion.Tag != "Assertion" || assertion.NamespaceURI() != a {
		return nil
	}
	issuer := elementText(verifiedChild(assertion, a, "Issuer"))
	if issuer == "" {
		return nil
	}
	if root != assertion {
		issuers := verifiedChildren(root, a, "Issuer")
		if len(issuers) > 1 || len(issuers) == 1 && elementText(issuers[0]) != issuer {
			return nil
		}
	}
	subject := verifiedChild(assertion, a, "Subject")
	confirmation := verifiedChild(subject, a, "SubjectConfirmation")
	if confirmation == nil || confirmation.SelectAttrValue("Method", "") != "urn:oasis:names:tc:SAML:2.0:cm:bearer" {
		return nil
	}
	data := verifiedChild(confirmation, a, "SubjectConfirmationData")
	if data == nil || data.SelectAttrValue("InResponseTo", "") != request ||
		data.SelectAttrValue("Recipient", "") != sp.cfg.AssertionConsumerServiceURL || !validEidasWindow(data, now) {
		return nil
	}
	conditions := verifiedChild(assertion, a, "Conditions")
	if !validEidasWindow(conditions, now) {
		return nil
	}
	restrictions := verifiedChildren(conditions, a, "AudienceRestriction")
	if len(restrictions) == 0 {
		return nil
	}
	for _, restriction := range restrictions {
		match := false
		for _, audience := range verifiedChildren(restriction, a, "Audience") {
			match = match || elementText(audience) == sp.cfg.EntityID
		}
		if !match {
			return nil
		}
	}
	var ref *etree.Element
	for _, statement := range verifiedChildren(assertion, a, "AttributeStatement") {
		for _, attr := range verifiedChildren(statement, a, "Attribute") {
			if attr.SelectAttrValue("Name", "") != AttrPersonIdentifier {
				continue
			}
			if ref != nil {
				return nil
			}
			ref = attr
		}
	}
	person := elementText(verifiedChild(ref, a, "AttributeValue"))
	fields := strings.SplitN(person, "/", 3)
	if len(fields) != 3 || len(fields[0]) != 2 || len(fields[1]) != 2 || fields[2] == "" || len(person) > 1024 {
		return nil
	}
	authn := verifiedChild(assertion, a, "AuthnStatement")
	if authn == nil {
		return nil
	}
	instant, err := time.Parse(time.RFC3339, authn.SelectAttrValue("AuthnInstant", ""))
	assurance := elementText(verifiedChild(verifiedChild(authn, a, "AuthnContext"), a, "AuthnContextClassRef"))
	required := eidasAssuranceRank(sp.cfg.RequestedLoA)
	if err != nil || instant.After(now) || required == 0 || eidasAssuranceRank(assurance) < required {
		return nil
	}
	return &VerifiedIdentity{Issuer: issuer, PersonIdentifier: person, Assurance: assurance, AuthenticatedAt: instant}
}

func validEidasWindow(element *etree.Element, now time.Time) bool {
	if element == nil {
		return false
	}
	end, err := time.Parse(time.RFC3339, element.SelectAttrValue("NotOnOrAfter", ""))
	if err != nil || !now.Before(end) {
		return false
	}
	if val := element.SelectAttrValue("NotBefore", ""); val != "" {
		start, err := time.Parse(time.RFC3339, val)
		return err == nil && !start.After(now)
	}
	return true
}

func eidasAssuranceRank(loa string) int {
	switch loa {
	case LoALow:
		return 1
	case LoASubstantial:
		return 2
	case LoAHigh:
		return 3
	default:
		return 0
	}
}
