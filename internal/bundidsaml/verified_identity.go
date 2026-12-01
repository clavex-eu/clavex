package bundidsaml

import (
	"strings"
	"time"

	"github.com/crewjam/saml"
)

const persistentNameID = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"

type VerifiedIdentity struct {
	Subject, Format, NameQualifier, SPNameQualifier, Assurance string
	AuthenticatedAt                                            time.Time
}

func verifiedIdentity(assertion *saml.Assertion, issuer, audience, minimum string, now time.Time) *VerifiedIdentity {
	if assertion.Issuer.Value != issuer || len(assertion.AuthnStatements) != 1 {
		return nil
	}
	auth := assertion.AuthnStatements[0]
	if auth.AuthnContext.AuthnContextClassRef == nil || auth.AuthnInstant.IsZero() || auth.AuthnInstant.After(now) {
		return nil
	}
	value := auth.AuthnContext.AuthnContextClassRef.Value
	if bundAssuranceRank(value) < bundAssuranceRank(minimum) || bundAssuranceRank(value) == 0 {
		return nil
	}
	proof := &VerifiedIdentity{Assurance: value, AuthenticatedAt: auth.AuthnInstant}
	var present bool
	for _, stmt := range assertion.AttributeStatements {
		for _, attr := range stmt.Attributes {
			if attr.Name != AttrPersonIdentifier {
				continue
			}
			if present || len(attr.Values) != 1 {
				return nil
			}
			present = true
			proof.Subject, proof.Format = attr.Values[0].Value, AttrPersonIdentifier
		}
	}
	if present {
		parts := strings.SplitN(proof.Subject, "/", 3)
		if len(parts) != 3 || len(parts[0]) != 2 || len(parts[1]) != 2 || parts[2] == "" || len(proof.Subject) > 1024 {
			return nil
		}
		return proof
	}
	if assertion.Subject == nil || assertion.Subject.NameID == nil {
		return nil
	}
	n := assertion.Subject.NameID
	if n.Format != persistentNameID || n.Value == "" || len(n.Value) > 1024 || n.SPProvidedID != "" ||
		(n.NameQualifier != "" && n.NameQualifier != issuer) || (n.SPNameQualifier != "" && n.SPNameQualifier != audience) {
		return nil
	}
	proof.Subject, proof.Format = n.Value, n.Format
	proof.NameQualifier, proof.SPNameQualifier = issuer, audience
	return proof
}

func bundAssuranceRank(v string) int {
	switch v {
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
