package swedenconnect

import (
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"strings"
	"time"

	"github.com/beevik/etree"
	"github.com/crewjam/saml"
)

const (
	MetadataLimit = 5 << 20
	metadataNS    = "urn:oasis:names:tc:SAML:2.0:metadata"
)

// VerifyFeed authenticates the aggregate and extracts one IdP from the signed
// node. A Pin must be provisioned independently of the downloaded feed.
func VerifyFeed(raw []byte, pin *x509.Certificate, id string, now time.Time) (IdPTrust, error) {
	bad := errors.New("invalid Sweden Connect federation metadata")
	root, _, err := parseBoundedXML(raw, MetadataLimit, 100000)
	if err != nil || !is(root, metadataNS, "EntitiesDescriptor") || !httpsURL(id) {
		return IdPTrust{}, bad
	}
	// DIGG signs the entire aggregate using an empty URI (no ID attribute).
	ref := ""
	info := one(one(root, sigNS, "Signature"), sigNS, "SignedInfo")
	if id := attr(root, "ID"); id != "" && attr(one(info, sigNS, "Reference"), "URI") == "#"+id {
		ref = "#" + id
	}
	root, err = verifySignedReference(root, []*x509.Certificate{pin}, ref)
	if err != nil {
		return IdPTrust{}, err
	}
	until := timestamp(root, "validUntil")
	if !now.Before(until) {
		return IdPTrust{}, bad
	}
	type match struct {
		entity *etree.Element
		expiry time.Time
	}
	var matches []match
	var visit func(*etree.Element, time.Time)
	visit = func(node *etree.Element, expiry time.Time) {
		if s := attr(node, "validUntil"); s != "" {
			t := timestamp(node, "validUntil")
			if t.Before(expiry) {
				expiry = t
			}
		}
		if is(node, metadataNS, "EntityDescriptor") {
			if attr(node, "entityID") == id {
				matches = append(matches, match{node, expiry})
			}
			return
		}
		for _, child := range node.ChildElements() {
			if is(child, metadataNS, "EntitiesDescriptor") || is(child, metadataNS, "EntityDescriptor") {
				visit(child, expiry)
			}
		}
	}
	visit(root, until)
	if len(matches) != 1 || !now.Before(matches[0].expiry) {
		return IdPTrust{}, bad
	}
	return extractIDPTrust(matches[0].entity, id, matches[0].expiry, now)
}

// VerifyPinnedDescriptor verifies one independently pinned enterprise
// EntityDescriptor. A refreshed document with different bytes needs approval.
func VerifyPinnedDescriptor(raw []byte, pin [32]byte, id string, now time.Time) (IdPTrust, error) {
	digest := sha256.Sum256(raw)
	if subtle.ConstantTimeCompare(pin[:], digest[:]) != 1 || !validEntityID(id, true) {
		return IdPTrust{}, errors.New("metadata pin or issuer mismatch")
	}
	root, _, err := parseBoundedXML(raw, MetadataLimit, 100000)
	if err != nil || !is(root, metadataNS, "EntityDescriptor") || attr(root, "entityID") != id {
		return IdPTrust{}, errors.New("expected one matching IdP EntityDescriptor")
	}
	expiry := now.Add(7 * 24 * time.Hour)
	if v := attr(root, "validUntil"); v != "" {
		if received := timestamp(root, "validUntil"); received.Before(expiry) {
			expiry = received
		}
	}
	return extractIDPTrust(root, id, expiry, now)
}

func extractIDPTrust(entity *etree.Element, id string, expiry, now time.Time) (IdPTrust, error) {
	bad := errors.New("invalid IdP SAML metadata")
	role := one(entity, metadataNS, "IDPSSODescriptor")
	if role == nil || !strings.Contains(" "+attr(role, "protocolSupportEnumeration")+" ", " "+protocolNS+" ") {
		return IdPTrust{}, bad
	}
	if v := attr(role, "validUntil"); v != "" && timestamp(role, "validUntil").Before(expiry) {
		expiry = timestamp(role, "validUntil")
	}
	trust := IdPTrust{EntityID: id, ValidUntil: expiry}
	for _, sso := range named(role, metadataNS, "SingleSignOnService") {
		if attr(sso, "Binding") != saml.HTTPRedirectBinding {
			continue
		}
		url := attr(sso, "Location")
		if trust.RedirectSSO != "" || !httpsURL(url) {
			return IdPTrust{}, bad
		}
		trust.RedirectSSO = url
	}
	seen := make(map[string]bool)
	for _, key := range named(role, metadataNS, "KeyDescriptor") {
		if use := attr(key, "use"); use != "" && use != "signing" {
			continue
		}
		data := one(one(key, sigNS, "KeyInfo"), sigNS, "X509Data")
		for _, node := range named(data, sigNS, "X509Certificate") {
			der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(textValue(node)), ""))
			if err != nil {
				return IdPTrust{}, bad
			}
			cert, err := x509.ParseCertificate(der)
			if err != nil || !allowedSigningCert(cert) {
				return IdPTrust{}, bad
			}
			if !seen[string(der)] {
				seen[string(der)] = true
				trust.SigningCertificates = append(trust.SigningCertificates, cert)
			}
		}
	}
	if !now.Before(trust.ValidUntil) || trust.RedirectSSO == "" || len(trust.SigningCertificates) == 0 || len(trust.SigningCertificates) > 8 {
		return IdPTrust{}, bad
	}
	return trust, nil
}
