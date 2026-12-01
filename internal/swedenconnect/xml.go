// Package swedenconnect contains the Sweden Connect bearer SP protocol profile.
package swedenconnect

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"io"
	"math/big"
	"strings"

	"github.com/beevik/etree"
	xrv "github.com/mattermost/xml-roundtrip-validator"
	dsig "github.com/russellhaering/goxmldsig"
)

const (
	assertionNS = "urn:oasis:names:tc:SAML:2.0:assertion"
	protocolNS  = "urn:oasis:names:tc:SAML:2.0:protocol"
	sigNS       = "http://www.w3.org/2000/09/xmldsig#"
	encNS       = "http://www.w3.org/2001/04/xmlenc#"
	exclusive   = "http://www.w3.org/2001/10/xml-exc-c14n#"
	sha256URI   = encNS + "sha256"
	maxXML      = 256 << 10
)

func parseXML(raw []byte) (*etree.Element, map[string]bool, error) {
	return parseBoundedXML(raw, maxXML, 4096)
}

func parseBoundedXML(raw []byte, size, maxNodes int) (*etree.Element, map[string]bool, error) {
	if len(raw) == 0 || len(raw) > size {
		return nil, nil, errors.New("invalid SAML XML size")
	}
	dec := xml.NewDecoder(bytes.NewReader(raw))
	depth, nodes := 0, 0
	ids := make(map[string]bool)
	for {
		token, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, nil, errors.New("invalid SAML XML")
		}
		switch node := token.(type) {
		case xml.Directive:
			return nil, nil, errors.New("XML directives forbidden")
		case xml.ProcInst:
			if node.Target != "xml" || nodes != 0 {
				return nil, nil, errors.New("XML processing instruction forbidden")
			}
		case xml.StartElement:
			depth++
			nodes++
			if depth > 32 || nodes > maxNodes || len(node.Attr) > 64 {
				return nil, nil, errors.New("SAML XML limits exceeded")
			}
			attrs := make(map[xml.Name]bool)
			for _, a := range node.Attr {
				if attrs[a.Name] {
					return nil, nil, errors.New("duplicate XML attribute")
				}
				attrs[a.Name] = true
				if strings.EqualFold(a.Name.Local, "id") {
					if a.Value == "" || ids[a.Value] {
						return nil, nil, errors.New("duplicate or empty XML ID")
					}
					ids[a.Value] = true
				}
			}
		case xml.EndElement:
			depth--
		}
	}
	if err := xrv.Validate(bytes.NewReader(raw)); err != nil {
		return nil, nil, errors.New("unsafe SAML serialization")
	}
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(raw); err != nil || doc.Root() == nil || len(doc.ChildElements()) != 1 {
		return nil, nil, errors.New("invalid SAML document")
	}
	return doc.Root(), ids, nil
}

func is(el *etree.Element, ns, tag string) bool {
	return el != nil && el.Tag == tag && el.NamespaceURI() == ns
}

func named(parent *etree.Element, ns, tag string) []*etree.Element {
	var result []*etree.Element
	if parent != nil {
		for _, child := range parent.ChildElements() {
			if is(child, ns, tag) {
				result = append(result, child)
			}
		}
	}
	return result
}

func one(parent *etree.Element, ns, tag string) *etree.Element {
	items := named(parent, ns, tag)
	if len(items) == 1 {
		return items[0]
	}
	return nil
}

func attr(node *etree.Element, key string) string {
	if node != nil {
		for _, a := range node.Attr {
			if a.Space == "" && a.Key == key {
				return a.Value
			}
		}
	}
	return ""
}

func allowedSigningCert(cert *x509.Certificate) bool {
	if cert == nil || cert.KeyUsage != 0 && cert.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return false
	}
	switch key := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		return key.N.BitLen() >= 2048
	case *ecdsa.PublicKey:
		switch key.Curve.Params().Name {
		case "P-256", "P-384", "P-521":
			return true
		}
	}
	return false
}

func signatureCount(el *etree.Element) int {
	if el == nil {
		return 0
	}
	count := 0
	if is(el, sigNS, "Signature") {
		count++
	}
	for _, child := range el.ChildElements() {
		count += signatureCount(child)
	}
	return count
}

func verifySigned(el *etree.Element, certs []*x509.Certificate) (*etree.Element, error) {
	id := attr(el, "ID")
	if id == "" {
		return nil, errors.New("SAML signature ID missing")
	}
	return verifySignedReference(el, certs, "#"+id)
}

func verifySignedReference(el *etree.Element, certs []*x509.Certificate, reference string) (*etree.Element, error) {
	verified, _, err := verifySignedBy(el, certs, reference)
	return verified, err
}

func verifySignedBy(el *etree.Element, certs []*x509.Certificate, reference string) (*etree.Element, *x509.Certificate, error) {
	return verifySignedNode(el, certs, reference, false)
}

func verifySignedNode(el *etree.Element, certs []*x509.Certificate, reference string, nestedAssertionSignature bool) (*etree.Element, *x509.Certificate, error) {
	count := 1
	if nestedAssertionSignature {
		count = 2
	}
	sig := one(el, sigNS, "Signature")
	info := one(sig, sigNS, "SignedInfo")
	ref := one(info, sigNS, "Reference")
	transform := one(ref, sigNS, "Transforms")
	if sig == nil || signatureCount(el) != count || ref == nil || ref.SelectAttr("URI") == nil || attr(ref, "URI") != reference ||
		attr(one(info, sigNS, "CanonicalizationMethod"), "Algorithm") != exclusive ||
		attr(one(ref, sigNS, "DigestMethod"), "Algorithm") != sha256URI {
		return nil, nil, errors.New("unsupported XML signature scope")
	}
	method := attr(one(info, sigNS, "SignatureMethod"), "Algorithm")
	switch method {
	case dsig.RSASHA256SignatureMethod, dsig.ECDSASHA256SignatureMethod:
	default:
		return nil, nil, errors.New("unsupported XML signature algorithm")
	}
	steps := named(transform, sigNS, "Transform")
	if len(steps) != 2 || len(transform.ChildElements()) != 2 ||
		attr(steps[0], "Algorithm") != sigNS+"enveloped-signature" ||
		attr(steps[1], "Algorithm") != exclusive || len(steps[0].ChildElements()) != 0 {
		return nil, nil, errors.New("unsupported XML signature transforms")
	}

	// Try each independently authenticated certificate. The library also
	// requires any embedded certificate to equal the supplied trust cert.
	for _, cert := range certs {
		if !allowedSigningCert(cert) {
			continue
		}
		candidate := el
		if method == dsig.ECDSASHA256SignatureMethod {
			key, ok := cert.PublicKey.(*ecdsa.PublicKey)
			if !ok {
				continue
			}
			candidate = withECDSASignatureDER(el, key)
			if candidate == nil {
				continue
			}
		}
		ctx := dsig.NewDefaultValidationContext(&dsig.MemoryX509CertificateStore{Roots: []*x509.Certificate{cert}})
		ctx.IdAttribute = "ID"
		if verified, err := ctx.Validate(candidate); err == nil {
			return verified, cert, nil
		}
	}
	return nil, nil, errors.New("untrusted SAML XML signature")
}

// XMLDSig carries fixed-width R||S, while the pinned Go verifier uses
// x509.CheckSignature and expects DER. Normalize only SignatureValue on a
// private copy. The enveloped transform excludes it from the reference digest.
func withECDSASignatureDER(el *etree.Element, key *ecdsa.PublicKey) *etree.Element {
	value := one(one(el, sigNS, "Signature"), sigNS, "SignatureValue")
	wire, err := base64.StdEncoding.DecodeString(strings.TrimSpace(textValue(value)))
	size := (key.Curve.Params().BitSize + 7) / 8
	if err != nil || len(wire) != 2*size {
		return nil
	}
	der, err := asn1.Marshal(struct{ R, S *big.Int }{
		new(big.Int).SetBytes(wire[:size]), new(big.Int).SetBytes(wire[size:]),
	})
	if err != nil {
		return nil
	}
	copy := el.Copy()
	one(one(copy, sigNS, "Signature"), sigNS, "SignatureValue").SetText(base64.StdEncoding.EncodeToString(der))
	return copy
}
