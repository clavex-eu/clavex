// Package samloaep supplies the bounded XML Encryption RSA-OAEP profile used by
// Clavex's SAML readers. It does not verify signatures or select trust material.
package samloaep

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	_ "crypto/sha1" // XML Encryption's explicitly supported default digest/MGF.
	_ "crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"strings"

	"github.com/beevik/etree"
	"github.com/crewjam/saml/xmlenc"
)

const (
	encNS         = "http://www.w3.org/2001/04/xmlenc#"
	enc11NS       = "http://www.w3.org/2009/xmlenc11#"
	dsNS          = "http://www.w3.org/2000/09/xmldsig#"
	oaep2001      = encNS + "rsa-oaep-mgf1p"
	oaep2009      = enc11NS + "rsa-oaep"
	sha1URI       = dsNS + "sha1"
	sha256URI     = encNS + "sha256"
	mgf1sha1URI   = enc11NS + "mgf1sha1"
	mgf1sha256URI = enc11NS + "mgf1sha256"
)

// Registration is once-only Go package initialization, before requests start.
// There are no exported registration/configuration functions or request-time map
// writes. Both SAML reader packages import this same package. The upstream AES
// decryptors and original signed SAML XML remain unchanged.
func init() {
	xmlenc.RegisterDecrypter(decrypter{oaep2001})
	xmlenc.RegisterDecrypter(decrypter{oaep2009})
}

type decrypter struct{ algorithm string }

func (d decrypter) Algorithm() string { return d.algorithm }

func (d decrypter) Decrypt(key interface{}, el *etree.Element) ([]byte, error) {
	k, ok := key.(*rsa.PrivateKey)
	if !ok || k == nil || k.N == nil || k.D == nil {
		return nil, errors.New("SAML OAEP requires a configured RSA private key")
	}
	if el == nil || el.Tag != "EncryptedKey" || el.NamespaceURI() != encNS {
		return nil, errors.New("SAML OAEP requires an EncryptedKey")
	}
	method, err := child(el, encNS, "EncryptionMethod", true)
	if err != nil {
		return nil, err
	}
	options, err := parameters(method, d.algorithm)
	if err != nil {
		return nil, err
	}
	if err = checkKeyHint(el, k); err != nil {
		return nil, err
	}
	data, err := child(el, encNS, "CipherData", true)
	if err != nil {
		return nil, err
	}
	if len(data.ChildElements()) != 1 {
		return nil, errors.New("SAML OAEP requires one inline CipherValue")
	}
	value, err := child(data, encNS, "CipherValue", true)
	if err != nil {
		return nil, err
	}
	ciphertext, err := binary(value, k.Size())
	if err != nil || len(ciphertext) != k.Size() {
		return nil, errors.New("invalid SAML OAEP ciphertext")
	}
	// Both hashes are always explicit: Go's zero MGFHash defaults to Hash, whereas
	// XML Encryption defaults MGF independently to SHA1. Never retry another profile.
	plaintext, err := k.Decrypt(rand.Reader, ciphertext, options)
	if err != nil {
		return nil, errors.New("SAML OAEP decryption failed")
	}
	return plaintext, nil
}

func parameters(method *etree.Element, algorithm string) (*rsa.OAEPOptions, error) {
	if method == nil || method.NamespaceURI() != encNS || method.Tag != "EncryptionMethod" || !onlyAlgorithm(method) || method.SelectAttrValue("Algorithm", "") != algorithm || (algorithm != oaep2001 && algorithm != oaep2009) {
		return nil, errors.New("unsupported SAML key transport")
	}
	options := &rsa.OAEPOptions{Hash: crypto.SHA1, MGFHash: crypto.SHA1}
	seen := map[string]bool{}
	for _, el := range method.ChildElements() {
		kind := el.NamespaceURI() + ":" + el.Tag
		if seen[kind] {
			return nil, errors.New("duplicate SAML OAEP parameter")
		}
		seen[kind] = true
		switch {
		case el.NamespaceURI() == dsNS && el.Tag == "DigestMethod":
			if !onlyAlgorithm(el) || len(el.ChildElements()) != 0 || strings.TrimSpace(el.Text()) != "" {
				return nil, errors.New("invalid SAML OAEP digest")
			}
			switch el.SelectAttrValue("Algorithm", "") {
			case sha1URI:
				options.Hash = crypto.SHA1
			case sha256URI:
				options.Hash = crypto.SHA256
			default:
				return nil, errors.New("unsupported SAML OAEP digest")
			}
		case el.NamespaceURI() == enc11NS && el.Tag == "MGF":
			if algorithm != oaep2009 || !onlyAlgorithm(el) || len(el.ChildElements()) != 0 || strings.TrimSpace(el.Text()) != "" {
				return nil, errors.New("invalid SAML OAEP MGF")
			}
			switch el.SelectAttrValue("Algorithm", "") {
			case mgf1sha1URI:
				options.MGFHash = crypto.SHA1
			case mgf1sha256URI:
				options.MGFHash = crypto.SHA256
			default:
				return nil, errors.New("unsupported SAML OAEP MGF")
			}
		case el.NamespaceURI() == encNS && el.Tag == "OAEPparams":
			var err error
			options.Label, err = binary(el, 1024)
			if err != nil {
				return nil, errors.New("invalid SAML OAEP label")
			}
		default:
			return nil, errors.New("unsupported SAML OAEP parameter")
		}
	}
	if strings.TrimSpace(method.Text()) != "" {
		return nil, errors.New("invalid SAML OAEP parameters")
	}
	return options, nil
}

func child(parent *etree.Element, namespace, tag string, required bool) (*etree.Element, error) {
	var result *etree.Element
	for _, el := range parent.ChildElements() {
		if el.Tag == tag {
			if result != nil || el.NamespaceURI() != namespace {
				return nil, errors.New("ambiguous SAML encryption element")
			}
			result = el
		}
	}
	if required && result == nil {
		return nil, errors.New("missing SAML encryption element")
	}
	return result, nil
}

func onlyAlgorithm(el *etree.Element) bool {
	count := 0
	for _, a := range el.Attr {
		if a.Space == "xmlns" || (a.Space == "" && a.Key == "xmlns") {
			continue
		}
		if a.Space != "" || a.Key != "Algorithm" {
			return false
		}
		count++
	}
	return count == 1
}

func binary(el *etree.Element, max int) ([]byte, error) {
	if len(el.ChildElements()) != 0 || len(el.Text()) > max*16+4096 {
		return nil, errors.New("invalid SAML encryption binary value")
	}
	for _, a := range el.Attr {
		if a.Space != "xmlns" && !(a.Space == "" && a.Key == "xmlns") {
			return nil, errors.New("invalid SAML encryption binary attribute")
		}
	}
	value := strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, el.Text())
	b, err := base64.StdEncoding.Strict().DecodeString(value)
	if err != nil || len(b) > max {
		return nil, errors.New("invalid SAML encryption base64")
	}
	return b, nil
}

// Preserve the existing configured-key check for an optional X509 key hint.
// KeyName/IssuerSerial are informational only; never resolve keys or URLs from XML.
func checkKeyHint(el *etree.Element, key *rsa.PrivateKey) error {
	info, err := child(el, dsNS, "KeyInfo", false)
	if err != nil || info == nil {
		return err
	}
	for _, n := range info.ChildElements() {
		if n.NamespaceURI() != dsNS || (n.Tag != "X509Data" && n.Tag != "KeyName") {
			return errors.New("unsupported SAML key hint")
		}
	}
	data, err := child(info, dsNS, "X509Data", false)
	if err != nil || data == nil {
		return err
	}
	for _, n := range data.ChildElements() {
		if n.NamespaceURI() != dsNS || (n.Tag != "X509Certificate" && n.Tag != "X509IssuerSerial") {
			return errors.New("unsupported SAML X509 hint")
		}
	}
	// Preserve upstream's first-certificate hint semantics (a following chain is
	// not a new trust source). The configured private key is never selected by it.
	var certEl *etree.Element
	for _, n := range data.ChildElements() {
		if n.Tag == "X509Certificate" && certEl == nil {
			certEl = n
		}
	}
	if certEl == nil {
		return nil
	}
	der, err := binary(certEl, 16384)
	if err != nil {
		return err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return errors.New("invalid SAML key certificate")
	}
	public, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok || public.N.Cmp(key.N) != 0 || public.E != key.E {
		return errors.New("SAML key certificate does not match configured key")
	}
	return nil
}
