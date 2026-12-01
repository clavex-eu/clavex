package swedenconnect

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math/big"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/crewjam/saml/xmlenc"
	dsig "github.com/russellhaering/goxmldsig"
)

type claims struct {
	mu  sync.Mutex
	ids map[string]bool
}

func (c *claims) Claim(_ context.Context, _, _, request, assertion string, _ time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ids["request:"+request] || c.ids["assertion:"+assertion] {
		return errors.New("already claimed")
	}
	c.ids["request:"+request] = true
	c.ids["assertion:"+assertion] = true
	return nil
}

func credential(t *testing.T, usage x509.KeyUsage) (*rsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), KeyUsage: usage}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err = x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return key, cert
}

func sign(t *testing.T, el *etree.Element, key crypto.Signer, cert *x509.Certificate) *etree.Element {
	t.Helper()
	signer, err := dsig.NewSigningContext(key, [][]byte{cert.Raw})
	if err != nil {
		t.Fatal(err)
	}
	signer.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
	signer.IdAttribute = "ID"
	method := dsig.RSASHA256SignatureMethod
	if _, ok := key.(*ecdsa.PrivateKey); ok {
		method = dsig.ECDSASHA256SignatureMethod
	}
	if err := signer.SetSignatureMethod(method); err != nil {
		t.Fatal(err)
	}
	signed, err := signer.SignEnveloped(el)
	if err != nil {
		t.Fatal(err)
	}
	if ec, ok := key.(*ecdsa.PrivateKey); ok {
		value := one(one(signed, sigNS, "Signature"), sigNS, "SignatureValue")
		der, err := base64.StdEncoding.DecodeString(textValue(value))
		if err != nil {
			t.Fatal(err)
		}
		var rs struct{ R, S *big.Int }
		if _, err := asn1.Unmarshal(der, &rs); err != nil {
			t.Fatal(err)
		}
		size := (ec.Curve.Params().BitSize + 7) / 8
		wire := make([]byte, 2*size)
		rs.R.FillBytes(wire[:size])
		rs.S.FillBytes(wire[size:])
		value.SetText(base64.StdEncoding.EncodeToString(wire))
	}
	return signed
}

func read(t *testing.T, input string) *etree.Element {
	t.Helper()
	doc := etree.NewDocument()
	if err := doc.ReadFromString(input); err != nil {
		t.Fatal(err)
	}
	return doc.Root()
}

func write(t *testing.T, el *etree.Element) []byte {
	t.Helper()
	doc := etree.NewDocument()
	doc.SetRoot(el)
	raw, err := doc.WriteToBytes()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestEncryptedResponse(t *testing.T) {
	key, cert := credential(t, x509.KeyUsageDigitalSignature)
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecTemplate := x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: cert.NotBefore, NotAfter: cert.NotAfter, KeyUsage: cert.KeyUsage}
	ecTemplate.SignatureAlgorithm = x509.ECDSAWithSHA256
	der, err := x509.CreateCertificate(rand.Reader, &ecTemplate, &ecTemplate, &ecKey.PublicKey, ecKey)
	if err != nil {
		t.Fatal(err)
	}
	ecCert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	sp, encCert := credential(t, x509.KeyUsageKeyEncipherment)
	other, otherCert := credential(t, x509.KeyUsageDigitalSignature)
	now := time.Now().UTC().Truncate(time.Second)
	ts := func(t time.Time) string { return t.Format(time.RFC3339) }
	request := Request{ID: "_request", Tenant: "qa", Application: "rp", EntityID: "https://sp.example.test/metadata",
		ACS: "https://sp.example.test/acs", Issuer: "https://idp.example.test/idp", Context: "urn:example:test", NameIDFormat: transient, IssuedAt: now}
	template := responsePolicy{Tenant: request.Tenant, Application: request.Application, EntityID: request.EntityID,
		ACS: request.ACS, Issuer: request.Issuer, SigningCertificates: []*x509.Certificate{otherCert, cert},
		TrustValidUntil: now.Add(time.Hour), DecryptionKey: sp}
	for _, tt := range []struct {
		name         string
		algorithm    xmlenc.BlockCipher
		digest       crypto.Hash
		signed, want bool
		bad          string
	}{
		{"CBC128 OAEP defaults", xmlenc.AES128CBC, crypto.SHA1, false, false, ""},
		{"CBC192 OAEP SHA256 MGF1SHA1", xmlenc.AES192CBC, crypto.SHA256, true, true, ""},
		{"CBC256", xmlenc.AES256CBC, crypto.SHA1, false, false, ""},
		{"GCM128", xmlenc.AES128GCM, crypto.SHA256, false, false, ""},
		{"ECDSA signature and persistent NameID", xmlenc.AES128CBC, crypto.SHA1, false, false, ""},
		{"missing decryption key", nil, 0, false, false, "missing key"},
		{"wrong decryption key", nil, 0, false, false, "wrong key"},
		{"required assertion signature", nil, 0, false, true, "signature required"},
		{"untrusted assertion signature", nil, 0, true, false, "inner signature"},
		{"untrusted response signature", nil, 0, false, false, "outer signature"},
		{"foreign tenant context", nil, 0, false, false, "tenant"},
		{"missing request", nil, 0, false, false, "request"},
		{"expired trust", nil, 0, false, false, "trust"},
		{"wrong receiving URL", nil, 0, false, false, "url"},
		{"wrong audience", nil, 0, false, false, "audience"},
		{"wrong recipient", nil, 0, false, false, "recipient"},
		{"wrong correlation", nil, 0, false, false, "correlation"},
		{"expired assertion", nil, 0, false, false, "expired"},
		{"unsupported transport", nil, 0, false, false, "transport"},
		{"malformed encrypted data", nil, 0, false, false, "ciphertext"},
		{"assertion ID collision", nil, 0, false, false, "id"},
		{"missing response signature", nil, 0, false, false, "unsigned"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p, req := template, request
			p.WantAssertionsSigned = tt.want
			useECDSA := tt.name == "ECDSA signature and persistent NameID"
			if useECDSA {
				req.NameIDFormat = PersistentNameID
				p.SigningCertificates = []*x509.Certificate{ecCert}
			}
			replay := &claims{ids: make(map[string]bool)}
			p.Replay = replay
			assertion := read(t, fmt.Sprintf(`<s:Assertion xmlns:s="%s" ID="_assertion" IssueInstant="%s" Version="2.0"><s:Issuer>%s</s:Issuer><s:Subject><s:NameID Format="%s">synthetic</s:NameID><s:SubjectConfirmation Method="%s"><s:SubjectConfirmationData Recipient="%s" InResponseTo="%s" NotOnOrAfter="%s"/></s:SubjectConfirmation></s:Subject><s:Conditions NotBefore="%s" NotOnOrAfter="%s"><s:AudienceRestriction><s:Audience>%s</s:Audience></s:AudienceRestriction></s:Conditions><s:AuthnStatement AuthnInstant="%s"><s:AuthnContext><s:AuthnContextClassRef>%s</s:AuthnContextClassRef></s:AuthnContext></s:AuthnStatement><s:AttributeStatement><s:Attribute Name="urn:example:test"><s:AttributeValue>synthetic</s:AttributeValue></s:Attribute></s:AttributeStatement></s:Assertion>`,
				assertionNS, ts(now), req.Issuer, req.NameIDFormat, bearer, req.ACS, req.ID, ts(now.Add(time.Minute)), ts(now), ts(now.Add(time.Minute)), req.EntityID, ts(now), req.Context))
			switch tt.bad {
			case "audience":
				one(one(one(assertion, assertionNS, "Conditions"), assertionNS, "AudienceRestriction"), assertionNS, "Audience").SetText("https://other.example.test/metadata")
			case "recipient":
				one(one(one(assertion, assertionNS, "Subject"), assertionNS, "SubjectConfirmation"), assertionNS, "SubjectConfirmationData").CreateAttr("Recipient", "https://other.example.test/acs")
			case "expired":
				one(assertion, assertionNS, "Conditions").CreateAttr("NotOnOrAfter", ts(now.Add(-time.Minute)))
			case "id":
				assertion.CreateAttr("ID", "_response")
			}
			if tt.signed {
				if tt.bad == "inner signature" {
					assertion = sign(t, assertion, other, otherCert)
					p.SigningCertificates = []*x509.Certificate{cert}
				} else {
					assertion = sign(t, assertion, key, cert)
				}
			}
			algorithm, digest := tt.algorithm, tt.digest
			if algorithm == nil {
				algorithm, digest = xmlenc.AES128CBC, crypto.SHA1
			}
			secret := make([]byte, algorithm.KeySize())
			if _, err := rand.Read(secret); err != nil {
				t.Fatal(err)
			}
			var encrypted *etree.Element
			if algorithm.Algorithm() == xmlenc.AES128GCM.Algorithm() {
				block, err := aes.NewCipher(secret)
				if err != nil {
					t.Fatal(err)
				}
				gcm, err := cipher.NewGCM(block)
				if err != nil {
					t.Fatal(err)
				}
				nonce := make([]byte, gcm.NonceSize())
				if _, err := rand.Read(nonce); err != nil {
					t.Fatal(err)
				}
				encrypted = read(t, `<x:EncryptedData xmlns:x="http://www.w3.org/2001/04/xmlenc#"><x:EncryptionMethod Algorithm="http://www.w3.org/2009/xmlenc11#aes128-gcm"/><x:CipherData><x:CipherValue/></x:CipherData></x:EncryptedData>`)
				sealed := gcm.Seal(append([]byte(nil), nonce...), nonce, write(t, assertion), nil)
				one(one(encrypted, encNS, "CipherData"), encNS, "CipherValue").SetText(base64.StdEncoding.EncodeToString(sealed))
			} else {
				var err error
				encrypted, err = algorithm.Encrypt(secret, write(t, assertion), nil)
				if err != nil {
					t.Fatal(err)
				}
			}
			encrypted.CreateAttr("Type", encNS+"Element")
			wrapped, err := rsa.EncryptOAEP(digest.New(), rand.Reader, &sp.PublicKey, secret, nil)
			if digest == crypto.SHA256 {
				// OpenSSL is an independent implementation that supports a distinct MGF digest.
				wrapped, err = opensslWrap(t, &sp.PublicKey, secret)
			}
			if err != nil {
				t.Fatal(err)
			}
			ki := encrypted.CreateElement("ds:KeyInfo")
			ki.CreateAttr("xmlns:ds", sigNS)
			ek := ki.CreateElement("xenc:EncryptedKey")
			ek.CreateAttr("xmlns:xenc", encNS)
			km := ek.CreateElement("xenc:EncryptionMethod")
			km.CreateAttr("Algorithm", oaepURI)
			if digest == crypto.SHA256 {
				km.CreateElement("ds:DigestMethod").CreateAttr("Algorithm", sha256URI)
			}
			ek.CreateElement("xenc:CipherData").CreateElement("xenc:CipherValue").SetText(base64.StdEncoding.EncodeToString(wrapped))
			data := read(t, fmt.Sprintf(`<p:Response xmlns:p="%s" xmlns:s="%s" Version="2.0" ID="_response" IssueInstant="%s" InResponseTo="%s" Destination="%s"><s:Issuer>%s</s:Issuer><p:Status><p:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></p:Status><s:EncryptedAssertion/></p:Response>`, protocolNS, assertionNS, ts(now), req.ID, req.ACS, req.Issuer))
			one(data, assertionNS, "EncryptedAssertion").AddChild(encrypted)
			receiving := req.ACS
			switch tt.bad {
			case "transport":
				km.CreateAttr("Algorithm", encNS+"rsa-1_5")
			case "ciphertext":
				one(one(encrypted, encNS, "CipherData"), encNS, "CipherValue").SetText("AA==")
			case "correlation":
				req.ID = "_unknown"
			case "missing key":
				p.DecryptionKey = nil
			case "wrong key":
				p.DecryptionKey = other
			case "tenant":
				req.Tenant = "other"
			case "request":
				req.ID = ""
			case "trust":
				p.TrustValidUntil = now
			case "url":
				receiving += "/different"
			}
			if tt.bad == "outer signature" {
				data = sign(t, data, other, otherCert)
				p.SigningCertificates = []*x509.Certificate{cert}
			} else if useECDSA {
				data = sign(t, data, ecKey, ecCert)
			} else if tt.bad != "unsigned" {
				data = sign(t, data, key, cert)
			}
			raw := write(t, data)
			if tt.name == "CBC192 OAEP SHA256 MGF1SHA1" {
				t.Run("independent XMLDSig", func(t *testing.T) {
					xmlsecVerify(t, cert, raw, "Response")
					xmlsecVerify(t, cert, write(t, assertion), "Assertion")
				})
			}
			if useECDSA {
				t.Run("independent ECDSA XMLDSig", func(t *testing.T) { xmlsecVerify(t, ecCert, raw, "Response") })
			}
			id, err := p.verifyResponse(t.Context(), raw, req, receiving)
			if tt.bad != "" {
				if err == nil || len(replay.ids) != 0 || id != (Identity{}) {
					t.Fatalf("expected rejection without claim, got %v", err)
				}
				return
			}
			if tt.name == "CBC128 OAEP defaults" {
				config := SP{Tenant: req.Tenant, Application: req.Application, EntityID: req.EntityID, ACS: req.ACS, SigningKey: key,
					SigningCertificate: cert, EncryptionKey: sp, EncryptionCertificate: encCert}
				trust := IdPTrust{EntityID: req.Issuer, ValidUntil: p.TrustValidUntil, SigningCertificates: p.SigningCertificates}
				applied, err := config.VerifyResponse(t.Context(), raw, req, receiving, trust, &claims{ids: make(map[string]bool)})
				if err != nil || applied != id {
					t.Fatalf("bound SP verifier: %v", err)
				}
			}
			if err != nil || id.NameID != "synthetic" || id.Context != req.Context || !id.AuthenticationTime.Equal(now) {
				t.Fatalf("unexpected verification result: %v", err)
			}
			if _, err := p.verifyResponse(t.Context(), raw, req, receiving); err == nil {
				t.Fatal("replay accepted")
			}
		})
	}
}

func TestUnsafeXML(t *testing.T) {
	for _, raw := range []string{`<!DOCTYPE x><x/>`, `<x ID="a"><y xml:id="a"/></x>`, strings.Repeat(" ", maxXML+1), `<x/><y/>`} {
		if _, _, err := parseXML([]byte(raw)); err == nil {
			t.Fatal("unsafe document accepted")
		}
	}
}

func TestRedirectAndMetadata(t *testing.T) {
	sk, sc := credential(t, x509.KeyUsageDigitalSignature)
	ek, ec := credential(t, x509.KeyUsageKeyEncipherment)
	sp := SP{Tenant: "qa", Application: "rp", EntityID: "https://sp.example.test/metadata",
		ACS: "https://sp.example.test/acs", SigningKey: sk, SigningCertificate: sc, EncryptionKey: ek, EncryptionCertificate: ec}
	ui := MetadataUI{Organization: "Synthetic", OrganizationDisplayName: "Synthetic", OrganizationURL: "https://sp.example.test",
		DisplayNameSV: "Lokalt test", DescriptionSV: "Lokalt test", LogoURL: "https://sp.example.test/logo",
		LogoWidth: 100, LogoHeight: 100, TechnicalEmail: "qa@example.test", SupportEmail: "qa@example.test"}
	metadata, err := sp.Metadata(ui, time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	t.Run("offline OASIS schema", func(t *testing.T) { validateMetadataSchema(t, metadata) })
	root, _, err := parseXML(metadata)
	if err != nil {
		t.Fatal(err)
	}
	ns := "urn:oasis:names:tc:SAML:2.0:metadata"
	role := one(root, ns, "SPSSODescriptor")
	keys := named(role, ns, "KeyDescriptor")
	acs := one(role, ns, "AssertionConsumerService")
	if attr(root, "entityID") != sp.EntityID || attr(acs, "Location") != sp.ACS || len(keys) != 2 ||
		attr(keys[0], "use") != "signing" || attr(keys[1], "use") != "encryption" ||
		textValue(one(one(one(keys[1], sigNS, "KeyInfo"), sigNS, "X509Data"), sigNS, "X509Certificate")) != base64.StdEncoding.EncodeToString(ec.Raw) {
		t.Fatal("metadata differs from runtime configuration")
	}
	dest := "https://idp.example.test/sso"
	redirect, request, err := sp.RedirectRequest(IdPTrust{EntityID: "https://idp.example.test/idp", RedirectSSO: dest, ValidUntil: time.Now().Add(time.Minute),
		SigningCertificates: []*x509.Certificate{sc}}, "urn:example:test", transient, "e7Axr_IBH0xUSk3NKcEA0g")
	if err != nil {
		t.Fatal(err)
	}
	signed, _, ok := strings.Cut(redirect.RawQuery, "&Signature=")
	signature, err := base64.StdEncoding.DecodeString(redirect.Query().Get("Signature"))
	digest := sha256.Sum256([]byte(signed))
	if !ok || err != nil || rsa.VerifyPKCS1v15(&sk.PublicKey, crypto.SHA256, digest[:], signature) != nil {
		t.Fatal("invalid Redirect signature")
	}
	wire, err := base64.StdEncoding.DecodeString(redirect.Query().Get("SAMLRequest"))
	if err != nil {
		t.Fatal(err)
	}
	in := flate.NewReader(bytes.NewReader(wire))
	defer in.Close()
	raw, err := io.ReadAll(in)
	if err != nil {
		t.Fatal(err)
	}
	a, _, err := parseXML(raw)
	if err != nil || attr(a, "AssertionConsumerServiceURL") != sp.ACS || attr(a, "Destination") != dest ||
		attr(a, "ID") != request.ID || textValue(one(a, assertionNS, "Issuer")) != sp.EntityID {
		t.Fatal("request differs from responder configuration")
	}
}
