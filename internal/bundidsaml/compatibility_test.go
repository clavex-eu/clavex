package bundidsaml

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/clavex-eu/clavex/internal/spid"
	saml "github.com/crewjam/saml"
	dsig "github.com/russellhaering/goxmldsig"
	"github.com/stretchr/testify/require"
)

// Encryption is constructed independently with crypto/*, not the dependency's
// encryptor. All keys are fresh in-memory laboratory keys, never shipped fixtures.
func TestSAMLCompatibilityEncryptedAssertions(t *testing.T) {
	idpKey, idpCert, _, _, err := GenerateCert()
	require.NoError(t, err)
	spKey, spCert, _, _, err := GenerateCert()
	require.NoError(t, err)
	wrongKey, _, _, _, err := GenerateCert()
	require.NoError(t, err)
	const entity = "https://sp.invalid/metadata"
	const acs = "https://sp.invalid/acs"
	const issuer = "https://idp.invalid"
	bund, err := New(&SPConfig{EntityID: entity, ACSURL: acs, PrivateKey: spKey, Certificate: spCert})
	require.NoError(t, err)
	italian, err := spid.New(&spid.SPConfig{EntityID: entity, ACSURL: acs, PrivateKey: spKey, Certificate: spCert})
	require.NoError(t, err)
	parsers := map[string]func(string) (string, error){
		"BundID": func(raw string) (string, error) {
			id, err := bund.ParseResponse(raw, "_request", idpCert, issuer)
			if err != nil {
				return "", err
			}
			return id.Sub, nil
		},
		"SPID": func(raw string) (string, error) {
			id, err := italian.ParseResponse(raw, "_request", idpCert, issuer)
			if err != nil {
				return "", err
			}
			return id.SpidCode, nil
		},
	}
	for provider, parse := range parsers {
		t.Run(provider, func(t *testing.T) {
			for _, name := range []string{"plaintext", "OAEP GCM", "OAEP CBC", "legacy OAEP GCM", "legacy OAEP CBC", "RSA15 CBC", "wrong possession key", "unsigned encrypted", "invalid signature", "wrong audience", "missing audience", "missing bearer", "wrong recipient", "wrong request", "expired", "future", "wrong issuer", "wrong response issuer", "wrong both issuers", "tampered ciphertext"} {
				t.Run(name, func(t *testing.T) {
					now := time.Now().UTC()
					a := &saml.Assertion{ID: "_assertion", Version: "2.0", IssueInstant: now, Issuer: saml.Issuer{Value: issuer}, Subject: &saml.Subject{NameID: &saml.NameID{Value: "verified-user"}, SubjectConfirmations: []saml.SubjectConfirmation{{Method: "urn:oasis:names:tc:SAML:2.0:cm:bearer", SubjectConfirmationData: &saml.SubjectConfirmationData{Recipient: acs, InResponseTo: "_request", NotOnOrAfter: now.Add(time.Minute)}}}}, Conditions: &saml.Conditions{NotBefore: now.Add(-time.Minute), NotOnOrAfter: now.Add(time.Minute), AudienceRestrictions: []saml.AudienceRestriction{{Audience: saml.Audience{Value: entity}}}}}
					switch name {
					case "wrong audience":
						a.Conditions.AudienceRestrictions[0].Audience.Value = "https://other.invalid"
					case "missing audience":
						a.Conditions.AudienceRestrictions = nil
					case "missing bearer":
						a.Subject.SubjectConfirmations = nil
					case "wrong recipient":
						a.Subject.SubjectConfirmations[0].SubjectConfirmationData.Recipient = "https://other.invalid/acs"
					case "wrong request":
						a.Subject.SubjectConfirmations[0].SubjectConfirmationData.InResponseTo = "_other"
					case "expired":
						a.Conditions.NotOnOrAfter = now.Add(-time.Hour)
					case "future":
						a.Conditions.NotBefore = now.Add(time.Hour)
					case "wrong issuer", "wrong both issuers":
						a.Issuer.Value = "https://unregistered-idp.invalid"
					}
					el := a.Element()
					attribute := el.CreateElement("saml:AttributeStatement").CreateElement("saml:Attribute")
					attribute.CreateAttr("Name", "spidCode")
					attribute.CreateElement("saml:AttributeValue").SetText("verified-user")
					if name != "unsigned encrypted" {
						signer := dsig.NewDefaultSigningContext(dsig.TLSCertKeyStore(tls.Certificate{Certificate: [][]byte{idpCert.Raw}, PrivateKey: idpKey}))
						signer.IdAttribute = "ID"
						signer.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
						el, err = signer.SignEnveloped(el)
						require.NoError(t, err)
					}
					if name == "invalid signature" {
						el.FindElement("./saml:Subject/saml:NameID").SetText("attacker")
					}
					responseIssuer := issuer
					if name == "wrong response issuer" || name == "wrong both issuers" {
						responseIssuer = "https://unregistered-idp.invalid"
					}
					response := (&saml.Response{ID: "_response", Version: "2.0", IssueInstant: now, InResponseTo: "_request", Destination: acs, Issuer: &saml.Issuer{Value: responseIssuer}, Status: saml.Status{StatusCode: saml.StatusCode{Value: saml.StatusSuccess}}}).Element()
					if name != "plaintext" {
						doc := etree.NewDocument()
						doc.SetRoot(el)
						plaintext, err := doc.WriteToBytes()
						require.NoError(t, err)
						key := spKey
						if name == "wrong possession key" {
							key = wrongKey
						}
						el = encryptCompatibilityAssertion(t, plaintext, &key.PublicKey, strings.HasSuffix(name, "CBC"), name == "RSA15 CBC", strings.HasPrefix(name, "legacy OAEP"))
						if name == "tampered ciphertext" {
							v := el.FindElement("./xenc:EncryptedData/xenc:CipherData/xenc:CipherValue")
							b, err := base64.StdEncoding.DecodeString(v.Text())
							require.NoError(t, err)
							b[len(b)-1] ^= 1
							v.SetText(base64.StdEncoding.EncodeToString(b))
						}
					}
					response.AddChild(el)
					doc := etree.NewDocument()
					doc.SetRoot(response)
					raw, err := doc.WriteToBytes()
					require.NoError(t, err)
					subject, err := parse(base64.StdEncoding.EncodeToString(raw))
					var invalid *saml.InvalidResponseError
					if errors.As(err, &invalid) {
						t.Logf("SAML_VALIDATION %v", invalid.PrivateErr)
					}
					if name == "plaintext" || strings.Contains(name, "OAEP") {
						require.NoError(t, err)
						require.Equal(t, "verified-user", subject)
					} else {
						require.Error(t, err)
						require.Empty(t, subject)
					}
				})
			}
		})
	}
}

func encryptCompatibilityAssertion(t *testing.T, plaintext []byte, pub *rsa.PublicKey, cbc, rsa15, legacyOAEP bool) *etree.Element {
	t.Helper()
	key := make([]byte, 16)
	_, err := rand.Read(key)
	require.NoError(t, err)
	block, err := aes.NewCipher(key)
	require.NoError(t, err)
	var ciphertext []byte
	algorithm := "http://www.w3.org/2009/xmlenc11#aes128-gcm"
	if cbc {
		algorithm = "http://www.w3.org/2001/04/xmlenc#aes128-cbc"
		iv := make([]byte, block.BlockSize())
		_, err = rand.Read(iv)
		require.NoError(t, err)
		n := block.BlockSize() - len(plaintext)%block.BlockSize()
		padded := append(append([]byte{}, plaintext...), bytes.Repeat([]byte{byte(n)}, n)...)
		ciphertext = append(iv, make([]byte, len(padded))...)
		cipher.NewCBCEncrypter(block, iv).CryptBlocks(ciphertext[len(iv):], padded)
	} else {
		gcm, err := cipher.NewGCM(block)
		require.NoError(t, err)
		iv := make([]byte, gcm.NonceSize())
		_, err = rand.Read(iv)
		require.NoError(t, err)
		ciphertext = append(iv, gcm.Seal(nil, iv, plaintext, nil)...)
	}
	transport := "http://www.w3.org/2009/xmlenc11#rsa-oaep"
	var wrapped []byte
	switch {
	case rsa15:
		transport = "http://www.w3.org/2001/04/xmlenc#rsa-1_5"
		wrapped, err = rsa.EncryptPKCS1v15(rand.Reader, pub, key) //nolint:staticcheck // SA1019: intentional forbidden RSA1_5 ciphertext; negative fixture must verify its rejection.
	case legacyOAEP:
		transport = "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p"
		wrapped, err = rsa.EncryptOAEP(sha1.New(), rand.Reader, pub, key, nil)
	default:
		wrapped, err = rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, key, nil)
	}
	require.NoError(t, err)
	root := etree.NewElement("saml:EncryptedAssertion")
	root.CreateAttr("xmlns:saml", "urn:oasis:names:tc:SAML:2.0:assertion")
	data := root.CreateElement("xenc:EncryptedData")
	data.CreateAttr("xmlns:xenc", "http://www.w3.org/2001/04/xmlenc#")
	data.CreateElement("xenc:EncryptionMethod").CreateAttr("Algorithm", algorithm)
	info := data.CreateElement("ds:KeyInfo")
	info.CreateAttr("xmlns:ds", "http://www.w3.org/2000/09/xmldsig#")
	ek := info.CreateElement("xenc:EncryptedKey")
	em := ek.CreateElement("xenc:EncryptionMethod")
	em.CreateAttr("Algorithm", transport)
	if !rsa15 && !legacyOAEP {
		em.CreateElement("ds:DigestMethod").CreateAttr("Algorithm", "http://www.w3.org/2001/04/xmlenc#sha256")
		em.CreateAttr("xmlns:xenc11", "http://www.w3.org/2009/xmlenc11#")
		em.CreateElement("xenc11:MGF").CreateAttr("Algorithm", "http://www.w3.org/2009/xmlenc11#mgf1sha256")
	}
	ek.CreateElement("xenc:CipherData").CreateElement("xenc:CipherValue").SetText(base64.StdEncoding.EncodeToString(wrapped))
	data.CreateElement("xenc:CipherData").CreateElement("xenc:CipherValue").SetText(base64.StdEncoding.EncodeToString(ciphertext))
	return root
}

// Missing trusted material must fail before parsing or producing any identity.
func TestSAMLRequiresTrustedIssuerMaterial(t *testing.T) {
	_, cert, _, _, err := GenerateCert()
	require.NoError(t, err)
	parsers := map[string]func(bool) error{
		"BundID": func(missingIssuer bool) error {
			sp := &ServiceProvider{}
			if missingIssuer {
				_, err := sp.ParseResponse("", "_request", cert, "")
				return err
			}
			_, err := sp.ParseResponse("", "_request", nil, "https://idp.invalid")
			return err
		},
		"SPID": func(missingIssuer bool) error {
			sp := &spid.ServiceProvider{}
			if missingIssuer {
				_, err := sp.ParseResponse("", "_request", cert, "")
				return err
			}
			_, err := sp.ParseResponse("", "_request", nil, "https://idp.invalid")
			return err
		},
	}
	for name, parse := range parsers {
		t.Run(name, func(t *testing.T) {
			t.Run("missing issuer", func(t *testing.T) {
				require.ErrorContains(t, parse(true), "trusted IdP issuer and signing certificate are required")
			})
			t.Run("missing certificate", func(t *testing.T) {
				require.ErrorContains(t, parse(false), "trusted IdP issuer and signing certificate are required")
			})
		})
	}
}
