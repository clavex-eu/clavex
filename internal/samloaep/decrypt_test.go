package samloaep

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/crewjam/saml/xmlenc"
	"github.com/stretchr/testify/require"
)

// Standard-library encryption, never the decoder or upstream XML encryptor.
func fixture(t *testing.T, k *rsa.PrivateKey, uri string, hash, mgf crypto.Hash, label []byte, explicit bool) *etree.Element {
	t.Helper()
	value, err := rsa.EncryptOAEPWithOptions(rand.Reader, &k.PublicKey, []byte("0123456789abcdef"), &rsa.OAEPOptions{Hash: hash, MGFHash: mgf, Label: label})
	require.NoError(t, err)
	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromString(`<e:EncryptedKey xmlns:e="http://www.w3.org/2001/04/xmlenc#" xmlns:d="http://www.w3.org/2000/09/xmldsig#" xmlns:m="http://www.w3.org/2009/xmlenc11#"><e:EncryptionMethod/><e:CipherData><e:CipherValue/></e:CipherData></e:EncryptedKey>`))
	el := doc.Root()
	method := el.FindElement("./e:EncryptionMethod")
	method.CreateAttr("Algorithm", uri)
	if explicit || hash != crypto.SHA1 {
		h := sha1URI
		if hash == crypto.SHA256 {
			h = sha256URI
		}
		method.CreateElement("d:DigestMethod").CreateAttr("Algorithm", h)
	}
	if uri == oaep2009 && (explicit || mgf != crypto.SHA1) {
		h := mgf1sha1URI
		if mgf == crypto.SHA256 {
			h = mgf1sha256URI
		}
		method.CreateElement("m:MGF").CreateAttr("Algorithm", h)
	}
	if label != nil {
		method.CreateElement("e:OAEPparams").SetText(base64.StdEncoding.EncodeToString(label))
	}
	el.FindElement("./e:CipherData/e:CipherValue").SetText(base64.StdEncoding.EncodeToString(value))
	return el
}
func mutateAlgorithm(el *etree.Element, uri string) {
	el.FindElement("./e:EncryptionMethod").SelectAttr("Algorithm").Value = uri
}

func TestIndependentOAEPHashAndMGFProfiles(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	profiles := []struct {
		name, uri string
		hash, mgf crypto.Hash
	}{{"2001-SHA1", oaep2001, crypto.SHA1, crypto.SHA1}, {"2001-SHA256-MGF1SHA1", oaep2001, crypto.SHA256, crypto.SHA1}, {"2009-SHA1-MGF1SHA1", oaep2009, crypto.SHA1, crypto.SHA1}, {"2009-SHA1-MGF1SHA256", oaep2009, crypto.SHA1, crypto.SHA256}, {"2009-SHA256-MGF1SHA1", oaep2009, crypto.SHA256, crypto.SHA1}, {"2009-SHA256-MGF1SHA256", oaep2009, crypto.SHA256, crypto.SHA256}}
	for _, p := range profiles {
		for _, explicit := range []bool{false, true} {
			for _, label := range [][]byte{nil, {0, 255, 1, 32, 10}} {
				name := p.name
				if explicit {
					name += "-explicit"
				} else {
					name += "-defaults"
				}
				if label != nil {
					name += "-label"
				}
				t.Run(name, func(t *testing.T) {
					el := fixture(t, key, p.uri, p.hash, p.mgf, label, explicit)
					plain, err := xmlenc.Decrypt(key, el)
					require.NoError(t, err)
					require.Equal(t, []byte("0123456789abcdef"), plain)
				})
			}
		}
	}
}

func TestOAEPRejectsIncorrectParametersAndTampering(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	cases := map[string]func(*etree.Element){
		"RSA15": func(e *etree.Element) {
			mutateAlgorithm(e, encNS+"rsa-1_5")
			v, err := rsa.EncryptPKCS1v15(rand.Reader, &key.PublicKey, []byte("0123456789abcdef")) //nolint:staticcheck // SA1019: intentional forbidden RSA1_5 ciphertext; this negative test requires rejection before decryption.
			require.NoError(t, err)
			e.FindElement("./e:CipherData/e:CipherValue").SetText(base64.StdEncoding.EncodeToString(v))
		},
		"unknown transport": func(e *etree.Element) { mutateAlgorithm(e, "urn:unapproved") },
		"legacy nonstandard SHA256 URI": func(e *etree.Element) {
			e.FindElement("./e:EncryptionMethod/d:DigestMethod").SelectAttr("Algorithm").Value = dsNS + "sha256"
		},
		"unsupported digest": func(e *etree.Element) {
			e.FindElement("./e:EncryptionMethod/d:DigestMethod").SelectAttr("Algorithm").Value = encNS + "sha512"
		},
		"empty digest": func(e *etree.Element) { e.FindElement("./e:EncryptionMethod/d:DigestMethod").RemoveAttr("Algorithm") },
		"duplicate digest": func(e *etree.Element) {
			m := e.FindElement("./e:EncryptionMethod")
			m.AddChild(m.FindElement("./d:DigestMethod").Copy())
		},
		"wrong digest namespace": func(e *etree.Element) { e.FindElement("./e:EncryptionMethod/d:DigestMethod").Space = "e" },
		"digest mismatch": func(e *etree.Element) {
			e.FindElement("./e:EncryptionMethod/d:DigestMethod").SelectAttr("Algorithm").Value = sha1URI
		},
		"unsupported MGF": func(e *etree.Element) {
			e.FindElement("./e:EncryptionMethod/m:MGF").SelectAttr("Algorithm").Value = enc11NS + "mgf1sha512"
		},
		"empty MGF": func(e *etree.Element) { e.FindElement("./e:EncryptionMethod/m:MGF").RemoveAttr("Algorithm") },
		"duplicate MGF": func(e *etree.Element) {
			m := e.FindElement("./e:EncryptionMethod")
			m.AddChild(m.FindElement("./m:MGF").Copy())
		},
		"MGF mismatch": func(e *etree.Element) {
			e.FindElement("./e:EncryptionMethod/m:MGF").SelectAttr("Algorithm").Value = mgf1sha256URI
		},
		"wrong MGF namespace":      func(e *etree.Element) { e.FindElement("./e:EncryptionMethod/m:MGF").Space = "e" },
		"MGF forbidden under 2001": func(e *etree.Element) { mutateAlgorithm(e, oaep2001) },
		"unknown parameter": func(e *etree.Element) {
			e.FindElement("./e:EncryptionMethod").CreateElement("e:KeySize").SetText("2048")
		},
		"duplicate method":       func(e *etree.Element) { e.AddChild(e.FindElement("./e:EncryptionMethod").Copy()) },
		"wrong method namespace": func(e *etree.Element) { e.FindElement("./e:EncryptionMethod").Space = "d" },
		"duplicate label": func(e *etree.Element) {
			m := e.FindElement("./e:EncryptionMethod")
			m.CreateElement("e:OAEPparams")
			m.CreateElement("e:OAEPparams")
		},
		"invalid label": func(e *etree.Element) {
			e.FindElement("./e:EncryptionMethod").CreateElement("e:OAEPparams").SetText("!")
		},
		"oversized label": func(e *etree.Element) {
			e.FindElement("./e:EncryptionMethod").CreateElement("e:OAEPparams").SetText(base64.StdEncoding.EncodeToString(make([]byte, 1025)))
		},
		"label mismatch": func(e *etree.Element) {
			e.FindElement("./e:EncryptionMethod").CreateElement("e:OAEPparams").SetText("YQ==")
		},
		"ciphertext tampered": func(e *etree.Element) {
			v := e.FindElement("./e:CipherData/e:CipherValue")
			b, err := base64.StdEncoding.DecodeString(v.Text())
			require.NoError(t, err)
			b[0] ^= 1
			v.SetText(base64.StdEncoding.EncodeToString(b))
		},
		"ciphertext truncated":      func(e *etree.Element) { e.FindElement("./e:CipherData/e:CipherValue").SetText("YQ==") },
		"invalid ciphertext base64": func(e *etree.Element) { e.FindElement("./e:CipherData/e:CipherValue").SetText("!") },
		"duplicate CipherValue":     func(e *etree.Element) { d := e.FindElement("./e:CipherData"); d.AddChild(d.ChildElements()[0].Copy()) },
		"foreign CipherValue":       func(e *etree.Element) { e.FindElement("./e:CipherData/e:CipherValue").Space = "d" },
		"duplicate CipherData":      func(e *etree.Element) { e.AddChild(e.FindElement("./e:CipherData").Copy()) },
		"wrong key certificate": func(e *etree.Element) {
			tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
			der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &other.PublicKey, other)
			require.NoError(t, err)
			e.CreateElement("d:KeyInfo").CreateElement("d:X509Data").CreateElement("d:X509Certificate").SetText(base64.StdEncoding.EncodeToString(der))
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			el := fixture(t, key, oaep2009, crypto.SHA256, crypto.SHA1, nil, true)
			mutate(el)
			plain, err := xmlenc.Decrypt(key, el)
			require.Error(t, err)
			require.Nil(t, plain)
		})
	}
	t.Run("2001 never retries coupled SHA256 MGF", func(t *testing.T) {
		el := fixture(t, key, oaep2001, crypto.SHA256, crypto.SHA256, nil, true)
		plain, err := xmlenc.Decrypt(key, el)
		require.Error(t, err)
		require.Nil(t, plain)
	})
	t.Run("incorrect possession key", func(t *testing.T) {
		el := fixture(t, key, oaep2009, crypto.SHA256, crypto.SHA1, nil, true)
		plain, err := xmlenc.Decrypt(other, el)
		require.Error(t, err)
		require.Nil(t, plain)
	})
	t.Run("nil configured key", func(t *testing.T) {
		el := fixture(t, key, oaep2009, crypto.SHA256, crypto.SHA1, nil, true)
		var nilKey *rsa.PrivateKey
		plain, err := xmlenc.Decrypt(nilKey, el)
		require.Error(t, err)
		require.Nil(t, plain)
	})
	t.Run("no remote CipherReference or key retrieval", func(t *testing.T) {
		var calls atomic.Int64
		s := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
		defer s.Close()
		el := fixture(t, key, oaep2009, crypto.SHA256, crypto.SHA1, nil, true)
		data := el.FindElement("./e:CipherData")
		data.RemoveChild(data.ChildElements()[0])
		data.CreateElement("e:CipherReference").CreateAttr("URI", s.URL)
		_, err := xmlenc.Decrypt(key, el)
		require.Error(t, err)
		require.Zero(t, calls.Load())
	})
}

func TestConcurrentOAEPSameEnvelopeHasNoSharedMutation(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	el := fixture(t, key, oaep2009, crypto.SHA256, crypto.SHA1, nil, true)
	d := etree.NewDocument()
	d.SetRoot(el)
	before, err := d.WriteToBytes()
	require.NoError(t, err)
	var group sync.WaitGroup
	failed := make(chan bool, 32)
	for i := 0; i < 32; i++ {
		group.Add(1)
		go func() {
			defer group.Done()
			plain, err := xmlenc.Decrypt(key, el)
			failed <- err != nil || !bytes.Equal(plain, []byte("0123456789abcdef"))
		}()
	}
	group.Wait()
	close(failed)
	for bad := range failed {
		require.False(t, bad)
	}
	after, err := d.WriteToBytes()
	require.NoError(t, err)
	require.Equal(t, before, after)
}
