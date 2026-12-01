package swedenconnect

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"strings"

	"github.com/beevik/etree"
	"github.com/crewjam/saml/xmlenc"
)

const oaepURI = encNS + "rsa-oaep-mgf1p"

var blockCiphers = map[string]xmlenc.BlockCipher{
	xmlenc.AES128CBC.Algorithm(): xmlenc.AES128CBC,
	xmlenc.AES192CBC.Algorithm(): xmlenc.AES192CBC,
	xmlenc.AES256CBC.Algorithm(): xmlenc.AES256CBC,
	xmlenc.AES128GCM.Algorithm(): xmlenc.AES128GCM,
}

func cipherValue(el *etree.Element) ([]byte, error) {
	data := one(el, encNS, "CipherData")
	value := one(data, encNS, "CipherValue")
	if value == nil || len(data.ChildElements()) != 1 || len(value.ChildElements()) != 0 {
		return nil, errors.New("unsupported XML cipher data")
	}
	collapsed := strings.NewReplacer(" ", "", "\t", "", "\n", "", "\r", "").Replace(value.Text())
	raw, err := base64.StdEncoding.Strict().DecodeString(collapsed)
	if err != nil || len(raw) == 0 {
		return nil, errors.New("invalid XML cipher value")
	}
	return raw, nil
}

// decryptAssertion accepts only ciphertext already authenticated by the
// Response signature. CBC cannot be exposed as a standalone decryption oracle.
func decryptAssertion(wrapper *etree.Element, key *rsa.PrivateKey) ([]byte, error) {
	if key == nil || key.N == nil || key.N.BitLen() < 2048 {
		return nil, errors.New("SP decryption key unavailable")
	}
	data := one(wrapper, encNS, "EncryptedData")
	if data == nil || len(wrapper.ChildElements()) != 1 || attr(data, "Type") != encNS+"Element" {
		return nil, errors.New("unsupported encrypted assertion structure")
	}
	method := one(data, encNS, "EncryptionMethod")
	keyInfo := one(data, sigNS, "KeyInfo")
	encryptedKey := one(keyInfo, encNS, "EncryptedKey")
	cipher := blockCiphers[attr(method, "Algorithm")]
	if cipher == nil || encryptedKey == nil || len(data.ChildElements()) != 3 ||
		len(method.ChildElements()) != 0 || len(keyInfo.ChildElements()) != 1 {
		return nil, errors.New("unsupported encrypted assertion algorithms or key structure")
	}
	keyMethod := one(encryptedKey, encNS, "EncryptionMethod")
	if attr(keyMethod, "Algorithm") != oaepURI {
		return nil, errors.New("unsupported key transport")
	}
	// EncryptedKey KeyInfo is advisory only: the SP key was selected locally.
	keyHint := one(encryptedKey, sigNS, "KeyInfo")
	count := 2
	if keyHint != nil {
		count++
	}
	if len(encryptedKey.ChildElements()) != count {
		return nil, errors.New("unsupported encrypted key structure")
	}
	options := &rsa.OAEPOptions{Hash: crypto.SHA1, MGFHash: crypto.SHA1}
	digest := one(keyMethod, sigNS, "DigestMethod")
	switch {
	case len(keyMethod.ChildElements()) == 0:
	case digest != nil && len(keyMethod.ChildElements()) == 1 && len(digest.ChildElements()) == 0:
		switch attr(digest, "Algorithm") {
		case sigNS + "sha1":
		case sha256URI:
			options.Hash = crypto.SHA256
		default:
			return nil, errors.New("unsupported OAEP digest")
		}
	default:
		return nil, errors.New("unsupported OAEP parameters")
	}
	wrapped, err := cipherValue(encryptedKey)
	if err != nil || len(wrapped) != key.Size() {
		return nil, errors.New("invalid wrapped content key")
	}
	raw, err := cipherValue(data)
	if err != nil {
		return nil, err
	}
	if cipher.Algorithm() == xmlenc.AES128GCM.Algorithm() {
		if len(raw) < 28 {
			return nil, errors.New("invalid GCM ciphertext length")
		}
	} else if len(raw) < 32 || len(raw)%16 != 0 {
		return nil, errors.New("invalid CBC ciphertext length")
	}
	secret, err := key.Decrypt(rand.Reader, wrapped, options)
	if err != nil || len(secret) != cipher.KeySize() {
		return nil, errors.New("cannot decrypt assertion key")
	}
	defer clear(secret)
	// The library recursively processes KeyInfo. Pass a detached copy with
	// that field removed; OAEP was already handled under this profile.
	content := data.Copy()
	for i, child := range data.ChildElements() {
		if child == keyInfo {
			content.RemoveChild(content.ChildElements()[i])
			break
		}
	}
	content.FindElement("./CipherData/CipherValue").SetText(base64.StdEncoding.EncodeToString(raw))
	plain, err := cipher.Decrypt(secret, content)
	if err != nil {
		return nil, errors.New("cannot decrypt assertion")
	}
	return plain, nil
}
