// federation-credential-seal prepares an encrypted import for the custody API.
// Run on a trusted host that already has access to the installation KEK.
package main

import (
	"crypto/rsa"
	"crypto/tls"
	"encoding/json"
	"flag"
	"log"
	"os"

	"github.com/clavex-eu/clavex/internal/federation"
	"github.com/clavex-eu/clavex/internal/repository"
)

func main() {
	keyPath := flag.String("key", "", "PEM private key file")
	certPath := flag.String("cert", "", "PEM leaf certificate file")
	out := flag.String("out", "", "new output file for the encrypted upload")
	purpose := flag.String("purpose", "", "federation key purpose")
	flag.Parse()
	enc, err := federation.CredentialEncryptor(os.Getenv("CLAVEX_AUTH_KEY_ENCRYPTION_KEY"))
	if err != nil {
		log.Fatal("installation KEK unavailable")
	}
	pair, err := tls.LoadX509KeyPair(*certPath, *keyPath)
	if err != nil {
		log.Fatal("could not load the matching certificate and private key")
	}
	key, ok := pair.PrivateKey.(*rsa.PrivateKey)
	if !ok {
		log.Fatal("only RSA federation credentials are supported")
	}
	sealed, err := federation.SealCredential(enc, nil, repository.FederationKeyPurpose(*purpose), "imported", key, pair.Certificate[0])
	if err != nil {
		log.Fatal("credential rejected for the requested purpose")
	}
	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		log.Fatal("could not create the protected output file")
	}
	err = json.NewEncoder(f).Encode(map[string]any{"purpose": sealed.Purpose, "encrypted_pkcs8": sealed.EncryptedKey, "certificate_der": sealed.Certificate})
	closeErr := f.Close()
	if err != nil || closeErr != nil {
		_ = os.Remove(*out)
		log.Fatal("could not write the encrypted upload")
	}
}
