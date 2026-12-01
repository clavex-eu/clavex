package swedenconnect

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"testing"
	"time"
)

func TestOfficialFeedSnapshot(t *testing.T) {
	path, anchor := os.Getenv("SWEDENCONNECT_TEST_FEED"), os.Getenv("SWEDENCONNECT_TEST_ANCHOR")
	if path == "" || anchor == "" {
		t.Skip("fresh owned copy of public DIGG feed and independently pinned cert required")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	p, err := os.ReadFile(anchor)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(p)
	if block == nil {
		t.Fatal("invalid pinned cert fixture")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	trust, err := VerifyFeed(raw, cert, "https://ref.sandbox.swedenconnect.se/idp", time.Now())
	if err != nil || trust.RedirectSSO != "https://ref.sandbox.swedenconnect.se/saml2/redirect/authn" || len(trust.SigningCertificates) == 0 {
		t.Fatalf("configured Reference IdP feed verification: %v", err)
	}
}
