package safehttp

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestBlockedIP(t *testing.T) {
	blocked := []string{"127.0.0.1", "::1", "10.0.0.1", "192.168.1.1", "172.16.0.1", "169.254.169.254", "fc00::1", "0.0.0.0", "224.0.0.1"}
	for _, s := range blocked {
		if !blockedIP(net.ParseIP(s)) {
			t.Errorf("%s should be blocked", s)
		}
	}
	allowed := []string{"8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"}
	for _, s := range allowed {
		if blockedIP(net.ParseIP(s)) {
			t.Errorf("%s should be allowed", s)
		}
	}
}

func TestSpecialPurposeDestinations(t *testing.T) {
	blocked := []string{
		"0.1.2.3", "100.64.0.0", "100.100.100.200", "100.127.255.255",
		"192.0.0.1", "192.0.0.8", "192.0.0.170", "192.0.2.1", "192.88.99.2",
		"198.18.0.1", "198.19.255.255", "198.51.100.1", "203.0.113.10",
		"240.0.0.1", "255.255.255.255", "::ffff:100.100.100.200",
		"::192.168.1.1", "64:ff9b::a9fe:a9fe", "64:ff9b::6464:64c8",
		"64:ff9b:1::1", "100::1", "100:0:0:1::1", "2001::1", "2001:2::1",
		"2001:10::1", "2001:db8::1", "2002:a00:1::1", "3fff::1", "5f00::1",
	}
	for _, host := range blocked {
		t.Run(host, func(t *testing.T) {
			if !blockedIP(net.ParseIP(host)) {
				t.Fatal("special-purpose destination was allowed")
			}
			u := "https://" + net.JoinHostPort(host, "443") + "/metadata"
			if _, err := ValidateURL(u, false); err == nil {
				t.Fatal("literal URL bypassed the destination policy")
			}
			if _, err := ValidateURL(u, true); err != nil {
				t.Fatalf("explicit operator opt-in changed: %v", err)
			}
		})
	}
	for _, host := range []string{
		"100.63.255.255", "100.128.0.0", "198.17.255.255", "198.20.0.0",
		"192.0.0.9", "192.0.0.10", "192.31.196.1", "192.52.193.1", "192.175.48.1",
		"::ffff:8.8.8.8", "64:ff9b::808:808", "2001:1::1", "2001:1::2", "2001:1::3",
		"2001:3::1", "2001:4:112::1", "2001:20::1", "2001:30::1", "2620:4f:8000::1",
	} {
		if blockedIP(net.ParseIP(host)) {
			t.Errorf("public address or IANA exception %s was blocked", host)
		}
	}
}

func TestValidateURL(t *testing.T) {
	// Rejected regardless of allowPrivate: bad scheme / missing host.
	for _, raw := range []string{"ftp://vault.example.com", "://nope", "https://", "not a url"} {
		if _, err := ValidateURL(raw, true); err == nil {
			t.Errorf("ValidateURL(%q) should fail", raw)
		}
	}

	// Public host passes and round-trips.
	got, err := ValidateURL("https://vault.example.com:8200/v1/ssh/ca", false)
	if err != nil {
		t.Fatalf("public host should pass: %v", err)
	}
	if want := "https://vault.example.com:8200/v1/ssh/ca"; got != want {
		t.Errorf("ValidateURL = %q, want %q", got, want)
	}

	// Private/loopback IP literals: blocked by default, permitted when allowPrivate.
	for _, raw := range []string{"http://127.0.0.1:8200/v1/ssh/ca", "https://10.0.0.5/v1", "http://[::1]:8200"} {
		if _, err := ValidateURL(raw, false); err == nil {
			t.Errorf("ValidateURL(%q, false) should be blocked", raw)
		}
		if _, err := ValidateURL(raw, true); err != nil {
			t.Errorf("ValidateURL(%q, true) should be permitted: %v", raw, err)
		}
	}
}

func TestClient_BlocksLoopbackByDefault(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	// Both literals and resolved hostnames must be rejected at connection time.
	for _, target := range []string{ts.URL, strings.Replace(ts.URL, "127.0.0.1", "localhost", 1)} {
		if _, err := Client(2*time.Second, false).Get(target); err == nil || !strings.Contains(err.Error(), "refusing to connect") {
			t.Errorf("expected dial-time loopback refusal for %s, got %v", target, err)
		}
	}

	// Opt-out: allowPrivate=true permits it.
	resp, err := Client(2*time.Second, true).Get(ts.URL)
	if err != nil {
		t.Fatalf("allowPrivate=true should permit loopback: %v", err)
	}
	_ = resp.Body.Close()
}
