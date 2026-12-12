package server

import (
	"net/http/httptest"
	"testing"
)

func TestTrustedProxyConfiguredForwarding(t *testing.T) {
	extractor := trustedProxyIPExtractor([]string{"10.100.0.0/24"})
	throughProxy := httptest.NewRequest("GET", "https://id.example.invalid/readyz", nil)
	throughProxy.RemoteAddr = "10.100.0.100:8443"
	throughProxy.Header.Set("X-Forwarded-For", "192.0.2.42")
	if got := extractor(throughProxy); got != "192.0.2.42" {
		t.Fatalf("configured proxy yielded %q", got)
	}
	direct := httptest.NewRequest("GET", "https://id.example.invalid/readyz", nil)
	direct.RemoteAddr = "192.0.2.44:8443"
	if got := extractor(direct); got != "192.0.2.44" {
		t.Fatalf("direct connection yielded %q", got)
	}
}
