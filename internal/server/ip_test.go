package server

import (
	"github.com/stretchr/testify/require"
	"net/http/httptest"
	"testing"
)

func TestTrustedProxyBoundary(t *testing.T) {
	for _, tc := range []struct {
		name, peer, xff, want string
		trusted               []string
	}{
		{"direct public spoof", "203.0.113.9:443", "198.51.100.1", "203.0.113.9", nil},
		{"direct loopback spoof", "127.0.0.1:443", "198.51.100.1", "127.0.0.1", nil},
		{"explicit proxy", "10.42.0.3:443", "198.51.100.1", "198.51.100.1", []string{"10.42.0.0/24"}},
		{"different private network", "10.43.0.3:443", "198.51.100.1", "10.43.0.3", []string{"10.42.0.0/24"}},
		{"implicit loopback not trusted", "127.0.0.1:443", "198.51.100.1", "127.0.0.1", []string{"10.42.0.0/24"}},
		{"implicit link local not trusted", "169.254.1.2:443", "198.51.100.1", "169.254.1.2", []string{"10.42.0.0/24"}},
		{"invalid config fails closed", "10.43.0.3:443", "198.51.100.1", "10.43.0.3", []string{"bad"}},
		{"untrusted earlier hop", "10.42.0.3:443", "192.0.2.1, 203.0.113.9", "203.0.113.9", []string{"10.42.0.0/24"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", "https://clavex.invalid/", nil)
			req.RemoteAddr = tc.peer
			req.Header.Set("X-Forwarded-For", tc.xff)
			req.Header.Set("X-Real-IP", "192.0.2.99")
			require.Equal(t, tc.want, trustedProxyIPExtractor(tc.trusted)(req))
		})
	}
}
