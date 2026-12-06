// Package safehttp provides HTTP clients hardened against SSRF for outbound
// requests to operator/tenant-configured URLs (webhooks, SCIM push, SSF push).
//
// The guard runs in net.Dialer.Control, which fires after DNS resolution with the
// concrete IP about to be connected — so it rejects connections to private,
// loopback, link-local and other non-public ranges even when a hostname resolves
// to such an address (defeating DNS-rebinding, unlike a pre-flight URL check).
package safehttp

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"syscall"
	"time"
)

// Validation errors returned by ValidateURL.
var (
	ErrInvalidURL  = errors.New("safehttp: URL is not parseable")
	ErrBadScheme   = errors.New("safehttp: URL scheme must be http or https")
	ErrNoHost      = errors.New("safehttp: URL has no host")
	ErrPrivateHost = errors.New("safehttp: URL host is a non-public address")
)

// ValidateURL parses raw, enforces an http(s) scheme and a non-empty host, and —
// unless allowPrivate is set — rejects hosts written as private, loopback or
// link-local IP literals. It returns the re-serialised URL so callers pass the
// parsed-and-validated value to the request rather than the raw input.
//
// The connect-time Dialer.Control guard in Client remains the authoritative SSRF
// barrier: it also blocks hostnames that resolve to non-public addresses, which a
// pre-flight check cannot (DNS rebinding). ValidateURL is defence-in-depth and a
// recognisable validation point for callers that build a URL from configured
// input. allowPrivate must mirror the client in use so the operator opt-in for
// private outbound targets is not broken here.
func ValidateURL(raw string, allowPrivate bool) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidURL, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", ErrBadScheme
	}
	if u.Hostname() == "" {
		return "", ErrNoHost
	}
	if !allowPrivate {
		if ip := net.ParseIP(u.Hostname()); ip != nil && blockedIP(ip) {
			return "", ErrPrivateHost
		}
	}
	return u.String(), nil
}

// Non-global special-purpose destinations not covered by net.IP.IsPrivate.
// IANA IPv4/IPv6 Special-Purpose Address Registries, reviewed 2026-12-06.
// Transition ranges with conditional reachability are denied rather than used
// to tunnel around the destination check. The well-known NAT64 prefix below
// instead applies the same policy to its embedded IPv4 destination.
var nonPublicPrefixes = [...]netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("100:0:0:1::/64"),
	netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("3fff::/20"),
	netip.MustParsePrefix("5f00::/16"),
}

// Globally reachable exceptions within the special-purpose parent ranges.
var publicSpecialPrefixes = [...]netip.Prefix{
	netip.MustParsePrefix("192.0.0.9/32"),
	netip.MustParsePrefix("192.0.0.10/32"),
	netip.MustParsePrefix("2001:1::1/128"),
	netip.MustParsePrefix("2001:1::2/128"),
	netip.MustParsePrefix("2001:1::3/128"),
	netip.MustParsePrefix("2001:3::/32"),
	netip.MustParsePrefix("2001:4:112::/48"),
	netip.MustParsePrefix("2001:20::/28"),
	netip.MustParsePrefix("2001:30::/28"),
}

var wellKnownNAT64 = netip.MustParsePrefix("64:ff9b::/96")

// blockedIP also checks special-purpose and translated destinations; checking
// only IsPrivate would permit shared-address metadata services, for example.
func blockedIP(ip net.IP) bool {
	if ip == nil ||
		ip.IsLoopback() ||
		ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() ||
		ip.IsUnspecified() ||
		ip.IsMulticast() {
		return true
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	addr = addr.Unmap()
	if wellKnownNAT64.Contains(addr) {
		b := addr.As16()
		return blockedIP(net.IP(b[12:]))
	}
	for _, prefix := range publicSpecialPrefixes {
		if prefix.Contains(addr) {
			return false
		}
	}
	for _, prefix := range nonPublicPrefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// Client returns an *http.Client that refuses to connect to non-public addresses
// unless allowPrivate is true. Use it for any request to a URL that an operator or
// tenant can configure.
func Client(timeout time.Duration, allowPrivate bool) *http.Client {
	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	if !allowPrivate {
		dialer.Control = func(network, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return fmt.Errorf("safehttp: invalid dial address %q: %w", address, err)
			}
			ip := net.ParseIP(host)
			if blockedIP(ip) {
				return fmt.Errorf("safehttp: refusing to connect to non-public address %s", host)
			}
			return nil
		}
	}
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DialContext:           dialer.DialContext,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          100,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ExpectContinueTimeout: 1 * time.Second,
		},
	}
}
