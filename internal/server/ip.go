package server

import (
	"net"

	"github.com/labstack/echo/v4"
	"github.com/rs/zerolog/log"
)

// Only explicitly configured proxy ranges may contribute forwarding headers.
// Echo otherwise implicitly trusts every private, loopback and link-local peer
// even when TrustIPRange was supplied for a different network.
func trustedProxyIPExtractor(cidrs []string) echo.IPExtractor {
	if len(cidrs) == 0 {
		return echo.ExtractIPDirect()
	}
	opts := []echo.TrustOption{echo.TrustLoopback(false), echo.TrustLinkLocal(false), echo.TrustPrivateNet(false)}
	for _, cidr := range cidrs {
		if _, network, err := net.ParseCIDR(cidr); err == nil {
			opts = append(opts, echo.TrustIPRange(network))
		} else {
			log.Warn().Str("cidr", cidr).Msg("http.trusted_proxies: invalid CIDR, skipping")
		}
	}
	return echo.ExtractIPFromXFFHeader(opts...)
}
