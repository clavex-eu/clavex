package server

import (
	"net"

	"github.com/labstack/echo/v4"
	"github.com/rs/zerolog/log"
)

// Forwarded IPs are authoritative only through the configured proxy networks.
func trustedProxyIPExtractor(cidrs []string) echo.IPExtractor {
	if len(cidrs) == 0 {
		return echo.ExtractIPDirect()
	}
	options := []echo.TrustOption{
		echo.TrustLoopback(false), echo.TrustLinkLocal(false), echo.TrustPrivateNet(false),
	}
	for _, cidr := range cidrs {
		_, network, err := net.ParseCIDR(cidr)
		if err != nil {
			log.Warn().Str("cidr", cidr).Msg("http.trusted_proxies: invalid CIDR, skipping")
			continue
		}
		options = append(options, echo.TrustIPRange(network))
	}
	return echo.ExtractIPFromXFFHeader(options...)
}
