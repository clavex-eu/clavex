package handler

import (
	"context"
	"errors"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/clavex-eu/clavex/internal/middleware"
	"github.com/clavex-eu/clavex/internal/nhi/spiffe"
	"github.com/labstack/echo/v4"
	"github.com/redis/go-redis/v9"
)

// Every reservation checks the explicitly pinned Redis process generation in the
// same atomic operation. Restart/failover/restore requires operator reactivation.
// Evicting replay entries would violate the contract; noeviction is mandatory.
const witReplayScript = `
local server = redis.call('INFO', 'server')
local memory = redis.call('INFO', 'memory')
if string.match(server, 'run_id:([a-f0-9]+)') ~= ARGV[1] or
   not string.find(memory, 'maxmemory_policy:noeviction', 1, true) then
 return -1
end
if redis.call('SET', KEYS[1], '1', 'NX', 'PX', ARGV[2]) then return 1 end
return 0
`

type witReplayStore struct {
	rdb   redis.UniversalClient
	runID string
}

func (s witReplayStore) Consume(ctx context.Context, key string, ttl time.Duration) (bool, error) {
	if s.rdb == nil || s.runID == "" {
		return false, spiffe.ErrUnavailable
	}
	n, e := s.rdb.Eval(ctx, witReplayScript, []string{key}, s.runID, ttl.Milliseconds()).Int()
	if e != nil || n < 0 {
		return false, spiffe.ErrUnavailable
	}
	return n == 1, nil
}

func (h *OIDCHandler) authenticateClientBySPIFFEWIT(c echo.Context) (string, error) {
	r := c.Request()
	if r.Method != http.MethodPost || c.Path() != "/:org_slug/token" || r.URL.RawQuery != "" {
		return "", echo.ErrUnauthorized
	}
	totalHeaders := 0
	for name, values := range r.Header {
		for _, value := range values {
			totalHeaders += len(name) + len(value)
		}
	}
	if totalHeaders > 40000 {
		return "", echo.ErrUnauthorized
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/x-www-form-urlencoded" || r.ParseForm() != nil {
		return "", echo.ErrUnauthorized
	}
	if !spiffeRequestProfileAdmitted(c.Request(), spiffe.WITMethod) {
		return "", echo.ErrUnauthorized
	}
	for _, n := range []string{"client_id", "grant_type", "scope"} {
		if len(r.PostForm[n]) != 1 || r.PostForm.Get(n) == "" {
			return "", echo.ErrUnauthorized
		}
	}
	if r.PostForm.Get("grant_type") != "client_credentials" {
		return "", echo.ErrUnauthorized
	}
	for _, n := range []string{"client_secret", "client_assertion", "client_assertion_type"} {
		if len(r.PostForm[n]) != 0 {
			return "", echo.ErrUnauthorized
		}
	}
	for _, n := range []string{"Authorization", "DPoP"} {
		if len(r.Header.Values(n)) != 0 {
			return "", echo.ErrUnauthorized
		}
	}
	// A compact JWT is also a Structured Field Token without parameters. Whitespace,
	// commas and semicolons are excluded by the compact verifier; duplicated fields
	// must be rejected before selecting either credential.
	for _, n := range []string{"OAuth-Client-Attestation", "OAuth-Client-Attestation-PoP"} {
		v := r.Header.Values(n)
		if len(v) != 1 || len(v[0]) == 0 || len(v[0]) > 16384 || strings.ContainsAny(v[0], " ,;\t\r\n") {
			return "", echo.ErrUnauthorized
		}
	}
	ctx := r.Context()
	org, err := h.orgs.GetBySlug(ctx, c.Param("org_slug"))
	if err != nil || !org.IsActive {
		return "", echo.ErrUnauthorized
	}
	clientID := r.PostForm.Get("client_id")
	client, err := h.clients.GetForOrg(ctx, clientID, org.ID)
	if err != nil || !client.IsActive || client.TokenEndpointAuthMethod != spiffe.WITMethod || !clientCredentialsAllowed(client) || client.DpopBoundAccessTokens || client.TLSClientCertBoundAccessTokens {
		return "", echo.ErrUnauthorized
	}
	for _, requested := range strings.Fields(r.PostForm.Get("scope")) {
		allowed := false
		for _, registered := range client.Scopes {
			if requested == registered {
				allowed = true
				break
			}
		}
		if !allowed {
			return "", echo.ErrUnauthorized
		}
	}
	id, ok := client.Metadata["spiffe_id"].(string)
	if !ok {
		return "", echo.ErrUnauthorized
	}
	issuer, err := h.spiffeIssuer(org.Slug)
	if err != nil {
		return "", echo.ErrUnauthorized
	}
	pin := h.cfg.Auth.SPIFFEClientAuthSHA256
	if pin == "" || org.Settings[spiffe.TenantPin] != pin {
		return "", echo.ErrUnauthorized
	}
	now := time.Now()
	policy, err := spiffe.Load(h.cfg.Auth.SPIFFEClientAuthFile, pin, now)
	if err != nil {
		return "", echo.ErrServiceUnavailable
	}
	authority, _, err := policy.ResolveMethod(org.ID, clientID, id, spiffe.WITMethod)
	if err != nil || policy.Version != 3 {
		return "", echo.ErrUnauthorized
	}
	evidence, err := spiffe.VerifyWIT(ctx, r.Header.Get("OAuth-Client-Attestation"), r.Header.Get("OAuth-Client-Attestation-PoP"), *authority, id, issuer, clientID, policy.MaxRemainingSeconds, now, witReplayStore{h.rdb, policy.WITReplayRunID})
	if errors.Is(err, spiffe.ErrUnavailable) {
		return "", echo.ErrServiceUnavailable
	}
	if err != nil {
		return "", echo.ErrUnauthorized
	}
	if !middleware.AdmitSPIFFEWITClient(c, evidence, org.ID, clientID, pin) {
		return "", echo.ErrUnauthorized
	}
	return clientID, nil
}
