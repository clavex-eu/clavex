package workload

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/clavex-eu/clavex/internal/models"
	"github.com/lestrrat-go/jwx/v2/jwt"
)

// ReservedJWTBearerClaim includes identity, delegation, confirmation and role
// claims that must never be populated through an external assertion mapping.
func ReservedJWTBearerClaim(name string) bool {
	return slices.Contains([]string{"iss", "sub", "aud", "exp", "nbf", "iat", "jti", "org_id", "client_id", "token_type", "scope", "azp", "act", "cnf", "realm_access", "resource_access", "roles", "groups", "email", "email_verified"}, name)
}

// ValidateWorkloadTrust is also called at grant time: bypassing the admin API
// or retaining an old, unsafe mapping cannot bypass the issuance guard.
func ValidateWorkloadTrust(mappings map[string]string, p *models.JWTBearerWorkloadPolicy) error {
	seen := map[string]bool{}
	for source, target := range mappings {
		if source == "" || ReservedJWTBearerClaim(target) || !strings.HasPrefix(target, "ext_") || len(target) > 128 || seen[target] {
			return fmt.Errorf("claim mappings require distinct ext_ targets and cannot map reserved claims")
		}
		seen[target] = true
		if p != nil && !slices.Contains(p.MappedClaims, target) {
			return fmt.Errorf("mapped claim is not allowlisted")
		}
	}
	if p == nil {
		return nil
	}
	if p.MaxAssertionLifetimeSeconds < 1 || p.MaxAssertionLifetimeSeconds > 3600 || p.MaxTokenTTLSeconds < 1 || p.MaxTokenTTLSeconds > 3600 || len(p.Bindings) == 0 || len(p.Bindings) > 100 {
		return fmt.Errorf("workload policy requires bounded lifetimes (1..3600 seconds) and explicit bindings (1..100)")
	}
	for _, name := range p.MappedClaims {
		if ReservedJWTBearerClaim(name) || !strings.HasPrefix(name, "ext_") || len(name) > 128 {
			return fmt.Errorf("invalid mapped claim allowlist")
		}
	}
	for _, b := range p.Bindings {
		if !exact(b.Subject) || !exact(b.ClientID) {
			return fmt.Errorf("workload binding requires an exact subject and client_id")
		}
		for name, value := range b.Claims {
			if name == "" || !exact(value) {
				return fmt.Errorf("workload claim conditions require exact nonempty string values")
			}
		}
		for _, scope := range b.Scopes {
			if !exact(scope) || strings.ContainsAny(scope, " \t\r\n") {
				return fmt.Errorf("invalid workload scope")
			}
		}
	}
	return nil
}

func exact(s string) bool { return s != "" && len(s) <= 2048 && !strings.Contains(s, "*") }

// AuthoriseWorkload uses one complete binding; it never combines the scopes or
// conditions of different bindings. No match is deny, including missing claims.
func AuthoriseWorkload(p *models.JWTBearerWorkloadPolicy, tok jwt.Token, clientID, scope string) bool {
	if p == nil {
		return false
	}
	for _, b := range p.Bindings {
		if b.Subject != tok.Subject() || b.ClientID != clientID {
			continue
		}
		matches := true
		for name, want := range b.Claims {
			v, ok := tok.Get(name)
			value, isString := v.(string)
			if !ok || !isString || value != want {
				matches = false
				break
			}
		}
		if !matches {
			continue
		}
		for _, requested := range strings.Fields(scope) {
			if !slices.Contains(b.Scopes, requested) {
				matches = false
				break
			}
		}
		if matches {
			return true
		}
	}
	return false
}

// ExternalSubject avoids both cross-issuer collisions and impersonating a
// local user whose UUID happens to equal the external subject. JSON tuple
// encoding is unambiguous even if an issuer or subject contains delimiters.
func ExternalSubject(orgID, issuer, subject string) string {
	tuple, _ := json.Marshal([]string{orgID, issuer, subject})
	sum := sha256.Sum256(tuple)
	return "external:" + hex.EncodeToString(sum[:])
}
