package workload

import (
	"encoding/hex"
	"errors"
	"net/url"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/clavex-eu/clavex/internal/models"
)

func WAGHTTPSIdentifier(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && len(raw) <= 1024 && u.Scheme == "https" && u.Hostname() != "" &&
		u.User == nil && !u.ForceQuery && u.RawQuery == "" && !strings.Contains(raw, "#") && !strings.ContainsAny(raw, " \t\r\n")
}

func WAGOpaque(value string) bool {
	return value != "" && len(value) <= 512 && utf8.ValidString(value) &&
		!strings.ContainsAny(value, "\x00\uFFFD")
}

// WAGScopes accepts RFC 6749 scope tokens, with bounded lists and no wildcards.
func WAGScopes(value string) ([]string, error) {
	if len(value) > 32*129 {
		return nil, errors.New("workload scope list exceeds the accepted size")
	}
	parts := strings.Split(value, " ")
	if len(parts) > 32 {
		return nil, errors.New("too many workload scopes")
	}
	seen := make(map[string]bool, len(parts))
	for _, scope := range parts {
		if len(scope) == 0 || len(scope) > 128 || seen[scope] {
			return nil, errors.New("invalid or duplicate workload scope")
		}
		for _, c := range scope {
			if c < '!' || c > '~' || c == '"' || c == '\\' || c == '*' {
				return nil, errors.New("invalid workload scope character")
			}
		}
		seen[scope] = true
	}
	return parts, nil
}

func ValidateWAGPolicy(issuer string, p *models.WAGPolicy) error {
	if !WAGHTTPSIdentifier(issuer) || p == nil || len(p.Resources) == 0 || len(p.Resources) > 16 {
		return errors.New("a dedicated HTTPS issuer and 1 to 16 resources are required")
	}
	if p.Partition != "" && !WAGOpaque(p.Partition) {
		return errors.New("invalid workload provider partition")
	}
	for resource, scopes := range p.Resources {
		if !WAGHTTPSIdentifier(resource) {
			return errors.New("invalid workload resource identifier")
		}
		for _, scope := range scopes {
			if strings.Contains(scope, " ") {
				return errors.New("each workload policy scope must be a single token")
			}
		}
		if _, err := WAGScopes(strings.Join(scopes, " ")); err != nil {
			return err
		}
	}
	if len(p.SuspendedSubjects) > 64 {
		return errors.New("too many workload suspensions")
	}
	for i, subject := range p.SuspendedSubjects {
		digest, ok := strings.CutPrefix(subject, "wag:")
		if _, err := hex.DecodeString(digest); err != nil || !ok || len(digest) != 64 ||
			strings.ToLower(digest) != digest || slices.Contains(p.SuspendedSubjects[:i], subject) {
			return errors.New("invalid or duplicate suspended workload subject")
		}
	}
	return nil
}
