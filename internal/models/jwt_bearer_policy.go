package models

// JWTBearerWorkloadPolicy is an opt-in, deny-by-default RFC 7523 workload
// profile. Bindings are alternatives; all conditions within one binding must
// match. Claim names are provider-specific, top-level string claims.
type JWTBearerWorkloadPolicy struct {
	MaxAssertionLifetimeSeconds int                        `json:"max_assertion_lifetime_seconds"`
	MaxTokenTTLSeconds          int                        `json:"max_token_ttl_seconds"`
	MappedClaims                []string                   `json:"mapped_claims,omitempty"`
	Bindings                    []JWTBearerWorkloadBinding `json:"bindings"`
}

type JWTBearerWorkloadBinding struct {
	Subject  string            `json:"subject"`
	ClientID string            `json:"client_id"`
	Claims   map[string]string `json:"claims"`
	Scopes   []string          `json:"scopes"`
}
