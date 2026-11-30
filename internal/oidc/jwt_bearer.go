package oidc

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jws"
	"github.com/lestrrat-go/jwx/v2/jwt"
)

// ValidateJWTBearerGrant verifies a JWT Bearer authorization grant assertion
// per RFC 7523 §2.1/§3 — the generic authorization-grant use of the profile,
// NOT the RFC 7523 §2.2 client-assertion use (see ValidateClientAssertionJWT).
//
// The two differ on one key point: a client assertion authenticates the
// client to itself, so iss MUST equal sub (RFC 7523 §3 item 2 variant for
// client auth). A JWT Bearer grant asserts a subject's identity on behalf of
// a trusted external issuer, so iss (the issuer) and sub (the asserted
// subject) are independent and MUST NOT be compared.
//
// The caller is responsible for:
//   - parsing the assertion's unverified "iss" claim
//   - looking up the trusted-issuer configuration for (org, iss)
//   - resolving that issuer's public keySet (inline JWKS or a fetched jwks_uri)
//
// Required claims (RFC 7523 §3): iss, sub, aud, exp. aud MUST identify the
// token endpoint as an intended audience. nbf/iat, when present, are
// enforced with a clock-skew tolerance by the underlying JWT validation.
//
// This function implements only the generic RFC 7523 profile. It does not
// interpret or require any claims specific to the ID-JAG draft
// (draft-ietf-oauth-identity-assertion-authz-grant) — see
// docs/ID-JAG-ROADMAP.md.
//
// Validation errors are *TokenError with Code "invalid_grant" (RFC 7523 §3.1).
// A failed replay store returns ErrClientReplayUnavailable.
func ValidateJWTBearerGrant(
	ctx context.Context,
	assertion string,
	keySet jwk.Set,
	tokenEndpoint string,
	jtiCache JTICache,
) (jwt.Token, error) {
	invalid := func(desc string) (jwt.Token, error) {
		return nil, &TokenError{Code: "invalid_grant", Description: desc}
	}

	// ── Step 1: parse unverified to check required claims are present ────────
	unverified, err := jwt.Parse([]byte(assertion),
		jwt.WithVerify(false),
		jwt.WithValidate(false),
	)
	if err != nil {
		return invalid("invalid assertion")
	}
	if unverified.Issuer() == "" {
		return invalid("assertion missing iss (RFC 7523 sec. 3)")
	}
	if unverified.Subject() == "" {
		return invalid("assertion missing sub (RFC 7523 sec. 3)")
	}
	if unverified.Expiration().IsZero() {
		return invalid("assertion missing exp (RFC 7523 sec. 3)")
	}

	// ── Step 2: verify signature + exp/nbf/iat (with clock-skew tolerance) ───
	verified, err := jwt.Parse([]byte(assertion),
		jwt.WithKeySet(keySet,
			jws.WithRequireKid(false),
			jws.WithInferAlgorithmFromKey(true),
		),
		jwt.WithValidate(true),
		jwt.WithAcceptableSkew(30*time.Second),
	)
	if err != nil {
		return invalid("assertion verification failed: " + strings.ReplaceAll(err.Error(), `"`, ""))
	}

	// ── Step 3: aud MUST identify the token endpoint (RFC 7523 §3 item 3) ────
	audOK := false
	for _, a := range verified.Audience() {
		if a == tokenEndpoint {
			audOK = true
			break
		}
	}
	if !audOK {
		return invalid("assertion aud must include the token endpoint (RFC 7523 sec. 3)")
	}

	// Generic RFC 7523 retains optional jti. A configured store fails closed.
	if err := ConsumeJWTBearerAssertion(ctx, verified, jtiCache, tokenEndpoint, false); err != nil {
		return nil, err
	}
	return verified, nil
}

// ConsumeJWTBearerAssertion atomically consumes a verified assertion. Workload
// callers invoke this after policy evaluation and require both jti and a store.
// The namespace binds replay state to the tenant/trust (or endpoint for generic
// callers); issuer and jti are hashed to avoid delimiter and cross-issuer collisions.
func ConsumeJWTBearerAssertion(ctx context.Context, tok jwt.Token, cache JTICache, namespace string, required bool) error {
	invalid := func(s string) error { return &TokenError{Code: "invalid_grant", Description: s} }
	if tok.JwtID() == "" {
		if required {
			return invalid("assertion jti is required by the workload profile")
		}
		return nil
	}
	if cache == nil {
		if required {
			return ErrClientReplayUnavailable
		}
		return nil
	}
	tuple, _ := json.Marshal([]string{namespace, tok.Issuer(), tok.JwtID()})
	sum := sha256.Sum256(tuple)
	// Generic validation accepts 30 seconds skew; retain replay state throughout
	// that acceptance window too. Workload issuance separately rejects expired JWTs.
	ttl := time.Until(tok.Expiration().Add(30 * time.Second))
	if ttl <= 0 {
		return invalid("assertion expired")
	}
	used, err := cache.CheckAndSet(ctx, "jwtbearer:jti:"+hex.EncodeToString(sum[:]), ttl)
	if err != nil {
		return ErrClientReplayUnavailable
	}
	if used {
		return invalid("assertion jti already used")
	}
	return nil
}

// ValidateWorkloadAssertionTimes adds the explicit workload profile restrictions
// without changing the generic RFC 7523 validation contract.
func ValidateWorkloadAssertionTimes(tok jwt.Token, maxLifetime time.Duration, now time.Time) error {
	if tok.JwtID() == "" || tok.IssuedAt().IsZero() || maxLifetime <= 0 ||
		!tok.Expiration().After(now) || tok.NotBefore().After(now) ||
		tok.IssuedAt().After(now.Add(30*time.Second)) ||
		!tok.Expiration().After(tok.IssuedAt()) ||
		tok.Expiration().Sub(tok.IssuedAt()) > maxLifetime || now.Sub(tok.IssuedAt()) > maxLifetime {
		return &TokenError{Code: "invalid_grant", Description: "assertion does not satisfy workload lifetime/jti policy"}
	}
	return nil
}
