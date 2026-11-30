package oidc

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/clavex-eu/clavex/internal/models"
	workload "github.com/clavex-eu/clavex/internal/policy/workload"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/clavex-eu/clavex/internal/session"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/lestrrat-go/jwx/v2/jwt"
)

const ExchangeAccessTokenType = "urn:ietf:params:oauth:token-type:access_token"

var ErrTokenExchangeUnavailable = errors.New("token exchange security dependency unavailable")

// TokenExchangeConstraints must be built from tenant-scoped repositories after
// client authentication. It is not populated from subject-token claims.
type TokenExchangeConstraints struct {
	SourceOrgID  uuid.UUID
	TargetOrgID  uuid.UUID
	ClientScopes []string
	Trust        *models.CrossOrgTrust
	OnVerified   func(jwt.Token)
}

// ExchangeToken supports local-user access-token impersonation only. Refresh,
// machine/workload/Agent identities and actor delegation require separate policy
// and lifecycle definitions and are deliberately not accepted by this profile.
// Source tokens are reusable until expiry/revocation: no one-time semantics.
func ExchangeToken(ctx context.Context, clientID, subjectToken, subjectTokenType, requestedAudience, requestedScope string,
	allowedAudiences []string, verifyTC, tc *TokenConfig, users *repository.UserRepository, store *session.Store,
	constraints TokenExchangeConstraints) (*TokenExchangeResponse, error) {
	invalid := func(code, why string) (*TokenExchangeResponse, error) {
		return nil, &TokenError{Code: code, Description: why}
	}
	if subjectTokenType != ExchangeAccessTokenType {
		return invalid("invalid_request", "only Clavex access subject tokens are supported; use the refresh_token grant for refresh")
	}
	if subjectToken == "" || len(subjectToken) > 65536 {
		return invalid("invalid_request", "subject_token missing or too large")
	}
	if verifyTC == nil || tc == nil || users == nil || constraints.SourceOrgID == uuid.Nil || constraints.TargetOrgID == uuid.Nil {
		return nil, ErrTokenExchangeUnavailable
	}
	cross := constraints.SourceOrgID != constraints.TargetOrgID
	if cross {
		if verifyTC.Issuer == tc.Issuer {
			return invalid("invalid_grant", "cross-org issuers must differ")
		}
		trust := constraints.Trust
		if trust == nil || !trust.IsActive || trust.SourceOrgID != constraints.SourceOrgID || trust.TargetOrgID != constraints.TargetOrgID || !slices.Contains(trust.AllowedClientIDs, clientID) {
			return invalid("access_denied", "explicit directional trust and client allowlist required")
		}
	} else if constraints.Trust != nil || verifyTC.Issuer != tc.Issuer {
		return invalid("invalid_grant", "inconsistent source and destination")
	}
	tok, jti, expiry, err := verifyTC.VerifyAccessToken(subjectToken)
	if err != nil {
		return invalid("invalid_grant", "subject_token signature, issuer or validity invalid")
	}
	org, ok := tok.Get("org_id")
	if !ok || org != constraints.SourceOrgID.String() || jti == "" || tok.IssuedAt().IsZero() || !expiry.After(time.Now()) {
		return invalid("invalid_grant", "subject_token security claims invalid")
	}
	// aud is a resource destination, not a universal actor-authorisation claim.
	// Legacy singleton aud binds the original client; exchanged tokens carry azp
	// so forwarding to another audience cannot silently transfer exchange rights.
	if !slices.Contains(tok.Audience(), clientID) {
		return invalid("invalid_grant", "subject_token not issued for requesting client")
	}
	if azp, present := tok.Get("azp"); present {
		if azp != clientID {
			return invalid("invalid_grant", "subject_token authorised party mismatch")
		}
	} else if len(tok.Audience()) != 1 {
		return invalid("invalid_grant", "ambiguous subject_token client binding")
	}
	for _, claim := range []string{"client_id", "token_type", "agent_id", "act", "may_act", "cnf"} {
		if _, present := tok.Get(claim); present {
			return invalid("invalid_grant", "subject_token identity, delegation or sender constraint unsupported")
		}
	}
	userID, err := uuid.Parse(tok.Subject())
	if err != nil {
		return invalid("invalid_grant", "only local user subjects are supported")
	}
	scopeValue, ok := tok.Get("scope")
	originalScope, isString := scopeValue.(string)
	if !ok || !isString {
		return invalid("invalid_grant", "subject_token must be an access token with a scope claim")
	}
	if constraints.OnVerified != nil {
		constraints.OnVerified(tok)
	}
	revoked, err := store.IsRevoked(ctx, jti)
	if err != nil {
		return nil, ErrTokenExchangeUnavailable
	}
	if revoked {
		return invalid("invalid_grant", "subject_token revoked")
	}
	user, err := users.GetByID(ctx, userID)
	if errors.Is(err, pgx.ErrNoRows) {
		return invalid("invalid_grant", "subject user unavailable")
	}
	if err != nil {
		return nil, ErrTokenExchangeUnavailable
	}
	if !user.IsActive || user.OrgID != constraints.SourceOrgID {
		return invalid("invalid_grant", "subject user not active in source tenant")
	}
	var trustScopes []string
	if cross {
		trustScopes = constraints.Trust.AllowedScopes
		if constraints.Trust.RequireMFA && !exchangeHasMFA(tok) {
			return invalid("access_denied", "trust requires verified MFA evidence")
		}
	}
	effectiveScope, err := ConstrainExchangeScope(originalScope, requestedScope, constraints.ClientScopes, trustScopes)
	if err != nil {
		return nil, err
	}
	if !audiencePermitted(requestedAudience, clientID, allowedAudiences) {
		return invalid("invalid_target", "requested audience not permitted")
	}
	targetAudience := requestedAudience
	if targetAudience == "" {
		targetAudience = clientID
	}
	// Never resolve fresh mapper/role grants here: new privileges must not be
	// obtained merely by exchanging an older, less privileged token.
	uc := UserClaims{UserID: userID.String(), OrgID: constraints.TargetOrgID.String(), Email: user.Email, ExtraClaims: map[string]any{"azp": clientID}}
	if cross {
		uc.UserID = workload.ExternalSubject(constraints.SourceOrgID.String(), tok.Issuer(), tok.Subject())
	} else {
		if realm, present := tok.Get("realm_access"); present {
			object, valid := realm.(map[string]interface{})
			if !valid {
				return invalid("invalid_grant", "invalid source roles")
			}
			if roles, present := object["roles"]; present {
				uc.Roles, err = exchangeStrings(roles)
				if err != nil {
					return invalid("invalid_grant", "invalid source roles")
				}
			}
		}
		if groups, present := tok.Get("groups"); present {
			uc.Groups, err = exchangeStrings(groups)
			if err != nil {
				return invalid("invalid_grant", "invalid source groups")
			}
		}
	}
	// Copy the config: TTL calculation must not mutate a shared caller config.
	issuing := *tc
	if cross && constraints.Trust.MaxTokenTTL != nil {
		capTTL := time.Duration(*constraints.Trust.MaxTokenTTL) * time.Second
		if capTTL <= 0 {
			return invalid("access_denied", "invalid trust TTL")
		}
		if capTTL < issuing.AccessTokenTTL {
			issuing.AccessTokenTTL = capTTL
		}
	}
	remaining := time.Duration(time.Until(expiry).Seconds()) * time.Second
	if remaining < issuing.AccessTokenTTL {
		issuing.AccessTokenTTL = remaining
	}
	if issuing.AccessTokenTTL < time.Second {
		return invalid("invalid_grant", "subject_token lifetime exhausted")
	}
	// Mandatory revocation check immediately before signing, including after DB
	// lookups. This narrows but does not eliminate the in-flight revocation race.
	revoked, err = store.IsRevoked(ctx, jti)
	if err != nil {
		return nil, ErrTokenExchangeUnavailable
	}
	if revoked {
		return invalid("invalid_grant", "subject_token revoked")
	}
	remaining = time.Duration(time.Until(expiry).Seconds()) * time.Second
	if remaining < issuing.AccessTokenTTL {
		issuing.AccessTokenTTL = remaining
	}
	if issuing.AccessTokenTTL < time.Second {
		return invalid("invalid_grant", "subject_token lifetime exhausted")
	}
	access, _, err := issuing.IssueAccessTokenForClient(clientID, targetAudience, effectiveScope, &uc, nil, nil)
	if err != nil {
		return nil, ErrTokenExchangeUnavailable
	}
	return &TokenExchangeResponse{AccessToken: access, IssuedTokenType: ExchangeAccessTokenType, TokenType: "Bearer", ExpiresIn: int(issuing.AccessTokenTTL.Seconds()), Scope: effectiveScope}, nil
}

// ConstrainExchangeScope rejects explicit escalation. An omitted scope narrows
// the source grant to the client and optional trust caps, including empty result.
// Empty client scopes deny nonempty scopes. Empty trust scopes retain the
// existing trust model's unrestricted-scope semantics (not a client wildcard).
func ConstrainExchangeScope(source, requested string, clientScopes, trustScopes []string) (string, error) {
	var effective string
	if strings.TrimSpace(requested) != "" {
		effective = narrowScope(source, requested)
		if effective == "" {
			return "", &TokenError{Code: "invalid_scope", Description: "requested scope exceeds source authority"}
		}
		for _, scope := range strings.Fields(effective) {
			if !slices.Contains(clientScopes, scope) || len(trustScopes) > 0 && !slices.Contains(trustScopes, scope) {
				return "", &TokenError{Code: "invalid_scope", Description: "scope exceeds client or trust authority"}
			}
		}
	} else {
		var narrowed []string
		for _, scope := range strings.Fields(source) {
			if slices.Contains(clientScopes, scope) && (len(trustScopes) == 0 || slices.Contains(trustScopes, scope)) {
				narrowed = append(narrowed, scope)
			}
		}
		effective = strings.Join(narrowed, " ")
	}
	return strings.Join(strings.Fields(effective), " "), nil
}

func exchangeStrings(value any) ([]string, error) {
	if strings, ok := value.([]string); ok {
		return strings, nil
	}
	values, ok := value.([]interface{})
	if !ok {
		return nil, errors.New("string list required")
	}
	out := make([]string, 0, len(values))
	for _, value := range values {
		s, ok := value.(string)
		if !ok {
			return nil, errors.New("string list required")
		}
		out = append(out, s)
	}
	return out, nil
}
func exchangeHasMFA(tok jwt.Token) bool {
	value, ok := tok.Get("amr")
	if !ok {
		return false
	}
	methods, err := exchangeStrings(value)
	if err != nil {
		return false
	}
	for _, method := range methods {
		if slices.Contains([]string{"mfa", "otp", "totp", "hwk", "swk", "phr"}, method) {
			return true
		}
	}
	return false
}
