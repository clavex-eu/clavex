package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/clavex-eu/clavex/internal/connectorregistry"
	"github.com/clavex-eu/clavex/internal/models"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

type oauthAccountProfile struct {
	issuer         string
	path           []string
	basicTokenAuth bool
}

var oauthAccounts = map[string]oauthAccountProfile{
	"github":    {"https://github.com", []string{"id"}, false},
	"facebook":  {"https://facebook.com", []string{"id"}, false},
	"twitter":   {"https://twitter.com", []string{"data", "id"}, true},
	"discord":   {"https://discord.com", []string{"id"}, false},
	"spotify":   {"https://spotify.com", []string{"id"}, true},
	"bitbucket": {"https://bitbucket.org", []string{"account_id"}, true},
	"kakao":     {"https://kakao.com", []string{"id"}, false},
	"notion":    {"https://api.notion.com", []string{"owner", "user", "id"}, true},
	"naver":     {"https://naver.com", []string{"response", "id"}, false},
}

func enterpriseBrokerScheme(scheme string) bool {
	if _, ok := oauthAccounts[scheme]; ok {
		return true
	}
	switch scheme {
	case "apple", "oidc", "google", "gitlab", "microsoft", "linkedin", "slack", "twitch", "okta", "salesforce", "ping", "aws_cognito", "auth0", "keycloak", "yahoo_japan", "line":
		return true
	}
	return false
}

func brokerIdentityScheme(scheme string) bool {
	return brokerScheme(scheme) || enterpriseBrokerScheme(scheme)
}

func brokerTrustCompatible(reg *models.IdentityProvider, policy repository.NationalBrokerPolicy) bool {
	if policy.Federation != nil {
		return reg.ProviderType == "oidc" && policy.Policy != repository.FederationCompatibility &&
			policy.PublicKeyPEM == "" && policy.Algorithm == "" && slices.Contains(strings.Fields(reg.Scopes), "openid")
	}
	if account, ok := oauthAccounts[reg.ProviderType]; ok {
		def := connectorregistry.GetSocial(reg.ProviderType)
		if def == nil || reg.AuthorizationURL != def.AuthorizationURL || reg.TokenURL != def.TokenURL || policy.Issuer != account.issuer ||
			policy.PublicKeyPEM != "" || policy.Algorithm != "" || policy.RequiredACR != "" {
			return false
		}
		return reg.ProviderType == "notion" || def.UserinfoURL != nil && reg.UserinfoURL != nil && *reg.UserinfoURL == *def.UserinfoURL
	}
	if reg.ProviderType == "apple" {
		return policy.Issuer == "https://appleid.apple.com" && reg.AuthorizationURL == "https://appleid.apple.com/auth/authorize" &&
			reg.TokenURL == "https://appleid.apple.com/auth/token"
	}
	if reg.ProviderType == "microsoft" {
		const prefix = "https://login.microsoftonline.com/"
		tenant, ok := strings.CutPrefix(policy.Issuer, prefix)
		if !ok {
			return false
		}
		tenant, ok = strings.CutSuffix(tenant, "/v2.0")
		id, err := uuid.Parse(tenant)
		return ok && err == nil && id != uuid.Nil && id.String() == tenant &&
			reg.TokenURL == prefix+tenant+"/oauth2/v2.0/token" &&
			reg.AuthorizationURL == prefix+tenant+"/oauth2/v2.0/authorize" &&
			reg.UserinfoURL != nil && *reg.UserinfoURL == "https://graph.microsoft.com/oidc/userinfo"
	}
	return true
}

func nestedOAuthValue(raw map[string]any, path []string) any {
	var current any = raw
	for _, part := range path {
		next, ok := current.(map[string]any)
		if !ok {
			return nil
		}
		current = next[part]
	}
	return current
}

func oauthAccountSubject(raw map[string]any, path []string) (string, error) {
	var subject string
	switch value := nestedOAuthValue(raw, path).(type) {
	case string:
		subject = value
	case json.Number:
		subject = value.String()
		if subject == "" || subject[0] == '0' || strings.ContainsFunc(subject, func(c rune) bool { return c < '0' || c > '9' }) {
			return "", errNationalBrokerProof
		}
	}
	if subject == "" || len(subject) > 255 || strings.TrimSpace(subject) != subject {
		return "", errNationalBrokerProof
	}
	return subject, nil
}

func authenticateOAuthAccount(ctx context.Context, client *http.Client, reg *models.IdentityProvider,
	account oauthAccountProfile, code, secret, redirect, verifier string) (nationalBrokerClaims, map[string]any, error) {
	var zero nationalBrokerClaims
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if reg.ProviderType == "notion" {
		return authenticateNotionAccount(ctx, client, reg, account, code, secret, redirect)
	}

	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirect}, "code_verifier": {verifier}}
	if !account.basicTokenAuth {
		form.Set("client_id", reg.ClientID)
		form.Set("client_secret", secret)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, reg.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return zero, nil, errNationalBrokerProof
	}
	if account.basicTokenAuth {
		req.SetBasicAuth(url.QueryEscape(reg.ClientID), url.QueryEscape(secret))
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	var tokens struct {
		Access string `json:"access_token"`
		Type   string `json:"token_type"`
	}
	if err = readNationalBrokerResponse(client, req, &tokens); err != nil || tokens.Access == "" || !strings.EqualFold(tokens.Type, "Bearer") {
		return zero, nil, errNationalBrokerProof
	}
	req, err = http.NewRequestWithContext(ctx, http.MethodGet, *reg.UserinfoURL, nil)
	if err != nil {
		return zero, nil, errNationalBrokerProof
	}
	req.Header.Set("Authorization", "Bearer "+tokens.Access)
	req.Header.Set("Accept", "application/json")
	var profile map[string]any
	if err = readNationalBrokerResponse(client, req, &profile); err != nil {
		return zero, nil, errNationalBrokerProof
	}
	if reg.ProviderType == "github" {
		if email := fetchVerifiedGitHubEmail(ctx, client, tokens.Access); email != "" {
			profile["email"] = email
		} else {
			delete(profile, "email")
		}
	}
	subject, err := oauthAccountSubject(profile, account.path)
	if err != nil {
		return zero, nil, err
	}
	zero.Subject, zero.Issuer = subject, account.issuer
	return zero, profile, nil
}

func brokerProfileEmail(reg *models.IdentityProvider, profile map[string]any) string {
	raw, _ := nestedOAuthValue(profile, strings.Split(reg.EmailClaim, ".")).(string)
	return strings.ToLower(strings.TrimSpace(raw))
}

func (h *OIDCHandler) enterpriseCompatibilityUser(ctx context.Context, p *repository.FederationProvider, reg *models.IdentityProvider, profile map[string]any, claims nationalBrokerClaims) (uuid.UUID, error) {
	email := verifiedBrokerEmail(reg, profile, claims)
	if email == "" {
		return uuid.Nil, repository.ErrFederationAuthority
	}
	user, err := h.users.GetByEmail(ctx, p.OrgID, email)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, repository.ErrFederationAuthority
	}
	if err != nil {
		return uuid.Nil, err
	}
	seen, err := h.federationDB().HasProviderBinding(ctx, p.OrgID, p.ID, user.ID)
	if err != nil {
		return uuid.Nil, err
	}
	if seen || !user.IsActive {
		return uuid.Nil, repository.ErrFederationAuthority
	}
	return user.ID, nil
}

// Legacy migration may use verified email to find an existing unbound user.
// It never creates a binding or assigns upstream roles.
func verifiedBrokerEmail(reg *models.IdentityProvider, profile map[string]any, claims nationalBrokerClaims) string {
	email := brokerProfileEmail(reg, profile)
	if email == "" {
		return ""
	}
	if reg.ProviderType == "github" {
		return email
	}
	if reg.ProviderType == "discord" {
		if profile["verified"] == true {
			return email
		}
		return ""
	}
	verified := claims.Signed["email_verified"] == true || reg.ProviderType == "apple" && claims.Signed["email_verified"] == "true"
	if verified && reg.EmailClaim == "email" && brokerProfileEmail(reg, claims.Signed) == email {
		return email
	}
	return ""
}

func brokerTenantClaimMatches(scheme, issuer, tenant string) bool {
	return scheme != "microsoft" || tenant != "" && issuer == "https://login.microsoftonline.com/"+tenant+"/v2.0"
}

func brokerMappedRoles(reg *models.IdentityProvider, profile map[string]any) []string {
	if reg.RolesClaim == nil || *reg.RolesClaim == "" {
		return nil
	}
	values := nestedOAuthValue(profile, strings.Split(*reg.RolesClaim, "."))
	var claims []string
	switch typed := values.(type) {
	case string:
		claims = strings.Fields(typed)
	case []any:
		for _, elem := range typed {
			if value, ok := elem.(string); ok {
				claims = append(claims, value)
			}
		}
	}
	var roles []string
	for _, claim := range claims {
		if mapped := reg.RoleClaimMappings[claim]; mapped != "" && len(mapped) <= 128 && !slices.Contains(roles, mapped) {
			roles = append(roles, mapped)
			if len(roles) == 32 {
				break
			}
		}
	}
	return roles
}

// Notion access tokens identify a bot. Resolve that same authenticated bot
// through the official API and require its person owner as the account subject.
func authenticateNotionAccount(ctx context.Context, client *http.Client, reg *models.IdentityProvider, account oauthAccountProfile,
	code, secret, redirect string) (nationalBrokerClaims, map[string]any, error) {
	var claims nationalBrokerClaims
	body, err := json.Marshal(map[string]string{"grant_type": "authorization_code", "code": code, "redirect_uri": redirect})
	if err != nil {
		return claims, nil, errNationalBrokerProof
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, reg.TokenURL, bytes.NewReader(body))
	if err != nil {
		return claims, nil, errNationalBrokerProof
	}
	req.SetBasicAuth(reg.ClientID, secret)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Notion-Version", "2022-06-28")
	var token struct {
		Access string `json:"access_token"`
		Type   string `json:"token_type"`
		BotID  string `json:"bot_id"`
	}
	if err = readNationalBrokerResponse(client, req, &token); err != nil || token.Access == "" || token.BotID == "" || !strings.EqualFold(token.Type, "Bearer") {
		return claims, nil, errNationalBrokerProof
	}
	req, err = http.NewRequestWithContext(ctx, http.MethodGet, "https://api.notion.com/v1/users/me", nil)
	if err != nil {
		return claims, nil, errNationalBrokerProof
	}
	req.Header.Set("Authorization", "Bearer "+token.Access)
	req.Header.Set("Notion-Version", "2022-06-28")
	var profile map[string]any
	if err = readNationalBrokerResponse(client, req, &profile); err != nil || profile["id"] != token.BotID || profile["type"] != "bot" {
		return claims, nil, errNationalBrokerProof
	}
	bot, _ := profile["bot"].(map[string]any)
	if nestedOAuthValue(bot, []string{"owner", "type"}) != "user" || nestedOAuthValue(bot, []string{"owner", "user", "type"}) != "person" {
		return claims, nil, errNationalBrokerProof
	}
	sub, err := oauthAccountSubject(bot, account.path)
	if err != nil {
		return claims, nil, err
	}
	claims.Subject, claims.Issuer = sub, account.issuer
	email, _ := nestedOAuthValue(bot, []string{"owner", "user", "person", "email"}).(string)
	return claims, map[string]any{"email": email}, nil
}
