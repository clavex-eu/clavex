package handler

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/clavex-eu/clavex/internal/models"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/golang-jwt/jwt/v5"
)

var errNationalBrokerProof = errors.New("upstream OpenID Connect proof was rejected")

const brokerDocumentLimit = 64 << 10

type nationalBrokerClaims struct {
	jwt.RegisteredClaims
	Signed          map[string]any   `json:"-"`
	Nonce           string           `json:"nonce"`
	AuthorizedParty string           `json:"azp"`
	TenantID        string           `json:"tid"`
	FiscalNumber    string           `json:"fiscal_number"`
	ACR             string           `json:"acr"`
	AuthenticatedAt *jwt.NumericDate `json:"auth_time"`
	AccessTokenHash string           `json:"at_hash"`
	CodeHash        string           `json:"c_hash"`
}

func brokerHTTPS(value string) (*url.URL, bool) {
	parsed, err := url.Parse(value)
	return parsed, err == nil && parsed.Scheme == "https" && parsed.Hostname() != "" && parsed.User == nil && parsed.Fragment == ""
}

func brokerSigningKey(policy repository.NationalBrokerPolicy) (any, error) {
	raw := bytes.TrimSpace([]byte(policy.PublicKeyPEM))
	if !bytes.HasPrefix(raw, []byte("-----BEGIN PUBLIC KEY-----")) || bytes.Count(raw, []byte("-----BEGIN ")) != 1 {
		return nil, errNationalBrokerProof
	}
	block, tail := pem.Decode(raw)
	if block == nil || len(bytes.TrimSpace(tail)) != 0 || block.Type != "PUBLIC KEY" || len(block.Headers) != 0 {
		return nil, errNationalBrokerProof
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, errNationalBrokerProof
	}
	switch k := key.(type) {
	case *rsa.PublicKey:
		if (policy.Algorithm == "RS256" || policy.Algorithm == "PS256") && k.N.BitLen() >= 2048 && k.N.BitLen() <= 4096 && k.E >= 65537 {
			return k, nil
		}
	case *ecdsa.PublicKey:
		if policy.Algorithm == "ES256" && k.Curve.Params().Name == "P-256" {
			return k, nil
		}
	}
	return nil, errNationalBrokerProof
}

func brokerJSON(raw []byte, out any) error {
	if len(raw) > brokerDocumentLimit {
		return errNationalBrokerProof
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	open, err := d.Token()
	if err != nil || (open != json.Delim('{') && open != json.Delim('[')) || !readBrokerJSONValue(d, open, 0) {
		return errNationalBrokerProof
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(out); err != nil || decoder.Decode(new(any)) != io.EOF {
		return errNationalBrokerProof
	}
	return nil
}

// Reject ambiguous names in nested account and claim objects as well as at
// the document root. encoding/json matches struct field names case-insensitively.
func readBrokerJSONValue(d *json.Decoder, token json.Token, depth int) bool {
	if depth > 32 {
		return false
	}
	delimiter, ok := token.(json.Delim)
	if !ok {
		return true
	}
	switch delimiter {
	case '{':
		names := map[string]bool{}
		for d.More() {
			property, err := d.Token()
			name, valid := property.(string)
			if err != nil || !valid {
				return false
			}
			name = strings.ToLower(name)
			if names[name] {
				return false
			}
			names[name] = true
			value, err := d.Token()
			if err != nil || !readBrokerJSONValue(d, value, depth+1) {
				return false
			}
		}
	case '[':
		for d.More() {
			value, err := d.Token()
			if err != nil || !readBrokerJSONValue(d, value, depth+1) {
				return false
			}
		}
	default:
		return false
	}
	_, err := d.Token()
	return err == nil
}

func verifyNationalBrokerToken(raw, access, code, nonce, audience string, policy repository.NationalBrokerPolicy, now, started time.Time, enrollment bool) (nationalBrokerClaims, error) {
	var claims nationalBrokerClaims
	compact := strings.Split(raw, ".")
	if len(raw) > brokerDocumentLimit || len(compact) != 3 || access == "" || audience == "" || nonce == "" {
		return claims, errNationalBrokerProof
	}
	for _, segment := range compact[:2] {
		part, err := base64.RawURLEncoding.Strict().DecodeString(segment)
		var obj map[string]json.RawMessage
		if err != nil || brokerJSON(part, &obj) != nil || obj == nil {
			return claims, errNationalBrokerProof
		}
	}
	key, err := brokerSigningKey(policy)
	if err != nil {
		return claims, err
	}
	t, err := jwt.ParseWithClaims(raw, &claims, func(t *jwt.Token) (any, error) {
		if _, critical := t.Header["crit"]; critical {
			return nil, errNationalBrokerProof
		}
		return key, nil
	}, jwt.WithValidMethods([]string{policy.Algorithm}), jwt.WithIssuer(policy.Issuer), jwt.WithAudience(audience),
		jwt.WithExpirationRequired(), jwt.WithIssuedAt(), jwt.WithStrictDecoding(), jwt.WithTimeFunc(func() time.Time { return now }))
	if err != nil || !t.Valid || claims.IssuedAt == nil || claims.IssuedAt.Before(started.Add(-time.Minute)) ||
		claims.Subject == "" || len(claims.Subject) > 1024 || subtle.ConstantTimeCompare([]byte(claims.Nonce), []byte(nonce)) != 1 ||
		(len(claims.Audience) > 1 && claims.AuthorizedParty == "") ||
		(claims.AuthorizedParty != "" && claims.AuthorizedParty != audience) ||
		(policy.RequiredACR != "" && claims.ACR != policy.RequiredACR) {
		return claims, errNationalBrokerProof
	}
	if claims.AuthenticatedAt != nil && claims.AuthenticatedAt.After(now) ||
		enrollment && (claims.AuthenticatedAt == nil || claims.AuthenticatedAt.Before(started.Add(-time.Minute)) ||
			now.Sub(claims.AuthenticatedAt.Time) > 5*time.Minute) ||
		!brokerTokenHash(claims.AccessTokenHash, access) || !brokerTokenHash(claims.CodeHash, code) {
		return claims, errNationalBrokerProof
	}
	payload, err := base64.RawURLEncoding.Strict().DecodeString(compact[1])
	if err != nil || brokerJSON(payload, &claims.Signed) != nil {
		return claims, errNationalBrokerProof
	}

	return claims, nil
}

func brokerTokenHash(claim, raw string) bool {
	if claim == "" {
		return true
	}
	sum := sha256.Sum256([]byte(raw))
	return subtle.ConstantTimeCompare([]byte(claim), []byte(base64.RawURLEncoding.EncodeToString(sum[:16]))) == 1
}

func readNationalBrokerResponse(client *http.Client, req *http.Request, out any) error {
	return readBrokerResponse(client, req, out, http.StatusOK)
}

func readBrokerResponse(client *http.Client, req *http.Request, out any, status int) error {
	// Keep the installation's dial policy. A redirect must not forward an
	// authorization code, client secret or bearer token to another endpoint.
	bounded := *client
	bounded.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	response, err := bounded.Do(req)
	if err != nil {
		return errNationalBrokerProof
	}
	defer response.Body.Close()
	if response.StatusCode != status {
		return errNationalBrokerProof
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, brokerDocumentLimit+1))
	if err != nil {
		return errNationalBrokerProof
	}
	defer clear(body)
	return brokerJSON(body, out)
}

func verifiedNationalBrokerResponse(ctx context.Context, client *http.Client, registration *models.IdentityProvider, policy repository.NationalBrokerPolicy,
	code, secret, redirect, verifier, nonce string, started time.Time, enrollment bool) (nationalBrokerClaims, map[string]interface{}, error) {
	return exchangeVerifiedBrokerResponse(ctx, client, registration, code, secret, redirect, verifier, nil, func(raw, access string) (nationalBrokerClaims, error) {
		return verifyNationalBrokerToken(raw, access, code, nonce, registration.ClientID, policy, time.Now(), started, enrollment)
	})
}

func exchangeVerifiedBrokerResponse(ctx context.Context, client *http.Client, registration *models.IdentityProvider, code, secret, redirect, verifier string, authentication url.Values,
	verify func(string, string) (nationalBrokerClaims, error)) (nationalBrokerClaims, map[string]any, error) {

	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if _, ok := brokerHTTPS(registration.TokenURL); !ok || registration.UserinfoURL == nil && registration.ProviderType != "apple" {
		return nationalBrokerClaims{}, nil, errNationalBrokerProof
	}
	if registration.ProviderType != "apple" {
		if _, ok := brokerHTTPS(*registration.UserinfoURL); !ok {
			return nationalBrokerClaims{}, nil, errNationalBrokerProof
		}
	}
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "client_id": {registration.ClientID},
		"redirect_uri": {redirect}, "code_verifier": {verifier}}
	if secret != "" {
		form.Set("client_secret", secret)
	}
	for k, v := range authentication {
		form[k] = v
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, registration.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return nationalBrokerClaims{}, nil, errNationalBrokerProof
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	var tokens struct {
		ID     string `json:"id_token"`
		Access string `json:"access_token"`
		Type   string `json:"token_type"`
	}
	if err := readNationalBrokerResponse(client, req, &tokens); err != nil || !strings.EqualFold(tokens.Type, "Bearer") {
		return nationalBrokerClaims{}, nil, errNationalBrokerProof
	}
	id, err := verify(tokens.ID, tokens.Access)
	if err != nil {
		return id, nil, err
	}
	if registration.ProviderType == "apple" {
		return id, id.Signed, nil
	}

	req, err = http.NewRequestWithContext(ctx, http.MethodGet, *registration.UserinfoURL, nil)
	if err != nil {
		return id, nil, errNationalBrokerProof
	}
	req.Header.Set("Authorization", "Bearer "+tokens.Access)
	req.Header.Set("Accept", "application/json")
	var profile map[string]interface{}
	if err := readNationalBrokerResponse(client, req, &profile); err != nil {
		return id, nil, errNationalBrokerProof
	}
	subjectField := "sub"
	if registration.ProviderType == "line" && *registration.UserinfoURL == "https://api.line.me/v2/profile" {
		subjectField = "userId"
	}
	if profile[subjectField] != id.Subject {
		return id, nil, errNationalBrokerProof
	}
	if _, exists := profile["email"]; !exists {
		if email, ok := id.Signed["email"].(string); ok {
			profile["email"] = email
		}
	}
	return id, profile, nil
}
