package oidc

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/clavex-eu/clavex/internal/policy/workload"
	"github.com/google/uuid"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jws"
	"github.com/lestrrat-go/jwx/v2/jwt"
)

const (
	WAGAssertionType = "oauth-wag+jwt"
	WAGAccessType    = "clavex-wag-at+jwt"
	WAGProfile       = "urn:ietf:params:oauth:grant-profile:wag"
	maxWAGJWTBytes   = 32768
)

var errWAGAssertion = errors.New("invalid workload authorization assertion")

// WAGTokenType reserves both input and output types in other token profiles.
func WAGTokenType(typ string) bool {
	typ = strings.TrimPrefix(strings.ToLower(typ), "application/")
	return typ == WAGAssertionType || typ == WAGAccessType
}

func HasWAGTokenType(raw string) bool {
	header, _, ok := strings.Cut(raw, ".")
	if !ok || len(header) > maxWAGJWTBytes {
		return false
	}
	data, err := base64.RawURLEncoding.DecodeString(header)
	if err != nil {
		return false
	}
	d := json.NewDecoder(bytes.NewReader(data))
	first, err := d.Token()
	if err != nil || first != json.Delim('{') {
		return false
	}
	for d.More() {
		name, err := d.Token()
		if err != nil {
			return false
		}
		var value json.RawMessage
		if err := d.Decode(&value); err != nil {
			return false
		}
		if name == "typ" && WAGTokenType(jsonWAGString(value)) {
			return true
		}
	}
	return false
}

type WAGEnvelope struct {
	Issuer string
	Type   string
	header map[string]json.RawMessage
	claims map[string]json.RawMessage
}

// InspectWAG only classifies an assertion. Authorization uses the verified
// protected envelope, never the unverified issuer or header alone.
func InspectWAG(raw string) (WAGEnvelope, error) {
	parts := strings.SplitN(raw, ".", 4)
	if len(raw) > maxWAGJWTBytes || len(parts) != 3 || parts[2] == "" {
		return WAGEnvelope{}, errWAGAssertion
	}
	header, err := decodeWAGObject(parts[0])
	if err != nil {
		return WAGEnvelope{}, err
	}
	claims, err := decodeWAGObject(parts[1])
	if err != nil {
		return WAGEnvelope{}, err
	}
	return WAGEnvelope{Issuer: jsonWAGString(claims["iss"]), Type: jsonWAGString(header["typ"]), header: header, claims: claims}, nil
}

func decodeWAGObject(encoded string) (map[string]json.RawMessage, error) {
	data, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil {
		return nil, errWAGAssertion
	}
	return readWAGObject(data)
}

func readWAGObject(data []byte) (map[string]json.RawMessage, error) {
	d := json.NewDecoder(bytes.NewReader(data))
	first, err := d.Token()
	if err != nil || first != json.Delim('{') {
		return nil, errWAGAssertion
	}
	out := make(map[string]json.RawMessage)
	for d.More() {
		key, err := d.Token()
		if err != nil {
			return nil, errWAGAssertion
		}
		name, ok := key.(string)
		if _, exists := out[name]; !ok || exists {
			return nil, errWAGAssertion
		}
		var value json.RawMessage
		if err = d.Decode(&value); err != nil {
			return nil, errWAGAssertion
		}
		out[name] = value
	}
	if _, err := d.Token(); err != nil {
		return nil, errWAGAssertion
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, errWAGAssertion
	}
	return out, nil
}

func jsonWAGString(data json.RawMessage) string {
	var s string
	_ = json.Unmarshal(data, &s)
	return s
}

func WAGJWKS(data []byte) (jwk.Set, error) {
	top, err := readWAGObject(data)
	if err != nil || len(top) != 1 {
		return nil, errors.New("invalid workload JWKS")
	}
	var serialized []json.RawMessage
	if err := json.Unmarshal(top["keys"], &serialized); err != nil || len(serialized) == 0 || len(serialized) > 8 {
		return nil, errors.New("1 to 8 ES256 public keys are required")
	}
	set := jwk.NewSet()
	seen := make(map[string]bool)
	for _, entry := range serialized {
		fields, err := readWAGObject(entry)
		if err != nil {
			return nil, errors.New("invalid workload JWK")
		}
		for name := range fields {
			switch name {
			case "kty", "crv", "x", "y", "alg", "kid", "use", "key_ops":
			default:
				return nil, errors.New("unsupported workload JWK field")
			}
		}
		key, err := jwk.ParseKey(entry)
		if err != nil {
			return nil, errors.New("invalid workload JWK")
		}
		var pub ecdsa.PublicKey
		if err := key.Raw(&pub); err != nil {
			return nil, errors.New("invalid workload public key")
		}
		point, err := pub.ECDH()
		kid := key.KeyID()
		alg, use := key.Algorithm().String(), key.KeyUsage()
		if err != nil || point.Curve() != ecdh.P256() || (alg != "" && alg != "ES256") ||
			(use != "" && use != "sig") || len(kid) > 128 || (kid == "" && len(serialized) > 1) || seen[kid] {
			return nil, errors.New("unique eligible ES256 public keys are required")
		}
		if ops := key.KeyOps(); len(ops) != 0 && (len(ops) != 1 || string(ops[0]) != "verify") {
			return nil, errors.New("workload keys must allow verification")
		}
		seen[kid] = true
		if err := set.AddKey(key); err != nil {
			return nil, err
		}
	}
	return set, nil
}

type WAGAssertion struct {
	Subject, JTI        string
	Scopes              []string
	IssuedAt, ExpiresAt time.Time
}

func (e WAGEnvelope) Verify(raw string, keys jwk.Set, issuer, audience, partition, tenant string, now time.Time) (WAGAssertion, error) {
	if e.Type != WAGAssertionType || e.Issuer != issuer || !workload.WAGHTTPSIdentifier(issuer) ||
		jsonWAGString(e.header["alg"]) != "ES256" {
		return WAGAssertion{}, errWAGAssertion
	}
	for name := range e.header {
		if name != "typ" && name != "alg" && name != "kid" {
			return WAGAssertion{}, errWAGAssertion
		}
	}
	kid := jsonWAGString(e.header["kid"])
	var key jwk.Key
	var ok bool
	if kid == "" && e.header["kid"] == nil && keys.Len() == 1 {
		key, ok = keys.Key(0)
	} else if kid != "" {
		key, ok = keys.LookupKeyID(kid)
	}
	if !ok {
		return WAGAssertion{}, errWAGAssertion
	}
	if _, err := jws.Verify([]byte(raw), jws.WithKey(jwa.ES256, key)); err != nil {
		return WAGAssertion{}, errWAGAssertion
	}
	a := WAGAssertion{Subject: jsonWAGString(e.claims["sub"]), JTI: jsonWAGString(e.claims["jti"])}
	var audiences []string
	audValid := jsonWAGString(e.claims["aud"]) == audience ||
		(json.Unmarshal(e.claims["aud"], &audiences) == nil && len(audiences) == 1 && audiences[0] == audience)
	if !audValid || !workload.WAGOpaque(a.Subject) || !workload.WAGOpaque(a.JTI) ||
		((partition != "" || e.claims["tenant"] != nil) && (partition == "" || jsonWAGString(e.claims["tenant"]) != partition)) ||
		(e.claims["aud_tenant"] != nil && jsonWAGString(e.claims["aud_tenant"]) != tenant) {
		return WAGAssertion{}, errWAGAssertion
	}
	for _, name := range []string{"act", "may_act", "cnf", "authorization_details", "mission"} {
		if e.claims[name] != nil {
			return WAGAssertion{}, errWAGAssertion
		}
	}
	var iat, exp, nbf int64
	if json.Unmarshal(e.claims["iat"], &iat) != nil || json.Unmarshal(e.claims["exp"], &exp) != nil ||
		iat <= 0 || exp <= iat || exp-iat > 60 || iat > now.Unix() || exp <= now.Unix() ||
		(e.claims["nbf"] != nil && (json.Unmarshal(e.claims["nbf"], &nbf) != nil || nbf <= 0 || nbf > now.Unix())) {
		return WAGAssertion{}, errWAGAssertion
	}
	a.IssuedAt, a.ExpiresAt = time.Unix(iat, 0), time.Unix(exp, 0)
	if rawScope := e.claims["scope"]; rawScope != nil {
		var err error
		a.Scopes, err = workload.WAGScopes(jsonWAGString(rawScope))
		if err != nil {
			return WAGAssertion{}, errWAGAssertion
		}
	}
	return a, nil
}

func WAGSubject(org, provider uuid.UUID, external string) string {
	sum := sha256.Sum256([]byte("clavex:wagsub:v1:" + org.String() + ":" + provider.String() + ":" + external))
	return "wag:" + hex.EncodeToString(sum[:])
}

// IssueWAGAccessToken uses the admitted tenant signer and deliberately creates
// neither an OAuth client owner nor a human or delegated actor.
func IssueWAGAccessToken(signer Signer, issuer, audience, subject, scope string, org, provider uuid.UUID, expiry time.Time) (string, error) {
	now := time.Now().Truncate(time.Second)
	expiry = expiry.Truncate(time.Second)
	if signer == nil || signer.Algorithm() != jwa.PS256 || !expiry.After(now) || expiry.Sub(now) > 60*time.Second {
		return "", errors.New("workload token cannot be signed")
	}
	key, kid := activeSigningKey(signer)
	if key == nil || kid == "" {
		return "", errors.New("tenant signing key unavailable")
	}
	tok, err := jwt.NewBuilder().Issuer(issuer).Subject(subject).Audience([]string{audience}).
		IssuedAt(now).Expiration(expiry).JwtID(uuid.NewString()).
		Claim("scope", scope).Claim("org_id", org.String()).
		Claim("clavex_principal_type", "wag_workload").Claim("clavex_wag_provider", provider.String()).Build()
	if err != nil {
		return "", err
	}
	headers := jws.NewHeaders()
	if err := headers.Set(jws.TypeKey, WAGAccessType); err != nil {
		return "", err
	}
	if err := headers.Set(jws.KeyIDKey, kid); err != nil {
		return "", err
	}
	raw, err := jwt.Sign(tok, jwt.WithKey(jwa.PS256, key, jws.WithProtectedHeaders(headers)))
	if err != nil {
		return "", fmt.Errorf("sign workload access token: %w", err)
	}
	return string(raw), nil
}
