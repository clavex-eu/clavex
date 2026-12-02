// Package spiffe implements the optional, deliberately narrow draft-03 JWT-SVID
// OAuth client authentication verifier. It is not a Workload API client.
package spiffe

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/lestrrat-go/jwx/v2/jwk"
)

const Method = "spiffe_jwt"
const X509Method = "spiffe_x509"
const WITMethod = "spiffe_wit"
const AssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-spiffe"
const TenantPin = "spiffe_client_auth_policy_sha256"

var ErrDenied = errors.New("SPIFFE credential denied")
var ErrUnavailable = errors.New("SPIFFE trust policy unavailable")
var domainPattern = regexp.MustCompile(`^[a-z0-9._-]+$`)
var segmentPattern = regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)

// Domain validates the SPIFFE-ID grammar without URI normalisation or DNS/HTTP.
func Domain(id string) (string, error) {
	if len(id) > 2048 || !strings.HasPrefix(id, "spiffe://") {
		return "", ErrDenied
	}
	rest := strings.TrimPrefix(id, "spiffe://")
	parts := strings.Split(rest, "/")
	if len(parts[0]) > 255 || !domainPattern.MatchString(parts[0]) {
		return "", ErrDenied
	}
	for _, p := range parts[1:] {
		if p == "" || p == "." || p == ".." || !segmentPattern.MatchString(p) {
			return "", ErrDenied
		}
	}
	return parts[0], nil
}

type Authority struct {
	ID     string          `json:"id"`
	Domain string          `json:"trust_domain"`
	Bundle json.RawMessage `json:"bundle"`
}
type Binding struct {
	OrganizationID        uuid.UUID `json:"organization_id"`
	ClientID              string    `json:"client_id"`
	SPIFFEID              string    `json:"spiffe_id"`
	AuthorityID           string    `json:"authority_id"`
	Enabled               bool      `json:"enabled"`
	AuthenticationMethods []string  `json:"authentication_methods,omitempty"`
}
type Policy struct {
	Version             int         `json:"version"`
	Revision            uuid.UUID   `json:"revision"`
	IssuedAt            time.Time   `json:"issued_at"`
	ExpiresAt           time.Time   `json:"expires_at"`
	MaxRemainingSeconds int         `json:"max_remaining_seconds"`
	WITReplayRunID      string      `json:"wit_replay_run_id,omitempty"`
	ReplayProfile       string      `json:"replay_profile"`
	Authorities         []Authority `json:"authorities"`
	Bindings            []Binding   `json:"bindings"`
}

// Load verifies external operator pin and validity on every request; no stale
// cache or remote fallback. Tenant activation must independently match this pin.
func Load(path, pin string, now time.Time) (*Policy, error) {
	if path == "" || len(pin) != 64 || strings.ToLower(pin) != pin {
		return nil, ErrUnavailable
	}
	expected, e := hex.DecodeString(pin)
	if e != nil || len(expected) != 32 {
		return nil, ErrUnavailable
	}
	f, e := openPolicy(path)
	if e != nil {
		return nil, ErrUnavailable
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 {
		return nil, ErrUnavailable
	}
	data, e := io.ReadAll(io.LimitReader(f, 1024*1024+1))
	if e != nil || len(data) > 1024*1024 {
		return nil, ErrUnavailable
	}
	digest := sha256.Sum256(data)
	if !bytes.Equal(digest[:], expected) || strictJSON(data) != nil {
		return nil, ErrUnavailable
	}
	var p Policy
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if dec.Decode(&p) != nil || (p.Version != 1 && p.Version != 2 && p.Version != 3) || p.Revision == uuid.Nil || p.ReplayProfile != "bearer" || p.MaxRemainingSeconds < 1 || p.MaxRemainingSeconds > 600 || p.IssuedAt.After(now) || !now.Before(p.ExpiresAt) || p.ExpiresAt.Sub(p.IssuedAt) > 24*time.Hour || !p.IssuedAt.Before(p.ExpiresAt) || len(p.Authorities) > 32 || len(p.Bindings) > 1024 {
		return nil, ErrUnavailable
	}
	if (p.Version == 3 && !regexp.MustCompile(`^[a-f0-9]{40}$`).MatchString(p.WITReplayRunID)) || (p.Version != 3 && p.WITReplayRunID != "") {
		return nil, ErrUnavailable
	}
	authorities := map[string]string{}
	for _, a := range p.Authorities {
		if a.ID == "" || authorities[a.ID] != "" || len(a.Domain) > 255 || !domainPattern.MatchString(a.Domain) || strictJSON(a.Bundle) != nil {
			return nil, ErrUnavailable
		}
		var bundle struct {
			Keys []json.RawMessage `json:"keys"`
		}
		if json.Unmarshal(a.Bundle, &bundle) != nil || bundle.Keys == nil || len(bundle.Keys) > 32 {
			return nil, ErrUnavailable
		}
		authorities[a.ID] = a.Domain
	}
	bindings := map[string]bool{}
	for _, b := range p.Bindings {
		d, e := Domain(b.SPIFFEID)
		identity := b.OrganizationID.String() + "/" + b.ClientID
		if e != nil || b.OrganizationID == uuid.Nil || b.ClientID == "" || authorities[b.AuthorityID] != d || bindings[identity] {
			return nil, ErrUnavailable
		}
		if p.Version == 1 && len(b.AuthenticationMethods) != 0 || p.Version >= 2 && len(b.AuthenticationMethods) == 0 {
			return nil, ErrUnavailable
		}
		methods := map[string]bool{}
		for _, method := range b.AuthenticationMethods {
			if (method != Method && method != X509Method && (p.Version != 3 || method != WITMethod)) || methods[method] {
				return nil, ErrUnavailable
			}
			methods[method] = true
		}
		bindings[identity] = true
	}
	return &p, nil
}

func (p *Policy) Resolve(org uuid.UUID, clientID, registeredID string) (*Authority, *Binding, error) {
	return p.ResolveMethod(org, clientID, registeredID, Method)
}

// ResolveMethod requires an explicit per-binding method in policy v2. V1 remains JWT-only.
func (p *Policy) ResolveMethod(org uuid.UUID, clientID, registeredID, method string) (*Authority, *Binding, error) {
	for i := range p.Bindings {
		b := &p.Bindings[i]
		allowed := p.Version == 1 && method == Method
		if p.Version >= 2 {
			for _, registered := range b.AuthenticationMethods {
				if method == registered {
					allowed = true
				}
			}
		}
		if !allowed {
			continue
		}
		if b.OrganizationID == org && b.ClientID == clientID && b.SPIFFEID == registeredID && b.Enabled {
			for j := range p.Authorities {
				if p.Authorities[j].ID == b.AuthorityID {
					return &p.Authorities[j], b, nil
				}
			}
		}
	}
	return nil, nil, ErrDenied
}

// Evidence is non-secret verification output, not an entity registration or an
// authorization decision. Callers must still verify client/tenant/grant policy.
type Evidence struct {
	identity, authority, keyID string
	expiry                     time.Time
	verified                   bool
}

func (e *Evidence) Verified() bool       { return e != nil && e.verified }
func (e *Evidence) Authority() string    { return e.authority }
func (e *Evidence) Identity() string     { return e.identity }
func (e *Evidence) KeyReference() string { return e.authority + ":" + e.keyID }
func (e *Evidence) Expiry() time.Time    { return e.expiry }

func Verify(raw string, a Authority, expectedID, audience string, maxRemaining int, now time.Time) (*Evidence, error) {
	if len(raw) > 16384 || maxRemaining < 1 || maxRemaining > 600 || audience == "" {
		return nil, ErrDenied
	}
	domain, e := Domain(expectedID)
	if e != nil || a.Domain != domain || a.ID == "" {
		return nil, ErrDenied
	}
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return nil, ErrDenied
	}
	h, e := base64.RawURLEncoding.DecodeString(parts[0])
	if e != nil || strictJSON(h) != nil {
		return nil, ErrDenied
	}
	body, e := base64.RawURLEncoding.DecodeString(parts[1])
	if e != nil || strictJSON(body) != nil {
		return nil, ErrDenied
	}
	var temporal map[string]json.RawMessage
	if json.Unmarshal(body, &temporal) != nil {
		return nil, ErrDenied
	}
	for _, name := range []string{"exp", "iat", "nbf"} {
		if raw, ok := temporal[name]; ok {
			var value any
			dec := json.NewDecoder(bytes.NewReader(raw))
			dec.UseNumber()
			if dec.Decode(&value) != nil {
				return nil, ErrDenied
			}
			if _, ok := value.(json.Number); !ok {
				return nil, ErrDenied
			}
		}
	}
	var header map[string]any
	if json.Unmarshal(h, &header) != nil {
		return nil, ErrDenied
	}
	for k, v := range header {
		if k != "alg" && k != "kid" && k != "typ" {
			return nil, ErrDenied
		}
		if _, ok := v.(string); !ok {
			return nil, ErrDenied
		}
	}
	alg, _ := header["alg"].(string)
	if alg != "ES256" && alg != "RS256" && alg != "PS256" {
		return nil, ErrDenied
	}
	if typ, ok := header["typ"]; ok && typ != "JWT" && typ != "JOSE" {
		return nil, ErrDenied
	}
	kid, _ := header["kid"].(string)
	if strictJSON(a.Bundle) != nil {
		return nil, ErrDenied
	}
	var bundle struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if json.Unmarshal(a.Bundle, &bundle) != nil || len(bundle.Keys) > 32 {
		return nil, ErrDenied
	}
	seen := map[string]bool{}
	var verified *jwt.RegisteredClaims
	var verifiedKeyID string
	for _, data := range bundle.Keys {
		var meta map[string]any
		if json.Unmarshal(data, &meta) != nil {
			return nil, ErrDenied
		}
		if meta["use"] != "jwt-svid" || (meta["kty"] != "RSA" && meta["kty"] != "EC") {
			continue
		}
		keyID, _ := meta["kid"].(string)
		if keyID == "" || seen[keyID] {
			return nil, ErrDenied
		}
		seen[keyID] = true
		if _, private := meta["d"]; private {
			return nil, ErrDenied
		}
		if kid != "" && keyID != kid {
			continue
		}
		if keyAlg, ok := meta["alg"]; ok && keyAlg != alg {
			continue
		}
		k, e := jwk.ParseKey(data)
		if e != nil {
			return nil, ErrDenied
		}
		var public any
		if k.Raw(&public) != nil {
			return nil, ErrDenied
		}
		switch key := public.(type) {
		case *rsa.PublicKey:
			if key.N.BitLen() < 2048 || (alg != "RS256" && alg != "PS256") {
				continue
			}
		case *ecdsa.PublicKey:
			if alg != "ES256" || key.Curve.Params().Name != "P-256" {
				continue
			}
		default:
			continue
		}
		claims := &jwt.RegisteredClaims{}
		_, e = jwt.ParseWithClaims(raw, claims, func(*jwt.Token) (any, error) { return public, nil }, jwt.WithValidMethods([]string{alg}), jwt.WithExpirationRequired(), jwt.WithAudience(audience), jwt.WithIssuedAt(), jwt.WithTimeFunc(func() time.Time { return now }))
		if e == nil {
			verified = claims
			verifiedKeyID = keyID
		}
	}
	if verified == nil || verified.Subject != expectedID || len(verified.Audience) != 1 || verified.Audience[0] != audience || verified.ExpiresAt == nil || verified.ExpiresAt.Sub(now) > time.Duration(maxRemaining)*time.Second {
		return nil, ErrDenied
	}
	if verified.IssuedAt != nil && verified.ExpiresAt.Sub(verified.IssuedAt.Time) > time.Duration(maxRemaining)*time.Second {
		return nil, ErrDenied
	}
	return &Evidence{identity: expectedID, authority: a.ID, keyID: verifiedKeyID, expiry: verified.ExpiresAt.Time, verified: true}, nil
}

// strictJSON rejects duplicate keys, excessive nesting and trailing values.
func strictJSON(data []byte) error {
	if !utf8.Valid(data) {
		return ErrDenied
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var value func(int) error
	value = func(depth int) error {
		if depth > 16 {
			return ErrDenied
		}
		token, e := dec.Token()
		if e != nil {
			return e
		}
		switch token {
		case json.Delim('{'):
			seen := map[string]bool{}
			for dec.More() {
				key, e := dec.Token()
				if e != nil {
					return e
				}
				s, ok := key.(string)
				if !ok || seen[s] {
					return ErrDenied
				}
				seen[s] = true
				if e = value(depth + 1); e != nil {
					return e
				}
			}
			end, e := dec.Token()
			if e != nil || end != json.Delim('}') {
				return ErrDenied
			}
		case json.Delim('['):
			for dec.More() {
				if e = value(depth + 1); e != nil {
					return e
				}
			}
			end, e := dec.Token()
			if e != nil || end != json.Delim(']') {
				return ErrDenied
			}
		}
		return nil
	}
	if e := value(0); e != nil {
		return e
	}
	if _, e := dec.Token(); e != io.EOF {
		return ErrDenied
	}
	return nil
}
