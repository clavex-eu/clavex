package spiffe

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/lestrrat-go/jwx/v2/jwk"
)

// WITReplay must atomically reserve a proof until expiry in shared storage.
// An ambiguous write is an error, never permission to issue a token.
type WITReplay interface {
	Consume(context.Context, string, time.Duration) (bool, error)
}

type WITEvidence struct {
	identity, authority, keyID string
	expiry                     time.Time
	verified                   bool
}

func (e *WITEvidence) Verified() bool       { return e != nil && e.verified }
func (e *WITEvidence) Identity() string     { return e.identity }
func (e *WITEvidence) Authority() string    { return e.authority }
func (e *WITEvidence) KeyReference() string { return e.authority + ":" + e.keyID }
func (e *WITEvidence) Expiry() time.Time    { return e.expiry }

type witClaims struct {
	jwt.RegisteredClaims
	CNF struct {
		JWK json.RawMessage `json:"jwk"`
	} `json:"cnf"`
}

// compact checks the signed JSON, including duplicate members, before JOSE parsing.
// Only the selected local ES256/RS256/PS256 subset is enabled.
func compact(raw, typ string) (map[string]any, map[string]json.RawMessage, error) {
	if len(raw) == 0 || len(raw) > 16384 {
		return nil, nil, ErrDenied
	}
	p := strings.Split(raw, ".")
	if len(p) != 3 {
		return nil, nil, ErrDenied
	}
	var h map[string]any
	var c map[string]json.RawMessage
	for i := 0; i < 2; i++ {
		b, e := base64.RawURLEncoding.DecodeString(p[i])
		if e != nil || strictJSON(b) != nil {
			return nil, nil, ErrDenied
		}
		if i == 0 {
			if json.Unmarshal(b, &h) != nil {
				return nil, nil, ErrDenied
			}
		} else {
			if json.Unmarshal(b, &c) != nil {
				return nil, nil, ErrDenied
			}
		}
	}
	if h["typ"] != typ || (h["alg"] != "ES256" && h["alg"] != "RS256" && h["alg"] != "PS256") {
		return nil, nil, ErrDenied
	}
	// No key discovery or unimplemented critical extensions.
	for _, n := range []string{"crit", "b64", "jku", "jwk", "x5u", "x5c"} {
		if _, ok := h[n]; ok {
			return nil, nil, ErrDenied
		}
	}
	for _, n := range []string{"exp", "nbf", "iat"} {
		if b, ok := c[n]; ok {
			var v json.Number
			if json.Unmarshal(b, &v) != nil || len(b) == 0 || b[0] == '"' || string(b) == "null" {
				return nil, nil, ErrDenied
			}
			if _, e := v.Float64(); e != nil {
				return nil, nil, ErrDenied
			}
		}
	}
	return h, c, nil
}

func witPublic(data []byte, alg string) (any, error) {
	var m map[string]any
	if strictJSON(data) != nil || json.Unmarshal(data, &m) != nil {
		return nil, ErrDenied
	}
	for _, n := range []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k", "jku", "x5u"} {
		if _, ok := m[n]; ok {
			return nil, ErrDenied
		}
	}
	if a, ok := m["alg"]; ok && a != alg {
		return nil, ErrDenied
	}
	k, e := jwk.ParseKey(data)
	if e != nil {
		return nil, ErrDenied
	}
	var pub any
	if k.Raw(&pub) != nil {
		return nil, ErrDenied
	}
	switch v := pub.(type) {
	case *ecdsa.PublicKey:
		if alg != "ES256" || v.Curve.Params().Name != "P-256" {
			return nil, ErrDenied
		}
	case *rsa.PublicKey:
		if (alg != "RS256" && alg != "PS256") || v.N.BitLen() < 2048 {
			return nil, ErrDenied
		}
	default:
		return nil, ErrDenied
	}
	return pub, nil
}

// VerifyWIT verifies the attestation and its application-layer proof independently,
// then consumes only the proof JTI. Reusing a WIT with a fresh proof is permitted.
func VerifyWIT(ctx context.Context, raw, proof string, a Authority, expectedID, audience, client string, maxRemaining int, now time.Time, replay WITReplay) (*WITEvidence, error) {
	d, e := Domain(expectedID)
	if e != nil || a.ID == "" || d != a.Domain || audience == "" || client == "" || maxRemaining < 1 || maxRemaining > 600 {
		return nil, ErrDenied
	}
	h, claims, e := compact(raw, "wit+jwt")
	if e != nil {
		return nil, e
	}
	if _, ok := claims["aud"]; ok {
		return nil, ErrDenied
	}
	kid, ok := h["kid"].(string)
	if !ok || kid == "" {
		return nil, ErrDenied
	}
	var bundle struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if strictJSON(a.Bundle) != nil || json.Unmarshal(a.Bundle, &bundle) != nil || len(bundle.Keys) > 32 {
		return nil, ErrDenied
	}
	var pub any
	seen := map[string]bool{}
	for _, b := range bundle.Keys {
		var m map[string]any
		if json.Unmarshal(b, &m) != nil {
			return nil, ErrDenied
		}
		id, _ := m["kid"].(string)
		if id != "" {
			if seen[id] {
				return nil, ErrDenied
			}
			seen[id] = true
		}
		if id == kid && m["use"] == "wit-svid" {
			pub, e = witPublic(b, h["alg"].(string))
			if e != nil {
				return nil, e
			}
		}
	}
	if pub == nil {
		return nil, ErrDenied
	}
	c := new(witClaims)
	_, e = jwt.ParseWithClaims(raw, c, func(*jwt.Token) (any, error) { return pub, nil }, jwt.WithValidMethods([]string{h["alg"].(string)}), jwt.WithExpirationRequired(), jwt.WithTimeFunc(func() time.Time { return now }))
	// WIT iat is audit-only (SPIFFE §3.6); nbf controls earliest validity.
	if e != nil || c.Subject != expectedID || c.ExpiresAt == nil || c.ExpiresAt.Sub(now) > time.Duration(maxRemaining)*time.Second {
		return nil, ErrDenied
	}
	var km map[string]any
	if json.Unmarshal(c.CNF.JWK, &km) != nil {
		return nil, ErrDenied
	}
	alg, ok := km["alg"].(string)
	if !ok {
		return nil, ErrDenied
	}
	if u, ok := km["use"]; ok && u != "sig" {
		return nil, ErrDenied
	}
	holder, e := witPublic(c.CNF.JWK, alg)
	if e != nil {
		return nil, e
	}
	ph, pc, e := compact(proof, "oauth-client-attestation-pop+jwt")
	if e != nil || ph["alg"] != alg {
		return nil, ErrDenied
	}
	if _, ok := pc["iat"]; !ok {
		return nil, ErrDenied
	}
	p := new(jwt.RegisteredClaims)
	_, e = jwt.ParseWithClaims(proof, p, func(*jwt.Token) (any, error) { return holder, nil }, jwt.WithValidMethods([]string{alg}), jwt.WithAudience(audience), jwt.WithTimeFunc(func() time.Time { return now }))
	if e != nil || p.IssuedAt == nil || len(p.Audience) != 1 || p.Audience[0] != audience || len(p.ID) < 16 || len(p.ID) > 128 || p.IssuedAt.After(now.Add(5*time.Second)) || now.Sub(p.IssuedAt.Time) > 60*time.Second {
		return nil, ErrDenied
	}
	// Namespace excludes domain, client and policy digest: the same holder/JTI cannot be
	// replayed through a second registered client, WIT renewal or policy rotation.
	key, e := jwk.FromRaw(holder)
	if e != nil {
		return nil, ErrDenied
	}
	// Thumbprint requires SHA-256; hash canonical public JWK through the library.
	thumb, e := key.Thumbprint(crypto.SHA256)
	if e != nil {
		return nil, ErrDenied
	}
	sum := sha256.Sum256([]byte(audience + "\x00" + hex.EncodeToString(thumb) + "\x00" + p.ID))
	if replay == nil {
		return nil, ErrUnavailable
	}
	accepted, e := replay.Consume(ctx, "spiffe:wit:pop:v1:"+hex.EncodeToString(sum[:]), 70*time.Second)
	if e != nil {
		return nil, ErrUnavailable
	}
	if !accepted {
		return nil, ErrDenied
	}
	return &WITEvidence{identity: expectedID, authority: a.ID, keyID: kid, expiry: c.ExpiresAt.Time, verified: true}, nil
}
