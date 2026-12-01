package oidc

import (
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jws"
	"github.com/lestrrat-go/jwx/v2/jwt"
)

// ParseDelegationDPoP is the explicit public fresh_parent profile, not a change
// to the existing FAPI parser. The caller MUST validate nonce and atomically
// consume JTI in the mandatory replay store before authorising any operation.
// It accepts compact ES256/PS256 proofs with public keys only, at most 60s old
// and 5s future skew. ATH is mandatory because a parent access token is used.
func ParseDelegationDPoP(raw, method, endpoint, parent, boundJKT string) (*DPoPKey, string, error) {
	if raw == "" || len(raw) > 16384 || strings.Count(raw, ".") != 2 || boundJKT == "" || parent == "" {
		return nil, "", ErrDPoP
	}
	m, e := jws.Parse([]byte(raw))
	if e != nil || len(m.Signatures()) != 1 {
		return nil, "", ErrDPoP
	}
	hdr := m.Signatures()[0].ProtectedHeaders()
	if hdr.Type() != "dpop+jwt" || (hdr.Algorithm() != jwa.ES256 && hdr.Algorithm() != jwa.PS256) || hdr.JWK() == nil {
		return nil, "", ErrDPoP
	}
	if _, private := hdr.JWK().Get("d"); private {
		return nil, "", ErrDPoP
	}
	var rawKey any
	if hdr.JWK().Raw(&rawKey) != nil {
		return nil, "", ErrDPoP
	}
	switch k := rawKey.(type) {
	case *rsa.PublicKey:
		if hdr.Algorithm() != jwa.PS256 || k.N.BitLen() < 2048 {
			return nil, "", ErrDPoP
		}
	case *ecdsa.PublicKey:
		if hdr.Algorithm() != jwa.ES256 || k.Curve.Params().BitSize != 256 {
			return nil, "", ErrDPoP
		}
	default:
		return nil, "", ErrDPoP
	}
	if e = hdr.JWK().Validate(); e != nil {
		return nil, "", ErrDPoP
	}
	key, e := ParseDPoPProof(raw, method, endpoint)
	if e != nil || key == nil || key.JKT != boundJKT || len(key.JTI) > 128 {
		return nil, "", ErrDPoP
	}
	tok, e := jwt.Parse([]byte(raw), jwt.WithVerify(false), jwt.WithValidate(false))
	if e != nil {
		return nil, "", ErrDPoP
	}
	htm, _ := tok.Get("htm")
	ath, _ := tok.Get("ath")
	nonce, _ := tok.Get("nonce")
	digest := sha256.Sum256([]byte(parent))
	if htm != method || ath != base64.RawURLEncoding.EncodeToString(digest[:]) || time.Since(tok.IssuedAt()) > 60*time.Second || tok.IssuedAt().After(time.Now().Add(5*time.Second)) {
		return nil, "", ErrDPoP
	}
	n, isString := nonce.(string)
	if nonce != nil && !isString {
		return nil, "", ErrDPoP
	}
	if len(n) > 128 {
		return nil, "", ErrDPoP
	}
	return key, n, nil
}
