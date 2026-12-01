package oidc

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/clavex-eu/clavex/internal/delegation"
	workload "github.com/clavex-eu/clavex/internal/policy/workload"
	"github.com/google/uuid"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jws"
	"github.com/lestrrat-go/jwx/v2/jwt"
)

// SignDelegationProof uses the effective A1 signer; it never selects a global
// fallback itself. The payload is the durable, exact authorisation snapshot.
func SignDelegationProof(tc *TokenConfig, p delegation.Proof) (string, error) {
	snapshot, e := json.Marshal(p)
	if e != nil {
		return "", e
	}
	t, e := jwt.NewBuilder().Issuer(tc.Issuer+"/delegation").Subject(p.Parent.Subject.String()).Audience([]string{p.Audience}).JwtID(p.ID.String()).IssuedAt(p.IssuedAt).Expiration(p.ExpiresAt).Claim("delegation", json.RawMessage(snapshot)).Build()
	if e != nil {
		return "", e
	}
	return signDelegationJWT(t, tc.Keys, delegation.ProofType)
}
func signDelegationJWT(t jwt.Token, signer Signer, typ string) (string, error) {
	if signer == nil || signer.Algorithm() != jwa.PS256 {
		return "", fmt.Errorf("PS256 signer required")
	}
	key, kid := activeSigningKey(signer)
	if key == nil || kid == "" {
		return "", fmt.Errorf("signer unavailable")
	}
	h := jws.NewHeaders()
	if e := h.Set(jws.TypeKey, typ); e != nil {
		return "", e
	}
	if e := h.Set(jws.KeyIDKey, kid); e != nil {
		return "", e
	}
	raw, e := jwt.Sign(t, jwt.WithKey(jwa.PS256, key, jws.WithProtectedHeaders(h)))
	return string(raw), e
}

// VerifyDelegationProof requires a dedicated typ and issuer, current published
// key with exact kid, PS256 and exact audience; normal access parsing is not used.
func VerifyDelegationProof(raw string, tc *TokenConfig, audience string) (delegation.Proof, error) {
	var p delegation.Proof
	if len(raw) > 32768 || tc == nil || tc.Keys == nil {
		return p, delegation.ErrDenied
	}
	m, e := jws.Parse([]byte(raw))
	if e != nil || len(m.Signatures()) != 1 {
		return p, delegation.ErrDenied
	}
	h := m.Signatures()[0].ProtectedHeaders()
	if h.Type() != delegation.ProofType || h.Algorithm() != jwa.PS256 || h.KeyID() == "" {
		return p, delegation.ErrDenied
	}
	data := tc.Keys.JWKS()
	if provider, ok := tc.Keys.(interface{ VerificationJWKS() []byte }); ok {
		data = provider.VerificationJWKS()
	}
	set, e := jwk.Parse(data)
	if e != nil {
		return p, e
	}
	key, ok := set.LookupKeyID(h.KeyID())
	if !ok {
		return p, delegation.ErrDenied
	}
	t, e := jwt.Parse([]byte(raw), jwt.WithKey(jwa.PS256, key), jwt.WithValidate(true), jwt.WithIssuer(tc.Issuer+"/delegation"))
	if e != nil || len(t.Audience()) != 1 || t.Audience()[0] != audience {
		return p, delegation.ErrDenied
	}
	v, ok := t.Get("delegation")
	if !ok {
		return p, delegation.ErrDenied
	}
	b, e := json.Marshal(v)
	if e != nil {
		return p, e
	}
	if json.Unmarshal(b, &p) != nil || t.JwtID() != p.ID.String() || t.Subject() != p.Parent.Subject.String() || !t.Expiration().Equal(p.ExpiresAt) || !t.IssuedAt().Equal(p.IssuedAt) || p.Audience != audience {
		return p, delegation.ErrDenied
	}
	return p, nil
}

// IssueDelegatedAccessToken creates a resource token, never a local-user login.
func IssueDelegatedAccessToken(tc *TokenConfig, p delegation.Proof, scope string, expiry time.Time) (string, error) {
	subject := workload.ExternalSubject(p.Binding.SourceOrg.String(), p.Parent.Issuer, p.Parent.Subject.String())
	t, e := jwt.NewBuilder().Issuer(tc.Issuer).Subject(subject).Audience([]string{p.Binding.Spec.Resource}).JwtID(uuid.NewString()).IssuedAt(time.Now()).Expiration(expiry).Claim("org_id", p.Binding.TargetOrg.String()).Claim(OAuthClientOwnerClaim, p.Binding.Spec.ActorClient).Claim("azp", p.Binding.Spec.ActorClient).Claim("scope", scope).Claim("act", map[string]any{"type": "client", "sub": p.Binding.Spec.ActorClient, "client_id": p.Binding.Spec.ActorClient, "org_id": p.Binding.TargetOrg.String()}).Build()
	if e != nil {
		return "", e
	}
	return signClientOwnedAccessToken(t, tc.Keys)
}
