package handler

import (
	"context"
	"crypto"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/clavex-eu/clavex/internal/federation"
	"github.com/clavex-eu/clavex/internal/models"
	"github.com/clavex-eu/clavex/internal/oid4w"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/lestrrat-go/jwx/v2/jwt"
)

const federationVPClientPrefix = "openid_federation:"

type walletPresentationProof struct {
	org     *models.Organization
	view    federation.AuthorityView
	expires time.Time
	chain   []string
	kid     string
}

func (h *OID4VPHandler) walletVerifierKey() (crypto.Signer, string, error) {
	k, ok := h.jarKey.(crypto.Signer)
	if !ok || k == nil {
		return nil, "", repository.ErrFederationAuthority
	}
	id, err := walletKeyThumb(k.Public())
	return k, id, err
}

func walletVPFormats() map[string]any {
	return map[string]any{"dc+sd-jwt": map[string]any{
		"sd-jwt_alg_values": []string{"ES256", "RS256", "PS256"},
		"kb-jwt_alg_values": []string{"ES256", "PS256"},
	}}
}

func (h *OID4VPHandler) walletVerifierMetadata(org *models.Organization, policy *federation.WalletSettings, fedThumb string) (json.RawMessage, error) {
	k, kid, err := h.walletVerifierKey()
	if err != nil || kid == fedThumb {
		return nil, repository.ErrFederationAuthority
	}
	keys, err := walletPublicJWKS(k.Public(), kid)
	if err != nil {
		return nil, err
	}
	for _, query := range policy.VerifierQueries {
		var dcql map[string]any
		if json.Unmarshal(query, &dcql) != nil || !walletDCQLSupported(dcql) {
			return nil, repository.ErrFederationAuthority
		}
	}
	return json.Marshal(map[string]any{"jwks": keys,
		"response_uris":        []string{walletTenantIssuer(h.cfg.BaseURL(), org.Slug) + "/wallet/response"},
		"dcql_queries":         policy.VerifierQueries,
		"vp_formats_supported": walletVPFormats(),
	})
}

func walletDCQLSupported(query map[string]any) bool {
	parsed, err := oid4w.ParseDCQL(query)
	if err != nil || len(parsed.Credentials) > 8 {
		return false
	}
	for _, c := range parsed.Credentials {
		if c.Format != "dc+sd-jwt" {
			return false
		}
	}
	return true
}

func walletQueryAllowed(query map[string]any, raw json.RawMessage) bool {
	if !walletDCQLSupported(query) {
		return false
	}
	var choices []map[string]any
	if json.Unmarshal(raw, &choices) != nil {
		return false
	}
	request, err := json.Marshal(query)
	if err != nil {
		return false
	}
	for _, choice := range choices {
		canonical, err := json.Marshal(choice)
		if err == nil && string(canonical) == string(request) {
			return true
		}
	}
	return false
}

func (h *OID4VPHandler) admitWalletVerifier(ctx context.Context, org *models.Organization, view federation.AuthorityView, query map[string]any, response string) (*walletPresentationProof, error) {
	if !view.Wallet.Present() {
		return nil, repository.ErrFederationAuthority
	}
	entity := walletTenantIssuer(h.cfg.BaseURL(), org.Slug)
	resolved, err := view.ResolveWalletRole(ctx, org.Slug, org.ConformanceMode, entity, federation.WalletVerifierRole, nil)
	if err != nil {
		return nil, err
	}
	_, kid, err := h.walletVerifierKey()
	var endpoints []string
	localQueries, queryErr := json.Marshal(view.Wallet.VerifierQueries)
	if err != nil || queryErr != nil || !walletKeysContain(resolved.Keys, kid, kid) ||
		json.Unmarshal(resolved.Metadata["response_uris"], &endpoints) != nil || !slices.Contains(endpoints, response) ||
		!walletQueryAllowed(query, localQueries) || !walletQueryAllowed(query, resolved.Metadata["dcql_queries"]) {
		return nil, repository.ErrFederationAuthority
	}
	return &walletPresentationProof{org: org, view: view, expires: resolved.Expires, chain: resolved.Chain, kid: kid}, nil
}

func (p *walletPresentationProof) verify(ctx context.Context, presentation string, query map[string]any, nonce, audience string, local crypto.PublicKey) (*oid4w.VerificationResult, error) {
	raw, _, exists := strings.Cut(presentation, "~")
	if !exists {
		return nil, repository.ErrFederationAuthority
	}
	chain, err := federation.WalletSignedChain(raw)
	if err != nil {
		return nil, err
	}
	declared, err := jwt.Parse([]byte(raw), jwt.WithVerify(false), jwt.WithValidate(false))
	if err != nil || !slices.Contains(p.view.Wallet.CredentialIssuers, declared.Issuer()) {
		return nil, repository.ErrFederationAuthority
	}
	vctValue, _ := declared.Get("vct")
	vct, _ := vctValue.(string)
	entity := declared.Issuer()
	issuer, err := p.view.ResolveWalletRole(ctx, p.org.Slug, p.org.ConformanceMode, entity, federation.WalletIssuerRole, chain)
	if err != nil || !walletRoleURL(issuer, "credential_issuer", entity) || !walletIssuerEntitled(issuer, vct) {
		return nil, repository.ErrFederationAuthority
	}
	key, err := walletCredentialPublicKey(issuer, raw)
	if err != nil {
		return nil, err
	}
	verified, err := oid4w.VerifyDCQLPresentation(ctx, presentation, query, nonce, audience, map[string]crypto.PublicKey{entity: key}, true, local)
	if err != nil || verified == nil || verified.Identity == nil || !verified.Identity.IssuerTrusted || !verified.Identity.HolderBound ||
		verified.Identity.Issuer != entity || verified.Identity.CredentialType != vct {
		return nil, repository.ErrFederationAuthority
	}
	p.expires = earliestWalletExpiry(p.expires, issuer.Expires)
	return verified, nil
}

// A request that started under the experimental profile keeps that profile
// when configuration changes. Eligibility is re-evaluated before completion.
func (h *OID4VPHandler) walletPresentation(ctx context.Context, org *models.Organization, s *models.PresentationSession) (federation.AuthorityView, *walletPresentationProof, error) {
	view, err := h.walletFederation.view(ctx, org)
	if err != nil {
		return view, nil, err
	}
	federated := strings.HasPrefix(s.ClientID, federationVPClientPrefix)
	if federated != view.Wallet.Present() {
		return view, nil, repository.ErrFederationAuthority
	}
	if !federated {
		return view, nil, nil
	}
	if s.ClientID != federationVPClientPrefix+walletTenantIssuer(h.cfg.BaseURL(), org.Slug) ||
		s.CIBAAuthReqID != nil || s.RedirectURI != nil || s.ResponseMode != "direct_post" {
		return view, nil, repository.ErrFederationAuthority
	}
	proof, err := h.admitWalletVerifier(ctx, org, view, s.DCQLQuery, s.ResponseURI)
	return view, proof, err
}
