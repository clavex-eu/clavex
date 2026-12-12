package handler

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/clavex-eu/clavex/internal/config"
	"github.com/clavex-eu/clavex/internal/federation"
	"github.com/clavex-eu/clavex/internal/models"
	"github.com/clavex-eu/clavex/internal/oid4w"
	"github.com/clavex-eu/clavex/internal/oidc"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/labstack/echo/v4"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jws"
	"github.com/lestrrat-go/jwx/v2/jwt"
)

type walletFederationRuntime struct {
	repo *repository.FederationRepository
	cfg  *config.Config
}

// AttachWalletFederation supplies one SQL authority to the existing VCI/VP
// handlers. Entity Configuration calls the same handlers for protocol metadata.
func AttachWalletFederation(cfg *config.Config, pool *pgxpool.Pool, vci *OID4VCIHandler, vp *OID4VPHandler, fed *federation.Handler) {
	runtime := &walletFederationRuntime{repo: repository.NewFederationRepository(pool), cfg: cfg}
	vci.walletFederation, vp.walletFederation = runtime, runtime
	fed.WithWalletRoles(func(ctx context.Context, org *models.Organization, view federation.AuthorityView, signer oidc.Signer) (map[string]json.RawMessage, error) {
		out := make(map[string]json.RawMessage)
		federationKey, err := walletKeyThumb(signer.CryptoSigner().Public())
		if err != nil {
			return nil, err
		}
		if view.Wallet.Issue() {
			meta, server, err := vci.walletIssuerMetadata(ctx, org, view.Wallet, federationKey)
			if err != nil {
				return nil, err
			}
			out[federation.WalletIssuerRole], out[federation.WalletAuthorizationRole] = meta, server
		}
		if view.Wallet.Present() {
			meta, err := vp.walletVerifierMetadata(org, view.Wallet, federationKey)
			if err != nil {
				return nil, err
			}
			out[federation.WalletVerifierRole] = meta
		}
		return out, nil
	})
}

func (r *walletFederationRuntime) view(ctx context.Context, org *models.Organization) (federation.AuthorityView, error) {
	if r == nil {
		return federation.AuthorityView{}, nil
	}
	view, err := federation.ResolveAuthority(ctx, r.repo, r.cfg.Federation, org.ID, org.Slug, org.ConformanceMode)
	if err != nil {
		return view, err
	}
	if view.Wallet != nil && (!view.Config.Enabled || view.SigningCredentialID == nil || !slices.Contains(view.Config.TrustAnchors, view.Wallet.Anchor)) {
		return view, repository.ErrFederationAuthority
	}
	return view, nil
}

func walletKeyThumb(pub crypto.PublicKey) (string, error) {
	k, e := jwk.FromRaw(pub)
	if e != nil {
		return "", e
	}
	sum, e := k.Thumbprint(crypto.SHA256)
	return base64.RawURLEncoding.EncodeToString(sum), e
}

func walletKeysContain(keys jwk.Set, kid, thumb string) bool {
	if keys == nil || thumb == "" {
		return false
	}
	for i := 0; i < keys.Len(); i++ {
		k, _ := keys.Key(i)
		sum, e := k.Thumbprint(crypto.SHA256)
		if e == nil && k.KeyID() == kid && base64.RawURLEncoding.EncodeToString(sum) == thumb && k.KeyUsage() != "enc" {
			return true
		}
	}
	return false
}

func walletPublicJWKS(pub crypto.PublicKey, kid string) (json.RawMessage, error) {
	key, err := jwk.FromRaw(pub)
	if err != nil {
		return nil, err
	}
	if err = key.Set(jwk.KeyIDKey, kid); err != nil {
		return nil, err
	}
	if err = key.Set(jwk.KeyUsageKey, "sig"); err != nil {
		return nil, err
	}
	return json.Marshal(map[string]any{"keys": []jwk.Key{key}})
}

func (h *OID4VCIHandler) walletCredentialSigner(ctx context.Context, org *models.Organization) (oidc.Signer, error) {
	if h.credentialSigningErr != nil {
		return nil, h.credentialSigningErr
	}
	if h.credentialSigner != nil {
		if _, _, err := h.credentialSigner.MetadataCertificateChain(h.cfg.BaseURL() + "/" + org.Slug); err != nil {
			return nil, err
		}
		return h.credentialSigner, nil
	}
	signer, err := h.signerForOrg(ctx, org.ID, h.keys)
	if err != nil {
		return nil, err
	}
	return oidc.SigningSnapshot(signer), nil
}

func walletImmediateSDJWT(cfg *models.CredentialConfig) bool {
	return cfg.CredentialFormat != "mso_mdoc" && !cfg.DeferredIssuance && len(cfg.PresentationDefinitionVPR) == 0
}

func (h *OID4VCIHandler) walletIssuerMetadata(ctx context.Context, org *models.Organization, policy *federation.WalletSettings, fedThumb string) (json.RawMessage, json.RawMessage, error) {
	configs, err := h.repo.ListCredentialConfigs(ctx, org.ID)
	if err != nil {
		return nil, nil, err
	}
	configs = slices.DeleteFunc(configs, func(c models.CredentialConfig) bool {
		return !slices.Contains(policy.IssuanceTypes, c.VCT) || !walletImmediateSDJWT(&c)
	})
	if len(configs) != len(policy.IssuanceTypes) {
		return nil, nil, repository.ErrFederationAuthority
	}
	key, err := h.walletCredentialSigner(ctx, org)
	if err != nil {
		return nil, nil, err
	}
	thumb, err := walletKeyThumb(key.CryptoSigner().Public())
	if err != nil || thumb == fedThumb {
		return nil, nil, repository.ErrFederationAuthority
	}
	jwks, err := walletPublicJWKS(key.CryptoSigner().Public(), key.KID())
	if err != nil {
		return nil, nil, err
	}
	meta := oid4w.BuildIssuerMetadata(h.cfg.BaseURL(), org.Slug, configs, org.ConformanceMode)
	meta.DeferredCredentialEndpoint, meta.BatchCredentialEndpoint = "", ""
	// The existing credential endpoint supports individual and plural proofs.
	meta.BatchCredentialIssuance = nil
	for _, cfg := range meta.CredentialConfigurationsSupported {
		cfg.CredentialSigningAlgValuesSupported = []string{string(key.Algorithm())}
	}
	issuer, err := json.Marshal(struct {
		*oid4w.CredentialIssuerMetadata
		JWKS json.RawMessage `json:"jwks"`
	}{meta, jwks})
	if err != nil {
		return nil, nil, err
	}
	base := meta.CredentialIssuer
	server, err := json.Marshal(map[string]any{"issuer": base, "authorization_endpoint": base + "/authorize", "token_endpoint": base + "/oid4vci/token",
		"jwks_uri":                 base + "/.well-known/jwks.json",
		"grant_types_supported":    []string{"authorization_code", "urn:ietf:params:oauth:grant-type:pre-authorized_code"},
		"response_types_supported": []string{"code"}, "code_challenge_methods_supported": []string{"S256"},
		"dpop_signing_alg_values_supported":     []string{"ES256", "RS256", "PS256"},
		"token_endpoint_auth_methods_supported": []string{"attest_jwt_client_auth"}})
	return issuer, server, err
}

func (h *OID4VCIHandler) admitFederatedWallet(c echo.Context, org *models.Organization, view federation.AuthorityView, raw string) (jwk.Set, *repository.WalletFederationGrant, map[string]bool, error) {
	var trust jwk.Set
	chain, err := federation.WalletSignedChain(raw)
	if err != nil {
		return trust, nil, nil, err
	}
	tok, err := jwt.Parse([]byte(raw), jwt.WithVerify(false), jwt.WithValidate(false))
	if err != nil || !slices.Contains(view.Wallet.WalletProviders, tok.Issuer()) || !tok.Expiration().After(time.Now()) {
		return trust, nil, nil, repository.ErrFederationAuthority
	}
	if _, status := tok.Get("status"); !status && tok.Expiration().Sub(tok.IssuedAt()) > 5*time.Minute {
		return trust, nil, nil, repository.ErrFederationAuthority
	}
	cnf, ok := tok.Get("cnf")
	if !ok {
		return trust, nil, nil, repository.ErrFederationAuthority
	}
	encoded, err := json.Marshal(cnf)
	var holder struct {
		Key json.RawMessage `json:"jwk"`
	}
	if err != nil || json.Unmarshal(encoded, &holder) != nil {
		return trust, nil, nil, repository.ErrFederationAuthority
	}
	key, err := jwk.ParseKey(holder.Key)
	if err != nil {
		return trust, nil, nil, err
	}
	switch key.(type) {
	case jwk.RSAPublicKey, jwk.ECDSAPublicKey:
	default:
		return trust, nil, nil, repository.ErrFederationAuthority
	}
	ctx, cancel := context.WithTimeout(c.Request().Context(), 12*time.Second)
	defer cancel()
	provider, err := view.ResolveWalletRole(ctx, org.Slug, org.ConformanceMode, tok.Issuer(), federation.WalletProviderRole, chain)
	if err != nil {
		return trust, nil, nil, repository.ErrFederationAuthority
	}
	protocolKey, err := walletProtocolKey(provider, raw)
	if err != nil {
		return trust, nil, nil, err
	}
	trust = jwk.NewSet()
	if err = trust.AddKey(protocolKey); err != nil {
		return nil, nil, nil, err
	}
	entity := h.cfg.BaseURL() + "/" + org.Slug
	issuer, err := view.ResolveWalletRole(ctx, org.Slug, org.ConformanceMode, entity, federation.WalletIssuerRole, nil)
	if err != nil {
		return trust, nil, nil, err
	}
	as, err := view.ResolveWalletRole(ctx, org.Slug, org.ConformanceMode, entity, federation.WalletAuthorizationRole, nil)
	if err != nil || !walletRoleURL(as, "issuer", entity) || !walletRoleURL(as, "token_endpoint", entity+"/oid4vci/token") ||
		!walletRoleAllows(as, "grant_types_supported", c.FormValue("grant_type")) ||
		!walletRoleAllows(as, "token_endpoint_auth_methods_supported", "attest_jwt_client_auth") ||
		!walletRoleURL(issuer, "credential_issuer", entity) || !walletRoleURL(issuer, "credential_endpoint", entity+"/oid4vci/credential") {
		return trust, nil, nil, repository.ErrFederationAuthority
	}
	signer, err := h.walletCredentialSigner(ctx, org)
	if err != nil {
		return trust, nil, nil, err
	}
	thumb, err := walletKeyThumb(signer.CryptoSigner().Public())
	if err != nil || !walletKeysContain(issuer.Keys, signer.KID(), thumb) {
		return trust, nil, nil, repository.ErrFederationAuthority
	}
	expires := earliestWalletExpiry(provider.Expires, issuer.Expires, as.Expires, tok.Expiration())
	vcts := make(map[string]bool)
	for _, vct := range view.Wallet.IssuanceTypes {
		vcts[vct] = walletIssuerEntitled(issuer, vct)
	}
	return trust, &repository.WalletFederationGrant{
		Revision: view.Version, Provider: tok.Issuer(), IssuerKey: thumb, Expires: expires,
	}, vcts, nil
}

func walletRoleURL(proof federation.WalletRoleProof, field, want string) bool {
	var value string
	return json.Unmarshal(proof.Metadata[field], &value) == nil && value == want
}

func walletRoleAllows(proof federation.WalletRoleProof, field, value string) bool {
	var values []string
	return json.Unmarshal(proof.Metadata[field], &values) == nil && slices.Contains(values, value)
}

func walletIssuerEntitled(proof federation.WalletRoleProof, vct string) bool {
	var configs map[string]struct {
		Format string `json:"format"`
		VCT    string `json:"vct"`
	}
	if vct == "" || json.Unmarshal(proof.Metadata["credential_configurations_supported"], &configs) != nil {
		return false
	}
	for _, cfg := range configs {
		if cfg.Format == "dc+sd-jwt" && cfg.VCT == vct {
			return true
		}
	}
	return false
}

func earliestWalletExpiry(first time.Time, others ...time.Time) time.Time {
	for _, value := range others {
		if value.Before(first) {
			first = value
		}
	}
	return first
}

func walletProtocolKey(proof federation.WalletRoleProof, compact string) (jwk.Key, error) {
	msg, err := jws.Parse([]byte(compact))
	if err != nil || proof.Keys == nil || len(msg.Signatures()) != 1 {
		return nil, repository.ErrFederationAuthority
	}
	h := msg.Signatures()[0].ProtectedHeaders()
	if h.KeyID() == "" || h.Algorithm().String() != "ES256" && h.Algorithm().String() != "PS256" && h.Algorithm().String() != "RS256" {
		return nil, repository.ErrFederationAuthority
	}
	var selected jwk.Key
	for i := 0; i < proof.Keys.Len(); i++ {
		key, _ := proof.Keys.Key(i)
		if key.KeyID() != h.KeyID() {
			continue
		}
		if selected != nil || key.KeyUsage() == "enc" || key.Algorithm() != nil && key.Algorithm().String() != "" && key.Algorithm().String() != h.Algorithm().String() {
			return nil, repository.ErrFederationAuthority
		}
		selected = key
	}
	if selected == nil {
		return nil, repository.ErrFederationAuthority
	}
	return selected, nil
}

func walletCredentialPublicKey(proof federation.WalletRoleProof, compact string) (crypto.PublicKey, error) {
	key, err := walletProtocolKey(proof, compact)
	if err != nil {
		return nil, err
	}
	var pub crypto.PublicKey
	if err = key.Raw(&pub); err != nil {
		return nil, err
	}
	switch pub.(type) {
	case *ecdsa.PublicKey, *rsa.PublicKey:
		return pub, nil
	default:
		return nil, repository.ErrFederationAuthority
	}
}

func walletTenantIssuer(base, slug string) string { return strings.TrimSuffix(base, "/") + "/" + slug }

func unsupportedWalletProfile() error {
	return fmt.Errorf("operation is unavailable under Wallet Federation draft-06")
}

func walletGrantProof(g *repository.WalletIssuanceGrant) *repository.WalletFederationGrant {
	if g == nil {
		return nil
	}
	return g.WalletFederation
}

func (h *OID4VCIHandler) fenceNewWalletGrant(ctx context.Context, repo *repository.OID4WRepository, g *repository.WalletIssuanceGrant, cfg *models.CredentialConfig, client walletClientIdentity) error {
	if h.walletFederation == nil {
		return nil
	}
	if client.Federation != nil {
		if !walletImmediateSDJWT(cfg) || !client.FederatedTypes[cfg.VCT] || g.DPoPJKT == "" || g.DPoPJKT != client.AttestationJKT {
			return repository.ErrFederationAuthority
		}
		g.WalletFederation = client.Federation
		g.ExpiresAt = earliestWalletExpiry(g.ExpiresAt, client.Federation.Expires)
	}
	return repo.FenceWalletGrant(ctx, g.OrgID, g.WalletFederation)
}
