package federation

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jws"
	"strings"
)

const (
	WalletDraft06              = "draft-06"
	WalletProviderRole         = "openid_wallet_provider"
	WalletIssuerRole           = "openid_credential_issuer"
	WalletVerifierRole         = "openid_credential_verifier"
	WalletVerifierProviderRole = "openid_credential_verifier_provider"
	WalletAuthorizationRole    = "oauth_authorization_server"
)

type WalletSettings struct {
	Version           string              `json:"version"`
	Anchor            string              `json:"trust_anchor"`
	WalletProviders   []string            `json:"wallet_providers,omitempty"`
	CredentialIssuers []string            `json:"credential_issuers,omitempty"`
	IssuanceTypes     []string            `json:"issuance_types,omitempty"`
	VerifierQueries   []json.RawMessage   `json:"verifier_queries,omitempty"`
	RequiredMarks     map[string][]string `json:"required_marks,omitempty"`
}

func (w *WalletSettings) Issue() bool   { return w != nil && len(w.WalletProviders) != 0 }
func (w *WalletSettings) Present() bool { return w != nil && len(w.CredentialIssuers) != 0 }

func walletRole(role string) bool {
	switch role {
	case WalletProviderRole, WalletIssuerRole, WalletVerifierRole, WalletVerifierProviderRole, WalletAuthorizationRole:
		return true
	}
	return false
}

func validateWalletSettings(w *WalletSettings) error {
	if w == nil {
		return nil
	}
	if w.Version != WalletDraft06 || !validEntityURL(w.Anchor) || (!w.Issue() && !w.Present()) ||
		w.Issue() != (len(w.IssuanceTypes) != 0) || w.Present() != (len(w.VerifierQueries) != 0) ||
		len(w.IssuanceTypes) > 32 || len(w.VerifierQueries) > 16 {
		return fmt.Errorf("invalid Wallet Federation draft-06 role policy")
	}
	for _, peers := range [][]string{w.WalletProviders, w.CredentialIssuers} {
		if len(peers) > 32 {
			return fmt.Errorf("too many Wallet Federation entities")
		}
		for i, id := range peers {
			if len(id) > 1024 || !validEntityURL(id) || slices.Contains(peers[:i], id) {
				return fmt.Errorf("invalid or duplicate wallet federation entity")
			}
		}
	}
	for i, kind := range w.IssuanceTypes {
		if kind == "" || len(kind) > 512 || slices.Contains(w.IssuanceTypes[:i], kind) {
			return fmt.Errorf("invalid or duplicate issuance VCT")
		}
	}
	for _, raw := range w.VerifierQueries {
		var query map[string]any
		if len(raw) > 12*1024 || json.Unmarshal(raw, &query) != nil || query["credentials"] == nil {
			return fmt.Errorf("invalid Wallet Federation DCQL query")
		}
	}
	for role, marks := range w.RequiredMarks {
		if !walletRole(role) || ValidateRequiredMarks(marks) != nil {
			return fmt.Errorf("invalid Wallet Federation Trust Mark policy")
		}
	}
	return nil
}

type WalletRoleProof struct {
	Metadata map[string]json.RawMessage
	Keys     jwk.Set
	Chain    []string
	Expires  time.Time
}

// ResolveWalletRole reuses the current chain and mark processor for draft-06
// roles. A supplied chain is checked against the current effective view.
func (v AuthorityView) ResolveWalletRole(ctx context.Context, slug string, conformance bool, entity, role string, supplied []string) (WalletRoleProof, error) {
	var result WalletRoleProof
	if !v.Config.Enabled || v.Wallet == nil || !walletRole(role) || !slices.Contains(v.Config.TrustAnchors, v.Wallet.Anchor) {
		return result, fmt.Errorf("Wallet Federation authority unavailable")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	r := v.UpstreamResolver(slug, conformance)
	var meta map[string]json.RawMessage
	var expiry int64
	chain, err := r.freshRole(ctx, entity, role, v.Wallet.Anchor, func(chain UpstreamChain) error {
		view, e := resolveRoleMetadata(chain.leaf, chain.chain, role, nil)
		if e != nil {
			return e
		}
		if e = r.requireUpstreamMarks(ctx, &chain, v.Wallet.RequiredMarks[role]); e != nil {
			return e
		}
		expiry, e = r.checkPeerView(ctx, supplied, chain, role, "")
		if e == nil {
			meta = view
		}
		return e
	})
	if err != nil || expiry <= time.Now().Unix() {
		return result, fmt.Errorf("Wallet Federation role proof rejected")
	}
	if raw := meta["jwks"]; len(raw) != 0 {
		result.Keys, err = parseJWKS(raw)
		if err != nil {
			return WalletRoleProof{}, err
		}
	}
	result.Metadata, result.Chain, result.Expires = meta, chain.Statements, time.Unix(expiry, 0)
	return result, nil
}

// WalletSignedChain reads only the protected JOSE header. Claim and signature
// verification is subsequently performed with resolved protocol public keys.
func WalletSignedChain(raw string) ([]string, error) {
	if len(raw) > maxStatementSize || strings.Count(raw, ".") != 2 {
		return nil, fmt.Errorf("invalid wallet compact JWT")
	}
	msg, err := jws.Parse([]byte(raw))
	if err != nil || len(msg.Signatures()) != 1 || len(msg.Signatures()[0].ProtectedHeaders().Critical()) != 0 {
		return nil, fmt.Errorf("invalid wallet protected headers")
	}
	return suppliedTrustHeader(msg.Signatures()[0].ProtectedHeaders(), "trust_chain")
}
