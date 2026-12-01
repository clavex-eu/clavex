package federation

import (
	"bytes"
	"context"
	"crypto"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/clavex-eu/clavex/internal/safehttp"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jws"
)

// ── RP registration metadata ──────────────────────────────────────────────────

// RPRegistrationData is the result of a successful trust chain validation.
// All fields are policy-filtered (intersected with the chain's metadata policy).
type RPRegistrationData struct {
	// EntityID is the RP's OIDF entity identifier (same as iss/sub in the JWT).
	EntityID          string
	TrustAnchor       string
	ImmediateSuperior string
	ExpiresAt         int64
	// Name is the RP's human-readable client name (client_name claim).
	Name string
	// RedirectURIs are the RP's allowed redirect endpoints.
	RedirectURIs []string
	// PostLogoutRedirectURIs are the RP's post-logout redirect endpoints.
	PostLogoutRedirectURIs []string
	// GrantTypes lists the OAuth 2.0 grant types the RP requests.
	GrantTypes []string
	// ResponseTypes lists the OIDC response types.
	ResponseTypes []string
	// Scopes is the policy-filtered list of scopes the RP may request.
	Scopes []string
	// Contacts is the RP operator's contact list.
	Contacts []string
	// LogoURI is the RP's application logo.
	LogoURI string
	// JWKSUri is the RP's JWKS endpoint.
	JWKSUri string
	// JWKS is the RP's inline public key set (used when JWKSUri is absent).
	JWKS json.RawMessage
	// TokenEndpointAuthMethod is always "private_key_jwt" for federation clients.
	TokenEndpointAuthMethod string
}

// rpOIDCMetadata mirrors the openid_relying_party metadata sub-object.
type rpOIDCMetadata struct {
	RedirectURIs             []string        `json:"redirect_uris"`
	PostLogoutRedirectURIs   []string        `json:"post_logout_redirect_uris,omitempty"`
	GrantTypes               []string        `json:"grant_types,omitempty"`
	ResponseTypes            []string        `json:"response_types,omitempty"`
	Scope                    string          `json:"scope,omitempty"`
	ClientName               string          `json:"client_name,omitempty"`
	LogoURI                  string          `json:"logo_uri,omitempty"`
	Contacts                 []string        `json:"contacts,omitempty"`
	JWKSUri                  string          `json:"jwks_uri,omitempty"`
	JWKS                     json.RawMessage `json:"jwks,omitempty"`
	TokenEndpointAuthMethod  string          `json:"token_endpoint_auth_method,omitempty"`
	ClientRegistrationTypes  []string        `json:"client_registration_types,omitempty"`
	TokenEndpointAuthMethods []string        `json:"token_endpoint_auth_methods_supported,omitempty"`
}

const rpEntityType = "openid_relying_party"
const maxStatementSize = 512 * 1024

type entityStatementClaims struct {
	TrustMarkIssuers map[string][]string       `json:"trust_mark_issuers"`
	TrustMarkOwners  map[string]trustMarkOwner `json:"trust_mark_owners"`
	TrustMarks       []struct {
		Kind string `json:"trust_mark_type"`
		JWT  string `json:"trust_mark"`
	} `json:"trust_marks"`
	Issuer         string                                           `json:"iss"`
	Subject        string                                           `json:"sub"`
	IssuedAt       int64                                            `json:"iat"`
	ExpiresAt      int64                                            `json:"exp"`
	JWKS           json.RawMessage                                  `json:"jwks"`
	AuthorityHints []string                                         `json:"authority_hints"`
	Audience       json.RawMessage                                  `json:"aud"`
	Metadata       map[string]json.RawMessage                       `json:"metadata"`
	Policy         map[string]map[string]map[string]json.RawMessage `json:"metadata_policy"`
	PolicyCritical []string                                         `json:"metadata_policy_crit"`
	Critical       []string                                         `json:"crit"`
	Constraints    struct {
		MaxPathLength *int     `json:"max_path_length"`
		AllowedTypes  []string `json:"allowed_entity_types"`
		Naming        struct {
			Permitted []string `json:"permitted"`
			Excluded  []string `json:"excluded"`
		} `json:"naming_constraints"`
	} `json:"constraints"`
}

// ── Resolver ──────────────────────────────────────────────────────────────────

// Resolver validates OpenID Federation 1.0 trust chains for explicit registration.
type Resolver struct {
	authorityVersion string
	disableAuto      bool
	disableExplicit  bool
	hc               *http.Client
	trustAnchors     map[string]struct{}
	anchorPins       map[string][]string
	requiredRPMarks  []string
	requiredOPMarks  []string
}

// NewResolver constructs a Resolver. trustAnchors must be non-empty for
// explicit registration to work. An http.Client with a 10-second timeout is
// used by default.
func NewResolver(trustAnchors []string) *Resolver {
	tas := make(map[string]struct{}, len(trustAnchors))
	for _, ta := range trustAnchors {
		tas[ta] = struct{}{}
	}
	return &Resolver{
		hc:           defaultHTTPClient,
		trustAnchors: tas,
	}
}

// defaultHTTPClient is SSRF-guarded: federation entity endpoints are resolved
// from RP-supplied entity IDs, so private/loopback targets are blocked unless
// the operator opts in via SetDefaultHTTPClient.
var defaultHTTPClient = safehttp.Client(10*time.Second, false)

// SetDefaultHTTPClient overrides the client used by resolvers created afterward
// (SSRF-relaxed opt-in wired from the server when
// http.allow_private_outbound_targets is set).
func SetDefaultHTTPClient(hc *http.Client) {
	if hc == nil {
		hc = safehttp.Client(10*time.Second, false)
	}
	defaultHTTPClient = hc
}

// WithHTTPClient overrides the outbound HTTP client for this resolver.
func (r *Resolver) WithHTTPClient(hc *http.Client) *Resolver {
	if hc != nil {
		r.hc = hc
	}
	return r
}

// Validate resolves the request Entity Configuration using its authority hints.
// A protected trust_chain hint is optional and can be resolved afresh.
func (r *Resolver) Validate(ctx context.Context, request []byte, audience string, chain []string) (*RPRegistrationData, error) {
	leaf, err := parseEntityStatement(request)
	if err != nil {
		return nil, err
	}
	var aud string
	if json.Unmarshal(leaf.Audience, &aud) != nil || aud != audience {
		return nil, fmt.Errorf("registration audience mismatch")
	}
	msg, _ := jws.Parse(request)
	hdr := msg.Signatures()[0].ProtectedHeaders()
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	peer, err := suppliedTrustHeader(hdr, "peer_trust_chain")
	if err != nil {
		return nil, err
	}
	supplied, err := suppliedTrustHeader(hdr, "trust_chain")
	if err != nil {
		return nil, err
	}
	if supplied != nil {
		if chain != nil {
			return nil, fmt.Errorf("multiple registration trust chains")
		}
		chain = supplied
	}
	var data *RPRegistrationData
	if len(chain) != 0 {
		data, err = r.validateSuppliedChain(ctx, request, leaf, chain)
	} else {
		data, err = r.validateLeaf(ctx, request, leaf, "explicit")
	}
	if err != nil {
		return nil, err
	}
	if peer != nil {
		view, err := r.validateInboundOPPeer(ctx, peer, audience, data.TrustAnchor, "explicit")
		if err != nil {
			return nil, err
		}
		data.ExpiresAt = min(data.ExpiresAt, view.ExpiresAt)
	}
	return data, nil
}

func (r *Resolver) ValidateByEntityID(ctx context.Context, id string) (*RPRegistrationData, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	raw, leaf, err := r.fetchEntityConfig(ctx, id)
	if err != nil {
		return nil, err
	}
	return r.validateLeaf(ctx, raw, leaf, "automatic")
}

func (r *Resolver) validateSuppliedChain(ctx context.Context, raw []byte, leaf *entityStatementClaims, supplied []string) (*RPRegistrationData, error) {
	if leaf.Subject != leaf.Issuer {
		return nil, fmt.Errorf("registration subject must match issuer")
	}
	admitted, err := r.resolveSuppliedChain(ctx, supplied, leaf.Subject, rpEntityType, "", supplied[0] == string(raw))
	if err != nil {
		return nil, err
	}
	if !slices.Contains(leaf.AuthorityHints, admitted.Superior) {
		return nil, fmt.Errorf("registration does not name the admitted superior")
	}
	current, err := resolveRoleMetadata(admitted.leaf, admitted.chain, rpEntityType, supportedRPMetadata)
	if err != nil {
		return nil, err
	}
	requested, err := resolveRoleMetadata(leaf, admitted.chain, rpEntityType, supportedRPMetadata)
	if err != nil || !equalPeerMetadata(current, requested) {
		return nil, fmt.Errorf("registration changes the effective RP metadata of the supplied chain")
	}
	result, err := r.verifyPath(ctx, leaf, raw, admitted.leaf, admitted.root, admitted.Entities, admitted.chain, "explicit")
	if err != nil {
		return nil, err
	}
	result.ExpiresAt = min(result.ExpiresAt, admitted.ExpiresAt)
	return result, nil
}

func (r *Resolver) resolveSuppliedChain(ctx context.Context, supplied []string, entity, entityType, selectedAnchor string, allowRegistrationLeaf bool) (UpstreamChain, error) {
	if len(supplied) < 3 || len(supplied) > 10 || !validEntityURL(entity) {
		return UpstreamChain{}, fmt.Errorf("invalid supplied trust chain")
	}
	config, err := parseEntityStatement([]byte(supplied[0]))
	if err != nil || config.Issuer != entity || config.Subject != entity || !allowRegistrationLeaf && len(config.Audience) != 0 {
		return UpstreamChain{}, fmt.Errorf("supplied trust chain identifies a different leaf")
	}
	keys, err := parseJWKS(config.JWKS)
	if err != nil || verifyWithJWKS([]byte(supplied[0]), keys) != nil {
		return UpstreamChain{}, fmt.Errorf("invalid supplied leaf configuration")
	}
	path := []string{entity}
	chain := make([]chainStatement, 0, len(supplied)-2)
	for _, compact := range supplied[1 : len(supplied)-1] {
		stmt, err := parseEntityStatement([]byte(compact))
		if err != nil || !validEntityURL(stmt.Issuer) || stmt.Subject != path[len(path)-1] || len(stmt.Audience) != 0 || slices.Contains(path, stmt.Issuer) {
			return UpstreamChain{}, fmt.Errorf("non-contiguous supplied trust chain")
		}
		path = append(path, stmt.Issuer)
		chain = append(chain, chainStatement{[]byte(compact), stmt})
	}
	if !slices.Contains(config.AuthorityHints, path[1]) {
		return UpstreamChain{}, fmt.Errorf("supplied chain starts at an undeclared superior")
	}
	id := path[len(path)-1]
	if _, ok := r.trustAnchors[id]; !ok || selectedAnchor != "" && id != selectedAnchor {
		return UpstreamChain{}, fmt.Errorf("supplied chain does not end at a configured trust anchor")
	}
	rootRaw := []byte(supplied[len(supplied)-1])
	root, err := parseEntityStatement(rootRaw)
	if err != nil || root.Issuer != id || root.Subject != id || len(root.Audience) != 0 {
		return UpstreamChain{}, fmt.Errorf("invalid supplied trust anchor")
	}
	_, anchor, err := r.fetchEntityConfig(ctx, id)
	if err != nil {
		return UpstreamChain{}, err
	}
	rootKeys, err := parseJWKS(root.JWKS)
	if err != nil || verifyWithJWKS(rootRaw, rootKeys) != nil {
		return UpstreamChain{}, fmt.Errorf("supplied root configuration is not self-signed")
	}
	trusted, err := r.trustedAnchorKeys(anchor)
	if err != nil || verifyWithJWKS(rootRaw, trusted) != nil {
		return UpstreamChain{}, fmt.Errorf("supplied trust anchor configuration is not current or trusted")
	}
	exp, authorized, err := r.verifyChain(config, []byte(supplied[0]), anchor, path, chain, entityType)
	if err != nil {
		return UpstreamChain{}, err
	}
	return UpstreamChain{Anchor: id, Superior: path[1], Entities: path, Statements: slices.Clone(supplied),
		ExpiresAt: min(exp, root.ExpiresAt), authorizedKeys: authorized, leaf: config, chain: chain, root: anchor}, nil
}

type chainStatement struct {
	raw    []byte
	claims *entityStatementClaims
}

func (r *Resolver) validateLeaf(ctx context.Context, raw []byte, leaf *entityStatementClaims, mode string) (*RPRegistrationData, error) {
	if !validEntityURL(leaf.Issuer) || leaf.Issuer != leaf.Subject || len(r.trustAnchors) == 0 {
		return nil, fmt.Errorf("invalid leaf entity or missing configured trust anchors")
	}
	leafKeys, err := parseJWKS(leaf.JWKS)
	if err != nil || verifyWithJWKS(raw, leafKeys) != nil {
		return nil, fmt.Errorf("leaf entity configuration signature invalid")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	budget := 32
	var data *RPRegistrationData
	err = r.walkChain(ctx, leaf, []string{leaf.Subject}, nil, &budget, func(root *entityStatementClaims, rootRaw []byte, path []string, chain []chainStatement) error {
		var err error
		data, err = r.verifyPath(ctx, leaf, raw, leaf, root, path, chain, mode)
		return err
	})
	return data, err
}

// Search each authority path independently. An invalid path cannot make keys
// from a different path authoritative.
type verifyCollectedChain func(*entityStatementClaims, []byte, []string, []chainStatement) error

func (r *Resolver) walkChain(ctx context.Context, current *entityStatementClaims, path []string, chain []chainStatement, budget *int, validate verifyCollectedChain) error {
	if len(path) > 8 {
		return fmt.Errorf("federation path too long")
	}
	var lastErr error
	for _, superior := range current.AuthorityHints {
		if *budget == 0 || ctx.Err() != nil {
			break
		}
		*budget = *budget - 1
		if !validEntityURL(superior) || slices.Contains(path, superior) {
			continue
		}
		ecRaw, ec, err := r.fetchEntityConfig(ctx, superior)
		if err != nil {
			lastErr = err
			continue
		}
		var meta struct {
			Fetch string `json:"federation_fetch_endpoint"`
		}
		if json.Unmarshal(ec.Metadata["federation_entity"], &meta) != nil || !validEndpointURL(meta.Fetch) {
			continue
		}
		endpoint, _ := url.Parse(meta.Fetch)
		query := endpoint.Query()
		query.Set("sub", current.Subject)
		endpoint.RawQuery = query.Encode()
		raw, err := r.getJWT(ctx, endpoint.String())
		if err != nil {
			lastErr = err
			continue
		}
		statement, err := parseEntityStatement(raw)
		if err != nil || statement.Issuer != superior || statement.Subject != current.Subject {
			continue
		}
		nextChain := append(chain, chainStatement{raw, statement})
		nextPath := append(path, superior)
		if _, anchor := r.trustAnchors[superior]; anchor {
			trusted, err := r.trustedAnchorKeys(ec)
			if err != nil || verifyWithJWKS(ecRaw, trusted) != nil {
				lastErr = fmt.Errorf("trust anchor configuration signature does not match trusted keys")
				continue
			}
			err = validate(ec, ecRaw, nextPath, nextChain)
			if err == nil {
				return nil
			}
			lastErr = err
			continue
		}
		err = r.walkChain(ctx, ec, nextPath, nextChain, budget, validate)
		if err == nil {
			return nil
		}
		lastErr = err
	}
	if lastErr != nil {
		return lastErr
	}
	return fmt.Errorf("no acceptable path to a configured trust anchor")
}

func (r *Resolver) trustedAnchorKeys(anchor *entityStatementClaims) (jwk.Set, error) {
	keys, err := parseJWKS(anchor.JWKS)
	if err != nil {
		return nil, err
	}
	if pins, pinned := r.anchorPins[anchor.Subject]; pinned {
		trusted := jwk.NewSet()
		for i := 0; i < keys.Len(); i++ {
			key, _ := keys.Key(i)
			digest, err := key.Thumbprint(crypto.SHA256)
			if err == nil && slices.Contains(pins, base64.RawURLEncoding.EncodeToString(digest)) {
				_ = trusted.AddKey(key)
			}
		}
		keys = trusted
	}
	return keys, nil
}

func (r *Resolver) verifyChain(leaf *entityStatementClaims, leafRaw []byte, anchor *entityStatementClaims, path []string, chain []chainStatement, entityType string) (int64, jwk.Set, error) {
	keys, err := r.trustedAnchorKeys(anchor)
	if err != nil {
		return 0, nil, err
	}
	expires := min(leaf.ExpiresAt, anchor.ExpiresAt)
	for i := len(chain) - 1; i >= 0; i-- {
		stmt := chain[i]
		if err := verifyWithJWKS(stmt.raw, keys); err != nil {
			return 0, nil, fmt.Errorf("subordinate statement is not signed by the superior's authorized key")
		}
		if err := checkConstraints(stmt.claims, path[:i+1], entityType); err != nil {
			return 0, nil, err
		}
		expires = min(expires, stmt.claims.ExpiresAt)
		keys, err = parseJWKS(stmt.claims.JWKS)
		if err != nil {
			return 0, nil, err
		}
	}
	if err := verifyWithJWKS(leafRaw, keys); err != nil {
		return 0, nil, fmt.Errorf("leaf statement is not signed by an authorized subordinate key")
	}
	if expires <= time.Now().Unix() {
		return 0, nil, fmt.Errorf("trust chain expired during resolution")
	}
	return expires, keys, nil
}

func (r *Resolver) verifyPath(ctx context.Context, leaf *entityStatementClaims, leafRaw []byte, markLeaf, anchor *entityStatementClaims, path []string, chain []chainStatement, mode string) (*RPRegistrationData, error) {
	expires, _, err := r.verifyChain(leaf, leafRaw, anchor, path, chain, rpEntityType)
	if err != nil {
		return nil, err
	}
	proof := UpstreamChain{Anchor: anchor.Subject, ExpiresAt: expires, root: anchor, leaf: markLeaf}
	if err := r.requireUpstreamMarks(ctx, &proof, r.requiredRPMarks); err != nil {
		return nil, err
	}
	rp, err := resolveRPMetadata(leaf, chain, mode)
	if err != nil {
		return nil, err
	}
	return &RPRegistrationData{
		EntityID: leaf.Subject, Name: rp.ClientName, RedirectURIs: rp.RedirectURIs,
		PostLogoutRedirectURIs: rp.PostLogoutRedirectURIs, GrantTypes: rp.GrantTypes,
		ResponseTypes: rp.ResponseTypes, Scopes: strings.Fields(rp.Scope), Contacts: rp.Contacts,
		LogoURI: rp.LogoURI, JWKSUri: rp.JWKSUri, JWKS: rp.JWKS,
		TokenEndpointAuthMethod: rp.TokenEndpointAuthMethod, TrustAnchor: anchor.Subject,
		ImmediateSuperior: path[1], ExpiresAt: proof.ExpiresAt,
	}, nil
}

func checkConstraints(stmt *entityStatementClaims, descendants []string, entityType string) error {
	constraints := stmt.Constraints
	if constraints.MaxPathLength != nil && len(descendants)-1 > *constraints.MaxPathLength {
		return fmt.Errorf("federation path length constraint exceeded")
	}
	if entityType != "" && entityType != "federation_entity" && constraints.AllowedTypes != nil && !slices.Contains(constraints.AllowedTypes, entityType) {
		return fmt.Errorf("federation RP entity type forbidden by trust chain")
	}
	for _, id := range descendants {
		u, _ := url.Parse(id)
		host := strings.ToLower(u.Hostname())
		matches := func(names []string) bool {
			return slices.ContainsFunc(names, func(name string) bool {
				name = strings.ToLower(name)
				if strings.HasPrefix(name, ".") {
					return len(host) > len(name) && strings.HasSuffix(host, name)
				}
				return name == host
			})
		}
		if matches(constraints.Naming.Excluded) || constraints.Naming.Permitted != nil && !matches(constraints.Naming.Permitted) {
			return fmt.Errorf("federation naming constraint violated")
		}
	}
	return nil
}

func validEndpointURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && !strings.Contains(raw, "#")
}

func validEntityURL(raw string) bool {
	return validEndpointURL(raw) && !strings.Contains(raw, "?")
}

func (r *Resolver) fetchEntityConfig(ctx context.Context, entityID string) ([]byte, *entityStatementClaims, error) {
	if !validEntityURL(entityID) {
		return nil, nil, fmt.Errorf("invalid federation entity identifier")
	}
	raw, err := r.getJWT(ctx, strings.TrimSuffix(entityID, "/")+"/.well-known/openid-federation")
	if err != nil {
		return nil, nil, err
	}
	ec, err := parseEntityStatement(raw)
	if err != nil || ec.Issuer != entityID || ec.Subject != entityID {
		return nil, nil, fmt.Errorf("invalid entity configuration for %s", entityID)
	}
	keys, err := parseJWKS(ec.JWKS)
	if err != nil || verifyWithJWKS(raw, keys) != nil {
		return nil, nil, fmt.Errorf("entity configuration signature invalid for %s", entityID)
	}
	return raw, ec, nil
}

// ProtocolHTTPClient applies the same retrieval boundary to OIDC keys and
// Request Objects. Configured entity endpoints may not redirect elsewhere.
func (r *Resolver) ProtocolHTTPClient() *http.Client {
	client := *r.hc
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &client
}

func (r *Resolver) getJWT(ctx context.Context, endpoint string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", ContentType)
	resp, err := r.ProtocolHTTPClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("federation retrieval failed: HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxStatementSize+1))
	if err != nil || len(body) > maxStatementSize {
		return nil, fmt.Errorf("could not read bounded entity statement")
	}
	return bytes.TrimSpace(body), nil
}

func parseEntityStatement(compact []byte) (*entityStatementClaims, error) {
	if len(compact) > maxStatementSize || bytes.Count(compact, []byte(".")) != 2 {
		return nil, fmt.Errorf("expected compact entity statement")
	}
	msg, err := jws.Parse(compact)
	if err != nil || len(msg.Signatures()) != 1 {
		return nil, fmt.Errorf("invalid entity statement JWS")
	}
	hdr := msg.Signatures()[0].ProtectedHeaders()
	if hdr.Type() != "entity-statement+jwt" || hdr.KeyID() == "" || len(hdr.Critical()) != 0 {
		return nil, fmt.Errorf("invalid protected entity statement headers")
	}
	switch hdr.Algorithm() {
	case jwa.RS256, jwa.RS384, jwa.RS512, jwa.PS256, jwa.PS384, jwa.PS512, jwa.ES256, jwa.ES384, jwa.ES512:
	default:
		return nil, fmt.Errorf("unsupported entity statement signing algorithm")
	}
	var claims entityStatementClaims
	if err := json.Unmarshal(msg.Payload(), &claims); err != nil {
		return nil, err
	}
	now := time.Now().Unix()
	if claims.IssuedAt <= 0 || claims.IssuedAt > now+60 || claims.ExpiresAt <= now || claims.ExpiresAt <= claims.IssuedAt {
		return nil, fmt.Errorf("entity statement has invalid validity interval")
	}
	for _, name := range claims.Critical {
		switch name {
		case "iss", "sub", "iat", "exp", "jwks", "authority_hints", "metadata", "metadata_policy", "metadata_policy_crit", "constraints":
		default:
			return nil, fmt.Errorf("unsupported critical entity statement claim %q", name)
		}
	}
	return &claims, nil
}

func parseJWKS(raw json.RawMessage) (jwk.Set, error) {
	ks, err := jwk.Parse(raw)
	if err != nil || ks.Len() == 0 {
		return nil, fmt.Errorf("missing or invalid public JWKS")
	}
	for i := 0; i < ks.Len(); i++ {
		key, _ := ks.Key(i)
		switch key.(type) {
		case jwk.RSAPublicKey, jwk.ECDSAPublicKey:
		default:
			return nil, fmt.Errorf("unsupported or non-public federation JWK")
		}
	}
	return ks, nil
}

func verifyWithJWKS(compact []byte, ks jwk.Set) error {
	_, err := jws.Verify(compact, jws.WithKeySet(ks, jws.WithInferAlgorithmFromKey(true)))
	return err
}

func (r *Resolver) trustAnchorList() []string {
	out := make([]string, 0, len(r.trustAnchors))
	for ta := range r.trustAnchors {
		out = append(out, ta)
	}
	return out
}
