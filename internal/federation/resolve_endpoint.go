package federation

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/clavex-eu/clavex/internal/models"
	"github.com/labstack/echo/v4"
	"github.com/lestrrat-go/jwx/v2/jwa"
)

var (
	resolveSlots       = make(chan struct{}, 8)
	errResolveMetadata = errors.New("the requested metadata is unavailable or violates federation policy")
)

func validResolveEntityType(value string) bool {
	return len(value) > 0 && len(value) <= 256 && strings.IndexFunc(value, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}) == -1
}

type resolvedEntity struct {
	Metadata map[string]map[string]json.RawMessage
	Chain    UpstreamChain
	Marks    []map[string]string
}

func (h *Handler) optionalEndpointAuthority(c echo.Context) (*models.Organization, AuthorityView, error) {
	ctx := c.Request().Context()
	slug := c.Param("org_slug")
	org, err := h.orgs.GetBySlug(ctx, slug)
	if err != nil || !org.IsActive {
		return nil, AuthorityView{}, echo.ErrNotFound
	}
	view, err := ResolveAuthority(ctx, h.fed, h.cfg.Federation, org.ID, slug, org.ConformanceMode)
	if err != nil {
		return nil, AuthorityView{}, echo.ErrServiceUnavailable
	}
	if !view.Config.Enabled {
		return nil, AuthorityView{}, echo.ErrNotFound
	}
	return org, view, nil
}

func endpointEntityID(issuer string, view AuthorityView) string {
	if view.Config.TrustAnchorMode && view.Config.TrustAnchorEntityID != "" {
		return view.Config.TrustAnchorEntityID
	}
	return issuer
}

func optionalEndpointError(c echo.Context, status int, code, detail string) error {
	c.Response().Header().Set("Cache-Control", "no-store")
	return c.JSON(status, map[string]string{"error": code, "error_description": detail})
}

func optionalAuthorityError(c echo.Context, err error) error {
	if errors.Is(err, echo.ErrNotFound) {
		return optionalEndpointError(c, 404, "invalid_issuer", "This issuer does not publish the endpoint")
	}
	return optionalEndpointError(c, 503, "temporarily_unavailable", "Federation authority is unavailable")
}

func optionalSigningAlgorithm(trustAnchor bool, alg jwa.SignatureAlgorithm) jwa.SignatureAlgorithm {
	if trustAnchor {
		return jwa.PS256
	}
	return alg
}

// ResolveEntity implements the public GET profile over an explicitly configured
// tenant subject allowlist. Unsupported or unauthorized inputs cause no fetch.
func (h *Handler) ResolveEntity(c echo.Context) error {
	org, view, err := h.optionalEndpointAuthority(c)
	if err != nil {
		return optionalAuthorityError(c, err)
	}
	if len(view.ResolveSubjects) == 0 || len(view.Config.TrustAnchors) == 0 {
		return optionalAuthorityError(c, echo.ErrNotFound)
	}
	raw := c.Request().URL.RawQuery
	if len(raw) > 8192 {
		return optionalEndpointError(c, 400, "invalid_request", "Resolve query is too large")
	}
	q, err := url.ParseQuery(raw)
	if err != nil || len(q["sub"]) != 1 || !validEntityURL(q.Get("sub")) ||
		len(q["trust_anchor"]) == 0 || len(q["trust_anchor"]) > 4 || len(q["entity_type"]) > 12 {
		return optionalEndpointError(c, 400, "invalid_request", "A subject and one to four trust anchors are required")
	}
	for key := range q {
		if key != "sub" && key != "trust_anchor" && key != "entity_type" {
			return optionalEndpointError(c, 400, "unsupported_parameter", "A query parameter is unsupported")
		}
	}
	for _, kind := range q["entity_type"] {
		if !validResolveEntityType(kind) {
			return optionalEndpointError(c, 400, "invalid_metadata", "Invalid entity type identifier")
		}
	}
	sub := q.Get("sub")
	if !slices.Contains(view.ResolveSubjects, sub) {
		return optionalEndpointError(c, 404, "invalid_subject", "This tenant does not serve the requested subject")
	}
	anchors := make([]string, 0, len(q["trust_anchor"]))
	for _, anchor := range q["trust_anchor"] {
		if !validEntityURL(anchor) {
			return optionalEndpointError(c, 400, "invalid_request", "Invalid trust anchor identifier")
		}
		if slices.Contains(view.Config.TrustAnchors, anchor) && !slices.Contains(anchors, anchor) {
			anchors = append(anchors, anchor)
		}
	}
	if len(anchors) == 0 {
		return optionalEndpointError(c, 404, "invalid_trust_anchor", "None of the requested trust anchors is configured for this tenant")
	}
	select {
	case resolveSlots <- struct{}{}:
		defer func() { <-resolveSlots }()
	default:
		return optionalEndpointError(c, 503, "temporarily_unavailable", "Resolve concurrency limit reached")
	}
	ctx, cancel := context.WithTimeout(c.Request().Context(), 12*time.Second)
	defer cancel()
	r := view.UpstreamResolver(org.Slug, org.ConformanceMode)
	result, err := r.resolveEntity(ctx, sub, anchors, q["entity_type"], view.RequiredRPMarks, view.RequiredOPMarks)
	if errors.Is(err, errResolveMetadata) {
		return optionalEndpointError(c, 400, "invalid_metadata", errResolveMetadata.Error())
	}
	if err != nil {
		return optionalEndpointError(c, 400, "invalid_trust_chain", "A current, policy-compliant trust chain could not be validated")
	}
	signer, err := h.signingKey(c, view)
	if err != nil {
		return optionalEndpointError(c, 503, "temporarily_unavailable", "Federation signing is unavailable")
	}
	issuer := endpointEntityID(h.cfg.HTTP.IssuerURLFromBase(h.cfg.Auth.IssuerBase, org.Slug), view)
	now := time.Now().Unix()
	if result.Chain.ExpiresAt <= now {
		return optionalEndpointError(c, 400, "invalid_trust_chain", "The resolved evidence has expired")
	}
	claims := map[string]any{"iss": issuer, "sub": sub, "iat": now, "exp": result.Chain.ExpiresAt,
		"metadata": result.Metadata, "trust_chain": result.Chain.Statements}
	if len(result.Marks) != 0 {
		claims["trust_marks"] = result.Marks
	}
	const typ = "resolve-response+jwt"
	signed, err := signFederationJWT(signer, optionalSigningAlgorithm(view.Config.TrustAnchorMode, opFederationSigningAlgorithm(signer)), typ, claims)
	if err != nil || len(signed) > 4*maxStatementSize {
		return optionalEndpointError(c, 500, "server_error", "Unable to sign a bounded Resolve result")
	}
	_, err = h.fed.CommitOpenIDPublication(ctx, org.ID, view.Version, issuer, view.SigningCredentialID, view.HistoricalKeys, false)
	if err != nil || result.Chain.ExpiresAt <= time.Now().Unix() {
		return optionalEndpointError(c, 503, "temporarily_unavailable", "Federation authority or evidence changed")
	}
	c.Response().Header().Set("Cache-Control", "no-store")
	return c.Blob(http.StatusOK, "application/"+typ, signed)
}

func (r *Resolver) resolveEntity(ctx context.Context, sub string, anchors, types, requiredRP, requiredOP []string) (resolvedEntity, error) {
	var result resolvedEntity
	raw, leaf, err := r.fetchEntityConfig(ctx, sub)
	if err != nil {
		return result, err
	}
	accept := func(proof UpstreamChain) error {
		meta, err := resolvedEntityMetadata(leaf, proof.chain, types)
		if err != nil {
			return err
		}
		var required []string
		if _, ok := meta[rpEntityType]; ok {
			required = unionMarks(required, requiredRP)
		}
		if _, ok := meta[opEntityType]; ok {
			required = unionMarks(required, requiredOP)
		}
		marks, err := r.resolveVerifiedMarks(ctx, &proof, required)
		if err != nil {
			return err
		}
		result = resolvedEntity{Metadata: meta, Chain: proof, Marks: marks}
		return nil
	}
	if slices.Contains(anchors, sub) {
		pinned, err := r.trustedAnchorKeys(leaf)
		if err != nil || verifyWithJWKS(raw, pinned) != nil {
			return result, fmt.Errorf("requested anchor key is not trusted")
		}
		err = accept(UpstreamChain{Anchor: sub, Statements: []string{string(raw)}, ExpiresAt: leaf.ExpiresAt, leaf: leaf, root: leaf})
		return result, err
	}
	budget := 32
	err = r.walkChain(ctx, leaf, []string{sub}, nil, &budget, func(root *entityStatementClaims, rootRaw []byte, path []string, chain []chainStatement) error {
		if !slices.Contains(anchors, root.Subject) {
			return fmt.Errorf("unexpected trust anchor")
		}
		exp, keys, err := r.verifyChain(leaf, raw, root, path, chain, "")
		if err != nil {
			return err
		}
		statements := []string{string(raw)}
		for _, stmt := range chain {
			statements = append(statements, string(stmt.raw))
		}
		statements = append(statements, string(rootRaw))
		return accept(UpstreamChain{Anchor: root.Subject, Entities: path, Statements: statements, ExpiresAt: exp, authorizedKeys: keys, leaf: leaf, chain: chain, root: root})
	})
	return result, err
}

func resolvedEntityMetadata(leaf *entityStatementClaims, chain []chainStatement, types []string) (map[string]map[string]json.RawMessage, error) {
	subject := *leaf
	subject.Metadata = make(map[string]json.RawMessage, len(leaf.Metadata))
	for name, raw := range leaf.Metadata {
		subject.Metadata[name] = raw
	}
	if len(chain) != 0 {
		for name := range chain[0].claims.Metadata {
			if _, ok := subject.Metadata[name]; !ok {
				subject.Metadata[name] = json.RawMessage("{}")
			}
		}
	}
	out := make(map[string]map[string]json.RawMessage)
	for kind := range subject.Metadata {
		if !validResolveEntityType(kind) || len(types) != 0 && !slices.Contains(types, kind) {
			continue
		}
		if kind != "federation_entity" && slices.ContainsFunc(chain, func(stmt chainStatement) bool {
			allowed := stmt.claims.Constraints.AllowedTypes
			return allowed != nil && !slices.Contains(allowed, kind)
		}) {
			continue
		}
		meta, err := resolveRoleMetadata(&subject, chain, kind, nil)
		if err != nil {
			return nil, errResolveMetadata
		}
		for name, value := range meta {
			if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
				delete(meta, name)
			}
		}
		out[kind] = meta
	}
	if len(out) == 0 {
		return nil, errResolveMetadata
	}
	return out, nil
}

func (r *Resolver) resolveVerifiedMarks(ctx context.Context, proof *UpstreamChain, required []string) ([]map[string]string, error) {
	found := make(map[string]bool)
	out := make([]map[string]string, 0)
	// Bound the work even when a trusted entity carries many optional marks.
	if len(proof.leaf.TrustMarks) > 24 {
		return nil, fmt.Errorf("too many trust marks")
	}
	for _, entry := range proof.leaf.TrustMarks {
		if _, recognized := proof.root.TrustMarkIssuers[entry.Kind]; !recognized {
			continue
		}
		expiry, err := r.validateRequiredMark(ctx, *proof, entry.Kind, entry.JWT)
		if err != nil {
			continue
		}
		proof.ExpiresAt = min(proof.ExpiresAt, expiry)
		out = append(out, map[string]string{"trust_mark_type": entry.Kind, "trust_mark": entry.JWT})
		found[entry.Kind] = true
	}
	for _, kind := range required {
		if !found[kind] {
			return nil, fmt.Errorf("required Trust Mark did not validate")
		}
	}
	return out, nil
}
