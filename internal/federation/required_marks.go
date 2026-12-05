package federation

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwk"
)

const trustMarkFreshness = 60 * time.Second

type trustMarkOwner struct {
	Subject string          `json:"sub"`
	Keys    json.RawMessage `json:"jwks"`
}

type signedMarkClaims struct {
	Issuer     string `json:"iss"`
	Subject    string `json:"sub"`
	Kind       string `json:"trust_mark_type"`
	Issued     int64  `json:"iat"`
	Expires    *int64 `json:"exp"`
	Delegation string `json:"delegation"`
}

func validMarkTimes(issued int64, expires *int64, now int64) bool {
	return issued > 0 && issued <= now+5 && (expires == nil || *expires > max(now, issued))
}

func ValidateRequiredMarks(types []string) error {
	if len(types) > 8 {
		return fmt.Errorf("too many required Trust Mark types")
	}
	for i, mark := range types {
		if !validEntityURL(mark) || slices.Contains(types[:i], mark) {
			return fmt.Errorf("invalid or duplicated Trust Mark type")
		}
	}
	return nil
}

func unionMarks(a, b []string) []string {
	out := slices.Clone(a)
	for _, mark := range b {
		if !slices.Contains(out, mark) {
			out = append(out, mark)
		}
	}
	return out
}

func (r *Resolver) requireUpstreamMarks(ctx context.Context, chain *UpstreamChain, required []string) error {
	if len(required) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	for _, kind := range required {
		var validity int64
		attempts := 0
		for _, entry := range chain.leaf.TrustMarks {
			if entry.Kind != kind {
				continue
			}
			attempts++
			if attempts > 4 || ctx.Err() != nil {
				break
			}
			var err error
			validity, err = r.validateRequiredMark(ctx, *chain, kind, entry.JWT)
			if err == nil {
				break
			}
		}
		if validity <= time.Now().Unix() {
			return fmt.Errorf("required Trust Mark did not validate")
		}
		chain.ExpiresAt = min(chain.ExpiresAt, validity)
	}
	return nil
}

func (r *Resolver) validateRequiredMark(ctx context.Context, chain UpstreamChain, kind, compact string) (int64, error) {
	invalid := fmt.Errorf("invalid required Trust Mark")
	msg, err := checkedFederationJWS([]byte(compact), "trust-mark+jwt")
	if err != nil {
		return 0, invalid
	}
	var mark signedMarkClaims
	now := time.Now().Unix()
	if json.Unmarshal(msg.Payload(), &mark) != nil || !validEntityURL(mark.Issuer) ||
		mark.Subject != chain.leaf.Subject || mark.Kind != kind || !validMarkTimes(mark.Issued, mark.Expires, now) {
		return 0, invalid
	}

	allowed, exists := chain.root.TrustMarkIssuers[kind]
	if !exists || allowed == nil || len(allowed) != 0 && !slices.Contains(allowed, mark.Issuer) {
		return 0, invalid
	}
	issuer, keys, issuerExpiry, err := r.resolveMarkIssuer(ctx, chain, mark.Issuer)
	if err != nil || verifyWithJWKS([]byte(compact), keys) != nil {
		return 0, invalid
	}
	expiry := min(chain.ExpiresAt, issuerExpiry)
	if mark.Expires != nil {
		expiry = min(expiry, *mark.Expires)
	}
	if owner, owned := chain.root.TrustMarkOwners[kind]; owned || mark.Delegation != "" {
		delegationExpiry, err := validateMarkDelegation(owner, mark, expiry, now)
		if err != nil {
			return 0, err
		}
		expiry = min(expiry, delegationExpiry)
	}
	return r.activeMarkStatus(ctx, issuer, keys, compact, expiry)
}

func (r *Resolver) resolveMarkIssuer(ctx context.Context, selected UpstreamChain, id string) (*entityStatementClaims, jwk.Set, int64, error) {
	if id == selected.Anchor {
		keys, err := r.trustedAnchorKeys(selected.root)
		return selected.root, keys, selected.root.ExpiresAt, err
	}
	raw, issuer, err := r.fetchEntityConfig(ctx, id)
	if err != nil {
		return nil, nil, 0, err
	}
	var admitted UpstreamChain
	err = r.collectUpstream(ctx, raw, issuer, "federation_entity", selected.Anchor, func(chain UpstreamChain) error {
		admitted = chain
		return nil
	})
	return issuer, admitted.authorizedKeys, admitted.ExpiresAt, err
}

func validateMarkDelegation(owner trustMarkOwner, mark signedMarkClaims, expiry, now int64) (int64, error) {
	invalid := fmt.Errorf("invalid Trust Mark delegation")
	if !validEntityURL(owner.Subject) || mark.Delegation == "" {
		return 0, invalid
	}
	msg, err := checkedFederationJWS([]byte(mark.Delegation), "trust-mark-delegation+jwt")
	if err != nil {
		return 0, invalid
	}
	keys, err := parseJWKS(owner.Keys)
	if err != nil || verifyWithJWKS([]byte(mark.Delegation), keys) != nil {
		return 0, invalid
	}
	var delegation signedMarkClaims
	if json.Unmarshal(msg.Payload(), &delegation) != nil || delegation.Issuer != owner.Subject ||
		delegation.Subject != mark.Issuer || delegation.Kind != mark.Kind || delegation.Delegation != "" ||
		!validMarkTimes(delegation.Issued, delegation.Expires, now) || delegation.Issued > mark.Issued {
		return 0, invalid
	}
	if delegation.Expires != nil {
		expiry = min(expiry, *delegation.Expires)
	}
	return expiry, nil
}

func (r *Resolver) activeMarkStatus(ctx context.Context, issuer *entityStatementClaims, keys jwk.Set, mark string, expiry int64) (int64, error) {
	const statusType = "trust-mark-status-response+jwt"
	var meta struct {
		Endpoint string `json:"federation_trust_mark_status_endpoint"`
	}
	if json.Unmarshal(issuer.Metadata["federation_entity"], &meta) != nil || !validEndpointURL(meta.Endpoint) {
		return 0, fmt.Errorf("issuer has no valid Trust Mark status endpoint")
	}
	form := url.Values{"trust_mark": {mark}}
	raw, err := r.readUpstream(ctx, http.MethodPost, meta.Endpoint, form.Encode(), "application/"+statusType, http.StatusOK, true)
	if err != nil {
		return 0, fmt.Errorf("trust mark status unavailable")
	}
	msg, err := checkedFederationJWS(raw, statusType)
	if err != nil || verifyWithJWKS(raw, keys) != nil {
		return 0, fmt.Errorf("invalid signature on Trust Mark status")
	}
	var status struct {
		Issuer  string `json:"iss"`
		Issued  int64  `json:"iat"`
		Expires *int64 `json:"exp"`
		Mark    string `json:"trust_mark"`
		Status  string `json:"status"`
	}
	now := time.Now().Unix()
	if json.Unmarshal(msg.Payload(), &status) != nil || status.Issuer != issuer.Subject || status.Mark != mark ||
		status.Status != "active" || !validMarkTimes(status.Issued, status.Expires, now) ||
		status.Issued+int64(trustMarkFreshness/time.Second) <= now {
		return 0, fmt.Errorf("trust mark status is inactive, stale or mismatched")
	}
	if status.Expires != nil {
		expiry = min(expiry, *status.Expires)
	}
	return min(expiry, min(now, status.Issued)+int64(trustMarkFreshness/time.Second)), nil
}
