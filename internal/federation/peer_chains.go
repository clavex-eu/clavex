package federation

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/clavex-eu/clavex/internal/models"
	"github.com/lestrrat-go/jwx/v2/jws"
)

func suppliedTrustHeader(headers jws.Headers, name string) ([]string, error) {
	value, present := headers.Get(name)
	if !present {
		return nil, nil
	}
	raw, err := json.Marshal(value)
	var received []string
	if err != nil || json.Unmarshal(raw, &received) != nil || len(received) < 3 || len(received) > 10 {
		return nil, fmt.Errorf("invalid %s", name)
	}
	return received, nil
}

// checkPeerView binds every supplied statement to a current, independently
// resolved view. Reissued statements may differ in serialisation or lifetime.
func (r *Resolver) checkPeerView(ctx context.Context, supplied []string, expected UpstreamChain, role, mode string) (int64, error) {
	if supplied == nil {
		return expected.ExpiresAt, nil
	}
	got, err := r.resolveSuppliedChain(ctx, supplied, expected.leaf.Subject, role, expected.Anchor, false)
	if err != nil {
		return 0, err
	}
	if !slices.Equal(got.Entities, expected.Entities) {
		return 0, fmt.Errorf("peer chain selects a different federation path")
	}
	var fields []string
	switch role {
	case opEntityType:
		fields = opFields
	case rpEntityType:
		fields = supportedRPMetadata
	}
	current, err := resolveRoleMetadata(expected.leaf, expected.chain, role, fields)
	if err != nil {
		return 0, err
	}
	peer, err := resolveRoleMetadata(got.leaf, got.chain, role, fields)
	if err != nil || !equalPeerMetadata(peer, current) {
		return 0, fmt.Errorf("peer chain changes effective federation metadata")
	}
	// Equal protocol metadata is insufficient when entity signing authority
	// differs. Check the supplied leaf with the current superior-authorized set.
	if verifyWithJWKS([]byte(supplied[0]), expected.authorizedKeys) != nil ||
		verifyWithJWKS([]byte(expected.Statements[0]), got.authorizedKeys) != nil {
		return 0, fmt.Errorf("peer chain disagrees on federation signing authority")
	}
	if role == rpEntityType {
		if _, err := resolveRPMetadata(got.leaf, got.chain, mode); err != nil {
			return 0, err
		}
	}
	return min(got.ExpiresAt, expected.ExpiresAt), nil
}

func equalPeerMetadata(first, second map[string]json.RawMessage) bool {
	a, err := json.Marshal(first)
	if err != nil {
		return false
	}
	b, err := json.Marshal(second)
	if err != nil {
		return false
	}
	var left, right any
	leftDecoder, rightDecoder := json.NewDecoder(bytes.NewReader(a)), json.NewDecoder(bytes.NewReader(b))
	leftDecoder.UseNumber()
	rightDecoder.UseNumber()
	return leftDecoder.Decode(&left) == nil && rightDecoder.Decode(&right) == nil && reflect.DeepEqual(left, right)
}

func (r *Resolver) freshRole(ctx context.Context, entity, role, anchor string, match func(UpstreamChain) error) (UpstreamChain, error) {
	var trusted UpstreamChain
	raw, leaf, err := r.fetchEntityConfig(ctx, entity)
	if err != nil {
		return trusted, err
	}
	err = r.collectUpstream(ctx, raw, leaf, role, anchor, func(candidate UpstreamChain) error {
		if err := match(candidate); err != nil {
			return err
		}
		trusted = candidate
		return nil
	})
	return trusted, err
}

func (r *Resolver) validateInboundOPPeer(ctx context.Context, chain []string, issuer, anchor, mode string) (UpstreamChain, error) {
	var expiry int64
	result, err := r.freshRole(ctx, issuer, opEntityType, anchor, func(expected UpstreamChain) error {
		var err error
		expiry, err = r.checkPeerView(ctx, chain, expected, opEntityType, mode)
		return err
	})
	if err == nil {
		result.ExpiresAt = expiry
	}
	return result, err
}

// ValidateAuthorizationChains is called after the RP's request-object
// signature has been verified with the registered protocol key.
func (r *Resolver) ValidateAuthorizationChains(ctx context.Context, raw string, client *models.OIDCClient, issuer string) (int64, error) {
	msg, err := jws.Parse([]byte(raw))
	if err != nil || len(msg.Signatures()) != 1 {
		return 0, fmt.Errorf("invalid federation request signature envelope")
	}
	headers := msg.Signatures()[0].ProtectedHeaders()
	rp, err := suppliedTrustHeader(headers, "trust_chain")
	if err != nil {
		return 0, err
	}
	op, err := suppliedTrustHeader(headers, "peer_trust_chain")
	if err != nil || rp == nil && op == nil {
		return 0, err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	entity, _ := client.Metadata["federation_entity_id"].(string)
	anchor, _ := client.Metadata["federation_trust_anchor"].(string)
	mode, _ := client.Metadata["federation_registration_type"].(string)
	if !validEntityURL(entity) || anchor == "" {
		return 0, fmt.Errorf("missing registered federation identity")
	}
	var expiry int64
	_, err = r.freshRole(ctx, entity, rpEntityType, anchor, func(expected UpstreamChain) error {
		meta, policyErr := resolveRPMetadata(expected.leaf, expected.chain, mode)
		if policyErr != nil || !slices.Equal(meta.RedirectURIs, client.RedirectURIs) ||
			!slices.Equal(meta.GrantTypes, client.GrantTypes) || !slices.Equal(meta.ResponseTypes, client.ResponseTypes) ||
			!slices.Equal(strings.Fields(meta.Scope), client.Scopes) || meta.TokenEndpointAuthMethod != client.TokenEndpointAuthMethod {
			return fmt.Errorf("effective RP metadata has changed since registration")
		}
		expiry, policyErr = r.checkPeerView(ctx, rp, expected, rpEntityType, mode)
		return policyErr
	})
	if err != nil {
		return 0, err
	}
	if op != nil {
		view, err := r.validateInboundOPPeer(ctx, op, issuer, anchor, mode)
		if err != nil {
			return 0, err
		}
		expiry = min(expiry, view.ExpiresAt)
	}
	return expiry, nil
}
