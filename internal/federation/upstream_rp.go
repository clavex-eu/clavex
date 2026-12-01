package federation

import (
	"context"
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jws"
)

const opEntityType = "openid_provider"
const explicitResponse = "explicit-registration-response+jwt"

type UpstreamOP struct {
	Issuer           string          `json:"issuer"`
	Authorization    string          `json:"authorization_endpoint"`
	Token            string          `json:"token_endpoint"`
	UserInfo         string          `json:"userinfo_endpoint"`
	Registration     string          `json:"federation_registration_endpoint,omitempty"`
	PAR              string          `json:"pushed_authorization_request_endpoint,omitempty"`
	RequirePAR       bool            `json:"require_pushed_authorization_requests,omitempty"`
	JWKS             json.RawMessage `json:"jwks,omitempty"`
	JWKSURI          string          `json:"jwks_uri,omitempty"`
	SignedJWKSURI    string          `json:"signed_jwks_uri,omitempty"`
	Modes            []string        `json:"client_registration_types_supported"`
	Responses        []string        `json:"response_types_supported"`
	Grants           []string        `json:"grant_types_supported,omitempty"`
	ResponseModes    []string        `json:"response_modes_supported,omitempty"`
	Scopes           []string        `json:"scopes_supported,omitempty"`
	IDTokenAlgs      []string        `json:"id_token_signing_alg_values_supported"`
	Authentication   []string        `json:"token_endpoint_auth_methods_supported"`
	AssertionAlgs    []string        `json:"token_endpoint_auth_signing_alg_values_supported,omitempty"`
	RequestAlgs      []string        `json:"request_object_signing_alg_values_supported,omitempty"`
	RequestParameter *bool           `json:"request_parameter_supported,omitempty"`
	PKCEMethods      []string        `json:"code_challenge_methods_supported,omitempty"`
}

var opFields = []string{
	"issuer", "authorization_endpoint", "token_endpoint", "userinfo_endpoint", "federation_registration_endpoint",
	"pushed_authorization_request_endpoint", "require_pushed_authorization_requests", "jwks", "jwks_uri", "signed_jwks_uri",
	"client_registration_types_supported", "response_types_supported", "grant_types_supported", "response_modes_supported",
	"scopes_supported", "id_token_signing_alg_values_supported", "token_endpoint_auth_methods_supported",
	"token_endpoint_auth_signing_alg_values_supported", "request_object_signing_alg_values_supported",
	"request_parameter_supported", "code_challenge_methods_supported",
}

type UpstreamChain struct {
	Scope          string
	Anchor         string
	Superior       string
	Entities       []string
	Statements     []string
	ExpiresAt      int64
	authorizedKeys jwk.Set
	leaf           *entityStatementClaims
	chain          []chainStatement
	root           *entityStatementClaims
}

func (r *Resolver) collectUpstream(ctx context.Context, raw []byte, claims *entityStatementClaims, entityType, anchor string, accept func(UpstreamChain) error) error {
	if claims.Subject != claims.Issuer || !validEntityURL(claims.Subject) {
		return fmt.Errorf("invalid entity configuration")
	}
	keys, err := parseJWKS(claims.JWKS)
	if err != nil || verifyWithJWKS(raw, keys) != nil {
		return fmt.Errorf("invalid entity configuration signature")
	}
	budget := 32
	return r.walkChain(ctx, claims, []string{claims.Subject}, nil, &budget, func(root *entityStatementClaims, rootRaw []byte, path []string, chain []chainStatement) error {
		if anchor != "" && root.Subject != anchor {
			return fmt.Errorf("unexpected trust anchor")
		}
		exp, keys, err := r.verifyChain(claims, raw, root, path, chain, entityType)
		if err != nil {
			return err
		}
		compact := []string{string(raw)}
		for _, s := range chain {
			compact = append(compact, string(s.raw))
		}
		compact = append(compact, string(rootRaw))
		return accept(UpstreamChain{Anchor: root.Subject, Superior: path[1], Entities: slices.Clone(path), Statements: compact, ExpiresAt: exp, authorizedKeys: keys, leaf: claims, chain: slices.Clone(chain), root: root})
	})
}

func (r *Resolver) ResolveUpstreamOP(ctx context.Context, issuer, mode, anchor string, marks []string) (UpstreamOP, UpstreamChain, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var op UpstreamOP
	var selected UpstreamChain
	raw, leaf, err := r.fetchEntityConfig(ctx, issuer)
	if err != nil {
		return op, selected, err
	}
	err = r.collectUpstream(ctx, raw, leaf, opEntityType, anchor, func(chain UpstreamChain) error {
		values, err := resolveRoleMetadata(leaf, chain.chain, opEntityType, opFields)
		if err != nil {
			return err
		}
		metadata, err := json.Marshal(values)
		if err != nil {
			return err
		}
		var candidate UpstreamOP
		if err = json.Unmarshal(metadata, &candidate); err != nil {
			return err
		}
		if err = candidate.validate(issuer, mode); err != nil {
			return err
		}
		if err = r.requireUpstreamMarks(ctx, &chain, unionMarks(r.requiredOPMarks, marks)); err != nil {
			return err
		}
		op, selected = candidate, chain
		return nil
	})
	return op, selected, err
}

func (o UpstreamOP) validate(issuer, mode string) error {
	if (mode != "automatic" && mode != "explicit") || o.Issuer != issuer || !slices.Contains(o.Modes, mode) ||
		!slices.Contains(o.Responses, "code") || !slices.Contains(o.Authentication, "private_key_jwt") ||
		(o.Grants != nil && !slices.Contains(o.Grants, "authorization_code")) ||
		(o.ResponseModes != nil && !slices.Contains(o.ResponseModes, "query")) ||
		(o.PKCEMethods != nil && !slices.Contains(o.PKCEMethods, "S256")) ||
		(o.AssertionAlgs != nil && !slices.Contains(o.AssertionAlgs, "PS256")) ||
		(o.RequestAlgs != nil && !slices.Contains(o.RequestAlgs, "PS256")) ||
		(o.RequestParameter != nil && !*o.RequestParameter) {
		return fmt.Errorf("resolved OP does not admit the configured code, PKCE and PS256 profile")
	}
	if !slices.ContainsFunc(o.IDTokenAlgs, func(alg string) bool { return alg == "RS256" || alg == "PS256" || alg == "ES256" }) {
		return fmt.Errorf("no supported ID token algorithm")
	}
	for _, endpoint := range []string{o.Authorization, o.Token, o.UserInfo} {
		if !validEndpointURL(endpoint) {
			return fmt.Errorf("invalid resolved OP endpoint")
		}
	}
	if mode == "explicit" && !validEndpointURL(o.Registration) || o.RequirePAR && !validEndpointURL(o.PAR) {
		return fmt.Errorf("resolved OP lacks the registration or PAR endpoint")
	}
	if o.PAR != "" && !validEndpointURL(o.PAR) || o.JWKSURI != "" && !validEndpointURL(o.JWKSURI) ||
		o.SignedJWKSURI != "" && !validEndpointURL(o.SignedJWKSURI) {
		return fmt.Errorf("invalid OP metadata URL")
	}
	if (len(o.JWKS) == 0 || string(o.JWKS) == "null") && o.JWKSURI == "" && o.SignedJWKSURI == "" {
		return fmt.Errorf("resolved OP metadata has no protocol keys")
	}
	return nil
}

func (o UpstreamOP) Digest() string {
	b, _ := json.Marshal(o)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// UpstreamProtocolKeys uses only key sources admitted by the effective OP
// metadata. Signed key sets are verified with the superior-authorized OP key.
func (r *Resolver) UpstreamProtocolKeys(ctx context.Context, o UpstreamOP, chain UpstreamChain) (jwk.Set, error) {
	switch {
	case o.SignedJWKSURI != "":
		body, err := r.readUpstream(ctx, http.MethodGet, o.SignedJWKSURI, "", "application/jwk-set+jwt", http.StatusOK)
		if err != nil {
			return nil, err
		}
		msg, err := checkedFederationJWS(body, "jwk-set+jwt")
		if err != nil || verifyWithJWKS(body, chain.authorizedKeys) != nil {
			return nil, fmt.Errorf("invalid signed OP key set")
		}
		var claims struct {
			Issuer  string `json:"iss"`
			Subject string `json:"sub"`
			Expires *int64 `json:"exp"`
			Issued  *int64 `json:"iat"`
		}
		now := time.Now().Unix()
		if json.Unmarshal(msg.Payload(), &claims) != nil || claims.Issuer != o.Issuer || claims.Subject != o.Issuer ||
			claims.Expires != nil && *claims.Expires <= now || claims.Issued != nil && *claims.Issued > now+60 {
			return nil, fmt.Errorf("invalid signed OP key claims")
		}
		return parseJWKS(msg.Payload())
	case len(o.JWKS) != 0 && string(o.JWKS) != "null":
		return parseJWKS(o.JWKS)
	default:
		raw, err := r.readUpstream(ctx, http.MethodGet, o.JWKSURI, "", "application/json", http.StatusOK)
		if err != nil {
			return nil, err
		}
		return parseJWKS(raw)
	}
}

func checkedFederationJWS(raw []byte, typ string) (*jws.Message, error) {
	if len(raw) > maxStatementSize || strings.Count(string(raw), ".") != 2 {
		return nil, fmt.Errorf("invalid compact JWS")
	}
	msg, err := jws.Parse(raw)
	if err != nil || len(msg.Signatures()) != 1 {
		return nil, fmt.Errorf("invalid compact JWS")
	}
	h := msg.Signatures()[0].ProtectedHeaders()
	if h.Type() != typ || h.KeyID() == "" || len(h.Critical()) != 0 {
		return nil, fmt.Errorf("unexpected federation JWT header")
	}
	switch h.Algorithm() {
	case jwa.RS256, jwa.RS384, jwa.RS512, jwa.PS256, jwa.PS384, jwa.PS512, jwa.ES256, jwa.ES384, jwa.ES512:
		return msg, nil
	default:
		return nil, fmt.Errorf("unsupported signing algorithm")
	}
}

func (r *Resolver) readUpstream(ctx context.Context, method, endpoint, body, media string, status int, formEncoded ...bool) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if !validEndpointURL(endpoint) {
		return nil, fmt.Errorf("invalid upstream endpoint")
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", media)
	if method == http.MethodPost {
		requestType := ContentType
		if len(formEncoded) != 0 && formEncoded[0] {
			requestType = "application/x-www-form-urlencoded"
		}
		req.Header.Set("Content-Type", requestType)
	}
	res, err := r.ProtocolHTTPClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	actual, _, _ := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if res.StatusCode != status || actual != media && !(media == "application/json" && actual == "application/jwk-set+json") {
		return nil, fmt.Errorf("unexpected upstream status or media type")
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, maxStatementSize+1))
	if err != nil || len(data) > maxStatementSize {
		return nil, fmt.Errorf("invalid upstream response length")
	}
	return data, nil
}

type RPEntity struct {
	ID       string
	Redirect string
	Name     string
	Scopes   string
	Mode     string
	Hints    []string
	Signer   crypto.Signer
	KID      string
}

func SignRPJWT(signer crypto.Signer, kid, typ string, claims any, headers map[string]any) ([]byte, error) {
	payload, err := json.Marshal(claims)
	if err != nil {
		return nil, err
	}
	h := jws.NewHeaders()
	for name, value := range headers {
		if err := h.Set(name, value); err != nil {
			return nil, err
		}
	}
	_ = h.Set(jws.KeyIDKey, kid)
	_ = h.Set(jws.TypeKey, typ)
	return jws.Sign(payload, jws.WithKey(jwa.PS256, signer, jws.WithProtectedHeaders(h)))
}

func (p RPEntity) configuration(audience string, hints []string, headers map[string]any) ([]byte, error) {
	keys, err := entitySigningJWKS(p.Signer, jwa.PS256, p.KID, nil, nil)
	if err != nil {
		return nil, err
	}
	now := time.Now().Unix()
	payload := map[string]any{"iss": p.ID, "sub": p.ID, "iat": now, "exp": now + 300, "jwks": json.RawMessage(keys),
		"authority_hints": hints, "metadata": map[string]any{rpEntityType: map[string]any{
			"redirect_uris": []string{p.Redirect}, "client_name": p.Name, "scope": p.Scopes, "jwks": json.RawMessage(keys),
			"grant_types": []string{"authorization_code"}, "response_types": []string{"code"},
			"token_endpoint_auth_method": "private_key_jwt", "client_registration_types": []string{p.Mode}}}}
	if audience != "" {
		payload["aud"] = audience
	}
	return SignRPJWT(p.Signer, p.KID, "entity-statement+jwt", payload, headers)
}

func (p RPEntity) Configuration() ([]byte, error) { return p.configuration("", p.Hints, nil) }

func (r *Resolver) ResolveLocalRP(ctx context.Context, p RPEntity, anchor string) (UpstreamChain, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var selected UpstreamChain
	raw, err := p.Configuration()
	if err != nil {
		return selected, err
	}
	leaf, err := parseEntityStatement(raw)
	if err != nil {
		return selected, err
	}
	err = r.collectUpstream(ctx, raw, leaf, rpEntityType, anchor, func(chain UpstreamChain) error {
		meta, err := resolveRPMetadata(leaf, chain.chain, p.Mode)
		if err != nil {
			return err
		}
		if !rpMatchesLocal(meta, p) {
			return fmt.Errorf("trust policy changed the configured RP registration")
		}
		chain.Scope = meta.Scope
		selected = chain
		return nil
	})
	return selected, err
}

func rpMatchesLocal(meta *rpOIDCMetadata, p RPEntity) bool {
	if !slices.Equal(meta.RedirectURIs, []string{p.Redirect}) || meta.JWKSUri != "" ||
		meta.TokenEndpointAuthMethod != "private_key_jwt" || !slices.Equal(meta.GrantTypes, []string{"authorization_code"}) ||
		!slices.Equal(meta.ResponseTypes, []string{"code"}) || !slices.Contains(strings.Fields(meta.Scope), "openid") ||
		slices.ContainsFunc(strings.Fields(meta.Scope), func(s string) bool { return !slices.Contains(strings.Fields(p.Scopes), s) }) {
		return false
	}
	set, err := parseJWKS(meta.JWKS)
	if err != nil || set.Len() != 1 {
		return false
	}
	key, _ := set.Key(0)
	pub, err := jwk.PublicKeyOf(p.Signer.Public())
	if err != nil {
		return false
	}
	a, e1 := key.Thumbprint(crypto.SHA256)
	b, e2 := pub.Thumbprint(crypto.SHA256)
	return e1 == nil && e2 == nil && key.KeyID() == p.KID && slices.Equal(a, b)
}

type ExplicitRPRegistration struct {
	ClientID  string `json:"client_id"`
	ExpiresAt int64  `json:"expires_at"`
	Scope     string `json:"scope"`
}

func (r *Resolver) RegisterUpstreamRP(ctx context.Context, p RPEntity, op UpstreamOP, peer, own UpstreamChain) (ExplicitRPRegistration, error) {
	var result ExplicitRPRegistration
	if peer.Anchor == "" || peer.Anchor != own.Anchor {
		return result, fmt.Errorf("OP and RP have no shared selected trust anchor")
	}
	// Both supplied chains were independently validated with the same selected
	// anchor. Only the matched immediate OP superior authorizes the response key.
	req, err := p.configuration(op.Issuer, []string{own.Superior}, map[string]any{
		"trust_chain": own.Statements, "peer_trust_chain": peer.Statements})
	if err != nil {
		return result, err
	}
	raw, err := r.readUpstream(ctx, http.MethodPost, op.Registration, string(req), "application/"+explicitResponse, http.StatusOK)
	if err != nil {
		return result, err
	}
	return r.validateExplicitRPRegistration(ctx, raw, p, op, peer, own)
}

func (r *Resolver) validateExplicitRPRegistration(ctx context.Context, raw []byte, p RPEntity, op UpstreamOP, peer, own UpstreamChain) (ExplicitRPRegistration, error) {
	var result ExplicitRPRegistration
	msg, err := checkedFederationJWS(raw, explicitResponse)
	if err != nil || verifyWithJWKS(raw, peer.authorizedKeys) != nil {
		return result, fmt.Errorf("explicit registration response is not signed by an authorized OP key")
	}
	headers := msg.Signatures()[0].ProtectedHeaders()
	opChain, err := suppliedTrustHeader(headers, "trust_chain")
	if err != nil {
		return result, err
	}
	rpChain, err := suppliedTrustHeader(headers, "peer_trust_chain")
	if err != nil {
		return result, err
	}
	opExpiry, err := r.checkPeerView(ctx, opChain, peer, opEntityType, p.Mode)
	if err != nil {
		return result, err
	}
	rpExpiry, err := r.checkPeerView(ctx, rpChain, own, rpEntityType, p.Mode)
	if err != nil {
		return result, err
	}
	var response struct {
		entityStatementClaims
		Anchor string `json:"trust_anchor"`
	}
	now := time.Now().Unix()
	if json.Unmarshal(msg.Payload(), &response) != nil || response.Issuer != op.Issuer || response.Subject != p.ID ||
		!registrationAudienceMatches(response.Audience, p.ID) ||
		response.Anchor != peer.Anchor || response.Anchor != own.Anchor ||
		!slices.Equal(response.AuthorityHints, []string{own.Superior}) || len(response.Critical) != 0 ||
		response.IssuedAt <= 0 || response.IssuedAt > now+60 || response.ExpiresAt <= max(now, response.IssuedAt) ||
		len(response.Metadata) != 1 || string(response.Metadata[rpEntityType]) == "" {
		return result, fmt.Errorf("explicit registration response trust context mismatch")
	}
	if len(response.JWKS) != 0 {
		var echoed, submitted map[string]any
		if json.Unmarshal(response.JWKS, &echoed) != nil || echoed == nil ||
			json.Unmarshal(own.leaf.JWKS, &submitted) != nil || !reflect.DeepEqual(echoed, submitted) {
			return result, fmt.Errorf("explicit registration response changed the RP federation keys")
		}
	}
	var metadata struct {
		rpOIDCMetadata
		ClientID     string          `json:"client_id"`
		ClientSecret json.RawMessage `json:"client_secret"`
	}
	if json.Unmarshal(response.Metadata[rpEntityType], &metadata) != nil || metadata.ClientID == "" || len(metadata.ClientID) > 1024 ||
		len(metadata.ClientSecret) != 0 || !rpMatchesLocal(&metadata.rpOIDCMetadata, p) {
		return result, fmt.Errorf("explicit registration metadata exceeds the admitted RP profile")
	}
	leaf := *own.leaf
	leaf.Metadata = response.Metadata
	expected, err := resolveRPMetadata(&leaf, own.chain, p.Mode)
	if err != nil || !rpMatchesLocal(expected, p) ||
		!slices.Equal(strings.Fields(expected.Scope), strings.Fields(metadata.Scope)) {
		return result, fmt.Errorf("explicit registration conflicts with resolved RP policy")
	}
	return ExplicitRPRegistration{ClientID: metadata.ClientID, ExpiresAt: min(response.ExpiresAt, rpExpiry, opExpiry), Scope: metadata.Scope}, nil
}

func registrationAudienceMatches(raw json.RawMessage, entity string) bool {
	var single string
	if json.Unmarshal(raw, &single) == nil {
		return single == entity
	}
	var values []string
	return json.Unmarshal(raw, &values) == nil && len(values) == 1 && values[0] == entity
}
