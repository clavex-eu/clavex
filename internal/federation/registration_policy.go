package federation

import (
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
)

var supportedRPMetadata = []string{
	"redirect_uris", "post_logout_redirect_uris", "grant_types", "response_types",
	"scope", "client_name", "logo_uri", "contacts", "jwks_uri", "jwks",
	"token_endpoint_auth_method", "token_endpoint_auth_methods_supported", "client_registration_types",
}

func resolveRoleMetadata(leaf *entityStatementClaims, chain []chainStatement, entityType string, supported []string) (map[string]json.RawMessage, error) {
	var values map[string]json.RawMessage
	if json.Unmarshal(leaf.Metadata[entityType], &values) != nil || values == nil {
		return nil, fmt.Errorf("missing entity role metadata")
	}
	var override json.RawMessage
	if len(chain) != 0 {
		override = chain[0].claims.Metadata[entityType]
	}
	if raw := override; raw != nil {
		var over map[string]json.RawMessage
		if err := json.Unmarshal(raw, &over); err != nil || over == nil {
			return nil, fmt.Errorf("invalid RP metadata override")
		}
		for name, value := range over {
			if supported != nil && !slices.Contains(supported, name) {
				return nil, fmt.Errorf("unsupported superior metadata parameter %q", name)
			}
			values[name] = value
		}
	}

	policy := make(map[string]map[string]any)
	for i := len(chain) - 1; i >= 0; i-- {
		stmt := chain[i].claims
		for _, op := range stmt.PolicyCritical {
			if !slices.Contains(policyOrder, op) {
				return nil, fmt.Errorf("unsupported critical metadata policy operator %q", op)
			}
		}
		for name, rules := range stmt.Policy[entityType] {
			if supported != nil && !slices.Contains(supported, name) {
				return nil, fmt.Errorf("unsupported RP metadata policy parameter %q", name)
			}
			if policy[name] == nil {
				policy[name] = make(map[string]any)
			}
			for op, raw := range rules {
				if !slices.Contains(policyOrder, op) {
					continue // Noncritical extension operators are ignored.
				}
				if err := mergePolicyRule(policy[name], op, raw); err != nil {
					return nil, fmt.Errorf("RP metadata policy for %s: %w", name, err)
				}
			}
		}
	}

	for name, rules := range policy {
		if len(rules) == 0 {
			continue
		}
		var value any
		if raw := values[name]; raw != nil {
			if err := json.Unmarshal(raw, &value); err != nil {
				return nil, err
			}
		}
		if name == "scope" {
			if scope, ok := value.(string); ok && rules["one_of"] == nil {
				value = stringSet(strings.Fields(scope))
			}
		}
		resolved, err := applyPolicyRules(value, rules)
		if err != nil {
			return nil, fmt.Errorf("RP metadata policy for %s: %w", name, err)
		}
		if name == "scope" {
			if scopes, ok := resolved.([]string); ok {
				resolved = strings.Join(scopes, " ")
			}
		}
		values[name], err = json.Marshal(resolved)
		if err != nil {
			return nil, err
		}
	}
	return values, nil
}

func resolveRPMetadata(leaf *entityStatementClaims, chain []chainStatement, mode string) (*rpOIDCMetadata, error) {
	values, err := resolveRoleMetadata(leaf, chain, rpEntityType, supportedRPMetadata)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(values)
	if err != nil {
		return nil, err
	}
	var rp rpOIDCMetadata
	if err := json.Unmarshal(raw, &rp); err != nil {
		return nil, err
	}
	if rp.GrantTypes == nil && values["grant_types"] == nil {
		rp.GrantTypes = []string{"authorization_code"}
	}
	if rp.ResponseTypes == nil && values["response_types"] == nil {
		rp.ResponseTypes = []string{"code"}
	}
	if rp.Scope == "" && values["scope"] == nil {
		rp.Scope = "openid"
	}
	if rp.TokenEndpointAuthMethod == "" && values["token_endpoint_auth_method"] == nil {
		rp.TokenEndpointAuthMethod = "private_key_jwt"
	}
	if rp.ClientName == "" {
		rp.ClientName = leaf.Subject
	}
	if !slices.Contains(rp.GrantTypes, "authorization_code") ||
		slices.ContainsFunc(rp.GrantTypes, func(g string) bool { return g != "authorization_code" && g != "refresh_token" }) ||
		len(rp.ResponseTypes) != 1 || rp.ResponseTypes[0] != "code" ||
		!slices.Contains(strings.Fields(rp.Scope), "openid") ||
		rp.TokenEndpointAuthMethod != "private_key_jwt" {
		return nil, fmt.Errorf("resolved metadata is outside the supported code/private_key_jwt OP profile")
	}
	if values["client_registration_types"] != nil && !slices.Contains(rp.ClientRegistrationTypes, mode) {
		return nil, fmt.Errorf("resolved metadata does not permit %s registration", mode)
	}
	if values["token_endpoint_auth_methods_supported"] != nil &&
		!slices.Contains(rp.TokenEndpointAuthMethods, "private_key_jwt") {
		return nil, fmt.Errorf("resolved metadata does not permit private_key_jwt")
	}
	if len(rp.RedirectURIs) == 0 || slices.ContainsFunc(rp.RedirectURIs, func(uri string) bool { return !validEndpointURL(uri) }) ||
		slices.ContainsFunc(rp.PostLogoutRedirectURIs, func(uri string) bool { return !validEndpointURL(uri) }) {
		return nil, fmt.Errorf("invalid RP redirect URI")
	}
	if string(rp.JWKS) == "null" {
		rp.JWKS = nil
	}
	if rp.JWKSUri != "" {
		if len(rp.JWKS) != 0 || !validEndpointURL(rp.JWKSUri) {
			return nil, fmt.Errorf("invalid RP protocol JWKS URI")
		}
	} else if _, err := parseJWKS(rp.JWKS); err != nil {
		return nil, fmt.Errorf("RP protocol keys must be supplied independently of federation keys")
	}
	return &rp, nil
}

var policyOrder = []string{"value", "add", "default", "one_of", "subset_of", "superset_of", "essential"}

func stringSet(values []string) []string {
	out := make([]string, 0, len(values))
	for _, v := range values {
		if !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	return out
}

func mergePolicyRule(rules map[string]any, op string, raw json.RawMessage) error {
	var value any
	switch op {
	case "add", "one_of", "subset_of", "superset_of":
		var set []string
		if err := json.Unmarshal(raw, &set); err != nil || set == nil {
			return fmt.Errorf("invalid %s string set", op)
		}
		value = stringSet(set)
	case "essential":
		var essential *bool
		if err := json.Unmarshal(raw, &essential); err != nil || essential == nil {
			return fmt.Errorf("invalid essential flag")
		}
		value = *essential
	default:
		if err := json.Unmarshal(raw, &value); err != nil {
			return err
		}
	}
	if old, exists := rules[op]; exists {
		switch op {
		case "add", "superset_of":
			value = stringSet(append(old.([]string), value.([]string)...))
		case "one_of", "subset_of":
			set := value.([]string)
			value = slices.DeleteFunc(slices.Clone(old.([]string)), func(s string) bool { return !slices.Contains(set, s) })
		case "essential":
			value = old.(bool) || value.(bool)
		default:
			if !reflect.DeepEqual(old, value) {
				return fmt.Errorf("conflicting %s operators", op)
			}
		}
	}
	rules[op] = value
	return nil
}

func applyPolicyRules(value any, rules map[string]any) (any, error) {
	toSet := func(v any) ([]string, error) {
		if set, ok := v.([]string); ok {
			return set, nil
		}
		if array, ok := v.([]any); ok {
			set := make([]string, 0, len(array))
			for _, item := range array {
				s, ok := item.(string)
				if !ok {
					return nil, fmt.Errorf("expected array of strings")
				}
				set = append(set, s)
			}
			return stringSet(set), nil
		}
		return nil, fmt.Errorf("expected array of strings")
	}
	if set, ok := rules["subset_of"].([]string); ok {
		if required, ok := rules["superset_of"].([]string); ok &&
			slices.ContainsFunc(required, func(s string) bool { return !slices.Contains(set, s) }) {
			return nil, fmt.Errorf("subset and superset rules conflict")
		}
	}
	if fixed, exists := rules["value"]; exists {
		if fixed == nil && (rules["default"] != nil || rules["add"] != nil || rules["essential"] == true) {
			return nil, fmt.Errorf("null fixed value conflicts with other operators")
		}
		if fixed != nil {
			for _, op := range []string{"add", "subset_of", "superset_of"} {
				if allowed, ok := rules[op].([]string); ok {
					set, err := toSet(fixed)
					if err != nil {
						return nil, err
					}
					required, admitted := allowed, set
					if op == "subset_of" {
						required, admitted = set, allowed
					}
					if slices.ContainsFunc(required, func(s string) bool { return !slices.Contains(admitted, s) }) {
						return nil, fmt.Errorf("fixed value conflicts with %s", op)
					}
				}
			}
		}
	}
	if add, ok := rules["add"].([]string); ok {
		if subset, ok := rules["subset_of"].([]string); ok &&
			slices.ContainsFunc(add, func(s string) bool { return !slices.Contains(subset, s) }) {
			return nil, fmt.Errorf("add and subset rules conflict")
		}
	}
	for _, op := range policyOrder {
		rule, exists := rules[op]
		if !exists {
			continue
		}
		switch op {
		case "value":
			value = rule
		case "default":
			if value == nil {
				value = rule
			}
		case "add":
			if value == nil {
				value = rule
				continue
			}
			set, err := toSet(value)
			if err != nil {
				return nil, err
			}
			value = stringSet(append(slices.Clone(set), rule.([]string)...))
		case "one_of":
			if value != nil {
				s, ok := value.(string)
				if !ok || !slices.Contains(rule.([]string), s) {
					return nil, fmt.Errorf("one_of constraint violated")
				}
			}
		case "subset_of", "superset_of":
			if value == nil {
				continue
			}
			set, err := toSet(value)
			if err != nil {
				return nil, err
			}
			allowed := rule.([]string)
			if op == "subset_of" {
				value = slices.DeleteFunc(slices.Clone(set), func(s string) bool { return !slices.Contains(allowed, s) })
			} else if slices.ContainsFunc(allowed, func(s string) bool { return !slices.Contains(set, s) }) {
				return nil, fmt.Errorf("superset_of constraint violated")
			}
		case "essential":
			if rule.(bool) && value == nil {
				return nil, fmt.Errorf("essential parameter missing")
			}
		}
	}
	return value, nil
}
