package federation

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/clavex-eu/clavex/internal/config"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/google/uuid"
)

type AnchorConfig struct {
	EntityID string   `json:"entity_id"`
	Mode     string   `json:"mode"`
	Pins     []string `json:"pins,omitempty"`
	Disabled bool     `json:"disabled,omitempty"`
}

type AuthoritySettings struct {
	SigningCredentialID   *uuid.UUID      `json:"signing_credential_id,omitempty"`
	Enabled               bool            `json:"enabled"`
	TrustAnchorMode       bool            `json:"trust_anchor_mode"`
	TrustAnchorEntityID   string          `json:"trust_anchor_entity_id,omitempty"`
	OrganizationName      string          `json:"organization_name,omitempty"`
	Contacts              []string        `json:"contacts,omitempty"`
	HomepageURI           string          `json:"homepage_uri,omitempty"`
	LogoURI               string          `json:"logo_uri,omitempty"`
	StatementLifetime     int64           `json:"statement_lifetime_seconds,omitempty"`
	AuthorityHints        []string        `json:"authority_hints"`
	Anchors               []AnchorConfig  `json:"anchors,omitempty"`
	SharedAnchors         []string        `json:"shared_anchors,omitempty"`
	AutomaticRegistration bool            `json:"automatic_registration"`
	ExplicitRegistration  bool            `json:"explicit_registration"`
	RequiredRPMarks       []string        `json:"required_rp_trust_marks,omitempty"`
	RequiredOPMarks       []string        `json:"required_op_trust_marks,omitempty"`
	ResolveSubjects       []string        `json:"resolve_subjects,omitempty"`
	HistoricalKeys        bool            `json:"historical_keys,omitempty"`
	Wallet                *WalletSettings `json:"wallet_federation,omitempty"`
}

type AuthorityView struct {
	SigningCredentialID *uuid.UUID
	SigningOwner        *uuid.UUID
	Config              config.FederationConfig
	Version             string
	Automatic           bool
	Explicit            bool
	RequiredRPMarks     []string
	RequiredOPMarks     []string
	ResolveSubjects     []string
	HistoricalKeys      bool
	Wallet              *WalletSettings
}

func LegacyAuthority(fc config.FederationConfig) AuthoritySettings {
	anchors := make([]AnchorConfig, 0, len(fc.TrustAnchors))
	for _, id := range fc.TrustAnchors {
		pins, exists := fc.TrustAnchorKeyPins[id]
		mode := "https_bootstrap"
		if exists {
			mode = "pinned"
		}
		anchors = append(anchors, AnchorConfig{EntityID: id, Mode: mode, Pins: pins})
	}
	return AuthoritySettings{
		Enabled: fc.Enabled, TrustAnchorMode: fc.TrustAnchorMode, TrustAnchorEntityID: fc.TrustAnchorEntityID,
		OrganizationName: fc.OrganizationName, Contacts: fc.Contacts, HomepageURI: fc.HomepageURI, LogoURI: fc.LogoURI,
		StatementLifetime: int64(fc.JWTLifetime / time.Second), AuthorityHints: fc.AuthorityHints, Anchors: anchors,
		AutomaticRegistration: true, ExplicitRegistration: true,
	}
}

func ParseAuthoritySettings(raw json.RawMessage, platform bool) (AuthoritySettings, error) {
	var s AuthoritySettings
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&s); err != nil {
		return s, fmt.Errorf("invalid federation settings: %w", err)
	}
	if d.Decode(new(any)) != io.EOF || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return s, fmt.Errorf("expected one settings object")
	}
	if s.StatementLifetime < 0 || s.StatementLifetime > int64((30*24*time.Hour)/time.Second) {
		return s, fmt.Errorf("statement lifetime is outside the supported range")
	}
	if s.TrustAnchorEntityID != "" && (!s.TrustAnchorMode || !validEntityURL(s.TrustAnchorEntityID)) {
		return s, fmt.Errorf("invalid trust anchor entity identifier")
	}
	if platform && len(s.SharedAnchors) != 0 {
		return s, fmt.Errorf("platform settings cannot reference shared anchors")
	}
	ids := make(map[string]bool)
	for _, anchor := range s.Anchors {
		if !validEntityURL(anchor.EntityID) || ids[anchor.EntityID] {
			return s, fmt.Errorf("invalid or duplicated anchor identifier")
		}
		ids[anchor.EntityID] = true
		switch anchor.Mode {
		case "https_bootstrap":
			if !platform || len(anchor.Pins) > 0 {
				return s, fmt.Errorf("HTTPS-bootstrap anchors require platform ownership and no pins")
			}
		case "pinned":
			if len(anchor.Pins) == 0 || len(anchor.Pins) > 16 {
				return s, fmt.Errorf("pinned anchors require one to sixteen explicit key thumbprints")
			}
			for _, pin := range anchor.Pins {
				decoded, err := base64.RawURLEncoding.Strict().DecodeString(pin)
				if err != nil || len(decoded) != 32 {
					return s, fmt.Errorf("invalid RFC 7638 SHA-256 thumbprint")
				}
			}
		default:
			return s, fmt.Errorf("unknown anchor trust mode")
		}
	}
	for _, id := range s.SharedAnchors {
		if !validEntityURL(id) || ids[id] {
			return s, fmt.Errorf("invalid or duplicated shared anchor identifier")
		}
		ids[id] = true
	}
	for _, id := range s.AuthorityHints {
		if !validEntityURL(id) {
			return s, fmt.Errorf("invalid authority hint")
		}
	}
	if platform && (len(s.ResolveSubjects) != 0 || s.HistoricalKeys) {
		return s, fmt.Errorf("optional endpoints require explicit tenant configuration")
	}
	if s.HistoricalKeys && s.SigningCredentialID == nil {
		return s, fmt.Errorf("historical keys require a managed federation signing credential")
	}
	if len(s.ResolveSubjects) > 32 {
		return s, fmt.Errorf("resolve supports up to 32 explicitly allowed subjects")
	}
	for i, id := range s.ResolveSubjects {
		if len(id) > 1024 || !validEntityURL(id) || slices.Contains(s.ResolveSubjects[:i], id) {
			return s, fmt.Errorf("invalid or duplicated resolve subject")
		}
	}
	if err := ValidateRequiredMarks(s.RequiredRPMarks); err != nil {
		return s, err
	}
	if err := ValidateRequiredMarks(s.RequiredOPMarks); err != nil {
		return s, err
	}
	if s.Wallet != nil {
		if platform || s.SigningCredentialID == nil || s.TrustAnchorMode {
			return s, fmt.Errorf("Wallet Federation requires tenant leaf mode and a managed federation signer")
		}
		if err := validateWalletSettings(s.Wallet); err != nil {
			return s, err
		}
	}
	return s, nil
}

func ResolveAuthority(ctx context.Context, repo *repository.FederationRepository, bootstrap config.FederationConfig, orgID uuid.UUID, slug string, conformance bool) (AuthorityView, error) {
	rows, err := repo.ReadOpenIDAuthority(ctx, orgID)
	if err != nil {
		return AuthorityView{}, err
	}
	view, err := EffectiveAuthority(rows, bootstrap, slug, conformance)
	if err != nil {
		return AuthorityView{}, err
	}
	if len(rows.Tenant) != 0 {
		view.SigningOwner = &orgID
	}
	return view, nil
}

func EffectiveAuthority(rows repository.OpenIDFederationAuthority, bootstrap config.FederationConfig, slug string, conformance bool) (AuthorityView, error) {
	view := AuthorityView{Config: bootstrap.ForTenant(slug, conformance), Version: rows.Version(), Automatic: true, Explicit: true}
	platform := LegacyAuthority(bootstrap)
	var err error
	if len(rows.Platform) != 0 {
		platform, err = ParseAuthoritySettings(rows.Platform, true)
		if err != nil {
			return AuthorityView{}, err
		}
	}
	settings := platform
	anchors := platform.Anchors
	if len(rows.Tenant) != 0 {
		settings, err = ParseAuthoritySettings(rows.Tenant, false)
		if err != nil {
			return AuthorityView{}, err
		}
		anchors = slices.Clone(settings.Anchors)
		// A local entry cannot override an anchor that the platform has disabled.
		anchors = slices.DeleteFunc(anchors, func(local AnchorConfig) bool {
			return slices.ContainsFunc(platform.Anchors, func(shared AnchorConfig) bool {
				return shared.EntityID == local.EntityID
			})
		})
		for _, anchor := range platform.Anchors {
			if slices.Contains(settings.SharedAnchors, anchor.EntityID) {
				anchors = append(anchors, anchor)
			}
		}
	}
	fc := &view.Config
	fc.Enabled = settings.Enabled && platform.Enabled
	fc.TrustAnchorMode = settings.TrustAnchorMode
	fc.TrustAnchorEntityID = settings.TrustAnchorEntityID
	fc.OrganizationName, fc.Contacts = settings.OrganizationName, settings.Contacts
	fc.HomepageURI, fc.LogoURI = settings.HomepageURI, settings.LogoURI
	fc.JWTLifetime = time.Duration(settings.StatementLifetime) * time.Second
	fc.AuthorityHints = settings.AuthorityHints
	fc.TrustAnchors, fc.TrustAnchorKeyPins = nil, map[string][]string{}
	for _, anchor := range anchors {
		if anchor.Disabled {
			continue
		}
		fc.TrustAnchors = append(fc.TrustAnchors, anchor.EntityID)
		if anchor.Mode == "pinned" {
			fc.TrustAnchorKeyPins[anchor.EntityID] = anchor.Pins
		}
	}
	view.ResolveSubjects, view.HistoricalKeys = settings.ResolveSubjects, settings.HistoricalKeys
	view.RequiredRPMarks = unionMarks(platform.RequiredRPMarks, settings.RequiredRPMarks)
	view.RequiredOPMarks = unionMarks(platform.RequiredOPMarks, settings.RequiredOPMarks)
	view.Automatic, view.Explicit = settings.AutomaticRegistration, settings.ExplicitRegistration
	view.SigningCredentialID = settings.SigningCredentialID
	view.Wallet = settings.Wallet
	if len(rows.Tenant) == 0 {
		if slices.ContainsFunc(platform.Anchors, func(a AnchorConfig) bool { return a.EntityID == fc.ConformanceTrustAnchor && a.Disabled }) {
			fc.ConformanceTrustAnchor = ""
		}
		view.Config = fc.ForTenant(slug, conformance)
	} else if slug != "conformance" || !conformance {
		view.Config.ConformanceTrustAnchor = ""
	}
	return view, nil
}

func (v AuthorityView) Resolver(slug string, conformance bool) *Resolver {
	if !v.Config.Enabled || v.Config.TrustAnchorMode {
		return nil
	}
	r := resolverForAuthority(v.Config, slug, conformance)
	r.authorityVersion = v.Version
	r.requiredRPMarks = v.RequiredRPMarks
	r.requiredOPMarks = v.RequiredOPMarks
	r.disableAuto, r.disableExplicit = !v.Automatic, !v.Explicit
	return r
}

func (v AuthorityView) RegistrationTypes() []string {
	out := []string{}
	if v.Config.Enabled && !v.Config.TrustAnchorMode && len(v.Config.TrustAnchors) > 0 {
		if v.Automatic {
			out = append(out, "automatic")
		}
		if v.Explicit {
			out = append(out, "explicit")
		}
	}
	return out
}

// ValidSubordinate checks the wire-level shapes before the repository accepts an update.
func ValidSubordinate(id string, keys, metadata, policy, constraints json.RawMessage, seconds int) bool {
	if !validEntityURL(id) || seconds < 0 || seconds > 30*24*3600 {
		return false
	}
	if len(keys) > 0 && string(keys) != "null" {
		if _, err := parseJWKS(keys); err != nil {
			return false
		}
	}
	for _, raw := range []json.RawMessage{metadata, policy, constraints} {
		var object map[string]json.RawMessage
		if len(raw) > 0 && json.Unmarshal(raw, &object) != nil {
			return false
		}
	}
	if len(constraints) > 0 {
		var c entityStatementClaims
		raw, err := json.Marshal(map[string]json.RawMessage{"constraints": constraints})
		if err != nil || json.Unmarshal(raw, &c) != nil {
			return false
		}
		if c.Constraints.MaxPathLength != nil && *c.Constraints.MaxPathLength < 0 {
			return false
		}
	}
	return true
}

// UpstreamResolver shares the trust authority independently of local OP
// registration switches, which govern only inbound clients.
func (v AuthorityView) UpstreamResolver(slug string, conformance bool) *Resolver {
	r := resolverForAuthority(v.Config, slug, conformance)
	r.requiredOPMarks = v.RequiredOPMarks
	return r
}
