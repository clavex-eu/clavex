// Package delegation implements the explicit, same-installation cross-tenant
// user delegation profile. It is separate from the legacy RFC 8693 verifier.
package delegation

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
)

const SubjectTokenType = "urn:clavex:params:oauth:token-type:delegation"
const ProofType = "clavex-delegation+jwt"
const FreshParent = "fresh_parent"
const UserConsent = "user_consent"
const PublicDPoP = "public_dpop"

var ErrDenied = errors.New("delegation authority unavailable or not authorised")
var ErrConflict = errors.New("delegation revision conflict")

// Gate combines an external installation/lineage pin with SQL-only authority.
// Legacy epoch/cutoff fields in a file never confer operational authority.
type Gate struct {
	InstallationID uuid.UUID `json:"installation_id"`
	Lineage        uuid.UUID `json:"lineage"`
	RedisMarker    string    `json:"-"`
	Enabled        bool      `json:"enabled"`
	Epoch          string    `json:"epoch"`
	NotBefore      time.Time `json:"not_before"`
}

func ReadGate(path string) (Gate, error) {
	var g Gate
	if path == "" {
		return g, ErrDenied
	}
	f, e := os.Open(path)
	if e != nil {
		return g, ErrDenied
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0 || st.Size() > 4096 {
		return g, ErrDenied
	}
	d := json.NewDecoder(f)
	d.DisallowUnknownFields()
	if d.Decode(&g) != nil || d.Decode(new(any)) != io.EOF || !g.Enabled || g.InstallationID == uuid.Nil || g.Lineage == uuid.Nil {
		return Gate{}, ErrDenied
	}
	return g, nil
}

// Spec is immutable within a version. Future authority/basis values are kept
// explicit and rejected today; there is no fallback to the implemented mode.
type Spec struct {
	// Empty preserves the original confidential source profile. PublicDPoP explicitly authorises sender-constrained source to confidential actor delegation.
	SourceProfile      string    `json:"source_profile,omitempty"`
	ReactivateRelation bool      `json:"reactivate_relation,omitempty"`
	SourceClient       string    `json:"source_client"`
	ActorClient        string    `json:"actor_client"`
	Resource           string    `json:"resource"`
	Scopes             []string  `json:"scopes"`
	ExpiresAt          time.Time `json:"expires_at"`
	MaxTokenTTL        int       `json:"max_token_ttl_seconds"`
	ProofTTL           int       `json:"proof_ttl_seconds"`
	MaxGrantTTL        int       `json:"max_grant_ttl_seconds"`
	RequireMFA         bool      `json:"require_mfa"`
	AllowedACR         []string  `json:"allowed_acr"`
	AuthorityMode      string    `json:"authority_mode"`
	AuthorizationBasis string    `json:"authorization_basis"`
}

func (s Spec) Validate() error {
	if s.SourceProfile != "" && s.SourceProfile != PublicDPoP {
		return ErrDenied
	}
	if s.AuthorityMode != FreshParent || s.AuthorizationBasis != UserConsent || s.SourceClient == "" || s.ActorClient == "" || s.Resource == "" || s.MaxTokenTTL < 1 || s.MaxTokenTTL > 3600 || s.ProofTTL < 1 || s.ProofTTL > 120 || s.MaxGrantTTL < 1 || s.MaxGrantTTL > 86400 || !s.ExpiresAt.After(time.Now()) || len(s.Scopes) == 0 || len(s.Scopes) > 64 {
		return ErrDenied
	}
	for _, v := range append(append([]string{s.SourceClient, s.ActorClient, s.Resource}, s.Scopes...), s.AllowedACR...) {
		if len(v) > 512 || v == "" || strings.ContainsAny(v, "*\r\n\t ") {
			return ErrDenied
		}
	}
	return nil
}

type Binding struct {
	TrustActive bool      `json:"trust_active"`
	ID          uuid.UUID `json:"id"`
	TrustID     uuid.UUID `json:"trust_id"`
	SourceOrg   uuid.UUID `json:"source_org"`
	TargetOrg   uuid.UUID `json:"target_org"`
	Version     int       `json:"version"`
	Epoch       string    `json:"epoch"`
	Spec        Spec      `json:"spec"`
	ApprovedA   bool      `json:"approved_a"`
	ApprovedB   bool      `json:"approved_b"`
	Revoked     bool      `json:"revoked"`
}

type Grant struct {
	SourceJKT           string     `json:"source_jkt,omitempty"`
	ProfileVersion      int        `json:"profile_version"`
	AuthorityMode       string     `json:"authority_mode"`
	AuthorizationBasis  string     `json:"authorization_basis"`
	ID                  uuid.UUID  `json:"id"`
	ConsentID           *uuid.UUID `json:"consent_id,omitempty"`
	BindingID           uuid.UUID  `json:"binding_id"`
	Version             int        `json:"version"`
	Subject             uuid.UUID  `json:"subject"`
	Scopes              string     `json:"scope"`
	ExpiresAt           time.Time  `json:"expires_at"`
	SourceAuthorization uuid.UUID  `json:"source_authorization"`
}

// Parent contains only independently verified metadata, never the raw JWT.
type Parent struct {
	JKT       string    `json:"jkt,omitempty"`
	JTI       string    `json:"jti"`
	Subject   uuid.UUID `json:"subject"`
	Issuer    string    `json:"issuer"`
	KID       string    `json:"kid"`
	Scope     string    `json:"scope"`
	ExpiresAt time.Time `json:"expires_at"`
	IssuedAt  time.Time `json:"issued_at"`
	MFA       bool      `json:"mfa"`
	ACR       string    `json:"acr"`
}

type Proof struct {
	ID                uuid.UUID `json:"id"`
	Grant             Grant     `json:"grant"`
	Binding           Binding   `json:"binding"`
	Parent            Parent    `json:"parent"`
	Audience          string    `json:"audience"`
	Scope             string    `json:"scope"`
	IssuedAt          time.Time `json:"issued_at"`
	ExpiresAt         time.Time `json:"expires_at"`
	AuthorityNotAfter time.Time `json:"authority_not_after"`
	MaxOutputTTL      int       `json:"max_output_ttl_seconds"`
}

func Hash(v string) string { s := sha256.Sum256([]byte(v)); return hex.EncodeToString(s[:]) }
func Narrow(requested string, caps ...[]string) (string, error) {
	values := strings.Fields(requested)
	if len(values) == 0 {
		return "", ErrDenied
	}
	for _, v := range values {
		for _, cap := range caps {
			if !slices.Contains(cap, v) {
				return "", ErrDenied
			}
		}
	}
	slices.Sort(values)
	values = slices.Compact(values)
	return strings.Join(values, " "), nil
}
func Deadline(bounds ...time.Time) time.Time {
	var end time.Time
	for _, b := range bounds {
		if b.IsZero() {
			return time.Time{}
		}
		if end.IsZero() || b.Before(end) {
			end = b
		}
	}
	return end.Truncate(time.Second)
}

// OutputExpiry intentionally does not use D.ExpiresAt as a token lifetime cap.
func OutputExpiry(now time.Time, p Proof, liveAuthority time.Time, capSeconds int) (time.Time, error) {
	if !p.ExpiresAt.After(now) || p.IssuedAt.After(now) || capSeconds < 1 || p.MaxOutputTTL < 1 {
		return time.Time{}, ErrDenied
	}
	capSeconds = min(capSeconds, p.MaxOutputTTL)
	end := Deadline(now.Add(time.Duration(capSeconds)*time.Second), p.AuthorityNotAfter, liveAuthority)
	if !end.After(now.Add(time.Second)) {
		return time.Time{}, ErrDenied
	}
	return end, nil
}
