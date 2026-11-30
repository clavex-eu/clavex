// Package license handles offline license JWT verification and org-limit enforcement.
//
// # Architecture
//
//   - The Clavex team signs license JWTs with an EC P-256 private key that is
//     never committed to the repository.
//   - The matching public key is embedded here for offline verification — no
//     network call is needed to validate a license at runtime.
//   - Community edition: one active organization, unlimited users, no license file.
//   - Enterprise edition: OrgLimit / Tier from the JWT claims.
//
// # Grace period
//
// When the org count exceeds the license limit for the first time,
// `installation.first_violation_at` is set in the database.
// After 30 days the installation is "hard-blocked": the OIDC authorize /
// token endpoints return 503 until a valid license is applied or orgs are removed.
package license

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/rs/zerolog/log"
)

// licensePublicKeyPEM is the Clavex license signing public key (EC P-256).
// The matching private key is held by Clavex and is never stored in this repo.
// Replace this constant with the real production key before public release.
const licensePublicKeyPEM = `-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEobp+sbXbJkTwkLKFE5+B6aUoAwiQ
54m27afDwVMj4w5gaETYXpHjDjSNn16QkXxE7YGt/ewYKgGThz2kxZfmzg==
-----END PUBLIC KEY-----`

const (
	// communityOrgLimit is the maximum number of active orgs without a license.
	communityOrgLimit = 1
	// gracePeriod is the time before the hard-block kicks in after the first violation.
	gracePeriod = 30 * 24 * time.Hour
	// checkInterval is how often the background checker re-queries the database.
	checkInterval = 5 * time.Minute
)

// License holds the verified claims from a Clavex license JWT.
type License struct {
	InstallationID string
	OrgLimit       int
	ExpiresAt      time.Time
	Tier           string
	// Plan is an optional finer-grained plan identifier (e.g. "business_trial").
	// It is informational: entitlements are decided by Tier + expiry. A 30-day
	// Business trial is simply a Tier="business" license whose exp is 30 days
	// out; when it expires the Checker reverts to community automatically, so
	// no special trial-expiry logic is required here.
	Plan string
}

// licenseClaims is the registered + private JWT claims set.
type licenseClaims struct {
	jwt.RegisteredClaims
	OrgLimit int    `json:"org_limit"`
	Tier     string `json:"tier"`
	Plan     string `json:"plan"`
}

// UnmarshalJSON preserves the existing NumericDate representations, including
// numeric strings, but rejects overflow before jwt.NumericDate converts float64
// seconds to int64. No additional claim is made mandatory here.
func (c *licenseClaims) UnmarshalJSON(data []byte) error {
	var dates struct {
		Exp json.RawMessage `json:"exp"`
		Nbf json.RawMessage `json:"nbf"`
		Iat json.RawMessage `json:"iat"`
	}
	if err := json.Unmarshal(data, &dates); err != nil {
		return err
	}
	for _, raw := range []json.RawMessage{dates.Exp, dates.Nbf, dates.Iat} {
		if len(raw) == 0 || string(raw) == "null" {
			continue
		}
		var number json.Number
		if err := json.Unmarshal(raw, &number); err != nil {
			return fmt.Errorf("license: invalid numeric date")
		}
		seconds, err := number.Float64()
		if err != nil || math.IsInf(seconds, 0) || math.IsNaN(seconds) || seconds >= float64(math.MaxInt64) || seconds <= float64(math.MinInt64) {
			return fmt.Errorf("license: numeric date outside supported range")
		}
		// time.Unix adds its internal epoch offset. Near int64's upper limit
		// that can wrap a future timestamp into the past even after float-to-int
		// conversion succeeded. Reject representations whose ordering flips.
		whole := int64(seconds)
		represented := time.Unix(whole, 0)
		epoch := time.Unix(0, 0)
		if (whole > 0 && !represented.After(epoch)) || (whole < 0 && !represented.Before(epoch)) {
			return fmt.Errorf("license: numeric date outside supported time range")
		}
	}
	type plainClaims licenseClaims
	return json.Unmarshal(data, (*plainClaims)(c))
}

// Validate augments the JWT library's default exp/nbf checks. It is also used
// for isolated post-signature claim tests; it never authenticates a signature.
func (c licenseClaims) Validate() error {
	if c.ExpiresAt == nil {
		return fmt.Errorf("license: expiration claim is required")
	}
	return nil
}

// ParseLicenseFile reads and verifies a license JWT from path.
// Returns nil, nil when path is empty (community edition).
func ParseLicenseFile(path string) (*License, error) {
	if path == "" {
		return nil, nil
	}
	data, err := os.ReadFile(path) //nolint:gosec // path comes from config
	if err != nil {
		return nil, fmt.Errorf("license: read %q: %w", path, err)
	}
	return ParseLicenseToken(string(data))
}

// ParseLicenseToken verifies and parses a raw license JWT string.
func ParseLicenseToken(tokenStr string) (*License, error) {
	pubKey, err := parsePublicKey(licensePublicKeyPEM)
	if err != nil {
		return nil, fmt.Errorf("license: embedded public key: %w", err)
	}

	var c licenseClaims
	tok, err := jwt.ParseWithClaims(
		strings.TrimSpace(tokenStr), &c,
		func(t *jwt.Token) (interface{}, error) {
			if _, ok := t.Method.(*jwt.SigningMethodECDSA); !ok {
				return nil, fmt.Errorf("license: unexpected signing method %q", t.Header["alg"])
			}
			return pubKey, nil
		},
		jwt.WithValidMethods([]string{"ES256"}),
	)
	if err != nil {
		return nil, fmt.Errorf("license: invalid token: %w", err)
	}
	if !tok.Valid {
		return nil, fmt.Errorf("license: token not valid")
	}

	return licenseFromVerifiedClaims(c)
}

// licenseFromVerifiedClaims only converts already signature- and time-validated
// claims. It is not a verifier or an alternative trust path. Keep the nil guard
// even though the JWT validator also invokes licenseClaims.Validate.
func licenseFromVerifiedClaims(c licenseClaims) (*License, error) {
	exp, err := c.GetExpirationTime()
	if err != nil || exp == nil {
		return nil, fmt.Errorf("license: expiration claim is required")
	}
	sub, err := c.GetSubject()
	if err != nil {
		return nil, fmt.Errorf("license: invalid subject")
	}
	return &License{InstallationID: sub, OrgLimit: c.OrgLimit, ExpiresAt: exp.Time, Tier: c.Tier, Plan: c.Plan}, nil
}

func parsePublicKey(pemStr string) (*ecdsa.PublicKey, error) {
	block, _ := pem.Decode([]byte(pemStr))
	if block == nil {
		return nil, fmt.Errorf("failed to decode PEM block")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	ecPub, ok := pub.(*ecdsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("not an EC public key")
	}
	return ecPub, nil
}

// State is the cached enforcement state, safe to read from any goroutine.
type State struct {
	// Stale indicates the last compliance observation failed; it never clears a known denial.
	Stale            bool      `json:"stale"`
	Authority        string    `json:"authority"`
	TokenFingerprint string    `json:"token_fingerprint,omitempty"`
	ObservedAt       time.Time `json:"observed_at,omitempty"`
	// Valid: a non-expired license is loaded.
	Valid bool `json:"valid"`
	// Tier: "community" when no license.
	Tier string `json:"tier"`
	// Plan: optional finer-grained plan id (e.g. "business_trial"); empty unless
	// a valid license carries a plan claim. Informational only.
	Plan string `json:"plan,omitempty"`
	// OrgLimit: max allowed active organizations.
	OrgLimit int `json:"org_limit"`
	// CurrentOrgCount: live count at the last check cycle.
	CurrentOrgCount int `json:"current_org_count"`
	// ExceedsLimit: CurrentOrgCount > OrgLimit.
	ExceedsLimit bool `json:"exceeds_limit"`
	// FirstViolationAt: when the limit was first exceeded (nil = never).
	FirstViolationAt *time.Time `json:"first_violation_at,omitempty"`
	// GracePeriodExpired: violation has persisted longer than gracePeriod.
	GracePeriodExpired bool `json:"grace_period_expired"`
	// WarningMessage: human-readable description for banners and headers.
	WarningMessage string `json:"warning_message,omitempty"`
	// AuthBlocked: OIDC authorize/token must return 503 for new sessions.
	AuthBlocked bool `json:"auth_blocked"`
	// LicenseExpiresAt: JWT exp claim (zero if no license).
	LicenseExpiresAt time.Time `json:"license_expires_at,omitempty"`
	// LicenseExpiringSoon: license expires within 14 days.
	LicenseExpiringSoon bool `json:"license_expiring_soon"`
	// InstallationMismatch: the license is bound (sub) to a different installation
	// than this deployment. When enforcement is on, the licensed tier is dropped.
	InstallationMismatch bool `json:"installation_mismatch,omitempty"`
}

// HasBusinessEntitlement reports whether the installation is entitled to the
// Business feature set (WS-Fed, custom domains, BYOK, SIEM sinks, Marketplace
// publishing, multi-org). True only for a currently-valid Business or Enterprise
// license. A 30-day Business trial is a Tier=="business" license with a near
// exp, so it satisfies this while valid and stops at signed expiry, independently
// of refresh — no dedicated trial handling is needed.
func (s State) HasBusinessEntitlement() bool {
	if !s.Valid || s.LicenseExpiresAt.IsZero() || !time.Now().Before(s.LicenseExpiresAt) {
		return false
	}
	switch s.Tier {
	case "business", "enterprise":
		return true
	default:
		return false
	}
}

// licenseBindingOK reports whether a license whose sub is licSub may run on the
// installation identified by localID. Unbound licenses (empty sub or the "*"
// site-license wildcard) run anywhere; otherwise the sub must equal localID.
func licenseBindingOK(licSub, localID string) bool {
	if licSub == "" || licSub == "*" {
		return true
	}
	return licSub == localID
}

// LicenseBindingID returns the stable per-installation identifier a license is
// bound to: the installation_uuid singleton (migration 000064). Unlike
// InstallationID (which hashes hostname+uuid for the privacy-preserving feed id),
// this is stable across hostname changes and shared by every node of a cluster
// pointed at the same database.
func LicenseBindingID(ctx context.Context, pool *pgxpool.Pool) (string, error) {
	var uuidStr string
	if err := pool.QueryRow(ctx,
		`SELECT installation_uuid::text FROM installation WHERE id = 1`,
	).Scan(&uuidStr); err != nil {
		return "", fmt.Errorf("license: read installation_uuid: %w", err)
	}
	return uuidStr, nil
}

// complianceDB is the existing SQL surface, not a new licence authority.
type complianceDB interface {
	QueryRow(context.Context, string, ...any) pgx.Row
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
}

// acceptedSnapshot is private and never mutated after publication. Its licence
// and State pointer fields are owned copies. RawToken remains an explicit API;
// State never returns it or the licence object.
type acceptedSnapshot struct {
	generation uint64
	lic        *License
	rawToken   string
	state      State
}

// Checker publishes coherent immutable compliance snapshots.
type Checker struct {
	pool           complianceDB
	enforceBinding bool
	// transition serializes the entire observation-to-publication operation,
	// including SQL. Readers only load the immutable atomic snapshot. There is
	// no nested reader lock and no asynchronous publication outside this lock.
	transition sync.Mutex
	snapshot   atomic.Pointer[acceptedSnapshot]
}

func cloneLicense(lic *License) *License {
	if lic == nil {
		return nil
	}
	copy := *lic
	return &copy
}
func cloneState(s State) State {
	if s.FirstViolationAt != nil {
		t := *s.FirstViolationAt
		s.FirstViolationAt = &t
	}
	return s
}

// effectiveState bounds cached decisions by signed expiry even during SQL loss.
func effectiveState(s State, now time.Time) State {
	s = cloneState(s)
	if !s.LicenseExpiresAt.IsZero() && !now.Before(s.LicenseExpiresAt) {
		s.Valid = false
		s.Tier = "community"
		s.Plan = ""
		s.OrgLimit = communityOrgLimit
		s.LicenseExpiringSoon = true
		// A successful SQL observation is required to clear a previous denial.
		s.ExceedsLimit = s.ExceedsLimit || s.CurrentOrgCount > communityOrgLimit
	}
	return s
}

// NewChecker starts without paid authority. The legacy licence argument is
// retained for source compatibility but cannot replace SQL observation.
func NewChecker(pool *pgxpool.Pool, _ *License, enforceBinding bool) *Checker {
	c := &Checker{enforceBinding: enforceBinding}
	if pool != nil {
		c.pool = pool
	}
	c.snapshot.Store(&acceptedSnapshot{state: State{Tier: "community", OrgLimit: communityOrgLimit, Stale: true, Authority: "unknown"}})
	return c
}

// Start performs an immediate compliance check and launches a background
// goroutine that re-checks every checkInterval. It returns when ctx is done.
func (c *Checker) Start(ctx context.Context) {
	c.refresh(ctx)
	go func() {
		ticker := time.NewTicker(checkInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				c.refresh(ctx)
			}
		}
	}()
}

// State returns a detached effective view without SQL or the transition lock.
func (c *Checker) State() State {
	return effectiveState(c.snapshot.Load().state, time.Now())
}

// publishResult requires transition; all SQL work and commit have finished.
func (c *Checker) publishResult(previous *acceptedSnapshot, lic *License, raw string, s State, err error, replacement bool) {
	if err != nil {
		log.Error().Err(err).Msg("license: compliance observation failed; retaining restrictive state")
		if !replacement {
			observed := s
			s = effectiveState(previous.state, time.Now())
			if observed.InstallationMismatch {
				s.Valid = false
				s.InstallationMismatch = true
				s.Tier = "community"
				s.Plan = ""
				s.OrgLimit = communityOrgLimit
			}
		} else {
			// A failed binding/compliance observation cannot grant a new paid decision.
			s.Valid = false
			s.Tier = "community"
			s.Plan = ""
			s.OrgLimit = communityOrgLimit
			s.CurrentOrgCount = previous.state.CurrentOrgCount
			s.ExceedsLimit = previous.state.ExceedsLimit
			s.FirstViolationAt = previous.state.FirstViolationAt
			s.GracePeriodExpired = previous.state.GracePeriodExpired
			s.AuthBlocked = previous.state.AuthBlocked
			s.WarningMessage = previous.state.WarningMessage
		}
		s.Stale = true
	}
	s = effectiveState(s, time.Now())
	c.snapshot.Store(&acceptedSnapshot{generation: previous.generation + 1, lic: cloneLicense(lic), rawToken: raw, state: cloneState(s)})
	switch {
	case s.AuthBlocked:
		log.Warn().Int("orgs", s.CurrentOrgCount).Int("limit", s.OrgLimit).Msg("license: hard-block active — new authentication requests rejected")
	case s.ExceedsLimit:
		log.Warn().Str("msg", s.WarningMessage).Msg("license: org limit exceeded (grace period active)")
	}
}

func (c *Checker) computeState(ctx context.Context, lic *License) (State, error) {
	var bindingErr error
	limit := communityOrgLimit
	tier := "community"
	plan := ""
	var licExpires time.Time
	licValid := false

	mismatch := false
	if lic != nil {
		limit = lic.OrgLimit
		tier = lic.Tier
		plan = lic.Plan
		licExpires = lic.ExpiresAt
		licValid = time.Now().Before(licExpires)
		if !licValid {
			// Expired license (incl. an expired Business trial) reverts to
			// community limits.
			limit = communityOrgLimit
			tier = "community"
			plan = ""
		}
		// Installation binding (anti-sharing): a license bound to a specific
		// installation_uuid must not be honoured on a different deployment.
		if licValid && c.enforceBinding {
			var localID string
			if err := c.pool.QueryRow(ctx, `SELECT installation_uuid::text FROM installation WHERE id = 1`).Scan(&localID); err != nil {
				// Missing binding evidence is a failed observation, not permission.
				bindingErr = err
				log.Warn().Err(err).Msg("license: cannot read installation binding id")
			} else if !licenseBindingOK(lic.InstallationID, localID) {
				mismatch = true
				limit = communityOrgLimit
				tier = "community"
				plan = ""
				licValid = false
			}
		}
	}

	s := State{
		Valid:                lic == nil || licValid, // community is always "valid"
		Tier:                 tier,
		Plan:                 plan,
		OrgLimit:             limit,
		LicenseExpiresAt:     licExpires,
		InstallationMismatch: mismatch,
	}
	if bindingErr != nil {
		return s, bindingErr
	}
	if mismatch {
		s.WarningMessage = "License is bound to a different installation; reverting to community tier. " +
			"Re-issue the license for this installation's id, or disable license.enforce_installation_binding during a DB migration."
	}
	if !licExpires.IsZero() {
		s.LicenseExpiringSoon = time.Until(licExpires) < 14*24*time.Hour
	}

	// Count active organizations.
	var orgCount int
	if err := c.pool.QueryRow(ctx,
		`SELECT COUNT(*) FROM organizations WHERE is_active = TRUE`,
	).Scan(&orgCount); err != nil {
		log.Error().Err(err).Msg("license: failed to count organizations")
		return s, err
	}
	s.CurrentOrgCount = orgCount

	if orgCount <= limit {
		// In compliance — clear any stale violation record.
		if err := c.clearViolation(ctx); err != nil {
			log.Error().Err(err).Msg("license: failed to clear violation timestamp")
			return s, err
		}
		return s, nil
	}

	// Over limit.
	s.ExceedsLimit = true

	firstViolation, err := c.getOrSetViolation(ctx)
	if err != nil {
		log.Error().Err(err).Msg("license: failed to read/set violation timestamp")
		return s, err
	}
	s.FirstViolationAt = firstViolation

	if time.Since(*firstViolation) >= gracePeriod {
		s.GracePeriodExpired = true
		s.AuthBlocked = true
		s.WarningMessage = fmt.Sprintf(
			"License limit exceeded (%d/%d orgs). Grace period expired. "+
				"New authentication is blocked. Apply a license or remove organizations.",
			orgCount, limit,
		)
	} else {
		remaining := gracePeriod - time.Since(*firstViolation)
		days := int(remaining.Hours() / 24)
		s.WarningMessage = fmt.Sprintf(
			"License limit exceeded (%d/%d orgs). Grace period: %d day(s) remaining. "+
				"Apply a license or remove organizations to restore compliance.",
			orgCount, limit, days,
		)
	}
	return s, nil
}

// getOrSetViolation returns the existing first_violation_at or sets it to NOW().
func (c *Checker) getOrSetViolation(ctx context.Context) (*time.Time, error) {
	var t *time.Time
	if err := c.pool.QueryRow(ctx,
		`SELECT first_violation_at FROM installation WHERE id = 1`,
	).Scan(&t); err != nil {
		return nil, err
	}
	if t != nil {
		return t, nil
	}
	// First violation — record timestamp.
	now := time.Now()
	if _, err := c.pool.Exec(ctx,
		`UPDATE installation SET first_violation_at = NOW() WHERE id = 1 AND first_violation_at IS NULL`,
	); err != nil {
		return nil, err
	}
	return &now, nil
}

// clearViolation resets first_violation_at when the installation is back in compliance.
func (c *Checker) clearViolation(ctx context.Context) error {
	_, err := c.pool.Exec(ctx,
		`UPDATE installation SET first_violation_at = NULL WHERE id = 1 AND first_violation_at IS NOT NULL`,
	)
	return err
}

// RawToken returns the token from one accepted snapshot. Do not log it.
func (c *Checker) RawToken() string { return c.snapshot.Load().rawToken }

// InstallationID returns the privacy-preserving installation identifier:
//
//	hex(sha256(hostname + installation_uuid))
//
// The UUID is read from the singleton `installation` table created by migration 000064.
func InstallationID(ctx context.Context, pool *pgxpool.Pool) (string, error) {
	var uuidStr string
	if err := pool.QueryRow(ctx,
		`SELECT installation_uuid::text FROM installation WHERE id = 1`,
	).Scan(&uuidStr); err != nil {
		return "", fmt.Errorf("license: read installation_uuid: %w", err)
	}
	hostname, _ := os.Hostname()
	sum := sha256.Sum256([]byte(hostname + uuidStr))
	return hex.EncodeToString(sum[:]), nil
}
