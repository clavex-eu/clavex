package handler

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/clavex-eu/clavex/internal/oidc"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/clavex-eu/clavex/internal/session"
	"github.com/clavex-eu/clavex/internal/spid"
	"github.com/google/uuid"
	"github.com/labstack/echo/v4"
)

const federatedSessionTTL = 5 * time.Minute
const spidReuseCookie = "__Host-clavex-spid-reuse"

type spidReusePolicy struct {
	TenantID, Provider, Origin string
	Clients                    []string
}

// EnableFederatedSPIDReuse loads the operator's single-tenant two-RP policy.
// Existing SPID and local/cross-org SSO handlers remain independent.
func (h *OIDCHandler) EnableFederatedSPIDReuse(path string) error {
	raw, err := readSwedenFile(path, 4096)
	if err != nil {
		return echo.ErrServiceUnavailable
	}
	p := new(spidReusePolicy)
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if dec.Decode(p) != nil || dec.Decode(new(any)) != io.EOF {
		return echo.ErrBadRequest
	}
	o, err := url.Parse(p.Origin)
	provider, perr := url.Parse(p.Provider)
	id, uerr := uuid.Parse(p.TenantID)
	if err != nil || o.Scheme != "https" || o.Hostname() == "" || o.User != nil || p.Origin != "https://"+o.Host ||
		perr != nil || provider.Scheme != "https" || provider.Hostname() == "" || provider.User != nil || provider.Fragment != "" ||
		uerr != nil || id == uuid.Nil || id.String() != p.TenantID || len(p.Clients) != 2 ||
		p.Clients[0] == "" || p.Clients[1] == "" || p.Clients[0] == p.Clients[1] {
		return echo.ErrBadRequest
	}
	h.spidReuse = p
	return nil
}

func (p *spidReusePolicy) allows(tenant, client string) bool {
	return p != nil && p.TenantID == tenant && slices.Contains(p.Clients, client)
}

func spidProofCookie(id string) string { return "__Host-clavex-spid-start-" + id }

func setSPIDSessionCookie(c echo.Context, name, value string, age int, sameSite http.SameSite) {
	c.SetCookie(&http.Cookie{Name: name, Value: value, Path: "/", MaxAge: age, Secure: true, HttpOnly: true, SameSite: sameSite})
}

func (h *OIDCHandler) bindSPIDBrowser(c echo.Context, login *session.LoginSession) {
	if !h.spidReuse.allows(login.OrgID, login.ClientID) ||
		h.spidReuse.Origin != "https://"+c.Request().Host {
		return
	}
	value := rand.Text()
	digest := sha256.Sum256([]byte(value))
	login.SPIDBrowserProof = digest[:]
	setSPIDSessionCookie(c, spidProofCookie(login.ID), value, 300, http.SameSiteNoneMode)
}

func spidBrowserBound(c echo.Context, login *session.LoginSession) bool {
	ck, err := c.Cookie(spidProofCookie(login.ID))
	if err != nil || ck.Value == "" || len(login.SPIDBrowserProof) != sha256.Size {
		return false
	}
	sum := sha256.Sum256([]byte(ck.Value))
	return subtle.ConstantTimeCompare(login.SPIDBrowserProof, sum[:]) == 1
}

func (h *OIDCHandler) spidPolicyAdmits(c echo.Context, tenant uuid.UUID, clientID string, subject uuid.UUID) bool {
	ctx := c.Request().Context()
	org, err := h.orgs.GetByID(ctx, tenant)
	if err != nil || org == nil || !org.IsActive || org.MFARequired {
		return false
	}
	client, err := h.clients.GetForOrg(ctx, clientID, tenant)
	if err != nil || client == nil || !client.IsActive || client.MFARequired || client.SessionIsolation {
		return false
	}
	// Older private client lookups did not include this registration field.
	var isolated bool
	if err := h.pool.QueryRow(ctx, "SELECT session_isolation FROM identity.oidc_clients WHERE org_id=$1 AND client_id=$2", tenant, clientID).Scan(&isolated); err != nil || isolated {
		return false
	}
	user, err := h.users.GetByID(ctx, subject)
	if err != nil || user == nil || !user.IsActive || user.OrgID != tenant || user.MFARequired || len(user.RequiredActions) != 0 {
		return false
	}
	roles, err := h.users.FlattenRoleNames(ctx, subject)
	if err != nil || len(roles) != 0 {
		return false
	}
	captcha, err := h.captchaRepo.Get(ctx, tenant)
	if err != nil || captcha != nil && captcha.IsActive {
		return false
	}
	if h.guard != nil {
		if _, locked := h.guard.IsLocked(ctx, tenant.String(), user.Email); locked {
			return false
		}
	}
	rule, err := h.ipRules.CheckIP(ctx, tenant, c.RealIP())
	if err != nil || rule == "deny" {
		return false
	}
	policy, err := h.policies.LoadPolicy(ctx, tenant, nil)
	if err != nil {
		return false
	}
	for _, rule := range policy.Rules {
		if rule.Enabled {
			return false
		}
	}
	flows, err := repository.NewLoginFlowRepository(h.pool).ListByOrg(ctx, tenant)
	if err != nil {
		return false
	}
	for _, flow := range flows {
		if flow.IsActive {
			return false
		}
	}
	spidConfig, err := h.spidRepo.GetSPIDConfig(ctx, tenant)
	if err != nil || spidConfig == nil || !spidConfig.IsActive || spidConfig.AuthnLevel != 3 {
		return false
	}
	idp, err := h.spidRepo.GetIdPByEntityID(ctx, h.spidReuse.Provider)
	return err == nil && idp != nil && idp.IsActive
}

func (h *OIDCHandler) newSPIDBrowserSession(c echo.Context, login *session.LoginSession) *session.SPIDBrowserSession {
	p := h.spidReuse
	tenant, tenantErr := uuid.Parse(login.OrgID)
	user, userErr := uuid.Parse(login.UserID)
	if tenantErr != nil || userErr != nil || login.MFAPending || login.ForceMFA {
		return nil
	}
	now := time.Now()
	authTime := time.Unix(login.AuthTime, 0)
	expires := authTime.Add(federatedSessionTTL)
	if !p.allows(login.OrgID, login.ClientID) || login.LastSPIDIdPEntityID != p.Provider ||
		p.Origin != "https://"+c.Request().Host || !spidBrowserBound(c, login) || login.SPIDReuseContext != spid.SpidL3 ||
		login.AuthTime <= 0 || authTime.After(now) || !expires.After(now) ||
		!h.spidPolicyAdmits(c, tenant, login.ClientID, user) {
		return nil
	}
	return &session.SPIDBrowserSession{Lineage: login.Lineage, ID: rand.Text(), OrgID: login.OrgID, UserID: login.UserID, ClientID: login.ClientID,
		Authority: login.SPIDAuthority, Provider: p.Provider, Context: login.SPIDReuseContext, AuthTime: authTime, ExpiresAt: expires}
}

func (h *OIDCHandler) trySPIDReuse(c echo.Context, req *oidc.AuthorizeRequest, maxAgeSet bool) (bool, error) {
	p := h.spidReuse
	if !p.allows(req.OrgID, req.ClientID) || p.Origin != "https://"+c.Request().Host ||
		req.Prompt != "" && req.Prompt != "none" || req.SessionIsolation ||
		req.ResponseType != "code" || req.ResponseMode != "" && req.ResponseMode != "query" ||
		req.ClaimsParam != "" || len(req.AuthorizationDetails) != 0 || req.LoginHint != "" ||
		req.PKCEChallenge == "" || req.PKCEMethod != "S256" || maxAgeSet && req.MaxAge <= 0 {
		return false, nil
	}
	ck, err := c.Cookie(spidReuseCookie)
	if err != nil || ck.Value == "" {
		return false, nil
	}
	s, err := h.store.GetSPIDBrowserSession(c.Request().Context(), ck.Value)
	now := time.Now()
	if err != nil || s == nil || s.OrgID != req.OrgID || !p.allows(s.OrgID, s.ClientID) ||
		s.Provider != p.Provider || s.Context != spid.SpidL3 || s.AuthTime.IsZero() || s.AuthTime.After(now) ||
		!s.ExpiresAt.After(now) || s.ExpiresAt.After(s.AuthTime.Add(federatedSessionTTL)) ||
		maxAgeSet && now.Unix()-s.AuthTime.Unix() > int64(req.MaxAge) ||
		req.AcrValues != "" && !slices.Contains(strings.Fields(req.AcrValues), s.Context) {
		return false, nil
	}
	uid, err := uuid.Parse(s.UserID)
	if err != nil {
		return false, nil
	}
	if !h.spidPolicyAdmits(c, uuid.MustParse(req.OrgID), req.ClientID, uid) ||
		(s.ClientID != req.ClientID && !h.spidPolicyAdmits(c, uuid.MustParse(req.OrgID), s.ClientID, uid)) {
		return false, nil
	}
	req.AuthTime = s.AuthTime.Unix()
	req.AcrValues = s.Context
	ctx := c.Request().Context()
	tenant := uuid.MustParse(req.OrgID)
	provider, _, err := h.federationDB().SPIDProvider(ctx, tenant)
	if err != nil || (provider != nil && s.Authority == nil) {
		return false, nil
	}
	if s.Authority == nil {
		usable, err := h.federationKeys().SPIDPlatformCredentialUsable(ctx)
		if err != nil || !usable {
			return false, nil
		}
	}
	if s.Authority != nil {
		client, err := h.clients.GetForOrg(ctx, req.ClientID, tenant)
		if err != nil {
			return false, nil
		}
		proof := *s.Authority
		proof.ClientCreatedAt = client.CreatedAt
		ctx = repository.WithFederatedCode(ctx, proof)
	}
	code, err := oidc.IssueAuthorizationCode(repository.WithHumanOrigin(ctx, repository.HumanOrigin{Lineage: s.Lineage}), req, s.UserID, h.store, h.codes)
	if err != nil {
		return true, echo.ErrServiceUnavailable
	}
	h.recordAuthEvent(c, s.OrgID, &uid, "", "login.success.spid_reuse", s.Context)
	return true, h.redirectWithCode(c, req.RedirectURI, code, req.State, req.OrgSlug, req.ClientID, req.ResponseMode, "", "")
}

func (h *OIDCHandler) publishSPIDSession(c echo.Context, login *session.LoginSession, s *session.SPIDBrowserSession) {
	if s == nil {
		return
	}
	ctx := c.Request().Context()
	if ck, err := c.Cookie(spidReuseCookie); err == nil {
		current, e := h.store.GetSPIDBrowserSession(ctx, ck.Value)
		if e != nil {
			return
		}
		if current != nil && current.OrgID == s.OrgID && h.store.DeleteSPIDBrowserSession(ctx, current.ID) != nil {
			return
		}
	}
	if h.store.SaveSPIDBrowserSession(ctx, s) == nil {
		setSPIDSessionCookie(c, spidReuseCookie, s.ID, int(time.Until(s.ExpiresAt)/time.Second), http.SameSiteLaxMode)
		setSPIDSessionCookie(c, spidProofCookie(login.ID), "", -1, http.SameSiteNoneMode)
	}
}
