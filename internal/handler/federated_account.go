package handler

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/clavex-eu/clavex/internal/models"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/google/uuid"
	"github.com/labstack/echo/v4"
)

const accountLinkCookie = "__Host-clavex-federated-link"
const accountLinkAge = 5 * time.Minute

// The local proof involves the account session, the current password version
// and a new Secure cookie issued only after a password recheck.
func (h *OIDCHandler) localLinkProof(c echo.Context, org uuid.UUID, marker string) (*models.User, []byte) {
	account, err := c.Cookie(accountCookie)
	if err != nil || marker == "" {
		return nil, nil
	}
	ctx := c.Request().Context()
	local, err := h.store.GetAccountSession(ctx, account.Value)
	if err != nil || local == nil || local.ID != account.Value || local.OrgID != org.String() ||
		local.CreatedAt.After(time.Now()) || time.Since(local.CreatedAt) >= accountLinkAge {
		return nil, nil
	}
	id, err := uuid.Parse(local.UserID)
	if err != nil {
		return nil, nil
	}
	u, err := h.users.GetByIDWithHash(ctx, id)
	if err != nil || u.OrgID != org || !u.IsActive || u.PasswordHash == nil {
		return nil, nil
	}
	input, _ := json.Marshal([]string{"clavex/federation/local-proof/v1", local.ID, local.OrgID, local.UserID, *u.PasswordHash, marker})
	proof := sha256.Sum256(input)
	clear(input)
	return u, proof[:]
}

func (h *OIDCHandler) browserLinkProof(c echo.Context, org uuid.UUID) []byte {
	cookie, err := c.Cookie(accountLinkCookie)
	if err != nil {
		return nil
	}
	_, proof := h.localLinkProof(c, org, cookie.Value)
	return proof
}

func (h *OIDCHandler) linkProvider(c echo.Context) (*repository.FederationProvider, string, error) {
	local := getAccountSession(c)
	if local == nil {
		return nil, "", echo.ErrUnauthorized
	}
	org, err := uuid.Parse(local.OrgID)
	if err != nil {
		return nil, "", echo.ErrForbidden
	}
	var p *repository.FederationProvider
	var launch string
	switch c.Param("scheme") {
	case "sweden-connect":
		var active bool
		active, p, err = h.federationDB().Runtime(c.Request().Context())
		if err == nil && active && h.swedenConnect != nil {
			launch = h.swedenConnect.config.ExternalBase + "/swedenconnect/enrollment/start"
		}
	case "eidas":
		p, _, err = h.federationDB().EidasProvider(c.Request().Context(), org)
		launch = "/" + url.PathEscape(local.OrgSlug) + "/eidas/enrollment/start"
	case "bundid-saml":
		p, _, err = h.federationDB().NationalSAMLProvider(c.Request().Context(), org, "bundid-saml")
		launch = "/" + url.PathEscape(local.OrgSlug) + "/bundidsaml/enrollment/start"
	case "spid":
		p, _, err = h.federationDB().SPIDProvider(c.Request().Context(), org)
		launch = "/" + url.PathEscape(local.OrgSlug) + "/spid/enrollment/start/"
	default:
		scheme, registration, ok := strings.Cut(c.Param("scheme"), ":")
		id, parseErr := uuid.Parse(registration)
		if ok && scheme == enterpriseSAML && parseErr == nil {
			p, err = h.federationDB().EnterpriseSAMLProvider(c.Request().Context(), org, id)
			launch = enterpriseSAMLPath(local.OrgSlug, id) + "/start"
			break
		}

		if !ok || !brokerIdentityScheme(scheme) || parseErr != nil {
			return nil, "", echo.ErrNotFound
		}
		p, _, err = h.federationDB().BrokerProvider(c.Request().Context(), org, id, scheme)
		launch = brokerEnrollmentPath(local.OrgSlug, scheme, id)
	}
	if err != nil {
		return nil, "", echo.ErrServiceUnavailable
	}
	if p == nil || p.OrgID != org || !p.Enabled || p.Tombstoned || launch == "" {
		return nil, "", echo.ErrNotFound
	}
	var cfg repository.FederationResolutionSettings
	if json.Unmarshal(p.Configuration, &cfg) != nil || !cfg.SelfService {
		return nil, "", echo.ErrNotFound
	}
	return p, launch, nil
}

type accountFederationLinkPage struct {
	Title, Post, Challenge string
	IdPs                   []*models.SPIDIdP
	Password, Confirm      bool
}

var federationLinkPage = template.Must(template.New("federation link").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>{{.Title}}</title></head><body>
<main><h1>{{.Title}}</h1>
{{if .IdPs}}{{range .IdPs}}
<form action="{{$.Post}}{{.ID}}" method="post"><input type="hidden" name="challenge" value="{{$.Challenge}}">
<button type="submit">Authenticate with {{.DisplayName}}</button></form>{{end}}
{{else}}<form action="{{.Post}}" method="post">
{{if .Password}}<label>Current password <input type="password" name="password" autocomplete="current-password" required></label>{{end}}
{{if .Challenge}}<input type="hidden" name="challenge" value="{{.Challenge}}">{{end}}
{{if .Confirm}}<p>Confirm that you want to allow the verified provider identity to sign in to this account.</p>{{end}}
<button type="submit">{{if .Confirm}}Confirm identity link{{else}}Continue{{end}}</button>
</form>{{end}}</main></body></html>`))

func renderFederationLink(c echo.Context, page accountFederationLinkPage) error {
	c.Response().Header().Set("Cache-Control", "no-store")
	c.Response().Header().Set("Referrer-Policy", "no-referrer")
	c.Response().Header().Set("Content-Type", "text/html; charset=utf-8")
	return federationLinkPage.Execute(c.Response().Writer, page)
}

func (h *OIDCHandler) AccountFederationLink(c echo.Context) error {
	p, launch, err := h.linkProvider(c)
	if err != nil {
		return err
	}
	if c.Request().Method == http.MethodGet {
		return renderFederationLink(c, accountFederationLinkPage{Title: "Link a federation identity", Post: c.Request().URL.Path, Password: true})
	}
	if err := readLocalLinkForm(c, "password"); err != nil {
		return err
	}
	marker := rand.Text()
	user, proof := h.localLinkProof(c, p.OrgID, marker)
	ctx := c.Request().Context()
	if user == nil {
		return echo.ErrForbidden
	}
	org, err := h.orgs.GetByID(ctx, p.OrgID)
	if err != nil || !org.IsActive || org.MFARequired || user.MFARequired {
		return echo.ErrForbidden
	}
	if err := h.checkFederationInteractivePolicy(ctx, c.RealIP(), p.OrgID); err != nil {
		return err
	}
	mfa, err := h.mfa.ListByUser(ctx, user.ID)
	if err != nil || len(mfa) > 0 {
		return echo.ErrForbidden
	}
	if h.guard != nil {
		if _, locked := h.guard.IsLocked(ctx, p.OrgID.String(), user.Email); locked {
			return echo.ErrForbidden
		}
	}
	if !h.users.CheckPassword(*user.PasswordHash, c.FormValue("password")) {
		if h.guard != nil {
			h.guard.RecordFailure(ctx, p.OrgID.String(), user.Email, 0)
		}
		return echo.ErrForbidden
	}
	var idps []*models.SPIDIdP
	if p.Selector == "spid:"+p.OrgID.String() {
		idps, err = h.spidRepo.ListIdPs(ctx, false)
		if err != nil || len(idps) == 0 {
			return echo.ErrServiceUnavailable
		}
	}
	row, err := h.federationDB().NewEnrollment(ctx, p, user.ID, user.ID, proof)
	if err != nil {
		return swedenDBErr(err)
	}
	setSPIDSessionCookie(c, accountLinkCookie, marker, int(accountLinkAge.Seconds()), http.SameSiteLaxMode)
	return renderFederationLink(c, accountFederationLinkPage{Title: "Authenticate with your identity provider", Post: launch, Challenge: row.Challenge, IdPs: idps})
}

func (h *OIDCHandler) AccountFederationConfirm(c echo.Context) error {
	p, _, err := h.linkProvider(c)
	if err != nil {
		return err
	}
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		return echo.ErrBadRequest
	}
	marker, err := c.Cookie(accountLinkCookie)
	if err != nil {
		return echo.ErrForbidden
	}
	user, proof := h.localLinkProof(c, p.OrgID, marker.Value)
	if user == nil {
		return echo.ErrForbidden
	}
	ctx := c.Request().Context()
	if c.Request().Method == http.MethodGet {
		if err := h.federationDB().CheckLinkProof(ctx, p, user.ID, proof, id); err != nil {
			return echo.ErrForbidden
		}
		return renderFederationLink(c, accountFederationLinkPage{Title: "Confirm federation identity", Post: c.Request().URL.Path, Confirm: true})
	}
	if err := readLocalLinkForm(c, ""); err != nil {
		return err
	}
	if err := h.checkFederationInteractivePolicy(ctx, c.RealIP(), p.OrgID); err != nil {
		return err
	}
	if err := h.federationDB().DecideEnrollment(ctx, p, id, user.ID, proof, true, false); err != nil {
		return swedenDBErr(err)
	}
	setSPIDSessionCookie(c, accountLinkCookie, "", -1, http.SameSiteLaxMode)
	return c.Redirect(http.StatusSeeOther, "/"+url.PathEscape(getAccountSession(c).OrgSlug)+"/account/security")
}

func readLocalLinkForm(c echo.Context, field string) error {
	req := c.Request()
	if req.Header.Get("Origin") != "https://"+req.Host {
		return echo.ErrForbidden
	}
	req.Body = http.MaxBytesReader(c.Response().Writer, req.Body, 4096)
	if err := req.ParseForm(); err != nil || (field == "" && len(req.PostForm) != 0) ||
		(field != "" && (len(req.PostForm) != 1 || len(req.PostForm[field]) != 1 || len(req.PostForm.Get(field)) > 1024)) {
		return echo.ErrBadRequest
	}
	return nil
}

func (h *OIDCHandler) finishFederationEnrollment(c echo.Context, p *repository.FederationProvider, id uuid.UUID, login, slug, scheme string, evidence repository.VerifiedFederatedIdentity) error {
	self, err := h.federationDB().CompleteEnrollment(c.Request().Context(), p, id, login, evidence)
	if err != nil {
		return swedenDBErr(err)
	}
	if self {
		target := strings.Join([]string{"", url.PathEscape(slug), "account", "federation", scheme, "link", id.String()}, "/")
		return c.Redirect(http.StatusSeeOther, target)
	}
	return c.NoContent(http.StatusNoContent)
}
