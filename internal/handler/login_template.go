package handler

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"github.com/clavex-eu/clavex/internal/middleware"
	"github.com/clavex-eu/clavex/internal/models"
	"github.com/jackc/pgx/v5"
	"net/http"

	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/labstack/echo/v4"
)

const maxCustomLoginHTMLBytes = 256 * 1024

type LoginTemplateHandler struct {
	pool *pgxpool.Pool
	orgs *repository.OrgRepository
}

func NewLoginTemplateHandler(pool *pgxpool.Pool) *LoginTemplateHandler {
	return &LoginTemplateHandler{pool, repository.NewOrgRepository(pool)}
}
func (h *LoginTemplateHandler) fields(ctx context.Context, o *models.Organization, client *models.OIDCClient) presentation {
	d := presentation{"OrgName": o.Name, "OrgSlug": o.Slug, "ClientName": "", "CompanyName": o.Name, "LogoURL": "", "WelcomeTitle": "", "WelcomeSubtitle": "", "PrimaryColor": "#4F46E5"}
	set := func(key string, value *string) {
		if value != nil {
			d[key] = *value
		}
	}
	set("LogoURL", o.LogoURL)
	if b, e := repository.NewBrandingRepository(h.pool).Get(ctx, o.ID); e == nil && b != nil {
		set("CompanyName", b.CompanyName)
		set("LogoURL", b.LogoURL)
		set("WelcomeSubtitle", b.WelcomeSubtitle)
		d["WelcomeTitle"] = b.WelcomeTitle
		d["PrimaryColor"] = b.PrimaryColor
	}
	if client != nil && client.OrgID == o.ID {
		d["ClientName"] = client.Name
		if b, e := repository.NewClientBrandingRepository(h.pool).Get(ctx, client.ClientID); e == nil && b != nil {
			set("CompanyName", b.CompanyName)
			set("LogoURL", b.LogoURL)
			set("PrimaryColor", b.PrimaryColor)
		}
	}
	if !safeLogo(d["LogoURL"]) {
		d["LogoURL"] = ""
	}
	if !colorValue.MatchString(d["PrimaryColor"]) {
		d["PrimaryColor"] = "#4F46E5"
	}
	return d
}
func (h *OIDCHandler) preparePresentation(c echo.Context, o *models.Organization, cl *models.OIDCClient) {
	if o == nil || h.pool == nil {
		return
	}
	d := NewLoginTemplateHandler(h.pool).fields(c.Request().Context(), o, cl)
	c.Set("loginBrand", d)
	if o.CustomLoginHTML == nil {
		return
	}
	fragment, e := d.render(*o.CustomLoginHTML)
	if e != nil {
		if err := policyReceipt(c, h.pool, o.ID, "login_template.fallback", false, map[string]any{"digest": digest(*o.CustomLoginHTML)}); err != nil {
			c.Logger().Error("login fallback audit unavailable")
		}
		return
	}
	c.Set("loginFragment", fragment)
}
func digest(src string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(src))) }

type loginTemplateResponse struct {
	HasCustomTemplate bool    `json:"has_custom_template"`
	Preview           *string `json:"preview,omitempty"`
	Compatible        bool    `json:"compatible"`
	Diagnostic        string  `json:"diagnostic,omitempty"`
	CanPublish        bool    `json:"can_publish"`
}

func (h *LoginTemplateHandler) Get(c echo.Context) error     { return h.serve(c, "read") }
func (h *LoginTemplateHandler) Put(c echo.Context) error     { return h.serve(c, "publish") }
func (h *LoginTemplateHandler) Delete(c echo.Context) error  { return h.serve(c, "withdraw") }
func (h *LoginTemplateHandler) Preview(c echo.Context) error { return h.serve(c, "preview") }
func (h *LoginTemplateHandler) serve(c echo.Context, action string) error {
	id, err := uuid.Parse(c.Param("org_id"))
	if err != nil {
		return echo.ErrBadRequest
	}
	ctx := c.Request().Context()
	ok, err := hasAuthority(c, h.pool, id, middleware.PermBrandingWrite, middleware.PermTemplatePublish)
	if err != nil {
		return echo.ErrServiceUnavailable
	}
	reject := func(code int, msg string) error {
		if err := policyReceipt(c, h.pool, id, "login_template.reject", false, map[string]any{"operation": action, "code": code}); err != nil {
			return err
		}
		return echo.NewHTTPError(code, msg)
	}
	if action != "preview" && action != "read" && !ok {
		return reject(403, "branding:write and login_templates:write required")
	}
	o, err := h.orgs.GetByID(ctx, id)
	if err != nil {
		return echo.ErrNotFound
	}
	var src string
	switch action {
	case "read":
		if o.CustomLoginHTML != nil {
			src = *o.CustomLoginHTML
		}
	case "preview", "publish":
		var body map[string]json.RawMessage
		if err := json.NewDecoder(c.Request().Body).Decode(&body); err != nil || json.Unmarshal(body["html"], &src) != nil {
			return reject(400, "provide html")
		}
		if len(src) > maxCustomLoginHTMLBytes {
			return reject(413, "use at most 256 KiB")
		}
		if src == "" && action == "publish" {
			action = "withdraw"
		}
	}
	fragment, validation := h.fields(ctx, o, nil).render(src)
	if action != "read" && validation != nil {
		return reject(422, validation.Error())
	}
	if action == "preview" {
		return c.JSON(200, map[string]string{"html": string(fragment)})
	}
	resp := loginTemplateResponse{HasCustomTemplate: src != "", CanPublish: ok, Compatible: validation == nil}
	if validation != nil {
		resp.Diagnostic = validation.Error()
	}
	var stored *string
	if src != "" {
		stored = &src
		snippet := src[:min(len(src), 512)]
		resp.Preview = &snippet
	}
	if action != "read" {
		err = pgx.BeginFunc(ctx, h.pool, func(tx pgx.Tx) error {
			txctx := repository.WithQueryTransaction(ctx, h.pool, tx)
			if e := h.orgs.SetCustomLoginHTML(txctx, id, stored); e != nil {
				return e
			}
			return repository.NewAuditRepository(h.pool).Record(txctx, &models.AuditLog{OrgID: &id, Action: "login_template." + action, Status: "success", Metadata: map[string]any{"actor": middleware.ManagementActor(c), "digest": digest(src)}})
		})
		if err != nil {
			return echo.ErrServiceUnavailable
		}
		if c.Request().Method == "DELETE" {
			return c.NoContent(204)
		}
	}
	return c.JSON(200, resp)
}

// GET /api/v1/organizations/:org_id/login-template/raw
// Returns the full custom HTML as inert text for editing.
func (h *LoginTemplateHandler) GetRaw(c echo.Context) error {
	orgID, err := uuid.Parse(c.Param("org_id"))
	if err != nil {
		return echo.NewHTTPError(http.StatusBadRequest, "invalid org_id")
	}

	html, err := h.orgs.GetCustomLoginHTML(c.Request().Context(), orgID)
	if err != nil {
		return echo.ErrInternalServerError
	}
	if html == nil || *html == "" {
		return echo.NewHTTPError(http.StatusNotFound, "no custom login template set")
	}

	c.Response().Header().Set("X-Content-Type-Options", "nosniff")
	c.Response().Header().Set("Content-Type", "text/plain; charset=utf-8")
	return c.String(http.StatusOK, *html)
}
