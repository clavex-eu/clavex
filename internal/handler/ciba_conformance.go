package handler

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/clavex-eu/clavex/internal/models"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/labstack/echo/v4"
	"github.com/rs/zerolog/log"
)

const harnessHeader = "X-Clavex-CIBA-Harness"

type cibaAutomation struct {
	mu     sync.RWMutex
	active *cibaActivation
	timer  *time.Timer
}
type cibaActivation struct {
	run, org uuid.UUID
	clients  []string
	digest   []byte
	until    time.Time
}

func (a *cibaActivation) permits(org uuid.UUID, client string) bool {
	return a != nil && time.Now().Before(a.until) && a.org == org && slices.Contains(a.clients, client)
}
func (a *cibaActivation) authenticated(c echo.Context) bool {
	values := c.Request().Header.Values(harnessHeader)
	if a == nil || len(values) != 1 || len(values[0]) < 32 || !time.Now().Before(a.until) {
		return false
	}
	d := sha256.Sum256([]byte(values[0]))
	return subtle.ConstantTimeCompare(d[:], a.digest) == 1
}

func (h *OIDCHandler) automationAudit(ctx context.Context, a *cibaActivation, event string, id string) error {
	resource := "ciba_conformance"
	run := a.run.String()
	meta := map[string]any{"harness_fingerprint": hex.EncodeToString(a.digest[:8]), "expires_at": a.until, "clients": a.clients}
	if id != "" {
		d := sha256.Sum256([]byte(id))
		meta["request_hash"] = hex.EncodeToString(d[:])
	}
	status := "success"
	if event == "refused" {
		status = "failure"
	}
	return repository.NewAuditRepository(h.pool).Record(ctx, &models.AuditLog{OrgID: &a.org, Action: "ciba.conformance." + event, Status: status, ResourceType: &resource, ResourceID: &run, Metadata: meta})
}

// StartCIBAConformance admits one immutable run per server lifetime. A restart
// cannot adopt a pending request, even with an unchanged configuration.
func (h *OIDCHandler) StartCIBAConformance(ctx context.Context) error {
	g := &h.cibaAutomation
	g.mu.Lock()
	defer g.mu.Unlock()
	cfg := h.cfg.Auth.CIBAConformance
	if g.active != nil {
		return errors.New("stop existing CIBA test run before activation")
	}
	if !cfg.Enabled {
		return nil
	}
	defer func() {
		if g.active == nil {
			log.Warn().Msg("CIBA conformance activation refused")
		}
	}()
	invalid := errors.New("CIBA conformance activation refused")
	org, err := uuid.Parse(cfg.OrgID)
	if err != nil || org == uuid.Nil || len(cfg.ClientIDs) == 0 {
		return invalid
	}
	digest, err := hex.DecodeString(cfg.HarnessSHA256)
	if err != nil || len(digest) != sha256.Size {
		return invalid
	}
	until, err := time.Parse(time.RFC3339, cfg.ExpiresAt)
	if err != nil || !until.After(time.Now()) || time.Until(until) > 24*time.Hour {
		return invalid
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	o, err := h.orgs.GetByID(ctx, org)
	if err != nil || !o.IsActive {
		return invalid
	}
	for _, id := range cfg.ClientIDs {
		cl, err := h.clients.GetByClientID(ctx, id)
		if err != nil || !cl.IsActive || cl.OrgID != org || !slices.Contains(cl.GrantTypes, cibaGrantType) || cl.TokenEndpointAuthMethod == "none" {
			return invalid
		}
	}
	a := &cibaActivation{run: uuid.New(), org: org, clients: slices.Clone(cfg.ClientIDs), digest: digest, until: until}
	if err = h.automationAudit(ctx, a, "activated", ""); err != nil {
		return invalid
	}
	g.active = a
	g.timer = time.AfterFunc(time.Until(until), func() { h.stopCIBARun(a) })
	return nil
}

func (h *OIDCHandler) StopCIBAConformance() { h.stopCIBARun(nil) }

func (h *OIDCHandler) stopCIBARun(expected *cibaActivation) {
	g := &h.cibaAutomation
	g.mu.Lock()
	defer g.mu.Unlock()
	a := g.active
	if a == nil || (expected != nil && a != expected) {
		return
	}
	g.active = nil
	g.timer.Stop()
	event := "disabled"
	if !time.Now().Before(a.until) {
		event = "expired"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if h.automationAudit(ctx, a, event, "") != nil {
		log.Error().Str("run", a.run.String()).Str("event", event).Msg("CIBA automation closed, audit unavailable")
	}
}

func (h *OIDCHandler) refuseAutomation(ctx context.Context, a *cibaActivation) {
	if a != nil {
		ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		if h.automationAudit(ctx, a, "refused", "") == nil {
			return
		}
	}
	log.Warn().Msg("CIBA automation refused")
}

// A marked request and its admission audit are inseparable. Retirement
// waits for this transaction, never for input from an HTTP client.
func (h *OIDCHandler) createCIBARequest(ctx context.Context, c echo.Context, p repository.CIBACreateParams) (string, error) {
	if len(c.Request().Header.Values(harnessHeader)) == 0 {
		return h.cibaRequests.Create(ctx, p)
	}
	g := &h.cibaAutomation
	g.mu.RLock()
	defer g.mu.RUnlock()
	a := g.active
	if !a.permits(p.OrgID, p.ClientID) || !a.authenticated(c) {
		h.refuseAutomation(ctx, a)
		return "", echo.ErrForbidden
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tx, err := h.pool.Begin(ctx)
	if err != nil {
		return "", echo.ErrServiceUnavailable
	}
	defer tx.Rollback(ctx)
	p.TestRun = a.run
	id, err := repository.NewCIBARepository(tx).Create(ctx, p)
	if err != nil {
		return "", echo.ErrServiceUnavailable
	}
	if err = h.commitAutomation(ctx, tx, a, "admitted", id); err != nil {
		return "", err
	}
	return id, nil
}

func (h *OIDCHandler) commitAutomation(ctx context.Context, tx pgx.Tx, a *cibaActivation, event, id string) error {
	if err := h.automationAudit(repository.WithQueryTransaction(ctx, h.pool, tx), a, event, id); err != nil {
		log.Error().Str("run", a.run.String()).Msg("CIBA automation audit unavailable")
		return echo.ErrServiceUnavailable
	}
	if !time.Now().Before(a.until) {
		return echo.ErrServiceUnavailable
	}
	if err := tx.Commit(ctx); err != nil {
		return echo.ErrServiceUnavailable
	}
	return nil
}

// ConformanceCIBAAutomate preserves the suite callback parameters. Only a
// test request admitted by this run can participate in an automated decision.
func (h *OIDCHandler) ConformanceCIBAAutomate(c echo.Context) error {
	c.Request().Body = http.MaxBytesReader(c.Response(), c.Request().Body, 16384)
	id := c.QueryParam("auth_req_id")
	if id == "" {
		id = c.FormValue("auth_req_id")
	}
	action := c.QueryParam("action")
	if action == "" {
		action = c.FormValue("action")
	}
	g := &h.cibaAutomation
	g.mu.RLock()
	defer g.mu.RUnlock()
	a := g.active
	ctx, cancel := context.WithTimeout(c.Request().Context(), 5*time.Second)
	defer cancel()
	refuse := func() error { h.refuseAutomation(ctx, a); return c.NoContent(http.StatusNotFound) }
	if !a.authenticated(c) {
		return refuse()
	}
	var status string
	switch action {
	case "allow", "approve":
		status = "approved"
	case "deny", "reject":
		status = "denied"
	default:
		h.refuseAutomation(ctx, a)
		return echo.ErrBadRequest
	}
	tx, err := h.pool.Begin(ctx)
	if err != nil {
		return echo.ErrServiceUnavailable
	}
	defer tx.Rollback(ctx)
	err = repository.NewCIBARepository(tx).DecideCIBATest(ctx, a.run, a.org, c.Param("org_slug"), a.clients, a.until, id, status)
	if errors.Is(err, pgx.ErrNoRows) {
		_ = tx.Rollback(ctx)
		return refuse()
	}
	if err != nil {
		return echo.ErrServiceUnavailable
	}
	if err = h.commitAutomation(ctx, tx, a, status, id); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]string{"status": status})
}
