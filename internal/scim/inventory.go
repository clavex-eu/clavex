package scim

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/jackc/pgx/v5"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/clavex-eu/clavex/internal/models"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/google/uuid"
	"github.com/labstack/echo/v4"
)

// The profile is stored with the digest. A legacy server looking up a bare
// hex digest cannot mistake this grant for a provisioning credential.
const inventoryTag = "inventory-v1:"

// IssueInventory is restricted to the trusted provisioning harness. There is
// deliberately no new HTTP issuance endpoint in this experimental increment.
func (r *SCIMTokenRepository) IssueInventory(ctx context.Context, org uuid.UUID, label string) (*SCIMToken, string, error) {
	raw, err := generateToken()
	if err != nil {
		return nil, "", err
	}
	t, err := r.Create(ctx, org, inventoryTag+hashToken(raw), label)
	if err != nil {
		return nil, "", err
	}
	return t, raw, nil
}

func (h *Handler) inventory(c echo.Context, org, token uuid.UUID) error {
	ctx := c.Request().Context()
	kind, id := "scim_token", token.String()
	record := func(status string) error {
		return repository.NewAuditRepository(h.tokens.pool).Record(ctx, &models.AuditLog{OrgID: &org, ResourceType: &kind, ResourceID: &id, Action: "scim.inventory", Status: status, Metadata: map[string]any{"method": c.Request().Method, "route": c.Path()}})
	}
	reject := func(status int, detail string) error {
		if record("failure") != nil {
			return scimError(c, 503, "Audit unavailable")
		}
		return scimError(c, status, detail)
	}
	path := strings.TrimPrefix(c.Path(), "/:org_slug/scim/v2/")
	group := path == "Groups" || path == "Groups/:id"
	if c.Request().Method != http.MethodGet || (!group && path != "Users" && path != "Users/:id") {
		if record("failure") != nil {
			return scimError(c, 503, "Audit unavailable")
		}
		return scimError(c, 403, "Inventory only")
	}
	q, err := url.ParseQuery(c.Request().URL.RawQuery)
	if err != nil {
		return reject(400, "Invalid query")
	}
	for key, values := range q {
		if len(values) != 1 || (key != "startIndex" && key != "count" && key != "filter" && key != "attributes") {
			return reject(400, "Unsupported query")
		}
	}
	start, count := 1, 100
	if q.Has("startIndex") {
		start, err = strconv.Atoi(q.Get("startIndex"))
		if err != nil || start < 1 {
			return reject(400, "Invalid startIndex")
		}
	}
	if q.Has("count") {
		count, err = strconv.Atoi(q.Get("count"))
		if err != nil || count < 0 || count > 200 {
			return reject(400, "Invalid count")
		}
	}
	name, other, schema := "userName", "active", scimUserSchema
	if group {
		name, other, schema = "displayName", "members", scimGroupSchema
	}
	fields := map[string]bool{name: true, other: true}
	if q.Has("attributes") {
		fields = map[string]bool{}
		for _, a := range strings.Split(q.Get("attributes"), ",") {
			a = strings.TrimSpace(a)
			if a != name && a != other && a != "id" && a != "schemas" {
				return reject(400, "Unsupported attribute")
			}
			fields[a] = true
		}
	}
	var match *string
	var target *uuid.UUID
	single := strings.HasSuffix(path, "/:id")
	if single {
		uid, e := uuid.Parse(c.Param("id"))
		if e != nil || q.Has("filter") || q.Has("count") || q.Has("startIndex") {
			return reject(400, "Invalid item request")
		}
		target = &uid
	} else if q.Has("filter") {
		key, value, ok := strings.Cut(q.Get("filter"), " eq ")
		var text string
		if !ok || key != name || json.Unmarshal([]byte(value), &text) != nil || strings.TrimSpace(text) == "" {
			return reject(400, "Unsupported filter")
		}
		match = &text
	}
	// Page and total share a snapshot. The member join excludes foreign users.
	source := `SELECT id,email AS label,is_active FROM users WHERE org_id=$1 AND ($2::uuid IS NULL OR id=$2) AND ($3::text IS NULL OR lower(email)=lower($3))`
	data := `jsonb_build_object('id',p.id,'userName',p.label,'active',p.is_active)`
	if group {
		source = `SELECT id,name AS label FROM groups WHERE org_id=$1 AND ($2::uuid IS NULL OR id=$2) AND ($3::text IS NULL OR lower(name)=lower($3))`
		data = `jsonb_build_object('id',p.id,'displayName',p.label,'members',ARRAY(SELECT jsonb_build_object('value',u.id) FROM group_members m JOIN users u ON u.id=m.user_id WHERE m.group_id=p.id AND u.org_id=$1 ORDER BY u.id))`
	}
	sql := `WITH selected AS (` + source + `), page AS (SELECT * FROM selected ORDER BY id OFFSET $4 LIMIT $5)
 SELECT (SELECT count(*) FROM selected),COALESCE(jsonb_agg(` + data + ` ORDER BY p.id),'[]'::jsonb) FROM page p`
	var total int
	var rows []map[string]any
	if err = h.tokens.pool.QueryRow(ctx, sql, org, target, match, start-1, count).Scan(&total, &rows); err != nil {
		return scimError(c, 503, "Inventory unavailable")
	}
	for _, row := range rows {
		row["schemas"] = []string{schema}
		for _, k := range []string{name, other} {
			if !fields[k] {
				delete(row, k)
			}
		}
	}
	if single && len(rows) == 0 {
		return reject(404, "Resource not found")
	}
	if _, err = h.tokens.pool.Exec(ctx, "UPDATE scim_tokens SET last_used_at=now() WHERE id=$1 AND org_id=$2", token, org); err != nil {
		return scimError(c, 503, "Inventory unavailable")
	}
	if record("success") != nil {
		return scimError(c, 503, "Audit unavailable")
	}
	if single {
		return c.JSON(200, rows[0])
	}
	return c.JSON(200, map[string]any{"schemas": []string{scimListSchema}, "Resources": rows, "startIndex": start, "itemsPerPage": count, "totalResults": total})
}

// CreateInventoryToken is deliberately routed separately from legacy creation.
// Older servers must reject this request instead of issuing provisioning access.
func (h *Handler) CreateInventoryToken(c echo.Context) error {
	org, err := uuid.Parse(c.Param("org_id"))
	if err != nil {
		return echo.NewHTTPError(400, "invalid organization")
	}
	var req struct {
		Label string `json:"label"`
	}
	if c.Bind(&req) != nil || strings.TrimSpace(req.Label) == "" || len(req.Label) > 128 {
		return echo.NewHTTPError(400, "label required (1-128 bytes)")
	}
	raw, err := generateToken()
	if err != nil {
		return echo.NewHTTPError(503, "issuance unavailable")
	}
	id, err := h.inventoryChange(c, org, uuid.Nil, inventoryTag+hashToken(raw), strings.TrimSpace(req.Label))
	if err != nil {
		return err
	}
	c.Response().Header().Set("Cache-Control", "no-store")
	return c.JSON(201, map[string]any{"id": id, "token": raw, "profile": "inventory-v1"})
}

func (h *Handler) inventoryChange(c echo.Context, org, id uuid.UUID, digest, label string) (uuid.UUID, error) {
	ctx := c.Request().Context()
	unavailable := echo.NewHTTPError(503, "SCIM administration unavailable")
	tx, err := h.tokens.pool.Begin(ctx)
	if err != nil {
		return uuid.Nil, unavailable
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	action := "scim.inventory.issue"
	if digest != "" {
		err = tx.QueryRow(ctx, "INSERT INTO scim_tokens(org_id,token_hash,label) VALUES($1,$2,$3) RETURNING id", org, digest, label).Scan(&id)
	} else {
		action = "scim.inventory.revoke"
		err = tx.QueryRow(ctx, "DELETE FROM scim_tokens WHERE org_id=$1 AND id=$2 RETURNING token_hash", org, id).Scan(&digest)
		if errors.Is(err, pgx.ErrNoRows) {
			return uuid.Nil, echo.NewHTTPError(404, "token not found")
		}
		if !strings.HasPrefix(digest, inventoryTag) {
			action = "scim.token.revoke"
		}
	}
	if err != nil {
		return uuid.Nil, unavailable
	}
	kind, ref := "scim_token", id.String()
	entry := &models.AuditLog{OrgID: &org, ResourceType: &kind, ResourceID: &ref, Action: action, Status: "success"}
	if raw, ok := c.Get("user_id").(string); ok {
		if actor, e := uuid.Parse(raw); e == nil {
			entry.UserID = &actor
		}
	}
	if err = repository.NewAuditRepository(h.tokens.pool).Record(repository.WithQueryTransaction(ctx, h.tokens.pool, tx), entry); err != nil {
		return uuid.Nil, unavailable
	}
	if err = tx.Commit(ctx); err != nil {
		return uuid.Nil, echo.NewHTTPError(503, "Outcome uncertain. Refresh inventory before continuing.")
	}
	return id, nil
}
