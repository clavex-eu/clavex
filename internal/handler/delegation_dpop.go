package handler

import (
	"errors"
	"strings"
	"time"

	"github.com/clavex-eu/clavex/internal/delegation"
	"github.com/clavex-eu/clavex/internal/models"
	"github.com/clavex-eu/clavex/internal/oidc"
	"github.com/labstack/echo/v4"
	"github.com/redis/go-redis/v9"
)

var errDelegationNonce = errors.New("delegation DPoP nonce required")

// Selection by client_id conveys no authority. A public source is authorised
// only after its parent and DPoP proof, current binding and grant are verified.
// Actor B always uses delegationClient, which remains confidential-only.
func (h *OIDCHandler) delegationSourceClient(c echo.Context) (*models.OIDCClient, *models.Organization, error) {
	if e := delegationForm(c); e != nil {
		return nil, nil, e
	}
	// Existing confidential private_key_jwt callers may identify themselves
	// through the assertion instead of a redundant form client_id.
	if c.FormValue("client_id") == "" {
		return h.delegationClient(c)
	}
	org, e := h.orgs.GetBySlug(c.Request().Context(), c.Param("org_slug"))
	if e != nil || !org.IsActive {
		return nil, nil, delegation.ErrDenied
	}
	cl, e := h.clients.GetForOrg(c.Request().Context(), c.FormValue("client_id"), org.ID)
	if e != nil {
		return nil, nil, e
	}
	if cl.TokenEndpointAuthMethod != "none" {
		return h.delegationClient(c)
	}
	if !cl.IsActive || !cl.DpopBoundAccessTokens || cl.TLSClientCertBoundAccessTokens || c.Request().Header.Get("Authorization") != "" {
		return nil, nil, delegation.ErrDenied
	}
	for _, name := range []string{"client_secret", "client_assertion", "client_assertion_type"} {
		if _, present := c.Request().Form[name]; present {
			return nil, nil, delegation.ErrDenied
		}
	}
	return cl, org, nil
}

func (h *OIDCHandler) delegationDPoP(c echo.Context, org *models.Organization, cl *models.OIDCClient, parent, jkt string) error {
	if len(c.Request().Header.Values("DPoP")) != 1 {
		return delegation.ErrDenied
	}
	// delegationRun has already required a configured HTTPS origin. Ignore all
	// forwarded host/proto headers; the actual route path is part of the proof.
	endpoint := strings.TrimRight(h.cfg.Auth.IssuerBase, "/") + c.Request().URL.EscapedPath()
	proof, nonce, e := oidc.ParseDelegationDPoP(c.Request().Header.Get("DPoP"), c.Request().Method, endpoint, parent, jkt)
	if e != nil {
		return delegation.ErrDenied
	}
	if h.rdb == nil {
		return echo.ErrServiceUnavailable
	}
	gate, ok := c.Get("delegation_sql_gate").(delegation.Gate)
	if !ok {
		return delegation.ErrDenied
	}
	ctx := c.Request().Context()
	namespace := "delegation:dpop:" + delegation.Hash(gate.Epoch+"\x00"+org.ID.String()+"\x00"+cl.ClientID+"\x00"+jkt)
	valid := false
	if nonce != "" {
		value, err := h.rdb.Get(ctx, namespace+":nonce:"+delegation.Hash(nonce)).Result()
		if err != nil && !errors.Is(err, redis.Nil) {
			return err
		}
		valid = err == nil && value == "1"
	}
	if !valid {
		next := oidc.IssueNonce()
		if err := h.rdb.Set(ctx, namespace+":nonce:"+delegation.Hash(next), "1", 60*time.Second).Err(); err != nil {
			return err
		}
		c.Response().Header().Set("DPoP-Nonce", next)
		return errDelegationNonce
	}
	// A nonce may be reused for concurrent requests; the proof JTI may not.
	ok, e = h.rdb.SetNX(ctx, namespace+":jti:"+delegation.Hash(proof.JTI), "1", 2*time.Minute).Result()
	if e != nil {
		return e
	}
	if !ok {
		return delegation.ErrDenied
	}
	c.Set("delegation_authenticated_client", cl.ClientID)
	return nil
}
