package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/clavex-eu/clavex/internal/models"
	"github.com/clavex-eu/clavex/internal/oid4w"
	"github.com/clavex-eu/clavex/internal/oidc"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/clavex-eu/clavex/internal/session"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/labstack/echo/v4"
)

// Include the ID inside the response encryption and commit its authority in the
// same transaction as the credentials. Pending responses grant no such authority.
func (h *OID4VCIHandler) finishNotifiableCredentialResponse(c echo.Context, tx pgx.Tx, body map[string]any, encryption *credentialResponseEncryptionReq, orgID uuid.UUID, offer *uuid.UUID, rawAccess string) error {
	credentials, ok := body["credentials"].([]map[string]any)
	if !ok || len(credentials) == 0 || rawAccess == "" {
		return echo.ErrInternalServerError
	}
	hashes := make([]string, 0, len(credentials))
	for _, item := range credentials {
		credential, ok := item["credential"].(string)
		if !ok || credential == "" {
			return echo.ErrInternalServerError
		}
		hashes = append(hashes, oid4w.HashToken(credential))
	}
	id, hash, err := walletToken("vci_n_")
	if err != nil {
		return echo.ErrInternalServerError
	}
	if err := h.repo.CreateWalletNotification(c.Request().Context(), orgID, offer, hash, hashToken(rawAccess), hashes); err != nil {
		return echo.ErrServiceUnavailable
	}
	body["notification_id"] = id
	return finishCredentialResponse(c, tx, body, encryption)
}

func notificationError(c echo.Context, status int, code string) error {
	if status == http.StatusUnauthorized {
		scheme := "Bearer"
		if strings.HasPrefix(strings.ToLower(c.Request().Header.Get("Authorization")), "dpop ") {
			scheme = "DPoP"
		}
		c.Response().Header().Set("WWW-Authenticate", scheme+` error="invalid_token"`)
	}
	return c.JSON(status, map[string]string{"error": code})
}

// Notification implements OpenID4VCI 1.0 Final section 11. Wallet reports are
// idempotent issuance feedback, never authority to revoke a credential.
func (h *OID4VCIHandler) Notification(c echo.Context) error {
	c.Response().Header().Set("Cache-Control", "no-store")
	ctx, cancel := context.WithTimeout(c.Request().Context(), 5*time.Second)
	defer cancel()
	c.SetRequest(c.Request().WithContext(ctx))
	raw := extractBearerToken(c)
	if raw == "" || len(c.Request().Header.Values("Authorization")) != 1 {
		return notificationError(c, 401, "invalid_token")
	}
	org, err := h.resolveOrg(c)
	if err != nil {
		return err
	}
	if !org.IsActive {
		return notificationError(c, 401, "invalid_token")
	}
	offer, err := h.repo.GetOfferByAccessToken(ctx, hashToken(raw))
	var offerID *uuid.UUID
	switch {
	case err == nil:
		if offer.OrgID != org.ID {
			return notificationError(c, 401, "invalid_token")
		}
		if err := h.validateWalletResource(c, raw); err != nil {
			var failure *echo.HTTPError
			if errors.As(err, &failure) && failure.Code == http.StatusUnauthorized {
				return notificationError(c, 401, "invalid_token")
			}
			return err
		}
		// Legacy opaque tokens are unbound Bearer credentials only.
		grant, _, _, err := h.repo.WalletGrantForToken(ctx, hashToken(raw), "access")
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return echo.ErrServiceUnavailable
		}
		if grant == nil && !strings.HasPrefix(strings.ToLower(c.Request().Header.Get("Authorization")), "bearer ") {
			return notificationError(c, 401, "invalid_token")
		}
		offerID = &offer.ID
	case errors.Is(err, pgx.ErrNoRows):
		if err := h.authenticateNotificationJWT(c, ctx, org, raw); err != nil {
			var failure *echo.HTTPError
			if errors.As(err, &failure) && failure.Code == http.StatusUnauthorized {
				return notificationError(c, 401, "invalid_token")
			}
			return err
		}
	default:
		return echo.ErrServiceUnavailable
	}
	media, _, err := mime.ParseMediaType(c.Request().Header.Get(echo.HeaderContentType))
	if err != nil || media != echo.MIMEApplicationJSON {
		return notificationError(c, 400, "invalid_notification_request")
	}
	payload, err := io.ReadAll(io.LimitReader(c.Request().Body, (64<<10)+1))
	if err != nil || len(payload) > 64<<10 {
		return notificationError(c, 400, "invalid_notification_request")
	}
	req, err := decodeNotification(payload)
	if err != nil {
		return notificationError(c, 400, "invalid_notification_request")
	}
	if req.NotificationID == "" || len(req.NotificationID) > 256 {
		return notificationError(c, 400, "invalid_notification_id")
	}
	if !validNotificationEvents[req.Event] {
		return notificationError(c, 400, "invalid_notification_request")
	}
	description := ""
	if req.EventDescription != nil {
		description = *req.EventDescription
	}
	for _, v := range []byte(description) {
		if v < 0x20 || v > 0x7e || v == 0x22 || v == 0x5c {
			return notificationError(c, 400, "invalid_notification_request")
		}
	}
	// Only recognised parameters enter the receipt. Unknown extensions (including
	// historical credential_id) neither affect authorisation nor idempotency.
	canonical, err := json.Marshal(map[string]string{"notification_id": req.NotificationID, "event": req.Event, "event_description": description})
	if err != nil {
		return echo.ErrInternalServerError
	}
	accepted, err := h.repo.RecordWalletNotification(ctx, org.ID, offerID, hashToken(raw), hashToken(req.NotificationID), req.NotificationID, req.Event, description, hashToken(string(canonical)), canonical)
	if err != nil {
		return echo.ErrServiceUnavailable
	}
	if !accepted {
		return notificationError(c, 400, "invalid_notification_id")
	}
	return c.NoContent(http.StatusNoContent)
}

// Use the tenant's trusted signer and revocation store, never JWT contents
// decoded without verification. Tracked grant JWTs must pass the database path.
func (h *OID4VCIHandler) authenticateNotificationJWT(c echo.Context, ctx context.Context, org *models.Organization, raw string) error {
	issuer := h.cfg.BaseURL() + "/" + org.Slug
	tc := &oidc.TokenConfig{Keys: h.keys, Issuer: issuer}
	if h.oidcHandler != nil {
		issuer = h.oidcHandler.issuerFromRequest(c, org.Slug)
		var err error
		tc, err = h.oidcHandler.verificationTC(ctx, issuer, org.Slug)
		if err != nil {
			return echo.ErrServiceUnavailable
		}
	}
	if tc.Keys == nil {
		return echo.NewHTTPError(http.StatusUnauthorized, map[string]string{"error": "invalid_token"})
	}
	token, jti, _, err := tc.VerifyAccessToken(raw)
	if err != nil {
		return echo.NewHTTPError(http.StatusUnauthorized, map[string]string{"error": "invalid_token"})
	}
	if _, tracked := token.Get("clavex_wallet_grant"); tracked || !credentialAccessTokenValid(token, c.Request(), time.Now()) {
		return echo.NewHTTPError(http.StatusUnauthorized, map[string]string{"error": "invalid_token"})
	}
	if _, err := uuid.Parse(token.Subject()); err != nil || jti == "" {
		return echo.NewHTTPError(http.StatusUnauthorized, map[string]string{"error": "invalid_token"})
	}
	if h.rdb == nil {
		return echo.ErrServiceUnavailable
	}
	revoked, err := session.NewStore(h.rdb).IsRevoked(ctx, jti)
	if err != nil {
		return echo.ErrServiceUnavailable
	}
	if revoked {
		return echo.NewHTTPError(http.StatusUnauthorized, map[string]string{"error": "invalid_token"})
	}
	// Reuse the same fail-closed DPoP/mTLS possession and replay checks as
	// tracked wallet resources, including ath and the Authorization scheme.
	g := &repository.WalletIssuanceGrant{OrgID: org.ID}
	g.DPoPJKT, _ = oidc.JKTFromCNF(token)
	g.MTLSX5TS256, _ = oidc.ThumbprintFromCNF(token)
	return h.walletSender(c, g, raw, false)
}

// Reject duplicate parameters and trailing JSON; unknown extensions are ignored.
func decodeNotification(payload []byte) (notificationRequest, error) {
	var req notificationRequest
	dec := json.NewDecoder(bytes.NewReader(payload))
	start, err := dec.Token()
	if err != nil || start != json.Delim('{') {
		return req, errors.New("invalid object")
	}
	fields := map[string]json.RawMessage{}
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return req, err
		}
		name, ok := key.(string)
		if !ok {
			return req, errors.New("invalid parameter")
		}
		if _, exists := fields[name]; exists {
			return req, errors.New("duplicate parameter")
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return req, err
		}
		fields[name] = value
	}
	if _, err := dec.Token(); err != nil {
		return req, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return req, errors.New("trailing JSON")
	}
	// Do not parse unknown parameters into the legacy CredentialID field.
	for name, target := range map[string]any{"notification_id": &req.NotificationID, "event": &req.Event, "event_description": &req.EventDescription} {
		if value, ok := fields[name]; ok {
			if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
				return req, errors.New("null parameter")
			}
			if err := json.Unmarshal(value, target); err != nil {
				return req, err
			}
		}
	}
	return req, nil
}
