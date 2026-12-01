package federation

import (
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/labstack/echo/v4"
	"github.com/lestrrat-go/jwx/v2/jwk"
)

const historicalKeysType = "jwk-set+jwt"

func (h *Handler) HistoricalKeys(c echo.Context) error {
	org, view, err := h.optionalEndpointAuthority(c)
	if err != nil {
		return optionalAuthorityError(c, err)
	}
	if !view.HistoricalKeys {
		return optionalAuthorityError(c, echo.ErrNotFound)
	}
	if c.Request().URL.RawQuery != "" {
		return optionalEndpointError(c, 400, "unsupported_parameter", "Historical Keys takes no query parameters")
	}
	signer, err := h.signingKey(c, view)
	if err != nil {
		return optionalEndpointError(c, 503, "temporarily_unavailable", "Federation signing is unavailable")
	}
	issuer := endpointEntityID(h.cfg.HTTP.IssuerURLFromBase(h.cfg.Auth.IssuerBase, org.Slug), view)
	rows, err := h.fed.CommitOpenIDPublication(c.Request().Context(), org.ID, view.Version, issuer, view.SigningCredentialID, true, true)
	if err != nil {
		return optionalEndpointError(c, 503, "temporarily_unavailable", "Federation authority or signing key changed")
	}
	keys := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		key, err := historicalPublicJWK(row)
		if err != nil {
			return optionalEndpointError(c, 500, "server_error", "Stored historical public evidence is invalid")
		}
		keys = append(keys, key)
	}
	signed, err := signFederationJWT(signer, optionalSigningAlgorithm(view.Config.TrustAnchorMode, opFederationSigningAlgorithm(signer)),
		historicalKeysType, map[string]any{"iss": issuer, "iat": time.Now().Unix(), "keys": keys})
	if err != nil || len(signed) > maxStatementSize {
		return optionalEndpointError(c, 500, "server_error", "Unable to sign a bounded Historical Keys result")
	}
	c.Response().Header().Set("Cache-Control", "no-store")
	return c.Blob(http.StatusOK, "application/"+historicalKeysType, signed)
}

func historicalPublicJWK(row repository.FederationHistoricalKey) (map[string]any, error) {
	cert, err := x509.ParseCertificate(row.Certificate)
	if err != nil {
		return nil, err
	}
	pub, err := jwk.FromRaw(cert.PublicKey)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(pub)
	if err != nil {
		return nil, err
	}
	var key map[string]any
	if err := json.Unmarshal(raw, &key); err != nil {
		return nil, err
	}
	key["kid"], key["use"] = "federation:"+row.ID.String(), "sig"
	key["iat"], key["exp"] = row.Published.Unix(), row.Expires.Unix()
	if row.Revoked != nil {
		key["revoked"] = map[string]any{"revoked_at": row.Revoked.Unix(), "reason": *row.Reason}
	} else if row.Ended != nil && row.Ended.Before(row.Expires) {
		key["revoked"] = map[string]any{"revoked_at": row.Ended.Unix(), "reason": "superseded"}
	}
	return key, nil
}

// VerifyHistoricalStatement checks a statement at an independently established
// observation time. currentKeys must be authenticated outside the historical
// evidence. This API is for offline evidence only, separate from live trust.
func VerifyHistoricalStatement(statement, history []byte, issuer string, currentKeys jwk.Set, observedAt, now time.Time) error {
	invalid := fmt.Errorf("historical statement not verified")
	if !validEntityURL(issuer) || currentKeys == nil || observedAt.IsZero() || observedAt.After(now) {
		return invalid
	}
	archive, err := checkedFederationJWS(history, historicalKeysType)
	if err != nil || verifyWithJWKS(history, currentKeys) != nil {
		return invalid
	}
	var evidence struct {
		Issuer string            `json:"iss"`
		Issued int64             `json:"iat"`
		Keys   []json.RawMessage `json:"keys"`
	}
	if json.Unmarshal(archive.Payload(), &evidence) != nil || evidence.Issuer != issuer ||
		evidence.Issued <= now.Add(-time.Minute).Unix() || evidence.Issued > now.Add(5*time.Second).Unix() {
		return invalid
	}
	original, err := checkedFederationJWS(statement, "entity-statement+jwt")
	if err != nil {
		return invalid
	}
	var claims struct {
		Issuer  string `json:"iss"`
		Subject string `json:"sub"`
		Issued  int64  `json:"iat"`
		Expires int64  `json:"exp"`
	}
	if json.Unmarshal(original.Payload(), &claims) != nil || claims.Issuer != issuer || !validEntityURL(claims.Subject) ||
		claims.Issued <= 0 || claims.Issued > observedAt.Unix() || claims.Expires <= observedAt.Unix() {
		return invalid
	}
	kid := original.Signatures()[0].ProtectedHeaders().KeyID()
	var selected json.RawMessage
	for _, raw := range evidence.Keys {
		var key struct {
			ID        string `json:"kid"`
			Issued    int64  `json:"iat"`
			NotBefore int64  `json:"nbf"`
			Expires   int64  `json:"exp"`
			Revoked   *struct {
				At     int64  `json:"revoked_at"`
				Reason string `json:"reason"`
			} `json:"revoked"`
		}
		if json.Unmarshal(raw, &key) != nil {
			return invalid
		}
		if key.ID != kid {
			continue
		}
		if selected != nil || claims.Issued < max(key.Issued, key.NotBefore) || observedAt.Unix() >= key.Expires ||
			key.Revoked != nil && (key.Revoked.Reason != "superseded" || observedAt.Unix() >= key.Revoked.At) {
			return invalid
		}
		selected = raw
	}
	if selected == nil {
		return invalid
	}
	wrapped, err := json.Marshal(map[string][]json.RawMessage{"keys": {selected}})
	if err != nil {
		return invalid
	}
	keySet, err := parseJWKS(wrapped)
	if err != nil || keySet.Len() != 1 || verifyWithJWKS(statement, keySet) != nil {
		return invalid
	}
	return nil
}
