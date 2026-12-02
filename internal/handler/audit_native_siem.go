package handler

import (
	"maps"
	"net/http"
	"reflect"
	"slices"
	"time"

	"github.com/clavex-eu/clavex/internal/audit"
	"github.com/clavex-eu/clavex/internal/capability"
	"github.com/clavex-eu/clavex/internal/license"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/labstack/echo/v4"
)

func (h *AuditHandlerV2) WithNativeSIEM(snapshot func() license.State) *AuditHandlerV2 {
	h.nativeLicense = snapshot
	return h
}

func (h *AuditHandlerV2) nativeState() license.State {
	if h.nativeLicense == nil {
		return license.State{Tier: "community"}
	}
	return h.nativeLicense()
}

func commercialRequired(feature string) *echo.HTTPError {
	return echo.NewHTTPError(http.StatusPaymentRequired, map[string]string{
		"error": "business_entitlement_required", "capability": feature,
		"message": "This operation requires a valid Business or Enterprise license.",
	})
}

func (h *AuditHandlerV2) publicSink(s *repository.AuditSink) {
	if audit.NativeSIEM(s.SinkType) {
		state := h.nativeState()
		s.NativeEntitled = state.HasBusinessEntitlement()
		s.NativeEntitlementExpired = !state.LicenseExpiresAt.IsZero() && !time.Now().Before(state.LicenseExpiresAt)
		switch {
		case !s.IsActive:
			s.NativeDeliveryMode = "disabled"
		case s.NativeEntitled:
			s.NativeDeliveryMode = "licensed"
		case s.NativeAuthorizedAt != nil:
			s.NativeDeliveryMode = "continuity"
		default:
			s.NativeDeliveryMode = "authorization_required"
		}
	}
	auditRedactSinkConfig(s)
}

func nativeSinkCredentials(kind string) []string {
	switch kind {
	case "splunk_hec":
		return []string{"token"}
	case "sentinel":
		return []string{"workspace_key", "shared_key", "credential_ref"}
	case "elastic_ecs":
		return []string{"api_key", "username", "password"}
	default:
		return nil
	}
}

func narrowsAuditFilter(previous, next []string) bool {
	if next == nil || len(previous) == 0 {
		return true
	}
	if len(next) == 0 {
		return false
	}
	for _, name := range next {
		if !slices.Contains(previous, name) {
			return false
		}
	}
	return true
}

func nativeAdministrativeExpansion(s *repository.AuditSink, req createSinkReq, proposed map[string]interface{}) bool {
	if req.IsActive != nil && *req.IsActive && !s.IsActive ||
		!narrowsAuditFilter(s.FilterActions, req.FilterActions) ||
		!narrowsAuditFilter(s.FilterStatuses, req.FilterStatuses) {
		return true
	}
	credentials := nativeSinkCredentials(s.SinkType)
	for name, value := range proposed {
		if !slices.Contains(credentials, name) && !reflect.DeepEqual(value, s.Config[name]) {
			return true
		}
	}
	return false
}

func nativeConfigAfterPatch(s *repository.AuditSink, patch map[string]interface{}) map[string]interface{} {
	proposed := maps.Clone(s.Config)
	if proposed == nil {
		proposed = make(map[string]interface{})
	}
	auditMergeSinkConfig(proposed, patch)
	// Old Sentinel settings may still use the original console alias. An
	// alias-only rotation of a canonical configuration updates the active key.
	if s.SinkType == "sentinel" {
		if key, ok := patch["shared_key"].(string); ok && key != "***" {
			if patch["workspace_key"] == nil || patch["workspace_key"] == "***" {
				proposed["workspace_key"] = key
			}
		}
	}
	return proposed
}

func paidNativeSIEM(state license.State) bool {
	return capability.New(func() license.State { return state }).Evaluate(capability.NativeSIEMConfigure()).Permitted
}

// Ingestion credentials are provisioned in deployment custody, never inline.
func validateSentinelRequest(req createSinkReq) error {
	if req.SinkType == "sentinel" {
		if _, exists := req.Config["client_secret"]; exists {
			return echo.NewHTTPError(http.StatusBadRequest, "Sentinel requires a credential reference")
		}
	}
	return nil
}
