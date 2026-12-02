package handler

import (
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/stretchr/testify/require"
	"testing"
)

func TestSentinelContinuityCredentialReferenceRotation(t *testing.T) {
	sink := &repository.AuditSink{SinkType: "sentinel", IsActive: true, Config: map[string]interface{}{
		"delivery": "logs_ingestion", "credential_ref": "previous",
		"ingestion_endpoint": "https://reviewed.northeurope.ingest.monitor.azure.com",
		"dcr_immutable_id":   "dcr-0123456789abcdef0123456789abcdef", "stream": "Custom-ClavexAudit",
	}}
	for _, tt := range []struct {
		name   string
		patch  map[string]interface{}
		expand bool
	}{
		{"credential rotation", map[string]interface{}{"credential_ref": "replacement"}, false},
		{"endpoint change", map[string]interface{}{"credential_ref": "replacement", "ingestion_endpoint": "https://other.northeurope.ingest.monitor.azure.com"}, true},
		{"stream expansion", map[string]interface{}{"stream": "Custom-OtherAudit"}, true},
		{"rule change", map[string]interface{}{"dcr_immutable_id": "dcr-abcdef0123456789abcdef0123456789"}, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			req := createSinkReq{Config: tt.patch}
			proposed := nativeConfigAfterPatch(sink, tt.patch)
			require.Equal(t, tt.expand, nativeAdministrativeExpansion(sink, req, proposed))
		})
	}
	require.Error(t, validateSentinelRequest(createSinkReq{SinkType: "sentinel", Config: map[string]interface{}{"client_secret": "never-accepted-inline"}}))
}
