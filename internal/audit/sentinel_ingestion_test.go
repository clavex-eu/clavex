package audit

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

type sentinelTestTransport func(*http.Request) (*http.Response, error)

func (f sentinelTestTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestSentinelLogsIngestion(t *testing.T) {
	root := t.TempDir()
	t.Setenv("CLAVEX_SENTINEL_CREDENTIAL_DIRECTORY", root)
	orgID := uuid.New()
	destination := sentinelDestination{
		Endpoint: "https://reviewed.northeurope.ingest.monitor.azure.com",
		Rule:     "dcr-0123456789abcdef0123456789abcdef",
		Stream:   "Custom-ClavexAudit",
	}
	credential := sentinelCredential{
		sentinelDestination: destination,
		OrgID:               orgID, TenantID: uuid.New(), ClientID: uuid.New(), ClientSecret: "owned-fixture",
	}
	data, err := json.Marshal(credential)
	require.NoError(t, err)
	dir := filepath.Join(root, orgID.String())
	require.NoError(t, os.Mkdir(dir, 0700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "writer.json"), data, 0600))

	cfg := SinkConfig{OrgID: orgID, SinkType: "sentinel", Config: map[string]interface{}{
		"delivery": "logs_ingestion", "credential_ref": "writer",
		"ingestion_endpoint": destination.Endpoint, "dcr_immutable_id": destination.Rule,
		"stream":       destination.Stream,
		"workspace_id": "previous-config-is-retained",
	}}
	sink, err := BuildSink(cfg)
	require.NoError(t, err)
	require.Equal(t, "sentinel", sink.Type())
	ingestion := sink.(*sentinelIngestionSink)
	requests := 0
	ingestion.client = &http.Client{Transport: sentinelTestTransport(func(req *http.Request) (*http.Response, error) {
		requests++
		require.Equal(t, http.MethodPost, req.Method)
		if requests == 1 {
			require.Equal(t, "https://login.microsoftonline.com/"+credential.TenantID.String()+"/oauth2/v2.0/token", req.URL.String())
			require.NoError(t, req.ParseForm())
			require.Equal(t, "https://monitor.azure.com/.default", req.PostForm.Get("scope"))
			require.Equal(t, "client_credentials", req.PostForm.Get("grant_type"))
			require.Equal(t, credential.ClientSecret, req.PostForm.Get("client_secret"))
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"access_token":"fixture-token","token_type":"Bearer"}`))}, nil
		}
		require.Equal(t, destination.Endpoint+"/dataCollectionRules/"+destination.Rule+"/streams/"+destination.Stream+"?api-version=2023-01-01", req.URL.String())
		require.Equal(t, "Bearer fixture-token", req.Header.Get("Authorization"))
		var records []map[string]string
		require.NoError(t, json.NewDecoder(req.Body).Decode(&records))
		require.Len(t, records, 1)
		require.Equal(t, orgID.String(), records[0]["OrgId"])
		require.Equal(t, "evt-fixture", records[0]["EventId"])
		require.NotContains(t, records[0], "client_secret")
		return &http.Response{StatusCode: http.StatusNoContent, Body: io.NopCloser(strings.NewReader(""))}, nil
	})}
	err = ingestion.Send(t.Context(), &Event{ID: "evt-fixture", OrgID: orgID.String(), Time: time.Now()})
	require.NoError(t, err)
	require.Equal(t, 2, requests)

	cfg.Config["stream"] = "Custom-Other"
	_, err = BuildSink(cfg)
	require.ErrorContains(t, err, "not authorized")
	cfg.Config["stream"] = destination.Stream
	cfg.OrgID = uuid.New()
	_, err = BuildSink(cfg)
	require.ErrorContains(t, err, "credential unavailable")
}

func TestSentinelIngestionFailedTokenResponseDoesNotSendEvent(t *testing.T) {
	credential := sentinelCredential{TenantID: uuid.New()}
	sink := &sentinelIngestionSink{credential: credential}
	calls := 0
	sink.client = &http.Client{Transport: sentinelTestTransport(func(*http.Request) (*http.Response, error) {
		calls++
		return &http.Response{
			StatusCode: http.StatusTooManyRequests,
			Body:       io.NopCloser(strings.NewReader("private provider response")),
		}, nil
	})}
	err := sink.Send(context.Background(), &Event{})
	require.EqualError(t, err, "sentinel ingestion: token response 429")
	require.Equal(t, 1, calls)
}
