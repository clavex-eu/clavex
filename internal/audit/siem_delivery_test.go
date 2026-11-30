package audit

import (
	"context"
	"encoding/json"
	"sync/atomic"

	"github.com/google/uuid"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestElasticECSBulkAcknowledgement(t *testing.T) {
	for _, tc := range []struct {
		name, reply  string
		stream, fail bool
	}{
		{"index", `{"errors":false,"items":[{"index":{"status":201}}]}`, false, false},
		{"data stream", `{"errors":false,"items":[{"create":{"status":201}}]}`, true, false},
		{"bad item", `{"errors":true,"items":[{"index":{"status":400,"error":{"reason":"private payload"}}}]}`, false, true},
		{"missing item", `{"errors":false,"items":[]}`, false, true},
		{"invalid response", `not JSON`, false, true},
		{"trailing data", `{"errors":false,"items":[{"index":{"status":201}}]} {}`, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.URL.Path != "/_bulk" || r.Header.Get("Content-Type") != "application/x-ndjson" {
					t.Error("expected Elasticsearch Bulk NDJSON request")
				}
				decoder := json.NewDecoder(r.Body)
				var action map[string]struct {
					Index string `json:"_index"`
				}
				if err := decoder.Decode(&action); err != nil {
					t.Error(err)
				}
				operation := "index"
				if tc.stream {
					operation = "create"
				}
				if len(action) != 1 || action[operation].Index != "audit-fixture" {
					t.Error("invalid Bulk action")
				}
				var document map[string]json.RawMessage
				if err := decoder.Decode(&document); err != nil || len(document["event"]) == 0 || len(document["ecs"]) == 0 {
					t.Error("missing ECS document")
				}
				_, _ = io.WriteString(w, tc.reply)
			}))
			defer collector.Close()
			sink, err := NewElasticECSSink(map[string]interface{}{"url": collector.URL + "/", "index": "audit-fixture", "data_stream": tc.stream})
			if err != nil {
				t.Fatal(err)
			}
			err = sink.Send(t.Context(), &Event{ID: "audit-fixture", Time: time.Now(), Data: json.RawMessage(`{"action":"fixture","status":"success"}`)})
			if (err != nil) != tc.fail || err != nil && strings.Contains(err.Error(), "private payload") {
				t.Fatalf("unexpected delivery acknowledgement: %v", err)
			}
		})
	}
}

func TestSentinelLegacyConsoleKeyAlias(t *testing.T) {
	for _, field := range []string{"workspace_key", "shared_key"} {
		sink, err := NewSentinelSink(map[string]interface{}{
			"workspace_id": "fixture", field: "c3ludGhldGljLWZpeHR1cmU=",
		})
		if err != nil || sink.Type() != "sentinel" {
			t.Fatalf("could not load Sentinel configuration with %s: %v", field, err)
		}
	}
}

type fixtureNativeLoader struct {
	config    SinkConfig
	adoptions int
	enabled   bool
}

func (f *fixtureNativeLoader) CurrentSink(_ context.Context, _, _ uuid.UUID) (SinkConfig, bool, error) {
	return f.config, f.enabled, nil
}

func (f *fixtureNativeLoader) AuthorizeActiveNativeSink(_ context.Context, _, _ uuid.UUID, _ time.Time) (bool, error) {
	f.adoptions++
	f.config.NativeAuthorized = true
	return true, nil
}

func TestNativeSIEMRetryContinuesAfterPaidEntitlementEnds(t *testing.T) {
	var attempts atomic.Int32
	var entitled atomic.Bool
	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if attempts.Add(1) == 1 {
			entitled.Store(false)
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = io.WriteString(w, `{"errors":false,"items":[{"index":{"status":201}}]}`)
	}))
	defer collector.Close()
	config := SinkConfig{ID: uuid.New(), OrgID: uuid.New(), SinkType: "elastic_ecs",
		Config: map[string]interface{}{"url": collector.URL, "index": "owned-fixture"}}
	loader := &fixtureNativeLoader{config: config, enabled: true}
	d := NewDispatcher(nil, nil).WithNativeSIEM(loader, entitled.Load)
	event := &Event{ID: "owned-event", OrgID: config.OrgID.String(), Time: time.Now(), Data: json.RawMessage(`{"action":"fixture"}`)}
	d.deliverWithRetry(t.Context(), config, event)
	if attempts.Load() != 0 || loader.adoptions != 0 {
		t.Fatal("unentitled legacy sink delivered without authorization")
	}
	entitled.Store(true)
	d.deliverWithRetry(t.Context(), config, event)
	if attempts.Load() != 2 || loader.adoptions != 1 || entitled.Load() {
		t.Fatal("authorized retry did not continue after expiry")
	}
	d.deliverWithRetry(t.Context(), config, event)
	if attempts.Load() != 3 {
		t.Fatal("previously authorized sink did not deliver the queued event")
	}
	loader.enabled = false
	d.deliverWithRetry(t.Context(), config, event)
	if attempts.Load() != 3 {
		t.Fatal("explicitly disabled sink delivered an event")
	}
}
