package mcpserver

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/clavex-eu/clavex/internal/handler"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/require"
)

// A local model stub supplies only structured selections. The handlers,
// SDK, transaction and result conversion paths are real.
func TestSEC081Analytics(t *testing.T) {
	if os.Getenv("SEC081_ANALYTICS") != "1" {
		t.Skip("requires isolated two-tenant analytics fixture")
	}
	db, err := pgxpool.New(t.Context(), os.Getenv("SEC08_DSN"))
	require.NoError(t, err)
	defer db.Close()
	var valid bool
	require.NoError(t, db.QueryRow(t.Context(), `SELECT current_database()='sec08b' AND current_user='sec08_runtime' AND count(*)=2 FROM identity.organizations WHERE ai_anthropic_key='fictional-local-test'`).Scan(&valid))
	require.True(t, valid)
	rest := handler.NewAIHandler(db)
	rpc := New(db)
	for _, tc := range []struct {
		name, plan string
		want       int
	}{
		{"events", `{"dataset":"audit_logs","group_by":"action","since":"2020-01-01T00:00:00Z"}`, 205},
		{"users", `{"dataset":"users","filters":{"is_active":"true"}}`, 1},
		{"groups", `{"dataset":"groups"}`, 1},
		{"members", `{"dataset":"group_members"}`, 1},
		{"roles", `{"dataset":"roles"}`, 1},
		{"bindings", `{"dataset":"user_roles"}`, 1},
		{"requests", `{"dataset":"pam_access_requests","filters":{"status":"pending"}}`, 1},
		{"sessions", `{"dataset":"pam_sessions"}`, 1},
		{"empty", `{"dataset":"groups","filters":{"name":"absent"}}`, 0},
		{"unsupported", `{"dataset":"unknown"}`, -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if calls.Add(1)%2 == 1 {
					fmt.Fprintf(w, `{"id":"fixture","type":"message","role":"assistant","content":[{"type":"tool_use","id":"read","name":"run_audit_query","input":%s}],"stop_reason":"tool_use"}`, tc.plan)
				} else {
					fmt.Fprint(w, `{"id":"fixture","type":"message","role":"assistant","content":[{"type":"text","text":"fixture"}],"stop_reason":"end_turn"}`)
				}
			}))
			defer mock.Close()
			t.Setenv("ANTHROPIC_BASE_URL", mock.URL)
			for tenant := 1; tenant <= 2; tenant++ {
				id := fmt.Sprintf("00000000-0000-4000-8000-%012d", tenant)
				invoke := func(fn echo.HandlerFunc, body string) (int, string) {
					req := httptest.NewRequest("POST", "/", strings.NewReader(body))
					req.Header.Set("Content-Type", "application/json")
					w := httptest.NewRecorder()
					e := echo.New()
					c := e.NewContext(req, w)
					c.SetParamNames("org_id")
					c.SetParamValues(id)
					if err := fn(c); err != nil {
						e.HTTPErrorHandler(err, c)
					}
					return w.Code, w.Body.String()
				}
				code, a := invoke(rest.AuditCopilot, `{"query":"fixture"}`)
				status, b := invoke(rpc.Handle, fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"clavex_audit_copilot","arguments":{"org_id":%q,"query":"fixture"}}}`, id))
				require.Equal(t, 200, status)
				if tc.want < 0 {
					require.Equal(t, 422, code)
					require.Contains(t, b, "error")
					require.NotContains(t, b, "results")
					continue
				}
				require.Equal(t, 200, code)
				var x handler.AuditCopilotResult
				var y struct {
					Result struct{ Content []struct{ Text string } }
				}
				require.NoError(t, json.Unmarshal([]byte(a), &x))
				require.NoError(t, json.Unmarshal([]byte(b), &y))
				require.Len(t, y.Result.Content, 2)
				var z handler.AuditCopilotResult
				require.NoError(t, json.Unmarshal([]byte(y.Result.Content[1].Text), &z))
				require.Equal(t, x.Results, z.Results)
				require.Equal(t, x.Columns, z.Columns)
				if tc.want == 0 {
					require.Empty(t, x.Results)
					continue
				}
				require.Len(t, x.Results, 1)
				if tc.name == "events" {
					require.Equal(t, float64(205), x.Results[0]["total"])
					require.Equal(t, fmt.Sprintf("sec08-%d", tenant), x.Results[0]["action"])
				} else {
					key := "org_id"
					if tc.name == "members" {
						key = "user_id"
					}
					require.Equal(t, id, x.Results[0][key])
				}
			}
			require.Equal(t, int32(8), calls.Load())
		})
	}
}
