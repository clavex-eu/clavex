package handler

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/anthropics/anthropic-sdk-go"
	"github.com/anthropics/anthropic-sdk-go/option"
	"github.com/clavex-eu/clavex/internal/config"
	"github.com/clavex-eu/clavex/internal/middleware"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/clavex-eu/clavex/internal/session"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/labstack/echo/v4"
	"github.com/redis/go-redis/v9"
)

func TestSEC08AuditSelection(t *testing.T) {
	id := uuid.New()
	for _, input := range []string{`{}`, `{"dataset":"other"}`, `{"dataset":"users","org_id":"other"}`, `{"dataset":"users","group_by":"unknown"}`, `{"dataset":"users","filters":{"unlisted":"v"}}`} {
		if _, err := compileAuditPlan([]byte(input), id); err == nil {
			t.Fatal("unsupported selection accepted")
		}
	}
	plan, err := compileAuditPlan([]byte(`{"dataset":"groups","filters":{"name":"fixture"}}`), id)
	if err != nil || len(plan.args) != 2 || plan.args[0] != id || plan.args[1] != "fixture" || strings.Contains(plan.statement, "fixture") {
		t.Fatal("filter binding")
	}
}

func TestSEC08Lab(t *testing.T) {
	if os.Getenv("SEC08_LAB") != "1" {
		t.Skip("requires dedicated two-tenant schema 225 fixture")
	}
	ctx := t.Context()
	db, err := pgxpool.New(ctx, os.Getenv("SEC08_DSN"))
	if err != nil {
		t.Fatal("lab pool")
	}
	defer db.Close()
	var ok bool
	if err = db.QueryRow(ctx, `SELECT current_database()='sec08b' AND current_user='sec08_runtime' AND NOT has_column_privilege('identity.users','is_active','UPDATE') AND NOT has_table_privilege('audit.audit_logs','DELETE')`).Scan(&ok); err != nil || !ok {
		t.Fatal("lab identity or grants", err)
	}
	r := redis.NewClient(&redis.Options{Addr: os.Getenv("SEC08_REDIS")})
	defer r.Close()
	id := uuid.MustParse("00000000-0000-4000-8000-000000000001")
	other := uuid.MustParse("00000000-0000-4000-8000-000000000002")
	t.Run("Profile", func(t *testing.T) {
		h := NewUserHandler(db, r, nil)
		update := func(org uuid.UUID, body string) error {
			req := httptest.NewRequest("PATCH", "/api/v1/me", strings.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			c := echo.New().NewContext(req, httptest.NewRecorder())
			claims := &middleware.Claims{OrgID: org.String()}
			claims.Subject = id.String()
			c.Set("claims", claims)
			return h.UpdateMe(c)
		}
		if err := update(id, `{"first_name":"Ada","last_name":"Lab"}`); err != nil {
			t.Fatal(err)
		}
		for _, body := range []string{`{"first_name":"Different","is_active":false,"mfa_required":false}`, `{"first_name":null}`, `{"custom":"x"}`, `{}`} {
			he, ok := update(id, body).(*echo.HTTPError)
			if !ok || he.Code != 400 || he.Message != profileFieldsMessage {
				t.Fatal("missing explicit profile error")
			}
		}
		portal := NewAccountHandler(new(config.Config), db, r, session.NewStore(r))
		for _, tc := range []struct {
			body   string
			status int
		}{{"first_name=Ada&last_name=Lab", 302}, {"first_name=Other&is_active=false", 400}} {
			request := httptest.NewRequest("POST", "/sec08-1/account/profile", strings.NewReader(tc.body))
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			w := httptest.NewRecorder()
			c := echo.New().NewContext(request, w)
			c.Set("account_session", &session.AccountSession{UserID: id.String(), OrgID: id.String(), OrgSlug: "sec08-1"})
			if err := portal.UpdateProfile(c); err != nil || w.Code != tc.status || (tc.status == 400 && !strings.Contains(w.Body.String(), profileFieldsMessage)) {
				t.Fatal("portal feedback", err, w.Code)
			}
		}
		if update(other, `{"first_name":"Different"}`) == nil || update(id, `{"is_active":false}`) == nil {
			t.Fatal("unexpected success")
		}
		var valid bool
		if err := db.QueryRow(ctx, `SELECT first_name='Ada' and last_name='Lab' and is_active and mfa_required FROM users WHERE id=$1`, id).Scan(&valid); err != nil || !valid {
			t.Fatal("persisted profile", err)
		}
	})
	t.Run("RevocationFeedback", func(t *testing.T) {
		// The profile-only fixture cannot change refresh authority.
		portal := NewAccountHandler(new(config.Config), db, r, session.NewStore(r))
		w := httptest.NewRecorder()
		c := echo.New().NewContext(httptest.NewRequest(http.MethodPost, "/sec08-1/account/sessions/revoke-all", nil), w)
		c.Set("account_session", &session.AccountSession{UserID: id.String(), OrgID: id.String(), OrgSlug: "sec08-1"})
		if err := portal.RevokeAllSessions(c); err != echo.ErrServiceUnavailable || w.Header().Get("Location") != "" {
			t.Fatal("revocation failure must not report success")
		}
	})
	t.Run("ReadModel", func(t *testing.T) {
		h := NewAIHandler(db)
		summary, err := h.fetchOrgContext(ctx, id)
		if err != nil || !strings.Contains(summary, "sec08-1@example.invalid") || strings.Contains(summary, "sec08-2@example.invalid") {
			t.Fatal("tenant context", err)
		}
		for _, org := range []uuid.UUID{id, other} {
			for name := range auditSources {
				plan, e := compileAuditPlan([]byte(fmt.Sprintf(`{"dataset":%q}`, name)), org)
				if e != nil {
					t.Fatal(e)
				}
				_, rows, e := h.executeAuditPlan(ctx, plan)
				if e != nil {
					t.Fatal(name, e)
				}
				if (name == "audit_logs" && len(rows) != 200) || (name == "users" && len(rows) != 1) {
					t.Fatalf("%s count %d", name, len(rows))
				}
				for _, row := range rows {
					if _, private := row["password_hash"]; private {
						t.Fatal("private projection")
					}
					if v, scoped := row["org_id"]; scoped && v != org.String() {
						t.Fatal("tenant mismatch")
					}
				}
			}
			plan, e := compileAuditPlan([]byte(`{"dataset":"audit_logs","group_by":"action"}`), org)
			if e != nil {
				t.Fatal(e)
			}
			_, rows, e := h.executeAuditPlan(ctx, plan)
			if e != nil || len(rows) != 1 || rows[0]["total"] != int64(205) {
				t.Fatal("tenant aggregate", e)
			}
		}
	})
	t.Run("Copilot", func(t *testing.T) {
		var calls atomic.Int32
		mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, err := io.ReadAll(r.Body)
			if err != nil || !strings.Contains(string(b), "sec08-1@example.invalid") || strings.Contains(string(b), "sec08-2@example.invalid") {
				t.Error("incorrect context")
			}
			w.Header().Set("Content-Type", "application/json")
			if calls.Add(1) == 1 {
				fmt.Fprint(w, `{"id":"fixture","type":"message","role":"assistant","content":[{"type":"tool_use","id":"read","name":"run_audit_query","input":{"dataset":"audit_logs","count":true}}],"stop_reason":"tool_use"}`)
			} else {
				if !strings.Contains(string(b), "205") {
					t.Error("missing scoped count")
				}
				fmt.Fprint(w, `{"id":"fixture","type":"message","role":"assistant","content":[{"type":"text","text":"fixture count"}],"stop_reason":"end_turn"}`)
			}
		}))
		defer mock.Close()
		client := anthropic.NewClient(option.WithBaseURL(mock.URL), option.WithAPIKey("fixture"), option.WithMaxRetries(0))
		res, e := NewAIHandler(db).RunAuditCopilot(ctx, id, "Count events", "", "", &client)
		if e != nil || calls.Load() != 2 || res.SQLAttempts != 1 || res.RowCount != 1 || res.Results[0]["total"] != int64(205) || res.Interpretation != "fixture count" {
			t.Fatal("copilot result", e)
		}
	})
	t.Run("CIEState", func(t *testing.T) {
		store := session.NewStore(r)
		k := uuid.NewString()
		v := newCIERandom(43)
		if err := store.SaveIDPState(ctx, k, &session.IDPState{CodeVerifier: v}); err != nil {
			t.Fatal(err)
		}
		saved, err := store.GetIDPState(ctx, k)
		if err != nil || saved == nil || saved.CodeVerifier != v {
			t.Fatal("state")
		}
		if again, err := store.GetIDPState(ctx, k); err != nil || again != nil {
			t.Fatal("consumption")
		}
	})
	t.Run("Quota", func(t *testing.T) {
		limiter := middleware.NewOrgRateLimiter(r, repository.NewLoginHistoryRepository(db))
		e := echo.New()
		g := e.Group("/:org_id", limiter.OrgGlobalRateLimit("org_id", nil))
		for _, method := range []string{"GET", "POST"} {
			g.Add(method, "/entry", func(c echo.Context) error { return c.NoContent(204) })
		}
		addr := fmt.Sprintf("[2001:db8::%x]:8080", uuid.New().ID()&65535)
		for i, tenant := range []uuid.UUID{id, id, id, other} {
			method := "GET"
			if i == 1 {
				method = "POST"
			}
			req := httptest.NewRequest(method, "/"+tenant.String()+"/entry", nil)
			req.RemoteAddr = addr
			w := httptest.NewRecorder()
			e.ServeHTTP(w, req)
			if w.Code != []int{204, 204, 429, 204}[i] {
				t.Fatalf("step %d status %d", i, w.Code)
			}
		}
	})
}

func TestSEC08AuditAdmission(t *testing.T) {
	id := uuid.New()
	for _, tc := range []struct {
		org        uuid.UUID
		permission string
		allowed    bool
	}{
		{id, "security:read", false}, {uuid.New(), "security:write", false}, {id, "security:write", true},
	} {
		e := echo.New()
		c := e.NewContext(httptest.NewRequest("POST", "/", nil), httptest.NewRecorder())
		c.SetParamNames("org_id")
		c.SetParamValues(id.String())
		c.Set("claims", middleware.APIKeyClaims(uuid.New(), &tc.org, []string{tc.permission}, "read-write"))
		called := false
		gate := middleware.RequireOrgAccess()(middleware.RequireResourcePermission("security")(func(echo.Context) error { called = true; return nil }))
		err := gate(c)
		if called != tc.allowed || (err == nil) != tc.allowed {
			t.Errorf("permission %s expected admission %v", tc.permission, tc.allowed)
		}
	}
}
