package scim

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/require"
)

func TestInventoryLab(t *testing.T) {
	if os.Getenv("SCIM_INVENTORY_LAB") != "yes" {
		t.Skip("requires disposable PostgreSQL with restricted runtime")
	}
	ctx := context.Background()
	open := func(key string) *pgxpool.Pool {
		dsn := os.Getenv(key)
		require.NotEmpty(t, dsn)
		cfg, err := pgxpool.ParseConfig(dsn)
		require.NoError(t, err)
		cfg.ConnConfig.RuntimeParams["search_path"] = "identity,sessions,audit,public"
		p, err := pgxpool.NewWithConfig(ctx, cfg)
		require.NoError(t, err)
		t.Cleanup(p.Close)
		return p
	}
	setup, runtime := open("TEST_DATABASE_URL"), open("TEST_DATABASE_URL_RUNTIME")
	h := New(runtime)
	orgs := repository.NewOrgRepository(setup)
	_, err := setup.Exec(ctx, "insert into organizations(id,name,slug) values ('44444444-4444-4444-8444-444444444444','Inventory','lab2')")
	require.NoError(t, err)
	org, err := orgs.GetBySlug(ctx, "lab2")
	require.NoError(t, err)
	other, err := orgs.Create(ctx, "Other", "lab3", nil)
	require.NoError(t, err)
	defer setup.Exec(ctx, "DELETE FROM organizations WHERE id IN ($1,$2)", org.ID, other.ID)
	var id, foreign uuid.UUID
	for _, o := range []uuid.UUID{org.ID, other.ID} {
		for i := 0; i < 4; i++ {
			u, err := repository.NewUserRepository(setup).Create(ctx, o, uuid.NewString()+"@lab.invalid", nil, nil)
			require.NoError(t, err)
			if o == org.ID {
				id = u.ID
			} else {
				foreign = u.ID
			}
		}
	}
	_, err = setup.Exec(ctx, "insert into groups(org_id,name) values($1,'team'),($1,'other'),($1,'empty')", org.ID)
	require.NoError(t, err)
	_, err = setup.Exec(ctx, "insert into group_members(group_id,user_id) select g.id,u.id from groups g join users u on u.org_id=g.org_id where g.org_id=$1 and g.name='team'", org.ID)
	require.NoError(t, err)
	token, raw, err := h.tokens.IssueInventory(ctx, org.ID, "observer")
	require.NoError(t, err)
	ok, err := h.tokens.Validate(ctx, org.ID, hashToken(raw))
	require.NoError(t, err)
	require.False(t, ok)
	e := echo.New()
	g := e.Group("/:org_slug/scim/v2", h.ResolveOrg(), h.RequireSCIMToken())
	g.GET("/Users", h.ListUsers)
	g.GET("/Groups", h.ListGroups)
	g.GET("/Users/:id", h.GetUser)
	g.GET("/Groups/:id", h.GetGroup)
	for _, p := range []string{"/Users", "/Groups", "/Users/:id", "/Groups/:id", "/Bulk"} {
		g.Match([]string{"POST", "PATCH", "PUT", "DELETE"}, p, func(c echo.Context) error { return c.NoContent(204) })
	}
	get := func(method, path, secret string, want int) map[string]any {
		req := httptest.NewRequest(method, path, nil)
		req.Header.Set("Authorization", "Bearer "+secret)
		w := httptest.NewRecorder()
		e.ServeHTTP(w, req)
		require.Equal(t, want, w.Code, method+" "+path)
		result := map[string]any{}
		if want == 200 {
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &result))
		}
		return result
	}
	base := "/lab2/scim/v2/"
	get("GET", "/lab3/scim/v2/Users", raw, 401)
	get("GET", base+"Users/"+foreign.String(), raw, 404)
	get("GET", base+"Users/"+id.String(), raw, 200)
	for _, p := range []string{"Users?attributes=emails", "Groups?filter=wrong", "Users?count=201", "Users?count=1&count=2"} {
		get("GET", base+p, raw, 400)
	}
	page := get("GET", base+"Users?attributes=id&startIndex=2&count=2", raw, 200)
	require.Equal(t, float64(4), page["totalResults"])
	require.Len(t, page["Resources"], 2)
	require.Len(t, page["Resources"].([]any)[0], 2)
	team := get("GET", base+"Groups?filter=displayName%20eq%20%22team%22", raw, 200)
	require.Len(t, team["Resources"], 1)
	require.Len(t, team["Resources"].([]any)[0].(map[string]any)["members"], 4)
	for _, m := range []string{"POST", "PUT", "PATCH", "DELETE"} {
		for _, p := range []string{"Users", "Groups", "Users/" + id.String(), "Groups/" + id.String(), "Bulk"} {
			get(m, base+p, raw, 403)
		}
	}
	var n int
	require.NoError(t, setup.QueryRow(ctx, "select count(*) from audit.audit_logs where org_id=$1 and resource_id=$2 and action='scim.inventory'", org.ID, token.ID.String()).Scan(&n))
	require.Equal(t, 28, n) // 23 previously audited operations plus four invalid requests and one missing item
	legacy, err := generateToken()
	require.NoError(t, err)
	_, err = h.tokens.Create(ctx, org.ID, hashToken(legacy), "legacy")
	require.NoError(t, err)
	get("GET", base+"Users", legacy, 200)
	get("POST", base+"Users", legacy, 204)
	labObserver(t, e, raw)
	require.NoError(t, h.tokens.Delete(ctx, org.ID, token.ID))
	get("GET", base+"Users", raw, 401)
}
func labObserver(t *testing.T, e http.Handler, raw string) {
	bin := os.Getenv("MIG01_LAB_BINARY")
	if bin == "" {
		t.Log("MIG01 observer not requested")
		return
	}
	ln, err := net.Listen("tcp", "127.0.0.1:19082")
	require.NoError(t, err)
	srv := http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || (r.URL.Path != "/lab2/scim/v2/Users" && r.URL.Path != "/lab2/scim/v2/Groups") {
			w.WriteHeader(403)
			return
		}
		r.Header.Set("Authorization", "Bearer "+raw)
		e.ServeHTTP(w, r)
	})}
	go srv.Serve(ln)
	defer srv.Close()
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0700))
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "sign.seed"), priv.Seed(), 0600))
	cmd := exec.Command(bin, "inventory-lab", "observer")
	cmd.Env = []string{"MIG01_LAB_DIR=" + dir}
	b, err := cmd.Output()
	require.NoError(t, err)
	var report struct {
		View      json.RawMessage
		Signature []byte
	}
	require.NoError(t, json.Unmarshal(b, &report))
	require.True(t, ed25519.Verify(pub, report.View, report.Signature))
	var view struct {
		Domain, Revision     string
		Rows, Links          []json.RawMessage
		IncompleteMembership bool
	}
	require.NoError(t, json.Unmarshal(report.View, &view))
	require.Equal(t, "lab2/v2", view.Revision)
	require.Equal(t, "clavex/44444444-4444-4444-8444-444444444444", view.Domain)
	require.Len(t, view.Rows, 7)
	require.Len(t, view.Links, 4)
	require.False(t, view.IncompleteMembership)
	t.Log("MIG01 lab2/v2 signature, 7 rows, 4 direct links PASS")
}
