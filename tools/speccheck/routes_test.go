package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRoutesResolveGroupsAliasesMultilineAndLexicalScopes(t *testing.T) {
	file := filepath.Join(t.TempDir(), "server.go")
	source := `package example
func routes() {
 e:=s.echo
 tenant:=e.Group("/:org_slug")
 tenant.POST(
 "/delegation/assertions", oidcH.DelegationAssertion)
 admin:=e.Group("/api/v1")
 org:=admin.Group("/organizations/:org_id")
 group_2:=org.Group("/delegation-bindings")
 alias:=group_2
 alias.GET("/:binding_id",h.Get)
 if enabled { alias:=e.Group("/shadow");alias.GET("/inside",h.Get) }
 alias.POST("/:binding_id/:action",h.Change)
 alias.HEAD("",h.List)
 tenant.GET("/vct/*",h.Get)
 tenant.GET("/vct",h.List)
 unrelated.POST("/not-a-known-route",h.Get)
}`
	if err := os.WriteFile(file, []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	routes, err := parseRoutes(file)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"/{org_slug}/delegation/assertions", "/api/v1/organizations/{org_id}/delegation-bindings/{binding_id}", "/shadow/inside", "/api/v1/organizations/{org_id}/delegation-bindings/{binding_id}/{action}", "/api/v1/organizations/{org_id}/delegation-bindings", "/{org_slug}/vct/{wildcard}", "/{org_slug}/vct"}
	if len(routes) != len(want) {
		t.Fatalf("routes: %#v", routes)
	}
	for i, path := range want {
		if routes[i].path != path {
			t.Fatalf("route %d: %s, want %s", i, routes[i].path, path)
		}
	}
}

func TestCoverageIgnoresOnlyParameterLabels(t *testing.T) {
	if coveragePath("/api/v1/organizations/{org_id}") != coveragePath("/api/v1/organizations/{id}") {
		t.Fatal("equivalent URL templates differ")
	}
	if coveragePath("/{org_slug}/delegation/intents") == coveragePath("/delegation/intents") {
		t.Fatal("group prefix lost")
	}
	if coveragePath("/bindings/{id}/{action}") == coveragePath("/bindings/{id}/approve") {
		t.Fatal("literal equated with wildcard")
	}
}

func TestCatchAllRetainsItsPathParameter(t *testing.T) {
	if got := normalise("/vct/*"); got != "/vct/{wildcard}" {
		t.Fatalf("catch-all lost: %s", got)
	}
	if coveragePath(normalise("/vct/*")) == coveragePath("/vct") {
		t.Fatal("catch-all equated with its root")
	}
}

func TestInventoryPreservesInheritedAndLocalMiddleware(t *testing.T) {
	file := filepath.Join(t.TempDir(), "server.go")
	source := `package example
 func routes() {
  admin := s.echo.Group("/api", RequireAdmin())
  org := admin.Group("/organizations/:id", RequireOrg())
  alias := org
  alias.POST("/keys", h.Create, RequireWrite())
  if enabled { alias := s.echo.Group("/other", RequireOther()); alias.GET("/keys", h.Read) }
  alias.GET("/keys", h.Read)
 }`
	if err := os.WriteFile(file, []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	routes, err := parseRoutes(file)
	if err != nil {
		t.Fatal(err)
	}
	if len(routes) != 3 {
		t.Fatalf("routes: %#v", routes)
	}
	want := [][]string{{"RequireAdmin()", "RequireOrg()", "RequireWrite()"}, {"RequireOther()"}, {"RequireAdmin()", "RequireOrg()"}}
	for i, r := range routes {
		if r.sourceLine <= 0 {
			t.Fatal("source location missing")
		}
		if len(r.middleware) != len(want[i]) {
			t.Fatalf("%d middleware %#v", i, r.middleware)
		}
		for n, m := range want[i] {
			if r.middleware[n] != m {
				t.Fatalf("%d middleware %#v", i, r.middleware)
			}
		}
	}
}
