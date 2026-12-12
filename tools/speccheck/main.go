// speccheck validates that every route registered in server.go has a
// corresponding path entry in private/openapi/openapi.json.
//
// Usage:
//
//	go run ./tools/speccheck
//	go run ./tools/speccheck -spec private/openapi/openapi.json -server internal/server/server.go
//	go run ./tools/speccheck -update    # scaffold missing stubs into the spec
//	go run ./tools/speccheck -enrich    # fill placeholder (TODO) summaries/tags in-place
//
// Summaries and tags are derived from the Echo handler reference on each
// route line (e.g. `smtpH.Get` → tag "SMTP", summary "Get"), so both the
// scaffold (-update) and the enrich pass produce human-meaningful docs
// instead of "TODO" placeholders.
//
// Exit codes:
//
//	0 — all routes are documented (or stubs were written successfully)
//	1 — one or more routes are missing from the spec (prints diff)
//	2 — usage / IO error
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"github.com/clavex-eu/clavex/internal/distribution"
	"go/ast"
	"go/build"
	"go/format"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// paramRE normalises Echo :param placeholders to OpenAPI {param} style.
var paramRE = regexp.MustCompile(`:([a-zA-Z_][a-zA-Z0-9_]*)`)

// wildcardRE preserves Echo catch-all suffixes as explicit template parameters.
var wildcardRE = regexp.MustCompile(`/\*$`)

func main() {
	defaultSpec := "private/openapi/openapi.json"
	if distribution.Public {
		defaultSpec = "docs/openapi.json"
	}
	specPath := flag.String("spec", defaultSpec, "path to OpenAPI spec JSON")
	serverPath := flag.String("server", "internal/server/server.go", "path to server.go")
	update := flag.Bool("update", false, "scaffold stubs for missing routes into the spec (idempotent)")
	enrich := flag.Bool("enrich", false, "replace placeholder (TODO) summaries/tags with derived values in-place")
	inventory := flag.String("inventory", "", "write a read-only JSON inventory of mounted routes to this file (no specification changes)")
	flag.Parse()

	// ── Parse routes from server.go ──────────────────────────────────────────
	routes, err := parseRoutes(*serverPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "speccheck: read %s: %v\n", *serverPath, err)
		os.Exit(2)
	}
	if *inventory != "" {
		rows := make([]map[string]interface{}, 0, len(routes))
		for _, r := range routes {
			rows = append(rows, map[string]interface{}{"method": r.method, "path": r.path, "handler": r.handler, "source_file": r.sourceFile, "source_line": r.sourceLine, "middleware": r.middleware})
		}
		raw, err := json.MarshalIndent(rows, "", "  ")
		if err == nil {
			err = os.WriteFile(*inventory, append(raw, '\n'), 0600)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		fmt.Printf("speccheck: inventoried %d mounted route keys; specification unchanged\n", len(routes))
		return
	}
	byKey := map[string]route{}
	for _, r := range routes {
		byKey[r.method+" "+r.path] = r
	}

	// ── Load OpenAPI spec ─────────────────────────────────────────────────────
	spec, err := loadSpec(*specPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "speccheck: read %s: %v\n", *specPath, err)
		os.Exit(2)
	}

	if spec["paths"] == nil {
		spec["paths"] = map[string]interface{}{}
	}
	specPaths := spec["paths"].(map[string]interface{})

	// ── Enrich: rewrite placeholder summaries/tags in-place ────────────────────
	if *enrich {
		enriched := enrichSpec(specPaths, byKey, componentParamNames(spec))
		if err := writeSpec(*specPath, spec); err != nil {
			fmt.Fprintf(os.Stderr, "speccheck: %v\n", err)
			os.Exit(2)
		}
		fmt.Printf("speccheck: enriched %d placeholder operation(s) in %s.\n", enriched, *specPath)
		return
	}

	// ── Diff ──────────────────────────────────────────────────────────────────
	type routeKey struct{ method, path string }
	inSpec := map[routeKey]bool{}
	for path, v := range specPaths {
		if methods, ok := v.(map[string]interface{}); ok {
			for method := range methods {
				inSpec[routeKey{strings.ToUpper(method), coveragePath(path)}] = true
			}
		}
	}

	type missingRoute struct{ method, path string }
	var missing []missingRoute
	for _, r := range routes {
		if !inSpec[routeKey{r.method, coveragePath(r.path)}] {
			missing = append(missing, missingRoute{r.method, r.path})
		}
	}
	sort.Slice(missing, func(i, j int) bool {
		if missing[i].path != missing[j].path {
			return missing[i].path < missing[j].path
		}
		return missing[i].method < missing[j].method
	})

	if len(missing) == 0 {
		fmt.Printf("speccheck: OK — %d routes, all documented in %s\n", len(routes), *specPath)
		return
	}

	if !*update {
		fmt.Fprintf(os.Stderr, "speccheck: %d route(s) not documented in %s:\n", len(missing), *specPath)
		for _, m := range missing {
			fmt.Fprintf(os.Stderr, "  %-7s %s\n", m.method, m.path)
		}
		fmt.Fprintln(os.Stderr, "\nAdd these paths to private/openapi/openapi.json or run 'make openapi-update' to scaffold stubs.")
		os.Exit(1)
	}

	// ── Scaffold stubs ────────────────────────────────────────────────────────
	added := 0
	for _, m := range missing {
		pathItem, ok := specPaths[m.path].(map[string]interface{})
		if !ok {
			pathItem = map[string]interface{}{}
			specPaths[m.path] = pathItem
		}
		method := strings.ToLower(m.method)
		if _, exists := pathItem[method]; !exists {
			r := byKey[m.method+" "+m.path]
			pathItem[method] = map[string]interface{}{
				"summary": deriveSummary(r),
				"tags":    []string{deriveTag(r)},
				"responses": map[string]interface{}{
					"200": map[string]interface{}{"description": "OK"},
				},
			}
			added++
		}
	}

	if err := writeSpec(*specPath, spec); err != nil {
		fmt.Fprintf(os.Stderr, "speccheck: %v\n", err)
		os.Exit(2)
	}
	fmt.Printf("speccheck: scaffolded %d stub(s) into %s — review summaries and add request/response schemas.\n", added, *specPath)
}

// enrichSpec replaces placeholder ("TODO") summaries and tags with values
// derived from the matching route's handler. Operations that already carry a
// real summary are left untouched. Returns the number of operations changed.
// componentParamNames maps a #/components/parameters/<Key> reference to the
// path-parameter name it declares (e.g. "OrgID" → "org_id"), so the path-param
// injector treats $ref params as already declared.
func componentParamNames(spec map[string]interface{}) map[string]string {
	out := map[string]string{}
	comps, ok := spec["components"].(map[string]interface{})
	if !ok {
		return out
	}
	params, ok := comps["parameters"].(map[string]interface{})
	if !ok {
		return out
	}
	for key, v := range params {
		pm, ok := v.(map[string]interface{})
		if !ok {
			continue
		}
		if in, _ := pm["in"].(string); in != "path" {
			continue
		}
		if name, _ := pm["name"].(string); name != "" {
			out[key] = name
		}
	}
	return out
}

func enrichSpec(specPaths map[string]interface{}, byKey map[string]route, paramRefs map[string]string) int {
	changed := 0
	for path, v := range specPaths {
		methods, ok := v.(map[string]interface{})
		if !ok {
			continue
		}
		for method, opv := range methods {
			op, ok := opv.(map[string]interface{})
			if !ok {
				continue
			}
			r, hasRoute := byKey[strings.ToUpper(method)+" "+path]
			if !hasRoute {
				// Stale spec entry with no matching route — derive from path only.
				r = route{method: strings.ToUpper(method), path: path}
			}
			touched := false
			if isPlaceholderSummary(op["summary"]) {
				op["summary"] = deriveSummary(r)
				touched = true
			}
			if isPlaceholderTags(op["tags"]) {
				op["tags"] = []string{deriveTag(r)}
				touched = true
			}
			// Every {param} in the path template must be declared as a path
			// parameter or the spec is invalid (OpenAPI 3.1). The scaffolder
			// never added these; inject any that are missing.
			if injectPathParams(op, path, paramRefs) {
				touched = true
			}
			if touched {
				changed++
			}
		}
	}
	return changed
}

// pathParamRE extracts {name} tokens from an OpenAPI path template.
var pathParamRE = regexp.MustCompile(`\{([^}]+)\}`)

// injectPathParams ensures every {param} in path is declared as a path
// parameter on op. Returns true if any were added. Idempotent.
func injectPathParams(op map[string]interface{}, path string, paramRefs map[string]string) bool {
	matches := pathParamRE.FindAllStringSubmatch(path, -1)
	if len(matches) == 0 {
		return false
	}
	var params []interface{}
	if existing, ok := op["parameters"].([]interface{}); ok {
		params = existing
	}
	declared := map[string]bool{}
	for _, p := range params {
		pm, ok := p.(map[string]interface{})
		if !ok {
			continue
		}
		// Inline path param.
		if in, _ := pm["in"].(string); in == "path" {
			if name, _ := pm["name"].(string); name != "" {
				declared[name] = true
			}
		}
		// $ref to a reusable component parameter (resolve to its name).
		if ref, _ := pm["$ref"].(string); ref != "" {
			key := ref[strings.LastIndex(ref, "/")+1:]
			if name, ok := paramRefs[key]; ok {
				declared[name] = true
			}
		}
	}
	added := false
	for _, m := range matches {
		name := m[1]
		if declared[name] {
			continue
		}
		params = append(params, map[string]interface{}{
			"in":       "path",
			"name":     name,
			"required": true,
			"schema":   map[string]interface{}{"type": "string"},
		})
		declared[name] = true
		added = true
	}
	if added {
		op["parameters"] = params
	}
	return added
}

func isPlaceholderSummary(v interface{}) bool {
	s, ok := v.(string)
	return !ok || s == "" || s == "TODO"
}

func isPlaceholderTags(v interface{}) bool {
	switch t := v.(type) {
	case nil:
		return true
	case []interface{}:
		if len(t) == 0 {
			return true
		}
		if len(t) == 1 {
			s, _ := t[0].(string)
			return s == "TODO" || s == ""
		}
	}
	return false
}

type route struct {
	method     string
	path       string
	handler    string // Echo handler reference, e.g. "smtpH.Get" (may be empty)
	sourceLine int
	sourceFile string
	middleware []string
}

// parseRoutes resolves Echo group prefixes from the Go syntax tree. Nested
// scopes get independent bindings; route receivers are never guessed by spelling.
func parseRoutes(serverPath string) ([]route, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, serverPath, nil, 0)
	if err != nil {
		return nil, err
	}
	// Resolve the explicit compile-time registration seam; verify the result
	// independently against the actual mounted router in the contract tests.
	hooks := map[string]*ast.FuncDecl{}
	files, err := filepath.Glob(filepath.Join(filepath.Dir(serverPath), "*_registration_*.go"))
	if err != nil {
		return nil, err
	}
	ctx := build.Default
	if distribution.Public {
		ctx.BuildTags = append(ctx.BuildTags, "clavex_public_pilot")
	}
	for _, name := range files {
		matches, err := ctx.MatchFile(filepath.Dir(name), filepath.Base(name))
		if err != nil {
			return nil, err
		}
		if !matches {
			continue
		}
		extra, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			return nil, err
		}
		for _, decl := range extra.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv == nil {
				hooks[fn.Name.Name] = fn
			}
		}
	}
	activeHooks := map[string]bool{}
	seen := map[string]bool{}
	routes := []route{}
	literal := func(expr ast.Expr) (string, bool) {
		value, ok := expr.(*ast.BasicLit)
		if !ok || value.Kind != token.STRING {
			return "", false
		}
		text, err := strconv.Unquote(value.Value)
		return text, err == nil
	}
	exprText := func(expr ast.Expr) string { var b bytes.Buffer; _ = format.Node(&b, fset, expr); return b.String() }
	var visit func(ast.Node, map[string]string, map[string][]string)
	visit = func(root ast.Node, groups map[string]string, groupMiddleware map[string][]string) {
		prefix := func(expr ast.Expr) (string, bool) {
			if name, ok := expr.(*ast.Ident); ok {
				p, found := groups[name.Name]
				return p, found
			}
			if sel, ok := expr.(*ast.SelectorExpr); ok && sel.Sel.Name == "echo" {
				if owner, ok := sel.X.(*ast.Ident); ok && owner.Name == "s" {
					return "", true
				}
			}
			return "", false
		}
		ast.Inspect(root, func(node ast.Node) bool {
			if block, ok := node.(*ast.BlockStmt); ok && node != root {
				child := map[string]string{}
				for k, v := range groups {
					child[k] = v
				}
				childMiddleware := map[string][]string{}
				for k, v := range groupMiddleware {
					childMiddleware[k] = append([]string(nil), v...)
				}
				visit(block, child, childMiddleware)
				return false
			}
			if assign, ok := node.(*ast.AssignStmt); ok && len(assign.Lhs) == 1 && len(assign.Rhs) == 1 {
				name, named := assign.Lhs[0].(*ast.Ident)
				if named {
					if call, ok := assign.Rhs[0].(*ast.CallExpr); ok {
						if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Group" && len(call.Args) > 0 {
							if parent, ok := prefix(sel.X); ok {
								if path, ok := literal(call.Args[0]); ok {
									groups[name.Name] = parent + path
									inherited := []string{}
									if recv, ok := sel.X.(*ast.Ident); ok {
										inherited = append(inherited, groupMiddleware[recv.Name]...)
									}
									for _, arg := range call.Args[1:] {
										inherited = append(inherited, exprText(arg))
									}
									groupMiddleware[name.Name] = inherited
								}
							}
						}
					} else if parent, ok := prefix(assign.Rhs[0]); ok {
						groups[name.Name] = parent
						if alias, ok := assign.Rhs[0].(*ast.Ident); ok {
							groupMiddleware[name.Name] = append([]string(nil), groupMiddleware[alias.Name]...)
						}
					}
				}
			}
			call, ok := node.(*ast.CallExpr)
			if !ok || len(call.Args) == 0 {
				return true
			}
			if name, ok := call.Fun.(*ast.Ident); ok {
				if fn := hooks[name.Name]; fn != nil && !activeHooks[name.Name] {
					child := map[string]string{}
					childMiddleware := map[string][]string{}
					i := 0
					for _, field := range fn.Type.Params.List {
						for _, param := range field.Names {
							if i < len(call.Args) {
								if base, ok := prefix(call.Args[i]); ok {
									child[param.Name] = base
									if arg, ok := call.Args[i].(*ast.Ident); ok {
										childMiddleware[param.Name] = append([]string{}, groupMiddleware[arg.Name]...)
									}
								}
							}
							i++
						}
					}
					activeHooks[name.Name] = true
					visit(fn.Body, child, childMiddleware)
					delete(activeHooks, name.Name)
					return false
				}
			}
			method, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			switch method.Sel.Name {
			case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE":
			default:
				return true
			}
			base, ok := prefix(method.X)
			if !ok {
				return true
			}
			path, ok := literal(call.Args[0])
			if !ok {
				return true
			}
			full := normalise(base + path)
			key := method.Sel.Name + " " + full
			handler := ""
			if len(call.Args) > 1 {
				if h, ok := call.Args[1].(*ast.SelectorExpr); ok {
					if recv, ok := h.X.(*ast.Ident); ok {
						handler = recv.Name + "." + h.Sel.Name
					}
				}
			}
			if !seen[key] {
				seen[key] = true
				middleware := []string{}
				if recv, ok := method.X.(*ast.Ident); ok {
					middleware = append(middleware, groupMiddleware[recv.Name]...)
				}
				for _, arg := range call.Args[2:] {
					middleware = append(middleware, exprText(arg))
				}
				if handler == "" && len(call.Args) > 1 {
					handler = exprText(call.Args[1])
				}
				routes = append(routes, route{method: method.Sel.Name, path: full, handler: handler, sourceLine: fset.Position(call.Pos()).Line, sourceFile: fset.Position(call.Pos()).Filename, middleware: middleware})
			}
			return true
		})
	}
	for _, decl := range file.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok && fn.Body != nil {
			visit(fn.Body, map[string]string{"e": ""}, map[string][]string{})
		}
	}
	return routes, nil
}

// normalise converts Echo path syntax to OpenAPI path syntax.
func normalise(p string) string {
	p = paramRE.ReplaceAllString(p, "{$1}")
	p = wildcardRE.ReplaceAllString(p, "/{wildcard}")
	return p
}

func loadSpec(specPath string) (map[string]interface{}, error) {
	data, err := os.ReadFile(specPath)
	if err != nil {
		return nil, err
	}
	var spec map[string]interface{}
	if err := json.Unmarshal(data, &spec); err != nil {
		return nil, err
	}
	return spec, nil
}

func writeSpec(specPath string, spec map[string]interface{}) error {
	out, err := json.MarshalIndent(spec, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal: %w", err)
	}
	out = append(out, '\n')
	if err := os.WriteFile(specPath, out, 0644); err != nil {
		return fmt.Errorf("write %s: %w", specPath, err)
	}
	return nil
}

// ── Summary / tag derivation ───────────────────────────────────────────────────

// acronyms maps lowercase tokens to their canonical display form so derived
// text reads "Rotate PQC signing key" rather than "Rotate p q c signing key".
var acronyms = map[string]string{
	"oidc": "OIDC", "oid4vci": "OID4VCI", "oid4vp": "OID4VP", "ssf": "SSF",
	"spid": "SPID", "jwks": "JWKS", "smtp": "SMTP", "sms": "SMS", "saml": "SAML",
	"scim": "SCIM", "ldap": "LDAP", "pqc": "PQC", "mfa": "MFA", "otp": "OTP",
	"fga": "FGA", "gdpr": "GDPR", "ueba": "UEBA", "caep": "CAEP", "eidas": "eIDAS",
	"cie": "CIE", "digid": "DigiD", "bundid": "BundID", "idp": "IdP", "api": "API",
	"mdoc": "mdoc", "vci": "VCI", "vp": "VP", "ciba": "CIBA", "sso": "SSO",
	"acs": "ACS", "dcr": "DCR", "par": "PAR", "mds": "MDS", "mds3": "MDS3",
	"id": "ID", "url": "URL", "ip": "IP", "ca": "CA", "ssh": "SSH", "pam": "PAM",
	"wsfed": "WS-Fed", "dsar": "DSAR", "nis2": "NIS2", "fapi": "FAPI", "jwt": "JWT",
	"qr": "QR", "kek": "KEK", "rp": "RP", "sp": "SP", "ai": "AI",
}

// recvTagOverrides gives nicer tag names for handler receivers whose stripped
// form would otherwise be terse (e.g. "fed" → "Federation").
var recvTagOverrides = map[string]string{
	"fed": "Federation", "fedTA": "Federation Trust Anchor",
	"orgs": "Organizations", "org": "Organizations",
	"users": "Users", "auth": "Authentication", "acct": "Account",
	"clientBranding": "Branding", "caepReceiver": "CAEP",
}

// deriveSummary builds a human-readable summary from the route handler's method
// name (e.g. "smtpH.Get" → "Get", "oidcH.RotatePQCSigningKey" → "Rotate PQC
// signing key"). Falls back to "METHOD path" when no handler name is available.
func deriveSummary(r route) string {
	method := handlerMethod(r.handler)
	if method == "" {
		return fmt.Sprintf("%s %s", r.method, r.path)
	}
	words := splitCamel(method)
	if len(words) == 0 {
		return fmt.Sprintf("%s %s", r.method, r.path)
	}
	parts := make([]string, len(words))
	for i, w := range words {
		if disp, ok := acronyms[strings.ToLower(w)]; ok {
			parts[i] = disp
			continue
		}
		if i == 0 {
			parts[i] = strings.ToUpper(w[:1]) + strings.ToLower(w[1:])
		} else {
			parts[i] = strings.ToLower(w)
		}
	}
	return strings.Join(parts, " ")
}

// deriveTag groups the operation. Prefers the handler receiver (e.g. "smtpH" →
// "SMTP"); falls back to the first meaningful path segment.
func deriveTag(r route) string {
	if recv := handlerReceiver(r.handler); recv != "" {
		if t := tagFromReceiver(recv); t != "" {
			return t
		}
	}
	return tagFromPath(r.path)
}

func handlerMethod(h string) string {
	if h == "" {
		return ""
	}
	if i := strings.LastIndex(h, "."); i >= 0 {
		return h[i+1:]
	}
	return h
}

func handlerReceiver(h string) string {
	if i := strings.LastIndex(h, "."); i >= 0 {
		return h[:i]
	}
	return ""
}

// tagFromReceiver strips a "H"/"Handler" suffix and prettifies. Returns "" for
// package-qualified non-handler references (echo, handler, http) so the caller
// falls back to the path.
func tagFromReceiver(recv string) string {
	// Package-qualified non-handler references carry no domain — use the path.
	if recv == "echo" || recv == "handler" || recv == "http" {
		return ""
	}
	base := recv
	switch {
	case strings.HasSuffix(base, "Handler"):
		base = strings.TrimSuffix(base, "Handler")
	case strings.HasSuffix(base, "H"):
		base = strings.TrimSuffix(base, "H")
	}
	if base == "" {
		return ""
	}
	if disp, ok := recvTagOverrides[base]; ok {
		return disp
	}
	return prettify(splitCamel(base))
}

func tagFromPath(path string) string {
	segs := strings.Split(path, "/")
	for _, s := range segs {
		if s == "" || s == "api" || s == "v1" {
			continue
		}
		if strings.HasPrefix(s, "{") {
			continue
		}
		if s == ".well-known" {
			return "Discovery"
		}
		// Use the first meaningful segment; strip a file extension if any.
		if i := strings.IndexByte(s, '.'); i >= 0 {
			s = s[:i]
		}
		return prettify(splitCamel(s))
	}
	return "General"
}

// prettify joins camel-split words into a Title-Case tag, honouring acronyms.
func prettify(words []string) string {
	if len(words) == 0 {
		return "General"
	}
	parts := make([]string, len(words))
	for i, w := range words {
		if disp, ok := acronyms[strings.ToLower(w)]; ok {
			parts[i] = disp
		} else {
			parts[i] = strings.ToUpper(w[:1]) + strings.ToLower(w[1:])
		}
	}
	return strings.Join(parts, " ")
}

// splitCamel splits a CamelCase / mixed identifier into word tokens, keeping
// runs of uppercase letters (acronyms) and digits together with their acronym.
// "RotatePQCSigningKey" → [Rotate PQC Signing Key]; "OID4VPResume" → [OID4VP Resume].
func splitCamel(s string) []string {
	var words []string
	runes := []rune(s)
	n := len(runes)
	start := 0
	isUpper := func(r rune) bool { return r >= 'A' && r <= 'Z' }
	isLower := func(r rune) bool { return r >= 'a' && r <= 'z' }
	for i := 1; i < n; i++ {
		prev, cur := runes[i-1], runes[i]
		boundary := false
		switch {
		case isLower(prev) && isUpper(cur):
			// camelCase boundary: foo|Bar
			boundary = true
		case isUpper(prev) && isUpper(cur) && i+1 < n && isLower(runes[i+1]):
			// acronym→word boundary: HTTP|Server, PQC|Signing
			boundary = true
		}
		if boundary {
			words = append(words, string(runes[start:i]))
			start = i
		}
	}
	if start < n {
		words = append(words, string(runes[start:]))
	}
	return words
}

// Coverage compares URL templates, whose parameter labels do not change the URL.
// It never removes an Echo group prefix or equates a literal with a wildcard.
func coveragePath(path string) string { return pathParamRE.ReplaceAllString(path, "{}") }
