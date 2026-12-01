package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
)

// parseCanonicalRoutes resolves Echo group prefixes from the Go syntax tree. Nested
// scopes get independent bindings; route receivers are never guessed by spelling.
func parseCanonicalRoutes(serverPath string) ([]route, error) {
	file, err := parser.ParseFile(token.NewFileSet(), serverPath, nil, 0)
	if err != nil {
		return nil, err
	}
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
	var visit func(ast.Node, map[string]string)
	visit = func(root ast.Node, groups map[string]string) {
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
				visit(block, child)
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
								}
							}
						}
					} else if parent, ok := prefix(assign.Rhs[0]); ok {
						groups[name.Name] = parent
					}
				}
			}
			call, ok := node.(*ast.CallExpr)
			if !ok || len(call.Args) == 0 {
				return true
			}
			method, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if !isHTTPMethod(method.Sel.Name) {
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
				routes = append(routes, route{method: method.Sel.Name, path: full, handler: handler})
			}
			return true
		})
	}
	for _, decl := range file.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok && fn.Body != nil {
			visit(fn.Body, map[string]string{"e": ""})
		}
	}
	return routes, nil
}

func coveragePath(path string) string { return pathParamRE.ReplaceAllString(path, "{}") }

func isHTTPMethod(method string) bool {
	switch method {
	case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE":
		return true
	default:
		return false
	}
}
