package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

const modulePrefix = "github.com/bl4ko/kubescape-exporter/"

type symbol struct {
	pkg  string
	name string
}

type declBody struct {
	imports map[string]string
	node    ast.Node
}

func TestNoDeadCode(t *testing.T) {
	root := filepath.Join("..", "..")
	fset := token.NewFileSet()

	decls := make(map[symbol]string)
	bodies := make(map[symbol][]declBody)
	var roots []symbol

	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if d.Name() == ".git" || d.Name() == "vendor" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
			return nil
		}

		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)

		file, err := parser.ParseFile(fset, p, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", rel, err)
		}
		if len(file.Decls) == 0 {
			t.Errorf("empty Go file with no declarations: %s", rel)
			return nil
		}

		pkgDir := path.Dir(rel)
		imports := localImports(file)

		for _, decl := range file.Decls {
			switch n := decl.(type) {
			case *ast.FuncDecl:
				if n.Recv != nil && len(n.Recv.List) > 0 {
					recvName := receiverTypeName(n.Recv.List[0].Type)
					if recvName != "" {
						sym := symbol{pkg: pkgDir, name: recvName}
						bodies[sym] = append(bodies[sym], declBody{imports: imports, node: n})
					}
					continue
				}
				name := n.Name.Name
				if name == "_" {
					continue
				}
				sym := symbol{pkg: pkgDir, name: name}
				if name == "init" {
					bodies[sym] = append(bodies[sym], declBody{imports: imports, node: n})
					roots = append(roots, sym)
					continue
				}
				decls[sym] = rel
				bodies[sym] = append(bodies[sym], declBody{imports: imports, node: n})
				if name == "main" && strings.HasPrefix(pkgDir, "cmd/") {
					roots = append(roots, sym)
				}

			case *ast.GenDecl:
				for _, spec := range n.Specs {
					switch s := spec.(type) {
					case *ast.TypeSpec:
						if s.Name.Name == "_" {
							continue
						}
						sym := symbol{pkg: pkgDir, name: s.Name.Name}
						decls[sym] = rel
						bodies[sym] = append(bodies[sym], declBody{imports: imports, node: s})
					case *ast.ValueSpec:
						for _, ident := range s.Names {
							if ident.Name == "_" {
								continue
							}
							sym := symbol{pkg: pkgDir, name: ident.Name}
							decls[sym] = rel
							bodies[sym] = append(bodies[sym], declBody{imports: imports, node: s})
						}
					}
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}

	if len(roots) == 0 {
		t.Fatal("no cmd/*/main entry point found")
	}

	visited := make(map[symbol]bool, len(decls))
	queue := make([]symbol, 0, len(decls))
	enqueue := func(sym symbol) {
		if visited[sym] {
			return
		}
		if _, ok := decls[sym]; !ok && sym.name != "init" {
			return
		}
		visited[sym] = true
		queue = append(queue, sym)
	}

	for _, r := range roots {
		enqueue(r)
	}

	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]

		for _, body := range bodies[cur] {
			var visit func(ast.Node) bool
			visit = func(node ast.Node) bool {
				switch n := node.(type) {
				case *ast.SelectorExpr:
					if id, ok := n.X.(*ast.Ident); ok {
						if targetPkg, ok := body.imports[id.Name]; ok {
							enqueue(symbol{pkg: targetPkg, name: n.Sel.Name})
							return false
						}
					}
					ast.Inspect(n.X, visit)
					return false
				case *ast.Ident:
					enqueue(symbol{pkg: cur.pkg, name: n.Name})
				}
				return true
			}
			ast.Inspect(body.node, visit)
		}
	}

	var dead []string
	for sym, file := range decls {
		if !visited[sym] {
			dead = append(dead, file+": "+sym.name)
		}
	}
	sort.Strings(dead)
	for _, entry := range dead {
		t.Errorf("unreachable top-level declaration: %s", entry)
	}
}

func localImports(file *ast.File) map[string]string {
	imports := make(map[string]string)
	for _, imp := range file.Imports {
		impPath, err := strconv.Unquote(imp.Path.Value)
		if err != nil || !strings.HasPrefix(impPath, modulePrefix) {
			continue
		}
		localPkg := strings.TrimPrefix(impPath, modulePrefix)
		alias := path.Base(localPkg)
		if imp.Name != nil {
			if imp.Name.Name == "_" || imp.Name.Name == "." {
				continue
			}
			alias = imp.Name.Name
		}
		imports[alias] = localPkg
	}
	return imports
}

func receiverTypeName(expr ast.Expr) string {
	switch t := expr.(type) {
	case *ast.Ident:
		return t.Name
	case *ast.StarExpr:
		return receiverTypeName(t.X)
	case *ast.IndexExpr:
		return receiverTypeName(t.X)
	case *ast.IndexListExpr:
		return receiverTypeName(t.X)
	default:
		return ""
	}
}
