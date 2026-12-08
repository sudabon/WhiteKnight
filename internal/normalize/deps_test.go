package normalize

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestNoNetworkDeps checks that no network or process code is linked into the
// normalizer, even transitively (the lint rules only see direct imports).
func TestNoNetworkDeps(t *testing.T) {
	out, err := exec.CommandContext(t.Context(), "go", "list", "-deps", ".").Output()
	if err != nil {
		t.Fatalf("go list -deps: %v", err)
	}
	deps := strings.Fields(string(out))
	if len(deps) == 0 {
		t.Fatal("go list returned no dependencies")
	}
	for _, dep := range deps {
		switch dep {
		case "net", "net/http", "os/exec":
			t.Errorf("internal/normalize depends on %s", dep)
		}
	}
}

// forbiddenFileCalls are os functions that read files or directories.
var forbiddenFileCalls = map[string]bool{
	"Open": true, "OpenFile": true, "OpenRoot": true, "OpenInRoot": true,
	"ReadFile": true, "ReadDir": true, "DirFS": true, "Readlink": true, "Lstat": true, "Stat": true,
}

// TestNoFileReads checks that the non-test code of the package never reads a
// file: the normalizer works only on the bytes it is given.
func TestNoFileReads(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	checked := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name) // #nosec G304 -- Names come from globbing this package's own sources.
		if err != nil {
			t.Fatal(err)
		}
		f, err := parser.ParseFile(fset, name, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		checked++
		osNames := map[string]bool{}
		for _, imp := range f.Imports {
			path, _ := strconv.Unquote(imp.Path.Value)
			switch path {
			case "io/ioutil", "net", "net/http", "os/exec":
				t.Errorf("%s imports %s", name, path)
			case "os":
				local := "os"
				if imp.Name != nil {
					local = imp.Name.Name
				}
				osNames[local] = true
			}
		}
		ast.Inspect(f, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if pkg, ok := sel.X.(*ast.Ident); ok && osNames[pkg.Name] && (forbiddenFileCalls[sel.Sel.Name] || strings.HasPrefix(sel.Sel.Name, "Open")) {
				t.Errorf("%s: %s.%s reads the file system", fset.Position(sel.Pos()), pkg.Name, sel.Sel.Name)
			}
			return true
		})
	}
	if checked == 0 {
		t.Fatal("no source files were checked")
	}
}
