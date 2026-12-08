package sensoractive_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// giveUpNames are the names of the waits that gave up on a timer and of the "busy" answers they gave (INV-28): an engine job waits
// in its engine's queue until it runs, is stopped, or core's 4-hour net ends it. None of them may come back, declared or used.
var giveUpNames = map[string]bool{
	"busyWait": true, "startWithin": true, "lockSNMPWithin": true,
	"ErrBusy": true, "ErrNucleiBusy": true, "errSNMPBusy": true, "WhyBusy": true, "SNMPBusy": true,
}

// enginePackages are the trees whose services wait for an engine: a TryLock on one of their fields is a wait that gives up at once.
var enginePackages = []string{"modules/sensor-active", "modules/exposure", "modules/scan"}

const sensorActivePath = "github.com/knt048/vedette/modules/sensor-active"

// No engine wait gives up on a timer or answers "busy" (INV-28): over every Go file of modules/ and cmd/, none of giveUpNames is
// declared in the engine packages or in cmd/ (the callers of the engines), none is used there or through sensor-active from anywhere
// else (other packages keep names of their own for other things, such as store.ErrBusy or the update follower's busyWait in
// modules/core), and no service of the engine packages calls TryLock on a field.
func TestNoEngineWaitGivesUpOnATimer(t *testing.T) {
	t.Parallel()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	var bad []string
	for _, dir := range []string{"modules", "cmd"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			switch {
			case err != nil:
				return err
			case d.IsDir() && (d.Name() == "testdata" || d.Name() == "node_modules"):
				return filepath.SkipDir
			case d.IsDir() || !strings.HasSuffix(path, ".go"):
				return nil
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			bad = append(bad, giveUpsIn(t, path, filepath.ToSlash(rel))...)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(bad) > 0 {
		t.Fatalf("waits that give up on a timer, or their busy answers, are back:\n%s", strings.Join(bad, "\n"))
	}
}

// giveUpsIn are the places of file path (rel to the repository) that break TestNoEngineWaitGivesUpOnATimer.
func giveUpsIn(t *testing.T, path, rel string) []string {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatalf("%s: %v", rel, err)
	}
	inEngine := false
	for _, p := range enginePackages {
		if rel == p || strings.HasPrefix(rel, p+"/") {
			inEngine = true
		}
	}
	saNames := map[string]bool{} // the names this file imports sensor-active under
	for _, imp := range f.Imports {
		if p, _ := strconv.Unquote(imp.Path.Value); p == sensorActivePath {
			name := "sensoractive"
			if imp.Name != nil {
				name = imp.Name.Name
			}
			saNames[name] = true
		}
	}
	var out []string
	at := func(n ast.Node, what string) { out = append(out, fset.Position(n.Pos()).String()+": "+what) }
	sels := map[*ast.Ident]bool{} // the names after a dot, judged with what is before it
	ast.Inspect(f, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.SelectorExpr:
			sels[n.Sel] = true
			x, _ := n.X.(*ast.Ident)
			viaSA := x != nil && saNames[x.Name]
			ownName := x == nil || !isImport(f, x.Name) // a field or method of a value, not another package's name
			if giveUpNames[n.Sel.Name] && (viaSA || inEngine && ownName) {
				at(n, n.Sel.Name)
			}
		case *ast.CallExpr:
			if s, ok := n.Fun.(*ast.SelectorExpr); ok && s.Sel.Name == "TryLock" && inEngine {
				if _, field := s.X.(*ast.SelectorExpr); field {
					at(n, "TryLock on a field")
				}
			}
		case *ast.Ident:
			if giveUpNames[n.Name] && !sels[n] && (inEngine || strings.HasPrefix(rel, "cmd/") && declares(f, n)) {
				at(n, n.Name)
			}
		}
		return true
	})
	return out
}

// isImport says name is a package this file imports (store.ErrBusy is the store's own name, not a wait of the engines).
func isImport(f *ast.File, name string) bool {
	for _, imp := range f.Imports {
		p, _ := strconv.Unquote(imp.Path.Value)
		if imp.Name != nil && imp.Name.Name == name || imp.Name == nil && p[strings.LastIndex(p, "/")+1:] == name {
			return true
		}
	}
	return false
}

// declares says id is the name a declaration of f gives (a function, a type, a constant or a variable, a field, a parameter).
func declares(f *ast.File, id *ast.Ident) bool {
	found := false
	ast.Inspect(f, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.FuncDecl:
			found = found || n.Name == id
		case *ast.TypeSpec:
			found = found || n.Name == id
		case *ast.ValueSpec:
			for _, name := range n.Names {
				found = found || name == id
			}
		case *ast.Field:
			for _, name := range n.Names {
				found = found || name == id
			}
		case *ast.AssignStmt:
			if n.Tok == token.DEFINE {
				for _, l := range n.Lhs {
					found = found || l == id
				}
			}
		}
		return !found
	})
	return found
}
