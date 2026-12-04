package findings

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"slices"
	"strings"
	"testing"
)

// wholeTableReaders names, per primitive that reads every row of fnd_finding, the only functions that may call it. A reader that
// needs one CVE, one device or a count has a narrow read (narrowreads.go, findingsOf); a new caller of a primitive is added here
// with its reason, or reads narrower. Two readers are whole-table by design and named: RateUrgency("") rates every device in one
// pass (through allFindings), and ListedFixes reads every open finding for the lists' block combination.
var wholeTableReaders = map[string][]string{
	"allFindings": {"RateUrgency"},
}

// Every non-test file of the module is parsed: a call of a whole-table primitive outside its named callers fails.
func TestWholeTableReadsAreNamed(t *testing.T) {
	t.Parallel()
	fset := token.NewFileSet()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	var files []*ast.File
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, e.Name(), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, f)
	}
	called := map[string]bool{}
	{
		for _, file := range files {
			for _, decl := range file.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Body == nil {
					continue
				}
				ast.Inspect(fn.Body, func(n ast.Node) bool {
					call, ok := n.(*ast.CallExpr)
					if !ok {
						return true
					}
					id, ok := call.Fun.(*ast.Ident)
					if !ok {
						return true
					}
					allowed, whole := wholeTableReaders[id.Name]
					if !whole {
						return true
					}
					called[id.Name] = true
					if !slices.Contains(allowed, fn.Name.Name) {
						t.Errorf("%s calls %s, which reads every finding of the box: use a narrow read or name it in wholeTableReaders",
							fset.Position(call.Pos()), id.Name)
					}
					return true
				})
			}
		}
	}
	for name := range wholeTableReaders {
		if !called[name] {
			t.Errorf("%s is listed in wholeTableReaders but nothing calls it: remove it", name)
		}
	}
}

// The reads that take a device refuse the empty one, so no caller reads the whole box by passing "".
func TestReadsOfADeviceRefuseNoDevice(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	if _, err := e.svc.List(ctx, ""); err == nil {
		t.Error("List with no device succeeded")
	}
	if _, err := e.svc.Findings(ctx, ""); err == nil {
		t.Error("Findings with no device succeeded")
	}
	if _, err := findingsOf(ctx, e.db.Reader(), ""); err == nil {
		t.Error("findingsOf with no device succeeded")
	}
}
