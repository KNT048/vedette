package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"
	"strings"
)

// migrateMark is the comment a test helper writes beside a store.Migrate call that must stay: every other test database comes from
// storetest.Migrated, which migrates once per test process and copies the result.
const migrateMark = "migrates on purpose"

// perTestMigrations lists the store.Migrate calls that run for every test: in a _test.go file, or in a non-test file of a package whose
// name ends in "test" (storetest, authtest, ... the helpers tests call), and carry no "migrates on purpose" comment on their line or
// the line above. Each result is "repo/relative/file.go:line". A test about the migration itself, or one that migrates onto rows it put
// there first, keeps the call and says so in the comment. root is the repository root on disk, pkgDirs the repo-relative directories
// of the Go packages (as for sourceScanners).
func perTestMigrations(root string, pkgDirs []string) ([]string, error) {
	var out []string
	for _, dir := range pkgDirs {
		files, err := filepath.Glob(filepath.Join(root, filepath.FromSlash(dir), "*.go"))
		if err != nil {
			return nil, err
		}
		for _, f := range files {
			fset := token.NewFileSet()
			file, err := parser.ParseFile(fset, f, nil, parser.ParseComments)
			if err != nil {
				return nil, err
			}
			if !strings.HasSuffix(f, "_test.go") && !strings.HasSuffix(file.Name.Name, "test") {
				continue
			}
			marked := map[int]bool{} // the lines a mark covers: the one it ends on and the next
			for _, g := range file.Comments {
				for _, c := range g.List {
					if strings.Contains(c.Text, migrateMark) {
						end := fset.Position(c.End()).Line
						marked[end], marked[end+1] = true, true
					}
				}
			}
			ast.Inspect(file, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok || sel.Sel.Name != "Migrate" {
					return true
				}
				if id, ok := sel.X.(*ast.Ident); !ok || id.Name != "store" {
					return true
				}
				if line := fset.Position(call.Pos()).Line; !marked[line] {
					rel, _ := filepath.Rel(root, f)
					out = append(out, filepath.ToSlash(rel)+":"+strconv.Itoa(line))
				}
				return true
			})
		}
	}
	return out, nil
}
