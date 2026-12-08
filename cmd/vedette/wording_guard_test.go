package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// retiredTerms are words the screens no longer use; a text the box writes for people (an alert, an email, a report, an error, a
// note) says what the screens say instead, so the same thing has one name everywhere (web/src/locales/en).
var retiredTerms = map[string]string{
	"Under attack here":           "Active attack",
	"under attack here":           "active attack",
	"Exploited in the wild:":      "Exploited:",
	"Public exploit available":    "Public exploit",
	"public exploit available":    "public exploit",
	"Critical on an edge device":  "Critical on edge",
	"critical on an edge device":  "critical on edge",
	"Update recommended":          "No known exploit",
	"Not confirmed yet: based on": "Unconfirmed · <basis>",
	"scan template":               "safe check",
	"safe vulnerability check":    "safe check",
	"AI profile":                  "AI model",
	"Settings, AI assistant":      "Settings, AI",
}

// retiredTermUse is one string literal that holds a retired term.
type retiredTermUse struct {
	line int
	term string
}

// retiredTermUses are the string literals of one Go source file that hold a retired term (comments are not looked at).
func retiredTermUses(path string, src []byte) ([]retiredTermUse, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, path, src, parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}
	var uses []retiredTermUse
	ast.Inspect(f, func(n ast.Node) bool {
		lit, ok := n.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return true
		}
		s, err := strconv.Unquote(lit.Value)
		if err != nil {
			s = lit.Value
		}
		for term := range retiredTerms {
			if strings.Contains(s, term) {
				uses = append(uses, retiredTermUse{line: fset.Position(lit.Pos()).Line, term: term})
			}
		}
		return true
	})
	return uses, nil
}

// The texts the box writes use the screens' words: no string literal of the Go code (tests and generated code aside) holds a term
// the screens retired, outside the named exceptions.
func TestGuard_TextsUseTheScreensWords(t *testing.T) {
	t.Parallel()
	// file -> term -> why it stays
	allowed := map[string]map[string]string{}
	root := filepath.Join("..", "..")
	used := map[string]map[string]bool{}
	for _, dir := range []string{"cmd", "core", "modules", "host", "internal"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") || strings.HasSuffix(p, "_gen.go") {
				return err
			}
			rel, _ := filepath.Rel(root, p)
			rel = filepath.ToSlash(rel)
			if strings.HasPrefix(rel, "core/api/oas/") { // generated from the API description
				return nil
			}
			b, err := os.ReadFile(p) //nolint:gosec // a source file of this repository found by the walk
			if err != nil {
				return err
			}
			uses, err := retiredTermUses(p, b)
			if err != nil {
				return err
			}
			for _, u := range uses {
				if _, ok := allowed[rel][u.term]; ok {
					if used[rel] == nil {
						used[rel] = map[string]bool{}
					}
					used[rel][u.term] = true
					continue
				}
				t.Errorf("%s:%d says %q; the screens say %q", rel, u.line, u.term, retiredTerms[u.term])
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for rel, terms := range allowed {
		for term := range terms {
			if !used[rel][term] {
				t.Errorf("%s no longer says %q: remove it from the allow-list", rel, term)
			}
		}
	}
}

// The guard reads string literals of every form and leaves comments alone.
func TestGuard_RetiredTermUsesSeesLiterals(t *testing.T) {
	t.Parallel()
	src := "package x\n\n// a scan template in a comment\nvar a = \"Update recommended\"\nvar b = `New KEV entry with a scan template`\n" +
		"var c = fmt.Sprintf(\"%s is \" + \"public exploit available\", x)\n"
	uses, err := retiredTermUses("x.go", []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	if len(uses) != 3 || uses[0].line != 4 || uses[1].line != 5 || uses[2].line != 6 {
		t.Errorf("uses = %+v, want lines 4, 5 and 6", uses)
	}
}
