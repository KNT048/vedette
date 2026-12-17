package inventory_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/knt048/vedette/internal/reporoot"
)

// The keystone of the suggestions: what the Recog fingerprints read is shown to a person and decided on by a person, and no code that
// matches findings, chooses scan policy, decides a device's kind, builds exposure, mitigation or an AI context can see it. The test
// walks every non-test Go file of the repository and holds two lists apart:
//
//   - a file that imports core/recog, or names the tables inv_says, inv_recog, inv_recog_dismissed or inv_recog_state in a string
//     literal, must be on recogReaders (the files of the suggestion's own read, derivation, housekeeping, pass, export policy);
//   - a file of modules/inventory that uses a name of the suggestion code must be on recogUsers (the places that hand a device's
//     detail, its merge, split and its routes to it).
//
// A new reader fails the test until its file is reviewed into the list.
var recogReaders = []string{
	"core/recog/",                  // the engine itself
	"content/recog/",               // its data
	"modules/inventory/recog.go",   // derive, read, dismiss, switch, pass
	"modules/inventory/says.go",    // intake, redaction, prune, merge and split moves
	"modules/inventory/service.go", // the type of Config.Recog, the data a test stands in; nothing else
	"modules/core/export_policy.go",
	"scripts/recog/",
}

var recogUsers = []string{
	"modules/inventory/recog.go", "modules/inventory/says.go",
	"modules/inventory/reads.go",      // Detail: the suggestions of the page
	"modules/inventory/types.go",      // Detail.Suggestions
	"modules/inventory/handlers.go",   // the two routes
	"modules/inventory/service.go",    // the fingerprint data of the Service
	"modules/inventory/join.go",       // a merge moves the texts
	"modules/inventory/mergesplit.go", // a split gives back a card's texts
}

var suggestionNames = []string{"suggestionsOf", "rederive", "recogSet", "recogEnabled", "Suggestion", "DismissSuggestion", "RecordSays", "RecogPass", "RecogPassNeeded", "RecogPassDone",
	"deriveOne", "newDeriver", "joinSays", "splitSays", "PruneSays", "SetRecogEnabled", "RecogEnabled", "SaysStats"}

var recogTables = []string{"inv_says", "inv_recog"} // inv_recog also covers _dismissed and _state

func onList(rel string, list []string) bool {
	return slices.ContainsFunc(list, func(p string) bool { return rel == p || (strings.HasSuffix(p, "/") && strings.HasPrefix(rel, p)) })
}

func TestRecogIsReadByNoMatchingCode(t *testing.T) {
	t.Parallel()
	root := reporoot.Dir()
	checked := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules", "web", "vendor", "testdata", "oas", "coredb":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") || strings.HasSuffix(path, "_gen.go") {
			return nil
		}
		src, err := os.ReadFile(path) //nolint:gosec // the repository's own files
		if err != nil {
			return err
		}
		f, err := parser.ParseFile(token.NewFileSet(), path, src, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		checked++
		for _, imp := range f.Imports {
			if p, _ := strconv.Unquote(imp.Path.Value); strings.HasSuffix(p, "/core/recog") && !onList(rel, recogReaders) {
				t.Errorf("%s imports core/recog: only the files of the suggestion's own read may (recogReaders)", rel)
			}
		}
		inInventory := strings.HasPrefix(rel, "modules/inventory/")
		ast.Inspect(f, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.BasicLit:
				if x.Kind != token.STRING {
					return true
				}
				v, _ := strconv.Unquote(x.Value)
				for _, tbl := range recogTables {
					if strings.Contains(v, tbl) && !onList(rel, recogReaders) {
						t.Errorf("%s names the table %s in a string: only the files of the suggestion's own read may (recogReaders)", rel, tbl)
					}
				}
			case *ast.Ident:
				if inInventory && slices.Contains(suggestionNames, x.Name) && !onList(rel, recogUsers) {
					t.Errorf("%s uses %s, a name of the suggestion code: it must be a reviewed user of it (recogUsers)", rel, x.Name)
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if checked < 500 {
		t.Fatalf("only %d files walked: the test no longer looks at the repository", checked)
	}
	// the lists name files that exist
	for _, p := range append(slices.Clone(recogReaders), recogUsers...) {
		if _, err := os.Stat(filepath.Join(root, p)); err != nil {
			t.Errorf("%s is on a list and is not a file: %v", p, err)
		}
	}
}

// The lists are tight: a file on recogReaders that no longer reads recog is dropped from it, so the list stays what it says.
func TestRecogReaderListIsTight(t *testing.T) {
	t.Parallel()
	root := reporoot.Dir()
	for _, p := range recogReaders {
		if strings.HasSuffix(p, "/") {
			continue
		}
		src, err := os.ReadFile(filepath.Join(root, p)) //nolint:gosec // the repository's own files
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(src), "core/recog") && !strings.Contains(string(src), "inv_says") && !strings.Contains(string(src), "inv_recog") {
			t.Errorf("%s is on recogReaders and reads nothing of recog: take it off", p)
		}
	}
}
