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
// walks every non-test Go file of the repository and every migration, and holds these lists apart:
//
//   - a file that imports core/recog, or names the tables inv_says, inv_recog, inv_recog_dismissed or inv_recog_state in a string
//     literal, must be on recogReaders (the files of the suggestion's own read, derivation, housekeeping, pass, export policy);
//   - a name of the suggestion code (suggestionNames) may be used only by the functions on recogUsers, one entry per function in the
//     shared files (a whole file only for the files that are the suggestion's own): inside modules/inventory by any identifier, anywhere
//     else as `inventory.<Name>` or a `.Suggestions` field, so a notify, AI-context or exposure builder that marshals the device's detail
//     or reads its suggestions is caught in whichever package it is;
//   - no migration but the one that makes the tables names them (a view or trigger over them would be a reader).
//
// A new reader fails the test until its function is reviewed into the list.
var recogReaders = []string{
	"core/recog/",                        // the engine itself
	"content/recog/",                     // its data
	"modules/inventory/recog.go",         // derive, read, dismiss, switch, pass
	"modules/inventory/says.go",          // intake, redaction, prune, merge and split moves
	"modules/inventory/upnpdesc.go",      // the reader and the redaction of a UPnP description's fields (no Recog file reads them)
	"modules/inventory/applied_recog.go", // what Recog applies: its readings and the device's descriptions, into the applier's own table
	"modules/inventory/appliedai.go",     // the AI's reading of the kept texts: what it asks about and what its values rest on (INV-68)
	"modules/inventory/service.go",       // the type of Config.Recog, the data a test stands in; nothing else
	"modules/core/export_policy.go",
	"scripts/recog/",
	// the system a device states in its answer to the SNMP read the customer set up: the device's own word, matched like a layout's
	"modules/sensor-active/snmpsystem.go",
}

// recogUsers: "path" is every function of the file, "path:Func" one function ("(decl)": the declarations outside functions).
var recogUsers = []string{
	"modules/inventory/recog.go", "modules/inventory/says.go", "modules/inventory/upnpdesc.go", "modules/inventory/applied_recog.go",
	"modules/inventory/askpolicy.go:AskPolicy", // the UPnP read (UPnPPolicy goes through it) asks nothing while suggestions are off; the IPP read does not read the switch
	"modules/inventory/appliedai.go:sendable",  // a text goes to the AI only as today's redaction leaves it
	"modules/inventory/profile.go:profileOf",   // a profile goes to the AI only as today's redaction leaves it
	"modules/inventory/reads.go:Detail",        // the suggestions of the page
	"modules/inventory/types.go:(decl)",        // Detail.Suggestions
	"modules/inventory/service.go:(decl)",      // the fingerprint data of the Service
	"modules/inventory/service.go:New",         // loads it before the first write
	"modules/inventory/join.go:joinAs",         // a merge moves the texts
	"modules/inventory/observe.go:Record",      // a host name heard masks it in the texts kept before (remaskSays)
	"modules/inventory/manual.go:patchTx",      // a name a person gives masks it in the texts kept before (remaskSays)
	"modules/inventory/mergesplit.go:Split",    // a split gives back a card's texts
	"modules/inventory/handlers.go:InventoryPostInventoryDevicesIDSuggestionsKindDismiss",
	"modules/inventory/handlers.go:InventoryGetInventoryRecog",
	"modules/inventory/handlers.go:InventoryPutInventoryRecog",
}

var suggestionNames = []string{"suggestionsOf", "rederive", "recogSet", "recogEnabled", "Suggestion", "Suggestions", "DismissSuggestion", "RecordSays", "RecogPass", "RecogPassNeeded",
	"RecogPassDone", "deriveOne", "newDeriver", "joinSays", "splitSays", "PruneSays", "SetRecogEnabled", "RecogEnabled", "SaysStats", "remaskSays"}

var recogTables = []string{"inv_says", "inv_recog"} // inv_recog also covers _dismissed and _state

func onList(rel string, list []string) bool {
	return slices.ContainsFunc(list, func(p string) bool { return rel == p || (strings.HasSuffix(p, "/") && strings.HasPrefix(rel, p)) })
}

// userOK says function fn of file rel may use the suggestion code.
func userOK(rel, fn string) bool {
	return slices.Contains(recogUsers, rel) || slices.Contains(recogUsers, rel+":"+fn)
}

// scan walks the repository's non-test Go files and calls visit for each node with the function it is in.
func scanGo(t *testing.T, visit func(rel string, f *ast.File, fn string, n ast.Node)) int {
	t.Helper()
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
		for _, decl := range f.Decls {
			fn := "(decl)"
			if fd, ok := decl.(*ast.FuncDecl); ok {
				fn = fd.Name.Name
			}
			ast.Inspect(decl, func(n ast.Node) bool {
				if n != nil {
					visit(filepath.ToSlash(rel), f, fn, n)
				}
				return true
			})
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return checked
}

func TestRecogIsReadByNoMatchingCode(t *testing.T) {
	t.Parallel()
	checked := scanGo(t, func(rel string, f *ast.File, fn string, n ast.Node) {
		inInventory := strings.HasPrefix(rel, "modules/inventory/")
		switch x := n.(type) {
		case *ast.ImportSpec:
			if p, _ := strconv.Unquote(x.Path.Value); strings.HasSuffix(p, "/core/recog") && !onList(rel, recogReaders) {
				t.Errorf("%s imports core/recog: only the files of the suggestion's own read may (recogReaders)", rel)
			}
		case *ast.CallExpr:
			// inside the inventory the detail that carries the suggestions is called by the handler of the device page and by DetailPage
			if sel, ok := x.Fun.(*ast.SelectorExpr); ok && inInventory && (sel.Sel.Name == "Detail" || sel.Sel.Name == "DetailPage") &&
				!slices.Contains([]string{"modules/inventory/handlers.go:InventoryGetInventoryDevicesID", "modules/inventory/reads.go:DetailPage"}, rel+":"+fn) {
				t.Errorf("%s: %s calls %s, which carries the suggestions (recogUsers)", rel, fn, sel.Sel.Name)
			}
		case *ast.BasicLit:
			if x.Kind != token.STRING {
				return
			}
			v, _ := strconv.Unquote(x.Value)
			for _, tbl := range recogTables {
				if strings.Contains(v, tbl) && !onList(rel, recogReaders) {
					t.Errorf("%s (%s) names the table %s in a string: only the files of the suggestion's own read may (recogReaders)", rel, fn, tbl)
				}
			}
		case *ast.Ident:
			if inInventory && slices.Contains(suggestionNames, x.Name) && !userOK(rel, fn) {
				t.Errorf("%s: %s uses %s, a name of the suggestion code: it must be a reviewed user of it (recogUsers)", rel, fn, x.Name)
			}
		case *ast.SelectorExpr:
			if inInventory {
				return
			}
			if onList(rel, recogReaders) {
				return
			}
			if pkg, ok := x.X.(*ast.Ident); ok && slices.Contains(inventoryNames(f), pkg.Name) && (x.Sel.Name == "Detail" || x.Sel.Name == "DetailPage") {
				t.Errorf("%s: %s uses %s.%s, the detail that carries the suggestions", rel, fn, pkg.Name, x.Sel.Name)
			}
			if pkg, ok := x.X.(*ast.Ident); ok && slices.Contains(inventoryNames(f), pkg.Name) && slices.Contains(suggestionNames, x.Sel.Name) {
				t.Errorf("%s: %s uses %s.%s, a name of the suggestion code (recogUsers)", rel, fn, pkg.Name, x.Sel.Name)
			}
			if x.Sel.Name == "Suggestions" && importsInventory(f) { // another module's own Suggestions field is its own
				t.Errorf("%s: %s reads a .Suggestions field: outside inventory only a reviewed reader may (recogUsers)", rel, fn)
			}
		}
	})
	if checked < 500 {
		t.Fatalf("only %d files walked: the test no longer looks at the repository", checked)
	}
	// no migration but the one that makes the tables reads them (a view or a trigger over them would)
	root := reporoot.Dir()
	sqlFiles := 0
	if err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == ".git" || d.Name() == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		if !strings.HasSuffix(path, ".sql") || !strings.Contains(rel, "migrations/") || (rel == "modules/inventory/migrations/sqlite/0014_inventory_says_recog.sql" || rel == "modules/inventory/migrations/sqlite/0015_inventory_says_scan.sql" ||
			rel == "modules/inventory/migrations/sqlite/0016_inventory_identity_applied.sql") { // 0016 widens the key check of inv_recog_state
			return nil
		}
		sqlFiles++
		b, err := os.ReadFile(path) //nolint:gosec // the repository's own files
		if err != nil {
			return err
		}
		for _, tbl := range recogTables {
			if strings.Contains(string(b), tbl) {
				t.Errorf("%s names %s: a migration other than the one that makes the tables must not read them", rel, tbl)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if sqlFiles < 30 {
		t.Fatalf("only %d migrations walked", sqlFiles)
	}
	// the lists name files that exist
	for _, p := range append(slices.Clone(recogReaders), recogUsers...) {
		p, _, _ = strings.Cut(p, ":")
		if _, err := os.Stat(filepath.Join(root, p)); err != nil {
			t.Errorf("%s is on a list and is not a file: %v", p, err)
		}
	}
}

// What the box hands to an AI model, to the MCP server, to a notice or to a report is built from other reads than the device page's
// detail: nothing of the suggestions reaches them. The builders are named, and each file of them is held to the same rule as the rest
// (no import of core/recog, no table, no name of the suggestion code, no call of the inventory's Detail or DetailPage, and the
// inventory is found by its import path, so an alias does not hide it); the handlers of modules/inventory are the only callers.
func TestSaysAbsentFromAIContext(t *testing.T) {
	t.Parallel()
	builders := []string{"modules/ai/", "cmd/vedette/ai", "cmd/vedette/mcpserver.go", "modules/findings/ai", "modules/mitigation/", "modules/notify/", "modules/reports/",
		"modules/response/", "modules/exposure/", "modules/logs/"}
	seen := 0
	detailCallers := map[string]bool{}
	scanGo(t, func(rel string, f *ast.File, fn string, n ast.Node) {
		if call, ok := n.(*ast.CallExpr); ok && !strings.HasPrefix(rel, "modules/inventory/") {
			if sel, ok := call.Fun.(*ast.SelectorExpr); ok && (sel.Sel.Name == "Detail" || sel.Sel.Name == "DetailPage") && importsInventory(f) {
				detailCallers[rel+":"+fn] = true
			}
		}
		if !slices.ContainsFunc(builders, func(p string) bool { return strings.HasPrefix(rel, p) }) {
			return
		}
		seen++
		switch x := n.(type) {
		case *ast.ImportSpec:
			if p, _ := strconv.Unquote(x.Path.Value); strings.HasSuffix(p, "/core/recog") {
				t.Errorf("%s imports core/recog", rel)
			}
		case *ast.BasicLit:
			v, _ := strconv.Unquote(x.Value)
			if x.Kind == token.STRING && (strings.Contains(v, "inv_says") || strings.Contains(v, "inv_recog")) {
				t.Errorf("%s names a table of the suggestions", rel)
			}
		case *ast.SelectorExpr:
			if (x.Sel.Name == "Suggestions" || x.Sel.Name == "Suggestion") && importsInventory(f) {
				t.Errorf("%s reads a suggestion", rel)
			}
		}
	})
	if seen < 5000 {
		t.Fatalf("only %d nodes of the AI-context builders walked: the list names nothing", seen)
	}
	for c := range detailCallers {
		t.Errorf("%s calls a Detail of a package that imports the inventory: the device page's detail carries the suggestions; read what you need with the inventory's narrower reads", c)
	}
}

func importsInventory(f *ast.File) bool { return len(inventoryNames(f)) > 0 }

// inventoryNames are the names the file gives the inventory package, resolved by the import path (an alias counts).
func inventoryNames(f *ast.File) []string {
	var out []string
	for _, i := range f.Imports {
		if p, _ := strconv.Unquote(i.Path.Value); strings.HasSuffix(p, "/modules/inventory") {
			if i.Name != nil {
				out = append(out, i.Name.Name)
			} else {
				out = append(out, "inventory")
			}
		}
	}
	return out
}

// The lists are tight: a file on recogReaders that no longer reads anything of recog is dropped from it, so the list stays what it says.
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
