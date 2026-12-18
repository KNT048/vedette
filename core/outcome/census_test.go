package outcome_test

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The census of the routes that change what findings reads of a device: every route of inventory and findings whose handler reaches
// a write that asks findings to match a device again (inventory's inventory.software.changed and inventory.match.changed,
// inventory.asset.updated or discovered with match; findings' own matches) declares `outcome` in its response, so the page can say
// what came of it, and its handler itself runs the write through the outcome (inventory's withOutcome, findings' settled or Settle),
// so the member is filled, not only declared. A route legitimately left out is listed in excluded with its reason.
//
// The traversal type-checks each module's source alone (its imports left empty) and follows the calls it resolves inside the module: a
// function reaches a match when its body, closures included, holds one or uses a function of the module that reaches one. Calls
// through an interface or a function value (another module's port) are not followed: the routes of other modules that write through
// inventory (agent intake's reports, sensor-active's SNMP check) are machine reports, and are outside this census. A known gap: feeds'
// "I have this" on Home (inventory's AddManualDevice through cmd/vedette) changes what findings matches and answers no outcome yet;
// its page says what it added from its own answer.

// outcomeRunners are the functions a handler runs a person's write through to answer its outcome.
var outcomeRunners = map[string]bool{"withOutcome": true, "settled": true, "Settle": true}

// excluded are the operations (operationId) that reach a match and answer no outcome, each with its reason.
var excluded = map[string]string{
	"inventory_post_inventory_import": "bulk: a CSV of many devices; matching each in the request would hold it for minutes, the findings.match reader matches them",
	"inventory_put_inventory_recog": "the identification switch: Recog applies only a maker, model and type, which findings never matches on (inventory INV-67); " +
		"the match it reaches is the withdrawal of an applied OS line, a field the gate table never lets Recog apply (inventory TestRecogSwitchAsksNoMatch)",
}

// modulePkgs are the packages whose routes the census reads.
var modulePkgs = []string{"modules/inventory", "modules/findings"}

// seedConsts are the inventory events findings matches a whole device on (a seed where one is written); seedMethods findings' match
// entry points; AssetEvent with Match (not false) and a MatchEvent literal are seeds too.
var (
	seedConsts  = map[string]bool{"EventSoftwareChanged": true, "EventMatchChanged": true}
	seedMethods = map[string]bool{"OnMatchChanged": true, "MatchForEvents": true, "matchLogged": true, "rematch": true, "Settle": true}
)

// matchKey reports whether lit is an AssetEvent literal that asks for a match (Match: anything but false) or a MatchEvent literal.
func matchKey(lit *ast.CompositeLit) bool {
	id, ok := lit.Type.(*ast.Ident)
	if !ok {
		return false
	}
	if id.Name == "MatchEvent" {
		return true
	}
	if id.Name != "AssetEvent" {
		return false
	}
	for _, e := range lit.Elts {
		kv, ok := e.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		if k, ok := kv.Key.(*ast.Ident); ok && k.Name == "Match" {
			v, isIdent := kv.Value.(*ast.Ident)
			return !isIdent || v.Name != "false"
		}
	}
	return false
}

// funcInfo is what one function's body holds: a match, and the functions of its module it uses.
type funcInfo struct {
	seed bool
	uses []*types.Func
}

type handler struct {
	op, file string
	fn       *types.Func
}

// emptyImporter gives every import an empty package: the census needs the module's own functions, not its dependencies', and the
// checker goes on past what it cannot resolve.
type emptyImporter struct{}

func (emptyImporter) Import(p string) (*types.Package, error) {
	name := path.Base(p)
	if strings.HasPrefix(name, "v") && strings.Trim(name[1:], "0123456789") == "" && path.Dir(p) != "." {
		name = path.Base(path.Dir(p))
	}
	pkg := types.NewPackage(p, strings.ReplaceAll(name, "-", ""))
	pkg.MarkComplete()
	return pkg, nil
}

// module type-checks one module's non-test files and returns its functions and route handlers (methods of a *…Handlers type named
// after an operation of ops).
func module(t *testing.T, root, dir string, ops map[string]string) (map[*types.Func]funcInfo, []handler) {
	t.Helper()
	fset := token.NewFileSet()
	entries, err := os.ReadDir(filepath.Join(root, dir))
	if err != nil {
		t.Fatal(err)
	}
	var files []*ast.File
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(root, dir, e.Name()), nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, f)
	}
	info := &types.Info{Uses: map[*ast.Ident]types.Object{}, Defs: map[*ast.Ident]types.Object{}}
	conf := types.Config{Importer: emptyImporter{}, Error: func(error) {}, FakeImportC: true}
	pkg, _ := conf.Check("github.com/knt048/vedette/"+dir, fset, files, info) // the errors are the empty imports'
	funcs := map[*types.Func]funcInfo{}
	var hs []handler
	for _, f := range files {
		for _, decl := range f.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			fn, ok := info.Defs[fd.Name].(*types.Func)
			if !ok {
				continue
			}
			var fi funcInfo
			// an event name is a seed where it is written: an argument of a call (o.add(EventSoftwareChanged, …)) or a value of a
			// literal (Event{Name: EventMatchChanged}); a switch that reads it (matchAsked) is not
			written := func(e ast.Expr) {
				if id, ok := ast.Unparen(e).(*ast.Ident); ok {
					if o, ok := info.Uses[id].(*types.Const); ok && o.Pkg() == pkg && seedConsts[o.Name()] {
						fi.seed = true
					}
				}
			}
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.CallExpr:
					for _, a := range x.Args {
						written(a)
					}
				case *ast.KeyValueExpr:
					written(x.Value)
				case *ast.Ident:
					switch o := info.Uses[x].(type) {
					case *types.Func:
						o = o.Origin()
						if o.Pkg() == pkg {
							fi.uses = append(fi.uses, o)
							if seedMethods[o.Name()] && o.Signature().Recv() != nil {
								fi.seed = true
							}
						}
					}
				case *ast.CompositeLit:
					if matchKey(x) {
						fi.seed = true
					}
				}
				return true
			})
			funcs[fn] = fi
			if fd.Recv == nil || len(fd.Recv.List) != 1 {
				continue
			}
			star, ok := fd.Recv.List[0].Type.(*ast.StarExpr)
			if !ok {
				continue
			}
			if recv, ok := star.X.(*ast.Ident); ok && strings.HasSuffix(recv.Name, "Handlers") {
				if op, ok := ops[strings.ToLower(fd.Name.Name)]; ok {
					hs = append(hs, handler{op: op, file: path.Join(dir, filepath.Base(fset.Position(fd.Pos()).Filename)), fn: fn})
				}
			}
		}
	}
	return funcs, hs
}

// reaches reports whether fn reaches a match through the functions of its module it uses.
func reaches(fn *types.Func, funcs map[*types.Func]funcInfo) bool {
	seen := map[*types.Func]bool{}
	queue := []*types.Func{fn}
	for len(queue) > 0 {
		f := queue[0]
		queue = queue[1:]
		if seen[f] {
			continue
		}
		seen[f] = true
		fi := funcs[f]
		if fi.seed {
			return true
		}
		queue = append(queue, fi.uses...)
	}
	return false
}

// spec is api/openapi.json: each operation's id (by its name without underscores, as ogen names the handler) and whether its
// success answer has the property outcome.
func spec(t *testing.T, root string) (ops map[string]string, hasOutcome map[string]bool) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(root, "api", "openapi.json")) //nolint:gosec // the repository's own API spec
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Paths map[string]map[string]struct {
			OperationID string `json:"operationId"`
			Responses   map[string]struct {
				Content map[string]struct {
					Schema struct {
						Properties map[string]json.RawMessage `json:"properties"`
					} `json:"schema"`
				} `json:"content"`
			} `json:"responses"`
		} `json:"paths"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	ops, hasOutcome = map[string]string{}, map[string]bool{}
	for _, methods := range doc.Paths {
		for _, op := range methods {
			if op.OperationID == "" {
				continue
			}
			ops[strings.ReplaceAll(op.OperationID, "_", "")] = op.OperationID
			for code, r := range op.Responses {
				if !strings.HasPrefix(code, "2") {
					continue
				}
				for _, c := range r.Content {
					if _, ok := c.Schema.Properties["outcome"]; ok {
						hasOutcome[op.OperationID] = true
					}
				}
			}
		}
	}
	return ops, hasOutcome
}

// TestOutcome_EveryMatchWriteSaysWhatCameOfIt is the census.
func TestOutcome_EveryMatchWriteSaysWhatCameOfIt(t *testing.T) {
	root := filepath.Join("..", "..")
	ops, hasOutcome := spec(t, root)
	flagged, handlers := map[string]bool{}, 0
	for _, dir := range modulePkgs {
		funcs, hs := module(t, root, dir, ops)
		handlers += len(hs)
		for _, h := range hs {
			if !reaches(h.fn, funcs) {
				continue
			}
			flagged[h.op] = true
			if _, ok := excluded[h.op]; ok {
				continue
			}
			if !hasOutcome[h.op] {
				t.Errorf("%s (%s) changes what findings matches on but its answer has no outcome: add outcome to its contract response "+
					"(web/src/lib/outcome.ts) and return it, or list it in excluded with the reason", h.op, h.file)
			}
			if !slices.ContainsFunc(funcs[h.fn].uses, func(f *types.Func) bool { return outcomeRunners[f.Name()] }) {
				t.Errorf("%s (%s) changes what findings matches on but its handler does not run the write through the outcome "+
					"(withOutcome, settled or Settle): the outcome it declares is never filled", h.op, h.file)
			}
		}
	}
	if handlers < 40 {
		t.Fatalf("the census found %d route handlers: the traversal reads too little", handlers)
	}
	for op := range excluded {
		if !flagged[op] {
			t.Errorf("excluded %s no longer reaches a match: drop it from the list", op)
		}
	}
	// the census sees what it should: the device edit and a findings answer are flagged, a mark and a note that the matcher never
	// reads are not
	for _, op := range []string{"inventory_patch_inventory_devices_id", "findings_post_findings_id_identity_reject"} {
		if !flagged[op] {
			t.Errorf("the census does not flag %s: what it reads was renamed or moved", op)
		}
	}
	for _, op := range []string{"inventory_post_inventory_devices_id_suspicious", "inventory_put_inventory_notify_new", "findings_post_findings_id_reopen"} {
		if flagged[op] {
			t.Errorf("the census flags %s, which changes nothing the match reads: it over-reaches", op)
		}
	}
	t.Logf("routes that answer an outcome: %s", strings.Join(slices.Sorted(maps.Keys(flagged)), ", "))
}
