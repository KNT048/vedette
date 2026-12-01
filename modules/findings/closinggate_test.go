package findings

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
)

// The census of closers (CONTRACT M-3a, "One closing gate"): only gate.go decides that a pair is not affected or that a finding the
// match no longer detects closes. It reads the source, not the behaviour, so a new closing path fails here before any data shows it.

// gateFile is the closing gate's file: the only one that may decide "not affected" or build a closing trigger.
const gateFile = "gate.go"

// censusFile is one source file the census reads: its name (the module's own files by base name, others by path from the repository
// root) and whether it is of package findings itself (its names are unqualified) or imports it (findings.X).
type censusFile struct {
	name string
	file *ast.File
	own  bool
}

// censusResult is what the census found: every closer outside the gate (file:line and what it does), and how many allowed closing
// sites it saw by kind, so a renamed identifier cannot leave the census reading nothing.
type censusResult struct {
	closers []string
	allowed map[string]int
}

// closingCensus reads files and names every place outside gate.go that:
//   - gives a gate decision the state not_affected (GateNotAffected, a GateState conversion, a Decision literal) or a finding's gate
//     answer the close (gateWouldNotAffected, gateWouldExit, gateGone.would);
//   - builds a trigger that closes a finding no longer detected (TrGone) or keeps a close made before the gate (TrRecheck); the
//     state machine itself (transition.go) and the reporting window's exit (window.go, TrGone via outside_window) apart;
//   - settles a check of the box's own "not affected": an advisoryVerdict other than affected, a Check decided by the box whose verdict
//     is not an advisoryVerdict's, a DecidedAdvisory or DecidedStructured set any other way;
//   - returns the matcher's "not affected" (outNotAffected) without a Match whose gate field states what the gate reads.
//
// A comparison or a case of a switch reads a value and is never a closer; a constant's own declaration is not either.
func closingCensus(fset *token.FileSet, files []censusFile) censusResult {
	res := censusResult{allowed: map[string]int{}}
	for _, cf := range files {
		c := census{fset: fset, cf: cf, res: &res}
		c.walk()
	}
	return res
}

type census struct {
	fset  *token.FileSet
	cf    censusFile
	res   *censusResult
	stack []ast.Node
}

func (c *census) flag(n ast.Node, what string) {
	c.res.closers = append(c.res.closers, c.cf.name+":"+strconv.Itoa(c.fset.Position(n.Pos()).Line)+": "+what)
}

func (c *census) walk() {
	ast.Inspect(c.cf.file, func(n ast.Node) bool {
		if n == nil {
			c.stack = c.stack[:len(c.stack)-1]
			return true
		}
		c.visit(n)
		c.stack = append(c.stack, n)
		return true
	})
}

// name is the census name of n: an identifier of package findings in its own files, a findings.X selector in an importer's; "".
func (c *census) name(n ast.Node) string {
	if c.cf.own {
		if id, ok := n.(*ast.Ident); ok {
			return id.Name
		}
		return ""
	}
	if se, ok := n.(*ast.SelectorExpr); ok {
		if x, ok := se.X.(*ast.Ident); ok && x.Name == "findings" {
			return se.Sel.Name
		}
	}
	return ""
}

// parent is the node above the one being visited, depth levels up (1: its parent).
func (c *census) parent(depth int) ast.Node {
	if len(c.stack) < depth {
		return nil
	}
	return c.stack[len(c.stack)-depth]
}

// read says the node being visited (n) is only read: an operand of == or !=, a case of a switch, or the receiver of a String() call
// that is such an operand; or the name a constant or variable declaration gives.
func (c *census) read(n ast.Node) bool {
	p := c.parent(1)
	if se, ok := p.(*ast.SelectorExpr); ok && se.X == n && se.Sel.Name == "String" {
		if call, ok := c.parent(2).(*ast.CallExpr); ok && call.Fun == se {
			n, p = call, c.parent(3)
		}
	}
	switch x := p.(type) {
	case *ast.BinaryExpr:
		return x.Op == token.EQL || x.Op == token.NEQ
	case *ast.CaseClause:
		return slices.Contains(x.List, n.(ast.Expr))
	case *ast.ValueSpec:
		id, ok := n.(*ast.Ident)
		return ok && slices.Contains(x.Names, id)
	}
	return false
}

// litType is the name of a composite literal's type (findings.X in an importer); "".
func (c *census) litType(cl *ast.CompositeLit) string {
	if cl.Type == nil {
		return ""
	}
	return c.name(cl.Type)
}

// field is the value of key in composite literal cl; nil when it does not set it.
func field(cl *ast.CompositeLit, key string) ast.Expr {
	for _, e := range cl.Elts {
		if kv, ok := e.(*ast.KeyValueExpr); ok {
			if k, ok := kv.Key.(*ast.Ident); ok && k.Name == key {
				return kv.Value
			}
		}
	}
	return nil
}

// is says e names one of names (census name: findings.X in an importer); false for nil or any other expression.
func (c *census) is(e ast.Expr, names ...string) bool {
	return e != nil && slices.Contains(names, c.name(e))
}

// literal is the innermost composite literal of type typ the node being visited is a field value of; nil when none.
func (c *census) literal(typ string) *ast.CompositeLit {
	kv, ok := c.parent(1).(*ast.KeyValueExpr)
	if !ok {
		return nil
	}
	cl, ok := c.parent(2).(*ast.CompositeLit)
	if !ok || c.litType(cl) != typ || !slices.Contains(cl.Elts, ast.Expr(kv)) {
		return nil
	}
	return cl
}

func (c *census) visit(n ast.Node) {
	inGate := c.cf.own && c.cf.name == gateFile
	switch x := n.(type) {
	case *ast.CompositeLit:
		switch c.litType(x) {
		case "Decision":
			if !inGate {
				c.flag(x, "builds a Decision outside the gate")
			}
		case "gateGone":
			if !inGate && field(x, "would") != nil {
				c.flag(x, "sets a finding's gate answer outside the gate")
			}
		case "advisoryVerdict":
			if v := field(x, "verdict"); v != nil && !inGate && !c.is(v, "VerdictAffected") {
				c.flag(x, "settles a check other than affected outside the gate")
			}
		case "Check":
			c.check(x)
		}
	case *ast.AssignStmt:
		for i, l := range x.Lhs {
			se, ok := l.(*ast.SelectorExpr)
			if !ok || inGate || !c.cf.own {
				continue
			}
			rhs := x.Rhs[min(i, len(x.Rhs)-1)]
			switch {
			case se.Sel.Name == "would":
				c.flag(x, "sets a finding's gate answer outside the gate")
			case se.Sel.Name == "verdict" && c.is(rhs, "VerdictNotAffected"):
				c.flag(x, "settles a check not affected outside the gate")
			}
		}
	case *ast.CallExpr:
		if c.name(x.Fun) == "GateState" && !inGate {
			c.flag(x, "converts to a gate state outside the gate")
		}
	}
	name := c.name(n)
	if name == "" {
		return
	}
	switch name {
	case "GateNotAffected", "gateWouldNotAffected", "gateWouldExit":
		if c.read(n) {
			return
		}
		if inGate {
			c.res.allowed["not_affected"]++
			return
		}
		c.flag(n, "decides "+name+" outside the gate")
	case "TrGone", "TrRecheck":
		if c.read(n) {
			return
		}
		switch {
		case inGate:
			c.res.allowed[name]++
		case c.cf.own && c.cf.name == "transition.go": // the state machine: the trigger list and the triggers it applies
		case c.cf.own && c.cf.name == "window.go" && name == "TrGone" && c.windowExit():
			c.res.allowed["outside_window"]++
		default:
			c.flag(n, "builds a "+name+" trigger outside the gate")
		}
	case "DecidedAdvisory", "DecidedStructured":
		if c.read(n) || c.literal("Check") != nil && c.parent(1).(*ast.KeyValueExpr).Key.(*ast.Ident).Name == "DecidedBy" {
			return // a Check literal's DecidedBy: check decides
		}
		c.flag(n, "sets "+name+" outside a check's literal")
	case "outNotAffected":
		if c.read(n) {
			return
		}
		if c.gateStated(n) {
			c.res.allowed["outNotAffected"]++
			return
		}
		c.flag(n, "returns outNotAffected without the proofs the gate reads (Match.gate)")
	}
}

// check flags a Check literal decided by the box (DecidedAdvisory, DecidedStructured) whose verdict is not an advisoryVerdict's (its
// verdict field, which only the gate makes "not affected") or affected or unsure; and one whose DecidedBy cannot be read.
func (c *census) check(cl *ast.CompositeLit) {
	by := field(cl, "DecidedBy")
	if by == nil || c.is(by, "DecidedAI") {
		return
	}
	if !c.is(by, "DecidedAdvisory", "DecidedStructured") {
		c.flag(cl, "builds a Check decided by an unread value")
		return
	}
	switch v := field(cl, "Verdict").(type) {
	case *ast.SelectorExpr:
		if v.Sel.Name == "verdict" { // an advisoryVerdict's
			c.res.allowed["check"]++
			return
		}
	case nil:
		return
	}
	if c.is(field(cl, "Verdict"), "VerdictAffected", "VerdictUnsure") {
		return
	}
	c.flag(cl, "settles a check with a verdict the gate did not give")
}

// windowExit says the TrGone being visited is the Kind of a Trigger literal whose Via is ViaOutsideWindow.
func (c *census) windowExit() bool {
	cl := c.literal("Trigger")
	return cl != nil && c.is(field(cl, "Via"), "ViaOutsideWindow")
}

// gateStated says the outNotAffected being visited is the second result of a return whose first is a Match literal with a gate field
// that is not nil, or a variable the function sets once from such a literal.
func (c *census) gateStated(n ast.Node) bool {
	ret, ok := c.parent(1).(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 2 || ast.Node(ret.Results[1]) != n {
		return false
	}
	stated := func(e ast.Expr) bool {
		cl, ok := e.(*ast.CompositeLit)
		if !ok || c.litType(cl) != "Match" {
			return false
		}
		g := field(cl, "gate")
		return g != nil && !c.is(g, "nil")
	}
	if stated(ret.Results[0]) {
		return true
	}
	id, ok := ret.Results[0].(*ast.Ident)
	if !ok {
		return false
	}
	// the nearest statement before the return, in its block or an enclosing one, that sets the variable; nothing between them sets it
	assigns := func(n ast.Node) (set, good bool) {
		ast.Inspect(n, func(n ast.Node) bool {
			if as, ok := n.(*ast.AssignStmt); ok {
				for i, l := range as.Lhs {
					if l, ok := l.(*ast.Ident); ok && l.Name == id.Name {
						set, good = true, len(as.Rhs) == len(as.Lhs) && stated(as.Rhs[i])
					}
				}
			}
			if vs, ok := n.(*ast.ValueSpec); ok && slices.ContainsFunc(vs.Names, func(x *ast.Ident) bool { return x.Name == id.Name }) {
				set = true
			}
			return true
		})
		return set, good
	}
	inner := ast.Node(ret)
	for i := len(c.stack) - 1; i >= 0; i-- {
		var list []ast.Stmt
		switch b := c.stack[i].(type) {
		case *ast.BlockStmt:
			list = b.List
		case *ast.CaseClause:
			list = b.Body
		case *ast.CommClause:
			list = b.Body
		case *ast.FuncDecl, *ast.FuncLit:
			return false
		}
		at := slices.IndexFunc(list, func(st ast.Stmt) bool { return ast.Node(st) == inner })
		for j := at - 1; at >= 0 && j >= 0; j-- {
			if set, good := assigns(list[j]); set {
				return good
			}
		}
		inner = c.stack[i]
	}
	return false
}

// moduleFiles parses the module's own source files (no tests).
func moduleFiles(t *testing.T, fset *token.FileSet) []censusFile {
	t.Helper()
	paths, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	var out []censusFile
	for _, p := range paths {
		if strings.HasSuffix(p, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, p, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, censusFile{name: p, file: f, own: true})
	}
	return out
}

// importerFiles parses every other source file of the repository (no tests, nothing generated under core/api) that imports the module.
func importerFiles(t *testing.T, fset *token.FileSet) []censusFile {
	t.Helper()
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	const self = "github.com/knt048/vedette/modules/findings"
	var out []censusFile
	fsys := os.DirFS(root)
	err = fs.WalkDir(fsys, ".", func(rel string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch {
			case rel == "web", rel == "node_modules", strings.HasPrefix(d.Name(), ".") && rel != ".", rel == "modules/findings",
				rel == "core/api/oas":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(rel, ".go") || strings.HasSuffix(rel, "_test.go") {
			return nil
		}
		src, err := fs.ReadFile(fsys, rel)
		if err != nil {
			return err
		}
		if !strings.Contains(string(src), `"`+self+`"`) {
			return nil
		}
		f, err := parser.ParseFile(fset, rel, src, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		for _, im := range f.Imports {
			if path, _ := strconv.Unquote(im.Path.Value); path == self && (im.Name == nil || im.Name.Name == "findings") {
				out = append(out, censusFile{name: rel, file: f})
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// TestClosingGate_OneCloser is the census: no file of the module but gate.go, and no file of the repository that imports the module,
// decides "not affected" or closes a finding on data.
func TestClosingGate_OneCloser(t *testing.T) {
	fset := token.NewFileSet()
	importers := importerFiles(t, fset)
	if len(importers) == 0 {
		t.Error("the census found no file that imports the module: the walk reads nothing")
	}
	files := append(moduleFiles(t, fset), importers...)
	res := closingCensus(fset, files)
	for _, c := range res.closers {
		t.Errorf("a closer outside the closing gate: %s", c)
	}
	// the census reads something: the gate's own closers and the producers' "not affected" are where it expects them
	for _, k := range []string{"not_affected", "TrGone", "TrRecheck", "outside_window", "check", "outNotAffected"} {
		if res.allowed[k] == 0 {
			t.Errorf("the census saw no allowed %s: an identifier it reads was renamed or moved", k)
		}
	}
}

// TestClosingGate_TheCensusFindsEachCloser feeds the census one closer of each kind it reads, in a file other than gate.go and in an
// importer, and the same code in gate.go (allowed).
func TestClosingGate_TheCensusFindsEachCloser(t *testing.T) {
	cases := []struct {
		name, src string
		own       bool
		gateMay   bool // the same code is allowed in gate.go
	}{
		{"a decision literal", `d := Decision{State: GateUndecided}; _ = d`, true, true},
		{"the state not affected", `var d Decision; d.State = GateNotAffected`, true, true},
		{"a gate state conversion", `var d Decision; d.State = GateState(2)`, true, true},
		{"a gate answer", `g := gateGone{would: "x"}; _ = g`, true, true},
		{"a gate answer set", `var g gateGone; g.would = gateWouldHeld`, true, true},
		{"the close answer", `x := gateWouldNotAffected; _ = x`, true, true},
		{"an exit answer", `x := gateWouldExit; _ = x`, true, true},
		{"a gone trigger", `_ = Trigger{Kind: TrGone, Via: ViaDataCorrected}`, true, true},
		{"a recheck trigger", `_ = Trigger{Kind: TrRecheck}`, true, true},
		{"a trigger kind set", `var tr Trigger; tr.Kind = TrGone`, true, true},
		{"a check verdict", `_ = advisoryVerdict{verdict: VerdictNotAffected}`, true, true},
		{"a check verdict from a variable", `v := ""; _ = advisoryVerdict{verdict: v}`, true, true},
		{"a check verdict set", `var v advisoryVerdict; v.verdict = VerdictNotAffected`, true, true},
		{"a settled check", `_ = Check{DecidedBy: DecidedAdvisory, Verdict: VerdictNotAffected}`, true, false},
		{"a structured check", `_ = Check{DecidedBy: DecidedStructured, Verdict: VerdictNotAffected}`, true, false},
		{"a check decided by a variable", `by := DecidedAI; _ = Check{DecidedBy: by}`, true, false},
		{"a check decided later", `var c Check; c.DecidedBy = DecidedAdvisory`, true, false},
		{"a not-affected step without proofs", `return Match{}, outNotAffected`, true, false},
		{"a not-affected step with a nil gate", `return Match{gate: nil}, outNotAffected`, true, false},
		{"a not-affected step set twice", `m := Match{gate: g}; m = Match{}; return m, outNotAffected`, true, false},
		{"an outcome set", `out := outNotAffected; _ = out`, true, false},
		{"an importer's gone trigger", `_ = findings.Trigger{Kind: findings.TrGone}`, false, false},
		{"an importer's decision", `_ = findings.Decision{}`, false, false},
		{"an importer's state", `var d findings.Decision; d.State = findings.GateNotAffected`, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pkg, name := "findings", "match.go"
			if !tc.own {
				pkg, name = "other", "cmd/other.go"
			}
			src := "package " + pkg + "\nfunc f(g *gateShadow) (Match, outcome) {\n" + tc.src + "\n}\n"
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, name, src, parser.SkipObjectResolution)
			if err != nil {
				t.Fatal(err)
			}
			if res := closingCensus(fset, []censusFile{{name: name, file: f, own: tc.own}}); len(res.closers) == 0 {
				t.Errorf("the census missed %s", tc.name)
			}
			if !tc.own {
				return
			}
			f, err = parser.ParseFile(fset, gateFile, src, parser.SkipObjectResolution)
			if err != nil {
				t.Fatal(err)
			}
			res := closingCensus(fset, []censusFile{{name: gateFile, file: f, own: true}})
			if tc.gateMay && len(res.closers) > 0 {
				t.Errorf("the census flags the gate's own %s: %v", tc.name, res.closers)
			}
			if !tc.gateMay && len(res.closers) == 0 {
				t.Errorf("the census allows %s in the gate", tc.name)
			}
		})
	}
	// what only reads a decision is no closer
	for _, src := range []string{
		`var d Decision; if d.State == GateNotAffected { return Match{}, outNone }`,
		`var d Decision; switch d.State { case GateNotAffected: }`,
		`would := ""; if would == GateNotAffected.String() { return Match{}, outNone }`,
		`var tr Trigger; if tr.Kind == TrGone { return Match{}, outNone }`,
		`return Match{gate: g}, outNotAffected`,
		`m := Match{gate: g}; return m, outNotAffected`,
		`var v advisoryVerdict; _ = Check{DecidedBy: DecidedAdvisory, Verdict: v.verdict}`,
		`_ = Check{DecidedBy: DecidedAI, Verdict: VerdictNotAffected}`,
		`_ = advisoryVerdict{verdict: VerdictAffected}`,
		`var o outcome; if o == outNotAffected { return Match{}, outNone }`,
	} {
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, "match.go", "package findings\nfunc f(g *gateShadow) (Match, outcome) {\n"+src+"\nreturn Match{}, outNone\n}\n", parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		if res := closingCensus(fset, []censusFile{{name: "match.go", file: f, own: true}}); len(res.closers) > 0 {
			t.Errorf("the census flags a read: %s: %v", src, res.closers)
		}
	}
}
