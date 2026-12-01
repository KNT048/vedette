package closinggate

import (
	"go/ast"
	"go/constant"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The census of closers (CONTRACT M-3b, "One closing gate"): only gate.go decides that a pair is not affected or that a finding the
// match no longer detects closes. It reads the source, not the behaviour, so a new closing path fails here before any data shows it.
// The source is type-checked (go/types, with every import but findings itself left empty), so a closer is found by its type and its
// constant value whatever it is written as: a named constant, a literal ("gone", 2), a conversion, arithmetic, a type alias, a keyed
// or unkeyed composite literal, a field set one by one or through a pointer.

const findingsPath = "github.com/knt048/vedette/modules/findings"

// gateFile is the closing gate's file: the only one that may decide "not affected" or build a closing trigger.
const gateFile = "gate.go"

// closer is one place outside the gate that decides "not affected" or closes: its file, line, function and what it does.
type closer struct {
	file string
	line int
	fn   string
	what string
}

func (c closer) String() string {
	return c.file + ":" + strconv.Itoa(c.line) + " (" + c.fn + "): " + c.what
}

// censusResult is what the census found: every closer outside the gate, and how many allowed closing sites it saw by kind, so a
// renamed identifier cannot leave the census reading nothing.
type censusResult struct {
	closers []closer
	allowed map[string]int
}

// watched is what the census looks for, read from package findings's own declarations.
type watched struct {
	gateState, triggerKind, outcome    types.Type // the closing values' types
	notAffected, gone, recheck, outNA  constant.Value
	decision, gateGone, verdict, check types.Type
	trigger, match                     types.Type
	fields                             map[*types.Var]string // fields a closer writes, by "Type.field"
	checkVerdict                       *types.Var            // advisoryVerdict.verdict: the only source of a settled check's verdict
}

func lookupType(t *testing.T, pkg *types.Package, name string) types.Type {
	t.Helper()
	tn, ok := pkg.Scope().Lookup(name).(*types.TypeName)
	if !ok {
		t.Fatalf("package findings has no type %s: the census reads nothing", name)
	}
	return tn.Type()
}

func lookupConst(t *testing.T, pkg *types.Package, name string) constant.Value {
	t.Helper()
	c, ok := pkg.Scope().Lookup(name).(*types.Const)
	if !ok {
		t.Fatalf("package findings has no constant %s: the census reads nothing", name)
	}
	return c.Val()
}

func watch(t *testing.T, pkg *types.Package) *watched {
	t.Helper()
	w := &watched{
		gateState: lookupType(t, pkg, "GateState"), triggerKind: lookupType(t, pkg, "TriggerKind"), outcome: lookupType(t, pkg, "outcome"),
		notAffected: lookupConst(t, pkg, "GateNotAffected"), gone: lookupConst(t, pkg, "TrGone"), recheck: lookupConst(t, pkg, "TrRecheck"),
		outNA:    lookupConst(t, pkg, "outNotAffected"),
		decision: lookupType(t, pkg, "Decision"), gateGone: lookupType(t, pkg, "gateGone"), verdict: lookupType(t, pkg, "advisoryVerdict"),
		check: lookupType(t, pkg, "Check"), trigger: lookupType(t, pkg, "Trigger"), match: lookupType(t, pkg, "Match"),
		fields: map[*types.Var]string{},
	}
	for typ, names := range map[string][]string{"Decision": {"State"}, "Trigger": {"Kind"}, "Match": {"gate"}, "gateGone": {"would"},
		"advisoryVerdict": {"verdict"}, "Check": {"DecidedBy", "Verdict"}} {
		st := lookupType(t, pkg, typ).Underlying().(*types.Struct)
		for _, n := range names {
			i := slices.IndexFunc(fieldsOf(st), func(f *types.Var) bool { return f.Name() == n })
			if i < 0 {
				t.Fatalf("%s has no field %s: the census reads nothing", typ, n)
			}
			w.fields[st.Field(i)] = typ + "." + n
			if typ == "advisoryVerdict" {
				w.checkVerdict = st.Field(i)
			}
		}
	}
	return w
}

func fieldsOf(st *types.Struct) []*types.Var {
	out := make([]*types.Var, st.NumFields())
	for i := range out {
		out[i] = st.Field(i)
	}
	return out
}

// emptyImporter gives every import an empty package, except findings itself (the package the census checked first): the census
// needs the types findings declares, not those of its dependencies, and the checker goes on past what it cannot resolve.
type emptyImporter struct{ findings *types.Package }

func (im emptyImporter) Import(p string) (*types.Package, error) {
	if p == findingsPath && im.findings != nil {
		return im.findings, nil
	}
	name := path.Base(p)
	if strings.HasPrefix(name, "v") && strings.Trim(name[1:], "0123456789") == "" && path.Dir(p) != "." {
		name = path.Base(path.Dir(p)) // a major version suffix: the package is named by the element before it
	}
	pkg := types.NewPackage(p, strings.ReplaceAll(name, "-", ""))
	pkg.MarkComplete()
	return pkg, nil
}

// check type-checks files as package pkgPath; errors (what an empty import leaves unresolved) are expected and ignored.
func check(fset *token.FileSet, pkgPath string, files []*ast.File, findings *types.Package) (*types.Package, *types.Info) {
	info := &types.Info{Types: map[ast.Expr]types.TypeAndValue{}, Uses: map[*ast.Ident]types.Object{}, Defs: map[*ast.Ident]types.Object{},
		Selections: map[*ast.SelectorExpr]*types.Selection{}}
	conf := types.Config{Importer: emptyImporter{findings: findings}, Error: func(error) {}, FakeImportC: true}
	pkg, _ := conf.Check(pkgPath, fset, files, info) // the errors are the unresolved imports'
	return pkg, info
}

// censusPkg is one checked package the census reads: its files by name (base name in findings, repository path elsewhere) and
// whether it is findings itself.
type censusPkg struct {
	names []string
	files []*ast.File
	info  *types.Info
	own   bool
}

// closingCensus names every place outside gate.go that:
//   - gives a gate decision the state not affected, or a trigger the kind gone or recheck, or the matcher's outcome "not affected",
//     by any expression of that type and value, or converts to one of those types; a comparison or a switch case only reads it, a
//     constant declaration only names it;
//   - builds a Decision, or a gateGone with an answer, or writes Decision.State, Trigger.Kind, Match.gate, gateGone.would,
//     advisoryVerdict.verdict, Check.DecidedBy or Check.Verdict (directly or through a pointer; a database row's Scan apart);
//   - settles a check of the box's own other than through the gate: an advisoryVerdict other than affected, a Check decided by the box
//     whose verdict is not an advisoryVerdict's verdict;
//   - returns the matcher's "not affected" without a Match whose gate field states what the gate reads.
//
// Allowed beside gate.go: the reporting window's exit (window.go, a Trigger whose Via is outside_window), the trigger list of the
// state machine (transition.go, TriggerKinds), and a producer's return of "not affected" with its proofs.
func closingCensus(fset *token.FileSet, w *watched, pkgs []censusPkg) censusResult {
	res := censusResult{allowed: map[string]int{}}
	for _, p := range pkgs {
		for i, f := range p.files {
			c := &census{fset: fset, w: w, info: p.info, name: p.names[i], own: p.own, res: &res}
			c.walk(f)
		}
	}
	return res
}

type census struct {
	fset  *token.FileSet
	w     *watched
	info  *types.Info
	name  string
	own   bool
	res   *censusResult
	stack []ast.Node
}

func (c *census) inGate() bool { return c.own && c.name == gateFile }

func (c *census) fn() string {
	for i := len(c.stack) - 1; i >= 0; i-- {
		if f, ok := c.stack[i].(*ast.FuncDecl); ok {
			return f.Name.Name
		}
	}
	return "declaration"
}

func (c *census) flag(n ast.Node, what string) {
	if c.inGate() {
		return
	}
	c.res.closers = append(c.res.closers, closer{file: c.name, line: c.fset.Position(n.Pos()).Line, fn: c.fn(), what: what})
}

func (c *census) walk(f *ast.File) {
	ast.Inspect(f, func(n ast.Node) bool {
		if n == nil {
			c.stack = c.stack[:len(c.stack)-1]
			return true
		}
		c.visit(n)
		c.stack = append(c.stack, n)
		return true
	})
}

// parent is the node above the one being visited, depth levels up (1: its parent), past parentheses.
func (c *census) parent(depth int) ast.Node {
	for i := len(c.stack) - 1; i >= 0; i-- {
		if _, ok := c.stack[i].(*ast.ParenExpr); ok {
			continue
		}
		if depth--; depth == 0 {
			return c.stack[i]
		}
	}
	return nil
}

// is says type t is the watched type want (an alias resolves to the type it names).
func is(t, want types.Type) bool { return t != nil && types.Identical(t, want) }

// closing is the kind of closing value expression e has ("" when none): the gate's not affected, the trigger gone or recheck, the
// matcher's not affected.
func (c *census) closing(e ast.Expr) string {
	tv, ok := c.info.Types[e]
	if !ok || tv.Value == nil {
		return ""
	}
	switch {
	case is(tv.Type, c.w.gateState) && constant.Compare(tv.Value, token.EQL, c.w.notAffected):
		return "not_affected"
	case is(tv.Type, c.w.triggerKind) && constant.Compare(tv.Value, token.EQL, c.w.gone):
		return "TrGone"
	case is(tv.Type, c.w.triggerKind) && constant.Compare(tv.Value, token.EQL, c.w.recheck):
		return "TrRecheck"
	case is(tv.Type, c.w.outcome) && constant.Compare(tv.Value, token.EQL, c.w.outNA):
		return "outNotAffected"
	}
	return ""
}

// read says the expression being visited (n) is only read: an operand of == or !=, a case of a switch, or the receiver of a String()
// call that is such an operand.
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
		return slices.ContainsFunc(x.List, func(e ast.Expr) bool { return ast.Node(unparen(e)) == n })
	}
	return false
}

func unparen(e ast.Expr) ast.Expr {
	for {
		p, ok := e.(*ast.ParenExpr)
		if !ok {
			return e
		}
		e = p.X
	}
}

// declared says the node being visited is inside a constant declaration (it names a value, it does not use it) or the state machine's
// list of trigger kinds (transition.go, TriggerKinds).
func (c *census) declared() bool {
	for i := len(c.stack) - 1; i >= 0; i-- {
		switch d := c.stack[i].(type) {
		case *ast.GenDecl:
			return d.Tok == token.CONST
		case *ast.ValueSpec:
			if c.own && c.name == "transition.go" && len(d.Names) == 1 && d.Names[0].Name == "TriggerKinds" {
				return true
			}
		case *ast.FuncDecl, *ast.FuncLit:
			return false
		}
	}
	return false
}

// fieldValues is composite literal cl's value of each field of struct st it sets, keyed or unkeyed.
func fieldValues(cl *ast.CompositeLit, st *types.Struct) map[string]ast.Expr {
	out := map[string]ast.Expr{}
	for i, e := range cl.Elts {
		if kv, ok := e.(*ast.KeyValueExpr); ok {
			if k, ok := kv.Key.(*ast.Ident); ok {
				out[k.Name] = kv.Value
			}
			continue
		}
		if i < st.NumFields() {
			out[st.Field(i).Name()] = e
		}
	}
	return out
}

// literalOf is the composite literal of a watched struct type the node being visited is a field value of, and that struct; nil when
// none.
func (c *census) literalOf(n ast.Node, want types.Type) (*ast.CompositeLit, map[string]ast.Expr) {
	p := c.parent(1)
	if kv, ok := p.(*ast.KeyValueExpr); ok && kv.Value == n {
		p = c.parent(2)
	}
	cl, ok := p.(*ast.CompositeLit)
	if !ok || !is(c.info.Types[cl].Type, want) {
		return nil, nil
	}
	return cl, fieldValues(cl, want.Underlying().(*types.Struct))
}

func (c *census) constString(e ast.Expr) (string, bool) {
	tv, ok := c.info.Types[e]
	if e == nil || !ok || tv.Value == nil || tv.Value.Kind() != constant.String {
		return "", false
	}
	return constant.StringVal(tv.Value), true
}

// watchedField is the watched field selector e names ("" when none).
func (c *census) watchedField(e ast.Expr) string {
	se, ok := unparen(e).(*ast.SelectorExpr)
	if !ok {
		return ""
	}
	sel, ok := c.info.Selections[se]
	if !ok {
		return ""
	}
	v, _ := sel.Obj().(*types.Var)
	return c.w.fields[v]
}

func (c *census) visit(n ast.Node) {
	switch x := n.(type) {
	case *ast.CompositeLit:
		c.literal(x)
	case *ast.AssignStmt:
		for _, l := range x.Lhs {
			if f := c.watchedField(l); f != "" {
				c.flag(x, "writes "+f+" outside the gate")
			}
		}
	case *ast.IncDecStmt:
		if f := c.watchedField(x.X); f != "" {
			c.flag(x, "writes "+f+" outside the gate")
		}
	case *ast.UnaryExpr:
		if f := c.watchedField(x.X); f != "" && x.Op == token.AND && !c.scanned() {
			c.flag(x, "takes the address of "+f+" outside the gate")
		}
	case *ast.CallExpr:
		if tv, ok := c.info.Types[x.Fun]; ok && tv.IsType() && !c.declared() &&
			(is(tv.Type, c.w.gateState) || is(tv.Type, c.w.triggerKind) || is(tv.Type, c.w.outcome)) {
			c.flag(x, "converts to "+types.TypeString(tv.Type, nil)+" outside the gate")
		}
	}
	e, ok := n.(ast.Expr)
	if !ok {
		return
	}
	kind := c.closing(e)
	if kind == "" || c.read(e) || c.declared() {
		return
	}
	if p, ok := c.info.Types[c.parentExpr()]; ok && p.Value != nil && c.closing(c.parentExpr()) != "" {
		return // part of a larger closing expression, flagged as a whole
	}
	switch {
	case c.inGate():
		c.res.allowed[kind]++
	case kind == "TrGone" && c.own && c.name == "window.go" && c.windowExit(e):
		c.res.allowed["outside_window"]++
	case kind == "outNotAffected" && c.gateStated(e):
		c.res.allowed["outNotAffected"]++
	case kind == "outNotAffected":
		c.flag(e, "returns the matcher's not affected without the proofs the gate reads (Match.gate)")
	default:
		c.flag(e, "decides "+kind+" outside the gate")
	}
}

// parentExpr is the expression above the node being visited; nil when its parent is no expression.
func (c *census) parentExpr() ast.Expr {
	e, _ := c.parent(1).(ast.Expr)
	return e
}

// scanned says the address being visited is an argument of a Scan call: a stored row read back, written only from a Check the
// census reads.
func (c *census) scanned() bool {
	call, ok := c.parent(1).(*ast.CallExpr)
	if !ok {
		return false
	}
	se, ok := call.Fun.(*ast.SelectorExpr)
	return ok && se.Sel.Name == "Scan"
}

func (c *census) literal(cl *ast.CompositeLit) {
	t := c.info.Types[cl].Type
	switch {
	case is(t, c.w.decision):
		c.flag(cl, "builds a Decision outside the gate")
	case is(t, c.w.gateGone):
		if fieldValues(cl, t.Underlying().(*types.Struct))["would"] != nil {
			c.flag(cl, "gives a finding's gate answer outside the gate")
		}
	case is(t, c.w.verdict):
		v := fieldValues(cl, t.Underlying().(*types.Struct))["verdict"]
		if s, ok := c.constString(v); v != nil && (!ok || s != "affected") {
			c.flag(cl, "settles a check other than affected outside the gate")
		}
	case is(t, c.w.check):
		c.checkLiteral(cl, fieldValues(cl, t.Underlying().(*types.Struct)))
	}
}

// checkLiteral flags a Check decided by the box (advisory, structured) whose verdict is neither an advisoryVerdict's verdict nor
// affected or unsure, and one whose DecidedBy is no constant.
func (c *census) checkLiteral(cl *ast.CompositeLit, fv map[string]ast.Expr) {
	by, set := fv["DecidedBy"], fv["DecidedBy"] != nil
	s, ok := c.constString(by)
	switch {
	case !set || ok && s == "ai":
		return
	case !ok:
		c.flag(cl, "builds a Check decided by a value the census cannot read")
		return
	}
	v := fv["Verdict"]
	if v == nil {
		return
	}
	if se, ok := unparen(v).(*ast.SelectorExpr); ok {
		if sel, ok := c.info.Selections[se]; ok && sel.Obj() == c.w.checkVerdict {
			c.res.allowed["check"]++
			return
		}
	}
	if s, ok := c.constString(v); ok && (s == "affected" || s == "unsure") {
		return
	}
	c.flag(cl, "settles a check with a verdict the gate did not give")
}

// windowExit says the TrGone being visited is the Kind of a Trigger literal whose Via is outside_window.
func (c *census) windowExit(n ast.Expr) bool {
	cl, fv := c.literalOf(n, c.w.trigger)
	if cl == nil || fv["Kind"] != n {
		return false
	}
	s, ok := c.constString(fv["Via"])
	return ok && s == "outside_window"
}

// gateStated says the outNotAffected being visited is the second result of a return whose first is a Match literal with a gate field
// that is not nil, or a variable last set (in its block or an enclosing one, nothing between setting it) from such a literal.
func (c *census) gateStated(n ast.Expr) bool {
	ret, ok := c.parent(1).(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 2 || ast.Node(unparen(ret.Results[1])) != n {
		return false
	}
	stated := func(e ast.Expr) bool {
		cl, ok := unparen(e).(*ast.CompositeLit)
		if !ok || !is(c.info.Types[cl].Type, c.w.match) {
			return false
		}
		g := fieldValues(cl, c.w.match.Underlying().(*types.Struct))["gate"]
		return g != nil && !c.info.Types[g].IsNil()
	}
	if stated(ret.Results[0]) {
		return true
	}
	id, ok := unparen(ret.Results[0]).(*ast.Ident)
	if !ok {
		return false
	}
	obj := c.info.Uses[id]
	assigns := func(n ast.Node) (set, good bool) {
		ast.Inspect(n, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.AssignStmt:
				for i, l := range x.Lhs {
					if l, ok := l.(*ast.Ident); ok && (c.info.Defs[l] == obj || c.info.Uses[l] == obj) {
						set, good = true, len(x.Rhs) == len(x.Lhs) && stated(x.Rhs[i])
					}
				}
			case *ast.ValueSpec:
				if slices.ContainsFunc(x.Names, func(l *ast.Ident) bool { return c.info.Defs[l] == obj }) {
					set = true
				}
			case *ast.UnaryExpr: // its address taken: it may be set anywhere
				if l, ok := x.X.(*ast.Ident); ok && x.Op == token.AND && c.info.Uses[l] == obj {
					set, good = true, false
				}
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

// findingsSource parses the source files of package findings (no tests), and extra files beside them (the self-test's probes).
func findingsSource(t *testing.T, fset *token.FileSet, extra map[string]string) ([]string, []*ast.File) {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join("..", "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	var files []*ast.File
	for _, p := range paths {
		if strings.HasSuffix(p, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, p, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		names, files = append(names, filepath.Base(p)), append(files, f)
	}
	for _, name := range slices.Sorted(maps.Keys(extra)) {
		f, err := parser.ParseFile(fset, name, extra[name], parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		names, files = append(names, name), append(files, f)
	}
	return names, files
}

// importerSource parses every other source file of the repository (no tests, nothing generated under core/api/oas, the census
// itself apart) that imports findings, under any name, grouped by directory: a subpackage of findings is read as an importer too.
func importerSource(t *testing.T, fset *token.FileSet) map[string][]*ast.File {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]*ast.File{}
	fsys := os.DirFS(root)
	err = fs.WalkDir(fsys, ".", func(rel string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch {
			case rel == "web", rel == "node_modules", strings.HasPrefix(d.Name(), ".") && rel != ".", rel == "core/api/oas",
				rel == "modules/findings/closinggate", d.Name() == "testdata":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(rel, ".go") || strings.HasSuffix(rel, "_test.go") || path.Dir(rel) == "modules/findings" {
			return nil
		}
		src, err := fs.ReadFile(fsys, rel)
		if err != nil {
			return err
		}
		if !strings.Contains(string(src), `"`+findingsPath+`"`) {
			return nil
		}
		f, err := parser.ParseFile(fset, rel, src, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		if slices.ContainsFunc(f.Imports, func(im *ast.ImportSpec) bool { p, _ := strconv.Unquote(im.Path.Value); return p == findingsPath }) {
			out[path.Dir(rel)] = append(out[path.Dir(rel)], f)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// runCensus checks findings (with extra probe files) and the importers (with extra probe packages) and takes the census.
func runCensus(t *testing.T, extra map[string]string, importers map[string][]*ast.File, fset *token.FileSet) censusResult {
	t.Helper()
	names, files := findingsSource(t, fset, extra)
	pkg, info := check(fset, findingsPath, files, nil)
	w := watch(t, pkg)
	pkgs := []censusPkg{{names: names, files: files, info: info, own: true}}
	for _, dir := range slices.Sorted(maps.Keys(importers)) {
		files := importers[dir]
		_, info := check(fset, "github.com/knt048/vedette/"+dir, files, pkg)
		var ns []string
		for _, f := range files {
			ns = append(ns, fset.Position(f.Pos()).Filename)
		}
		pkgs = append(pkgs, censusPkg{names: ns, files: files, info: info})
	}
	return closingCensus(fset, w, pkgs)
}

// TestClosingGate_OneCloser is the census: no file of the module but gate.go, and no file of the repository that imports the module,
// decides "not affected" or closes a finding on data.
func TestClosingGate_OneCloser(t *testing.T) {
	fset := token.NewFileSet()
	importers := importerSource(t, fset)
	if len(importers) == 0 {
		t.Error("the census found no package that imports the module: the walk reads nothing")
	}
	res := runCensus(t, nil, importers, fset)
	for _, c := range res.closers {
		t.Errorf("a closer outside the closing gate: %s", c)
	}
	// the census reads something: the gate's own closers and the producers' "not affected" are where it expects them
	for _, k := range []string{"not_affected", "TrGone", "TrRecheck", "outside_window", "check", "outNotAffected"} {
		if res.allowed[k] == 0 {
			t.Errorf("the census saw no allowed %s: what it reads was renamed or moved", k)
		}
	}
}

// probes are closers, one function each (zz…): every one must be flagged outside the gate, whatever it is written as. readProbes
// only read a decision: none may be flagged.
const probes = `package findings

import "time"

type zzDec = Decision

func zzDecisionLiteral() Decision                 { return Decision{State: GateNotAffected} }
func zzStateConstant(d Decision) Decision         { d.State = GateNotAffected; return d }
func zzStateNumber(d Decision) Decision           { d.State = 2; return d }
func zzStateArith(d Decision) Decision            { d.State = GateAffected + 1; return d }
func zzStateIncrement(d Decision) Decision        { d.State++; return d }
func zzStateConversion(n int) GateState           { return GateState(n) }
func zzAlias() zzDec                              { return zzDec{State: 2} }
func zzStatePointer(d *Decision)                  { p := &d.State; *p = 2 }
func zzGateAnswer() gateGone                      { return gateGone{would: gateWouldExit} }
func zzGateAnswerUnkeyed() gateGone               { return gateGone{"d", "l", "c", "v", "exit", "", "", false, ""} }
func zzGateAnswerSet(g gateGone) gateGone         { g.would = "not_affected"; return g }
func zzGateAnswerPointer(g *gateGone)             { p := &g.would; *p = "exit" }
func zzVerdict() advisoryVerdict                  { return advisoryVerdict{verdict: VerdictNotAffected} }
func zzVerdictPositional() advisoryVerdict        { return advisoryVerdict{VerdictNotAffected, "q", "u"} }
func zzVerdictString() advisoryVerdict            { return advisoryVerdict{"not_affected", "q", "u"} }
func zzVerdictVariable(s string) advisoryVerdict  { return advisoryVerdict{verdict: s} }
func zzVerdictSet(v advisoryVerdict) advisoryVerdict { v.verdict = VerdictNotAffected; return v }
func zzCheckSettled() Check                       { return Check{DecidedBy: DecidedAdvisory, Verdict: VerdictNotAffected} }
func zzCheckStructured() Check                    { return Check{DecidedBy: "structured", Verdict: "not_affected"} }
func zzCheckDecidedBy(by string) Check            { return Check{DecidedBy: by} }
func zzCheckDecidedLater(c Check) Check           { c.DecidedBy = DecidedAdvisory; return c }
func zzCheckVerdictLater(c Check) Check           { c.Verdict = VerdictNotAffected; return c }
func zzKindConstant(now time.Time) Trigger        { return Trigger{Kind: TrGone, At: now, Via: ViaDataCorrected} }
func zzKindString(now time.Time) Trigger          { return Trigger{Kind: "gone", At: now, Via: ViaDataCorrected} }
func zzKindConversion(now time.Time) Trigger      { return Trigger{Kind: TriggerKind("recheck"), At: now} }
func zzKindVariable() TriggerKind                 { var k = TriggerKind("gone"); return k }
func zzKindField(now time.Time) Trigger {
	var t Trigger
	t.Kind, t.At, t.Via = TriggerKind("gone"), now, ViaDataCorrected
	return t
}
func zzKindUntyped() Trigger                      { var t Trigger; t.Kind = "recheck"; return t }
func zzKindWindowWithoutVia() Trigger             { return Trigger{Kind: TrGone} }
func zzOutcomeBare() (Match, outcome)             { return Match{}, outNotAffected }
func zzOutcomeConversion(m Match) (Match, outcome) { return m, outcome(4) }
func zzOutcomeNumber(m Match) (Match, outcome)    { return m, 4 }
func zzOutcomeNilGate() (Match, outcome)          { return Match{gate: nil}, outNotAffected }
func zzOutcomeVariable() outcome                  { out := outNotAffected; return out }
func zzOutcomeSetTwice(g *gateShadow) (Match, outcome) {
	m := Match{gate: g}
	m = Match{}
	return m, outNotAffected
}
func zzOutcomeGateCleared() (Match, outcome) {
	m := Match{gate: &gateShadow{}}
	m.gate = nil
	return m, outNotAffected
}
`

const readProbes = `package findings

func zzReadState(d Decision) bool          { return d.State == GateNotAffected }
func zzReadSwitch(d Decision) int          { switch d.State { case GateNotAffected: return 1 }; return 0 }
func zzReadString(s string) bool           { return s == GateNotAffected.String() }
func zzReadKind(t Trigger) bool            { return t.Kind == TrGone || (t.Kind) != TrRecheck }
func zzReadOutcome(o outcome) bool         { return o == outNotAffected }
func zzProducer(g *gateShadow) (Match, outcome) { return Match{gate: g}, outNotAffected }
func zzProducerVariable(g *gateShadow) (Match, outcome) { m := Match{gate: g}; return m, outNotAffected }
func zzCheckFromGate(v advisoryVerdict) Check { return Check{DecidedBy: DecidedAdvisory, Verdict: v.verdict} }
func zzCheckAI() Check                     { return Check{DecidedBy: DecidedAI, Verdict: VerdictNotAffected} }
func zzAffected() advisoryVerdict          { return advisoryVerdict{verdict: VerdictAffected} }
func zzHeld() Trigger                      { return Trigger{Kind: TrHeld, Cause: CauseNoProof} }
const zzNamed = TrGone
`

// importerProbes are closers in another package, which imports findings under another name.
const importerProbes = `package other

import fnd "github.com/knt048/vedette/modules/findings"

func zzImportedKind() fnd.Trigger      { return fnd.Trigger{Kind: "gone"} }
func zzImportedConstant() fnd.Trigger  { return fnd.Trigger{Kind: fnd.TrRecheck} }
func zzImportedDecision() fnd.Decision { return fnd.Decision{} }
func zzImportedState(d fnd.Decision) fnd.Decision { d.State = fnd.GateNotAffected; return d }
func zzImportedRead(d fnd.Decision) bool { return d.State == fnd.GateNotAffected }
`

// TestClosingGate_TheCensusFindsEachCloser adds probe files to package findings and to an importer: every closer probe is flagged,
// no read is, and the same closers in gate.go are allowed.
func TestClosingGate_TheCensusFindsEachCloser(t *testing.T) {
	fset := token.NewFileSet()
	imp, err := parser.ParseFile(fset, "cmd/other/other.go", importerProbes, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	res := runCensus(t, map[string]string{"zz_probe.go": probes, "zz_read.go": readProbes}, map[string][]*ast.File{"cmd/other": {imp}}, fset)
	flagged := map[string]bool{}
	for _, c := range res.closers {
		flagged[c.fn] = true
		if c.file == "zz_read.go" || c.fn == "zzImportedRead" {
			t.Errorf("the census flags a read: %s", c)
		}
		if !strings.HasPrefix(c.fn, "zz") {
			t.Errorf("a closer outside the closing gate: %s", c)
		}
	}
	for _, src := range []string{probes, importerProbes} {
		f, err := parser.ParseFile(token.NewFileSet(), "", src, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			if fd, ok := d.(*ast.FuncDecl); ok && fd.Name.Name != "zzImportedRead" && !flagged[fd.Name.Name] {
				t.Errorf("the census misses %s", fd.Name.Name)
			}
		}
	}
	// the gate's own closers are allowed: the same probes as gate.go flag nothing but what no file may do
	gateRes := runCensus(t, map[string]string{gateFile: probes}, nil, token.NewFileSet())
	for _, c := range gateRes.closers {
		t.Errorf("the census flags in the gate: %s", c)
	}
}
