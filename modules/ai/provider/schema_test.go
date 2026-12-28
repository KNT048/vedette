package provider

import (
	"bytes"
	"encoding/json"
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

// rejected are the keywords at least one supported provider's structured output refuses (a 400) in a schema it is sent: Anthropic's
// JSON Schema limitations (numerical, string and array constraints, oneOf, not), OpenAI strict mode's unsupported keywords and the
// bounds its fine-tuned models and many OpenAI-compatible servers refuse. Gemini names none: it ignores what it does not take.
var rejected = []string{
	"minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "multipleOf", "minLength", "maxLength", "pattern", "format",
	"maxItems", "uniqueItems", "contains", "minContains", "maxContains", "minProperties", "maxProperties", "patternProperties",
	"oneOf", "not", "allOf", "if", "then", "else", "dependentRequired", "dependentSchemas", "prefixItems",
}

// encoders are every wire format the box speaks, each with a way to find the output schema in the body it sends.
var encoders = []struct {
	name   string
	encode func(Request) (map[string]any, error)
	schema func(map[string]any) any
}{
	{"anthropic", (&anthropic{model: "m"}).encode, func(b map[string]any) any {
		return b["output_config"].(map[string]any)["format"].(map[string]any)["schema"]
	}},
	{"openai", (&openAI{model: "m"}).encode, func(b map[string]any) any {
		return b["response_format"].(map[string]any)["json_schema"].(map[string]any)["schema"]
	}},
	{"openai-compatible", (&openAI{model: "m", compat: true}).encode, func(b map[string]any) any {
		return b["response_format"].(map[string]any)["json_schema"].(map[string]any)["schema"]
	}},
	{"gemini", (&gemini{model: "m"}).encode, func(b map[string]any) any {
		return b["generationConfig"].(map[string]any)["responseJsonSchema"]
	}},
}

// Every output schema the box sends, found in the code (every provider.Schema literal of the repository and the constants its JSON
// comes from), reaches every provider without a keyword any of them refuses, with every object closed and every property required,
// and with every property it had.
func TestEveryOutputSchemaTheBoxSendsPassesEveryProvider(t *testing.T) {
	sites := schemaSites(t)
	if len(sites) < 12 || !slices.ContainsFunc(sites, func(s schemaSite) bool { return strings.Contains(s.json, `"cpe_vendor"`) }) {
		t.Fatalf("found %d schema sites, want every one of the box (the first-match check's among them): is the scan broken?", len(sites))
	}
	for _, s := range sites {
		t.Logf("%s: %d bytes", s.where, len(s.json))
		var orig any
		if err := json.Unmarshal([]byte(s.json), &orig); err != nil {
			t.Errorf("%s: the schema is not JSON: %v", s.where, err)
			continue
		}
		for _, e := range encoders {
			body, err := e.encode(Request{Messages: []Message{{Role: RoleUser, Text: "q"}}, MaxTokens: 10, Schema: &Schema{Name: "s", JSON: json.RawMessage(s.json)}})
			if err != nil {
				t.Errorf("%s, %s: %v", s.where, e.name, err)
				continue
			}
			raw, _ := e.schema(body).(json.RawMessage)
			var sent any
			if err := json.Unmarshal(raw, &sent); err != nil {
				t.Errorf("%s, %s: the schema sent is not JSON: %v", s.where, e.name, err)
				continue
			}
			for _, p := range checkSent(sent, "$") {
				t.Errorf("%s, %s: %s", s.where, e.name, p)
			}
			if a, b := propertyPaths(orig, ""), propertyPaths(sent, ""); !slices.Equal(a, b) {
				t.Errorf("%s, %s: properties %v became %v", s.where, e.name, a, b)
			}
		}
	}
}

// checkSent lists what a provider would refuse in node: a rejected keyword, minItems above 1, an object not closed or with a property
// not required, anyOf beside type or properties.
func checkSent(node any, path string) []string {
	var out []string
	switch x := node.(type) {
	case map[string]any:
		for _, k := range rejected {
			if _, has := x[k]; has {
				out = append(out, path+": keyword "+k)
			}
		}
		if n, ok := x["minItems"].(float64); ok && n > 1 {
			out = append(out, path+": minItems above 1")
		}
		if _, hasAny := x["anyOf"]; hasAny && (x["type"] != nil || x["properties"] != nil) {
			out = append(out, path+": anyOf beside type or properties")
		}
		if props, ok := x["properties"].(map[string]any); ok || x["type"] == "object" {
			if x["additionalProperties"] != false {
				out = append(out, path+": an object without additionalProperties false")
			}
			req, _ := x["required"].([]any)
			for name := range props {
				if !slices.Contains(req, any(name)) {
					out = append(out, path+": property "+name+" not required")
				}
			}
		}
		for k, v := range x {
			if k != "enum" && k != "const" && k != "default" {
				out = append(out, checkSent(v, path+"."+k)...)
			}
		}
	case []any:
		for i, v := range x {
			out = append(out, checkSent(v, path+"["+strconv.Itoa(i)+"]")...)
		}
	}
	return out
}

// propertyPaths lists every property name of a schema with its path, sorted.
func propertyPaths(node any, path string) []string {
	var out []string
	switch x := node.(type) {
	case map[string]any:
		if props, ok := x["properties"].(map[string]any); ok {
			for name, sub := range props {
				out = append(out, path+"/"+name)
				out = append(out, propertyPaths(sub, path+"/"+name)...)
			}
		}
		for _, k := range []string{"items", "anyOf", "oneOf", "$defs", "definitions"} {
			if v, ok := x[k]; ok {
				out = append(out, propertyPaths(v, path)...)
			}
		}
	case []any:
		for _, v := range x {
			out = append(out, propertyPaths(v, path)...)
		}
	}
	slices.Sort(out)
	return out
}

// The sanitiser keeps the order of the properties (the order the model writes them), turns oneOf into anyOf, closes every object,
// keeps minItems 0 and 1, and says each bound it drops in the description.
func TestOutputSchemaKeepsOrderAndSaysTheBounds(t *testing.T) {
	in := `{"type":"object","properties":{"zeta":{"type":"array","maxItems":20,"minItems":1,"items":{"type":"string","maxLength":24}},` +
		`"alpha":{"type":"integer","minimum":0,"maximum":10,"description":"How many."},"mid":{"oneOf":[{"type":"string"},{"type":"null"}]},` +
		`"obj":{"type":"object","additionalProperties":true,"properties":{"x":{"type":"string","pattern":"^a$"}},"required":["x"]}},` +
		`"required":["zeta","alpha","mid","obj"]}`
	got, err := outputSchema(json.RawMessage(in))
	if err != nil {
		t.Fatal(err)
	}
	want := `{"type":"object","properties":{"zeta":{"type":"array","minItems":1,"items":{"type":"string","description":"At most 24 characters."},` +
		`"description":"At most 20 items."},"alpha":{"type":"integer","description":"How many. At least 0, at most 10."},` +
		`"mid":{"anyOf":[{"type":"string"},{"type":"null"}]},"obj":{"type":"object","properties":{"x":{"type":"string","description":"Matching the pattern \"^a$\"."}},` +
		`"required":["x"],"additionalProperties":false}},"required":["zeta","alpha","mid","obj"],"additionalProperties":false}`
	if string(got) != want {
		t.Errorf("sanitised:\n%s\nwant\n%s", got, want)
	}
	if _, err := outputSchema(json.RawMessage(`[1]`)); err == nil {
		t.Error("a schema that is not an object was taken")
	}
}

// Tool schemas go without strict on every wire format, where each provider takes full JSON Schema: a strict tool would need the
// output sanitiser too, so this fails if one is ever sent.
func TestToolSchemasAreNotStrict(t *testing.T) {
	req := Request{Messages: []Message{{Role: RoleUser, Text: "q"}}, MaxTokens: 10,
		Tools: []ToolDef{{Name: "t", Description: "d", InputSchema: json.RawMessage(`{"type":"object","properties":{"n":{"type":"integer","maximum":5}}}`)}}}
	for _, e := range encoders {
		body, err := e.encode(req)
		if err != nil {
			t.Fatalf("%s: %v", e.name, err)
		}
		b, _ := json.Marshal(body)
		if bytes.Contains(b, []byte(`"strict"`)) {
			t.Errorf("%s sends a strict tool: %s", e.name, b)
		}
	}
}

// ---------- finding every output schema in the code

type schemaSite struct {
	where string // file:line of the provider.Schema literal
	json  string
}

// schemaSites finds every provider.Schema literal of the repository (Schema inside this package) and resolves its JSON to the
// constant strings it can be: a literal, a constant, a local variable only ever set to constants, or a call of a function of the
// package that only returns constants. A JSON built at run time fails the test: it could not be checked here. The form of an answer tool
// (ai.AnswerTool) goes to a model that takes no tools as an output schema: it is checked where the tool is written.
func schemaSites(t *testing.T) []schemaSite {
	t.Helper()
	root := repoRoot(t)
	pkgs := map[string]*pkgSrc{}
	var sites []schemaSite
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case "node_modules", "web", ".git", "testdata", "vendor":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		src, err := os.ReadFile(path) //nolint:gosec // a Go source file of this repository, found by walking its tree
		if err != nil || !bytes.Contains(src, []byte("Schema{")) && !bytes.Contains(src, []byte("AnswerTool{")) {
			return err
		}
		dir := filepath.Dir(path)
		p := pkgs[dir]
		if p == nil {
			p = loadPkg(t, dir)
			pkgs[dir] = p
		}
		f := p.files[path]
		inProvider := f.Name.Name == "provider"
		ast.Inspect(f, func(n ast.Node) bool {
			fn, _ := n.(*ast.FuncDecl)
			if fn != nil {
				ast.Inspect(fn, func(n ast.Node) bool { sites = append(sites, p.site(t, n, fn, inProvider)...); return true })
				return false
			}
			sites = append(sites, p.site(t, n, nil, inProvider)...)
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return sites
}

func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		b, err := os.ReadFile(filepath.Join(dir, "go.mod")) //nolint:gosec // the go.mod of a directory above the test's own
		if err == nil && bytes.Contains(b, []byte("module github.com/knt048/vedette\n")) {
			return dir
		}
		up := filepath.Dir(dir)
		if up == dir {
			t.Fatal("the repository root was not found")
		}
		dir = up
	}
}

type pkgSrc struct {
	fset   *token.FileSet
	files  map[string]*ast.File
	consts map[string]ast.Expr
	funcs  map[string]*ast.FuncDecl
}

func loadPkg(t *testing.T, dir string) *pkgSrc {
	t.Helper()
	p := &pkgSrc{fset: token.NewFileSet(), files: map[string]*ast.File{}, consts: map[string]ast.Expr{}, funcs: map[string]*ast.FuncDecl{}}
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		path := filepath.Join(dir, e.Name())
		f, err := parser.ParseFile(p.fset, path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		p.files[path] = f
		for _, d := range f.Decls {
			switch d := d.(type) {
			case *ast.GenDecl:
				if d.Tok != token.CONST {
					continue
				}
				for _, s := range d.Specs {
					vs := s.(*ast.ValueSpec)
					for i, n := range vs.Names {
						if i < len(vs.Values) {
							p.consts[n.Name] = vs.Values[i]
						}
					}
				}
			case *ast.FuncDecl:
				if d.Recv == nil {
					p.funcs[d.Name.Name] = d
				}
			}
		}
	}
	return p
}

// site resolves n when it is a Schema literal, or that of an answer tool: one site per constant its JSON can be.
func (p *pkgSrc) site(t *testing.T, n ast.Node, fn *ast.FuncDecl, inProvider bool) []schemaSite {
	cl, ok := n.(*ast.CompositeLit)
	if !ok {
		return nil
	}
	field := "JSON"
	switch ty := cl.Type.(type) {
	case *ast.SelectorExpr:
		if x, ok := ty.X.(*ast.Ident); !ok || x.Name != "provider" || ty.Sel.Name != "Schema" {
			return nil
		}
	case *ast.Ident:
		switch {
		case inProvider && ty.Name == "Schema":
		case !inProvider && ty.Name == "AnswerTool":
			field = "Schema"
		default:
			return nil
		}
	default:
		return nil
	}
	where := p.fset.Position(cl.Pos()).String()
	for _, el := range cl.Elts {
		kv, ok := el.(*ast.KeyValueExpr)
		if k, isID := kv.Key.(*ast.Ident); !ok || !isID || k.Name != field {
			continue
		}
		v := kv.Value
		if x, ok := v.(*ast.SelectorExpr); ok && field == "JSON" && x.Sel.Name == "Schema" { // of an answer tool
			return nil
		}
		if c, ok := v.(*ast.CallExpr); ok && len(c.Args) == 1 { // json.RawMessage(x)
			v = c.Args[0]
		}
		vals, ok := p.resolve(v, fn, 0)
		if !ok {
			t.Errorf("%s: the schema's JSON is built at run time; make it a constant so this test checks it", where)
			return nil
		}
		out := make([]schemaSite, 0, len(vals))
		for _, s := range vals {
			out = append(out, schemaSite{where: where, json: s})
		}
		return out
	}
	t.Errorf("%s: a schema without its %s", where, field)
	return nil
}

// resolve is the constant strings e can be in fn.
func (p *pkgSrc) resolve(e ast.Expr, fn *ast.FuncDecl, depth int) ([]string, bool) {
	if depth > 8 {
		return nil, false
	}
	if s, ok := p.constant(e, 0); ok {
		return []string{s}, true
	}
	switch x := e.(type) {
	case *ast.Ident: // a local variable: every value it is set to
		if fn == nil {
			return nil, false
		}
		var vals []string
		ok, found := true, false
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			as, isAssign := n.(*ast.AssignStmt)
			if !isAssign {
				return true
			}
			for i, l := range as.Lhs {
				if id, isID := l.(*ast.Ident); isID && id.Name == x.Name {
					found = true
					if len(as.Rhs) != len(as.Lhs) {
						ok = false
						continue
					}
					v, vok := p.resolve(as.Rhs[i], fn, depth+1)
					ok = ok && vok
					vals = append(vals, v...)
				}
			}
			return true
		})
		return vals, ok && found
	case *ast.CallExpr: // a function of the package: every value it returns
		id, isID := x.Fun.(*ast.Ident)
		f := p.funcs[func() string {
			if isID {
				return id.Name
			}
			return ""
		}()]
		if f == nil {
			return nil, false
		}
		var vals []string
		ok, found := true, false
		ast.Inspect(f.Body, func(n ast.Node) bool {
			if r, isRet := n.(*ast.ReturnStmt); isRet && len(r.Results) == 1 {
				found = true
				v, vok := p.resolve(r.Results[0], f, depth+1)
				ok = ok && vok
				vals = append(vals, v...)
			}
			return true
		})
		return vals, ok && found
	}
	return nil, false
}

// constant is the value of a constant string expression of the package.
func (p *pkgSrc) constant(e ast.Expr, depth int) (string, bool) {
	if depth > 16 {
		return "", false
	}
	switch x := e.(type) {
	case *ast.BasicLit:
		if x.Kind != token.STRING {
			return "", false
		}
		s, err := strconv.Unquote(x.Value)
		return s, err == nil
	case *ast.ParenExpr:
		return p.constant(x.X, depth+1)
	case *ast.BinaryExpr:
		if x.Op != token.ADD {
			return "", false
		}
		a, ok1 := p.constant(x.X, depth+1)
		b, ok2 := p.constant(x.Y, depth+1)
		return a + b, ok1 && ok2
	case *ast.Ident:
		if c, ok := p.consts[x.Name]; ok {
			return p.constant(c, depth+1)
		}
	}
	return "", false
}
