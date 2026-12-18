// Package apischema checks a handler's Go answer against the answer api/openapi.json declares, from a test.
//
// A handler that keeps its own structs answers by converting them, through their JSON form, into the generated type
// (core/api/apijson). That conversion refuses what the schema does not allow, but it cannot see a property the schema declares and
// the Go struct has no field for: an optional one is simply absent, and the page that reads it shows nothing. The web's mocks fill
// every declared property, so the web tests pass too. Missing walks the declared schema and the Go type side by side and names
// every declared property no value of the Go type can carry.
package apischema

import (
	"encoding"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"

	"github.com/knt048/vedette/internal/reporoot"
)

var (
	loadOnce sync.Once
	spec     map[string]any
	errSpec  error
)

// Response is the JSON schema of the status answer of method (lower case: "get") on path ("/inventory/devices/{id}"), as
// api/openapi.json declares it.
func Response(method, path, status string) (map[string]any, error) {
	loadOnce.Do(func() {
		raw, err := os.ReadFile(reporoot.Path("api", "openapi.json"))
		if err != nil {
			errSpec = err
			return
		}
		errSpec = json.Unmarshal(raw, &spec)
	})
	if errSpec != nil {
		return nil, fmt.Errorf("apischema: read api/openapi.json: %w", errSpec)
	}
	s, ok := dig(spec, "paths", path, method, "responses", status, "content", "application/json", "schema").(map[string]any)
	if !ok {
		return nil, fmt.Errorf("apischema: no %s %s %s JSON answer in api/openapi.json", strings.ToUpper(method), path, status)
	}
	return s, nil
}

func dig(v any, keys ...string) any {
	for _, k := range keys {
		m, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		v = m[k]
	}
	return v
}

// Missing lists, by path ("items[].applied"), the properties the schema declares that no value of the Go type t can carry: t's
// JSON names, as encoding/json writes them (tags, "-", embedded structs and their promoted fields), at every depth of objects,
// arrays and nullable members (anyOf/oneOf: every member that is not null is read; allOf: every member). A Go value that writes
// itself (MarshalJSON, MarshalText) where the schema declares an object with properties cannot be read: each such property is listed
// as missing too, so the check never passes by not looking. A Go map or interface can carry any key and is not checked further.
func Missing(schema map[string]any, t reflect.Type) []string {
	var out []string
	walk(schema, t, "", &out)
	slices.Sort(out)
	return slices.Compact(out)
}

var (
	jsonMarshaler = reflect.TypeFor[json.Marshaler]()
	textMarshaler = reflect.TypeFor[encoding.TextMarshaler]()
)

// writesItself says values of t are written by their own MarshalJSON or MarshalText.
func writesItself(t reflect.Type) bool {
	return t.Implements(jsonMarshaler) || t.Implements(textMarshaler) ||
		reflect.PointerTo(t).Implements(jsonMarshaler) || reflect.PointerTo(t).Implements(textMarshaler)
}

func walk(s map[string]any, t reflect.Type, at string, out *[]string) {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t.Kind() == reflect.Interface || t.Kind() == reflect.Map {
		return
	}
	for _, k := range []string{"anyOf", "oneOf", "allOf"} {
		members, _ := s[k].([]any)
		for _, m := range members {
			if ms, ok := m.(map[string]any); ok && ms["type"] != "null" {
				walk(ms, t, at, out)
			}
		}
	}
	if items, ok := s["items"].(map[string]any); ok && (t.Kind() == reflect.Slice || t.Kind() == reflect.Array) {
		walk(items, t.Elem(), at+"[]", out)
	}
	props, _ := s["properties"].(map[string]any)
	if len(props) == 0 {
		return
	}
	var fields map[string]reflect.Type
	if t.Kind() == reflect.Struct && !writesItself(t) {
		fields = jsonFields(t)
	}
	for name, p := range props {
		path := name
		if at != "" {
			path = at + "." + name
		}
		ft, ok := fields[name]
		if !ok {
			*out = append(*out, path)
			continue
		}
		if ps, ok := p.(map[string]any); ok {
			walk(ps, ft, path, out)
		}
	}
}

// field is one JSON member of a struct while the embedded structs are walked: its depth and whether a tag named it decide which of
// two members of one name encoding/json writes.
type field struct {
	t      reflect.Type
	depth  int
	tagged bool
	clash  bool // two members of the same depth and tagging: encoding/json writes neither
}

// jsonFields are the JSON names encoding/json writes for struct t, with the type of each.
func jsonFields(t reflect.Type) map[string]reflect.Type {
	found := map[string]*field{}
	var visit func(t reflect.Type, depth int, seen map[reflect.Type]bool)
	visit = func(t reflect.Type, depth int, seen map[reflect.Type]bool) {
		if seen[t] {
			return
		}
		seen[t] = true
		defer delete(seen, t)
		for i := range t.NumField() {
			sf := t.Field(i)
			tag := sf.Tag.Get("json")
			if tag == "-" {
				continue
			}
			name, _, _ := strings.Cut(tag, ",")
			ft := sf.Type
			if sf.Anonymous {
				et := ft
				if et.Kind() == reflect.Pointer {
					et = et.Elem()
				}
				if name == "" && et.Kind() == reflect.Struct {
					visit(et, depth+1, seen) // its fields are promoted, exported or not
					continue
				}
				if !sf.IsExported() && et.Kind() != reflect.Struct {
					continue
				}
			} else if !sf.IsExported() {
				continue
			}
			if name == "" {
				name = sf.Name
			}
			f := &field{t: ft, depth: depth, tagged: tag != "" && !strings.HasPrefix(tag, ",")}
			switch old, ok := found[name]; {
			case !ok, depth < old.depth, depth == old.depth && f.tagged && !old.tagged:
				found[name] = f
			case depth == old.depth && f.tagged == old.tagged:
				old.clash = true
			}
		}
	}
	visit(t, 0, map[reflect.Type]bool{})
	out := map[string]reflect.Type{}
	for name, f := range found {
		if !f.clash {
			out[name] = f.t
		}
	}
	return out
}
