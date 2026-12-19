package provider

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// The structured output of every wire format compiles the schema into a grammar and accepts only a subset of JSON Schema; what is
// outside it is refused with a 400 before anything is generated, or ignored:
//   - Anthropic (Messages API, output_config.format; the same rules as strict tools): no numerical constraints (minimum, maximum,
//     multipleOf, exclusive bounds), no string length (minLength, maxLength), no array constraint but minItems 0 or 1, no oneOf, no
//     not, additionalProperties only false (platform.claude.com, structured-outputs/schema-rules, "JSON Schema limitations"). A
//     first-match answer schema with "maxItems":20 was refused on every call: "For 'array' type, property 'maxItems' is not supported".
//   - OpenAI (Chat Completions, response_format json_schema, strict): no allOf, not, if/then/else, dependentRequired,
//     dependentSchemas; fine-tuned models and many OpenAI-compatible servers also refuse the string, number and array bounds; every
//     property listed in required and additionalProperties false on every object.
//   - Gemini (responseJsonSchema): ignores the length and counting bounds and allOf; a schema too large for its grammar is refused.
//
// So every output schema the box sends goes through outputSchema: it keeps the portable subset of all three, in its order (the order
// of properties is the order the model writes them), and turns each bound it drops into words in the description, so the model still
// reads it. Every bound stays enforced by the caller's check of the parsed answer: the schema never was the box's only check.
//
// Tool input schemas are sent without strict on every wire format, where each accepts full JSON Schema: they go as written.

// outputKeywords are the keywords an output schema keeps: types, structure, enums and annotations.
var outputKeywords = map[string]bool{
	"type": true, "properties": true, "required": true, "items": true, "enum": true, "const": true, "anyOf": true,
	"additionalProperties": true, "description": true, "title": true, "$ref": true, "$defs": true, "definitions": true,
}

// boundWords are the bounds outputSchema drops, as the words it adds to the description.
var boundWords = []struct{ key, words string }{
	{"minLength", "at least %s characters"}, {"maxLength", "at most %s characters"},
	{"minimum", "at least %s"}, {"maximum", "at most %s"},
	{"exclusiveMinimum", "more than %s"}, {"exclusiveMaximum", "less than %s"}, {"multipleOf", "a multiple of %s"},
	{"minItems", "at least %s items"}, {"maxItems", "at most %s items"},
	{"pattern", "matching the pattern %s"}, {"format", "in the %s format"},
}

// outputSchema rewrites one output schema into the portable subset: oneOf becomes anyOf, every object gets additionalProperties
// false, minItems 0 and 1 stay, every other keyword outside outputKeywords is dropped, a dropped bound in words in the description.
func outputSchema(raw json.RawMessage) (json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	v, err := readOrdered(dec)
	if err != nil {
		return nil, fmt.Errorf("provider: the output schema: %w", err)
	}
	root, ok := v.(*ordered)
	if !ok {
		return nil, errors.New("provider: the output schema is not a JSON object")
	}
	var b bytes.Buffer
	writeOrdered(&b, portable(root))
	return b.Bytes(), nil
}

// portable is one schema node in the portable subset (outputSchema).
func portable(n *ordered) *ordered {
	out := &ordered{}
	var bounds []string
	for _, w := range boundWords {
		if x, has := n.get(w.key); has {
			if w.key == "minItems" && (numIs(x, "0") || numIs(x, "1")) {
				continue // kept below
			}
			bounds = append(bounds, fmt.Sprintf(w.words, scalarText(x)))
		}
	}
	isObject := false
	for _, k := range n.keys {
		v := n.vals[k]
		switch {
		case k == "oneOf":
			k = "anyOf"
		case k == "minItems" && (numIs(v, "0") || numIs(v, "1")):
		case !outputKeywords[k]:
			continue
		}
		switch k {
		case "properties", "$defs", "definitions": // a map of names to schemas
			if m, ok := v.(*ordered); ok {
				sub := &ordered{}
				for _, name := range m.keys {
					if s, ok := m.vals[name].(*ordered); ok {
						sub.set(name, portable(s))
					}
				}
				v = sub
			}
			if k == "properties" {
				isObject = true
			}
		case "items":
			if s, ok := v.(*ordered); ok {
				v = portable(s)
			}
		case "anyOf":
			if list, ok := v.([]any); ok {
				subs := make([]any, 0, len(list))
				for _, e := range list {
					if s, ok := e.(*ordered); ok {
						subs = append(subs, portable(s))
					}
				}
				v = subs
			}
		case "type":
			if s, ok := v.(string); ok && s == "object" {
				isObject = true
			}
		case "additionalProperties":
			continue // set below for every object
		case "description":
			if len(bounds) > 0 {
				if s, ok := v.(string); ok && s != "" {
					v = strings.TrimRight(s, ". ") + ". " + capital(strings.Join(bounds, ", ")) + "."
					bounds = nil
				}
			}
		}
		if _, dup := out.vals[k]; !dup { // oneOf beside anyOf: the first one stays
			out.set(k, v)
		}
	}
	if isObject {
		out.set("additionalProperties", false)
	}
	if len(bounds) > 0 {
		out.set("description", capital(strings.Join(bounds, ", "))+".")
	}
	return out
}

func capital(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

func numIs(v any, want string) bool {
	n, ok := v.(json.Number)
	return ok && n.String() == want
}

// scalarText is a bound's value as it reads in words: a number as written, a string quoted.
func scalarText(v any) string {
	switch x := v.(type) {
	case json.Number:
		return x.String()
	case string:
		return strconv.Quote(x)
	}
	b, _ := json.Marshal(v)
	return string(b)
}

// ordered is a JSON object that keeps the order of its keys.
type ordered struct {
	keys []string
	vals map[string]any
}

func (o *ordered) get(k string) (any, bool) {
	v, ok := o.vals[k]
	return v, ok
}

func (o *ordered) set(k string, v any) {
	if o.vals == nil {
		o.vals = map[string]any{}
	}
	if _, ok := o.vals[k]; !ok {
		o.keys = append(o.keys, k)
	}
	o.vals[k] = v
}

// readOrdered reads one JSON value: objects as *ordered, arrays as []any, numbers as json.Number.
func readOrdered(dec *json.Decoder) (any, error) {
	t, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch d := t.(type) {
	case json.Delim:
		switch d {
		case '{':
			o := &ordered{vals: map[string]any{}}
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return nil, err
				}
				k, _ := kt.(string)
				v, err := readOrdered(dec)
				if err != nil {
					return nil, err
				}
				o.set(k, v)
			}
			_, err := dec.Token() // }
			return o, err
		case '[':
			list := []any{}
			for dec.More() {
				v, err := readOrdered(dec)
				if err != nil {
					return nil, err
				}
				list = append(list, v)
			}
			_, err := dec.Token() // ]
			return list, err
		}
		return nil, errors.New("unexpected delimiter")
	}
	return t, nil
}

func writeOrdered(b *bytes.Buffer, v any) {
	switch x := v.(type) {
	case *ordered:
		b.WriteByte('{')
		for i, k := range x.keys {
			if i > 0 {
				b.WriteByte(',')
			}
			kb, _ := json.Marshal(k)
			b.Write(kb)
			b.WriteByte(':')
			writeOrdered(b, x.vals[k])
		}
		b.WriteByte('}')
	case []any:
		b.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			writeOrdered(b, e)
		}
		b.WriteByte(']')
	default:
		vb, _ := json.Marshal(x)
		b.Write(vb)
	}
}
