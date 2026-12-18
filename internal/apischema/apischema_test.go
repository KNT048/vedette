package apischema

import (
	"encoding/json"
	"reflect"
	"slices"
	"testing"
	"time"
)

type inner struct {
	Kept string `json:"kept"`
}

type base struct {
	ID       string `json:"id"`
	Shadowed string `json:"shadowed"`
}

type answer struct {
	base
	Shadowed string    `json:"shadowed,omitempty"` // the outer one is written
	Hidden   string    `json:"-"`
	Rows     []*inner  `json:"rows"`
	One      *inner    `json:"one"`
	When     time.Time `json:"when"` // writes itself
	Any      any       `json:"any"`
}

// Missing names a declared property the Go type cannot carry, at any depth, through arrays and nullable members, and reads embedded
// structs and tags as encoding/json does.
func TestMissing(t *testing.T) {
	t.Parallel()
	var schema map[string]any
	if err := json.Unmarshal([]byte(`{"type": "object", "properties": {
		"id": {"type": "string"}, "shadowed": {"type": "string"}, "hidden": {"type": "string"}, "absent": {"type": "string"},
		"rows": {"type": "array", "items": {"type": "object", "properties": {"kept": {}, "lost": {}}}},
		"one": {"anyOf": [{"type": "object", "properties": {"kept": {}, "gone": {}}}, {"type": "null"}]},
		"when": {"type": "object", "properties": {"unreadable": {}}},
		"any": {"type": "object", "properties": {"whatever": {}}}}}`), &schema); err != nil {
		t.Fatal(err)
	}
	got := Missing(schema, reflect.TypeFor[answer]())
	want := []string{"absent", "hidden", "one.gone", "rows[].lost", "when.unreadable"}
	if !slices.Equal(got, want) {
		t.Errorf("Missing = %v, want %v", got, want)
	}
}

// Response reads a declared answer of the repository's API, and says so when there is none.
func TestResponse(t *testing.T) {
	t.Parallel()
	if _, err := Response("get", "/inventory/devices", "200"); err != nil {
		t.Fatal(err)
	}
	if _, err := Response("get", "/no/such/path", "200"); err == nil {
		t.Error("an undeclared answer was found")
	}
}
