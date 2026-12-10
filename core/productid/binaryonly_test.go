package productid

import (
	"strings"
	"testing"
	"testing/fstest"

	catalogdata "github.com/knt048/vedette/content/catalog"
)

// A binary_only product is found by its own package names and by no other name; what it needs is checked at load.
func TestCatalogue_BinaryOnly(t *testing.T) {
	t.Parallel()
	fsys := fstest.MapFS{"products/x.json": {Data: []byte(`{"products":[
		{"id":"acme-d","display":"Acme D","vendor":"Acme","product":"D","binary_only":true,"linux":["acmed"]},
		{"id":"acme-s","display":"Acme S","vendor":"Acme","product":"S","linux":["acmes"]}]}`)}}
	c, err := load(fsys, catalogdata.Curated, catalogdata.KEVProducts)
	if err != nil {
		t.Fatal(err)
	}
	if !c.binaryOnly("acmed") || !c.binaryOnly(" ACMED ") {
		t.Error("acmed is not binary_only")
	}
	if c.binaryOnly("acmes") || c.binaryOnly("acmed-openrc") || c.binaryOnly("libacmed") {
		t.Error("another package is binary_only")
	}
	if _, ok := c.linux["acmed"]; !ok {
		t.Error("the product is not found by its own package name")
	}
	for _, bad := range []string{`"binary_only":true`, `"binary_only":true,"linux_prefix":["acme-"],"linux":["a"]`,
		`"binary_only":true,"linux_upstream":["acme"],"linux":["a"]`} {
		fsys := fstest.MapFS{"products/x.json": {Data: []byte(`{"products":[{"id":"x","display":"X","vendor":"Acme","product":"X",` + bad + `}]}`)}}
		if _, err := load(fsys, catalogdata.Curated, catalogdata.KEVProducts); err == nil || !strings.Contains(err.Error(), "binary_only") {
			t.Errorf("%s loaded: %v", bad, err)
		}
	}
}

// A product that is not binary_only is still found through the name of its source package.
func TestResolveSourceName_SpreadsUnlessBinaryOnly(t *testing.T) {
	t.Parallel()
	if p, ok := ResolveSourceName("openssh"); !ok || p.Key != "openbsd|openssh" {
		t.Errorf("ResolveSourceName(openssh) = %q, %v", p.Key, ok)
	}
	if _, ok := ResolveSourceName("no-such-package-name"); ok {
		t.Error("an unknown source name resolved")
	}
}
