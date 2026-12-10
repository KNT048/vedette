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

// A product that is not binary_only is still found through the name of its source package; a binary_only one is found by the Alpine
// package of its own name only: not through a source name, not by the same name on another distribution.
func TestResolveSourceName_SpreadsUnlessBinaryOnly(t *testing.T) {
	t.Parallel()
	if p, ok := ResolveSourceName("openssh"); !ok || p.Key != "openbsd|openssh" {
		t.Errorf("ResolveSourceName(openssh) = %q, %v", p.Key, ok)
	}
	if _, ok := ResolveSourceName("no-such-package-name"); ok {
		t.Error("an unknown source name resolved")
	}
	for _, name := range []string{"frr", "kea", "loki", "rekor-server"} {
		if !BinaryOnlyPackage(name) {
			t.Fatalf("%s is not a binary_only package of the catalogue", name)
		}
		if p, ok := ResolveSourceName(name); ok {
			t.Errorf("ResolveSourceName(%s) = %q: a binary_only product is not found through a source name", name, p.Key)
		}
		if p, ok := Resolve(Linux, name, "", ""); ok {
			t.Errorf("Resolve(Linux, %s) = %q: a binary_only product applies to Alpine packages only", name, p.Key)
		}
		if _, ok := ResolveApk(name); !ok {
			t.Errorf("ResolveApk(%s) did not find the product", name)
		}
	}
	if p, ok := ResolveApk("openssh-server"); !ok || p.Key != "openbsd|openssh" {
		t.Errorf("ResolveApk(openssh-server) = %q, %v: an entry without the flag is found on Alpine too", p.Key, ok)
	}
}

// Alpine's rekor package is the client; the server is rekor-server, and the flaws of the CVE records are the server's.
func TestBinaryOnly_RekorEntryIsTheServerPackage(t *testing.T) {
	t.Parallel()
	if p, ok := ResolveApk("rekor"); ok {
		t.Errorf("the rekor client package resolves to %q", p.Key)
	}
	if p, ok := ResolveApk("rekor-server"); !ok || p.Key != "sigstore|rekor" {
		t.Errorf("rekor-server = %q, %v", p.Key, ok)
	}
}

// Every NVD and record name the stored ranges give a binary_only program reads as the entry (a name the entry lacks never gets its
// ranges to the row).
func TestBinaryOnly_RangeNamesReachTheEntry(t *testing.T) {
	t.Parallel()
	for _, n := range [][4]string{{"", "aws", "amazon-ssm-agent", "amazon-ssm-agent"}, {"a", "amazon", "amazon_ssm_agent", "amazon-ssm-agent"},
		{"a", "linuxfoundation", "rekor", "rekor"}, {"a", "crun_project", "crun", "crun"}, {"a", "digitalcorpora", "tcpflow", "tcpflow"},
		{"", "dev", "deluge", "deluge"}, {"a", "frrouting", "frrouting", "frr"}, {"", "frrouting", "frrouting", "frr"},
		{"a", "frrouting", "frr", "frr"}, {"", "frrouting", "frr", "frr"}, {"", "meetecho", "Janus WebRTC Server", "janus-gateway"},
		{"", "meetecho", "janus-gateway", "janus-gateway"}} {
		if p, ok := ByRangeName(n[0], n[1], n[2]); !ok || p.ID != n[3] {
			t.Errorf("ByRangeName(%q, %q, %q) = %q, %v; want %s", n[0], n[1], n[2], p.ID, ok, n[3])
		}
	}
}

// Alpine ships kea as a metapackage over its daemons: a machine with only a daemon package has the program.
func TestBinaryOnly_KeaDaemonPackages(t *testing.T) {
	t.Parallel()
	for _, n := range []string{"kea", "kea-dhcp4", "kea-dhcp6", "kea-ctrl-agent", "kea-dhcp-ddns"} {
		if p, ok := ResolveApk(n); !ok || p.Key != "isc|kea" {
			t.Errorf("%s = %q, %v", n, p.Key, ok)
		}
	}
	if _, ok := ResolveApk("kea-libs"); ok {
		t.Error("kea-libs resolves to the program")
	}
}
