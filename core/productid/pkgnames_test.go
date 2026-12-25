package productid

import (
	"slices"
	"testing"

	"github.com/knt048/vedette/core/observe"
)

// Hosts are one owner's when they share the registrable domain under the Public Suffix List, both sections: a vendor's repository
// host and its company domain under another top-level domain are two owners as far as names tell; a private suffix (github.io) is a
// suffix like com; an address, a suffix and what is not a DNS name have none.
func TestRegistrableDomain_FollowsThePublicSuffixList(t *testing.T) {
	t.Parallel()
	for host, want := range map[string]string{
		"repo.mongodb.org":         "mongodb.org",
		"www.mongodb.org":          "mongodb.org",
		"mongodb.com":              "mongodb.com",
		"downloads.mongodb.com":    "mongodb.com",
		"pkg.acme.example":         "acme.example",
		"Packages.Acme.Example.":   "acme.example",
		"widget.acme.co.uk":        "acme.co.uk",
		"acme.github.io":           "acme.github.io",
		"docs.acme.github.io":      "acme.github.io",
		"github.io":                "",
		"co.uk":                    "",
		"com":                      "",
		"192.0.2.10":               "",
		"localhost":                "",
		"":                         "",
		"acme widget.example":      "",
		"xn--bcher-kva.example":    "xn--bcher-kva.example",
		"ppa.launchpadcontent.net": "launchpadcontent.net",
	} {
		if got := RegistrableDomain(host); got != want {
			t.Errorf("RegistrableDomain(%q) = %q, want %q", host, got, want)
		}
	}
}

// A vendor's package is the product its short name says, of the maker its metadata names, for every maker alike; a word that names another
// program of the maker (a client, an agent, a plugin) stays, and a maker is never read from a code host, a mailing list or a distribution.
func TestPackageNames(t *testing.T) {
	t.Parallel()
	quill := observe.PkgMeta{Maint: "packages.quillstack.example", Repo: "apt.quillstack.example"}
	for _, c := range []struct {
		pkg             string
		meta            observe.PkgMeta
		vendor, product string
		want            bool
	}{
		{"fernwheel", quill, "quillstack", "fernwheel", true},
		{"fernwheel-server", quill, "Quillstack, Inc.", "Fernwheel", true},
		{"quillstack-fernwheel-ce", quill, "quillstack", "fernwheel", true},
		{"fernwheel-common-static", quill, "quillstack", "fernwheel", true},
		{"fernwheel-org-server", quill, "quillstack", "fernwheel", true},
		{"fernwheel-7.1", quill, "quillstack", "fernwheel", true},
		{"fernwheel2", quill, "quillstack", "fernwheel", true},
		{"fernwheeld", quill, "quillstack", "fernwheel", false},
		{"fernwheel-agent", quill, "quillstack", "fernwheel_agent", true},
		{"fernwheel-agent", quill, "quillstack", "fernwheel", false},
		{"fernwheel-client", quill, "quillstack", "fernwheel", false},
		{"fernwheel-cli", quill, "quillstack", "fernwheel", false},
		{"fernwheel-plugin-mail", quill, "quillstack", "fernwheel", false},
		{"fernwheel-release", quill, "quillstack", "fernwheel", false}, // the settings of the maker's repository
		{"fernwheel-desktop", quill, "quillstack", "fernwheel", false},
		{"fernwheel", quill, "quillstack", "fernwheel_for_windows", false}, // a list's word for another system's build
		{"fernwheel", quill, "otherworks", "fernwheel", false},
		{"fernwheel", observe.PkgMeta{Vendor: "Quillstack Software GmbH"}, "quillstack", "fernwheel", true}, // an rpm's Vendor
		{"fernwheel", observe.PkgMeta{Archive: "Quillstack"}, "quillstack", "fernwheel", true},              // an apt archive's label
		{"fernwheel", observe.PkgMeta{Home: "github.com", Maint: "googlegroups.com"}, "github", "fernwheel", false},
		{"fernwheel", observe.PkgMeta{Maint: "lists.debian.org"}, "debian", "fernwheel", false},
		{"fernwheel-server", observe.PkgMeta{}, "fernwheel", "fernwheel", true}, // a project filed under its own name
		{"zufel", observe.PkgMeta{Home: "zufel-project.example"}, "zufelproject", "zufel", true},
	} {
		l := ListedNameOf(c.vendor, c.product)
		n := PackageNames(c.pkg, "7.1.2", c.meta)
		if got := n != nil && n.Reaches(&l); got != c.want {
			t.Errorf("package %q (%+v) is %s|%s: %v, want %v", c.pkg, c.meta, c.vendor, c.product, got, c.want)
		} else if got && !slices.ContainsFunc(n.Keys(), func(k string) bool { ks := l.Keys(); return slices.Contains(ks[:], k) }) {
			t.Errorf("package %q: no key leads to %s|%s", c.pkg, c.vendor, c.product)
		}
	}
}

// Of the packages one product is split into, the shorter name stands for it, whatever order they are read in.
func TestPartOf_PackagesOfOneProduct(t *testing.T) {
	t.Parallel()
	m := observe.PkgMeta{Maint: "quillstack.example"}
	a, b, c := PackageNames("fernwheel-server", "7.1", m), PackageNames("fernwheel-common-static", "7.1", m), PackageNames("fernwheel-static", "7.1", m)
	if a.PartOf(b) || !b.PartOf(a) || a.PartOf(c) == c.PartOf(a) || a.PartOf(a) {
		t.Errorf("parts: server of common %v, common of server %v, server of static %v, static of server %v", a.PartOf(b), b.PartOf(a), a.PartOf(c), c.PartOf(a))
	}
}
