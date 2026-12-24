package ops

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

// INV-9: the structure of dpkg-query's output fails closed; a single package whose own fields break dpkg's rules is
// left out and counted, so it cannot hide the rest of the box.
func TestParsePackages(t *testing.T) {
	t.Parallel()
	good := "bash\t5.2.21-2ubuntu4\tamd64\tbash\t\tinstalled\t\t\n"
	list, dropped, err := parsePackages([]byte(good +
		"Old_Vendor_Tool\t1.0\tamd64\tOld_Vendor_Tool\t\tinstalled\t\t\n" + // "_" and upper case: an old third-party name
		"longver\t1." + strings.Repeat("9", 200) + "\tamd64\tlongver\t\tinstalled\t\t\n" + // a version over 128 characters
		"crpkg\t1.0\r\tamd64\tcrpkg\t\tinstalled\t\t\n" + // a CR inside a field
		"man-db\t2.12.0-4build2\tamd64\tman-db\t\ttriggers-awaited\t\t\n" + // dpkg's real spelling: configured, on disk
		"Removed_Old\t1.0\tamd64\tx\t\tconfig-files\t\t\n")) // not on disk: skipped before any check, not counted
	if err != nil || dropped != 3 || len(list) != 2 || list[0].Name != "bash" || list[1].Name != "man-db" {
		t.Fatalf("list %+v, dropped %d, err %v; want bash and man-db, 3 dropped", list, dropped, err)
	}
	// A package half-way through dpkg (apt running, or an interrupted run): no list, a retryable error.
	for _, st := range []string{"half-installed", "unpacked", "half-configured"} {
		if list, _, err := parsePackages([]byte(good + "zsh\t5.9-6\tamd64\tzsh\t\t" + st + "\t\t\n")); !errors.Is(err, errPackagesChanging) {
			t.Errorf("%s: %d packages, err %v; want errPackagesChanging", st, len(list), err)
		}
	}
	// The structure is still checked first: a broken line with a changing package is a plain failure.
	if _, _, err := parsePackages([]byte("zsh\t5.9-6\tamd64\tzsh\t\tunpacked\t\t\nbash\t5.2\n")); err == nil || errors.Is(err, errPackagesChanging) {
		t.Errorf("a broken line next to an unpacked package gave %v", err)
	}
	for name, out := range map[string]string{
		"a tab inside a field": "bash\t5.2\tamd64\tbash\textra\t\tinstalled\t\t\n" + good,
		"a cut last line":      good + "zsh\t5.9-6\tamd",
		"an unknown status":    good + "zsh\t5.9-6\tamd64\tzsh\t\tgone\t\t\n",
		"a misspelt status":    good + "zsh\t5.9-6\tamd64\tzsh\t\ttriggers-awaiting\t\t\n", // not a dpkg status
		"only bad packages":    "Bad_Name\t1.0\tamd64\tx\t\tinstalled\t\t\n",
		"nothing":              "",
	} {
		if list, _, err := parsePackages([]byte(out)); err == nil {
			t.Errorf("%s: %d packages, want an error", name, len(list))
		}
	}
	var b strings.Builder
	for i := range 20001 {
		fmt.Fprintf(&b, "pkg%d\t1.0-1\tamd64\tpkg%d\t\tinstalled\t\t\n", i, i)
	}
	if _, _, err := parsePackages([]byte(b.String())); err == nil {
		t.Error("more than MaxPackages installed packages were accepted")
	}
}

// dpkg accepts a Maintainer or Homepage written over several lines (a continuation line starts with a space) and dpkg-query prints
// them as stored, newline included: such a package keeps its place and the rest of the box's list is still read.
func TestParsePackagesFieldOverSeveralLines(t *testing.T) {
	t.Parallel()
	out := "acme-widget\t1.0-1\tall\t\t\tinstalled\thttps://acme.example/\n x\tAcme Packagers\n <pkg@acme.example>\n" +
		"bash\t5.2.21-2ubuntu4\tamd64\tbash\t\tinstalled\t\tUbuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>\n"
	list, dropped, err := parsePackages([]byte(out))
	if err != nil || dropped != 0 || len(list) != 2 {
		t.Fatalf("list %+v, dropped %d, err %v; want acme-widget and bash", list, dropped, err)
	}
	if a := list[0]; a.Name != "acme-widget" || a.HomepageHost != "acme.example" || a.MaintainerDomain != "acme.example" {
		t.Errorf("acme-widget read as %+v", a)
	}
	if b := list[1]; b.Name != "bash" || b.MaintainerDomain != "lists.ubuntu.com" {
		t.Errorf("bash read as %+v", b)
	}
}

// A source package of another version than the binary's is sent beside it; one that breaks dpkg's version rules leaves the package
// out, never sent blank (the binary's version would be compared with the source's data).
func TestParsePackagesSourceVersion(t *testing.T) {
	t.Parallel()
	list, dropped, err := parsePackages([]byte("acme-tool\t2:1.0-3\tamd64\tacme\t2.5-3\tinstalled\t\t\n" +
		"acme-base\t2.5-3\tamd64\tacme\t2.5-3\tinstalled\t\t\n" +
		"acme-odd\t1.0-1\tamd64\tacme\t2 5\tinstalled\t\t\n"))
	if err != nil || dropped != 1 || len(list) != 2 {
		t.Fatalf("list %+v, dropped %d, err %v; want two packages, one dropped", list, dropped, err)
	}
	if list[0].Name != "acme-base" || list[0].SourceVersion != "" || list[1].Version != "2:1.0-3" || list[1].SourceVersion != "2.5-3" {
		t.Errorf("source versions: %+v", list)
	}
}
