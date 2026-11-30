package ops

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The archive of an installed version is read from apt's own files: the Release file of the list's suite (or of a flat archive), the
// host the list's name starts with. An archive without an Origin, a list without its Release, a line too long or a version two Origins
// list decide nothing; the package list never depends on it.
func TestAptSourcesReadTheArchiveOfEachVersion(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	lists := filepath.Join(dir, aptListsDir)
	if err := os.MkdirAll(lists, 0o750); err != nil {
		t.Fatal(err)
	}
	write := func(name, text string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(lists, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("deb.example.org_debian_dists_stable_InRelease", "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\nOrigin: Debian\nSuite: stable\n")
	write("deb.example.org_debian_dists_stable_main_binary-amd64_Packages", "Package: libfoo1\nVersion: 1.2-3\n\nPackage: acme-tool\nVersion: 1.0-1\n")
	write("download.example.com_repo_Release", "Origin: Acme\n") // a flat archive ("deb https://download.example.com/repo ./")
	write("download.example.com_repo_._Packages", "Package: acme-widget\nVersion: 2.1.0-1\n")
	write("plain.example.com_dists_x_Release", "Label: no origin\n")
	write("plain.example.com_dists_x_main_binary-amd64_Packages", "Package: acme-cli\nVersion: 3.0\n")
	write("orphan.example.com_dists_y_main_binary-amd64_Packages", "Package: acme-db\nVersion: 4.0\n") // no Release file
	write("other.example.com_dists_z_Release", "Origin: Other\n")
	write("other.example.com_dists_z_main_binary-amd64_Packages", "Package: acme-tool\nVersion: 1.0-1\n\nPackage: acme-long\nDescription: "+strings.Repeat("x", maxAptLine+1)+"\nVersion: 5.0\n")

	o := &Ops{d: Deps{Root: dir}}
	want := map[pkgKey]bool{}
	for _, k := range []pkgKey{{"libfoo1", "1.2-3"}, {"acme-tool", "1.0-1"}, {"acme-widget", "2.1.0-1"}, {"acme-cli", "3.0"}, {"acme-db", "4.0"}, {"acme-long", "5.0"}} {
		want[k] = true
	}
	got := o.aptSources(t.Context(), want)
	if s := got[pkgKey{"libfoo1", "1.2-3"}]; s != (aptSource{origin: "Debian", host: "deb.example.org"}) {
		t.Errorf("libfoo1: %+v", s)
	}
	if s := got[pkgKey{"acme-widget", "2.1.0-1"}]; s != (aptSource{origin: "Acme", host: "download.example.com"}) {
		t.Errorf("acme-widget from a flat archive: %+v", s)
	}
	if s := got[pkgKey{"acme-tool", "1.0-1"}]; !s.conflict {
		t.Errorf("acme-tool, listed by two Origins: %+v", s)
	}
	for _, k := range []pkgKey{{"acme-cli", "3.0"}, {"acme-db", "4.0"}, {"acme-long", "5.0"}} {
		if s, ok := got[k]; ok {
			t.Errorf("%s: %+v, want no archive", k.name, s)
		}
	}
	if got := (&Ops{d: Deps{Root: t.TempDir()}}).aptSources(t.Context(), want); len(got) != 0 { // no apt at all
		t.Errorf("without lists: %+v", got)
	}
}
