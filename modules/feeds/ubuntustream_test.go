package feeds

import (
	"bytes"
	"cmp"
	"database/sql"
	"slices"
	"strings"
	"testing"
)

// The records and statements here are written for these tests in the shape of Canonical's OSV and OpenVEX files; the versions are
// made up in the forms Ubuntu's streams write them ("…ubuntu2.fips.2.8.1" on 16.04, "…+fips1" later, a kernel's ABI revision).

func sortedRows(rows []DistroFix) []DistroFix {
	out := slices.Clone(rows)
	slices.SortFunc(out, func(a, b DistroFix) int {
		return cmp.Or(strings.Compare(a.CVE, b.CVE), strings.Compare(a.Release, b.Release), strings.Compare(a.Package, b.Package))
	})
	return out
}

// osvStreams is one OSV record naming a release and each of Ubuntu Pro's streams: FIPS on 16.04 (".fips." revision), FIPS-updates and
// FIPS-preview on 22.04 ("+fips"), a FIPS cloud kernel on 20.04, Realtime on 24.04, BlueField written both ways, a stream with no
// fixed event, and a stream word this Vedette does not know.
const osvStreams = `{"id":"UBUNTU-CVE-2026-72001","modified":"2026-12-01T00:00:00Z","affected":[
 {"package":{"ecosystem":"Ubuntu:16.04:LTS","name":"openssh"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1:7.2p2-4ubuntu2.7"}]}]},
 {"package":{"ecosystem":"Ubuntu:Pro:FIPS:16.04:LTS","name":"openssh"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1:7.2p2-4ubuntu2.fips.2.8.1"}]}]},
 {"package":{"ecosystem":"Ubuntu:Pro:FIPS-updates:22.04:LTS","name":"openssl"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"3.0.2-0ubuntu1.12+fips1"}]}]},
 {"package":{"ecosystem":"Ubuntu:Pro:FIPS-preview:22.04:LTS","name":"openssl"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"3.0.5-0ubuntu0.1+fips2"}]}]},
 {"package":{"ecosystem":"Ubuntu:Pro:FIPS:20.04:LTS","name":"linux-aws-fips"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"5.4.0-1101.109"}]}]},
 {"package":{"ecosystem":"Ubuntu:Pro:Realtime:24.04:LTS","name":"linux-realtime"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"6.8.1-1020.21"}]}]},
 {"package":{"ecosystem":"Ubuntu:Pro:Bluefield:22.04:LTS","name":"linux-bluefield"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"5.15.0-1060.62"}]}]},
 {"package":{"ecosystem":"Ubuntu:Nvidia-BlueField:24.04:LTS","name":"linux-bluefield"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"6.8.0-1010.11"}]}]},
 {"package":{"ecosystem":"Ubuntu:Pro:FIPS-updates:22.04:LTS","name":"gnutls28"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}]},
 {"package":{"ecosystem":"Ubuntu:Pro:Mystery:22.04:LTS","name":"openssl"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"3.0.2-0ubuntu1.99+mystery1"}]}]}]}`

// Each of Ubuntu Pro's streams of other builds keeps its fixed release under the stream's own package key, beside the release's own
// row of the same package: never as the release's package. A stream with no fixed event keeps no row (as an Ubuntu Pro release's), a
// stream word this Vedette does not know is left out, and what the record lists for each release is read as before, without drift.
func TestParseUbuntuOSV_KeepsEachUbuntuProStreamUnderItsOwnKey(t *testing.T) {
	t.Parallel()
	data := xzTar(t, [2]string{"osv/cve/2026/UBUNTU-CVE-2026-72001.json", osvStreams})
	res, err := ParseUbuntuOSV(bytes.NewReader(data), DistroWant{KEV: map[string]bool{"CVE-2026-72001": true}})
	if err != nil {
		t.Fatal(err)
	}
	row := func(rel, pkg, fixed string) DistroFix {
		return DistroFix{Distro: DistroUbuntu, Release: rel, Package: pkg, CVE: "CVE-2026-72001", Status: DistroFixed, Fixed: fixed}
	}
	want := []DistroFix{
		row("16.04", "openssh", "1:7.2p2-4ubuntu2.7"),
		row("16.04", "openssh:fips", "1:7.2p2-4ubuntu2.fips.2.8.1"),
		row("20.04", "linux-aws-fips:fips", "5.4.0-1101.109"),
		// a stream's entry with no fix is that stream's "affected, no fix yet", under its own key only
		{Distro: DistroUbuntu, Release: "22.04", Package: "gnutls28:fips-updates", CVE: "CVE-2026-72001", Status: DistroOpen},
		row("22.04", "linux-bluefield:bluefield", "5.15.0-1060.62"),
		row("22.04", "openssl:fips-preview", "3.0.5-0ubuntu0.1+fips2"),
		row("22.04", "openssl:fips-updates", "3.0.2-0ubuntu1.12+fips1"),
		row("24.04", "linux-bluefield:bluefield", "6.8.0-1010.11"),
		row("24.04", "linux-realtime:realtime", "6.8.1-1020.21"),
	}
	if got := sortedRows(res.Rows); !slices.Equal(got, want) {
		t.Fatalf("rows\n%+v\nwant\n%+v", got, want)
	}
	if res.Accepted != 1 || res.Rejected != 0 || res.Listed.drift != 0 {
		t.Fatalf("stats %+v, drift %d", res.Stats, res.Listed.drift)
	}
	sets, err := res.Listed.sets()
	if err != nil {
		t.Fatal(err)
	}
	for _, rel := range []string{"16.04", "20.04", "22.04", "24.04"} {
		if !sets[rel].Has("CVE-2026-72001") {
			t.Errorf("release %s does not list the CVE", rel)
		}
	}
	// a CVE of the catalogue's window keeps a stream's rows for the devices' packages of its name, in every release (EveryRelease), as
	// it keeps the release's own: the FIPS builds of openssl are kept for a device that runs openssl, the kernels no device runs are not
	tier := DistroWant{Packages: map[string]bool{"openssl": true}, Releases: map[string]bool{"22.04": true}, EveryRelease: true}
	if res, err = ParseUbuntuOSV(bytes.NewReader(data), tier); err != nil {
		t.Fatal(err)
	}
	if got := sortedRows(res.Rows); !slices.Equal(got, []DistroFix{row("22.04", "openssl:fips-preview", "3.0.5-0ubuntu0.1+fips2"),
		row("22.04", "openssl:fips-updates", "3.0.2-0ubuntu1.12+fips1")}) {
		t.Fatalf("tier rows %+v", got)
	}
}

// The VEX file names a stream's statements under the stream's pocket ("distro=fips-updates/jammy"): each is kept under the stream's
// package key, ranked on its own (vexRank: a stream's "fixed" keeps no row and no "not affected" of that stream), apart from the
// release's own statement of the package, which stays the release's word. A pocket this Vedette does not know is left out.
func TestParseUbuntuVEX_KeepsEachStreamPocketApart(t *testing.T) {
	t.Parallel()
	product := func(name, ver, distro string) string {
		return `{"@id":"pkg:deb/ubuntu/` + name + `@` + ver + `?arch=source&distro=` + distro + `"}`
	}
	doc := `{"timestamp":"2026-12-01T00:00:00Z","statements":[
 {"status":"not_affected","products":[` + product("openssl", "3.0.2-0ubuntu1.18", "jammy") + `,` + product("openssl", "3.0.2-0ubuntu1.12+fips1", "fips/jammy") + `,` +
		product("linux-realtime", "6.8.1-1020.21", "realtime/noble") + `]},
 {"status":"affected","products":[` + product("openssl", "3.0.2-0ubuntu1.12+fips1", "fips-updates/jammy") + `,` +
		product("linux-bluefield", "5.15.0-1060.62", "bluefield/jammy") + `,` + product("openssl", "3.0.2-0ubuntu1.12+x1", "mystery/jammy") + `]},
 {"status":"under_investigation","products":[` + product("openssl", "3.0.5-0ubuntu0.1+fips2", "fips-preview/jammy") + `]},
 {"status":"fixed","products":[` + product("openssl", "3.0.2-0ubuntu1.13+fips1", "fips/jammy") + `]}]}`
	data := xzTar(t, [2]string{"vex/cve/2026/CVE-2026-72002.json", doc})
	res, err := ParseUbuntuVEX(bytes.NewReader(data), DistroWant{KEV: map[string]bool{"CVE-2026-72002": true}})
	if err != nil {
		t.Fatal(err)
	}
	row := func(rel, pkg, status string) DistroFix {
		return DistroFix{Distro: DistroUbuntu, Release: rel, Package: pkg, CVE: "CVE-2026-72002", Status: status}
	}
	want := []DistroFix{
		row("22.04", "linux-bluefield:bluefield", DistroOpen),
		row("22.04", "openssl", DistroNotAffected),
		row("22.04", "openssl:fips-preview", DistroTriage),
		row("22.04", "openssl:fips-updates", DistroOpen),
		row("24.04", "linux-realtime:realtime", DistroNotAffected),
	}
	if got := sortedRows(res.Rows); !slices.Equal(got, want) {
		t.Fatalf("rows\n%+v\nwant\n%+v", got, want)
	}
	if res.Accepted != 1 || res.Rejected != 0 || res.Listed.drift != 0 {
		t.Fatalf("stats %+v, drift %d", res.Stats, res.Listed.drift)
	}
}

// A stream's package key is never a source package's name (no Debian name has a ":"), and one longer than a row's package may be is
// not kept.
func TestUbuntuStreamPackage(t *testing.T) {
	t.Parallel()
	for _, s := range UbuntuStreams {
		k, ok := UbuntuStreamPackage("openssl", s)
		if !ok || k != "openssl:"+s || debPackageRE.MatchString(k) || apkPackageRE.MatchString(k) {
			t.Errorf("%s: key %q %v", s, k, ok)
		}
		if _, ok := UbuntuStreamPackage(strings.Repeat("a", 96), s); ok {
			t.Errorf("%s: a key over 100 characters is kept", s)
		}
	}
	if _, stream, ok := ubuntuOSVStream("Ubuntu:Pro:20.04:LTS"); ok {
		t.Errorf("an Ubuntu Pro release is read as stream %q", stream)
	}
}

// A stream's rows are stored under their key like any row (the table takes it as written), and reach the match pass only for a package
// asked by that key: the release's own package never gets a CVE only a stream lists for it.
func TestDistroCVEs_AStreamsRowsReachOnlyItsKey(t *testing.T) {
	t.Parallel()
	s, db := newStore(t)
	write(t, db, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(t.Context(), `UPDATE feeds_source SET enabled = 1 WHERE id IN (?, ?)`, ubuntuOSVFeedID, ubuntuVEXFeedID); err != nil {
			return err
		}
		if _, _, err := applyDistro(t.Context(), tx, ubuntuOSVFeedID, []DistroFix{
			{Distro: DistroUbuntu, Release: "22.04", Package: "openssl", CVE: "CVE-2026-72010", Status: DistroFixed, Fixed: "3.0.2-0ubuntu1.18"},
			{Distro: DistroUbuntu, Release: "22.04", Package: "openssl:fips-updates", CVE: "CVE-2026-72011", Status: DistroFixed, Fixed: "3.0.2-0ubuntu1.12+fips1"},
		}); err != nil {
			return err
		}
		if err := catalogued(t, tx, "CVE-2026-72010", "CVE-2026-72011", "CVE-2026-72012", "CVE-2026-72013"); err != nil {
			return err
		}
		_, _, err := applyDistro(t.Context(), tx, ubuntuVEXFeedID, []DistroFix{
			{Distro: DistroUbuntu, Release: "22.04", Package: "openssl:fips", CVE: "CVE-2026-72012", Status: DistroNotAffected},
			{Distro: DistroUbuntu, Release: "22.04", Package: "openssl:fips-preview", CVE: "CVE-2026-72013", Status: DistroTriage},
		})
		return err
	})
	plain, err := s.DistroCVEs(t.Context(), []DistroPackage{{Distro: DistroUbuntu, Release: "22.04", Package: "openssl"}})
	if err != nil || !slices.Equal(plain, []string{"CVE-2026-72010"}) {
		t.Fatalf("the release's package: %v %v", plain, err)
	}
	streams, err := s.DistroCVEs(t.Context(), []DistroPackage{{Distro: DistroUbuntu, Release: "22.04", Package: "openssl:fips"},
		{Distro: DistroUbuntu, Release: "22.04", Package: "openssl:fips-updates"}, {Distro: DistroUbuntu, Release: "22.04", Package: "openssl:fips-preview"}})
	if err != nil || !slices.Equal(streams, []string{"CVE-2026-72011", "CVE-2026-72012", "CVE-2026-72013"}) {
		t.Fatalf("the FIPS keys: %v %v", streams, err)
	}
}
