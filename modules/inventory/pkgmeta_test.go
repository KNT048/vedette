package inventory_test

import (
	"database/sql"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/modules/inventory"
)

// An agent's package reading keeps who built the package (pkg_meta) as the boundary cleans it: an address part, a quote, a name or an
// oversize label never reaches the store. A sensor's claim keeps none, a list without it clears it, and a reading that moves keeps it.
func TestReadingKeepsWhoBuiltThePackage(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	hint := observe.AssetHint{IP: netip.MustParseAddr("192.168.20.61")}
	widget := func(m observe.PkgMeta) observe.Software {
		return observe.Software{Display: "acme-widget", Vendor: "acme-widget", Product: "acme-widget", Version: "2.1.0", Confidence: 0.95, Packaged: true,
			PkgVersion: "2.1.0-1", PkgSource: "acme-widget", Meta: m}
	}
	put := func(src observe.Source, sw ...observe.Software) {
		t.Helper()
		sightedBy(t.Context(), t, e.svc, hint, src)
		if err := e.svc.ReplaceSoftware(e.ctx(), hint, src, nil, sw); err != nil {
			t.Fatal(err)
		}
	}
	stored := func(src string) (string, bool) {
		t.Helper()
		var m sql.NullString
		err := e.db.Reader().QueryRowContext(e.ctx(), `SELECT r.pkg_meta FROM inv_software_reading r JOIN inv_software s ON s.id = r.software_id
			WHERE s.asset_id = ? AND s.product = 'acme-widget' AND r.source = ?`, e.idOf("192.168.20.61"), src).Scan(&m)
		if err != nil {
			t.Fatalf("read pkg_meta of %s: %v", src, err)
		}
		return m.String, m.Valid
	}

	put(observe.Osquery, widget(observe.PkgMeta{Origin: observe.OriginVendor, Archive: "Acme Repo", Repo: "repo.example.com", Maint: "Example.COM", Home: "www.example.com"}))
	if got, _ := stored("osquery"); got != `{"origin":"vendor","archive":"Acme Repo","repo_host":"repo.example.com","maintainer_domain":"example.com","homepage_host":"www.example.com"}` {
		t.Fatalf("stored %s", got)
	}
	put(observe.Osquery, widget(observe.PkgMeta{Origin: observe.OriginDistribution, Vendor: "Rocky Enterprise Software Foundation", SourcePackage: "acme"})) // an rpm's source package (INV-61)
	if got, _ := stored("osquery"); got != `{"origin":"distribution","vendor":"Rocky Enterprise Software Foundation","source_package":"acme"}` {
		t.Fatalf("stored %s", got)
	}

	long := strings.Repeat("Acme ", 60)
	put(observe.Osquery, widget(observe.PkgMeta{Origin: "trusted", Archive: `Acme"},"origin":"distribution`, Repo: "repo.example.com/../x", Maint: "Jane Doe <jane@example.com>",
		Vendor: long, Home: "javascript:alert(1)", SourcePackage: `acme","origin":"distribution`}))
	got, _ := stored("osquery")
	if strings.Contains(got, "Jane") || strings.Contains(got, "@") || strings.Contains(got, "distribution") || strings.Contains(got, "javascript") || strings.Contains(got, "source_package") ||
		!strings.Contains(got, `"vendor":"`+strings.TrimSpace(long[:64])+`"`) {
		t.Fatalf("a dirty item stored %s; want only the vendor, cut to 64 characters", got)
	}

	put(observe.Osquery, widget(observe.PkgMeta{})) // an agent that does not send it (an older one): nothing is kept
	if got, ok := stored("osquery"); ok {
		t.Fatalf("a list without metadata kept %s", got)
	}

	put(observe.Scan, widget(observe.PkgMeta{Origin: observe.OriginDistribution, Maint: "example.com"})) // only an agent reads a package database
	if got, ok := stored("scan"); ok {
		t.Fatalf("a scan's claim stored %s", got)
	}
}

// The matcher's input carries who built each package (MatchSoftware.PkgOrigin): the agent's word, distribution or vendor, and nothing
// when the agent sent none; and the whole metadata as kept (MatchSoftware.Meta), from which findings tells who made a vendor's package.
func TestMatchInputCarriesWhoBuiltThePackage(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	hint := observe.AssetHint{IP: netip.MustParseAddr("192.168.20.62")}
	origin := func(m observe.PkgMeta) (string, observe.PkgMeta) {
		t.Helper()
		sw := observe.Software{Display: "acme-widget", Vendor: "acme-widget", Product: "acme-widget", Version: "2.3.0", Confidence: 0.95, Packaged: true,
			PkgVersion: "2.3.0-1ubuntu1", PkgSource: "acme-widget", Meta: m}
		sightedBy(t.Context(), t, e.svc, hint, observe.Osquery)
		if err := e.svc.ReplaceSoftware(e.ctx(), hint, observe.Osquery, nil, []observe.Software{sw}); err != nil {
			t.Fatal(err)
		}
		md, ok, err := e.svc.MatchInput(e.ctx(), e.idOf("192.168.20.62"))
		if err != nil || !ok {
			t.Fatalf("match input: %v %v", ok, err)
		}
		for _, s := range md.Software {
			if s.Product == "acme-widget" {
				return s.PkgOrigin, s.Meta
			}
		}
		t.Fatalf("no acme-widget row in %+v", md.Software)
		return "", observe.PkgMeta{}
	}
	for _, c := range []struct {
		meta observe.PkgMeta
		want string
	}{
		{observe.PkgMeta{Origin: observe.OriginDistribution, Archive: "Ubuntu"}, observe.OriginDistribution},
		{observe.PkgMeta{Origin: observe.OriginVendor, Archive: "Acme Repo"}, observe.OriginVendor},
		{observe.PkgMeta{Maint: "example.com"}, ""},
		{observe.PkgMeta{Origin: observe.OriginVendor, Archive: "Acme", Repo: "pkg.acme.example", Maint: "acme.example", Home: "www.acme.example"}, observe.OriginVendor},
		{observe.PkgMeta{}, ""},
	} {
		if got, meta := origin(c.meta); got != c.want || meta != c.meta.Clean() {
			t.Errorf("meta %+v: origin %q and %+v, want %q and the metadata as kept", c.meta, got, meta, c.want)
		}
	}
}

// An rpm's source package is a fact of the line's release (INV-61): the matcher's input carries the name any agent reading of the line
// at the same package version states, so a line two agents read keeps it whichever reading is the effective one (Wazuh's newer reading
// states none: osquery's list alone carries the source rpm). A reading of another release, or two agents that name two sources, give
// none.
func TestMatchInputKeepsTheSourcePackageOfTheLine(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	rpmLibs := func(pkgVersion, source string) observe.Software {
		return observe.Software{Display: "rpm-libs", Vendor: "rpm-libs", Product: "rpm-libs", Version: "4.16.1.3", Confidence: 0.95, Packaged: true,
			PkgVersion: pkgVersion, PkgSource: "rpm-libs", Meta: observe.PkgMeta{Origin: observe.OriginDistribution, Vendor: "Rocky Enterprise Software Foundation", SourcePackage: source}}
	}
	send := func(ip string, src observe.Source, sw observe.Software) {
		t.Helper()
		e.tick(time.Hour)
		hint := observe.AssetHint{IP: netip.MustParseAddr(ip)}
		sightedBy(t.Context(), t, e.svc, hint, src)
		if err := e.svc.ReplaceSoftware(e.ctx(), hint, src, nil, []observe.Software{sw}); err != nil {
			t.Fatal(err)
		}
	}
	sources := func(ip string) map[string]string { // the source package of each release the matcher reads of the line
		t.Helper()
		md, ok, err := e.svc.MatchInput(e.ctx(), e.idOf(ip))
		if err != nil || !ok {
			t.Fatalf("match input: %v %v", ok, err)
		}
		out := map[string]string{}
		for _, s := range md.Software {
			if s.Product != "rpm-libs" {
				continue
			}
			if s.Meta.Vendor == "" || s.PkgOrigin != observe.OriginDistribution {
				t.Errorf("%s lost who built it: %+v", ip, s)
			}
			if prev, seen := out[s.PkgVersion]; seen && prev != s.Meta.SourcePackage {
				t.Errorf("%s: two rows of %s say %q and %q", ip, s.PkgVersion, prev, s.Meta.SourcePackage)
			}
			out[s.PkgVersion] = s.Meta.SourcePackage
		}
		return out
	}
	const v43, v44 = "0:4.16.1.3-43.el9_9", "0:4.16.1.3-44.el9_9"

	send("192.168.20.63", observe.Osquery, rpmLibs(v43, "rpm"))
	send("192.168.20.63", observe.Wazuh, rpmLibs(v43, "")) // newer: the effective reading
	if got := sources("192.168.20.63"); len(got) != 1 || got[v43] != "rpm" {
		t.Errorf("osquery states it, the newer Wazuh reading does not: %v, want rpm", got)
	}

	send("192.168.20.64", observe.Osquery, rpmLibs(v43, "rpm"))
	send("192.168.20.64", observe.Wazuh, rpmLibs(v44, ""))
	if got := sources("192.168.20.64"); got[v44] != "" || (got[v43] != "" && got[v43] != "rpm") {
		t.Errorf("Wazuh reads another release: %v, want none on %s", got, v44)
	}

	send("192.168.20.65", observe.Osquery, rpmLibs(v43, "rpm"))
	send("192.168.20.65", observe.Wazuh, rpmLibs(v43, "rpm5"))
	if got := sources("192.168.20.65"); len(got) != 1 || got[v43] != "" {
		t.Errorf("two agents name two sources: %v, want none", got)
	}
}

// The first list that carries the source package of its rpm rows changes nothing of the lines: the same lines, the same installations,
// no software event of a release; it is a change of what findings reads of the readings (the device is matched again, INV-28).
func TestAListWithTheSourcePackageKeepsItsLines(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	hint := observe.AssetHint{IP: netip.MustParseAddr("192.168.20.66")}
	list := func(withSource bool) []observe.Software {
		var out []observe.Software
		for _, p := range []struct{ name, version, release, source string }{
			{"rpm", "4.16.1.3", "43.el9_9", "rpm"}, {"rpm-libs", "4.16.1.3", "43.el9_9", "rpm"}, {"python3", "3.9.25", "16.el9_9", "python3.9"},
			{"python3-libs", "3.9.25", "16.el9_9", "python3.9"}, {"gpg-pubkey", "5a6340b3", "6229229e", ""},
		} {
			m := observe.PkgMeta{Origin: observe.OriginDistribution, Vendor: "Rocky Enterprise Software Foundation"}
			if withSource {
				m.SourcePackage = p.source
			}
			out = append(out, observe.Software{Display: p.name, Vendor: p.name, Product: p.name, Version: p.version, Confidence: 0.95, Packaged: true,
				PkgVersion: "0:" + p.version + "-" + p.release, PkgSource: p.name, Meta: m})
		}
		return out
	}
	send := func(items []observe.Software) int {
		t.Helper()
		e.tick(time.Hour)
		e.ev.reset()
		sightedBy(t.Context(), t, e.svc, hint, observe.Osquery)
		if err := e.svc.ReplaceSoftware(e.ctx(), hint, observe.Osquery, nil, items); err != nil {
			t.Fatal(err)
		}
		return len(e.ev.named(inventory.EventSoftwareChanged))
	}
	lines := func() []string {
		t.Helper()
		rows, err := e.db.Reader().QueryContext(e.ctx(), `SELECT id || ' ' || product || ' ' || state FROM inv_software WHERE asset_id = ? ORDER BY id`, e.idOf("192.168.20.66"))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rows.Close() }()
		var out []string
		for rows.Next() {
			var s string
			if err := rows.Scan(&s); err != nil {
				t.Fatal(err)
			}
			out = append(out, s)
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			t.Fatal(err)
		}
		return out
	}
	send(list(false))
	before, events := lines(), e.count(`SELECT count(*) FROM inv_software_event`)
	if len(before) != 5 {
		t.Fatalf("lines %v", before)
	}
	if n := send(list(true)); n != 1 {
		t.Errorf("the list with the source packages: %d software events, want 1 (the device is matched again)", n)
	}
	if after := lines(); !slices.Equal(after, before) {
		t.Errorf("the lines changed:\nbefore %v\nafter  %v", before, after)
	}
	if n := e.count(`SELECT count(*) FROM inv_software_event`); n != events {
		t.Errorf("%d release events written, want none", n-events)
	}
	md, ok, err := e.svc.MatchInput(e.ctx(), e.idOf("192.168.20.66"))
	if err != nil || !ok {
		t.Fatalf("match input: %v %v", ok, err)
	}
	for _, s := range md.Software {
		if want := map[string]string{"rpm": "rpm", "rpm-libs": "rpm", "python3": "python3.9", "python3-libs": "python3.9"}[s.Product]; s.Meta.SourcePackage != want {
			t.Errorf("%s: source package %q, want %q", s.Product, s.Meta.SourcePackage, want)
		}
	}
	if n := send(list(true)); n != 0 {
		t.Errorf("the same list again: %d software events, want none", n)
	}
}

// A deb's source version is a fact of the line's release: the matcher's input carries the one any agent reading of the line at the
// same package version and source states, also when a newer reading of another agent states none, and the stored text keeps it.
func TestMatchInputKeepsTheSourceVersionOfTheLine(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	tool := func(sourceVersion string) observe.Software {
		return observe.Software{Display: "acme-tool", Vendor: "acme-tool", Product: "acme-tool", Version: "1.0", Confidence: 0.95, Packaged: true,
			PkgVersion: "2:1.0-3", PkgSource: "acme-suite", Meta: observe.PkgMeta{SourceVersion: sourceVersion}}
	}
	send := func(ip string, src observe.Source, sw observe.Software) {
		t.Helper()
		e.tick(time.Hour)
		hint := observe.AssetHint{IP: netip.MustParseAddr(ip)}
		sightedBy(t.Context(), t, e.svc, hint, src)
		if err := e.svc.ReplaceSoftware(e.ctx(), hint, src, nil, []observe.Software{sw}); err != nil {
			t.Fatal(err)
		}
	}
	versions := func(ip string) []string {
		t.Helper()
		md, ok, err := e.svc.MatchInput(e.ctx(), e.idOf(ip))
		if err != nil || !ok {
			t.Fatalf("match input: %v %v", ok, err)
		}
		var out []string
		for _, s := range md.Software {
			if s.Product == "acme-tool" {
				out = append(out, s.Meta.SourceVersion)
			}
		}
		return out
	}
	send("192.168.20.71", observe.Osquery, tool("2.5-3"))
	send("192.168.20.71", observe.Wazuh, tool("")) // newer: the effective reading
	if got := versions("192.168.20.71"); !slices.Equal(got, []string{"2.5-3"}) {
		t.Errorf("one agent states it: %q", got)
	}
	send("192.168.20.72", observe.Osquery, tool("2.5-3"))
	send("192.168.20.72", observe.Wazuh, tool("2.6-1"))
	if got := versions("192.168.20.72"); !slices.Equal(got, []string{""}) && !slices.Equal(got, []string{"2.6-1"}) {
		t.Errorf("two agents state two: %q", got)
	}
}
