package inventory

import (
	"context"
	"database/sql"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/lifecycle"
	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/core/store"
)

// One software line per installation (INV-54): two builds of one product and train on one device (the distribution's own package
// and a vendor repository's) are two lines, each with its own readings, and what follows a line (findings, through the lifecycle's
// LineSplit) follows the build it is about. A build is never hidden as a second reading of another build's line.

var (
	distroBuild = observe.PkgMeta{Origin: observe.OriginDistribution, Archive: "Debian"}
	acmeRepo    = observe.PkgMeta{Origin: observe.OriginVendor, Archive: "Acme", Repo: "pkg.acme.example"}
)

// The readings of the two builds as a LineSplit names them.
var (
	distroMoved = lifecycle.LineBuild{Source: "agent", Version: "2.0.1", Pkg: "2.0.1-1", Distro: true}
	repoLeft    = lifecycle.LineBuild{Source: "agent", Version: "2.1.0", Pkg: "2.1.0-1acme1"}
)

// acmeDB is an agent's package row of the synthetic product acme-db (no release trains), built as m says.
func acmeDB(version, pkg string, m observe.PkgMeta) observe.Software {
	return observe.Software{Display: "acme-db", Vendor: "acme", Product: "acme-db", Version: version, Confidence: 0.95, Packaged: true,
		PkgVersion: pkg, PkgSource: "acme-db", Meta: m}
}

// installRig is one box database with the starts of its builds and what the lifecycle's LineSplit was told.
type installRig struct {
	t      *testing.T
	b      *boxStart
	svc    *Service
	splits []lifecycle.LineSplit
}

func newInstallRig(t *testing.T) *installRig {
	t.Helper()
	r := &installRig{t: t, b: newBoxStart(t)}
	r.svc = r.start(nil, "")
	return r
}

// start is a start of a build on the rig's database: its start job runs (ReidentifyLines). ident and rev, when set, are another
// catalogue's identification and revision.
func (r *installRig) start(ident identifier, rev string) *Service {
	r.t.Helper()
	hooks := &lifecycle.Hooks{}
	hooks.Register(lifecycle.Participant{Name: "test", LineSplit: func(_ context.Context, _ *sql.Tx, l lifecycle.LineSplit) error {
		r.splits = append(r.splits, l)
		return nil
	}})
	svc, err := New(Config{DB: r.b.db, Audit: audit.New(nil), Lifecycle: hooks, Clock: func() time.Time {
		r.b.now = r.b.now.Add(time.Second)
		return r.b.now
	}})
	if err != nil {
		r.t.Fatal(err)
	}
	if ident != nil {
		svc.ident, svc.catRev = ident, rev
	}
	if err := svc.ReidentifyLines(r.t.Context()); err != nil {
		r.t.Fatal(err)
	}
	r.svc = svc
	return svc
}

// list is what source reads at ip now (the device's facts first, as a report sends them); it returns the device.
func (r *installRig) list(ip string, src observe.Source, items ...observe.Software) string {
	r.t.Helper()
	hint := observe.AssetHint{IP: netip.MustParseAddr(ip)}
	sightedBy(r.t.Context(), r.t, r.svc, hint, src)
	if err := r.svc.ReplaceSoftware(r.t.Context(), hint, src, nil, items); err != nil {
		r.t.Fatal(err)
	}
	var id string
	if err := r.b.db.Reader().QueryRowContext(r.t.Context(), `SELECT id FROM inv_asset WHERE ip = ?`, ip).Scan(&id); err != nil {
		r.t.Fatal(err)
	}
	return id
}

// acmeLine is a device's acme-db line as stored, with its readings as "source instance release".
type acmeLine struct {
	id, install, version, pkg string
	readings                  []string
}

// acme lists a device's acme-db lines that are not removed, by installation.
func (r *installRig) acme(asset string) map[string]acmeLine {
	r.t.Helper()
	rows, err := r.b.db.Reader().QueryContext(r.t.Context(), `SELECT s.id, s.install, ifnull(s.version, ''), ifnull(s.pkg_version, ''),
		ifnull(r.source || ' ' || r.instance || ' ' || ifnull(r.pkg_version, ifnull(r.version, '')), '')
		FROM inv_software s LEFT JOIN inv_software_reading r ON r.software_id = s.id WHERE s.asset_id = ? AND s.product_key IN ('acme|acme-db', 'acme|database') AND s.state <> 'removed'
		ORDER BY s.id, r.source, r.instance`, asset)
	if err != nil {
		r.t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]acmeLine{}
	for rows.Next() {
		var l acmeLine
		var reading string
		if err := rows.Scan(&l.id, &l.install, &l.version, &l.pkg, &reading); err != nil {
			r.t.Fatal(err)
		}
		if _, dup := out[l.install]; dup && out[l.install].id != l.id {
			r.t.Fatalf("two acme-db lines of installation %q", l.install)
		}
		have := out[l.install]
		l.readings = append(have.readings, reading)
		out[l.install] = l
	}
	return out
}

// events lists the history kinds of a line, oldest first.
func (r *installRig) events(line string) []string {
	r.t.Helper()
	rows, err := r.b.db.Reader().QueryContext(r.t.Context(), `SELECT kind FROM inv_software_event WHERE software_id = ? ORDER BY id`, line)
	if err != nil {
		r.t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			r.t.Fatal(err)
		}
		out = append(out, k)
	}
	return out
}

func (r *installRig) exec(q string, args ...any) {
	r.t.Helper()
	if err := r.b.db.Write(r.t.Context(), func(tx *sql.Tx) error { _, err := tx.ExecContext(r.t.Context(), q, args...); return err }); err != nil {
		r.t.Fatal(err)
	}
}

// merged plants what a build before one line per installation stored for a device that runs two builds of acme-db: one line, the
// two builds its readings told apart by their release (their package release as the instance), each with who built it, the line of no installation.
func (r *installRig) merged(ip string) (asset, line string) {
	r.t.Helper()
	asset = r.list(ip, observe.Osquery, acmeDB("2.0.1", "2.0.1-1", observe.PkgMeta{}), acmeDB("2.1.0", "2.1.0-1acme1", observe.PkgMeta{}))
	got := r.acme(asset)
	if len(got) != 1 || len(got[installPackage+"acme-db"].readings) != 2 {
		r.t.Fatalf("the test needs one line holding both builds, got %+v", got)
	}
	line = got[installPackage+"acme-db"].id
	r.exec(`UPDATE inv_software SET install = '' WHERE id = ?`, line)
	r.exec(`UPDATE inv_software_reading SET pkg_meta = ? WHERE software_id = ? AND pkg_version = '2.0.1-1'`, metaJSON(distroBuild), line)
	r.exec(`UPDATE inv_software_reading SET pkg_meta = ? WHERE software_id = ? AND pkg_version = '2.1.0-1acme1'`, metaJSON(acmeRepo), line)
	return asset, line
}

func TestInstallOf(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		source    string
		packaged  bool
		pkgSource string
		meta      observe.PkgMeta
		want      string
	}{
		{"osquery", true, "acme-db", distroBuild, "distro"},
		{"osquery", true, "acme-db", acmeRepo, "repo:pkg.acme.example"},
		{"box", true, "", observe.PkgMeta{Origin: observe.OriginVendor, Maint: "acme.example"}, "vendor:acme.example"},
		{"osquery", true, "", observe.PkgMeta{Origin: observe.OriginVendor, Vendor: "Acme Corp"}, "vendor:acme corp"},
		{"osquery", true, "", observe.PkgMeta{Origin: observe.OriginVendor, Home: "www.acme.example"}, "vendor:www.acme.example"},
		{"osquery", true, "", observe.PkgMeta{Origin: observe.OriginVendor}, "vendor"},
		// who built it is not stated (osquery reads no apt archive): the package is its own installation
		{"osquery", true, "acme-db", observe.PkgMeta{Maint: "packages.debian.org"}, "package:acme-db"},
		{"wazuh", true, "acme-db-server", observe.PkgMeta{}, "package:acme-db-server"},
		{"osquery", true, "", observe.PkgMeta{Maint: "acme.example"}, ""}, // nor its source package
		{"osquery", true, "", observe.PkgMeta{}, ""},
		{"osquery", false, "", observe.PkgMeta{}, "upstream"}, // a program outside any package
		{"nmap", true, "acme-db", distroBuild, ""},            // a scan tells no installation
		{"manual", true, "acme-db", observe.PkgMeta{}, ""},    // nor a person's entry
	} {
		if got := installOf(c.source, c.packaged, c.pkgSource, metaJSON(c.meta)); got != c.want {
			t.Errorf("installOf(%s, %v, %q, %+v) = %q, want %q", c.source, c.packaged, c.pkgSource, c.meta, got, c.want)
		}
	}
}

// pickLine is the one line choice; each case names the rule it holds.
func TestPickLine(t *testing.T) {
	t.Parallel()
	lines := []lineCand{ // oldest first
		{id: "s-old", install: "distro", version: "2.0.1", pkgVersion: "2.0.1-1", state: statePresent},
		{id: "s-repo", install: "repo:pkg.acme.example", version: "2.1.0", pkgVersion: "2.1.0-1acme1", state: statePresent},
		{id: "s-gone", install: "", version: "1.9.0", state: stateRemoved},
	}
	all := func(lineCand) bool { return true }
	none := func(lineCand) bool { return false }
	for _, c := range []struct {
		name      string
		k         string
		r         Reading
		free      func(lineCand) bool
		want      string
		wantClaim bool
	}{
		{"1: the line of the installation", "repo:pkg.acme.example", Reading{Version: "9.9"}, all, "s-repo", false},
		{"2: unknown, at a line's release", "", Reading{Version: "2.1.0"}, nil, "s-repo", false},
		{"2: unknown, at a line's package release", "", Reading{PkgVersion: "2.0.1-1"}, nil, "s-old", false},
		{"2: unknown, at no line's release: the oldest present", "", Reading{Version: "3.0"}, nil, "s-old", false},
		{"2: unknown, at a removed line's release", "", Reading{Version: "1.9.0"}, nil, "s-gone", false},
		{"3: a free line of the same kind", "repo:mirror.acme.example", Reading{Version: "2.2.0"}, all, "s-repo", true},
		{"3: a free line at the release", "upstream", Reading{Version: "2.0.1"}, all, "s-old", true},
		{"4: no free line", "upstream", Reading{Version: "2.0.1"}, none, "", false},
	} {
		got, claim := pickLine(lines, c.k, c.r, c.free, nil)
		if got != c.want || claim != c.wantClaim {
			t.Errorf("%s: line %q claim %v, want %q claim %v", c.name, got, claim, c.want, c.wantClaim)
		}
	}
}

// Two builds of one product and train in one agent list are two lines, each with its own reading; updating one build leaves the
// other on its own line, still at its release (a fix of the distribution's build never closes what the vendor's build runs).
func TestInstalls_TwoBuildsInOneListAreTwoLines(t *testing.T) {
	t.Parallel()
	r := newInstallRig(t)
	dev := r.list("192.0.2.10", observe.Osquery, acmeDB("2.0.1", "2.0.1-1", distroBuild), acmeDB("2.1.0", "2.1.0-1acme1", acmeRepo))
	got := r.acme(dev)
	distro, repo := got["distro"], got["repo:pkg.acme.example"]
	if len(got) != 2 || distro.pkg != "2.0.1-1" || repo.pkg != "2.1.0-1acme1" {
		t.Fatalf("lines %+v, want one per build", got)
	}
	if !slices.Equal(distro.readings, []string{"osquery  2.0.1-1"}) || !slices.Equal(repo.readings, []string{"osquery  2.1.0-1acme1"}) {
		t.Errorf("readings %v and %v, want each build's own, with no instance", distro.readings, repo.readings)
	}
	if !slices.Equal(r.events(repo.id), []string{"appeared"}) {
		t.Errorf("the vendor build's line history %v, want it appeared", r.events(repo.id))
	}

	r.b.now = r.b.now.Add(time.Hour)
	r.list("192.0.2.10", observe.Osquery, acmeDB("2.0.2", "2.0.2-1", distroBuild), acmeDB("2.1.0", "2.1.0-1acme1", acmeRepo))
	after := r.acme(dev)
	if after["distro"].id != distro.id || after["distro"].pkg != "2.0.2-1" {
		t.Errorf("the distribution's build after its update: %+v, want line %s at 2.0.2-1", after["distro"], distro.id)
	}
	if after["repo:pkg.acme.example"].id != repo.id || after["repo:pkg.acme.example"].pkg != "2.1.0-1acme1" {
		t.Errorf("the vendor's build after the other's update: %+v, want line %s still at 2.1.0-1acme1", after["repo:pkg.acme.example"], repo.id)
	}
	if len(r.splits) != 0 {
		t.Errorf("a list that names both builds split nothing, the lifecycle was told %+v", r.splits)
	}
	r.b.checks()
}

// Lines stored before (one line, the second build a reading with its release as instance) are told apart at the next start, without waiting for the
// agent: the build the line shows keeps its id, the other gets a line of its own (history "split") with its reading, the instance its
// agent sent back, and the lifecycle hears which releases left the line, so the findings of that build follow it. A second start
// changes nothing.
func TestInstalls_StartSplitsTheBuildsALineHeld(t *testing.T) {
	t.Parallel()
	r := newInstallRig(t)
	dev, line := r.merged("192.0.2.11")

	r.start(nil, "")
	got := r.acme(dev)
	repo, distro := got["repo:pkg.acme.example"], got["distro"]
	if len(got) != 2 || repo.id != line || distro.id == "" || distro.id == line {
		t.Fatalf("after the start %+v, want the shown (newer) build on line %s and the other on a line of its own", got, line)
	}
	if !slices.Equal(repo.readings, []string{"osquery  2.1.0-1acme1"}) || !slices.Equal(distro.readings, []string{"osquery  2.0.1-1"}) {
		t.Errorf("readings %v and %v, want each build's own with the instance its agent sent", repo.readings, distro.readings)
	}
	if ev := r.events(distro.id); !slices.Equal(ev, []string{"split"}) {
		t.Errorf("the new line's history %v, want split", ev)
	}
	want := []lifecycle.LineSplit{{Device: dev, From: line, Into: distro.id, Moved: []lifecycle.LineBuild{distroMoved}, Left: []lifecycle.LineBuild{repoLeft}}}
	if fmt.Sprint(r.splits) != fmt.Sprint(want) {
		t.Errorf("the lifecycle was told %+v, want %+v", r.splits, want)
	}
	r.b.checks()

	events, audits := r.b.count(`SELECT count(*) FROM inv_software_event`), r.b.count(`SELECT count(*) FROM core_audit`)
	r.start(nil, "")
	if n := r.b.count(`SELECT count(*) FROM inv_software_event`); n != events || len(r.splits) != 1 ||
		r.b.count(`SELECT count(*) FROM core_audit`) != audits {
		t.Errorf("a second start changed something: events %d → %d, splits %d", events, n, len(r.splits))
	}
	if again := r.acme(dev); fmt.Sprint(again) != fmt.Sprint(got) {
		t.Errorf("after a second start %+v, want %+v", again, got)
	}
}

// The agent's next list after an update tells apart the builds a line stored together when the start could not (the agent sent who
// built them only now): the build the line shows keeps it, the other moves to its own line and the lifecycle hears it.
func TestInstalls_TheNextListSplitsTheBuildsALineHeld(t *testing.T) {
	t.Parallel()
	r := newInstallRig(t)
	dev := r.list("192.0.2.12", observe.Osquery, acmeDB("2.0.1", "2.0.1-1", observe.PkgMeta{}), acmeDB("2.1.0", "2.1.0-1acme1", observe.PkgMeta{}))
	line := r.acme(dev)[installPackage+"acme-db"].id
	r.exec(`UPDATE inv_software SET install = '' WHERE id = ?`, line) // as a build before one line per installation stored it

	r.b.now = r.b.now.Add(time.Hour)
	listed := store.FormatTS(r.b.now)
	r.list("192.0.2.12", observe.Osquery, acmeDB("2.0.1", "2.0.1-1", distroBuild), acmeDB("2.1.0", "2.1.0-1acme1", acmeRepo))
	got := r.acme(dev)
	repo, distro := got["repo:pkg.acme.example"], got["distro"]
	if len(got) != 2 || repo.id != line || distro.id == line {
		t.Fatalf("after the list %+v, want the shown build on line %s and the other on its own", got, line)
	}
	if ev := r.events(distro.id); !slices.Equal(ev, []string{"split"}) {
		t.Errorf("the new line's history %v, want split", ev)
	}
	want := []lifecycle.LineSplit{{Device: dev, From: line, Into: distro.id, Moved: []lifecycle.LineBuild{distroMoved}, Left: []lifecycle.LineBuild{repoLeft}}}
	if fmt.Sprint(r.splits) != fmt.Sprint(want) {
		t.Errorf("the lifecycle was told %+v, want %+v", r.splits, want)
	}
	var first, read string
	if err := r.b.db.Reader().QueryRowContext(t.Context(), `SELECT r.first_seen, s.first_seen FROM inv_software_reading r JOIN inv_software s ON s.id = r.software_id
		WHERE s.id = ?`, distro.id).Scan(&read, &first); err != nil || read >= listed || first != read {
		t.Errorf("the build split off: reading first seen %s, line first seen %s (%v), want both when the agent first read it", read, first, err)
	}
	r.b.checks()
}

// A single build whose key changes (another repository host, then an agent that no longer says who built it) keeps its line: a line
// is made only for two builds read at the same time.
func TestInstalls_ABuildWhoseKeyChangesKeepsItsLine(t *testing.T) {
	t.Parallel()
	r := newInstallRig(t)
	dev := r.list("192.0.2.13", observe.Osquery, acmeDB("2.1.0", "2.1.0-1acme1", acmeRepo))
	line := r.acme(dev)["repo:pkg.acme.example"].id
	mirror := acmeRepo
	mirror.Repo = "mirror.acme.example"
	for _, step := range []observe.Software{
		acmeDB("2.1.0", "2.1.0-1acme1", mirror),
		acmeDB("2.1.1", "2.1.1-1acme1", acmeRepo), // updated, back on the first host
		acmeDB("2.1.1", "2.1.1-1acme1", observe.PkgMeta{}),
	} {
		r.b.now = r.b.now.Add(time.Hour)
		r.list("192.0.2.13", observe.Osquery, step)
		got := r.acme(dev)
		if len(got) != 1 {
			t.Fatalf("%+v: lines %+v, want the one", step.Meta, got)
		}
		for _, l := range got {
			if l.id != line {
				t.Errorf("%+v: line %s, want %s kept", step.Meta, l.id, line)
			}
		}
	}
	if slices.Contains(r.events(line), "split") || len(r.splits) != 0 {
		t.Errorf("history %v, splits %+v: nothing was split", r.events(line), r.splits)
	}
	r.b.checks()
}

// A scan's reading tells no installation: of two lines it joins the one at its release, else the oldest present one; with one line,
// that line. A person's version on one of two lines stays on that line.
func TestInstalls_AReadingOfNoInstallationJoinsByRelease(t *testing.T) {
	t.Parallel()
	r := newInstallRig(t)
	dev := r.list("192.0.2.14", observe.Osquery, acmeDB("2.0.1", "2.0.1-1", distroBuild), acmeDB("2.1.0", "2.1.0-1acme1", acmeRepo))
	scan := func(version string) {
		t.Helper()
		r.list("192.0.2.14", observe.Nmap, observe.Software{Display: "acme-db", Vendor: "acme", Product: "acme-db", Version: version, Instance: "tcp/5432", Confidence: 0.8})
	}
	scanned := func(l acmeLine) bool {
		return slices.ContainsFunc(l.readings, func(s string) bool { return strings.HasPrefix(s, "nmap ") })
	}
	for _, c := range []struct{ version, want string }{{"2.1.0", "repo:pkg.acme.example"}, {"2.0.1", "distro"}, {"2.5.0", ""}} {
		scan(c.version)
		got := r.acme(dev)
		n := 0
		for _, l := range got {
			if scanned(l) {
				n++
			}
		}
		if len(got) != 2 || n != 1 || c.want != "" && !scanned(got[c.want]) {
			t.Errorf("a scan reading %s: %+v, want it on one line (the %q one)", c.version, got, c.want)
		}
	}
	one := r.list("192.0.2.15", observe.Osquery, acmeDB("2.1.0", "2.1.0-1acme1", acmeRepo))
	r.list("192.0.2.15", observe.Nmap, observe.Software{Display: "acme-db", Vendor: "acme", Product: "acme-db", Version: "9.9", Instance: "tcp/5432", Confidence: 0.8})
	if got := r.acme(one); len(got) != 1 || len(got["repo:pkg.acme.example"].readings) != 2 {
		t.Errorf("a scan beside one line: %+v, want it on that line", got)
	}

	repo := r.acme(dev)["repo:pkg.acme.example"].id
	v := "2.1.1"
	if err := r.svc.EditSoftware(t.Context(), "it@acme.example", dev, repo, SoftwareEdit{Version: &v, Confirm: true}); err != nil {
		t.Fatal(err)
	}
	got := r.acme(dev)
	if len(got) != 2 || got["repo:pkg.acme.example"].id != repo || !slices.ContainsFunc(got["repo:pkg.acme.example"].readings, func(s string) bool { return strings.HasPrefix(s, "manual ") }) {
		t.Errorf("a person's version on the vendor build's line: %+v, want it on line %s", got, repo)
	}
	r.b.checks()
}

// A merge never folds two builds into one line: a line of a known installation folds only into the other device's line of the same
// one, a line of none known into one line at most (the one at its release first).
func TestInstalls_AMergeNeverFoldsTwoBuilds(t *testing.T) {
	t.Parallel()
	r := newInstallRig(t)
	both := r.list("192.0.2.16", observe.Osquery, acmeDB("2.0.1", "2.0.1-1", distroBuild), acmeDB("2.1.0", "2.1.0-1acme1", acmeRepo))
	hand, err := r.svc.AddDevice(t.Context(), "it@acme.example", AddInput{Vendor: "acme", Product: "acme-db", Version: "2.1.0", Name: "db-01", IP: "192.0.2.17"})
	if err != nil {
		t.Fatal(err)
	}
	if err := r.svc.Merge(t.Context(), "it@acme.example", both, hand.ID); err != nil {
		t.Fatal(err)
	}
	got := r.acme(both)
	if len(got) != 2 || !slices.ContainsFunc(got["repo:pkg.acme.example"].readings, func(s string) bool { return strings.HasPrefix(s, "manual ") }) {
		t.Errorf("after merging a device added by hand: %+v, want two lines, the person's entry on the line at its release", got)
	}

	distroOnly := r.list("192.0.2.18", observe.Osquery, acmeDB("2.0.1", "2.0.1-1", distroBuild))
	repoOnly := r.list("192.0.2.19", observe.Osquery, acmeDB("2.1.0", "2.1.0-1acme1", acmeRepo))
	if err := r.svc.Merge(t.Context(), "it@acme.example", repoOnly, distroOnly); err != nil {
		t.Fatal(err)
	}
	if got := r.acme(repoOnly); len(got) != 2 || len(got["distro"].readings) != 1 || len(got["repo:pkg.acme.example"].readings) != 1 {
		t.Errorf("after merging two devices of one build each: %+v, want both builds on lines of their own", got)
	}
	r.b.checks()
}

// What tells no installation stays as it was: two releases of a program outside any package (a Windows agent) or of packages whose
// builder the agent does not say are one line, told apart by their release.
func TestInstalls_NoInstallationKeyIsOneLineAsBefore(t *testing.T) {
	t.Parallel()
	r := newInstallRig(t)
	program := func(version string) observe.Software {
		return observe.Software{Display: "acme-db", Vendor: "acme", Product: "acme-db", Version: version, Confidence: 0.9}
	}
	for i, items := range [][]observe.Software{
		{program("2.0.1"), program("2.1.0")},
		{acmeDB("2.0.1", "2.0.1-1", observe.PkgMeta{}), acmeDB("2.1.0", "2.1.0-1acme1", observe.PkgMeta{})},
	} {
		dev := r.list(fmt.Sprintf("192.0.2.%d", 20+i), observe.Osquery, items...)
		got := r.acme(dev)
		if len(got) != 1 {
			t.Fatalf("case %d: lines %+v, want one", i, got)
		}
		for _, l := range got {
			if len(l.readings) != 2 || len(strings.Fields(l.readings[0])) != 3 || len(strings.Fields(l.readings[1])) != 3 { // source, instance, release
				t.Errorf("case %d: readings %v, want two told apart by their release", i, l.readings)
			}
		}
	}
	r.start(nil, "")
	if len(r.splits) != 0 {
		t.Errorf("the start split %+v", r.splits)
	}
	r.b.checks()
}

// The catalogue pass renames one of two lines of one product and train (another product key) without a unique-index failure, and
// both installations keep their lines.
func TestInstalls_IdentifyingOneOfTwoLinesAgain(t *testing.T) {
	t.Parallel()
	r := newInstallRig(t)
	dev := r.list("192.0.2.22", observe.Osquery, acmeDB("2.0.1", "2.0.1-1", distroBuild), acmeDB("2.1.0", "2.1.0-1acme1", acmeRepo))
	before := r.acme(dev)
	renamed := func(it SoftwareItem, source string) (lineIdentity, string) {
		id, v := identify(it, source)
		if it.Product == "acme-db" {
			id.productKey = "acme|database"
		}
		return id, v
	}
	r.start(renamed, "renamed")
	got := r.acme(dev)
	if len(got) != 2 || got["distro"].id != before["distro"].id || got["repo:pkg.acme.example"].id != before["repo:pkg.acme.example"].id {
		t.Errorf("after the catalogue pass %+v, want both lines kept (%+v)", got, before)
	}
	if n := r.b.count(`SELECT count(*) FROM inv_software WHERE asset_id = ? AND product_key = 'acme|database'`, dev); n != 2 {
		t.Errorf("%d lines took the new product key, want both", n)
	}
	r.b.checks()
}

// An agent that does not say who built its packages (osquery reads no apt archive) and a device with the distribution's package and a
// vendor repository's of one product and train (openjdk-17 and temurin-17-jre): two package names are two installations, so two
// lines, each upgraded on its own.
func TestInstalls_TwoPackagesOfNoStatedBuilderAreTwoLines(t *testing.T) {
	t.Parallel()
	r := newInstallRig(t)
	const ip = "192.0.2.50"
	distro := func(v, p string) observe.Software {
		return acmeAs("acme-db", v, p, observe.PkgMeta{Maint: "packages.debian.org"})
	}
	vendor := func(v, p string) observe.Software {
		return acmeAs("acme-db-vendor", v, p, observe.PkgMeta{Maint: "acme.example"})
	}
	dev := r.list(ip, observe.Osquery, distro("2.0.1", "2.0.1-1"), vendor("2.1.0", "2.1.0-0"))
	got := r.acme(dev)
	d, v := got["package:acme-db"], got["package:acme-db-vendor"]
	if len(got) != 2 || d.pkg != "2.0.1-1" || v.pkg != "2.1.0-0" {
		t.Fatalf("lines %+v, want one per package", got)
	}
	if !slices.Equal(d.readings, []string{"osquery  2.0.1-1"}) || !slices.Equal(v.readings, []string{"osquery  2.1.0-0"}) {
		t.Errorf("readings %v and %v, want each package's own, with no instance", d.readings, v.readings)
	}

	r.b.now = r.b.now.Add(time.Hour)
	r.list(ip, observe.Osquery, distro("2.0.2", "2.0.2-1"), vendor("2.1.0", "2.1.0-0"))
	after := r.acme(dev)
	if after["package:acme-db"].id != d.id || after["package:acme-db"].pkg != "2.0.2-1" ||
		after["package:acme-db-vendor"].id != v.id || after["package:acme-db-vendor"].pkg != "2.1.0-0" {
		t.Errorf("after the distribution's package's update: %+v, want lines %s at 2.0.2-1 and %s still at 2.1.0-0", after, d.id, v.id)
	}
	if len(r.splits) != 0 {
		t.Errorf("a list that names both packages split nothing, the lifecycle was told %+v", r.splits)
	}
	r.b.checks()
}

// A line stored with two packages of no stated builder on it (the second as a reading with its release as instance) is split at
// start: the package that holds the effective reading keeps the line, the other moves to its own and the lifecycle hears it.
func TestInstalls_StartSplitsTwoPackagesALineHeld(t *testing.T) {
	t.Parallel()
	r := newInstallRig(t)
	dev := r.list("192.0.2.51", observe.Osquery, acmeDB("2.0.1", "2.0.1-1", observe.PkgMeta{}), acmeDB("2.1.0", "2.1.0-0", observe.PkgMeta{}))
	stored := r.acme(dev)
	if len(stored) != 1 {
		t.Fatalf("the test needs one line holding both packages, got %+v", stored)
	}
	var line string
	for _, l := range stored {
		line = l.id
	}
	r.exec(`UPDATE inv_software SET install = '' WHERE id = ?`, line)
	r.exec(`UPDATE inv_software_reading SET pkg_source = 'acme-db-vendor' WHERE software_id = ? AND pkg_version = '2.1.0-0'`, line)

	r.start(nil, "")
	got := r.acme(dev)
	v, d := got["package:acme-db-vendor"], got["package:acme-db"]
	if len(got) != 2 || v.id != line || d.id == "" || d.id == line {
		t.Fatalf("after the start %+v, want the shown (newer) package on line %s and the other on a line of its own", got, line)
	}
	if len(r.splits) != 1 || r.splits[0].From != line || r.splits[0].Into != d.id || len(r.splits[0].Moved) != 1 || r.splits[0].Moved[0].Pkg != "2.0.1-1" {
		t.Errorf("the lifecycle was told %+v, want the 2.0.1-1 package moved from %s to %s", r.splits, line, d.id)
	}
	r.b.checks()

	events := r.b.count(`SELECT count(*) FROM inv_software_event`)
	r.start(nil, "")
	if n := r.b.count(`SELECT count(*) FROM inv_software_event`); n != events || len(r.splits) != 1 {
		t.Errorf("a second start changed something: events %d → %d, splits %d", events, n, len(r.splits))
	}
}

// osquery on the box itself, beside the box's own list: the box states who built each package (its apt archive), osquery does not.
// One package is one line whichever list comes first, while the two read different releases, and across a start.
func TestInstalls_TheBoxListAndOsqueryOnOneDeviceAreOneLine(t *testing.T) {
	t.Parallel()
	for _, order := range []string{"box first", "osquery first"} {
		t.Run(order, func(t *testing.T) {
			t.Parallel()
			r := newInstallRig(t)
			const ip = "192.0.2.60"
			lists := []func(pkg string){
				func(pkg string) { r.list(ip, observe.Box, acmeDB("2.0.1", pkg, distroBuild)) },
				func(pkg string) { r.list(ip, observe.Osquery, acmeDB("2.0.1", pkg, observe.PkgMeta{})) },
			}
			if order == "osquery first" {
				lists[0], lists[1] = lists[1], lists[0]
			}
			for _, l := range lists {
				l("2.0.1-1")
			}
			dev := r.list(ip, observe.Box, acmeDB("2.0.1", "2.0.1-1", distroBuild))
			got := r.acme(dev)
			if len(got) != 1 || got["distro"].id == "" || len(got["distro"].readings) != 2 {
				t.Fatalf("lines %+v, want one distro line with both lists' reading", got)
			}
			line := got["distro"].id

			r.b.now = r.b.now.Add(time.Hour) // the box read an update osquery has not reported yet
			r.list(ip, observe.Box, acmeDB("2.0.1", "2.0.1-2", distroBuild))
			r.start(nil, "")
			r.list(ip, observe.Osquery, acmeDB("2.0.1", "2.0.1-1", observe.PkgMeta{}))
			if after := r.acme(dev); len(after) != 1 || after["distro"].id != line {
				t.Errorf("after an update one list read first: %+v, want line %s alone", after, line)
			}
			if len(r.splits) != 0 {
				t.Errorf("the lifecycle was told %+v, want no split", r.splits)
			}
			r.b.checks()
		})
	}
}

// A line stored before with the box's reading and osquery's of one package (osquery's joined by release) is not split at start.
func TestInstalls_StartKeepsTheBoxAndOsqueryReadingsOfOnePackage(t *testing.T) {
	t.Parallel()
	r := newInstallRig(t)
	const ip = "192.0.2.61"
	dev := r.list(ip, observe.Box, acmeDB("2.0.1", "2.0.1-1", distroBuild))
	line := r.acme(dev)["distro"].id
	r.list(ip, observe.Osquery, acmeDB("2.0.1", "2.0.1-1", observe.PkgMeta{}))
	r.start(nil, "")
	if got := r.acme(dev); len(got) != 1 || got["distro"].id != line || len(got["distro"].readings) != 2 {
		t.Errorf("after the start %+v, want line %s with both readings", got, line)
	}
	if len(r.splits) != 0 {
		t.Errorf("the lifecycle was told %+v, want no split", r.splits)
	}
	r.b.checks()
}

// One build whose source package changes name keeps its line: a source renamed at a distribution upgrade (a t64 rename), or the
// agent's one item of two sources at one release taking the other source's name (grub2 and grub2-unsigned).
func TestInstalls_ABuildWhoseSourcePackageChangesKeepsItsLine(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name               string
		from, to           string
		fromPkg, toPkg, v2 string
	}{
		{"renamed at an upgrade", "acme-db", "acme-db-t64", "2.0.1-1", "2.1.0-1", "2.1.0"},
		{"the other source of one release", "acme-db", "acme-db-unsigned", "2.0.1-1", "2.0.1-1", "2.0.1"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			r := newInstallRig(t)
			const ip = "192.0.2.62"
			item := func(src, v, pkg string) observe.Software {
				sw := acmeDB(v, pkg, observe.PkgMeta{})
				sw.PkgSource = src
				return sw
			}
			dev := r.list(ip, observe.Osquery, item(c.from, "2.0.1", c.fromPkg))
			line := r.acme(dev)[installPackage+c.from].id
			r.b.now = r.b.now.Add(time.Hour)
			r.list(ip, observe.Osquery, item(c.to, c.v2, c.toPkg))
			got := r.acme(dev)
			if len(got) != 1 || got[installPackage+c.to].id != line {
				t.Errorf("after the source became %s: %+v, want line %s alone", c.to, got, line)
			}
			if ev := r.events(line); slices.Contains(ev, "removed") || slices.Contains(ev, "split") {
				t.Errorf("line history %v: the build never left", ev)
			}
			r.b.checks()
		})
	}
}
