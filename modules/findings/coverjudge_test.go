package findings

import (
	"fmt"
	"maps"
	"reflect"
	"slices"
	"testing"
)

// borealisRelay is a synthetic source package absent from every catalogue and record: only the distributions' data names it. Each
// distribution states something about it under each status its data has, for the device's release and for another release.
func borealisRelay() (devices []Asset, vulns []Vuln) {
	pkg := func(id, full string) Software {
		return Software{ID: id, Display: "borealis-relay", Vendor: "borealis-relay", Product: "borealis-relay", Version: "4.2.0", Source: "agent",
			Packaged: true, PkgVersion: full, PkgSource: "borealis-relay"}
	}
	kernel := Software{ID: "u-kernel", Display: "Kernel", Vendor: "Linux", Product: "Kernel", Version: "7.0.0", Source: "agent", Packaged: true,
		PkgVersion: "7.0.0-44.44", PkgSource: "linux-signed"}
	devices = []Asset{
		{ID: "u-1", Name: "relay-01", OS: "Ubuntu 26.04.1 LTS", Software: []Software{pkg("u-relay", "4.2.0-3ubuntu1"), kernel}},
		{ID: "d-1", Name: "relay-02", OS: "Debian GNU/Linux 13 (trixie)", Software: []Software{pkg("d-relay", "4.2.0-3")}},
		// a PPA's build: the distribution's data never speaks for it, so none of its rows is a pair it misses
		{ID: "u-2", Name: "relay-03", OS: "Ubuntu 26.04.1 LTS", Software: []Software{pkg("p-relay", "4.2.0-3~ppa1")}},
		// Red Hat's family: its data states fixed releases only
		{ID: "r-1", Name: "relay-04", OS: "Rocky Linux release 9.4 (Blue Onyx)", Software: []Software{pkg("r-relay", "0:4.2.0-3.el9")}},
	}
	on := map[string]bool{"ubuntu": true, "debian": true, "rhel": true}
	row := func(distro, release, pkg, status, fixed, reason string) DistroFix {
		return DistroFix{Distro: distro, Release: release, Package: pkg, Status: status, Fixed: fixed, Reason: reason}
	}
	only := func(cve string, rows ...DistroFix) Vuln {
		return Vuln{CVE: cve, NVDAnswered: true, Origin: RangeNVD, Distro: rows, DistroOn: on}
	}
	rFixed := map[int]string{0: "0:4.3.1-1.el9", 1: "0:4.2.0-3.el9", 7: "0:4.1.0-2.el9"} // Red Hat's rows of the fixed statuses
	for i, st := range []struct{ status, uFixed, dFixed, reason string }{
		{"fixed", "4.3.1-1ubuntu1", "4.3.1-1", ""},   // above the installed build
		{"fixed", "4.2.0-3ubuntu1", "4.2.0-3", ""},   // at it
		{"not_affected", "", "", ""},                 // stated not affected
		{"open", "", "", ""},                         // no fix yet, no reason
		{"open", "", "", "postponed"},                // no fix yet, Debian's reason
		{"open", "", "", "unimportant"},              // the lowest priority
		{distroTriage, "", "", ""},                   // being triaged
		{"fixed", "4.1.0-1ubuntu0.1", "4.1.0-2", ""}, // below the installed build
	} {
		rows := []DistroFix{row("ubuntu", "26.04", "borealis-relay", st.status, st.uFixed, st.reason), row("debian", "13", "borealis-relay", st.status, st.dFixed, st.reason)}
		if f, ok := rFixed[i]; ok {
			rows = append(rows, row("rhel", "9", "borealis-relay", "fixed", f, ""))
		}
		vulns = append(vulns, only(cveN(92001+i), rows...))
	}
	// another release's row only: not about these devices
	vulns = append(vulns, only("CVE-2026-92101", row("ubuntu", "24.04", "borealis-relay", "fixed", "4.0.1-1ubuntu0.1", ""), row("debian", "12", "borealis-relay", "open", "", ""),
		row("rhel", "8", "borealis-relay", "fixed", "0:4.0.1-1.el8", "")))
	// the running kernel, and an exploited list's entry the distribution alone states for the package
	vulns = append(vulns, only("CVE-2026-92102", row("ubuntu", "26.04", "linux", "open", "", "")))
	listed := only("CVE-2026-92103", row("ubuntu", "26.04", "borealis-relay", "open", "", ""), row("debian", "13", "borealis-relay", "fixed", "4.3.0-1", ""),
		row("rhel", "9", "borealis-relay", "fixed", "0:4.3.0-1.el9", ""))
	listed.Vendor, listed.Product = "Borealis", "Relay"
	vulns = append(vulns, listed)
	return devices, vulns
}

func cveN(n int) string { return fmt.Sprintf("CVE-2026-%d", n) }

// Every (line, CVE) a loaded row of a distribution's data states anything about for an own build's release and source package is a
// pair of the pass, whatever the status and whether or not a record names the product: the count of those the pass missed is zero.
// The count is not empty by construction: the same rows with the pass's pairs taken away, or with a device's part of the catalogue that
// leaves the distribution's entries out (a source of pairs that skips them), are counted missed.
func TestCoverage_EveryLoadedDistributionRowIsAPair(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	devices, vulns := borealisRelay()
	e.inv.assets = map[string]AssetView{}
	e.inv.match = map[string]Asset{}
	for _, a := range devices {
		e.inv.assets[a.ID] = AssetView{ID: a.ID, Hostname: ptr(a.Name), IP: "192.0.2.10", Kind: "server", Approved: true}
		e.inv.match[a.ID] = a
	}
	e.feeds.vulns = vulns
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	c, ok, err := e.svc.Coverage(t.Context())
	if err != nil || !ok {
		t.Fatalf("no coverage: %v", err)
	}
	if want := (&CoverageDistroMissed{Packages: []CoverageMissedPackage{}}); !reflect.DeepEqual(c.DistroMissed, want) {
		t.Errorf("missed %+v, want none", c.DistroMissed)
	}

	set := newMatchSet(vulns)
	ji := judgeInputs{set: set}
	want := map[string]int{"u-1": 10, "d-1": 9, "u-2": 0, "r-1": 4} // the own build's release rows (and the running kernel's), each CVE once
	for _, a := range devices {
		rows, err := readDeviceRows(t.Context(), e.db.Reader(), a.ID)
		if err != nil {
			t.Fatal(err)
		}
		in, err := e.svc.causeInputsOf(t.Context(), rows.questions, cveSet(vulns))
		if err != nil {
			t.Fatal(err)
		}
		dm := newDevMatch(a, set.forDevice(a), *e.clock)
		state, _, _ := pairStates(t.Context(), dm, rows, in)
		if m, _ := distroMissedOf(dm, state, ji); len(m) != 0 {
			t.Errorf("%s: missed %v as the pass reads it", a.ID, m)
		}
		// with no pair at all, every row of the own build's release is missed
		if m, _ := distroMissedOf(dm, map[string]pairState{}, ji); sum(m) != want[a.ID] {
			t.Errorf("%s: %d missed with no pair, want %d (%v)", a.ID, sum(m), want[a.ID], m)
		}
		// a device's part of the catalogue without the entries only the distribution's data brings: their pairs are missed
		part := slices.DeleteFunc(slices.Clone(dm.vulns), func(v Vuln) bool { return len(v.Affected) == 0 && v.Vendor == "" })
		short := newDevMatch(a, part, *e.clock)
		st, _, _ := pairStates(t.Context(), short, deviceRows{}, causeInputs{}) // what this reading relates, without the pass's findings and questions
		m, exploited := distroMissedOf(short, st, ji)
		if wantShort := want[a.ID] - min(want[a.ID], 1); sum(m) != wantShort || exploited != 0 {
			t.Errorf("%s: %d missed (%d exploited) when the part leaves them out, want %d (%v)", a.ID, sum(m), exploited, wantShort, m)
		}
	}
}

func sum(m map[missedPackage]int) int {
	n := 0
	for v := range maps.Values(m) {
		n += v
	}
	return n
}

// Each installation nothing on the box can judge is counted once, by cause: one with an authoritative source of pairs (the
// distribution's own build with its data loaded, or a product identity of any method with a version) is not, and the readings of
// one installation are judged together. An installation whose name carries an exploited-list entry's vendor and product is counted
// apart, first.
func TestCoverage_InstallationsNothingCanJudgeByCause(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	agent := func(id, display, version string) Software {
		return Software{ID: id, Display: display, Vendor: display, Product: display, Version: version, Source: "agent"}
	}
	deb := func(id, name, version, full string) Software {
		s := agent(id, name, version)
		s.Packaged, s.PkgVersion, s.PkgSource = true, full, name
		return s
	}
	native := deb("d-native", "quillon-base", "13.8", "13.8")
	native.PkgOrigin = PkgOriginDistribution
	scan := deb("d-relay", "borealis-relay", "4.2.0", "")
	scan.Source, scan.Packaged = "nmap", false
	ubuntu := Asset{ID: "u-1", Name: "relay-01", OS: "Ubuntu 26.04.1 LTS", Software: []Software{
		deb("d-relay", "borealis-relay", "4.2.0", "4.2.0-3ubuntu1"), // the distribution's own build: judged
		scan, // the same installation read by a scan
		deb("d-relay", "borealis-relay", "5.0.1", "5.0.1"),       // a vendor's build beside it on the line: another installation, nothing names it
		deb("d-zeph", "zephyrine-db-server", "7.0.14", "7.0.14"), // a vendor's package
		deb("d-mark", "quillon", "2.1.0", "2.1.0-1ubuntu26.04"),  // the distribution's mark outside its own form: builder unknown
		native, // the distribution's own native package: no revision to compare
		{ID: "d-cpe", Display: "Acme Widget", Vendor: "Acme", Product: "Widget", CPE: "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*", Source: "scan"}, // product, no version
	}}
	// a distribution whose data the box does not read (Red Hat's family is read now: TestCoverage_RedHatFamilyPackagesAreDecidedByTheirData)
	rhel := Asset{ID: "r-1", Name: "db-01", OS: "openSUSE Leap 15.6", Software: []Software{deb("r-tool", "quillon-tools", "3.0.7", "3.0.7-150600.3.1")}}
	_, vulns := borealisRelay()
	listed := Vuln{CVE: "CVE-2026-92201", NVDAnswered: true, Origin: RangeNVD, Vendor: "Zephyrine", Product: "DB Server"}
	vulns = append(vulns, listed)
	e.inv.assets = map[string]AssetView{}
	e.inv.match = map[string]Asset{}
	for _, a := range []Asset{ubuntu, rhel} {
		e.inv.assets[a.ID] = AssetView{ID: a.ID, Hostname: ptr(a.Name), IP: "192.0.2.10", Kind: "server", Approved: true}
		e.inv.match[a.ID] = a
	}
	e.feeds.vulns = vulns
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	c, ok, err := e.svc.Coverage(t.Context())
	if err != nil || !ok {
		t.Fatalf("no coverage: %v", err)
	}
	// both vendor builds carry an exploited-list entry's names (Borealis Relay, Zephyrine DB Server)
	want := &CoverageUnjudged{Installations: 7, Causes: []CoverageUnjudgedCause{
		{Cause: UnjudgedIdentityNone, Installations: 2, Exploited: 2},
		{Cause: UnjudgedOriginUnknown, Installations: 1},
		{Cause: UnjudgedDistroNoData, Installations: 1},
		{Cause: UnjudgedDistroNative, Installations: 1},
		{Cause: UnjudgedVersionMissing, Installations: 1},
	}, Named: []CoverageNamed{{Software: "borealis-relay", Exploited: "Borealis Relay", Installations: 1},
		{Software: "zephyrine-db-server", Exploited: "Zephyrine DB Server", Installations: 1}}}
	if !reflect.DeepEqual(c.Unjudged, want) {
		t.Errorf("unjudged %+v, want %+v", c.Unjudged, want)
	}
}

// The causes judgeOf names beside a pass's: an own build of a distribution whose data is still to come, and a line the customer's AI
// may still identify (its name has no answer yet).
func TestCoverage_JudgeOfWaitsForDataAndTheAI(t *testing.T) {
	t.Parallel()
	a := Asset{ID: "d-1", OS: "Debian GNU/Linux 13 (trixie)", Software: []Software{
		{ID: "d-relay", Display: "borealis-relay", Vendor: "borealis-relay", Product: "borealis-relay", Version: "4.2.0", Source: "agent", Packaged: true,
			PkgVersion: "4.2.0-3", PkgSource: "borealis-relay"},
		{ID: "d-tool", Display: "Quillon Notes", Vendor: "Quillon", Product: "Quillon Notes", Version: "3.1", Source: "agent"},
	}}
	dm := newDevMatch(a, nil, t0)
	loading := Vuln{DistroOn: map[string]bool{"debian": true}, DistroLoading: map[string]bool{"debian": true}}
	loaded := Vuln{DistroOn: map[string]bool{"debian": true}}
	if got := judgeOf(dm.sws[0], dm.infos[0], false, loading, judgeInputs{}); got != UnjudgedDistroNoData {
		t.Errorf("own build while its data is to come: %q, want %q", got, UnjudgedDistroNoData)
	}
	if got := judgeOf(dm.sws[0], dm.infos[0], false, loaded, judgeInputs{}); got != "" {
		t.Errorf("own build with its data loaded: %q, want judged", got)
	}
	// Alpine's data lists fixed CVEs only: its own build needs a product identity for the rest
	alpine := newDevMatch(Asset{ID: "a-1", OS: "Alpine Linux 3.23.8", Software: []Software{{ID: "a-zz", Display: "zz-unknown-daemon",
		Vendor: "zz-unknown-daemon", Product: "zz-unknown-daemon", Version: "1.2.3", Source: "agent", Packaged: true, PkgVersion: "1.2.3-r0",
		PkgSource: "zz-unknown-daemon"}}}, nil, t0)
	if got := judgeOf(alpine.sws[0], alpine.infos[0], false, loaded, judgeInputs{}); got != UnjudgedIdentityNone {
		t.Errorf("Alpine's own build with no identity: %q, want %q", got, UnjudgedIdentityNone)
	}
	if got := judgeOf(alpine.sws[0], alpine.infos[0], true, loaded, judgeInputs{}); got != "" {
		t.Errorf("Alpine's own build a record names: %q, want judged", got)
	}
	// a Debian native package: by the archive that lists it, or by the distribution's data naming its source for the release
	native := func(origin string) (Software, swInfo) {
		d := newDevMatch(Asset{ID: "d-2", OS: "Debian GNU/Linux 13 (trixie)", Software: []Software{{ID: "d-native", Display: "quillon-base",
			Vendor: "quillon-base", Product: "quillon-base", Version: "13.8", Source: "agent", Packaged: true, PkgVersion: "13.8", PkgSource: "quillon-base",
			PkgOrigin: origin}}}, nil, t0)
		return d.sws[0], d.infos[0]
	}
	data := func(release, fixed string) *matchSet {
		return newMatchSet([]Vuln{{CVE: "CVE-2026-93101", Distro: []DistroFix{{Distro: "debian", Release: release, Package: "quillon-base", Status: "fixed", Fixed: fixed}}}})
	}
	rows, other, revised := data("13", "13.9"), data("12", "13.9"), data("13", "13.9-1")
	for _, c := range []struct {
		name, origin string
		set          *matchSet
		want         string
	}{
		{"listed by the distribution's archive", PkgOriginDistribution, nil, UnjudgedDistroNative},
		{"its source in the distribution's data for the release", "", rows, UnjudgedDistroNative},
		{"its source only in another release's data", "", other, UnjudgedIdentityNone},
		{"the distribution's fixes of its source carry a revision", "", revised, UnjudgedIdentityNone},
		{"a vendor's build", "vendor", rows, UnjudgedIdentityNone},
	} {
		s, in := native(c.origin)
		if got := judgeOf(s, in, false, loaded, judgeInputs{set: c.set}); got != c.want {
			t.Errorf("native package, %s: %q, want %q", c.name, got, c.want)
		}
	}
	ask, ok := unlinkedOf(dm.sws[1], dm.infos[1], IdentityNone)
	if !ok {
		t.Fatal("the program is not one the AI may identify")
	}
	for _, c := range []struct {
		name string
		ji   judgeInputs
		want string
	}{
		{"no AI", judgeInputs{}, UnjudgedIdentityNone},
		{"the AI has not answered", judgeInputs{aiReady: true}, UnjudgedIdentityPending},
		{"the AI answered", judgeInputs{aiReady: true, aiAnswered: map[nameKey]bool{ask.key: true}}, UnjudgedIdentityNone},
	} {
		if got := judgeOf(dm.sws[1], dm.infos[1], false, loaded, c.ji); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// An exploited-list entry names an installation when the installation carries every word of the entry's vendor and product; an entry
// whose product is only the name of a vendor the list names other products of names nothing.
func TestCoverage_ExploitedNamesAreAHint(t *testing.T) {
	t.Parallel()
	entry := func(cve, vendor, product string) Vuln {
		return Vuln{CVE: cve, Vendor: vendor, Product: product}
	}
	set := newMatchSet([]Vuln{entry("CVE-2026-93001", "Zephyrine", "DB Server"), entry("CVE-2026-93002", "Quillon", "Quillon"), entry("CVE-2026-93005", "Git", "Git"),
		entry("CVE-2026-93003", "Borealis", "Borealis"), entry("CVE-2026-93004", "Borealis", "Relay")})
	names := set.exploitedNames()
	for _, c := range []struct {
		display, vendor string
		want            bool
	}{
		{"zephyrine-db-server", "zephyrine-db-server", true},
		{"Zephyrine Studio", "Zephyrine Inc.", false},      // the vendor alone
		{"Quillon Notes 3", "Quillon", true},               // a vendor of one product, named as that product
		{"Borealis Relay Agent", "Borealis Systems", true}, // the vendor's named product
		{"Borealis Viewer", "Borealis Systems", false},     // only the vendor's name, a vendor of several products
		{"Viewer", "Borealis Relay Inc.", false},           // the product's words only in the vendor's name
		{"Git 2.45.1", "The Git Project", true},            // a one-word vendor's product, first in the name
		{"git-swap", "Git Tools", false},                   // not first as a word of its own
	} {
		if got := names.name(Software{Display: c.display, Vendor: c.vendor, Product: c.display}) != ""; got != c.want {
			t.Errorf("%s (%s): %v, want %v", c.display, c.vendor, got, c.want)
		}
	}
}

// An Alpine package is tied to a product only by a record or NVD row that names it: the secdb row of an entry whose NVD rows name
// another product ties nothing, so the package stays one nothing can judge.
func TestCoverage_AnAlpinePackageIsNotIdentifiedByAnotherProductsRow(t *testing.T) {
	t.Parallel()
	pkg := Software{ID: "a-zz", Display: "zz-unknown-daemon", Vendor: "zz-unknown-daemon", Product: "zz-unknown-daemon", Version: "1.2.3",
		Source: "agent", Packaged: true, PkgVersion: "1.2.3-r0", PkgSource: "zz-unknown-daemon"}
	secdb := []DistroFix{{Distro: "alpine", Release: "3.23", Package: "zz-unknown-daemon", Status: "fixed", Fixed: "1.2.4-r0"}}
	for _, c := range []struct {
		name     string
		affected []Affected
	}{
		{"secdb only", nil},
		{"secdb beside another product's NVD row", []Affected{{CPE: "cpe:2.3:a:otherco:otherthing:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: "2.0"}}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			a := Asset{ID: "a-1", Name: "gw-01", OS: "Alpine Linux 3.23.8", Software: []Software{pkg}}
			e.inv.assets = map[string]AssetView{a.ID: {ID: a.ID, Hostname: ptr(a.Name), IP: "192.0.2.10", Kind: "server", Approved: true}}
			e.inv.match = map[string]Asset{a.ID: a}
			e.feeds.vulns = []Vuln{{CVE: "CVE-2026-94001", NVDAnswered: true, Origin: RangeNVD, Distro: secdb, Affected: c.affected}}
			if _, err := e.svc.Reconcile(t.Context()); err != nil {
				t.Fatal(err)
			}
			cov, ok, err := e.svc.Coverage(t.Context())
			if err != nil || !ok {
				t.Fatalf("no coverage: %v", err)
			}
			want := []CoverageUnjudgedCause{{Cause: UnjudgedIdentityNone, Installations: 1}}
			if !reflect.DeepEqual(cov.Unjudged.Causes, want) {
				t.Errorf("unjudged %+v, want %+v", cov.Unjudged.Causes, want)
			}
		})
	}
}
