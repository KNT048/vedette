package findings

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// Every statement a distribution's data makes about its own build of a package decides the pair (installation, CVE), whether or not a
// CVE record or NVD names the product (a CVE the distribution alone lists for the package is a pair all the same):
//   - fixed F above the installed build: affected with that fix (a finding); fixed at or below it, or not affected: not affected (proof);
//   - affected with no fix yet (Ubuntu needed / deferred / pending, Debian open / postponed / ignored / end-of-life, and the lowest
//     priorities, Debian unimportant and Ubuntu negligible): decided affected with no fix (affected_no_fix), never a finding, unless some
//     exploitation signal names the CVE: then a finding, as an exploited CVE's always is;
//   - being triaged: undecided, with the triage named (a question in the group that waits for the distribution).
//
// Another builder's package of the same source is never decided by the distribution's statements, each pair is counted once whatever
// path reached it, and "affected, no fix yet" is never turned into "not affected" by an upstream range.
func TestDistroNoFix_EveryStatementDecidesItsPair(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	now := *e.clock
	pkg := func(id, product, version, full, source string) Software {
		return Software{ID: id, Display: product, Vendor: "Acme", Product: product, Version: version, Source: "agent", Packaged: true, PkgVersion: full,
			PkgSource: source, KevKeys: []string{"acme|widget"}}
	}
	kernel := Software{ID: "u-kernel", Display: "Kernel", Vendor: "Linux", Product: "Kernel", Version: "7.0.0", Source: "agent", Packaged: true,
		PkgVersion: "7.0.0-44.44", PkgSource: "linux-signed"}
	devices := []Asset{
		{ID: "u-1", Name: "web-01", OS: "Ubuntu 26.04.1 LTS", Software: []Software{pkg("u-widget", "Widget", "2.1.0", "2.1.0-1ubuntu2", "acme-widget"), kernel}},
		{ID: "d-1", Name: "db-01", OS: "Debian GNU/Linux 13 (trixie)", Software: []Software{pkg("d-widget", "Widget", "2.1.0", "2.1.0-1", "acme-widget")}},
		// a build with Ubuntu's mark outside Ubuntu's own revision form: its builder is not known
		{ID: "u-2", Name: "web-02", OS: "Ubuntu 26.04.1 LTS", Software: []Software{pkg("m-widget", "Widget", "2.1.0", "2.1.0-1ubuntu26.04", "acme-widget")}},
		// a PPA's build: the upstream product
		{ID: "u-3", Name: "web-03", OS: "Ubuntu 26.04.1 LTS", Software: []Software{pkg("p-widget", "Widget", "2.1.0", "2.1.0-1~ppa1", "acme-widget")}},
		// Alpine's data lists fixed releases only: a row that decides nothing leaves the package to the upstream ranges
		{ID: "a-1", Name: "gw-01", OS: "Alpine Linux 3.23.8", Software: []Software{pkg("a-widget", "Widget", "2.1.0", "2.1.0-r0", "acme-widget")}},
	}
	on := map[string]bool{"ubuntu": true, "debian": true, "alpine": true}
	only := func(cve string, rows ...DistroFix) Vuln { // a CVE only the distribution lists for the package
		return Vuln{CVE: cve, NVDAnswered: true, Origin: RangeNVD, Distro: rows, DistroOn: on}
	}
	nvd := func(cve, end string, rows ...DistroFix) Vuln { // a CVE NVD lists for the product too
		v := only(cve, rows...)
		v.Affected = []Affected{{CPE: "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: end}}}
		return v
	}
	ubuntu := func(status, fixed, reason string) DistroFix {
		return DistroFix{Distro: "ubuntu", Release: "26.04", Package: "acme-widget", Status: status, Fixed: fixed, Reason: reason}
	}
	debian := func(status, fixed, reason string) DistroFix {
		return DistroFix{Distro: "debian", Release: "13", Package: "acme-widget", Status: status, Fixed: fixed, Reason: reason}
	}
	listed := only("CVE-2026-91011", ubuntu("open", "", ""))
	listed.Vendor, listed.Product = "Acme", "Widget"
	signalled := only("CVE-2026-91012", ubuntu("open", "", ""))
	signalled.Signalled = true
	// the pass gives a device the catalogue CVEs whose rows name a vendor of its lines, and those its distribution's data states for its
	// packages: a record of the product under another vendor's name (a new owner) still reaches the distribution's package
	otherVendor := only("CVE-2026-91019", ubuntu("fixed", "2.3.4-1ubuntu1", ""))
	otherVendor.Affected = []Affected{{CPE: "cpe:2.3:a:globex:widget_server:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: "2.5"}}}
	cases := []struct {
		name    string
		device  string
		sw      string
		vuln    Vuln
		by      string
		affect  bool
		cause   string
		detail  string
		finding bool   // the pass raises a finding of it
		reason  string // affected_no_fix: the reason the coverage counts it under
		// unrelated: no source relates the pair (no record names the product, and the distribution's data decides nothing for it)
		unrelated bool
	}{
		{name: "fixed above the installed build", device: "u-1", sw: "u-widget", vuln: only("CVE-2026-91001", ubuntu("fixed", "2.3.4-1ubuntu1", "")),
			by: RangeDistro, affect: true, finding: true},
		{name: "fixed at the installed build", device: "u-1", sw: "u-widget", vuln: only("CVE-2026-91002", ubuntu("fixed", "2.1.0-1ubuntu2", "")), by: RangeDistro},
		{name: "not affected", device: "u-1", sw: "u-widget", vuln: only("CVE-2026-91003", ubuntu("not_affected", "", "")), by: RangeDistro},
		{name: "Ubuntu needed, deferred or pending", device: "u-1", sw: "u-widget", vuln: only("CVE-2026-91004", ubuntu("open", "", "")),
			by: CoverageDistroNoFix, affect: true, reason: NoFixNoReason},
		{name: "Ubuntu negligible", device: "u-1", sw: "u-widget", vuln: only("CVE-2026-91005", ubuntu("open", "", "negligible")),
			by: CoverageDistroNoFix, affect: true, reason: "negligible"},
		{name: "Debian postponed", device: "d-1", sw: "d-widget", vuln: only("CVE-2026-91006", debian("open", "", "postponed")),
			by: CoverageDistroNoFix, affect: true, reason: "postponed"},
		{name: "Debian ignored", device: "d-1", sw: "d-widget", vuln: only("CVE-2026-91007", debian("open", "", "ignored")),
			by: CoverageDistroNoFix, affect: true, reason: "ignored"},
		{name: "Debian end of life", device: "d-1", sw: "d-widget", vuln: only("CVE-2026-91008", debian("open", "", "end_of_life")),
			by: CoverageDistroNoFix, affect: true, reason: "end_of_life"},
		{name: "Debian unimportant", device: "d-1", sw: "d-widget", vuln: only("CVE-2026-91009", debian("open", "", "unimportant")),
			by: CoverageDistroNoFix, affect: true, reason: "unimportant"},
		{name: "being triaged", device: "u-1", sw: "u-widget", vuln: only("CVE-2026-91010", ubuntu(distroTriage, "", "")),
			cause: CauseDistroSilent, detail: DistroTriaging},
		{name: "no fix yet of an exploited list's entry", device: "u-1", sw: "u-widget", vuln: listed, by: RangeDistro, affect: true, finding: true},
		{name: "no fix yet of a CVE with an exploitation signal", device: "u-1", sw: "u-widget", vuln: signalled, by: RangeDistro, affect: true, finding: true},
		{name: "no fix yet beside NVD's range that covers the version", device: "u-1", sw: "u-widget",
			vuln: nvd("CVE-2026-91013", "2.5", ubuntu("open", "", "")), by: CoverageDistroNoFix, affect: true, reason: NoFixNoReason},
		{name: "no fix yet beside NVD's range that does not cover the version", device: "u-1", sw: "u-widget",
			vuln: nvd("CVE-2026-91014", "2.0", ubuntu("open", "", "")), by: CoverageDistroNoFix, affect: true, reason: NoFixNoReason},
		{name: "the running kernel's no fix yet", device: "u-1", sw: "u-kernel",
			vuln: only("CVE-2026-91015", DistroFix{Distro: "ubuntu", Release: "26.04", Package: "linux", Status: "open"}), by: CoverageDistroNoFix, affect: true,
			reason: NoFixNoReason},
		{name: "a build of an unknown builder is not the distribution's", device: "u-2", sw: "m-widget",
			vuln: nvd("CVE-2026-91016", "2.5", ubuntu("open", "", "")), cause: CauseDistroSilent, detail: DistroOtherBuild},
		{name: "a PPA build is its upstream product", device: "u-3", sw: "p-widget",
			vuln: nvd("CVE-2026-91017", "2.5", ubuntu("open", "", "")), by: RangeNVD, affect: true, finding: true},
		{name: "NVD lists the product under another vendor's name", device: "u-1", sw: "u-widget", vuln: otherVendor, by: RangeDistro, affect: true, finding: true},
		{name: "Alpine's fix of another release line, no record naming the product", device: "a-1", sw: "a-widget", unrelated: true,
			vuln: only("CVE-2026-91018", DistroFix{Distro: "alpine", Release: "3.24", Package: "acme-widget", Status: "fixed", Fixed: "3.0.1-r0"})},
	}
	var vulns []Vuln
	for _, c := range cases {
		vulns = append(vulns, c.vuln)
	}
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
	states := map[string]pairState{}
	findings := map[string]bool{}
	for _, a := range devices {
		rows, err := readDeviceRows(t.Context(), e.db.Reader(), a.ID)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range rows.findings {
			if f.Detected {
				findings[a.ID+"/"+lineKey(f.CVE, f.SoftwareID)] = true
			}
		}
		in, err := e.svc.causeInputsOf(t.Context(), rows.questions, cveSet(vulns))
		if err != nil {
			t.Fatal(err)
		}
		read := inWindow(vulns)
		st, _, _ := pairStates(t.Context(), newDevMatch(a, read, now), rows, in)
		for k, v := range st {
			states[a.ID+"/"+k] = v
		}
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			key := c.device + "/" + lineKey(c.vuln.CVE, c.sw)
			st, ok := states[key]
			if c.unrelated {
				if ok || findings[key] {
					t.Errorf("related: %+v, finding %v", st, findings[key])
				}
				return
			}
			if !ok {
				t.Fatalf("the pair is not related")
			}
			if st.by != c.by || st.affected != c.affect || st.cause != c.cause || st.detail != c.detail || st.noFix != c.reason {
				t.Errorf("state %+v, want by %q affected %v cause %q detail %q reason %q", st, c.by, c.affect, c.cause, c.detail, c.reason)
			}
			if findings[key] != c.finding {
				t.Errorf("finding %v, want %v", findings[key], c.finding)
			}
		})
	}
	// each pair once, whatever reached it (a distribution's row, NVD's rows, both; NVD's rows and the exploited entry also relate the
	// other devices' lines), every pair named, and no other device's build decided by Ubuntu's or Debian's word on its own
	cov, ok, err := e.svc.Coverage(t.Context())
	if err != nil || !ok {
		t.Fatalf("coverage %v %v", ok, err)
	}
	if cov.Pairs != len(states) {
		t.Errorf("the coverage counts %d pairs, the pairs are %d", cov.Pairs, len(states))
	}
	noFix := map[string]int{}
	for k, st := range states {
		if strings.HasPrefix(st.cause, CoverageOther) {
			t.Errorf("%s: unnamed %q", k, st.cause)
		}
		if st.by == CoverageDistroNoFix {
			noFix[st.noFix]++
			if !strings.HasPrefix(k, "u-1/") && !strings.HasPrefix(k, "d-1/") {
				t.Errorf("%s: another builder's package decided by the distribution's no fix: %+v", k, st)
			}
		}
	}
	if noFix[NoFixNoReason] != 6 || len(noFix) != 6 { // 91004, 91013, 91014, 91015 (kernel), 91016, 91017 on web-01
		t.Errorf("no fix by reason %v", noFix)
	}
	// the decided "affected, no fix yet" by reason, the running kernel's apart, the lowest priorities last
	got := map[string]int{}
	kernelPairs := 0
	for _, n := range cov.NoFix {
		got[n.Reason] = n.Pairs
		kernelPairs += n.Kernel
	}
	for r, n := range noFix {
		if got[r] != n {
			t.Errorf("no fix %q: %d pairs, want %d (%+v)", r, got[r], n, cov.NoFix)
		}
	}
	if kernelPairs != 1 || len(cov.NoFix) != len(noFix) {
		t.Errorf("no fix %+v: kernel %d", cov.NoFix, kernelPairs)
	}
	if i, j := slices.IndexFunc(cov.NoFix, func(n CoverageNoFix) bool { return n.Reason == "unimportant" }),
		slices.IndexFunc(cov.NoFix, func(n CoverageNoFix) bool { return n.Reason == NoFixNoReason }); i < j {
		t.Errorf("the lowest priority comes before the others: %+v", cov.NoFix)
	}
}

// "Affected, no fix yet" stays affected: an upstream range that does not cover the version never closes a finding the distribution's
// word keeps open, nor proves the pair not affected; and the statement's absence (a feed that lost the row) closes nothing either.
func TestDistroNoFix_NeverBecomesNotAffected(t *testing.T) {
	t.Parallel()
	a := Asset{ID: "a", Name: "web-01", OS: "Ubuntu 26.04.1 LTS", Software: []Software{{ID: "s-widget", Display: "Widget", Vendor: "Acme",
		Product: "Widget", Version: "2.1.0", Source: "agent", Packaged: true, PkgVersion: "2.1.0-1ubuntu2", PkgSource: "acme-widget"}}}
	v := Vuln{CVE: "CVE-2026-91021", NVDAnswered: true, Origin: RangeNVD, DistroOn: map[string]bool{"ubuntu": true},
		Affected: []Affected{{CPE: "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: "2.0"}}},
		Distro:   []DistroFix{{Distro: "ubuntu", Release: "26.04", Package: "acme-widget", Status: "open"}}}
	have := map[string]bool{v.CVE: true} // a finding of the pair from an earlier pass
	for _, signalled := range []bool{false, true} {
		v.Signalled = signalled
		r := MatchAsset(a, []Vuln{v}, have, distroNow)
		if len(r.NotAffected) != 0 || len(r.New) != 0 && !signalled || signalled && len(r.New)+len(r.Existing) != 1 {
			t.Fatalf("signalled %v: %+v", signalled, r)
		}
		if c := distroSilence(swInfoOn(a.Software[0], a), v); c == "" && !signalled || signalled && c != "" {
			t.Fatalf("signalled %v: cause %q", signalled, c)
		}
	}
	v.Distro = nil
	if r := MatchAsset(a, []Vuln{v}, have, distroNow); len(r.NotAffected) != 0 {
		t.Fatalf("the statement's absence closed it: %+v", r.NotAffected)
	}
}

// Ubuntu ships some packages as Debian built them (a plain revision, "2.1.0-1"): its "not affected", which compares no version, needs
// Ubuntu's own mark to apply, while its "affected, no fix yet" applies to such a build. When the release's package has both words (the
// VEX statement and the OSV record), the one that applies stands: affected with no fix, never undecided for "another build", never
// closed; a build with Ubuntu's mark is closed by the "not affected".
func TestDistroNoFix_AnUnmarkedBuildKeepsTheAffectedBesideANotAffected(t *testing.T) {
	t.Parallel()
	a := Asset{ID: "a", Name: "web-01", OS: "Ubuntu 26.04.1 LTS", Software: []Software{{ID: "s-widget", Display: "Widget", Vendor: "Acme",
		Product: "Widget", Version: "2.1.0", Source: "agent", Packaged: true, PkgVersion: "2.1.0-1", PkgSource: "acme-widget"}}}
	row := func(status string) DistroFix {
		return DistroFix{Distro: "ubuntu", Release: "26.04", Package: "acme-widget", Status: status}
	}
	v := Vuln{CVE: "CVE-2026-91031", NVDAnswered: true, Origin: RangeNVD, DistroOn: map[string]bool{"ubuntu": true},
		Distro: []DistroFix{row("not_affected"), row("open")}}
	in := swInfoOn(a.Software[0], a)
	if d, ok := distroVerdict(in, v); !ok || !d.noFix() || distroSilence(in, v) != DistroNoFixYet {
		t.Fatalf("an unmarked build: %+v %v, cause %q", d, ok, distroSilence(in, v))
	}
	if r := MatchAsset(a, []Vuln{v}, map[string]bool{v.CVE: true}, distroNow); len(r.NotAffected) != 0 || len(r.New) != 0 {
		t.Fatalf("an unmarked build: %+v", r)
	}
	v.Signalled = true // exploited: a finding with no fixed package
	if r := MatchAsset(a, []Vuln{v}, nil, distroNow); len(r.New) != 1 || FixOf(a, a.Software[0], v).Kind != FixNoneYet {
		t.Fatalf("an unmarked build of an exploited CVE: %+v", r)
	}
	a.Software[0].PkgVersion = "2.1.0-1ubuntu2" // Ubuntu's own build: its "not affected" applies
	if r := MatchAsset(a, []Vuln{v}, map[string]bool{v.CVE: true}, distroNow); len(r.NotAffected) != 1 {
		t.Fatalf("Ubuntu's own build: %+v", r)
	}
}

// Two files of one distribution may both state a release's package affected with no fix yet (Ubuntu's OSV record and its VEX
// statement): the one that says why no fix comes is the word, whatever order the rows come in.
func TestDistroNoFix_TheReasonOfEitherFileIsKept(t *testing.T) {
	t.Parallel()
	vex := DistroFix{Distro: "ubuntu", Release: "26.04", Package: "acme-widget", Status: "open"}
	osv := vex
	osv.Reason = "negligible"
	for _, rows := range [][]DistroFix{{osv, vex}, {vex, osv}} {
		if f, ok := chooseInRelease(rows, "", "26.04", "2.1.0-1ubuntu2"); !ok || f.Reason != "negligible" {
			t.Errorf("%+v: chose %+v", rows, f)
		}
	}
}

// The match pass reads a device's distribution packages several times per pass (its catalogue scope, its match stamp, the entries a
// distribution's data states for its packages), so the read grows with the device's package rows, not with their square: a server
// with two thousand packages costs a few times one with five hundred. Counted in allocations, which do not depend on the machine.
func TestDevicePackages_GrowsWithTheRowsNotTheirSquare(t *testing.T) {
	device := func(n int) Asset {
		a := Asset{ID: "a", Name: "web-01", OS: "Ubuntu 24.04.3 LTS"}
		for i := range n {
			a.Software = append(a.Software, Software{ID: fmt.Sprintf("s-%d", i), Display: fmt.Sprintf("pkg%d", i), Vendor: "Acme",
				Product: fmt.Sprintf("pkg%d", i), Version: "1.2.3", Source: "agent", Packaged: true, PkgVersion: "1.2.3-1ubuntu0.2",
				PkgSource: fmt.Sprintf("pkg%d", i)})
		}
		return a
	}
	small, large := device(100), device(800)
	if _, _, pkgs := DevicePackages(large); len(pkgs) != 800 {
		t.Fatalf("packages %d, want 800", len(pkgs))
	}
	per := func(a Asset) float64 { return testing.AllocsPerRun(3, func() { DevicePackages(a) }) }
	if s, l := per(small), per(large); l > 8*2*s { // eight times the rows: about eight times the allocations, never sixty-four
		t.Fatalf("allocations: %.0f for 100 rows, %.0f for 800", s, l)
	}
}

// A vendor's own package of the same source can carry a plain revision ("4.0.5-1" from the vendor's repository) that reads like the
// distribution's: when the distribution's fix for the release carries the release's update mark (Debian "+deb13u1", Ubuntu
// "1ubuntu1.2") and the installed build has none at a later upstream release, it is not that release's build. The distribution's rows
// never prove it not affected nor close its finding; it stays undecided with the other build named. The distribution's own build of a
// later upstream (it carries the mark) is still decided by the fix as before.
func TestDistroNoFix_AnUnmarkedBuildOfALaterUpstreamIsNotTheDistributions(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		os, release, distro, fixed, vendor, own string
	}{
		{"Debian GNU/Linux 13 (trixie)", "13", "debian", "4.0.2-1+deb13u1", "4.0.5-1", "4.0.5-1+deb13u1"},
		{"Ubuntu 24.04.3 LTS", "24.04", "ubuntu", "3.12.1-1ubuntu1.2", "4.0.5-1", "4.0.5-1ubuntu1"},
	} {
		a := Asset{ID: "a", Name: "mq-01", OS: c.os, Software: []Software{{ID: "s-widget", Display: "Widget", Vendor: "Acme", Product: "Widget",
			Version: "4.0.5", Source: "agent", Packaged: true, PkgVersion: c.vendor, PkgSource: "acme-widget"}}}
		v := Vuln{CVE: "CVE-2026-91041", NVDAnswered: true, Origin: RangeNVD, DistroOn: map[string]bool{c.distro: true},
			Affected: []Affected{{CPE: "cpe:2.3:a:globex:widget_server:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: "4.0.6"}}},
			Distro:   []DistroFix{{Distro: c.distro, Release: c.release, Package: "acme-widget", Status: "fixed", Fixed: c.fixed}}}
		have := map[string]bool{v.CVE: true}
		in := swInfoOn(a.Software[0], a)
		if d, ok := distroVerdict(in, v); ok {
			t.Errorf("%s %s: decided by the distribution's fix: %+v", c.distro, c.vendor, d)
		}
		if got := distroSilence(in, v); got != DistroOtherBuild {
			t.Errorf("%s %s: cause %q, want %q", c.distro, c.vendor, got, DistroOtherBuild)
		}
		if r := MatchAsset(a, []Vuln{v}, have, distroNow); len(r.NotAffected) != 0 {
			t.Errorf("%s %s: closed by the distribution's fix: %+v", c.distro, c.vendor, r.NotAffected)
		}
		a.Software[0].PkgVersion = c.own // the distribution's own build of the later upstream: its fix decides, as before
		if r := MatchAsset(a, []Vuln{v}, have, distroNow); len(r.NotAffected) != 1 {
			t.Errorf("%s %s: the distribution's own build is not decided: %+v", c.distro, c.own, r)
		}
	}
}
