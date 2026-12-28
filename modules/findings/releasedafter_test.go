package findings

import (
	"maps"
	"slices"
	"strings"
	"testing"
	"time"
)

// The synthetic package of these tests: acme-widget, a source package of Ubuntu and Debian, named by NVD as acme:widget.
const afterCPE = "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*"

var afterNow = time.Date(2026, 11, 29, 9, 0, 0, 0, time.UTC)

func afterRow(distro, release, status, fixed string) DistroFix {
	return DistroFix{Distro: distro, Release: release, Package: "acme-widget", Status: status, Fixed: fixed}
}

// afterVuln is an exploited CVE of acme-widget published in 2016 whose NVD range covers every upstream release below 9.0 (so a package
// the distribution's data does not decide is a suspected finding on the upstream range), with the distribution rows given.
func afterVuln(cve string, rows ...DistroFix) Vuln {
	return Vuln{CVE: cve, Vendor: "Acme", Product: "Widget", NVDAnswered: true, Origin: RangeNVD, Published: time.Date(2016, 5, 2, 0, 0, 0, 0, time.UTC),
		Affected: []Affected{{CPE: afterCPE, Range: VersionRange{EndExcl: "9.0"}}}, Distro: rows,
		DistroOn: map[string]bool{"ubuntu": true, "debian": true}}
}

func afterAsset(osName, full, origin string) Asset {
	return Asset{ID: "d-1", Name: "web-01", OS: osName, Software: []Software{{ID: "s-widget", Display: "acme-widget", Vendor: "Acme", Product: "Widget",
		Version: "2.3.0", Source: "agent", Packaged: true, PkgVersion: full, PkgSource: "acme-widget", PkgOrigin: origin}}}
}

const (
	ubuntu2604 = "Ubuntu 26.04.1 LTS"
	debian13   = "Debian GNU/Linux 13 (trixie)"
)

// A release published after the distribution fixed the CVE in every release its data lists for the package is not affected, by a proof
// whose sentence names that reason, on an exploited CVE as on any other; Debian's the same way. Today such a pair is the distribution's
// silence: an exploited CVE's suspected upstream finding that waits for a word that never comes.
func TestReleasedAfterFix_DecidesAReleasePublishedAfterEveryFix(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name, os, full, says string
		rows                 []DistroFix
	}{
		{name: "Ubuntu 26.04, fixed in 22.04 and 24.04", os: ubuntu2604, full: "2.3.0-1ubuntu1",
			rows: []DistroFix{afterRow("ubuntu", "22.04", "fixed", "2.0.1-1ubuntu0.1"), afterRow("ubuntu", "24.04", "fixed", "2.1.0-1ubuntu0.2")},
			says: "Ubuntu 26.04 was released on 23 Apr 2026, after CVE-2016-70001 was fixed (or not affected) in every Ubuntu release its data lists for the acme-widget package (newest listed: 24.04; highest fixed release: 2.1.0-1ubuntu0.2). Ubuntu's data does not list 26.04 for this CVE, and this device has 2.3.0-1ubuntu1, at or above every fix (Ubuntu security data; release dates from Debian's distro-info-data)."},
		{name: "Ubuntu 26.04, a fix only Ubuntu Pro has in an older release and not affected in a newer one", os: ubuntu2604, full: "2.3.0-1ubuntu1",
			rows: []DistroFix{{Distro: "ubuntu", Release: "16.04", Package: "acme-widget", Status: "fixed", Fixed: "1.9.0-1ubuntu0.1+esm2", Pro: true},
				afterRow("ubuntu", "24.04", "not_affected", "")},
			says: "(newest listed: 24.04; highest fixed release: 1.9.0-1ubuntu0.1+esm2)"},
		{name: "Debian 13, fixed in 11 and 12", os: debian13, full: "2.3.0-1",
			rows: []DistroFix{afterRow("debian", "11", "fixed", "2.0.1-1+deb11u1"), afterRow("debian", "12", "fixed", "2.1.0-1+deb12u2")},
			says: "Debian 13 was released on 9 Aug 2025, after CVE-2016-70001 was fixed (or not affected) in every Debian release its data lists for the acme-widget package (newest listed: 12;"},
	} {
		t.Run(c.name, func(t *testing.T) {
			v := afterVuln("CVE-2016-70001", c.rows...)
			r := MatchAsset(afterAsset(c.os, c.full, PkgOriginDistribution), []Vuln{v}, map[string]bool{v.CVE: true}, afterNow)
			if len(r.New)+len(r.Existing) != 0 || len(r.NotAffected) != 1 {
				t.Fatalf("want a proof and no finding: new %+v not affected %+v", r.New, r.NotAffected)
			}
			if s := r.NotAffected[0].Evidence.Summary; !strings.HasPrefix(s, "Not affected: ") || !strings.Contains(s, c.says) {
				t.Fatalf("the proof says %q, want it to contain %q", s, c.says)
			}
			if got := proofReason(ViaDataCorrected, r.NotAffected[0]); !strings.Contains(got, "was released") || strings.Contains(got, "Vedette closed") {
				t.Fatalf("the closing note of the finding's history is %q", got)
			}
			// the same package with the agent's origin unknown (an older agent): today's behaviour, the distribution's silence (no proof;
			// the pair waits for the distribution)
			r = MatchAsset(afterAsset(c.os, c.full, ""), []Vuln{v}, map[string]bool{v.CVE: true}, afterNow)
			if len(r.NotAffected) != 0 {
				t.Fatalf("origin unknown: proved %+v", r.NotAffected)
			}
		})
	}
}

// Every fact of the rule is required: without one, the pair is what it is today (the distribution's own word, or its silence).
func TestReleasedAfterFix_NeverWithoutEveryFact(t *testing.T) {
	t.Parallel()
	fixed2204, fixed2404 := afterRow("ubuntu", "22.04", "fixed", "2.0.1-1ubuntu0.1"), afterRow("ubuntu", "24.04", "fixed", "2.1.0-1ubuntu0.2")
	late := afterVuln("CVE-2026-70002", fixed2204, fixed2404)
	late.Published = time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	off := afterVuln("CVE-2016-70003", fixed2204, fixed2404)
	off.DistroOn = map[string]bool{"debian": true}
	for _, c := range []struct {
		name     string
		os, full string
		origin   string
		v        Vuln
	}{
		{name: "a vendor's build of the source (another archive lists it)", os: ubuntu2604, full: "2.3.0-1ubuntu1", origin: "vendor",
			v: afterVuln("CVE-2016-70004", fixed2204, fixed2404)},
		{name: "who built it is not known", os: ubuntu2604, full: "2.3.0-1ubuntu1", v: afterVuln("CVE-2016-70005", fixed2204, fixed2404)},
		{name: "the device's release is listed as affected with no fix", os: ubuntu2604, full: "2.3.0-1ubuntu1", origin: PkgOriginDistribution,
			v: afterVuln("CVE-2016-70006", fixed2204, fixed2404, afterRow("ubuntu", "26.04", "open", ""))},
		{name: "the device's release is being triaged", os: ubuntu2604, full: "2.3.0-1ubuntu1", origin: PkgOriginDistribution,
			v: afterVuln("CVE-2016-70007", fixed2204, fixed2404, afterRow("ubuntu", "26.04", distroTriage, ""))},
		{name: "the device's release is listed with a fix above the installed build", os: ubuntu2604, full: "2.3.0-1ubuntu1", origin: PkgOriginDistribution,
			v: afterVuln("CVE-2016-70008", fixed2204, afterRow("ubuntu", "26.04", "fixed", "2.3.0-1ubuntu1.1"))},
		{name: "another release is affected with no fix (needed)", os: ubuntu2604, full: "2.3.0-1ubuntu1", origin: PkgOriginDistribution,
			v: afterVuln("CVE-2016-70009", fixed2204, afterRow("ubuntu", "24.04", "open", ""))},
		{name: "another release will not be fixed (ignored)", os: debian13, full: "2.3.0-1", origin: PkgOriginDistribution,
			v: afterVuln("CVE-2016-70010", afterRow("debian", "11", "open", ""), afterRow("debian", "12", "fixed", "2.1.0-1+deb12u2"))},
		{name: "another release is being triaged", os: ubuntu2604, full: "2.3.0-1ubuntu1", origin: PkgOriginDistribution,
			v: afterVuln("CVE-2016-70011", fixed2204, afterRow("ubuntu", "24.04", distroTriage, ""))},
		{name: "a listed release was published after the device's", os: "Ubuntu 24.04.3 LTS", full: "2.3.0-1ubuntu1", origin: PkgOriginDistribution,
			v: afterVuln("CVE-2016-70012", fixed2204, afterRow("ubuntu", "25.10", "fixed", "2.2.0-1ubuntu0.1"))},
		{name: "a listed release the release table does not date", os: ubuntu2604, full: "2.3.0-1ubuntu1", origin: PkgOriginDistribution,
			v: afterVuln("CVE-2016-70013", fixed2204, afterRow("ubuntu", "99.04", "fixed", "2.1.0-1ubuntu0.2"))},
		{name: "the device's release has no release day yet", os: "Debian GNU/Linux 14 (forky)", full: "2.3.0-1", origin: PkgOriginDistribution,
			v: afterVuln("CVE-2016-70014", afterRow("debian", "12", "fixed", "2.1.0-1+deb12u2"), afterRow("debian", "13", "fixed", "2.2.0-1+deb13u1"))},
		{name: "no release states a fix, only not affected", os: ubuntu2604, full: "2.3.0-1ubuntu1", origin: PkgOriginDistribution,
			v: afterVuln("CVE-2016-70015", afterRow("ubuntu", "22.04", "not_affected", ""), afterRow("ubuntu", "24.04", "not_affected", ""))},
		{name: "the installed build is below a listed fix", os: ubuntu2604, full: "2.3.0-1ubuntu1", origin: PkgOriginDistribution,
			v: afterVuln("CVE-2016-70016", fixed2204, afterRow("ubuntu", "24.04", "fixed", "2.4.0-1ubuntu0.1"))},
		{name: "a build left from another release", os: ubuntu2604, full: "2.1.0-1ubuntu0.24.04.1", origin: PkgOriginDistribution,
			v: afterVuln("CVE-2016-70017", fixed2204, fixed2404)},
		{name: "an upstream product (a build with none of the distribution's marks)", os: ubuntu2604, full: "2.3.0-1~noble", origin: PkgOriginDistribution,
			v: afterVuln("CVE-2016-70018", fixed2204, fixed2404)},
		{name: "Alpine: another branch's fixes never decide", os: "Alpine Linux 3.23.8", full: "2.3.0-r0", origin: PkgOriginDistribution,
			v: afterVuln("CVE-2016-70019", afterRow("alpine", "3.21", "fixed", "2.0.1-r1"), afterRow("alpine", "3.22", "fixed", "2.1.0-r2"))},
		{name: "the distribution's feed is off", os: ubuntu2604, full: "2.3.0-1ubuntu1", origin: PkgOriginDistribution, v: off},
		{name: "the CVE was published after the device's release", os: ubuntu2604, full: "2.3.0-1ubuntu1", origin: PkgOriginDistribution, v: late},
		{name: "no row of the CVE at all", os: ubuntu2604, full: "2.3.0-1ubuntu1", origin: PkgOriginDistribution, v: afterVuln("CVE-2016-70020")},
		{name: "rows of another package only", os: ubuntu2604, full: "2.3.0-1ubuntu1", origin: PkgOriginDistribution,
			v: afterVuln("CVE-2016-70021", DistroFix{Distro: "ubuntu", Release: "24.04", Package: "acme-gadget", Status: "fixed", Fixed: "1.0-1ubuntu0.1"})},
	} {
		t.Run(c.name, func(t *testing.T) {
			a := afterAsset(c.os, c.full, c.origin)
			in := swInfoOn(a.Software[0], a)
			if d, ok := distroVerdict(in, c.v); ok && d.kind == distroReleasedAfter {
				t.Fatalf("decided released after every fix: %+v", d)
			}
			r := MatchAsset(a, []Vuln{c.v}, map[string]bool{c.v.CVE: true}, afterNow)
			for _, m := range slices.Concat(r.NotAffected, r.New, r.Existing) {
				if strings.Contains(m.Evidence.Summary, "was released") {
					t.Fatalf("a proof by release day: %q", m.Evidence.Summary)
				}
			}
		})
	}
}

// An end-of-life word ("affected, but the release is out of security support": Debian's end-of-life, the reason end_of_life) on a release
// older than the newest release the data lists as fixed was never assessed, so it does not block: the fix is stated for the newer
// releases and the device's came after them. On the newest listed release, or on one newer than every fixed release, it blocks; so does
// every other reason of an open row (ignored, postponed, none stated) wherever it is.
func TestReleasedAfterFix_AnOlderReleasesEndOfLifeDoesNotBlock(t *testing.T) {
	t.Parallel()
	eol := func(distro, release string) DistroFix {
		f := afterRow(distro, release, "open", "")
		f.Reason = "end_of_life"
		return f
	}
	ignored := afterRow("debian", "11", "open", "")
	ignored.Reason = "ignored"
	for _, c := range []struct {
		name, os, full string
		rows           []DistroFix
		decided        bool
	}{
		{name: "Debian 13: 10 and 11 out of support, 12 fixed", os: debian13, full: "2.3.0-1",
			rows: []DistroFix{eol("debian", "10"), eol("debian", "11"), afterRow("debian", "12", "fixed", "2.1.0-1+deb12u2")}, decided: true},
		{name: "Ubuntu 26.04: 20.04 out of support, 22.04 and 24.04 fixed", os: ubuntu2604, full: "2.3.0-1ubuntu1",
			rows:    []DistroFix{eol("ubuntu", "20.04"), afterRow("ubuntu", "22.04", "fixed", "2.0.1-1ubuntu0.1"), afterRow("ubuntu", "24.04", "fixed", "2.1.0-1ubuntu0.2")},
			decided: true},
		{name: "end of life on the newest listed release", os: debian13, full: "2.3.0-1",
			rows: []DistroFix{afterRow("debian", "11", "fixed", "2.0.1-1+deb11u1"), eol("debian", "12")}},
		{name: "end of life on a release newer than every fixed one", os: ubuntu2604, full: "2.3.0-1ubuntu1",
			rows: []DistroFix{afterRow("ubuntu", "20.04", "fixed", "2.0.1-1ubuntu0.1"), eol("ubuntu", "22.04"), afterRow("ubuntu", "24.04", "not_affected", "")}},
		{name: "end of life and no release fixed", os: debian13, full: "2.3.0-1", rows: []DistroFix{eol("debian", "11"), afterRow("debian", "12", "not_affected", "")}},
		{name: "an older release ignored (not end of life)", os: debian13, full: "2.3.0-1",
			rows: []DistroFix{ignored, afterRow("debian", "12", "fixed", "2.1.0-1+deb12u2")}},
		{name: "an older release affected with no reason", os: debian13, full: "2.3.0-1",
			rows: []DistroFix{afterRow("debian", "11", "open", ""), afterRow("debian", "12", "fixed", "2.1.0-1+deb12u2")}},
		{name: "an older release being triaged", os: debian13, full: "2.3.0-1",
			rows: []DistroFix{afterRow("debian", "11", distroTriage, ""), afterRow("debian", "12", "fixed", "2.1.0-1+deb12u2")}},
		{name: "end of life on a release the table does not date", os: debian13, full: "2.3.0-1",
			rows: []DistroFix{eol("debian", "8.9"), afterRow("debian", "12", "fixed", "2.1.0-1+deb12u2")}},
	} {
		t.Run(c.name, func(t *testing.T) {
			v := afterVuln("CVE-2016-70040", c.rows...)
			a := afterAsset(c.os, c.full, PkgOriginDistribution)
			d, ok := distroVerdict(swInfoOn(a.Software[0], a), v)
			if got := ok && d.kind == distroReleasedAfter; got != c.decided {
				t.Fatalf("decided %v (%+v), want %v", got, d, c.decided)
			}
		})
	}
}

// The closing gate (in shadow) reads the same proof and closes the pair, on an exploited CVE too: a proof of the new kind, scoped to
// the distribution's own build of the device's release and source package. It never closes another release's installation, a build of
// unknown origin, or when another format claims the kind.
func TestReleasedAfterFix_TheGateAgrees(t *testing.T) {
	t.Parallel()
	v := afterVuln("CVE-2016-70030", afterRow("ubuntu", "22.04", "fixed", "2.0.1-1ubuntu0.1"), afterRow("ubuntu", "24.04", "fixed", "2.1.0-1ubuntu0.2"))
	a := afterAsset(ubuntu2604, "2.3.0-1ubuntu1", PkgOriginDistribution)
	s := a.Software[0]
	in := swInfoOn(s, a)
	in.shadow = true
	d, ok := distroVerdict(in, v)
	if !ok || d.kind != distroReleasedAfter {
		t.Fatalf("verdict %+v %v", d, ok)
	}
	m, out := distroMatch(a, s, in, v, d, afterNow)
	if out != outNotAffected || m.gate == nil || len(m.gate.proofs) != 1 {
		t.Fatalf("out %v gate %+v", out, m.gate)
	}
	p := m.gate.proofs[0]
	if p.Kind != ProofReleasedAfterFix || p.Src.Format != FormatDistroTracker || p.Note != ReasonReleasedAfterFix || p.Producer != prodDistroAfterFix {
		t.Fatalf("proof %+v", p)
	}
	for _, exploited := range []bool{true, false} {
		w := v
		if !exploited {
			w.Vendor, w.Product = "", ""
		}
		would, cause, producer := gateWould(a, s, in, w, []*gateShadow{m.gate})
		if would != GateNotAffected.String() || producer != prodDistroAfterFix {
			t.Fatalf("exploited %v: the gate would %s (%s) by %s", exploited, would, cause, producer)
		}
	}
	inst := installationOf(a, s, in, []*gateShadow{m.gate})
	other := inst
	other.Origin.Release = "24.04"
	if g := Gate(v.CVE, other, m.gate.proofs, nil, true); g.State != GateUndecided || g.Cause != CauseOriginOtherBuild {
		t.Fatalf("another release's installation: %v %s", g.State, g.Cause)
	}
	unknown := inst
	unknown.Origin = Origin{}
	if g := Gate(v.CVE, unknown, m.gate.proofs, nil, true); g.State == GateNotAffected {
		t.Fatalf("a build of unknown origin closed")
	}
	forged := p
	forged.Src.Format = FormatCVE5
	if g := Gate(v.CVE, inst, []Proof{forged}, nil, false); g.State != GateUndecided || g.Cause != CauseKindNotAllowed {
		t.Fatalf("a CVE record claiming the kind: %v %s", g.State, g.Cause)
	}
	below := inst
	below.Version.Raw = "2.0.9-1ubuntu1"
	if g := Gate(v.CVE, below, m.gate.proofs, nil, false); g.State == GateNotAffected {
		t.Fatalf("a build below the highest fix closed")
	}
}

// The distro-info-data copy reads: every release the distribution feeds name has its row, and the releases the rule compares are dated.
func TestDistroReleases_DataIsValid(t *testing.T) {
	t.Parallel()
	if releaseDaysErr != nil {
		t.Fatal(releaseDaysErr)
	}
	for _, c := range []struct {
		distro, rel, day string
	}{{"ubuntu", "14.04", "2014-04-17"}, {"ubuntu", "24.04", "2024-04-25"}, {"ubuntu", "26.04", "2026-04-23"}, {"debian", "11", "2021-08-14"},
		{"debian", "12", "2023-06-10"}, {"debian", "13", "2025-08-09"}} {
		got, ok := releaseDay(c.distro, c.rel)
		if !ok || got.Format(time.DateOnly) != c.day {
			t.Errorf("%s %s: %v %v, want %s", c.distro, c.rel, got, ok, c.day)
		}
	}
	if _, ok := releaseDay("debian", "15"); ok {
		t.Errorf("a Debian release with no release day yet is dated")
	}
	// the data tracks a release through every support period it covers: Ubuntu's standard, ESM and Legacy, Debian's security and LTS
	day := func(s string) time.Time { d, _ := time.Parse(time.DateOnly, s); return d }
	for _, c := range []struct {
		distro, rel, at string
		want            bool
	}{
		{"ubuntu", "25.04", "2026-01-14", true}, {"ubuntu", "25.04", "2026-01-15", false}, {"ubuntu", "24.04", "2033-01-01", true},
		{"ubuntu", "14.04", "2028-01-01", true}, {"ubuntu", "14.04", "2030-01-01", false}, {"debian", "11", "2026-08-30", true},
		{"debian", "11", "2027-01-01", false}, {"debian", "13", "2029-01-01", true}, {"debian", "15", "2026-01-01", false}, {"ubuntu", "99.04", "2026-01-01", false},
		// a release in development is dated by its planned day: not tracked before it
		{"ubuntu", "27.04", "2026-12-14", false}, {"ubuntu", "27.04", "2027-04-21", false}, {"ubuntu", "27.04", "2027-04-22", true},
	} {
		if got := trackedWhen(c.distro, c.rel, day(c.at)); got != c.want {
			t.Errorf("%s %s tracked on %s: %v, want %v", c.distro, c.rel, c.at, got, c.want)
		}
	}
	if _, _, _, err := loadReleaseDays(map[string][]byte{"ubuntu": []byte("version,codename,release\n24.04 LTS,Noble,someday\n")}); err == nil {
		t.Errorf("a bad release day reads")
	}
}

// The coverage counts a pair this rule decides under its own source, released_after_fix; and the count of a fixture shaped like the
// measured case (old CVEs whose distribution data lists only the releases that existed then) before and after the rule: the pairs
// whose every fact holds move from the distribution's silence to decided, every other one stays where it was.
func TestReleasedAfterFix_CoverageBeforeAndAfter(t *testing.T) {
	t.Parallel()
	before := afterFixture(t, "")
	after := afterFixture(t, PkgOriginDistribution)
	t.Logf("before: %v", before)
	t.Logf("after: %v", after)
	want := map[string]map[string]int{
		"before": {"distro_silent/distro_other_releases": 9, "distro_silent/distro_other_releases exploited": 3, "distro_silent/distro_not_listed": 1,
			"distro_silent/distro_triage": 1, "distro_no_fix": 1, "distro": 1, "distro exploited": 0},
		"after": {"distro_silent/distro_other_releases": 4, "distro_silent/distro_other_releases exploited": 0, "distro_silent/distro_not_listed": 1,
			"distro_silent/distro_triage": 1, "distro_no_fix": 1, "distro": 1, "released_after_fix": 5, "released_after_fix exploited": 3},
	}
	for name, got := range map[string]map[string]int{"before": before, "after": after} {
		for k, n := range want[name] {
			if got[k] != n {
				t.Errorf("%s: %s = %d, want %d (all: %v)", name, k, got[k], n, got)
			}
		}
	}
	if before[ReasonReleasedAfterFix] != 0 {
		t.Errorf("before: %d pairs decided by release day with no origin", before[ReasonReleasedAfterFix])
	}
}

// afterFixture runs a pass over an Ubuntu 26.04 and a Debian 13 device whose acme-widget package's origin is origin, against 13 CVEs,
// and counts the pairs by source (decided) or cause/detail (undecided), each also as "<key> exploited" for the exploited ones.
func afterFixture(t *testing.T, origin string) map[string]int {
	t.Helper()
	e := newEnv(t)
	now := *e.clock
	u := afterAsset(ubuntu2604, "2.3.0-1ubuntu1", origin)
	u.ID = "u-1"
	dv := afterAsset(debian13, "2.3.0-1", origin)
	dv.ID, dv.Software[0].ID = "d-2", "s-dwidget"
	plain := func(cve string, rows ...DistroFix) Vuln { // on no exploited list
		v := afterVuln(cve, rows...)
		v.Vendor, v.Product = "", ""
		return v
	}
	u22, u24 := afterRow("ubuntu", "22.04", "fixed", "2.0.1-1ubuntu0.1"), afterRow("ubuntu", "24.04", "fixed", "2.1.0-1ubuntu0.2")
	d11, d12 := afterRow("debian", "11", "fixed", "2.0.1-1+deb11u1"), afterRow("debian", "12", "fixed", "2.1.0-1+deb12u2")
	vulns := []Vuln{
		afterVuln("CVE-2016-70101", u22, u24),                                             // exploited, every listed release fixed
		afterVuln("CVE-2016-70102", u22, afterRow("ubuntu", "24.04", "not_affected", "")), // exploited, fixed and not affected
		plain("CVE-2016-70103", u22, u24),
		plain("CVE-2016-70104", u22),
		plain("CVE-2016-70105", u22, afterRow("ubuntu", "24.04", "open", "")),                  // 24.04 still needs a fix
		plain("CVE-2016-70106", u22, afterRow("ubuntu", "24.04", "fixed", "2.4.0-1ubuntu0.1")), // a fix above the installed build
		plain("CVE-2016-70107", afterRow("ubuntu", "24.04", "not_affected", "")),               // no fix stated anywhere
		plain("CVE-2016-70108"),                                                                // no row at all
		plain("CVE-2016-70109", afterRow("ubuntu", "26.04", distroTriage, "")),                 // the device's release is being triaged
		plain("CVE-2016-70110", afterRow("ubuntu", "26.04", "open", "")),                       // the device's release: affected, no fix
		plain("CVE-2016-70111", afterRow("ubuntu", "26.04", "fixed", "2.2.0-1ubuntu1")),        // the device's release: fixed
		afterVuln("CVE-2016-70112", d11, d12),                                                  // Debian 13, exploited
		plain("CVE-2016-70113", afterRow("debian", "11", "open", "ignored"), d12),              // Debian 11 will not fix it
	}
	e.inv.assets = map[string]AssetView{}
	e.inv.match = map[string]Asset{}
	for _, a := range []Asset{u, dv} {
		e.inv.assets[a.ID] = AssetView{ID: a.ID, Hostname: ptr(a.Name), IP: "192.0.2.10", Kind: "server", Approved: true}
		e.inv.match[a.ID] = a
	}
	e.feeds.vulns = vulns
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	exploited := map[string]bool{}
	for _, v := range vulns {
		exploited[v.CVE] = v.exploited()
	}
	// each device's own CVEs: the Ubuntu device's are 70101-70111, the Debian device's 70112-70113 (another distribution's CVEs reach
	// every device's package by NVD's name, and are its distribution's silence there)
	mine := func(a Asset, cve string) bool { return (a.ID == dv.ID) == (cve >= "CVE-2016-70112") }
	out := map[string]int{}
	for _, a := range []Asset{u, dv} {
		rows, err := readDeviceRows(t.Context(), e.db.Reader(), a.ID)
		if err != nil {
			t.Fatal(err)
		}
		in, err := e.svc.causeInputsOf(t.Context(), rows.questions, cveSet(vulns))
		if err != nil {
			t.Fatal(err)
		}
		read := inWindow(vulns)
		st, _, _ := pairStates(t.Context(), newDevMatch(a, read, now), rows, in)
		for _, key := range slices.Sorted(maps.Keys(st)) {
			s := st[key]
			if cve, _, _ := strings.Cut(key, "\x1f"); !mine(a, cve) {
				continue
			}
			k := s.by
			if k == "" {
				k = s.cause + "/" + s.detail
			}
			out[k]++
			cve, _, _ := strings.Cut(key, "\x1f")
			if exploited[cve] {
				out[k+" exploited"]++
			}
		}
	}
	return out
}
