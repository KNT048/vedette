package findings

import (
	"testing"
	"time"
)

// A release line first released after the fix: the rule "once a vendor has shipped a fix for a CVE, every release it ships after that
// fix contains it; with no fix shipped, no release is fixed", read from the rows' stated fixes, the bound of the day those fixes
// existed (the last update of the source that states them) and the line's own first release day. Synthetic products only.

const widgetCPE = "cpe:2.3:a:acme:widget_server:*:*:*:*:*:*:*:*"

var widgetRef = ProductRef{Vendor: "acme", Product: "widget_server"}

func day(s string) time.Time {
	d, err := time.Parse(time.DateOnly, s)
	if err != nil {
		panic(err)
	}
	return d
}

func widgetAsset(version string) Asset {
	return Asset{ID: "a-1", Name: "app01", Software: []Software{{ID: "s-1", Display: "Acme Widget Server", Vendor: "Acme", Product: "Widget Server", Version: version}}}
}

// widgetVuln is a CVE whose rows state a fix on four lines (the last one fixed at 157.0.0), stated by NVD by 13 Oct 2026, with the
// product's release lines: 160 first released after that day, 158 (a parallel branch the rows do not list) and 157 before it, 159 with
// no release day.
func widgetVuln(extra ...Affected) Vuln {
	rows := append([]Affected{
		{CPE: widgetCPE, Range: VersionRange{StartIncl: "115.0", EndExcl: "115.42.0"}},
		{CPE: widgetCPE, Range: VersionRange{StartIncl: "140.0", EndExcl: "140.17.0"}},
		{CPE: widgetCPE, Range: VersionRange{StartIncl: "153.0", EndExcl: "153.4.0"}},
		{CPE: widgetCPE, Range: VersionRange{StartIncl: "154.0", EndExcl: "157.0.0"}},
	}, extra...)
	return Vuln{CVE: "CVE-2026-100758", Affected: rows, NVDAnswered: true,
		FixBounds: []FixBound{{Product: widgetRef, At: time.Date(2026, 10, 13, 8, 0, 0, 0, time.UTC), Origin: RangeNVD,
			Fixes: []string{"115.42.0", "140.17.0", "153.4.0", "157.0.0"}}},
		Releases: []ProductReleases{{Product: widgetRef, Lines: []ReleaseLine{
			{Line: "157", Released: day("2026-08-18")}, {Line: "158", Released: day("2026-09-15")}, {Line: "159"},
			{Line: "160", Released: day("2026-11-10")}, {Line: "17.5", Released: day("2026-11-03")},
		}}}}
}

// gateOf runs the matcher's ranges step on version of the asset with the shadow on and asks the gate what it would decide.
func gateOf(t *testing.T, a Asset, v Vuln) (outcome, Decision) {
	t.Helper()
	s := a.Software[0]
	in := swInfoOn(s, a)
	in.shadow = true
	m, out := judgeRanges(a, s, in, v, keyIDs(v), t0)
	if m.gate == nil {
		return out, Decision{}
	}
	return out, Gate(v.CVE, installationOf(a, s, in, []*gateShadow{m.gate}), m.gate.proofs, m.gate.blockers, v.listed())
}

func TestLineAfterFix_ProvedWhenTheLineCameAfterTheFix(t *testing.T) {
	t.Parallel()
	for _, exploited := range []bool{false, true} {
		v := widgetVuln()
		if exploited { // an exploited list's entry is proved the same way: the kind is allowed for an exploited CVE
			v.Vendor, v.Product = "Acme", "Widget Server"
		}
		out, d := gateOf(t, widgetAsset("160.0.1"), v)
		if out != outNotAffected || d.State != GateNotAffected || d.By == nil {
			t.Fatalf("exploited=%v: matcher %v, gate %s (%s), want not affected", exploited, out, d.State, d.Cause)
		}
		p := d.By
		if p.Kind != ProofReleasedAfterFix || p.Src.Format != FormatNVDCPE || p.Producer != prodLineAfterFix || !p.Scope.Product.same(widgetRef) ||
			!p.Scope.Origin.Upstream || !p.Scope.Platform.Any || len(p.Scope.Versions.Ranges) != 1 || p.Scope.Versions.Ranges[0] != (Span{From: "160", To: "161"}) {
			t.Errorf("exploited=%v: proof %+v", exploited, *p)
		}
	}
}

// Without the release day the gate cannot reach the version: the last row's fix holds only up to the next line.
func TestLineAfterFix_WithoutReleaseDaysTheGateHolds(t *testing.T) {
	t.Parallel()
	v := widgetVuln()
	v.Releases = nil
	if out, d := gateOf(t, widgetAsset("160.0.1"), v); out != outNotAffected || d.State != GateUndecided {
		t.Errorf("matcher %v, gate %s (%s), want undecided", out, d.State, d.Cause)
	}
}

func TestLineAfterFix_Held(t *testing.T) {
	t.Parallel()
	base := func() Vuln { return widgetVuln() }
	for _, c := range []struct {
		name, version string
		v             func() Vuln
	}{
		{"a parallel line first released before the fix bound, which the rows do not list", "158.0.2", base},
		{"a line with no release day", "159.0.1", base},
		{"a version in no release line", "162.1", base},
		{"no source states a fix bound", "160.0.1", func() Vuln { v := widgetVuln(); v.FixBounds = nil; return v }},
		{"the bound is another product's", "160.0.1", func() Vuln {
			v := widgetVuln()
			v.FixBounds[0].Product = ProductRef{Vendor: "example", Product: "mail_gateway"}
			return v
		}},
		{"released the day after the bound, which a time zone may still read as the same instant", "160.0.1", func() Vuln {
			v := widgetVuln()
			v.FixBounds[0].At = time.Date(2026, 11, 9, 20, 0, 0, 0, time.UTC)
			return v
		}},
		{"a row of the product names an exact affected version and no fix", "160.0.1", func() Vuln {
			return widgetVuln(Affected{CPE: "cpe:2.3:a:acme:widget_server:99.0:*:*:*:*:*:*:*"})
		}},
		{"a row of the product only names its last affected release", "160.0.1", func() Vuln {
			return widgetVuln(Affected{CPE: widgetCPE, Range: VersionRange{StartIncl: "100.0", EndIncl: "100.9"}})
		}},
		{"a source states a fix past the line's first release in a row the matcher does not read", "160.0.1", func() Vuln {
			v := widgetVuln()
			v.FixBounds[0].Fixes = append(v.FixBounds[0].Fixes, "160.0.2")
			return v
		}},
		{"a bound that holds no fix", "160.0.1", func() Vuln { v := widgetVuln(); v.FixBounds[0].Fixes = nil; return v }},
		{"a second bound of the product is later than the line", "160.0.1", func() Vuln {
			v := widgetVuln()
			v.FixBounds = append(v.FixBounds, FixBound{Product: widgetRef, At: time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC), Origin: RangeCNA, Fixes: []string{"157.0.0"}})
			return v
		}},
	} {
		out, d := gateOf(t, widgetAsset(c.version), c.v())
		if out != outNotAffected && out != outRuledOut {
			t.Errorf("%s (%s): matcher %v, want a pair it rules out (the gate's shadow is asked)", c.name, c.version, out)
		}
		if d.State == GateNotAffected {
			t.Errorf("%s (%s): matcher %v, gate closed by %+v", c.name, c.version, out, d.By)
		}
		for _, p := range d.Considered {
			if p.Kind == ProofReleasedAfterFix {
				t.Errorf("%s (%s): a released-after-fix proof was built: %+v", c.name, c.version, p)
			}
		}
	}
}

// An open-ended row says no fix shipped: whatever the dates, no release line is fixed. Nor does a row the reader lost prove anything.
func TestLineAfterFix_OpenEndedRowNeverProves(t *testing.T) {
	t.Parallel()
	a := widgetAsset("160.0.1")
	in := swInfoOn(a.Software[0], a)
	for _, row := range []Affected{{CPE: widgetCPE, Range: VersionRange{StartIncl: "90.0"}}, {CPE: widgetCPE}, {CPE: widgetCPE, Range: VersionRange{StartExcl: "80.0"}},
		{CPE: widgetCPE, Range: VersionRange{StartIncl: "110.0", EndExcl: "110.3"}, Lost: true}} {
		v := widgetVuln(row)
		if ps, _ := lineAfterFix(in, v, nil); len(ps) != 0 {
			t.Errorf("row %+v: proofs %+v", row, ps)
		}
	}
	v := widgetVuln()
	if ps, products := lineAfterFix(in, v, nil); len(ps) != 1 || len(products) != 1 {
		t.Errorf("every row with a fix: proofs %+v", ps)
	}
}

// A row of the product whose fix is on or past the line's first release speaks about the line itself: the date says nothing.
func TestLineAfterFix_AFixOnTheLineItselfIsTheRowsWord(t *testing.T) {
	t.Parallel()
	a := widgetAsset("160.0.3")
	in := swInfoOn(a.Software[0], a)
	v := widgetVuln(Affected{CPE: widgetCPE, Range: VersionRange{StartIncl: "160.0", EndExcl: "160.0.2"}})
	if ps, _ := lineAfterFix(in, v, nil); len(ps) != 0 {
		t.Errorf("proofs %+v", ps)
	}
}

// A line of two numbers: 17.5.1 is on line 17.5 (the longest line name that is a prefix), whose span ends at 17.6; a fix stated by the
// CVE record is bounded by the record's time and read as the CVE record's.
func TestLineAfterFix_TwoNumberLineFromTheRecord(t *testing.T) {
	t.Parallel()
	const gwCPE = "cpe:2.3:a:example:mail_gateway:*:*:*:*:*:*:*:*"
	gw := ProductRef{Vendor: "example", Product: "mail_gateway"}
	v := Vuln{CVE: "CVE-2026-100900", NVDAnswered: true, RangesFrom: RangesCVEOrg, Origin: RangeCNA,
		Affected: []Affected{
			{CPE: gwCPE, Range: VersionRange{StartIncl: "16.0", EndExcl: "16.4.2"}},
			{CPE: gwCPE, Range: VersionRange{StartIncl: "17.0", EndExcl: "17.2.3"}},
		},
		FixBounds: []FixBound{{Product: gw, At: time.Date(2026, 9, 2, 0, 0, 0, 0, time.UTC), Origin: RangeCNA, Fixes: []string{"16.4.2", "17.2.3"}}},
		Releases: []ProductReleases{{Product: gw, Lines: []ReleaseLine{
			{Line: "17", Released: day("2025-01-14")}, {Line: "17.5", Released: day("2026-10-06")}, {Line: "16", Released: day("2024-02-01")},
		}}}}
	a := Asset{ID: "a-1", Name: "mx01", Software: []Software{{ID: "s-1", Display: "Example Mail Gateway", Vendor: "Example", Product: "Mail Gateway", Version: "17.5.1"}}}
	out, d := gateOf(t, a, v)
	if out != outNotAffected || d.State != GateNotAffected || d.By.Kind != ProofReleasedAfterFix || d.By.Src.Format != FormatCVE5 ||
		d.By.Scope.Versions.Ranges[0] != (Span{From: "17.5", To: "17.6"}) {
		t.Fatalf("matcher %v, gate %s (%s) by %+v", out, d.State, d.Cause, d.By)
	}
	a.Software[0].Version = "17.3.4" // line 17, first released long before the fix
	if _, d := gateOf(t, a, v); d.State == GateNotAffected {
		t.Errorf("17.3.4 closed by %+v", d.By)
	}
}

// A pair the generic rows rule out with nothing that proves it (a partial record outside its list) carries the release-line proof
// when the facts hold, and the same stop shadow as before when they do not.
func TestLineAfterFix_RuledOutCarriesTheProof(t *testing.T) {
	t.Parallel()
	a := widgetAsset("160.0.1")
	s := a.Software[0]
	in := swInfoOn(s, a)
	in.shadow = true
	v := widgetVuln()
	g := shadowRuledOut(in, v, nil, false)
	if g == nil || g.producer != prodLineAfterFix || len(g.proofs) != 1 {
		t.Fatalf("shadow %+v", g)
	}
	if d := Gate(v.CVE, installationOf(a, s, in, []*gateShadow{g}), g.proofs, g.blockers, false); d.State != GateNotAffected {
		t.Errorf("gate %s (%s)", d.State, d.Cause)
	}
	v.Releases = nil
	if g := shadowRuledOut(in, v, nil, false); g == nil || g.producer != prodRuledOutNoProof || len(g.proofs) != 0 {
		t.Errorf("no release days: shadow %+v", g)
	}
	if g := shadowRuledOut(in, widgetVuln(), nil, true); g == nil || g.producer != prodRuledOutNoProof {
		t.Errorf("a Windows row: shadow %+v", g)
	}
}

// Two sources state the fixes of the product: NVD's row below 150.0 (NVD's last change 1 Sep) and the vendor's record raising the fix
// of line 150 to 158.0.2 (read 20 Nov). The bound is the later time, by which every fix read was stated: line 159, first released on
// 1 Oct between the two, came before the only fix that covers it and is held; released after 20 Nov, it came with it.
func TestLineAfterFix_TwoSourcesTheLatestBounds(t *testing.T) {
	t.Parallel()
	const exCPE = "cpe:2.3:a:example:relay_server:*:*:*:*:*:*:*:*"
	ex := ProductRef{Vendor: "example", Product: "relay_server"}
	vuln := func(released string) Vuln {
		return Vuln{CVE: "CVE-2026-100901", NVDAnswered: true,
			Affected: []Affected{
				{CPE: exCPE, Range: VersionRange{EndExcl: "150.0"}},
				{CPE: exCPE, Range: VersionRange{StartIncl: "150.0", EndExcl: "158.0.2"}, AffectedOnly: true, VendorCNA: true},
			},
			FixBounds: []FixBound{{Product: ex, At: time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC), Origin: RangeCNA, Fixes: []string{"150.0", "158.0.2"}}},
			Releases:  []ProductReleases{{Product: ex, Lines: []ReleaseLine{{Line: "158", Released: day("2026-08-04")}, {Line: "159", Released: day(released)}}}}}
	}
	a := Asset{ID: "a-1", Name: "relay01", Software: []Software{{ID: "s-1", Display: "Example Relay Server", Vendor: "Example", Product: "Relay Server", Version: "159.0.1"}}}
	in := swInfoOn(a.Software[0], a)
	if ps, _ := lineAfterFix(in, vuln("2026-10-01"), nil); len(ps) != 0 {
		t.Errorf("line 159 released before the later source stated the fix: proofs %+v", ps)
	}
	v := vuln("2026-10-01")
	v.FixBounds = []FixBound{{Product: ex, At: time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC), Origin: RangeNVD, Fixes: []string{"150.0"}}, v.FixBounds[0]}
	if ps, _ := lineAfterFix(in, v, nil); len(ps) != 0 {
		t.Errorf("one bound per source: the earlier one closed the line: %+v", ps)
	}
	ps, _ := lineAfterFix(in, vuln("2026-11-25"), nil)
	if len(ps) != 1 || ps[0].Src.Format != FormatCVE5 || ps[0].Scope.Versions.Ranges[0] != (Span{From: "159", To: "160"}) {
		t.Errorf("line 159 released after every fix was stated: proofs %+v", ps)
	}
}

// A pre-release build ships before its line's first release, possibly before the fix: the line's day never proves it. A release's own
// words (an extended support build) are the line.
func TestLineAfterFix_PreReleaseNeverProved(t *testing.T) {
	t.Parallel()
	for _, ver := range []string{"160.0b1", "160.0a1", "160.0.0-rc0", "160.0.1-rc1", "160.0.1-beta.2", "160.0.1-alpha", "160.0.1.dev3",
		"160.0-preview1", "160.0.1-nightly", "160.0.1-SNAPSHOT"} {
		a := widgetAsset(ver)
		if ps, _ := lineAfterFix(swInfoOn(a.Software[0], a), widgetVuln(), nil); len(ps) != 0 {
			t.Errorf("%s: proofs %+v", ver, ps)
		}
	}
	for _, ver := range []string{"160.0.1", "160.0.1esr"} {
		a := widgetAsset(ver)
		if ps, _ := lineAfterFix(swInfoOn(a.Software[0], a), widgetVuln(), nil); len(ps) != 1 {
			t.Errorf("%s: proofs %+v, want the line's", ver, ps)
		}
	}
}

// A build of a pre-release channel (a browser's beta or dev package, listed under the channel's name) numbers its builds like the
// stable ones: its version has no pre-release word, yet it may be built before the fix. No proof read from versions closes it,
// whichever producer built it: the stable line's release day (lineAfterFix) nor NVD's one "<fix" row the version is past (the
// ranges step), an exploited CVE's neither. The gate holds it; the stable build of the same version is closed.
func TestGate_ChannelBuildNeverProvedByVersions(t *testing.T) {
	t.Parallel()
	const brCPE = "cpe:2.3:a:example:browser:*:*:*:*:*:*:*:*"
	br := ProductRef{Vendor: "example", Product: "browser"}
	afterFix := func() Vuln { // two lines of fixes: only the release day of line 158 reaches 158.0.7380.5
		return Vuln{CVE: "CVE-2026-100902", NVDAnswered: true,
			Affected: []Affected{
				{CPE: brCPE, Range: VersionRange{StartIncl: "150.0", EndExcl: "150.0.7000.80"}},
				{CPE: brCPE, Range: VersionRange{StartIncl: "157.0", EndExcl: "157.0.7300.100"}},
			},
			FixBounds: []FixBound{{Product: br, At: time.Date(2026, 11, 7, 9, 0, 0, 0, time.UTC), Origin: RangeNVD, Fixes: []string{"150.0.7000.80", "157.0.7300.100"}}},
			Releases:  []ProductReleases{{Product: br, Lines: []ReleaseLine{{Line: "157", Released: day("2026-11-03")}, {Line: "158", Released: day("2026-11-17")}}}}}
	}
	nvdOnly := func() Vuln { // NVD's one row "before 157.0.7300.100": the version is past the fix
		return Vuln{CVE: "CVE-2026-100903", NVDAnswered: true, Affected: []Affected{{CPE: brCPE, Range: VersionRange{EndExcl: "157.0.7300.100"}}}}
	}
	for name, vuln := range map[string]func() Vuln{"released after the fix": afterFix, "past NVD's fix": nvdOnly} {
		for _, exploited := range []bool{false, true} {
			v := vuln()
			if exploited {
				v.Vendor, v.Product = "Example", "Browser"
			}
			for _, display := range []string{"Browser Beta", "Browser Unstable", "Example Browser Canary"} {
				for _, ver := range []string{"158.0.7380.5", "158.0.7380.5-1"} {
					a := Asset{ID: "a-1", Name: "ws01", Software: []Software{{ID: "s-1", Display: display, Vendor: "Example", Product: "Browser", Version: ver}}}
					if out, d := gateOf(t, a, v); d.State != GateUndecided || d.Cause != CausePreReleaseChannel {
						t.Errorf("%s, exploited=%v, %s %s: matcher %v, gate %s (%s) by %+v, want held for the channel", name, exploited, display, ver, out, d.State, d.Cause, d.By)
					}
				}
			}
			a := Asset{ID: "a-1", Name: "ws01", Software: []Software{{ID: "s-1", Display: "Browser", Vendor: "Example", Product: "Browser", Version: "158.0.7380.5"}}}
			if _, d := gateOf(t, a, v); d.State != GateNotAffected {
				t.Errorf("%s, exploited=%v: the stable build: gate %s (%s)", name, exploited, d.State, d.Cause)
			}
		}
	}
	// a person's own answer, another platform or other hardware is no reading of versions: those still decide a channel build
	for _, k := range []ProofKind{ProofPersonNotAffected, ProofOtherPlatform, ProofOtherHardware} {
		if versionProof(k) {
			t.Errorf("%s is read as a statement about versions", k)
		}
	}
}

func TestNextReleaseLine(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{"160": "161", "17.5": "17.6", "2.555": "2.556", "1.2.9": "1.2.10", "beta": "", "17.x": "", "": "", "1..2": ""} {
		got, ok := nextReleaseLine(in)
		if got != want || ok != (want != "") {
			t.Errorf("%q = %q %v, want %q", in, got, ok, want)
		}
	}
}

// The bound feeds gives once it read NVD's change history is the day NVD first stated the fixes (30 Apr 2021 here), not NVD's last
// modification of the record (6 Aug 2026, a later touch of an old record). Line 14.0, first released between the two, is proved
// with the first and not with the second (a CVE whose history was not read); line 13.11, first released before NVD stated the
// fixes, is proved with neither: it may predate the fix.
func TestLineAfterFix_BoundByTheDayNVDFirstStatedTheFix(t *testing.T) {
	t.Parallel()
	vuln := func(bound time.Time) Vuln {
		return Vuln{CVE: "CVE-2021-100758", NVDAnswered: true,
			Affected: []Affected{
				{CPE: widgetCPE, Range: VersionRange{StartIncl: "11.9.0", EndExcl: "13.8.8"}},
				{CPE: widgetCPE, Range: VersionRange{StartIncl: "13.9.0", EndExcl: "13.9.6"}},
				{CPE: widgetCPE, Range: VersionRange{StartIncl: "13.10.0", EndExcl: "13.10.3"}},
			},
			FixBounds: []FixBound{{Product: widgetRef, At: bound, Origin: RangeNVD, Fixes: []string{"13.10.3", "13.8.8", "13.9.6"}}},
			Releases: []ProductReleases{{Product: widgetRef, Lines: []ReleaseLine{
				{Line: "13.11", Released: day("2021-04-22")}, {Line: "14.0", Released: day("2021-06-22")},
			}}}}
	}
	stated, modified := time.Date(2021, 4, 30, 19, 37, 16, 0, time.UTC), time.Date(2026, 8, 6, 5, 16, 35, 0, time.UTC)
	for _, c := range []struct {
		version string
		bound   time.Time
		proved  bool
	}{
		{"14.0.5", stated, true},
		{"14.0.5", modified, false},
		{"13.11.2", stated, false},
		{"13.11.2", modified, false},
	} {
		out, d := gateOf(t, widgetAsset(c.version), vuln(c.bound))
		if out != outNotAffected {
			t.Fatalf("%s: matcher %v, want not affected", c.version, out)
		}
		if got := d.State == GateNotAffected && d.By != nil && d.By.Kind == ProofReleasedAfterFix; got != c.proved {
			t.Errorf("%s with the bound %s: gate %s (%s), proved %v, want %v", c.version, c.bound.Format(time.DateOnly), d.State, d.Cause, got, c.proved)
		}
	}
}
