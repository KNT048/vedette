package findings

import (
	"testing"
)

// A version past a stated fix on the same release line, the line named by the product's release-line data (by CPE): every release of a
// line comes after the ones before it, so a later release of the fix's own line carries the fix. The release-line data names the line;
// nothing else does (a version past the fix of another line, or on a line the data does not name, stays unproved). Synthetic product.
func TestSameLineFix_ProvedOnTheLineTheReleaseDataNames(t *testing.T) {
	t.Parallel()
	lines := func(names ...string) []ProductReleases {
		pr := ProductReleases{Product: widgetRef}
		for _, n := range names {
			pr.Lines = append(pr.Lines, ReleaseLine{Line: n, Released: day("2026-01-06")})
		}
		return []ProductReleases{pr}
	}
	vuln := func(rel []ProductReleases, rows ...VersionRange) Vuln {
		v := Vuln{CVE: "CVE-2099-0501", NVDAnswered: true, Published: uncNew, Releases: rel}
		for _, r := range rows {
			v.Affected = append(v.Affected, Affected{CPE: widgetCPE, Range: r})
		}
		return v
	}
	// rows of two lines: a fix on 153 (from every older release) and a range on 154 to 156
	twoLines := []VersionRange{{EndExcl: "153.3.0"}, {StartIncl: "154.0", EndExcl: "156.0"}}
	for _, tc := range []struct {
		name    string
		version string
		v       Vuln
		by      string // the producer of the proof that closes it, "" when nothing does
	}{
		{"past the fix on its own line", "153.8.0", vuln(lines("152", "153", "154", "155", "156"), twoLines...), prodSameLineFix},
		{"at the fix (the row's own fix already holds there)", "153.3.0", vuln(lines("153", "154"), twoLines...), prodRanges},
		{"the line the data does not name", "153.8.0", vuln(lines("152", "154", "155", "156"), twoLines...), ""},
		{"no release-line data", "153.8.0", vuln(nil, twoLines...), ""},
		// the data names a line inside 153 (153.5): 153's releases are not one sequence
		{"a line with a named line inside it", "153.8.0", vuln(lines("153", "153.5", "154"), twoLines...), ""},
		// past the fix of 153, but on another line (155): never across lines
		{"past a fix of another line", "155.2.0", vuln(lines("140", "153", "155"), VersionRange{EndExcl: "140.17.0"},
			VersionRange{StartIncl: "153.0", EndExcl: "153.3.0"}), ""},
	} {
		out, d := gateOf(t, widgetAsset(tc.version), tc.v)
		if out != outNotAffected {
			t.Errorf("%s: matcher %v, want not affected (the matcher is unchanged)", tc.name, out)
			continue
		}
		by := ""
		if d.State == GateNotAffected && d.By != nil {
			by = d.By.Producer
		}
		if by != tc.by {
			t.Errorf("%s: gate %s (%s, by %+v), want closed by %q", tc.name, d.State, d.Cause, d.By, tc.by)
		}
		if by != "" && (d.By.Kind != ProofFixedAt || d.By.Src.Format != FormatNVDCPE || !d.By.Scope.Origin.Upstream || len(d.By.Scope.Versions.Ranges) != 1) {
			t.Errorf("%s: proof %+v", tc.name, *d.By)
		}
	}
	// the fix holds up to the end of its line only
	_, d := gateOf(t, widgetAsset("153.8.0"), vuln(lines("153", "154"), twoLines...))
	if d.By == nil || d.By.Scope.Versions.Ranges[0] != (Span{From: "153.3.0", To: "154"}) {
		t.Errorf("span of the proof: %+v", d.By)
	}
	// a row that starts inside the line above a fix ends that fix's span there: the later row's own fix is what holds
	out, d := gateOf(t, widgetAsset("153.8.0"), vuln(lines("153", "154"), VersionRange{EndExcl: "153.3.0"}, VersionRange{StartIncl: "153.5.0", EndExcl: "153.6.0"}))
	if d.By == nil || d.By.Scope.Versions.Ranges[0] != (Span{From: "153.6.0", To: "154"}) {
		t.Errorf("span below a later row of the line: matcher %v, gate %s (%s), %+v", out, d.State, d.Cause, d.By)
	}
}

// A pair every reading of the record decides "not affected" is proved only by a statement the readings rest on: the record's fix on the
// version's own release train (a later release of the train carries it), or the systems the vendor's own record limits the product to.
// A third party's record, read with NVD's agreeing rows, states no system the gate can read (NVD's configurations never state one).
func TestEveryReading_ProvedOnlyByAStatedProof(t *testing.T) {
	t.Parallel()
	partial := func(rows ...Affected) Vuln {
		return Vuln{CVE: "CVE-2099-0502", NVDAnswered: true, Published: uncNew, RangesFrom: RangesCVEOrgPartial, Origin: RangeCNA, Affected: rows}
	}
	train := partial(Affected{CPE: widgetCPE, Range: VersionRange{StartIncl: "3.0.0", EndExcl: "4.0.0"}})
	out, d := gateOf(t, widgetAsset("4.0.1"), train)
	if out != outNotAffected || d.State != GateNotAffected || d.By == nil || d.By.Producer != prodEveryReading || d.By.Kind != ProofFixedAt ||
		d.By.Src.Format != FormatCVE5 || d.By.Scope.Versions.Ranges[0] != (Span{From: "4.0.0", To: "4.1"}) {
		t.Errorf("past the record's fix on its train: matcher %v, gate %s (%s), by %+v", out, d.State, d.Cause, d.By)
	}
	// the vendor's own record limits the product to Android; the device's agent states Windows
	app := "cpe:2.3:a:acme:widget_server:*:*:*:*:*:"
	onWindows := Asset{ID: "pc", Name: "pc-01", OS: "Microsoft Windows 11 Pro", AgentOS: "Microsoft Windows 11 Pro",
		Software: []Software{{ID: "s-1", Display: "Acme Widget Server", Vendor: "Acme", Product: "Widget Server", Version: "7.1.9", Source: "agent"}}}
	vendor := partial(Affected{CPE: app + "android:*:*", Range: VersionRange{EndExcl: "7.2.1"}, VendorCNA: true})
	out, d = gateOf(t, onWindows, vendor)
	if out != outNotAffected || d.State != GateNotAffected || d.By == nil || d.By.Kind != ProofOtherPlatform || d.By.Src.Format != FormatCVE5 {
		t.Errorf("the vendor's record names another system: matcher %v, gate %s (%s), by %+v", out, d.State, d.Cause, d.By)
	}
	// a third party's record beside NVD's agreeing rows: the matcher still decides, the gate has no stated proof
	third := Affected{CPE: app + "android:*:*", Range: VersionRange{EndExcl: "7.0.4"}, AffectedOnly: true}
	nvd := Affected{CPE: app + "android:*:*", Range: VersionRange{EndExcl: "7.0.4"}}
	out, d = gateOf(t, onWindows, Vuln{CVE: "CVE-2099-0503", NVDAnswered: true, Published: uncNew, Affected: []Affected{nvd, third}})
	if d.State == GateNotAffected {
		t.Errorf("a third party's system with NVD's rows: matcher %v, gate closes by %+v", out, d.By)
	}
}
