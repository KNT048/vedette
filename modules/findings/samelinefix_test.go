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
		// lines named by their major, where the rows say the vendor patches minors in parallel or the fix is a patch of an earlier
		// minor: what the release-line rule holds, this holds too
		{"a minor between two rows of the line", "16.5.2", vuln(lines("15", "16", "17"), VersionRange{StartIncl: "16.0.0", EndExcl: "16.4.5"},
			VersionRange{StartIncl: "16.6.0", EndExcl: "16.6.2"}), ""},
		{"a minor between rows spanning minors", "9.2.5", vuln(lines("8", "9", "10"), VersionRange{StartIncl: "9.0.0", EndExcl: "9.1.4"},
			VersionRange{StartIncl: "9.3.0", EndExcl: "9.3.8"}), ""},
		{"a newer minor past the last row's patch fix", "11.3.2", vuln(lines("10", "11"), VersionRange{StartIncl: "10.0.0", EndExcl: "10.4.17"},
			VersionRange{StartIncl: "11.0.0", EndExcl: "11.2.9"}), ""},
		{"a later minor after a patch fix with no start", "11.1.2", vuln(lines("10", "11", "12"), VersionRange{EndExcl: "11.0.9"},
			VersionRange{StartIncl: "12.0.0", EndExcl: "12.1.4"}), ""},
		// a later minor than the fix's, where the release-line rule holds the fix to its own minor: the line's name changes nothing
		{"a later release past a two-number fix", "15.20", vuln(lines("14", "15", "16"), VersionRange{StartIncl: "14.0", EndExcl: "14.24"},
			VersionRange{StartIncl: "15.0", EndExcl: "15.19"}, VersionRange{StartIncl: "16.2", EndExcl: "16.15"}), ""},
		{"a later minor past a row that spans the line's first minor", "16.4.2", vuln(lines("16", "17"), VersionRange{StartIncl: "16.0.0", EndExcl: "16.1.0"},
			VersionRange{StartIncl: "17.0.0", EndExcl: "17.1.0"}), ""},
		{"a later minor past every row", "157.3.1", vuln(lines("116", "141", "153", "154", "157"), VersionRange{StartIncl: "116.0", EndExcl: "140.17.0"},
			VersionRange{StartIncl: "141.0", EndExcl: "153.4.0"}, VersionRange{StartIncl: "154.0.0", EndExcl: "157.0.0"}), ""},
		{"a row that starts at the fix", "11.3.2", vuln(lines("11", "12"), VersionRange{EndExcl: "11.0.0"},
			VersionRange{StartIncl: "11.0.0", EndExcl: "11.2.9"}), ""},
		// a later minor past a fix that is a minor release of the line itself (the line's releases are its minors)
		{"a later minor past a minor-release fix", "20.18.0", vuln(lines("18", "20", "22"), VersionRange{EndExcl: "20.12.0"},
			VersionRange{StartIncl: "22.0.0", EndExcl: "22.4.0"}), prodSameLineFix},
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
	// a row that starts inside the line above a fix ends that fix's span there
	regressed := vuln(lines("153", "154"), VersionRange{EndExcl: "153.3.0"}, VersionRange{StartIncl: "153.5.0", EndExcl: "153.6.0"})
	out, d := gateOf(t, widgetAsset("153.4.2"), regressed)
	if d.By == nil || d.By.Producer != prodSameLineFix || d.By.Scope.Versions.Ranges[0] != (Span{From: "153.3.0", To: "153.5.0"}) {
		t.Errorf("span below a later row of the line: matcher %v, gate %s (%s), %+v", out, d.State, d.Cause, d.By)
	}
	// past that later row, which starts inside the line, a later minor is the release-line rule's: its own minor (153.6) only
	if out, d := gateOf(t, widgetAsset("153.8.0"), regressed); d.State == GateNotAffected {
		t.Errorf("a later minor past a row inside the line: matcher %v, gate closes by %+v", out, d.By)
	}
}

// A pair every reading of the record decides "not affected" is proved only by a statement the readings rest on: the record's fix on the
// version's own release train (a later release of the train carries it), or the systems the vendor's own record limits the product to.
// A third party's record states no system the gate reads; beside it, NVD's own rows that all name another system than the device's
// prove the pair for a CVE on no exploited list (the rows' platforms, rangeProofs), never for an exploited one.
func TestEveryReading_ProvedOnlyByAStatedProof(t *testing.T) {
	t.Parallel()
	partial := func(rows ...Affected) Vuln {
		return Vuln{CVE: "CVE-2099-0502", NVDAnswered: true, Published: uncNew, RangesFrom: RangesCVEOrgPartial, Origin: RangeCNA, Affected: rows}
	}
	train := partial(Affected{CPE: widgetCPE, Range: VersionRange{StartIncl: "3.0.0", EndExcl: "4.0.0"}, VendorCNA: true})
	out, d := gateOf(t, widgetAsset("4.0.1"), train)
	if out != outNotAffected || d.State != GateNotAffected || d.By == nil || d.By.Producer != prodEveryReading || d.By.Kind != ProofFixedAt ||
		d.By.Src.Format != FormatCVE5 || d.By.Scope.Versions.Ranges[0] != (Span{From: "4.0.0", To: "4.1"}) {
		t.Errorf("past the record's fix on its train: matcher %v, gate %s (%s), by %+v", out, d.State, d.Cause, d.By)
	}
	// the same fix in a third party's record (a CNA that is not the vendor's): the matcher still decides, the gate reads no fix from it
	thirdTrain := partial(Affected{CPE: widgetCPE, Range: VersionRange{StartIncl: "3.0.0", EndExcl: "4.0.0"}})
	if out, d := gateOf(t, widgetAsset("4.0.1"), thirdTrain); out != outNotAffected || d.State == GateNotAffected {
		t.Errorf("a third party's fix on the train: matcher %v, gate %s by %+v, want the gate unproved", out, d.State, d.By)
	}
	// the vendor's own record limits the product to Android; the device's agent states Windows
	app := "cpe:2.3:a:acme:widget_server:*:*:*:*:*:"
	onWindows := Asset{ID: "pc", Name: "pc-01", OS: "Microsoft Windows 11 Pro", AgentOS: "Microsoft Windows 11 Pro",
		Software: []Software{{ID: "s-1", Display: "Acme Widget Server", Vendor: "Acme", Product: "Widget Server", Version: "7.1.9", Source: "agent"}}}
	// (a list that does not state every unlisted version unaffected: what it leaves out is unknown, so the gate reads no system from it)
	vendor := partial(Affected{CPE: app + "android:*:*", Range: VersionRange{EndExcl: "7.2.1"}, VendorCNA: true})
	if out, d = gateOf(t, onWindows, vendor); out != outNotAffected || d.State == GateNotAffected {
		t.Errorf("the vendor's partial record names another system: matcher %v, gate %s by %+v, want the gate unproved", out, d.State, d.By)
	}
	// the same row of the vendor's complete record (defaultStatus "unaffected"), read beside NVD's rows of another product: every row
	// naming the line is for another system
	whole := Affected{CPE: app + "android:*:*", Range: VersionRange{EndExcl: "7.2.1"}, VendorCNA: true, VendorList: true, DefaultUnaffected: true}
	sdk := Affected{CPE: "cpe:2.3:a:acme:widget_sdk:*:*:*:*:*:android:*:*", Range: VersionRange{EndExcl: "7.2.1"}}
	out, d = gateOf(t, onWindows, Vuln{CVE: "CVE-2099-0506", NVDAnswered: true, Published: uncNew, Affected: []Affected{sdk, whole}})
	if out != outNotAffected || d.State != GateNotAffected || d.By == nil || d.By.Kind != ProofOtherPlatform {
		t.Errorf("the vendor's complete record names another system: matcher %v, gate %s (%s), by %+v", out, d.State, d.Cause, d.By)
	}
	// a third party's record beside NVD's agreeing rows: the gate reads NVD's rows, every one for Android, and the device's agent states
	// Windows; on an exploited list they prove nothing
	third := Affected{CPE: app + "android:*:*", Range: VersionRange{EndExcl: "7.0.4"}, AffectedOnly: true}
	nvd := Affected{CPE: app + "android:*:*", Range: VersionRange{EndExcl: "7.0.4"}}
	both := Vuln{CVE: "CVE-2099-0503", NVDAnswered: true, Published: uncNew, Affected: []Affected{nvd, third}}
	out, d = gateOf(t, onWindows, both)
	if d.State != GateNotAffected || d.By.Kind != ProofOtherPlatform || d.By.Src.Format != FormatNVDCPE || d.By.Producer != prodRanges {
		t.Errorf("a third party's system with NVD's rows: matcher %v, gate %s (%s) by %+v, want NVD's rows' platform", out, d.State, d.Cause, d.By)
	}
	both.Vendor, both.Product, both.Source = "Acme", "Widget Server", "cisa-kev"
	if out, d = gateOf(t, onWindows, both); d.State == GateNotAffected {
		t.Errorf("the same, exploited: matcher %v, gate closes by %+v", out, d.By)
	}
}

// The device's own system now reaches the gate (Installation.Platform) for the vendor's system statements. An affected statement read
// from the rows still speaks for every platform: knowing the device runs Windows never lifts a row that covers its version.
func TestGate_AnAffectedRowStillCoversEveryPlatform(t *testing.T) {
	t.Parallel()
	a := Asset{ID: "pc", Name: "pc-01", OS: "Microsoft Windows 11 Pro", AgentOS: "Microsoft Windows 11 Pro",
		Software: []Software{{ID: "s-1", Display: "Acme Widget Server", Vendor: "Acme", Product: "Widget Server", Version: "4.0.1", Source: "agent"}}}
	s := a.Software[0]
	in := swInfoOn(s, a)
	in.shadow = true
	v := Vuln{CVE: "CVE-2099-0504", NVDAnswered: true, Published: uncNew, Affected: []Affected{{CPE: widgetCPE, Range: VersionRange{StartIncl: "4.0.0", EndExcl: "4.0.3"}}}}
	g := rangeProofs(in, v, keyIDs(v))
	inst := installationOf(a, s, in, []*gateShadow{g})
	if inst.Platform.OS != "windows" {
		t.Fatalf("installation platform %+v, want the agent's Windows", inst.Platform)
	}
	for _, p := range g.proofs {
		if p.Says == SaysAffected && !p.Scope.Platform.Any {
			t.Errorf("affected statement limited to %+v", p.Scope.Platform)
		}
	}
	if d := Gate(v.CVE, inst, g.proofs, g.blockers, false); d.State != GateAffected {
		t.Errorf("gate %s (%s), want affected on Windows", d.State, d.Cause)
	}
}

// A fix that is a patch of a minor's first release, written with a fourth number or a suffix (6.3.0.2, 16.4.0-2), is a fix on that
// minor's maintenance branch, as 11.2.9 is: a later minor of the line may have shipped before it, exploited or not.
func TestSameLineFix_APatchOfAMinorsFirstReleaseProvesNoLaterMinor(t *testing.T) {
	t.Parallel()
	lines := func(names ...string) []ProductReleases {
		pr := ProductReleases{Product: widgetRef}
		for _, n := range names {
			pr.Lines = append(pr.Lines, ReleaseLine{Line: n, Released: day("2026-01-06")})
		}
		return []ProductReleases{pr}
	}
	for _, tc := range []struct {
		name, version string
		rel           []ProductReleases
		rows          []VersionRange
	}{
		{"a fourth number", "6.4.0", lines("2.5", "6", "7"), []VersionRange{{StartIncl: "2.0.0", EndExcl: "2.5.33"}, {EndExcl: "6.3.0.2"},
			{StartIncl: "7.0.0", EndExcl: "7.0.1"}}},
		{"a suffix", "16.5.1", lines("15", "16", "17"), []VersionRange{{EndExcl: "16.4.0-2"}, {StartIncl: "17.0.0", EndExcl: "17.1.0"}}},
	} {
		for _, exploited := range []bool{false, true} {
			v := Vuln{CVE: "CVE-2099-0505", NVDAnswered: true, Published: uncNew, Releases: tc.rel}
			for _, r := range tc.rows {
				v.Affected = append(v.Affected, Affected{CPE: widgetCPE, Range: r})
			}
			if exploited {
				v.Vendor, v.Product = "Acme", "Widget Server"
			}
			if out, d := gateOf(t, widgetAsset(tc.version), v); d.State == GateNotAffected {
				t.Errorf("%s (exploited %v): matcher %v, gate closes by %+v", tc.name, exploited, out, d.By)
			}
		}
	}
}
