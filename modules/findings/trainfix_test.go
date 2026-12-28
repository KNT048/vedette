package findings

import (
	"testing"
)

// A CVE record row read beside NVD's rows (AffectedOnly) that spans release trains does not call affected a version that NVD states
// fixed on the version's own train. The rows are the ones the catalogue reads for these CVEs (NVD's, then the record's beside them).

func trainRows(rows ...Affected) []Affected { return rows }

func branchRow(cpe, start, end string) Affected {
	return Affected{CPE: cpe, Range: VersionRange{StartIncl: start, EndExcl: end}}
}

func acrossRow(cpe, start, end string) Affected {
	return Affected{CPE: cpe, Range: VersionRange{StartIncl: start, EndExcl: end}, AffectedOnly: true}
}

// CVE-2026-87902: the record gives one range for every branch ("before 7.1.2"), NVD one range per branch.
func wordpressRows() []Affected {
	const wp = "cpe:2.3:a:wordpress:wordpress:*:*:*:*:*:*:*:*"
	rows := trainRows(branchRow(wp, "", "4.7.37"), acrossRow("cpe:2.3:*:wordpress:wordpress:*:*:*:*:*:*:*:*", "", "7.1.2"))
	for _, b := range [][2]string{{"4.8", "4.8.32"}, {"4.9", "4.9.33"}, {"5.0", "5.0.29"}, {"5.1", "5.1.26"}, {"5.2", "5.2.28"},
		{"5.3", "5.3.25"}, {"5.4", "5.4.23"}, {"5.5", "5.5.22"}, {"5.6", "5.6.21"}, {"5.7", "5.7.19"}, {"5.8", "5.8.17"},
		{"5.9", "5.9.18"}, {"6.0", "6.0.16"}, {"6.1", "6.1.14"}, {"6.2", "6.2.13"}, {"6.3", "6.3.12"}, {"6.4", "6.4.12"},
		{"6.5", "6.5.12"}, {"6.6", "6.6.9"}, {"6.7", "6.7.9"}, {"6.8", "6.8.10"}, {"6.9", "6.9.9"}, {"7.0", "7.0.6"}, {"7.1", "7.1.2"}} {
		rows = append(rows, branchRow(wp, b[0], b[1]))
	}
	return rows
}

// CVE-2026-25243: NVD per branch; the record's row is lost (the reader dropped another statement of it) and says "before 8.6.3".
func redisRows() []Affected {
	const rd = "cpe:2.3:a:redis:redis:*:*:*:*:*:*:*:*"
	lost := acrossRow("cpe:2.3:*:redis:redis:*:*:*:*:*:*:*:*", "", "8.6.3")
	lost.Lost = true
	return trainRows(branchRow(rd, "", "6.2.22"), branchRow(rd, "7.2.0", "7.2.14"), branchRow(rd, "7.4.0", "7.4.9"), branchRow(rd, "8.0.0", "8.2.6"),
		branchRow(rd, "8.4.0", "8.4.3"), branchRow(rd, "8.6.0", "8.6.3"), Affected{CPE: "cpe:2.3:o:redhat:enterprise_linux:9.0:*:*:*:*:*:*:*"}, lost)
}

// CVE-2026-65400: the vendor's record lists each line's fix from no start, the last as "before 27".
func macosRows() []Affected {
	const mac, rec = "cpe:2.3:o:apple:macos:*:*:*:*:*:*:*:*", "cpe:2.3:*:apple:macos:*:*:*:*:*:*:*:*"
	return trainRows(branchRow(mac, "14.0", "14.8.9"), branchRow(mac, "15.0", "15.7.9"), branchRow(mac, "26.0", "26.6.1"),
		acrossRow(rec, "", "14.8.9"), acrossRow(rec, "", "15.7.9"), acrossRow(rec, "", "26.6.1"), acrossRow(rec, "", "26.7"), acrossRow(rec, "", "27"))
}

// CVE-2024-9680: NVD pins the extended-support builds (sw_edition esr); the record's "Firefox" row names no edition.
func firefoxRows() []Affected {
	return trainRows(branchRow("cpe:2.3:a:mozilla:firefox:*:*:*:*:esr:*:*:*", "", "115.16.1"),
		branchRow("cpe:2.3:a:mozilla:firefox:*:*:*:*:-:*:*:*", "", "131.0.2"),
		branchRow("cpe:2.3:a:mozilla:firefox:*:*:*:*:esr:*:*:*", "128.1.0", "128.3.1"),
		acrossRow("cpe:2.3:*:mozilla:firefox:*:*:*:*:*:*:*:*", "", "131.0.2"))
}

// CVE-2023-22518: the record's rows have a start and no end ("1.0.0 or later").
func confluenceRows() []Affected {
	const cs = "cpe:2.3:a:atlassian:confluence_server:*:*:*:*:*:*:*:*"
	open := Affected{CPE: "cpe:2.3:*:atlassian:confluenceserver:*:*:*:*:*:*:*:*", Range: VersionRange{StartIncl: "1.0.0"}, AffectedOnly: true}
	return trainRows(branchRow(cs, "1.0", "7.19.16"), branchRow(cs, "7.20.0", "8.3.4"), branchRow(cs, "8.4.0", "8.4.4"), branchRow(cs, "8.5.0", "8.5.3"),
		Affected{CPE: "cpe:2.3:a:atlassian:confluence_server:8.6.0:*:*:*:*:*:*:*"}, open)
}

// CVE-2025-59689: one record row starts on the 5.3 branch and ends on the 5.4 one.
func libraesvaRows() []Affected {
	const esg, rec = "cpe:2.3:a:libraesva:email_security_gateway:*:*:*:*:*:*:*:*", "cpe:2.3:*:libraesva:emailsecuritygateway:*:*:*:*:*:*:*:*"
	return trainRows(branchRow(esg, "5.2.0", "5.2.31"), branchRow(esg, "5.3.0", "5.3.16"), branchRow(esg, "5.4.0", "5.4.8"), branchRow(esg, "5.5.0", "5.5.7"),
		acrossRow(rec, "5.2", "5.2.31"), acrossRow(rec, "5.3", "5.4.8"), acrossRow(rec, "5.5", "5.5.7"))
}

func TestDecide_ARecordRowAcrossTrainsYieldsToAFixOnTheVersionsTrain(t *testing.T) {
	t.Parallel()
	sw := func(vendor, product, ver, cpe string) Software {
		return Software{ID: "s-" + product, Display: product, Vendor: vendor, Product: product, Version: ver, CPE: cpe, Source: "scan"}
	}
	for _, tc := range []struct {
		name string
		s    Software
		cve  string
		rows []Affected
		want Tri
	}{
		{"past its branch's fix", sw("wordpress", "wordpress", "5.5.25", "cpe:2.3:a:wordpress:wordpress:5.5.25:*:*:*:*:*:*:*"), "CVE-2026-87902", wordpressRows(), No},
		{"at its branch's fix", sw("wordpress", "wordpress", "5.5.22", "cpe:2.3:a:wordpress:wordpress:5.5.22:*:*:*:*:*:*:*"), "CVE-2026-87902", wordpressRows(), No},
		{"below its branch's fix", sw("wordpress", "wordpress", "5.5.21", "cpe:2.3:a:wordpress:wordpress:5.5.21:*:*:*:*:*:*:*"), "CVE-2026-87902", wordpressRows(), Yes},
		{"the newest branch below the fix", sw("wordpress", "wordpress", "7.1.1", "cpe:2.3:a:wordpress:wordpress:7.1.1:*:*:*:*:*:*:*"), "CVE-2026-87902", wordpressRows(), Yes},
		{"a lost row past its branch's fix", sw("redis", "redis", "7.2.14", "cpe:2.3:a:redis:redis:7.2.14:*:*:*:*:*:*:*"), "CVE-2026-25243", redisRows(), No},
		{"a lost row below its branch's fix", sw("redis", "redis", "7.2.13", "cpe:2.3:a:redis:redis:7.2.13:*:*:*:*:*:*:*"), "CVE-2026-25243", redisRows(), Yes},
		{"a branch NVD lists no fix for", sw("redis", "redis", "7.0.15", "cpe:2.3:a:redis:redis:7.0.15:*:*:*:*:*:*:*"), "CVE-2026-25243", redisRows(), Yes},
		{"a one-number end on another line", sw("apple", "macos", "14.8.9", "cpe:2.3:o:apple:macos:14.8.9:*:*:*:*:*:*:*"), "CVE-2026-65400", macosRows(), No},
		{"a one-number end, below the fix", sw("apple", "macos", "14.8.8", "cpe:2.3:o:apple:macos:14.8.8:*:*:*:*:*:*:*"), "CVE-2026-65400", macosRows(), Yes},
		{"an edition NVD pins, past its fix", sw("mozilla", "firefox", "115.16.1", "cpe:2.3:a:mozilla:firefox:115.16.1:*:*:*:esr:*:*:*"), "CVE-2024-9680", firefoxRows(), No},
		{"an edition NVD pins, a later minor of its major", sw("mozilla", "firefox", "115.17.0", "cpe:2.3:a:mozilla:firefox:115.17.0:*:*:*:esr:*:*:*"), "CVE-2024-9680", firefoxRows(), No},
		{"an edition NVD pins, below its fix", sw("mozilla", "firefox", "115.16.0", "cpe:2.3:a:mozilla:firefox:115.16.0:*:*:*:esr:*:*:*"), "CVE-2024-9680", firefoxRows(), Yes},
		{"a record row with no end", sw("atlassian", "confluence_server", "8.5.3", "cpe:2.3:a:atlassian:confluence_server:8.5.3:*:*:*:*:*:*:*"), "CVE-2023-22518", confluenceRows(), No},
		{"a record row with no end, below the fix", sw("atlassian", "confluence_server", "8.5.2", "cpe:2.3:a:atlassian:confluence_server:8.5.2:*:*:*:*:*:*:*"), "CVE-2023-22518", confluenceRows(), Yes},
		{"a record row from its branch to a later one", sw("libraesva", "email_security_gateway", "5.3.16", "cpe:2.3:a:libraesva:email_security_gateway:5.3.16:*:*:*:*:*:*:*"), "CVE-2025-59689", libraesvaRows(), No},
		{"a record row from its branch to a later one, the later branch", sw("libraesva", "email_security_gateway", "5.4.7", "cpe:2.3:a:libraesva:email_security_gateway:5.4.7:*:*:*:*:*:*:*"), "CVE-2025-59689", libraesvaRows(), Yes},
	} {
		v := Vuln{CVE: tc.cve, Vendor: tc.s.Vendor, Product: tc.s.Product, NVDAnswered: true, Affected: tc.rows}
		got, _, _, _ := decide(newSWInfo(tc.s, ""), v, keyIDs(v))
		if got != tc.want {
			t.Errorf("%s (%s %s): %v, want %v", tc.name, tc.cve, tc.s.Version, got, tc.want)
		}
	}
}

// The guards: the record's word on the version's own branch, a single NVD range, and a record row of one release still say affected.
func TestDecide_ARecordRowStillSpeaksForItsOwnBranch(t *testing.T) {
	t.Parallel()
	const p, rec = "cpe:2.3:a:example:portal:*:*:*:*:*:*:*:*", "cpe:2.3:*:example:portal:*:*:*:*:*:*:*:*"
	perBranch := []Affected{branchRow(p, "5.4", "5.4.23"), branchRow(p, "5.5", "5.5.22"), branchRow(p, "5.6", "5.6.21")}
	for _, tc := range []struct {
		name, ver string
		rows      []Affected
		want      Tri
	}{
		{"the record's end on the version's branch, above NVD's fix", "5.5.25", append(perBranch[:3:3], acrossRow(rec, "", "5.5.30")), Yes},
		{"the record's range inside the version's branch", "5.5.25", append(perBranch[:3:3], acrossRow(rec, "5.5.0", "5.5.30")), Yes},
		{"the record names that very release", "5.5.22", append(perBranch[:3:3], Affected{CPE: "cpe:2.3:*:example:portal:5.5.22:*:*:*:*:*:*:*", AffectedOnly: true}), Yes},
		{"one NVD range from no start, the record's end on a later branch", "7.1.5", []Affected{branchRow(p, "", "7.1.2"), acrossRow(rec, "", "7.2.0")}, Yes},
		{"one NVD range across lines, the record's row with no end", "8.18.6", []Affected{branchRow(p, "7.0", "8.18.6"), {CPE: rec, Range: VersionRange{StartIncl: "0"}, AffectedOnly: true}}, Yes},
		{"one NVD range of the version's major line, the record's row with no end", "8.18.6", []Affected{branchRow(p, "8.0", "8.18.6"), {CPE: rec, Range: VersionRange{StartIncl: "0"}, AffectedOnly: true}}, No},
		{"the record's end is the first release of the next line", "7.1.5", []Affected{branchRow(p, "", "7.1.2"), branchRow(p, "8.0.0", "8.0.3"), acrossRow(rec, "", "7.2.0")}, Yes},
		{"the record's end is the first release of a line past another NVD line", "7.1.5", []Affected{branchRow(p, "7.1.0", "7.1.2"), branchRow(p, "7.2.0", "7.2.4"), acrossRow(rec, "", "7.3.0")}, No},
		{"the record says the flaw came back on the version's line", "5.5.25", append(perBranch[:3:3], acrossRow(rec, "", "7.1.2"), acrossRow(rec, "5.5.24", "")), Yes},
		{"a later minor of a major line", "14.8.1", []Affected{branchRow(p, "13.0", "13.7.2"), branchRow(p, "14.0", "14.7.2"), branchRow(p, "15.0", "15.2"), acrossRow(rec, "", "15.2")}, No},
		{"a line of three numbers NVD does not list", "1.0.2.11", []Affected{branchRow(p, "1.0.1", "1.0.1.21"), branchRow(p, "1.1.0", "1.1.0.5"), acrossRow(rec, "", "1.1.0.5")}, Yes},
		{"a fix on the version's line, a three-number line", "1.0.1.21", []Affected{branchRow(p, "1.0.1", "1.0.1.21"), branchRow(p, "1.1.0", "1.1.0.5"), acrossRow(rec, "", "1.1.0.5")}, No},
		{"a release at the fix listed affected: the fix did not hold", "10.15.8", []Affected{branchRow(p, "10.15", "10.15.7"), {CPE: "cpe:2.3:a:example:portal:10.15.7:security_update_2020-001:*:*:*:*:*:*"}, branchRow(p, "11.0.1", "11.2"), acrossRow(rec, "", "11.2")}, Yes},
		{"NVD's range ends where the version's line starts", "6.0.3", []Affected{branchRow(p, "", "6.0.0"), branchRow(p, "6.1.0", "6.1.4"), branchRow(p, "6.2.0", "6.2.3"), acrossRow(rec, "", "6.2.3")}, Yes},
		{"NVD's range from an older line ends where the version's starts", "6.0.3", []Affected{branchRow(p, "5.0.0", "6.0.0"), branchRow(p, "6.1.0", "6.1.4"), branchRow(p, "6.2.0", "6.2.3"), acrossRow(rec, "", "6.2.3")}, Yes},
		{"NVD's line is affected again above the version", "5.6.3", []Affected{branchRow(p, "5.5.0", "5.6.0"), branchRow(p, "5.7.0", "5.7.9"), acrossRow(rec, "", "7.1.2")}, Yes},
		{"a range of the version's major starts past the fix", "5.6.3", []Affected{branchRow(p, "5.0.0", "5.4.23"), branchRow(p, "5.5.0", "5.5.22"), branchRow(p, "6.0.0", "6.0.5"), acrossRow(rec, "", "7.1.2")}, Yes},
		{"a row of the line NVD cannot judge for this build", "5.5.25", append(perBranch[:3:3], acrossRow(rec, "", "7.1.2"), branchRow("cpe:2.3:a:example:portal:*:*:*:*:pro:*:*:*", "5.5.0", "5.5.30")), Unknown},
		{"one NVD range that starts on the version's branch", "5.5.25", []Affected{branchRow(p, "5.5", "5.5.22"), acrossRow(rec, "", "7.1.2")}, No},
	} {
		s := shapeRow("Portal", tc.ver, true)
		s.CPE = "cpe:2.3:a:example:portal:" + tc.ver + ":*:*:*:*:*:*:*"
		v := uncVuln("CVE-2026-90011", "Example", "Portal", uncNew, tc.rows...)
		if got, _ := shapeDecide(t, s, v); got != tc.want {
			t.Errorf("%s (%s): %v, want %v", tc.name, tc.ver, got, tc.want)
		}
	}
}

// A device that has the finding the record's row opened gets it closed by NVD's fix of its branch, with the sentence every other
// version outside NVD's ranges gets.
func TestMatch_AFindingTheRecordAloneOpenedClosesOnTheBranchFix(t *testing.T) {
	t.Parallel()
	s := Software{ID: "s-wp", Display: "WordPress", Vendor: "wordpress", Product: "wordpress", Version: "5.5.25",
		CPE: "cpe:2.3:a:wordpress:wordpress:5.5.25:*:*:*:*:*:*:*", Source: "scan"}
	v := Vuln{CVE: "CVE-2026-87902", Vendor: "WordPress", Product: "WordPress", NVDAnswered: true, Published: uncNew, Affected: wordpressRows()}
	res := MatchAsset(Asset{ID: "web", Name: "web-01", Software: []Software{s}}, []Vuln{v}, map[string]bool{v.CVE: true}, uncNow)
	if len(res.New) != 0 || len(res.NotAffected) != 1 {
		t.Fatalf("new %d, not affected %d, want 0 and 1", len(res.New), len(res.NotAffected))
	}
	if got, want := res.NotAffected[0].Evidence.Summary, "Not affected: version 5.5.25 of WordPress is outside every version range NVD lists for CVE-2026-87902; the CVE record's range before 7.1.2 spans release lines, and the range of this version's line ends at 5.5.22. Vedette closed this by itself and reopens it if a later match says the device is affected."; got != want {
		t.Errorf("note:\n got %s\nwant %s", got, want)
	}
}

// A fix NVD states only for another system's build is no fix of this one: the record's row still holds.
func TestDecide_AFixOfAnotherSystemsBuildLeavesTheRecordRow(t *testing.T) {
	t.Parallel()
	const p, rec = "cpe:2.3:a:example:portal:*:*:*:*:*:android:*:*", "cpe:2.3:*:example:portal:*:*:*:*:*:*:*:*"
	rows := []Affected{branchRow(p, "5.5.0", "5.5.22"), branchRow(p, "6.0.0", "6.0.5"), acrossRow(rec, "", "7.1.2")}
	s := shapeRow("Portal", "5.5.25", true)
	a := Asset{ID: "srv", Name: "srv-01", OS: "Ubuntu 24.04", AgentOS: "Ubuntu 24.04", Software: []Software{s}}
	v := uncVuln("CVE-2026-90012", "Example", "Portal", uncNew, rows...)
	if got, _, _, _ := decide(rowInfo(s, a), v, keyIDs(v)); got != Yes {
		t.Fatalf("%v, want yes", got)
	}
}

// The closing gate reads the rows as decide does: the record's row set aside states nothing affected, NVD's fix of the line closes.
func TestGate_ARecordRowAcrossLinesSetAsideLetsTheLinesFixClose(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		ver, want string
	}{{"5.5.25", "not_affected"}, {"5.5.22", "not_affected"}} {
		s := Software{ID: "s-wp", Display: "WordPress", Vendor: "wordpress", Product: "wordpress", Version: tc.ver,
			CPE: "cpe:2.3:a:wordpress:wordpress:" + tc.ver + ":*:*:*:*:*:*:*", Source: "scan"}
		a := Asset{ID: "web", Name: "web-01", Software: []Software{s}}
		v := Vuln{CVE: "CVE-2026-87902", Vendor: "WordPress", Product: "WordPress", NVDAnswered: true, Published: uncNew, Affected: wordpressRows()}
		gs := gateStepsOf(a, v, nil, s.ID, uncNow)
		if would, cause, _ := gateWould(a, s, rowInfo(s, a), v, gs); would != tc.want {
			t.Errorf("%s: gate %s (%s), want %s", tc.ver, would, cause, tc.want)
		}
	}
}

// A record row with no version at all ("every version", no range) is no version evidence: decide never reads it as affected, and the
// gate still reads it as the record states it, whatever NVD's lines say.
func TestGate_ARecordRowWithNoVersionIsNotSetAside(t *testing.T) {
	t.Parallel()
	rows := append(wordpressRows()[:0:0], wordpressRows()...)
	rows[1] = Affected{CPE: "cpe:2.3:*:wordpress:wordpress:*:*:*:*:*:*:*:*", AffectedOnly: true}
	s := Software{ID: "s-wp", Display: "WordPress", Vendor: "wordpress", Product: "wordpress", Version: "5.5.25",
		CPE: "cpe:2.3:a:wordpress:wordpress:5.5.25:*:*:*:*:*:*:*", Source: "scan"}
	a := Asset{ID: "web", Name: "web-01", Software: []Software{s}}
	v := Vuln{CVE: "CVE-2026-87902", Vendor: "WordPress", Product: "WordPress", NVDAnswered: true, Published: uncNew, Affected: rows}
	if lineFixed, ok := newAsideReader(rowInfo(s, a), &v, keyIDs(v), siblingsOf(&v)).aside(rows[1]); ok {
		t.Fatalf("set aside on %s", lineFixed)
	}
	if would, _, _ := gateWould(a, s, rowInfo(s, a), v, gateStepsOf(a, v, nil, s.ID, uncNow)); would == "not_affected" {
		t.Fatalf("gate %s, want the record's row to hold", would)
	}
}

// The rows the reviewers' probes found unguarded: the vendor's own complete list, a plain release's fix on an extended-support build, a
// lost row with an open finding, and a set-aside row that must not widen the gate's reading of NVD's fixes.
func TestAside_TheRowsThatStand(t *testing.T) {
	t.Parallel()
	ffSoft := func(ver string) (Software, Asset) {
		s := Software{ID: "s-ff", Display: "Mozilla Firefox ESR", Vendor: "mozilla", Product: "firefox", Version: ver,
			CPE: "cpe:2.3:a:mozilla:firefox:" + ver + ":*:*:*:esr:*:*:*", Source: "agent"}
		return s, Asset{ID: "pc", Name: "pc-01", OS: "Windows 11", AgentOS: "Windows 11", Software: []Software{s}}
	}

	// the vendor's own complete list (its CNA, defaultStatus unaffected) is its whole word: never set aside
	rows := wordpressRows()
	rows[1].VendorCNA, rows[1].DefaultUnaffected = true, true
	s := Software{ID: "s-wp", Display: "WordPress", Vendor: "wordpress", Product: "wordpress", Version: "5.5.25",
		CPE: "cpe:2.3:a:wordpress:wordpress:5.5.25:*:*:*:*:*:*:*", Source: "scan"}
	v := Vuln{CVE: "CVE-2026-87902", Vendor: "WordPress", Product: "WordPress", NVDAnswered: true, Affected: rows}
	if got, _, _, _ := decide(newSWInfo(s, ""), v, keyIDs(v)); got != Yes {
		t.Errorf("the vendor's whole list: %v, want yes", got)
	}

	// a fix NVD states for the plain release is no fix of an extended-support build on the same numbers
	plain := []Affected{branchRow("cpe:2.3:a:mozilla:firefox:*:*:*:*:esr:*:*:*", "", "115.16.1"),
		branchRow("cpe:2.3:a:mozilla:firefox:*:*:*:*:-:*:*:*", "128.0", "128.3.1"),
		acrossRow("cpe:2.3:*:mozilla:firefox:*:*:*:*:*:*:*:*", "", "131.0.2")}
	fs, fa := ffSoft("128.4.0")
	fv := Vuln{CVE: "CVE-2024-9680", Vendor: "Mozilla", Product: "Firefox", NVDAnswered: true, Affected: plain}
	if _, ok := newAsideReader(rowInfo(fs, fa), &fv, keyIDs(fv), siblingsOf(&fv)).aside(plain[2]); ok {
		t.Errorf("a plain release's fix set the record row aside on an extended-support build")
	}

	// a lost row takes nothing from NVD's own rows of the product: a release at its line's fix closes the finding, and one before it keeps it
	ls := Software{ID: "s-rd", Display: "Redis", Vendor: "redis", Product: "redis", Version: "7.2.14", CPE: "cpe:2.3:a:redis:redis:7.2.14:*:*:*:*:*:*:*", Source: "scan"}
	la := Asset{ID: "db", Name: "db-01", Software: []Software{ls}}
	lv := Vuln{CVE: "CVE-2026-25243", Vendor: "Redis", Product: "Redis", NVDAnswered: true, Published: uncNew, Affected: redisRows()}
	res := MatchAsset(la, []Vuln{lv}, map[string]bool{lv.CVE: true}, uncNow)
	if len(res.New) != 0 || len(res.NotAffected) != 1 {
		t.Errorf("a lost row beside NVD's: new %d, not affected %d, want 0 and 1", len(res.New), len(res.NotAffected))
	}
	if would, cause, _ := gateWould(la, ls, rowInfo(ls, la), lv, gateStepsOf(la, lv, nil, ls.ID, uncNow)); would != "not_affected" {
		t.Errorf("a lost row beside NVD's: the gate %s (%s)", would, cause)
	}
	ls.Version, ls.CPE = "7.2.13", "cpe:2.3:a:redis:redis:7.2.13:*:*:*:*:*:*:*"
	la.Software = []Software{ls}
	if res = MatchAsset(la, []Vuln{lv}, map[string]bool{lv.CVE: true}, uncNow); len(res.Existing) != 1 {
		t.Errorf("a lost row beside NVD's, inside NVD's range: %+v", res)
	}
	// alone, or beside NVD's rows of another product, nothing proves the line not affected
	ls.Version, ls.CPE = "9.0.1", "cpe:2.3:a:redis:redis:9.0.1:*:*:*:*:*:*:*"
	la.Software = []Software{ls}
	lv.Affected = redisRows()[6:]
	if res = MatchAsset(la, []Vuln{lv}, map[string]bool{lv.CVE: true}, uncNow); len(res.NotAffected) != 0 {
		t.Errorf("a lost row without NVD's word on the product: %+v", res.NotAffected)
	}

	// a set-aside row widens no fix: the gate reads the version as it does with NVD's rows alone
	for _, ver := range []string{"115.16.1", "115.17.0", "128.3.1", "128.4.0"} {
		es, ea := ffSoft(ver)
		with := Vuln{CVE: "CVE-2024-9680", Vendor: "Mozilla", Product: "Firefox", NVDAnswered: true, Published: uncNew, Affected: firefoxRows()}
		without := with
		without.Affected = firefoxRows()[:3]
		w1, c1, _ := gateWould(ea, es, rowInfo(es, ea), with, gateStepsOf(ea, with, nil, es.ID, uncNow))
		w2, c2, _ := gateWould(ea, es, rowInfo(es, ea), without, gateStepsOf(ea, without, nil, es.ID, uncNow))
		if w1 != w2 || c1 != c2 {
			t.Errorf("%s: gate %s (%s) with the record's row, %s (%s) without", ver, w1, c1, w2, c2)
		}
	}
}
