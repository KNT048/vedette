package findings

import (
	"strings"
	"testing"
)

// A maker's advisory names its product as the maker does ("hp|integrated lights-out 4"), not as a catalogue entry: the source is
// by name (LineCover.ByName), lists ranges and is raise-only. Its statement is read for a software line whose maker is the
// statement's and whose name shares a name key with it (productid.NameKeys: the trailing "firmware" dropped), and only ever opens a
// finding. The case is HPE's bulletin HPESBHF04366: iLO 4 below 2.81 bundles an OpenSSL affected by CVE-2022-0778, which no NVD or
// CVE record row ties to any HPE product.

const iloCVE = "CVE-2022-0778"

// iloRow is the software line an nmap scan of an iLO 4 gives: NVD's name of the firmware, its CPE, the version.
func iloRow(ver string) (Asset, Software) {
	a := Asset{ID: "ilo", Name: "ilo.example"}
	s := Software{ID: "ilo-fw", Display: "HPE iLO 4 firmware", Vendor: "hp", Product: "integrated lights-out 4 firmware", Version: ver, Source: "scan",
		CPE: "cpe:2.3:o:hp:integrated_lights-out_4_firmware:" + ver + ":*:*:*:*:*:*:*"}
	return a, s
}

func advisoryCover(product string) LineCover {
	return LineCover{Source: "vendor-advisories", Product: product, Ref: "https://support.hpe.com/hpesc/public/docDisplay?docId=hpesbhf04366en_us",
		StatedAt: lineCVEDay, Absent: "unknown", Listed: ListedRanges, RaiseOnly: true, ByName: true, Name: "The device's maker (in its security advisories, as the Vedette project reads them)"}
}

// advisoryVuln is the CVE, as an exploited list's entry (an off-list CVE is matched only on a trusted reading, which a scan line without
// the stated mark is not; ilo_stated_test.go has the off-list case), with NVD's rows (OpenSSL only) and the advisory's ranges of the
// products given ([product, fixed]).
func advisoryVuln(ranges ...[2]string) Vuln {
	v := Vuln{CVE: iloCVE, Vendor: "OpenSSL", Product: "OpenSSL", Published: lineCVEDay, NVDAnswered: true, // as an exploited list's entry
		Affected: []Affected{{CPE: "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*", Range: VersionRange{StartIncl: "1.0.2", EndExcl: "1.0.2zd"}}}}
	seen := map[string]bool{}
	for _, r := range ranges {
		if !seen[r[0]] {
			seen[r[0]] = true
			v.LineCovers = append(v.LineCovers, advisoryCover(r[0]))
		}
		v.Lines = append(v.Lines, LineRow{Source: "vendor-advisories", Product: r[0], Line: "0", Status: "affected", Fixed: r[1], Explicit: true})
	}
	return v
}

// iLO 4 2.77 below the bulletin's 2.81 is affected by the advisory alone; the finding names the source, the range and the fix.
func TestLineJudge_ByNameAdvisoryRaises(t *testing.T) {
	t.Parallel()
	a, s := iloRow("2.77")
	v := advisoryVuln([2]string{"hp|integrated lights-out 4", "2.81"})
	lr := lineJudge(a, s, swInfoOn(s, a), v)
	if lr.verdict != lineAffected || lr.row.Fixed != "2.81" {
		t.Fatalf("verdict %d fix %q, want affected below 2.81", lr.verdict, lr.row.Fixed)
	}
	with, without := outcomeOf(a, s, v)
	if with != outMatch || without == outMatch {
		t.Errorf("outcome %v (without the source %v), want a match from the source alone", with, without)
	}
	said := lineAffectedSaid(a, s, v, lr)
	for _, want := range []string{"before 2.81", iloCVE, "hpesbhf04366en_us", "installs 2.81"} {
		if !strings.Contains(said, want) {
			t.Errorf("evidence %q lacks %q", said, want)
		}
	}
}

// At or past the fix, the source decides nothing: the record's rows decide as without it. Another maker's product of the same name,
// another product of the maker and a range of another product never reach the line.
func TestLineJudge_ByNameAdvisoryNeverClosesNorReachesOthers(t *testing.T) {
	t.Parallel()
	for _, ver := range []string{"2.81", "2.82"} {
		a, s := iloRow(ver)
		v := advisoryVuln([2]string{"hp|integrated lights-out 4", "2.81"})
		if lr := lineJudge(a, s, swInfoOn(s, a), v); lr.verdict == lineAffected || lr.decides() {
			t.Errorf("%s: verdict %d decides %v, want nothing decided", ver, lr.verdict, lr.decides())
		}
		if with, without := outcomeOf(a, s, v); with != without {
			t.Errorf("%s: outcome %v, want %v (as without the source)", ver, with, without)
		}
	}
	a, s := iloRow("2.77")
	for _, product := range []string{"dell|integrated lights-out 4", "hp|integrated lights-out 5", "hp|proliant dl380 gen10 server"} {
		v := advisoryVuln([2]string{product, "2.81"})
		if lr := lineJudge(a, s, swInfoOn(s, a), v); lr.verdict != lineNone {
			t.Errorf("%s: verdict %d, want none", product, lr.verdict)
		}
	}
}

// Two statements of the source that both name the line (two spellings of one product) are read together: a version inside either
// range is affected.
func TestLineJudge_ByNameAdvisoryReadsEveryNamingStatement(t *testing.T) {
	t.Parallel()
	a, s := iloRow("2.79")
	v := advisoryVuln([2]string{"hp|integrated lights-out 4", "2.78"}, [2]string{"hpe|integrated lights-out 4 firmware", "2.81"})
	if lr := lineJudge(a, s, swInfoOn(s, a), v); lr.verdict != lineAffected || lr.row.Fixed != "2.81" {
		t.Errorf("verdict %d fix %q, want affected below 2.81 by the second spelling", lr.verdict, lr.row.Fixed)
	}
}

// The candidate index reaches a row whose vendor spells the maker otherwise than the statement's brand ("Palo Alto Networks" for
// "paloalto"), and no row of another maker.
func TestWithNamedCandidates(t *testing.T) {
	t.Parallel()
	v := Vuln{CVE: "CVE-2026-0001", LineCovers: []LineCover{{Source: "vendor-advisories", Product: "paloalto|pan-os", ByName: true, RaiseOnly: true, Listed: ListedRanges}}}
	sws := []Software{
		{Vendor: "Palo Alto Networks", Product: "PAN-OS", Version: "11.1.2"},
		{Vendor: "", Product: "pan-os", CPE: "cpe:2.3:o:paloaltonetworks:pan-os:11.1.2:*:*:*:*:*:*:*", Version: "11.1.2"},
		{Vendor: "Fortinet", Product: "FortiOS", Version: "7.4.1"},
	}
	out := withNamedCandidates(sws, []Vuln{v}, make([]map[int]bool, len(sws)))
	if !out[0][0] || !out[1][0] || out[2][0] {
		t.Errorf("candidates %v", out)
	}
}
