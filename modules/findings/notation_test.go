package findings

import (
	"slices"
	"strings"
	"testing"
	"time"
)

// notedLine is a maker's firmware line a person entered (a trusted reading), with its CPE.
func notedLine(vendor, product, cpeProduct, ver string) Asset {
	cpeVer := ver
	if strings.Contains(ver, " ") {
		cpeVer = "*" // a CPE has no space: the line states its version in Version alone
	}
	return Asset{ID: "a-1", Name: "router", Software: []Software{{ID: "s-n", Display: product + " " + ver, Vendor: vendor, Product: product,
		Version: ver, CPE: "cpe:2.3:o:" + vendor + ":" + cpeProduct + ":" + cpeVer + ":*:*:*:*:*:*:*", Source: "manual"}}}
}

func notedVuln(cve string, rows ...Affected) Vuln {
	vs := []Vuln{{CVE: cve, Published: time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC), Affected: rows}}
	ParseCPEs(vs)
	return vs[0]
}

// askedOf is every CVE the match asks about (a question, a pair it could not check) for the result.
func askedOf(res MatchResult) []string {
	var out []string
	for _, m := range res.NameOnly {
		out = append(out, m.CVE)
	}
	for _, u := range res.Unchecked {
		out = append(out, u.CVE)
	}
	for _, n := range res.NeedVersion {
		out = append(out, n.CVEs...)
	}
	return out
}

// D-Link writes its firmware's build after the version ("1.14B06"). The generic comparison read the B as a beta of 1.14, so a router on
// 1.14 read as past "up to 1.14b06" and was never asked. In D-Link's notation 1.14B05 is inside, 1.14b07 and 2.01 are outside, and 1.14,
// written without its build, is not ordered against a build of 1.14: unknown, never "not affected".
func TestMatch_DLinkBuildIsNotABeta(t *testing.T) {
	t.Parallel()
	v := notedVuln("CVE-2014-8361", Affected{CPE: "cpe:2.3:o:dlink:dir-605l_firmware:*:*:*:*:*:*:*:*", Range: VersionRange{EndIncl: "1.14b06"}})
	for _, c := range []struct {
		ver          string
		found, asked bool
	}{
		{"1.14B05", true, false},
		{"1.14b06", true, false},
		{"1.14b07", false, false},
		{"2.01", false, false},
		{"1.14", false, true},
	} {
		res := MatchAsset(notedLine("dlink", "DIR-605L firmware", "dir-605l_firmware", c.ver), []Vuln{v}, nil, t0)
		found := slices.Contains(newCVEs(res), v.CVE)
		asked := slices.Contains(askedOf(res), v.CVE)
		if found != c.found || asked != c.asked {
			t.Errorf("%s: finding %v, asked %v; want %v, %v", c.ver, found, asked, c.found, c.asked)
		}
	}
}

// Check Point counts its hotfix Takes inside each release: "R81.20 Take 43" is inside "R81.20 lessThan R81.20 Take 54", "R81.20 Take 60"
// and R82 are outside, R81.10 is before the range, whatever its Take number. The generic comparison read none of these.
func TestMatch_CheckPointTakeOrdersInsideItsRelease(t *testing.T) {
	t.Parallel()
	v := notedVuln("CVE-2024-24919", Affected{CPE: "cpe:2.3:o:checkpoint:quantum_security_gateway_firmware:*:*:*:*:*:*:*:*",
		Range: VersionRange{StartIncl: "R81.20", EndExcl: "R81.20 Take 54"}})
	for ver, found := range map[string]bool{"R81.20 Take 43": true, "R81.20 Take 60": false, "R82": false, "R81.10 Take 150": false} {
		res := MatchAsset(notedLine("checkpoint", "Quantum Security Gateway firmware", "quantum_security_gateway_firmware", ver), []Vuln{v}, nil, t0)
		if got := slices.Contains(newCVEs(res), v.CVE); got != found {
			t.Errorf("%s: finding %v, want %v", ver, got, found)
		}
	}
}

// The fixed release a finding names is read in the notation too: a gateway on R81.20 Take 20 is fixed by R81.20's Take 54, not by R81.10's
// Take 150, a larger number of another release. The generic comparison read none of these and named no fix.
func TestFixedIn_TheNotationOrdersTheFixChoice(t *testing.T) {
	t.Parallel()
	cpe := "cpe:2.3:o:checkpoint:quantum_security_gateway_firmware:*:*:*:*:*:*:*:*"
	v := notedVuln("CVE-2026-0430", Affected{CPE: cpe, Range: VersionRange{StartIncl: "R81.10", EndExcl: "R81.10 Take 150"}},
		Affected{CPE: cpe, Range: VersionRange{StartIncl: "R81.20", EndExcl: "R81.20 Take 54"}})
	a := notedLine("checkpoint", "Quantum Security Gateway firmware", "quantum_security_gateway_firmware", "R81.20 Take 20")
	if got := FixOf(a, a.Software[0], v); got.Kind != FixUpdate || got.Version != "R81.20 Take 54" {
		t.Errorf("fix %+v, want an update to R81.20 Take 54", got)
	}
}

// A D-Link finding opened on 1.14B05 (fixed in 1.14b06); the device then reports 1.14, its version without the build. The closing gate
// reads the row in D-Link's notation too: 1.14 is not ordered against 1.14b06, so nothing proves the router fixed and the finding is held,
// never closed. On 1.14b07 the row's end proves it fixed.
func TestGate_ANotationRowsProofUsesTheNotation(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		to     string
		closed bool
	}{{"1.14", false}, {"1.14b07", true}} {
		e := newEnv(t)
		e.feeds.vulns = []Vuln{notedVuln("CVE-2026-0431", Affected{CPE: "cpe:2.3:o:dlink:dir-605l_firmware:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: "1.14b06"}})}
		e.inv.match = map[string]Asset{"a-1": notedLine("dlink", "DIR-605L firmware", "dir-605l_firmware", "1.14B05")}
		if _, err := e.svc.Reconcile(t.Context()); err != nil {
			t.Fatal(err)
		}
		if n := e.count(`SELECT count(*) FROM fnd_finding WHERE asset_id = 'a-1' AND state = 'open'`); n != 1 {
			t.Fatalf("%s: %d findings open on 1.14B05, want 1", c.to, n)
		}
		e.advance(ReconcileEvery)
		e.inv.match = map[string]Asset{"a-1": notedLine("dlink", "DIR-605L firmware", "dir-605l_firmware", c.to)}
		if _, err := e.svc.Reconcile(t.Context()); err != nil {
			t.Fatal(err)
		}
		f := e.only(t)
		if closed := f.State != StateOpen; closed != c.closed {
			t.Errorf("on %s: state %s via %s (held %s), want closed %v", c.to, f.State, f.Via, f.Evidence.Held, c.closed)
		}
	}
}

// A fix row's proof ends where the next line starts. In SonicWall's and Tenda's notations the next line is written as bare numbers ("10.3",
// "15.04") the grammar does not read; that start was dropped, so the fix proved every later version not affected and a device moved to an
// unlisted line (10.3.0.1-1sv, 15.04.01.1_multi) closed its finding. The bare line is now the start of that line, before every build of it,
// so those hold, while a move to a later build of the fixed line still closes.
func TestGate_AFixInANotationEndsAtTheNextLine(t *testing.T) {
	t.Parallel()
	sonicwall := func(r VersionRange) Affected {
		return Affected{CPE: "cpe:2.3:o:sonicwall:sonicos:*:*:*:*:*:*:*:*", Range: r}
	}
	tenda := func(r VersionRange) Affected {
		return Affected{CPE: "cpe:2.3:o:tenda:ac15_firmware:*:*:*:*:*:*:*:*", Range: r}
	}
	swRows := []Affected{sonicwall(VersionRange{StartIncl: "10.2.0.0", EndExcl: "10.2.0.8-37sv"}),
		sonicwall(VersionRange{StartIncl: "10.2.1.0", EndExcl: "10.2.1.1-19sv"}), sonicwall(VersionRange{EndExcl: "9.0.0.11-31sv"})}
	tdRows := []Affected{tenda(VersionRange{EndExcl: "15.03.05.20_multi"}),
		tenda(VersionRange{StartIncl: "16.03.0.0_multi", EndExcl: "16.03.13.11_multi"})}
	for _, c := range []struct {
		vendor, product, cpeProduct string
		rows                        []Affected
		from, to                    string
		closed                      bool
	}{
		{"sonicwall", "SonicOS", "sonicos", swRows, "10.2.1.0-17sv", "10.3.0.1-1sv", false},
		{"sonicwall", "SonicOS", "sonicos", swRows, "9.0.0.10-28sv", "9.0.0.12-33sv", true},
		{"tenda", "AC15 firmware", "ac15_firmware", tdRows, "15.03.05.19_multi", "15.04.01.1_multi", false},
		{"tenda", "AC15 firmware", "ac15_firmware", tdRows, "15.03.05.19_multi", "15.03.05.21_multi", true},
	} {
		e := newEnv(t)
		e.feeds.vulns = []Vuln{notedVuln("CVE-2026-0432", c.rows...)}
		e.inv.match = map[string]Asset{"a-1": notedLine(c.vendor, c.product, c.cpeProduct, c.from)}
		if _, err := e.svc.Reconcile(t.Context()); err != nil {
			t.Fatal(err)
		}
		if n := e.count(`SELECT count(*) FROM fnd_finding WHERE asset_id = 'a-1' AND state = 'open'`); n != 1 {
			t.Fatalf("%s: %d findings open, want 1", c.from, n)
		}
		e.advance(ReconcileEvery)
		e.inv.match = map[string]Asset{"a-1": notedLine(c.vendor, c.product, c.cpeProduct, c.to)}
		if _, err := e.svc.Reconcile(t.Context()); err != nil {
			t.Fatal(err)
		}
		f := e.only(t)
		if closed := f.State != StateOpen; closed != c.closed {
			t.Errorf("%s to %s: state %s via %s (held %s), want closed %v", c.from, c.to, f.State, f.Via, f.Evidence.Held, c.closed)
		}
	}
}

// A bound written without its build: "up to and including 1.15" covers every build of 1.15, so 1.15B03 is a finding; "before 1.12" does not
// say whether 1.12B03 is before it, so it is asked, never dropped.
func TestMatch_AnIncludedEndWithoutItsBuildIsTheReleasesLastBuild(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		r            VersionRange
		ver          string
		found, asked bool
	}{
		{VersionRange{EndIncl: "1.15"}, "1.15B03", true, false},
		{VersionRange{EndIncl: "1.15"}, "1.16B01", false, false},
		{VersionRange{EndExcl: "1.12"}, "1.12B03", false, true},
		{VersionRange{StartIncl: "1.12", EndIncl: "1.15"}, "1.12B01", true, false},
	} {
		v := notedVuln("CVE-2026-0433", Affected{CPE: "cpe:2.3:o:dlink:dir-605l_firmware:*:*:*:*:*:*:*:*", Range: c.r})
		res := MatchAsset(notedLine("dlink", "DIR-605L firmware", "dir-605l_firmware", c.ver), []Vuln{v}, nil, t0)
		found := slices.Contains(newCVEs(res), v.CVE)
		asked := slices.Contains(askedOf(res), v.CVE)
		if found != c.found || asked != c.asked {
			t.Errorf("%s against %+v: finding %v, asked %v; want %v, %v", c.ver, c.r, found, asked, c.found, c.asked)
		}
	}
}

// A text the maker's notation does not read (a device's "1.14 B06" with a space, a bound "1.14.01" or "9.0.0") keeps the generic
// comparison's match: it used to turn a finding into a question.
func TestMatch_ATextOffTheNotationKeepsTheGenericMatch(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		vendor, product, cpeProduct, ver string
		r                                VersionRange
	}{
		{"dlink", "DIR-605L firmware", "dir-605l_firmware", "1.14 B06", VersionRange{EndIncl: "1.14b06"}},
		{"dlink", "DIR-605L firmware", "dir-605l_firmware", "1.14b06", VersionRange{EndExcl: "1.14.01"}},
		{"sonicwall", "SonicOS", "sonicos", "10.2.0.8-37sv", VersionRange{StartIncl: "9.0.0", EndIncl: "10.2.1.2-24sv"}},
	} {
		v := notedVuln("CVE-2026-0434", Affected{CPE: "cpe:2.3:o:" + c.vendor + ":" + c.cpeProduct + ":*:*:*:*:*:*:*:*", Range: c.r})
		res := MatchAsset(notedLine(c.vendor, c.product, c.cpeProduct, c.ver), []Vuln{v}, nil, t0)
		if !slices.Contains(newCVEs(res), v.CVE) {
			t.Errorf("%s against %+v: no finding (asked %v)", c.ver, c.r, slices.Contains(askedOf(res), v.CVE))
		}
	}
}

// Brother's CVE record rows write a printer's firmware with a letter in brackets ("1.20(L)" for the DCP-T720DW): the letter is fixed per
// model, and Brother's own table orders the releases by the number alone (fixed in 1.21). The generic comparison read no such bound, so a
// printer on 1.20 or earlier was never found; in Brother's notation 1.19 and 1.20 are inside "up to 1.20(L)", 1.21 and later are outside.
func TestMatch_BrotherModelLetterIsNotABranch(t *testing.T) {
	t.Parallel()
	for _, row := range []Affected{
		{CPE: "cpe:2.3:*:brother:dcpt720dw:*:*:*:*:*:*:*:*", CNARow: true, Range: VersionRange{EndIncl: "1.20(L)"}},
		{CPE: "cpe:2.3:*:brotherindustries:dcpt720dw:*:*:*:*:*:*:*:*", CNARow: true, Range: VersionRange{EndIncl: "1.20(L)"}},
	} {
		v := notedVuln("CVE-2024-51978", row)
		vendor := strings.Split(row.CPE, ":")[3]
		for ver, found := range map[string]bool{"1.19": true, "1.20": true, "1.20(L)": true, "1.21": false, "1.23": false} {
			res := MatchAsset(notedLine(vendor, "DCP-T720DW", "dcpt720dw", ver), []Vuln{v}, nil, t0)
			if got := slices.Contains(newCVEs(res), v.CVE); got != found {
				t.Errorf("%s on %s: finding %v, want %v (asked %v)", row.CPE, ver, got, found, askedOf(res))
			}
		}
	}
}

// A printer whose firmware line comes from the device itself (a derived firmware line, read over the network) and its CVE record row
// "up to 1.20(L)": the shapes differ ("1.20" against "1.20(L)"), which set the row aside as another notation's, so the printer was never
// found. Brother's notation reads both, so the row is read: 1.20 is inside, 1.21 outside.
func TestMatch_BrotherRecordRowReadsAgainstTheDevicesFirmware(t *testing.T) {
	t.Parallel()
	v := notedVuln("CVE-2024-51978", Affected{CPE: "cpe:2.3:*:brother:dcpt720dw:*:*:*:*:*:*:*:*", CNARow: true, Range: VersionRange{EndIncl: "1.20(L)"}})
	for ver, found := range map[string]bool{"1.19": true, "1.20": true, "1.21": false} {
		a := Asset{ID: "d", Model: "DCP-T720DW", SNMPOS: "Brother DCP-T720DW firmware " + ver, Software: []Software{{
			ID: "s", Display: "DCP-T720DW firmware", Vendor: "Brother", Product: "DCP-T720DW firmware", Version: ver, Source: "snmp"}}}
		res := MatchAsset(a, []Vuln{v}, nil, t0)
		if got := slices.Contains(newCVEs(res), v.CVE); got != found {
			t.Errorf("%s: finding %v, want %v (asked %v)", ver, got, found, askedOf(res))
		}
	}
}
