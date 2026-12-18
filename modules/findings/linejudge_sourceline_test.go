package findings

import (
	"testing"
)

// The release line of a product whose catalogue entry has no trains (RouterOS: one OS per device, never two lines side by side) is
// read by the line source's own rule (LineCover.Line, line-sources.json line): the device's version cut to it ("7.23" of 7.23.3 for
// major.minor). A source with no such rule judges nothing for such a product, as before.

const sourceLineCVE = "CVE-2026-67276"

// routerOS is the software line of a device that states RouterOS ver over SNMP.
func routerOS(t *testing.T, ver string) (Asset, Software) {
	t.Helper()
	a := snmpDevice("mt", "RouterOS "+ver)
	sws := deviceSoftware(a)
	if len(sws) != 1 || sws[0].Version != ver {
		t.Fatalf("RouterOS %s: rows %+v", ver, sws)
	}
	return a, sws[0]
}

// bulletinCover is the cover of the device makers' bulletins: raise-only, absent unknown, lines cut to major.minor.
func bulletinCover(line string) LineCover {
	return LineCover{Source: "vendor-bulletins", Product: "mikrotik|routeros", Ref: "https://example.com/routeros/7.23.4/changelog", StatedAt: lineCVEDay, //nolint:misspell // RouterOS is the product name
		Absent: "unknown", Listed: "semver_range", RaiseOnly: true, Line: line}
}

// bulletinVuln is the CVE with the source's rows (each fixed on its own line) and NVD's rows nvd.
func bulletinVuln(c LineCover, nvd []Affected, fixes ...[2]string) Vuln {
	v := Vuln{CVE: sourceLineCVE, Published: lineCVEDay, NVDAnswered: true, Affected: nvd, LineCovers: []LineCover{c}}
	for _, f := range fixes {
		v.Lines = append(v.Lines, LineRow{Source: c.Source, Product: c.Product, Line: f[0], Status: "affected", Fixed: f[1], Explicit: true})
	}
	return v
}

func routerOSNVD(end string) []Affected {
	return []Affected{{CPE: "cpe:2.3:o:mikrotik:routeros:*:*:*:*:*:*:*:*", Range: VersionRange{StartIncl: "6.0", EndExcl: end}}} //nolint:misspell // RouterOS is the product name
}

// outcomeOf is the match of the device's RouterOS line with v, and the same without any line source (what the record's rows decide).
func outcomeOf(a Asset, s Software, v Vuln) (with, without outcome) {
	in := swInfoOn(s, a)
	_, with = matchOne(a, s, in, v, false, nil, true, lineNow)
	base := v
	base.Lines, base.LineCovers = nil, nil
	_, without = matchOne(a, s, in, base, false, nil, true, lineNow)
	return with, without
}

// A product with no trains and a source with no line rule: nothing is judged (the rows are never read).
func TestLineJudge_NoTrainsNoSourceLineJudgesNothing(t *testing.T) {
	t.Parallel()
	a, s := routerOS(t, "7.23.3")
	v := bulletinVuln(bulletinCover(""), nil, [2]string{"7.23", "7.23.4"})
	if lr := lineJudge(a, s, swInfoOn(s, a), v); lr.verdict != lineNone {
		t.Errorf("verdict %d, want none: a source without a line rule says nothing of a product without trains", lr.verdict)
	}
	if with, without := outcomeOf(a, s, v); with != without {
		t.Errorf("outcome %v, want %v (as without the source)", with, without)
	}
}

// RouterOS 7.23.3 below the 7.23 line's fix opens a finding from the source alone (NVD silent), with that fix named.
func TestLineJudge_SourceLineRaisesBelowTheFix(t *testing.T) {
	t.Parallel()
	a, s := routerOS(t, "7.23.3")
	v := bulletinVuln(bulletinCover("major.minor"), nil, [2]string{"6.49", "6.49.21"}, [2]string{"7.23", "7.23.4"}, [2]string{"7.24", "7.24.2"})
	lr := lineJudge(a, s, swInfoOn(s, a), v)
	if lr.verdict != lineAffected || lr.line != "7.23" || lr.row.Fixed != "7.23.4" {
		t.Fatalf("verdict %d line %q fix %q, want affected on 7.23 with fix 7.23.4", lr.verdict, lr.line, lr.row.Fixed)
	}
	if with, _ := outcomeOf(a, s, v); with != outMatch {
		t.Errorf("outcome %v, want a match", with)
	}
}

// At or past the fix of its own line (7.23.4), or on a line whose fix it is past (7.24.2 of 7.24), the source decides nothing: the
// record's rows decide, whether they call the version affected or say nothing.
func TestLineJudge_SourceLineNeverClosesAtOrPastTheFix(t *testing.T) {
	t.Parallel()
	for _, ver := range []string{"7.23.4", "7.23.9", "7.24.2", "7.24.0"} {
		for _, nvd := range [][]Affected{nil, routerOSNVD("7.25")} {
			a, s := routerOS(t, ver)
			v := bulletinVuln(bulletinCover("major.minor"), nvd, [2]string{"7.23", "7.23.4"}, [2]string{"7.24", "7.24.2"})
			if ver == "7.24.0" {
				v.Lines = v.Lines[:1] // no fact of the 7.24 line
			}
			lr := lineJudge(a, s, swInfoOn(s, a), v)
			if lr.verdict != lineAffected && lr.decides() {
				t.Errorf("%s (NVD rows %d): verdict %d decides, want nothing", ver, len(nvd), lr.verdict)
			}
			if lr.verdict == lineAffected {
				t.Errorf("%s (NVD rows %d): affected, want nothing from the source", ver, len(nvd))
			}
			if with, without := outcomeOf(a, s, v); with != without {
				t.Errorf("%s (NVD rows %d): outcome %v, want %v (the record's rows decide)", ver, len(nvd), with, without)
			}
		}
	}
}

// A CVE fixed only in 7.25: "7.25 includes the fix" says nothing of whether 7.24 ever had the flaw, so a 7.24 device gets nothing
// from the source (no row of its line), and the 7.25 row holds no release (7.25 is the line's first).
func TestLineJudge_SourceLineFactOfAnotherLineSaysNothing(t *testing.T) {
	t.Parallel()
	for _, ver := range []string{"7.24.3", "7.25", "7.25.2"} {
		a, s := routerOS(t, ver)
		v := bulletinVuln(bulletinCover("major.minor"), nil, [2]string{"7.25", "7.25"})
		if lr := lineJudge(a, s, swInfoOn(s, a), v); lr.verdict != lineNone {
			t.Errorf("%s: verdict %d, want none", ver, lr.verdict)
		}
		if with, without := outcomeOf(a, s, v); with != without {
			t.Errorf("%s: outcome %v, want %v", ver, with, without)
		}
	}
}

// A product with trains keeps its own rule: the source's line rule is read only where the catalogue gives none.
func TestLineJudge_SourceLineDoesNotOverrideTrains(t *testing.T) {
	t.Parallel()
	c := LineCover{Source: "nodejs-security-wg", Product: "node.js|node.js", StatedAt: lineCVEDay, Absent: "unknown", Line: "major.minor"}
	v := Vuln{CVE: "CVE-2026-105481", Published: lineCVEDay, NVDAnswered: true, LineCovers: []LineCover{c}, LineSupport: nodeLineSupport,
		Lines: []LineRow{{Source: c.Source, Product: c.Product, Line: "22", Status: "affected", Introduced: "22.10.0", Fixed: "22.23.4", Explicit: true}}}
	a := Asset{ID: "dev", Name: "dev.example.com", Software: []Software{nodeRow("22.12.0")}}
	s := a.Software[0]
	if lr := lineJudge(a, s, swInfoOn(s, a), v); lr.verdict != lineAffected || lr.line != "22" {
		t.Errorf("verdict %d line %q, want affected on Node.js's own line 22", lr.verdict, lr.line)
	}
}
