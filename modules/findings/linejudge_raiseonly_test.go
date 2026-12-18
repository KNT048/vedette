package findings

import "testing"

// A raise-only line source (line-sources.json raise_only) opens findings and never closes or downgrades one: its affected rows read
// as any affected row, and every fixed, not affected, outside-the-ranges or unlisted-line verdict decides nothing, so the CVE record's
// own rows decide as without the source. A source that is not raise-only keeps closing where it closed.
func TestLineJudge_RaiseOnly(t *testing.T) {
	t.Parallel()
	const cve = "CVE-2026-105481"
	nvdTo := func(end string) []Affected {
		return []Affected{{CPE: "cpe:2.3:a:nodejs:node.js:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: end}}}
	}
	cases := []struct {
		name       string
		version    string
		nvd        []Affected
		raiseOnly  bool
		wantRaise  outcome // with the raise-only source: the outcome, or the one without the source when sameAsNone
		sameAsNone bool
		wantPlain  outcome // the same source not raise-only
		plainSame  bool
	}{
		{"a: device in the row's range", "22.12.0", nil, true, outMatch, false, outMatch, false},
		{"b: past the line's fix, NVD affected up to 22.30", "22.24.0", nvdTo("22.30.0"), true, outMatch, false, outMatch, true},
		{"c: past the line's fix, NVD silent", "22.24.0", nil, true, 0, true, outNotAffected, false},
		{"d: unlisted line", "26.3.0", nil, true, 0, true, outNotAffected, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			mk := func(raise bool) (Vuln, Vuln) {
				cover := LineCover{Source: "nodejs-security-wg", Product: "node.js|node.js", StatedAt: lineCVEDay, Absent: AbsentUnaffectedIfSupported, RaiseOnly: raise}
				v := Vuln{CVE: cve, Published: lineCVEDay, Affected: tc.nvd, NVDAnswered: true, LineCovers: []LineCover{cover}, LineSupport: nodeLineSupport,
					Lines: []LineRow{{Source: cover.Source, Product: cover.Product, Line: "22", Status: "affected", Introduced: "22.10.0", Fixed: "22.23.4", Explicit: true}}}
				base := v
				base.Lines, base.LineCovers, base.LineSupport = nil, nil, nil
				return v, base
			}
			a := Asset{ID: "dev", Name: "dev.example.com", Software: []Software{nodeRow(tc.version)}}
			s := a.Software[0]
			in := swInfoOn(s, a)
			run := func(v Vuln) outcome {
				_, out := matchOne(a, s, in, v, false, nil, true, lineNow)
				return out
			}
			v, base := mk(true)
			want := tc.wantRaise
			if tc.sameAsNone {
				want = run(base)
			}
			if got := run(v); got != want {
				t.Errorf("raise-only: outcome %v, want %v", got, want)
			}
			if lr := lineJudge(a, s, in, v); lr.verdict != lineAffected && lr.decides() {
				t.Errorf("raise-only: verdict %d decides, want affected or nothing", lr.verdict)
			}
			vp, basep := mk(false)
			wantP := tc.wantPlain
			if tc.plainSame {
				wantP = run(basep)
			}
			if got := run(vp); got != wantP {
				t.Errorf("not raise-only: outcome %v, want %v", got, wantP)
			}
		})
	}
}

// An affected row of a raise-only source keeps the fix release it names (the brief and the fix step use it).
func TestLineJudge_RaiseOnlyKeepsFix(t *testing.T) {
	t.Parallel()
	cover := LineCover{Source: "nodejs-security-wg", Product: "node.js|node.js", StatedAt: lineCVEDay, Absent: "unknown", RaiseOnly: true}
	v := Vuln{CVE: "CVE-2026-105481", Published: lineCVEDay, NVDAnswered: true, LineCovers: []LineCover{cover}, LineSupport: nodeLineSupport,
		Lines: []LineRow{{Source: cover.Source, Product: cover.Product, Line: "22", Status: "affected", Introduced: "22.10.0", Fixed: "22.23.4", Explicit: true}}}
	a := Asset{ID: "dev", Name: "dev.example.com", Software: []Software{nodeRow("22.12.0")}}
	s := a.Software[0]
	lr := lineJudge(a, s, swInfoOn(s, a), v)
	if lr.verdict != lineAffected || lr.row.Fixed != "22.23.4" {
		t.Errorf("verdict %d fix %q, want affected with fix 22.23.4", lr.verdict, lr.row.Fixed)
	}
}
