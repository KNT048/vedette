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

func raiseCover(raise bool) LineCover {
	return LineCover{Source: "nodejs-security-wg", Product: "node.js|node.js", StatedAt: lineCVEDay, Absent: "unknown", RaiseOnly: raise}
}

func raiseRow(c LineCover) LineRow {
	return LineRow{Source: c.Source, Product: c.Product, Line: "22", Status: "affected", Introduced: "22.10.0", Fixed: "22.23.4", Explicit: true}
}

func raiseOutcome(a Asset, v Vuln) outcome {
	s := a.Software[0]
	_, out := matchOne(a, s, swInfoOn(s, a), v, false, nil, true, lineNow)
	return out
}

// The fix a raise-only source names closes nothing: NVD's range ends below the version, the source's affected row names a fix above
// it, and the finding is still not closed by "a fixed release is stated" (lineFixStated) as it would not be without the source.
func TestLineFixStated_RaiseOnly(t *testing.T) {
	t.Parallel()
	a := Asset{ID: "dev", Name: "dev.example.com", Software: []Software{nodeRow("22.24.0")}}
	s := a.Software[0]
	in := swInfoOn(s, a)
	for _, raise := range []bool{true, false} {
		c := raiseCover(raise)
		v := Vuln{CVE: "CVE-2026-105481", Published: lineCVEDay, NVDAnswered: true, LineCovers: []LineCover{c}, LineSupport: nodeLineSupport,
			Lines:    []LineRow{raiseRow(c)},
			Affected: []Affected{{CPE: "cpe:2.3:a:nodejs:node.js:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: "22.10.0"}}}}
		_, got := lineFixStated(a, s, in, v)
		if got == raise {
			t.Errorf("raise-only=%v: lineFixStated %v, want %v", raise, got, !raise)
		}
		if raise {
			base := v
			base.Lines, base.LineCovers, base.LineSupport = nil, nil, nil
			if o, w := raiseOutcome(a, v), raiseOutcome(a, base); o != w {
				t.Errorf("raise-only: outcome %v, want %v (without the source)", o, w)
			}
		}
	}
}

// A line a raise-only source lists (and decides nothing about) is not "listed": another source's convention for a line it does not
// list still reads, as without the raise-only source.
func TestLineJudge_RaiseOnlyDoesNotHideAnotherConvention(t *testing.T) {
	t.Parallel()
	c := raiseCover(true)
	other := LineCover{Source: "other-source", Product: c.Product, StatedAt: lineCVEDay, Absent: AbsentUnaffectedIfSupported}
	v := Vuln{CVE: "CVE-2026-105481", Published: lineCVEDay, NVDAnswered: true, LineCovers: []LineCover{c, other}, LineSupport: nodeLineSupport,
		Lines: []LineRow{{Source: c.Source, Product: c.Product, Line: "22", Status: "fixed", Fixed: "22.23.4", Explicit: true}}}
	a := Asset{ID: "dev", Name: "dev.example.com", Software: []Software{nodeRow("22.24.0")}}
	s := a.Software[0]
	if lr := lineJudge(a, s, swInfoOn(s, a), v); lr.verdict != lineUnaffected || lr.cover.Source != "other-source" {
		t.Errorf("verdict %d by %q, want not affected by other-source's convention", lr.verdict, lr.cover.Source)
	}
}

// v1 opens only: a raise-only affected row opens the finding although the CVE record's own rows say fixed or not affected (line
// sources are read before the record), and a later fix it names keeps laterFixStated true (a finding stays open, never closes).
func TestLineJudge_RaiseOnlyOverridesTheRecordAndKeepsLaterFix(t *testing.T) {
	t.Parallel()
	c := raiseCover(true)
	v := Vuln{CVE: "CVE-2026-105481", Published: lineCVEDay, NVDAnswered: true, LineCovers: []LineCover{c}, LineSupport: nodeLineSupport,
		Lines:    []LineRow{raiseRow(c)},
		Affected: []Affected{{CPE: "cpe:2.3:a:nodejs:node.js:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: "22.10.0"}}}} // the record: fixed below 22.10
	a := Asset{ID: "dev", Name: "dev.example.com", Software: []Software{nodeRow("22.12.0")}}
	if got := raiseOutcome(a, v); got != outMatch {
		t.Errorf("outcome %v, want a match: the raise-only row opens the finding over the record's rows", got)
	}
	s := a.Software[0]
	if !laterFixStated(s, swInfoOn(s, a), v) {
		t.Error("laterFixStated false, want true: the row names a fix above 22.12.0")
	}
}

// A raise-only OSV source reads the affected ranges only: a version in a range is affected, a version past every range (which the
// source would close) decides nothing, so the record's rows decide.
func TestLineJudge_RaiseOnlyOSVRanges(t *testing.T) {
	t.Parallel()
	c := osvCover
	c.RaiseOnly = true
	for _, tc := range []struct {
		version string
		want    lineVerdict
	}{{"2.11.3", lineAffected}, {"2.11.4", lineNone}} {
		v := caddyVuln("CVE-2026-92284", []LineRow{osvRow("2.0.0", "2.11.4")}, caddyRecordRow)
		v.LineCovers = []LineCover{c}
		a := Asset{ID: "web", Name: "web.example.com", Software: []Software{caddyRow(tc.version)}}
		s := a.Software[0]
		in := swInfoOn(s, a)
		if lr := lineJudge(a, s, in, v); lr.verdict != tc.want {
			t.Errorf("%s: verdict %d, want %d", tc.version, lr.verdict, tc.want)
		}
		if tc.want == lineNone {
			base := v
			base.Lines, base.LineCovers = nil, nil
			if o, w := raiseOutcome(a, v), raiseOutcome(a, base); o != w {
				t.Errorf("%s: outcome %v, want %v (without the source)", tc.version, o, w)
			}
		}
	}
}
