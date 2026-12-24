package findings

import (
	"strings"
	"testing"
	"time"
)

// The reviewed databases of Go (GitHub's reviewed advisories and the Go vulnerability database, feeds osv-go) as a line source of rank
// reviewed_database, on the records of Caddy: GHSA-j8px-rmrx-76h9 and GO-2026-6512 state Caddy's v2 module fixed in 2.11.4 for
// CVE-2026-92284 and CVE-2026-92700, whose CVE record says only "up to 2.11.3".
var (
	osvDay   = time.Date(2026, 9, 18, 0, 0, 0, 0, time.UTC)
	osvCover = LineCover{Source: "osv-go", Product: "caddyserver|caddy", Ref: "https://github.com/advisories/GHSA-j8px-rmrx-76h9",
		Name: "The GitHub and Go advisory databases", StatedAt: osvDay, Absent: "unknown", Rank: LineRankReviewedDatabase, Listed: ListedOSVRanges}
	// the CVE record's row: every version up to 2.11.3, no fix named (NVD has none)
	caddyRecordRow = Affected{CPE: "cpe:2.3:a:caddyserver:caddy:*:*:*:*:*:*:*:*", Range: VersionRange{EndIncl: "2.11.3"}}
)

func osvRow(introduced, fixed string) LineRow {
	return LineRow{Source: osvCover.Source, Product: osvCover.Product, Line: cmpOr(introduced, "0"), Status: "affected", Introduced: introduced, Fixed: fixed, Explicit: true}
}

func caddyRow(version string) Software {
	return Software{ID: "caddy", Display: "Caddy", Vendor: "caddyserver", Product: "caddy", Version: version, Source: "agent"}
}

func caddyVuln(cve string, rows []LineRow, affected ...Affected) Vuln {
	v := Vuln{CVE: cve, Published: osvDay, NVDAnswered: true, Affected: affected, Lines: rows, LineCovers: []LineCover{osvCover}}
	if len(affected) > 0 { // NVD has no configuration: the rows are the CVE record's, a partial list
		v.RangesFrom = RangesCVEOrgPartial
	}
	return v
}

// The golden case: Caddy 2.11.4 is not affected by either CVE, decided by the reviewed databases' fix (a proof the closing gate reads
// in OSV's format), where the CVE record alone decides nothing; Caddy 2.11.3 is affected, the evidence naming the databases.
func TestLineJudge_ReviewedDatabaseGolden(t *testing.T) {
	t.Parallel()
	rows := []LineRow{osvRow("2.0.0", "2.11.4")}
	for _, cve := range []string{"CVE-2026-92284", "CVE-2026-92700"} {
		v := caddyVuln(cve, rows, caddyRecordRow)
		a := Asset{ID: "web", Name: "web.example.com", Software: []Software{caddyRow("2.11.4")}}
		s := a.Software[0]
		in := swInfoOn(s, a)
		in.shadow = true
		if lr := lineJudge(a, s, in, v); lr.verdict != lineFixed || lr.cover.Source != "osv-go" {
			t.Fatalf("%s: verdict %d by %q", cve, lr.verdict, lr.cover.Source)
		}
		m, out := matchOne(a, s, in, v, false, nil, true, lineNow)
		if out != outNotAffected || m.gate == nil || len(m.gate.proofs) != 1 {
			t.Fatalf("%s: 2.11.4 is not ruled out by the reviewed databases (%v)", cve, out)
		}
		p := m.gate.proofs[0]
		if p.Src.Format != FormatOSV || p.Kind != ProofFixedAt || len(p.Scope.Versions.Ranges) != 1 || p.Scope.Versions.Ranges[0].From != "2.11.4" {
			t.Errorf("%s: proof %+v", cve, p)
		}
		if would, cause, producer := gateWould(a, s, in, v, []*gateShadow{m.gate}); would != "not_affected" || producer != prodLineFixed {
			t.Errorf("%s: gate %s (%s) by %s", cve, would, cause, producer)
		}
		if !strings.Contains(m.Evidence.Summary, "according to the GitHub and Go advisory databases, "+cve+" is fixed in Caddy 2.11.4") {
			t.Errorf("%s: %q", cve, m.Evidence.Summary)
		}
		base := v
		base.Lines, base.LineCovers = nil, nil
		if _, out := matchOne(a, s, in, base, false, nil, true, lineNow); out == outNotAffected {
			t.Errorf("%s: the record alone already rules 2.11.4 out: the case proves nothing", cve)
		}
		// 2.11.3: inside the range
		a.Software[0] = caddyRow("2.11.3")
		s = a.Software[0]
		in = swInfoOn(s, a)
		m, out = matchOne(a, s, in, v, false, nil, true, lineNow)
		if out != outMatch || !strings.Contains(m.Evidence.Summary, "According to the GitHub and Go advisory databases, Caddy versions from 2.0.0 before 2.11.4 are affected") {
			t.Errorf("%s: 2.11.3 %v %q", cve, out, m.Evidence.Summary)
		}
	}
}

// What the reviewed databases do not state decides nothing: a version of another major than the module's (a /v2 module's ranges say
// nothing of Caddy 1), a pre-release, and a distribution's own build (Debian's caddy package: only Debian's data decides it). Below
// the first range's start is "before the flaw came in", which the gate closes only for a CVE on no exploited list.
func TestLineJudge_ReviewedDatabaseSilence(t *testing.T) {
	t.Parallel()
	v := caddyVuln("CVE-2026-45135", []LineRow{osvRow("2.7.0", "2.11.3")})
	for _, tc := range []struct {
		name string
		sw   Software
		os   string
		want lineVerdict
	}{
		{"Caddy 1", caddyRow("1.0.5"), "", lineNone},
		{"a pre-release", caddyRow("2.11.4-beta.1"), "", lineNone},
		{"Debian's build", Software{ID: "caddy", Display: "caddy", Vendor: "caddyserver", Product: "caddy", Version: "2.6.2", Source: "agent", Packaged: true,
			PkgVersion: "2.6.2-6+b2", PkgSource: "caddy"}, "Debian GNU/Linux 13 (trixie)", lineNone},
		{"before the range", caddyRow("2.6.2"), "", lineFixed},
		{"past the range", caddyRow("2.11.3"), "", lineFixed},
		{"inside the range", caddyRow("2.8.4"), "", lineAffected},
	} {
		a := Asset{ID: "web", Name: "web.example.com", OS: tc.os, Software: []Software{tc.sw}}
		s := a.Software[0]
		if lr := lineJudge(a, s, swInfoOn(s, a), v); lr.verdict != tc.want {
			t.Errorf("%s: verdict %d, want %d", tc.name, lr.verdict, tc.want)
		}
	}
	a := Asset{ID: "web", Name: "web.example.com", Software: []Software{caddyRow("2.6.2")}}
	s := a.Software[0]
	in := swInfoOn(s, a)
	in.shadow = true
	for _, exploited := range []bool{false, true} {
		w := v
		var key []identity
		if exploited {
			w.Vendor, w.Product, w.Source = "caddyserver", "caddy", "cisa-kev"
			key = keyIDs(w)
		}
		m, out := matchOne(a, s, in, w, exploited, key, true, lineNow)
		if out != outNotAffected || m.gate == nil || m.gate.proofs[0].Kind != ProofBeforeIntroduced {
			t.Fatalf("exploited=%v: %v %+v", exploited, out, m.gate)
		}
		would, cause, _ := gateWould(a, s, in, w, []*gateShadow{m.gate})
		if want := map[bool]string{false: "not_affected", true: "undecided"}[exploited]; would != want || exploited && cause != CauseExploitedKind {
			t.Errorf("exploited=%v: gate %s (%s)", exploited, would, cause)
		}
	}
}

// The source precedence (precedence.go) between a vendor's line source (rank 1) and a reviewed database's ranges (rank 2), on Node.js
// 22: the vendor's "affected" wins over the database's fix; the vendor silent on the line, the database decides; the vendor's fix that
// the database's ranges contradict closes nothing (the database's affected read decides, the clash named); and a reviewed database's
// fix that NVD's ranges contradict for the same version closes nothing either (NVD's range opens the finding, the clash named).
func TestLineJudge_SourcePrecedence(t *testing.T) {
	t.Parallel()
	const cve = "CVE-2026-105481"
	vendor := LineCover{Source: "nodejs-security-wg", Product: "node.js|node.js", Name: "The Node.js security team", StatedAt: lineCVEDay, Absent: "unknown"}
	db := LineCover{Source: "osv-go", Product: "node.js|node.js", Name: "The GitHub and Go advisory databases", StatedAt: lineCVEDay, Absent: "unknown",
		Rank: LineRankReviewedDatabase, Listed: ListedOSVRanges}
	vRow := func(fixed string) LineRow {
		return LineRow{Source: vendor.Source, Product: vendor.Product, Line: "22", Status: "affected", Fixed: fixed, Explicit: true}
	}
	dbRow := func(introduced, fixed string) LineRow {
		return LineRow{Source: db.Source, Product: db.Product, Line: introduced, Status: "affected", Introduced: introduced, Fixed: fixed, Explicit: true}
	}
	nvdThrough := Affected{CPE: "cpe:2.3:a:nodejs:node.js:*:*:*:*:*:*:*:*", Range: VersionRange{StartIncl: "22.0.0", EndExcl: "22.30.0"}}
	for _, tc := range []struct {
		name    string
		version string
		rows    []LineRow
		nvd     []Affected
		verdict lineVerdict
		by      string
		out     outcome
		clash   bool
		summary string
	}{
		{"vendor affected, database fixed", "22.19.0", []LineRow{vRow("22.23.4"), dbRow("22.0.0", "22.10.0")}, nil, lineAffected, vendor.Source, outMatch, false,
			"The Node.js security team fixed " + cve + " in 22.23.4"},
		{"vendor silent, database fixed", "22.24.0", []LineRow{dbRow("22.0.0", "22.23.4")}, nil, lineFixed, db.Source, outNotAffected, false,
			"according to the GitHub and Go advisory databases"},
		{"vendor fixed, database affected", "22.24.0", []LineRow{vRow("22.23.4"), dbRow("22.0.0", "22.30.0")}, nil, lineAffected, db.Source, outMatch, true,
			"According to the Node.js security team, version 22.24.0 is not affected by " + cve + "; according to the GitHub and Go advisory databases, it is."},
		{"database fixed, NVD affected", "22.24.0", []LineRow{dbRow("22.0.0", "22.23.4")}, []Affected{nvdThrough}, lineNone, "", outMatch, true,
			"According to the GitHub and Go advisory databases, version 22.24.0 is not affected by " + cve + "; according to NVD, it is."},
	} {
		covers := []LineCover{db}
		if strings.HasPrefix(tc.name, "vendor") {
			covers = append(covers, vendor)
		}
		v := Vuln{CVE: cve, Published: lineCVEDay, NVDAnswered: true, Affected: tc.nvd, Lines: tc.rows, LineCovers: covers}
		a := Asset{ID: "dev", Name: "dev.example.com", Software: []Software{nodeRow(tc.version)}}
		s := a.Software[0]
		in := swInfoOn(s, a)
		lr := lineJudge(a, s, in, v)
		if lr.verdict != tc.verdict || lr.cover.Source != tc.by || (lr.clash != "") != tc.clash {
			t.Errorf("%s: verdict %d by %q, clash %q", tc.name, lr.verdict, lr.cover.Source, lr.clash)
		}
		m, out := matchOne(a, s, in, v, false, nil, true, lineNow)
		if out != tc.out || !strings.Contains(m.Evidence.Summary, tc.summary) {
			t.Errorf("%s: %v %q", tc.name, out, m.Evidence.Summary)
		}
	}
}

// A reviewed database's fix is evidence that a fix of the product exists (fixKnown, INV-14y): a version past every version the CVE
// record lists affected, the record naming no fix, is no longer matched once the databases name one, and the sentence says who.
func TestPastAffected_ReviewedDatabaseFix(t *testing.T) {
	t.Parallel()
	a := Asset{ID: "web", Name: "web.example.com", Software: []Software{caddyRow("2.11.4")}}
	s := a.Software[0]
	in := swInfoOn(s, a)
	v := caddyVuln("CVE-2026-92284", []LineRow{osvRow("2.0.0", "2.11.4")}, caddyRecordRow)
	_, note, ok := pastAffected(a, s, in, v, false, Match{}, outRuledOut)
	if !ok || !strings.Contains(note, "a fixed release is stated by the GitHub and Go advisory databases") {
		t.Errorf("with the databases' fix: %v %q", ok, note)
	}
	v.Lines, v.LineCovers = nil, nil
	if _, _, ok := pastAffected(a, s, in, v, false, Match{}, outRuledOut); ok {
		t.Error("without a fix known the rule applies")
	}
	// a range of the databases that holds the version: no fix of this version is known
	v = caddyVuln("CVE-2026-92284", []LineRow{osvRow("2.0.0", "2.12.0")}, caddyRecordRow)
	if _, _, ok := pastAffected(a, s, in, v, false, Match{}, outRuledOut); ok {
		t.Error("a range that holds the version counted as a fix")
	}
	// a fix of the v2 module says nothing of Caddy 1: no fix of its version is known
	old := Asset{ID: "web", Name: "web.example.com", Software: []Software{caddyRow("1.0.6")}}
	os := old.Software[0]
	v = caddyVuln("CVE-2026-92284", []LineRow{osvRow("2.0.0", "2.11.4")}, Affected{CPE: caddyRecordRow.CPE, Range: VersionRange{EndIncl: "1.0.5"}})
	if how, ok := lineFixStated(old, os, swInfoOn(os, old), v); ok {
		t.Errorf("a fix of another major version counted: %q", how)
	}
}

// caddyAlpine is Caddy as Alpine Linux's package on a device whose agent reads it: upstream release ver, package release ver-r0.
func caddyAlpine(ver string) (Asset, Software) {
	s := Software{ID: "caddy", Display: "caddy", Vendor: "caddyserver", Product: "caddy", Version: ver, Source: "agent", Packaged: true,
		PkgVersion: ver + "-r0", PkgSource: "caddy"}
	return Asset{ID: "gw", Name: "gw.example.com", OS: "Alpine Linux v3.23", AgentOS: "Alpine Linux v3.23", Software: []Software{s}}, s
}

// Alpine's package of Caddy, of a CVE Alpine's data names no fix of, is read as its upstream release (judgedUpstream, as NVD's ranges
// read it): the reviewed databases' word decides the match (2.11.4-r0 is not asked about, 2.11.3-r0 is a finding), but their proof is
// about the upstream release, so the closing gate holds the package's pair (origin_other_build), as it holds NVD's word on it. The
// fix to name is Alpine's update of the package, never the upstream release; so for Node.js's package by the Node.js team's line.
func TestLineJudge_ReviewedDatabaseAlpinePackage(t *testing.T) {
	t.Parallel()
	for _, cve := range []string{"CVE-2026-92284", "CVE-2026-92700"} {
		for _, exploited := range []bool{false, true} {
			v := caddyVuln(cve, []LineRow{osvRow("2.0.0", "2.11.4")}, caddyRecordRow)
			var key []identity
			if exploited {
				v.Vendor, v.Product, v.Source = "caddyserver", "caddy", "cisa-kev"
				key = keyIDs(v)
			}
			a, s := caddyAlpine("2.11.4")
			in := rowInfo(s, a)
			in.shadow = true
			if !upstreamJudges(in, v) {
				t.Fatalf("%s: the package is not read as its upstream release", cve)
			}
			m, out := matchOne(a, s, in, v, exploited, key, true, lineNow)
			if out != outNotAffected || m.gate == nil {
				t.Fatalf("%s exploited=%v: 2.11.4-r0 %v %q", cve, exploited, out, m.Evidence.Summary)
			}
			if would, cause, _ := gateWould(a, s, in, v, []*gateShadow{m.gate}); would != "undecided" || cause != CauseOriginOtherBuild {
				t.Errorf("%s exploited=%v: gate %s (%s), want held for the package's build", cve, exploited, would, cause)
			}
			a, s = caddyAlpine("2.11.3")
			in = rowInfo(s, a)
			m, out = matchOne(a, s, in, v, exploited, key, true, lineNow)
			if out != outMatch || !strings.Contains(m.Evidence.Summary, "until Alpine Linux's update of its caddy package that carries the fix is installed") {
				t.Errorf("%s exploited=%v: 2.11.3-r0 %v %q", cve, exploited, out, m.Evidence.Summary)
			}
			if f := FixOf(a, s, v); f.Kind != FixDistroUpdate || f.Version != "" {
				t.Errorf("%s: fix of 2.11.3-r0 %+v, want Alpine's update", cve, f)
			}
		}
	}
	cover := LineCover{Source: "nodejs-security-wg", Product: "node.js|node.js", Name: "The Node.js security team", StatedAt: lineCVEDay, Absent: "unknown"}
	row := LineRow{Source: cover.Source, Product: cover.Product, Line: "22", Status: "affected", Fixed: "22.23.4", Explicit: true}
	v := Vuln{CVE: "CVE-2026-105481", Published: lineCVEDay, NVDAnswered: true, Lines: []LineRow{row}, LineCovers: []LineCover{cover},
		Affected: []Affected{{CPE: "cpe:2.3:a:nodejs:node.js:*:*:*:*:*:*:*:*", Range: VersionRange{StartIncl: "22.0.0", EndExcl: "22.23.4"}}}}
	for _, ver := range []string{"22.24.0", "22.19.0"} {
		s := Software{ID: "node", Display: "nodejs", Vendor: "Node.js", Product: "Node.js", Version: ver, Source: "agent", Packaged: true,
			PkgVersion: ver + "-r0", PkgSource: "nodejs"}
		a := Asset{ID: "gw", Name: "gw.example.com", OS: "Alpine Linux v3.23", AgentOS: "Alpine Linux v3.23", Software: []Software{s}}
		in := rowInfo(s, a)
		in.shadow = true
		m, out := matchOne(a, s, in, v, false, nil, true, lineNow)
		switch ver {
		case "22.24.0":
			if out != outNotAffected || m.gate == nil {
				t.Fatalf("node %s-r0: %v", ver, out)
			}
			if would, cause, _ := gateWould(a, s, in, v, []*gateShadow{m.gate}); would != "undecided" || cause != CauseOriginOtherBuild {
				t.Errorf("node %s-r0: gate %s (%s)", ver, would, cause)
			}
		default:
			if f := FixOf(a, s, v); out != outMatch || f.Kind != FixDistroUpdate || f.Version != "" ||
				!strings.Contains(m.Evidence.Summary, "until Alpine Linux's update of its nodejs package that carries the fix is installed") {
				t.Errorf("node %s-r0: %v, fix %+v, %q", ver, out, f, m.Evidence.Summary)
			}
		}
	}
}

// A last affected release is no fix: GitHub writes "<= 2.11.3" while no fix exists, so 2.11.4 is not stated by the databases, exploited
// CVE or not; nothing the line source states closes it.
func TestLineJudge_ReviewedDatabaseLastAffectedIsNoFix(t *testing.T) {
	t.Parallel()
	row := LineRow{Source: osvCover.Source, Product: osvCover.Product, Line: "2.0.0", Status: "affected", Introduced: "2.0.0", LastAffected: "2.11.3", Explicit: true}
	for _, exploited := range []bool{false, true} {
		v := caddyVuln("CVE-2026-92284", []LineRow{row}, caddyRecordRow)
		var key []identity
		if exploited {
			v.Vendor, v.Product, v.Source = "caddyserver", "caddy", "cisa-kev"
			key = keyIDs(v)
		}
		a := Asset{ID: "web", Name: "web.example.com", Software: []Software{caddyRow("2.11.4")}}
		s := a.Software[0]
		in := swInfoOn(s, a)
		in.shadow = true
		if lr := lineJudge(a, s, in, v); lr.verdict != lineNone {
			t.Errorf("exploited=%v: verdict %d", exploited, lr.verdict)
		}
		m, out := matchOne(a, s, in, v, exploited, key, true, lineNow)
		if out == outNotAffected {
			t.Errorf("exploited=%v: closed: %q", exploited, m.Evidence.Summary)
		}
		if m.gate != nil {
			if would, _, producer := gateWould(a, s, in, v, []*gateShadow{m.gate}); would == "not_affected" {
				t.Errorf("exploited=%v: the gate closes by %s", exploited, producer)
			}
		}
	}
}

// What the databases leave unproved: rows of databases that disagree (explicit false) make a version inside either's ranges affected and
// prove nothing outside them; a stale source proves nothing outside its ranges; a range with no fix says nothing past its own major
// version.
func TestLineJudge_ReviewedDatabaseUnproved(t *testing.T) {
	t.Parallel()
	union := LineRow{Source: osvCover.Source, Product: osvCover.Product, Line: "2.0.0", Status: "affected", Introduced: "2.0.0", Fixed: "2.11.5"}
	open := LineRow{Source: osvCover.Source, Product: osvCover.Product, Line: "2.10.0", Status: "affected", Introduced: "2.10.0", Explicit: true}
	stale := osvCover
	stale.Stale = true
	nvdBefore := Affected{CPE: "cpe:2.3:a:caddyserver:caddy:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: "2.11.4"}}
	for _, tc := range []struct {
		name    string
		version string
		rows    []LineRow
		cover   LineCover
		nvd     []Affected
		want    lineVerdict
		out     outcome
	}{
		{"disagreeing, inside one database's range", "2.11.4", []LineRow{union}, osvCover, []Affected{nvdBefore}, lineAffected, outMatch},
		{"disagreeing, outside both", "2.11.6", []LineRow{union}, osvCover, nil, lineNone, outNone},
		{"stale, outside the range", "2.11.4", []LineRow{osvRow("2.0.0", "2.11.4")}, stale, nil, lineNone, outNone},
		{"stale, inside the range", "2.11.3", []LineRow{osvRow("2.0.0", "2.11.4")}, stale, nil, lineAffected, outMatch},
		// affected with no fix and no end: for a CVE on no exploited list, no finding (as NVD's open ranges, viaNVD's bounded rule)
		{"no fix, its own major", "2.12.0", []LineRow{open}, osvCover, []Affected{caddyRecordRow}, lineAffected, outNone},
		{"no fix, another major", "3.0.1", []LineRow{open}, osvCover, nil, lineNone, outNone},
	} {
		v := Vuln{CVE: "CVE-2026-92284", Published: osvDay, NVDAnswered: true, Affected: tc.nvd, Lines: tc.rows, LineCovers: []LineCover{tc.cover}}
		if len(tc.nvd) > 0 && tc.nvd[0].Range.EndIncl != "" { // the CVE record's partial row, NVD has none
			v.RangesFrom = RangesCVEOrgPartial
		}
		a := Asset{ID: "web", Name: "web.example.com", Software: []Software{caddyRow(tc.version)}}
		s := a.Software[0]
		in := swInfoOn(s, a)
		if lr := lineJudge(a, s, in, v); lr.verdict != tc.want {
			t.Errorf("%s: verdict %d, want %d", tc.name, lr.verdict, tc.want)
		}
		if _, out := matchOne(a, s, in, v, false, nil, true, lineNow); out != tc.out {
			t.Errorf("%s: outcome %v, want %v", tc.name, out, tc.out)
		}
	}
}

// A decision of the reviewed databases is named as theirs, never as the vendor's release lines (the coverage's and a finding's range
// origin).
func TestLineJudge_ReviewedDatabaseOrigin(t *testing.T) {
	t.Parallel()
	v := caddyVuln("CVE-2026-92284", []LineRow{osvRow("2.0.0", "2.11.4")}, caddyRecordRow)
	a := Asset{ID: "web", Name: "web.example.com", Software: []Software{caddyRow("2.11.4")}}
	s := a.Software[0]
	in := swInfoOn(s, a)
	m, _ := matchOne(a, s, in, v, false, nil, true, lineNow)
	if got := proofBy(a, s, in, v, m); got != RangeReviewedDatabase {
		t.Errorf("origin %q", got)
	}
	if got := lineJudge(a, s, in, v).origin(); got != RangeReviewedDatabase {
		t.Errorf("read origin %q", got)
	}
}
