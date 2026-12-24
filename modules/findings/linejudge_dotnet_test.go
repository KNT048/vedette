package findings

import (
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/productid"
)

// Microsoft's .NET release data (feeds dotnet-releases) as a one-way line source (ListedFixedRelease): a channel's release that lists a
// CVE states the channel fixed from that release on; below it nothing is stated (a release's list also holds the SDK's CVEs, which
// do not affect the runtime: CVE-2026-58649 is listed in 8.0.31 while NVD names only the .NET SDK). Its convention rows (a channel with a
// release the day the CVE first appeared that does not list it) need NVD's rows of the product, and are never a proof.

var dotnetDay = time.Date(2026, 11, 10, 0, 0, 0, 0, time.UTC)

func dotnetKey(t *testing.T) string {
	t.Helper()
	p, ok := productid.ByID("dotnet")
	if !ok {
		t.Fatal("no dotnet in the catalogue")
	}
	return p.Key
}

func dotnetCover(t *testing.T, stated time.Time) LineCover {
	return LineCover{Source: "dotnet-releases", Product: dotnetKey(t), Ref: "https://github.com/dotnet/core/blob/main/release-notes/8.0/8.0.34/8.0.34.md",
		Name: "Microsoft's .NET release data", StatedAt: stated, Absent: "unknown", Rank: LineRankVendor, Listed: ListedFixedRelease, NeedsRanges: true}
}

func dotnetFixed(t *testing.T, line, fixed string) LineRow {
	return LineRow{Source: "dotnet-releases", Product: dotnetKey(t), Line: line, Status: "fixed", Fixed: fixed, Explicit: true}
}

func dotnetNVD(from, before string) Affected {
	return Affected{CPE: "cpe:2.3:a:microsoft:.net:*:*:*:*:*:*:*:*", Range: VersionRange{StartIncl: from, EndExcl: before}}
}

func dotnetSW(version string) Software {
	return Software{ID: "rt", Display: ".NET", Vendor: "Microsoft", Product: ".NET", Version: version, Source: "agent"}
}

func dotnetJudge(t *testing.T, version string, v Vuln) (Asset, Software, swInfo, lineRead) {
	t.Helper()
	a := Asset{ID: "app", Name: "app-01", OS: "Windows Server 2022", Software: []Software{dotnetSW(version)}}
	s := a.Software[0]
	in := swInfoOn(s, a)
	in.shadow = true
	return a, s, in, lineJudge(a, s, in, v)
}

// At or past the release that lists the CVE on the version's channel: fixed, a vendor's proof from that release on. Below it: nothing
// stated (never affected), and the channel counts as listed, so no convention reads it. NVD's row that covers the version holds the
// fix (the affected side wins) whether or not it names the channel.
func TestLineJudge_DotnetFixedRelease(t *testing.T) {
	t.Parallel()
	const cve = "CVE-2026-70175"
	rows := []LineRow{dotnetFixed(t, "8.0", "8.0.34"), dotnetFixed(t, "10.0", "10.0.15")}
	v := Vuln{CVE: cve, Published: dotnetDay, NVDAnswered: true, Affected: []Affected{dotnetNVD("10.0.0", "10.0.15")}, Lines: rows,
		LineCovers: []LineCover{dotnetCover(t, dotnetDay)}}
	for _, ver := range []string{"8.0.34", "8.0.36"} {
		a, s, in, lr := dotnetJudge(t, ver, v)
		if lr.verdict != lineFixed || lr.row.Fixed != "8.0.34" {
			t.Fatalf("%s: verdict %d row %+v", ver, lr.verdict, lr.row)
		}
		m, out := matchOne(a, s, in, v, false, nil, true, lineNow)
		if out != outNotAffected || m.gate == nil || len(m.gate.proofs) != 1 || m.gate.proofs[0].Kind != ProofFixedAt ||
			m.gate.proofs[0].Scope.Versions.Ranges[0].From != "8.0.34" {
			t.Fatalf("%s: %v, gate %+v", ver, out, m.gate)
		}
		if !strings.Contains(m.Evidence.Summary, "Microsoft's .NET release data fixed "+cve+" on release line 8.0 of .NET in 8.0.34") {
			t.Errorf("%s: %q", ver, m.Evidence.Summary)
		}
	}
	for _, ver := range []string{"8.0.19", "8.0.33"} {
		if _, _, _, lr := dotnetJudge(t, ver, v); lr.verdict != lineNone || lr.clash != "" {
			t.Errorf("%s below the fix: verdict %d clash %q, want nothing stated", ver, lr.verdict, lr.clash)
		}
	}
	// a channel the data does not list says nothing (no convention row)
	if _, _, _, lr := dotnetJudge(t, "9.0.30", v); lr.verdict != lineNone {
		t.Errorf("9.0 not listed: verdict %d", lr.verdict)
	}
	// NVD's row covers 8.0.34: held, NVD's ranges decide, whether the row names release line 8.0 or only passes through it
	for _, row := range []Affected{dotnetNVD("8.0.0", "8.0.40"), dotnetNVD("6.0.0", "9.0.5")} {
		held := v
		held.Affected = []Affected{row}
		a, s, in, lr := dotnetJudge(t, "8.0.34", held)
		if lr.verdict != lineNone || lr.clash == "" {
			t.Errorf("NVD %+v covers the version: verdict %d clash %q", row.Range, lr.verdict, lr.clash)
		}
		if _, out := matchOne(a, s, in, held, false, nil, true, lineNow); out != outMatch {
			t.Errorf("NVD %+v covers the version: %v, want NVD's finding", row.Range, out)
		}
	}
}

// The convention row (8.0 had release 8.0.25 the day 9.0.14 and 10.0.4 first listed CVE-2026-26127, and did not list it) rules 8.0.19
// out only from a fresh statement not older than the CVE, while NVD's rows name .NET without covering 8.0.19; it is never a proof (the
// gate stops at the line not stated). With no row of NVD or the CVE record naming .NET, the CVE is not decided by the convention alone.
func TestLineJudge_DotnetConvention(t *testing.T) {
	t.Parallel()
	day := time.Date(2026, 3, 10, 0, 0, 0, 0, time.UTC)
	rows := []LineRow{dotnetFixed(t, "9.0", "9.0.14"), dotnetFixed(t, "10.0", "10.0.4"),
		{Source: "dotnet-releases", Product: dotnetKey(t), Line: "8.0", Status: "unaffected"}}
	v := Vuln{CVE: "CVE-2026-26127", Published: day.Add(18 * time.Hour), NVDAnswered: true, Lines: rows, LineCovers: []LineCover{dotnetCover(t, day)},
		Affected: []Affected{dotnetNVD("9.0.0", "9.0.14"), dotnetNVD("10.0.0", "10.0.4")}}
	a, s, in, lr := dotnetJudge(t, "8.0.19", v)
	if lr.verdict != lineUnaffected || !lr.convention {
		t.Fatalf("convention: verdict %d convention %v", lr.verdict, lr.convention)
	}
	if m, _ := matchOne(a, s, in, v, false, nil, true, lineNow); m.gate == nil || len(m.gate.proofs) != 0 || m.gate.stop != CauseLineNotStated {
		t.Errorf("the convention is a proof: %+v", m.gate)
	}
	alone := v
	alone.Affected = nil
	if _, _, _, lr := dotnetJudge(t, "8.0.19", alone); lr.verdict != lineNone {
		t.Errorf("no other source names .NET: verdict %d", lr.verdict)
	}
	alone.LineCovers = []LineCover{dotnetCover(t, day)}
	alone.LineCovers[0].NeedsRanges = false
	if _, _, _, lr := dotnetJudge(t, "8.0.19", alone); lr.verdict != lineUnaffected {
		t.Errorf("without convention_needs_ranges the case proves nothing: verdict %d", lr.verdict)
	}
	stale := v
	stale.LineCovers = []LineCover{dotnetCover(t, day)}
	stale.LineCovers[0].Stale = true
	if _, _, _, lr := dotnetJudge(t, "8.0.19", stale); lr.verdict != lineNone {
		t.Errorf("a stale source's convention decided: %d", lr.verdict)
	}
	covered := v
	covered.Affected = append(covered.Affected, dotnetNVD("8.0.0", "8.0.25"))
	if _, _, _, lr := dotnetJudge(t, "8.0.19", covered); lr.verdict == lineUnaffected {
		t.Error("NVD covers 8.0.19, the convention still decided")
	}
}

// The rule that rules out a version past every affected one (pastAffected, INV-14y) never runs where a line source names a fix above
// the version on its own release line: a one-way fixed release states no verdict below its fix, so nothing else keeps the rule off
// (NVD's rows of CVE-2026-118747 end at 8.0.2 on 8.0, while Microsoft fixed 8.0 in 8.0.34). Read on a product of a vendor whose line
// a source states this way (Caddy, its line source made one-way here), so that nothing else keeps the rule off.
func TestPastAffected_LaterFixStated(t *testing.T) {
	t.Parallel()
	v := Vuln{CVE: "CVE-2026-118747", Published: dotnetDay, NVDAnswered: true, Vendor: "Microsoft", Product: ".NET",
		Affected: []Affected{dotnetNVD("8.0.0", "8.0.3")}, Lines: []LineRow{dotnetFixed(t, "8.0", "8.0.34")}, LineCovers: []LineCover{dotnetCover(t, dotnetDay)}}
	for _, tc := range []struct {
		ver  string
		want bool
	}{{"8.0.19", true}, {"8.0.33", true}, {"8.0.34", false}, {"9.0.10", false}} {
		_, s, in, _ := dotnetJudge(t, tc.ver, v)
		if got := laterFixStated(s, in, v); got != tc.want {
			t.Errorf("%s: later fix stated %v, want %v", tc.ver, got, tc.want)
		}
	}
	a := Asset{ID: "web", Name: "web.example.com", Software: []Software{nodeSW("22.12.0")}}
	s := a.Software[0]
	in := swInfoOn(s, a)
	key := nodeKey(t)
	node := Vuln{CVE: "CVE-2026-118747", Published: dotnetDay, NVDAnswered: true, Vendor: "Node.js", Product: "Node.js",
		Affected: []Affected{{CPE: "cpe:2.3:a:nodejs:node.js:*:*:*:*:*:*:*:*", Range: VersionRange{StartIncl: "18.0.0", EndExcl: "18.20.5"}}}}
	if _, _, ok := pastAffected(a, s, in, node, true, Match{}, outRuledOut); !ok {
		t.Fatal("the pair is not the rule's to begin with: the case proves nothing")
	}
	node.LineCovers = []LineCover{{Source: "dotnet-releases", Product: key, Name: "X", StatedAt: dotnetDay, Absent: "unknown", Rank: LineRankVendor, Listed: ListedFixedRelease}}
	node.Lines = []LineRow{{Source: "dotnet-releases", Product: key, Line: "22", Status: "fixed", Fixed: "22.13.0", Explicit: true}}
	if _, note, ok := pastAffected(a, s, in, node, true, Match{}, outRuledOut); ok {
		t.Errorf("a fix above the version on its line: ruled out: %s", note)
	}
	node.Lines[0].Fixed = "22.12.0"
	if _, _, ok := pastAffected(a, s, in, node, true, Match{}, outRuledOut); !ok {
		t.Error("a fix at the version kept the rule off")
	}
}

func nodeSW(version string) Software {
	return Software{ID: "node", Display: "Node.js", Vendor: "Node.js", Product: "Node.js", Version: version, Source: "agent"}
}

func nodeKey(t *testing.T) string {
	t.Helper()
	p, ok := productid.ByID("nodejs")
	if !ok {
		t.Fatal("no nodejs in the catalogue")
	}
	return p.Key
}

// A line read twice (.NET 6.0.16 beside 6.0.25, one id): the finding of the older reading came from NVD's range, so its origin is NVD's
// and its fix the update to 6.0.21, even though Microsoft's fix at 6.0.21 rules the line's effective reading 6.0.25 out.
func TestResolve_OriginOfTheReadingCompared(t *testing.T) {
	t.Parallel()
	v := Vuln{CVE: "CVE-2023-38180", Published: time.Date(2023, 8, 8, 0, 0, 0, 0, time.UTC), NVDAnswered: true,
		Affected: []Affected{dotnetNVD("6.0.0", "6.0.21")}, Lines: []LineRow{dotnetFixed(t, "6.0", "6.0.21")},
		LineCovers: []LineCover{dotnetCover(t, time.Date(2023, 8, 8, 0, 0, 0, 0, time.UTC))}}
	now, old := dotnetSW("6.0.25"), dotnetSW("6.0.16")
	a := Asset{ID: "app", Name: "app-01", OS: "Windows Server 2022", Software: []Software{now, old}}
	d := Detection{SoftwareID: now.ID, MatchedVersion: "6.0.16", RangeOrigin: RangeNVD}
	resolve(&d, a, deviceLines(a), v)
	if d.RangeOrigin != RangeNVD || d.Fix.Kind != FixUpdate || d.Fix.Version != "6.0.21" {
		t.Errorf("origin %q, fix %+v, want NVD's and an update to 6.0.21", d.RangeOrigin, d.Fix)
	}
}

// Microsoft's list names the release that fixes the CVE on the version's channel: the fix of a finding no range names a fix for. It
// names none for a version at or past that release, for a channel it does not list, or for a distribution's package, and a range that
// names a fix comes first.
func TestFixOf_DotnetListedRelease(t *testing.T) {
	t.Parallel()
	v := Vuln{CVE: "CVE-2026-58649", Published: dotnetDay, NVDAnswered: true, LineCovers: []LineCover{dotnetCover(t, dotnetDay)},
		Lines:    []LineRow{dotnetFixed(t, "8.0", "8.0.31"), dotnetFixed(t, "10.0", "10.0.12")},
		Affected: []Affected{{CPE: "cpe:2.3:a:microsoft:.net:11.0.0:preview1:*:*:*:*:*:*"}}}
	fixOf := func(v Vuln, s Software) Fix {
		return FixOf(Asset{ID: "app", Name: "app-01", OS: "Windows Server 2022", Software: []Software{s}}, s, v)
	}
	for ver, want := range map[string]Fix{
		"10.0.1":  {Kind: FixUpdate, Version: "10.0.12"},
		"8.0.19":  {Kind: FixUpdate, Version: "8.0.31"},
		"10.0.12": {Kind: FixUnknown},
		"9.0.3":   {Kind: FixUnknown},
	} {
		if got := fixOf(v, dotnetSW(ver)); got != want {
			t.Errorf("%s: %+v, want %+v", ver, got, want)
		}
	}
	ranged := v
	ranged.Affected = []Affected{dotnetNVD("10.0.0", "10.0.11")}
	if got := fixOf(ranged, dotnetSW("10.0.1")); got.Version != "10.0.11" {
		t.Errorf("a range that names a fix: %+v, want its release", got)
	}
	pkg := dotnetSW("10.0.1")
	pkg.Packaged, pkg.PkgVersion, pkg.PkgSource = true, "10.0.1-0ubuntu1", "dotnet10"
	a := Asset{ID: "app", Name: "app-01", OS: "Ubuntu 24.04", Software: []Software{pkg}}
	if f, ok := listedFix(a, pkg, v); ok {
		t.Errorf("a distribution's package: %+v, want no upstream release", f)
	}
}

// A finding the AI's reading opens names no fix of its own when the quote's bounds are not this product's; the vendor's list of what
// each release fixes gives it one.
func TestLineReading_TheListedReleaseIsTheFix(t *testing.T) {
	t.Parallel()
	const cve, quote = "CVE-2026-58649", "microsoft net100runtime: affected from 10.0.0 before 10.0.111, 10.0.400 [cna]"
	e := newEnv(t)
	e.inv.assets = map[string]AssetView{"app": {ID: "app", Hostname: ptr("app-01"), IP: "192.0.2.10", Kind: "server", Approved: true}}
	e.inv.match = map[string]Asset{"app": {ID: "app", Name: "app-01", OS: "Windows Server 2022", Software: []Software{dotnetSW("10.0.1")}}}
	e.feeds.vulns = []Vuln{{CVE: cve, Published: dotnetDay, NVDAnswered: true, Origin: RangeNVD, LineCovers: []LineCover{dotnetCover(t, dotnetDay)},
		Lines:    []LineRow{dotnetFixed(t, "10.0", "10.0.12")},
		Affected: []Affected{{CPE: "cpe:2.3:a:microsoft:.net:11.0.0:preview1:*:*:*:*:*:*"}}}}
	e.feeds.unlisted = map[string]bool{cve: true}
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	e.svc.SetChecker(&fakeChecker{budget: ReadBudget{Auto: true}, pages: map[string][]FetchedPage{},
		verdicts: map[string]ProposeVerdict{cve + "|10.0.1": {Status: StatementAffected, Line: "10.0", InferredFrom: "microsoft net100runtime", Quote: quote,
			Reason: "Microsoft lists the runtime as affected from 10.0.0."}},
		records: map[string]CVERecordText{cve: {Description: "Origin validation error in .NET.", Rows: []RecordRow{{Vendor: "microsoft", Product: "net100runtime", Text: quote}}}}})
	runCheck(t, e)
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM fnd_finding WHERE cve = '` + cve + `' AND range_origin = 'ai_read' AND state = 'open'`); n != 1 {
		t.Fatalf("%d findings the AI's reading opened, want 1", n)
	}
	if n := e.count(`SELECT count(*) FROM fnd_finding WHERE cve = '` + cve + `' AND fix_kind = 'update' AND fix_version = '10.0.12'`); n != 1 {
		t.Error("the finding does not name 10.0.12, the release Microsoft's list says fixes it")
	}
}
