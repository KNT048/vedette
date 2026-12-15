package findings

import (
	"cmp"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	catalogdata "github.com/knt048/vedette/content/catalog"
	"github.com/knt048/vedette/core/productid"
	"github.com/knt048/vedette/core/versionscheme"
)

// lineNow is the day the line tests match on; lineCVEDay the day the CVE was published.
var (
	lineNow    = time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	lineCVEDay = time.Date(2026, 10, 14, 0, 0, 0, 0, time.UTC)
)

// nodeLineSupport is endoflife.date's support of the Node.js lines the cases read (cut to facts, 27 Nov 2026).
var nodeLineSupport = []LineSupport{
	{Source: "endoflife-date", Product: "node.js|node.js", Line: "20", Released: time.Date(2023, 4, 18, 0, 0, 0, 0, time.UTC), AssessedUntil: time.Date(2026, 4, 30, 0, 0, 0, 0, time.UTC)},
	{Source: "endoflife-date", Product: "node.js|node.js", Line: "22", Released: time.Date(2024, 4, 24, 0, 0, 0, 0, time.UTC), AssessedUntil: time.Date(2027, 4, 30, 0, 0, 0, 0, time.UTC)},
	{Source: "endoflife-date", Product: "node.js|node.js", Line: "26", Released: time.Date(2026, 5, 5, 0, 0, 0, 0, time.UTC)},
}

func nodeRow(version string) Software {
	return Software{ID: "node", Display: "Node.js", Vendor: "Node.js", Product: "Node.js", Version: version, Source: "agent"}
}

// The release-line verdict (M-13) over every verdict × what NVD says × a stale source × an exploited CVE. Only the vendor's explicit
// rows (affected, fixed, unaffected) and its fresh convention change the decision; a line the vendor no longer assesses, or whose
// status is hidden, gives the same answer as without the line source (the CVE record's own statement decides). An explicit "not
// affected" yields to an NVD row that names the line itself; the convention yields to any NVD row that covers the version.
func TestLineJudge_EveryVerdict(t *testing.T) {
	t.Parallel()
	const cve = "CVE-2026-105481"
	cover := LineCover{Source: "nodejs-security-wg", Product: "node.js|node.js", Ref: "https://nodejs.org/en/blog/vulnerability/october-2026-security-releases",
		Name: "The Node.js security team", StatedAt: lineCVEDay, Absent: AbsentUnaffectedIfSupported}
	row := func(line, status, fixed string) LineRow {
		return LineRow{Source: cover.Source, Product: cover.Product, Line: line, Status: status, Fixed: fixed, Explicit: true}
	}
	verdicts := []struct {
		name    string
		version string
		rows    []LineRow
		want    lineVerdict
	}{
		{"affected", "22.19.0", []LineRow{row("22", "affected", "22.23.4"), row("26", "affected", "26.12.1")}, lineAffected},
		{"fixed", "22.24.0", []LineRow{row("22", "affected", "22.23.4")}, lineFixed},
		{"explicit unaffected", "22.19.0", []LineRow{row("22", "unaffected", "")}, lineUnaffected},
		{"convention unaffected", "22.19.0", []LineRow{row("26", "affected", "26.12.1")}, lineUnaffected},
		{"not assessed", "20.10.0", []LineRow{row("22", "affected", "22.23.4"), row("26", "affected", "26.12.1")}, lineNotAssessed},
		{"hidden", "22.19.0", []LineRow{row("22", "hidden", "")}, lineHidden},
		{"platform limited", "22.19.0", []LineRow{{Source: cover.Source, Product: cover.Product, Line: "22", Status: "affected", Fixed: "22.23.4", Explicit: true, Platforms: []string{"win32"}}}, lineNone},
	}
	nvd := []struct {
		name string
		rows []Affected
	}{
		{"no NVD rows", nil},
		{"NVD names the line", []Affected{{CPE: "cpe:2.3:a:nodejs:node.js:*:*:*:*:*:*:*:*", Range: VersionRange{StartIncl: "22.0.0", EndExcl: "22.30.0"}}}},
		{"NVD ends on the line", []Affected{{CPE: "cpe:2.3:a:nodejs:node.js:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: "22.30.0"}}}},
		{"NVD passes through", []Affected{{CPE: "cpe:2.3:a:nodejs:node.js:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: "30.0.0"}}}},
		{"NVD lists another line", []Affected{{CPE: "cpe:2.3:a:nodejs:node.js:26.3.0:*:*:*:*:*:*:*"}}},
	}
	for _, vc := range verdicts {
		for _, nc := range nvd {
			for _, stale := range []bool{false, true} {
				for _, exploited := range []bool{false, true} {
					name := fmt.Sprintf("%s/%s/stale=%v/exploited=%v", vc.name, nc.name, stale, exploited)
					c := cover
					c.Stale = stale
					v := Vuln{CVE: cve, Published: lineCVEDay, Affected: nc.rows, NVDAnswered: true, Lines: vc.rows, LineCovers: []LineCover{c}, LineSupport: nodeLineSupport}
					if exploited {
						v.Vendor, v.Product, v.Source = "Node.js", "Node.js", "cisa-kev"
					}
					base := v
					base.Lines, base.LineCovers, base.LineSupport = nil, nil, nil
					a := Asset{ID: "dev", Name: "dev.example.com", Software: []Software{nodeRow(vc.version)}}
					s := a.Software[0]
					in := swInfoOn(s, a)
					run := func(v Vuln) outcome {
						var key []identity
						if exploited {
							key = keyIDs(v)
						}
						_, out := matchOne(a, s, in, v, exploited, key, true, lineNow)
						return out
					}
					got, without := run(v), run(base)
					lr := lineJudge(a, s, in, v)
					want := without // the verdicts that decide nothing, and the decisions an NVD row overrides
					wantVerdict := vc.want
					switch vc.want {
					case lineAffected:
						want = outMatch
					case lineFixed, lineUnaffected:
						overridden := nc.name == "NVD names the line" || nc.name == "NVD ends on the line" || vc.name == "convention unaffected" && (nc.name == "NVD passes through" || stale)
						if overridden {
							wantVerdict = lineNone
						} else {
							want = outNotAffected
						}
					}
					if lr.verdict != wantVerdict {
						t.Errorf("%s: verdict %d, want %d", name, lr.verdict, wantVerdict)
					}
					if got != want {
						t.Errorf("%s: outcome %v, want %v (without the line source: %v)", name, got, want, without)
					}
				}
			}
		}
	}
}

// A finding a vendor's line statement decided names the vendor, its fix of the line, and the line source as the origin of its range;
// a CVE the vendor's convention rules out says why in the closing sentence.
func TestLineJudge_EvidenceFixAndOrigin(t *testing.T) {
	t.Parallel()
	cover := LineCover{Source: "nodejs-security-wg", Product: "node.js|node.js", Ref: "https://nodejs.org/en/blog/vulnerability/october-2026-security-releases",
		Name: "The Node.js security team", StatedAt: lineCVEDay, Absent: AbsentUnaffectedIfSupported}
	v := Vuln{CVE: "CVE-2026-105481", Published: lineCVEDay, NVDAnswered: true, LineCovers: []LineCover{cover}, LineSupport: nodeLineSupport,
		Lines: []LineRow{{Source: cover.Source, Product: cover.Product, Line: "22", Status: "affected", Fixed: "22.23.4", Explicit: true}}}
	a := Asset{ID: "dev", Name: "dev.example.com", Software: []Software{nodeRow("22.19.0")}}
	res := MatchAsset(a, []Vuln{v}, nil, lineNow)
	if len(res.New) != 1 {
		t.Fatalf("matches = %+v", res)
	}
	if s := res.New[0].Evidence.Summary; !strings.Contains(s, "Node.js security team fixed CVE-2026-105481 in 22.23.4 for release line 22") {
		t.Errorf("evidence = %q", s)
	}
	if f := FixOf(a, a.Software[0], v); f.Kind != FixUpdate || f.Version != "22.23.4" {
		t.Errorf("fix = %+v", f)
	}
	d := Detection{SoftwareID: "node", Basis: DetectDeviceVersion}
	resolve(&d, a, map[string]line{"node": {sw: a.Software[0]}}, v)
	if d.RangeOrigin != RangeVendorLine {
		t.Errorf("range origin = %q", d.RangeOrigin)
	}
	v.Lines[0].Line = "26"
	have := map[string]bool{v.CVE: true}
	res = MatchAsset(a, []Vuln{v}, have, lineNow)
	if len(res.NotAffected) != 1 || !strings.Contains(res.NotAffected[0].Evidence.Summary, "a line it supported then and does not list is not affected") {
		t.Errorf("not affected = %+v", res.NotAffected)
	}
}

// An NVD row that covers the version and names the device's release line keeps the finding even when another NVD row that only passes
// through the line (and ends later) covers it too: the vendor's "fixed" on the line yields to the row naming the line, whichever row
// explains the finding best.
func TestLineJudge_NVDNamesLineBesideAPassingRow(t *testing.T) {
	t.Parallel()
	cover := LineCover{Source: "nodejs-security-wg", Product: "node.js|node.js", StatedAt: lineCVEDay, Absent: AbsentUnaffectedIfSupported}
	v := Vuln{CVE: "CVE-2026-105481", Published: lineCVEDay, NVDAnswered: true, LineCovers: []LineCover{cover}, LineSupport: nodeLineSupport,
		Lines: []LineRow{{Source: cover.Source, Product: cover.Product, Line: "22", Status: "affected", Fixed: "22.23.4", Explicit: true}},
		Affected: []Affected{
			{CPE: "cpe:2.3:a:nodejs:node.js:*:*:*:*:*:*:*:*", Range: VersionRange{StartIncl: "20.0.0", EndExcl: "30.0.0"}},  // passes through line 22
			{CPE: "cpe:2.3:a:nodejs:node.js:*:*:*:*:*:*:*:*", Range: VersionRange{StartIncl: "22.0.0", EndExcl: "22.30.0"}}, // names line 22
		}}
	a := Asset{ID: "dev", Name: "dev.example.com", Software: []Software{nodeRow("22.24.0")}}
	s := a.Software[0]
	in := swInfoOn(s, a)
	if lr := lineJudge(a, s, in, v); lr.decides() {
		t.Errorf("verdict %d decides, want none: an NVD row names line 22 and covers 22.24.0", lr.verdict)
	}
	if res := MatchAsset(a, []Vuln{v}, nil, lineNow); len(res.New) != 1 {
		t.Errorf("matches = %+v, want the finding NVD's row on line 22 states", res)
	}
}

// partsCover is Oracle's CSAF cover of a July 2026 CVE it places in one part of Java, as feeds gives it: limited to Oracle's builds,
// with how the shipped line-sources.json names the part and the builds it knows to ship none of it (so a change of that data is tested
// here too).
func partsCover(part string) LineCover {
	var f struct {
		Sources []struct {
			Source string `json:"source"`
			CSAF   map[string]struct {
				Parts map[string]struct {
					Name       string `json:"name"`
					Ref        string `json:"ref"`
					AbsentFrom []struct {
						Build    string `json:"build"`
						FromLine string `json:"from_line"`
						Ref      string `json:"ref"`
					} `json:"absent_from"`
				} `json:"parts"`
			} `json:"csaf"`
		} `json:"sources"`
	}
	if err := json.Unmarshal(catalogdata.LineSources, &f); err != nil {
		panic(err)
	}
	c := oracleCover
	c.OnlyBuilds = []string{"Oracle"}
	for _, s := range f.Sources {
		if p, ok := s.CSAF["openjdk"].Parts[part]; ok && s.Source == c.Source {
			c.Parts = []string{p.Name}
			for _, a := range p.AbsentFrom {
				c.AbsentFrom = append(c.AbsentFrom, LineAbsence{Build: a.Build, FromLine: a.FromLine, Refs: []string{cmp.Or(a.Ref, p.Ref)}})
			}
		}
	}
	if len(c.AbsentFrom) == 0 {
		panic("line-sources.json names no build without " + part)
	}
	return c
}

// partsRows are Java lines of every build the catalogue names, one release of each line the build is reported with, by the names the
// agents report (an unknown build: no name tells it; OpenJDK: a build named for OpenJDK alone).
var partsRows = []struct {
	name string
	sw   Software
}{
	{"Oracle 8", javaRow("Java 8 Update 401 (64-bit)", "8.0.4010.10")},
	{"Oracle 21", javaRow("Java(TM) SE Development Kit 21.0.7 (64-bit)", "21.0.7")},
	{"Temurin 8", javaRow("Eclipse Temurin JDK with Hotspot 8u482-b08 (x64)", "1.8.0_482")},
	{"Temurin 21", javaRow("Eclipse Temurin JDK with Hotspot 21.0.7+6 (x64)", "21.0.7")},
	{"Zulu 8", javaRow("Zulu JDK 8.84 (1.8.0_482)", "1.8.0_482")},
	{"Zulu 21", javaRow("Zulu JDK 21.42 (21.0.7)", "21.0.7")},
	{"Corretto 8", javaRow("Amazon Corretto 8.482.08.1", "1.8.0_482")},
	{"Corretto 11", javaRow("Amazon Corretto 11.0.27.6.1", "11.0.27")},
	{"Corretto 21", javaRow("Amazon Corretto 21.0.7.6.1", "21.0.7")},
	{"Microsoft 21", javaRow("Microsoft Build of OpenJDK with Hotspot 21.0.7+6 (x64)", "21.0.7")},
	{"Liberica 21", javaRow("Liberica JDK Full 21.0.7+9", "21.0.7")},
	{"Semeru 21", javaRow("IBM Semeru Runtime Open Edition 21.0.7+6", "21.0.7")},
	{"Red Hat 21", javaRow("Red Hat build of OpenJDK 21.0.7+6", "21.0.7")},
	{"OpenJDK 21", javaRow("OpenJDK 21.0.7", "21.0.7")},
	{"unknown 21", javaRow("Java SE", "21.0.7")},
}

// A CVE Oracle places in parts of Java only some builds ship (JavaFX in Java 8; its installer on every line), over every build the
// catalogue names and a release of each line: a build known to ship none of the parts (line-sources.json: JavaFX is in no Temurin
// build and in no Corretto build from line 11 on; Oracle's installer is in no build of OpenJDK's source) is not affected, whatever its
// line. Oracle's own build is decided by Oracle's rows as before. Zulu and Liberica (their FX and Full builds ship JavaFX), Corretto 8,
// Microsoft, Semeru and Red Hat for JavaFX (no source states it), a build named for OpenJDK alone and one no name tells get the answer
// they get without the line source.
func TestLineJudge_PartsTheBuildDoesNotShip(t *testing.T) {
	t.Parallel()
	fxRows := []LineRow{oracleRow("8", "affected", "1.8.0_491", true), oracleRow("11", "unaffected", "", false), oracleRow("21", "unaffected", "", false)}
	installRows := []LineRow{oracleRow("8", "affected", "1.8.0_491", true), oracleRow("11", "affected", "11.0.31", true), oracleRow("21", "affected", "21.0.11", true)}
	for _, st := range []struct {
		name, part, cve string
		rows            []LineRow
		oracle21        lineVerdict
		closed          []string
	}{
		{"JavaFX in Java 8", "JavaFX", "CVE-2026-21947", fxRows, lineUnaffected, []string{"Temurin 8", "Temurin 21", "Corretto 11", "Corretto 21"}},
		{"the installer on every line", "Install", "CVE-2026-62574", installRows, lineAffected,
			[]string{"Temurin 8", "Temurin 21", "Zulu 8", "Zulu 21", "Corretto 8", "Corretto 11", "Corretto 21", "Microsoft 21", "Liberica 21", "Semeru 21", "Red Hat 21"}},
	} {
		v := Vuln{CVE: st.cve, Published: oracleDay, NVDAnswered: true, Lines: st.rows, LineCovers: []LineCover{partsCover(st.part)}}
		for _, r := range partsRows {
			a := Asset{ID: "pc", Name: "pc.example.com", Software: []Software{r.sw}}
			s := a.Software[0]
			in := swInfoOn(s, a)
			want, notShipped := lineNone, slices.Contains(st.closed, r.name)
			switch {
			case notShipped:
				want = lineUnaffected
			case r.name == "Oracle 8":
				want = lineAffected
			case r.name == "Oracle 21":
				want = st.oracle21
			}
			lr := lineJudge(a, s, in, v)
			if lr.verdict != want || (len(lr.parts) > 0) != notShipped {
				t.Errorf("%s, %s: verdict %d with parts %v, want %d (not shipped: %v)", st.name, r.name, lr.verdict, lr.parts, want, notShipped)
			}
			base := v
			base.Lines, base.LineCovers = nil, nil
			_, out := matchOne(a, s, in, base, false, nil, true, lineNow)
			switch want {
			case lineAffected:
				out = outMatch
			case lineUnaffected:
				out = outNotAffected
			}
			if _, got := matchOne(a, s, in, v, false, nil, true, lineNow); got != out {
				t.Errorf("%s, %s: outcome %v, want %v", st.name, r.name, got, out)
			}
		}
	}
}

// The sentence of a build that does not ship the parts names where Oracle places the CVE (Oracle's own part as Oracle's, with its
// advisory) and that the build includes none of them (from the line the fact holds from, with the page that states it). It never says
// Oracle states the build or the version not affected.
func TestLineJudge_PartsTexts(t *testing.T) {
	t.Parallel()
	fx := Vuln{CVE: "CVE-2026-21947", Published: oracleDay, NVDAnswered: true, Lines: []LineRow{oracleRow("8", "affected", "1.8.0_491", true)}, LineCovers: []LineCover{partsCover("JavaFX")}}
	install := Vuln{CVE: "CVE-2026-62574", Published: oracleDay, NVDAnswered: true, Lines: []LineRow{oracleRow("21", "affected", "21.0.11", true)}, LineCovers: []LineCover{partsCover("Install")}}
	for _, c := range []struct {
		v    Vuln
		sw   Software
		want string
	}{
		{fx, javaRow("Eclipse Temurin JDK with Hotspot 21.0.7+6 (x64)", "21.0.7"), "Not affected: Oracle places CVE-2026-21947 in JavaFX (https://www.oracle.com/security-alerts/cpujul2026.html), " +
			"which Temurin builds of Java do not include (https://adoptium.net/docs/migration/). Vedette closed this by itself and reopens it if a later match says the device is affected."},
		{fx, javaRow("Amazon Corretto 21.0.7.6.1", "21.0.7"), "which Corretto builds of Java release line 11 and later do not include (https://aws.amazon.com/corretto/faqs/)."},
		{install, javaRow("Zulu JDK 21.42 (21.0.7)", "21.0.7"), "Not affected: Oracle places CVE-2026-62574 in Oracle's installer (https://www.oracle.com/security-alerts/cpujul2026.html), " +
			"which Zulu builds of Java do not include (https://blogs.oracle.com/java/post/oracle-jdk-releases-for-java-11-and-later)."},
	} {
		a := Asset{ID: "pc", Name: "pc.example.com", Software: []Software{c.sw}}
		res := MatchAsset(a, []Vuln{c.v}, map[string]bool{c.v.CVE: true}, lineNow)
		if len(res.NotAffected) != 1 || !strings.Contains(res.NotAffected[0].Evidence.Summary, c.want) || strings.Contains(res.NotAffected[0].Evidence.Summary, "is not affected") {
			t.Errorf("%s: not affected %+v, want %q", c.sw.Display, res.NotAffected, c.want)
		}
	}
	// two parts: both named, the pages of the build fact each
	lr := lineRead{product: productid.Product{Display: "Java"}, ver: "21.0.7", cover: LineCover{Name: "Oracle", Ref: "https://www.oracle.com/a"},
		parts: []string{"Oracle's installer", "Oracle's Java plugin", "JavaFX"}, absence: LineAbsence{Build: "Temurin", Refs: []string{"https://openjdk.org/", "https://adoptium.net/docs/migration/"}}}
	if got, want := notShippedSaid(lr, "CVE-2026-1"), "Oracle places CVE-2026-1 in Oracle's installer, Oracle's Java plugin and JavaFX (https://www.oracle.com/a), which Temurin builds of Java do not include (https://openjdk.org/, https://adoptium.net/docs/migration/)"; got != want {
		t.Errorf("sentence %q, want %q", got, want)
	}
}

// Parts the build does not ship close nothing another source contradicts: where NVD's ranges cover the version (as they hold any
// convention), or another line source states it affected (the affected side wins), the finding stays open with both named in a sentence
// of its own that never puts "not affected" in Oracle's mouth. A statement that names no parts decides nothing for a build it is not
// limited to: the OpenJDK advisories' statement leaves Oracle's own Java 17 as it was.
func TestLineJudge_PartsHeldByAnotherSource(t *testing.T) {
	t.Parallel()
	temurin := javaRow("Eclipse Temurin JDK with Hotspot 21.0.7+6 (x64)", "21.0.7")
	fx := Vuln{CVE: "CVE-2023-41993", Published: oracleDay, NVDAnswered: true, Lines: []LineRow{oracleRow("8", "affected", "1.8.0_491", true)}, LineCovers: []LineCover{partsCover("JavaFX")}}
	const said = "Oracle places CVE-2023-41993 in JavaFX (https://www.oracle.com/security-alerts/cpujul2026.html), which Temurin builds of Java do not include (https://adoptium.net/docs/migration/); "
	for _, exploited := range []bool{false, true} {
		nvd := fx
		nvd.Affected = []Affected{{CPE: "cpe:2.3:a:oracle:jdk:*:*:*:*:*:*:*:*", Range: VersionRange{StartIncl: "21.0.0", EndIncl: "21.0.7"}}}
		ojdk := fx
		ojdk.LineCovers = append(slices.Clone(fx.LineCovers), openjdkCover)
		ojdk.Lines = append(slices.Clone(fx.Lines), LineRow{Source: openjdkCover.Source, Product: openjdkCover.Product, Line: "21", Status: "affected", LastAffected: "21.0.11", Explicit: true})
		for _, c := range []struct {
			name, clash string
			v           Vuln
			verdict     lineVerdict
		}{
			{"NVD lists the version", said + "according to NVD, version 21.0.7 is affected.", nvd, lineNone},
			{"the OpenJDK advisories list it", said + "according to the OpenJDK Vulnerability Group, version 21.0.7 is affected.", ojdk, lineAffected},
		} {
			v := c.v
			if exploited {
				v.Vendor, v.Product, v.Source = "Oracle", "Java SE", "cisa-kev"
			}
			a := Asset{ID: "pc", Name: "pc.example.com", Software: []Software{temurin}}
			s := a.Software[0]
			lr := lineJudge(a, s, swInfoOn(s, a), v)
			if lr.verdict != c.verdict || !strings.HasPrefix(lr.clash, c.clash) || strings.Contains(lr.clash, "According to Oracle") {
				t.Errorf("%s, exploited=%v: verdict %d, clash %q", c.name, exploited, lr.verdict, lr.clash)
			}
			res := MatchAsset(a, []Vuln{v}, map[string]bool{v.CVE: true}, lineNow) // the open finding: still matched, never closed
			if len(res.Existing) != 1 || len(res.NotAffected) != 0 || !strings.Contains(res.Existing[0].Evidence.Summary, c.clash) {
				t.Errorf("%s, exploited=%v: matched %+v, not affected %+v", c.name, exploited, res.Existing, res.NotAffected)
			}
		}
	}
	// NVD's one exact release: held all the same (decides nothing, the answer without the line source), with the sentence ready
	exact := fx
	exact.Affected = []Affected{{CPE: "cpe:2.3:a:oracle:jdk:21.0.7:*:*:*:*:*:*:*"}}
	{
		a := Asset{ID: "pc", Name: "pc.example.com", Software: []Software{temurin}}
		s := a.Software[0]
		in := swInfoOn(s, a)
		base := exact
		base.Lines, base.LineCovers = nil, nil
		_, without := matchOne(a, s, in, base, false, nil, true, lineNow)
		if lr := lineJudge(a, s, in, exact); lr.verdict != lineNone || !strings.HasPrefix(lr.clash, said) {
			t.Errorf("NVD's exact release: verdict %d, clash %q", lr.verdict, lr.clash)
		}
		if _, got := matchOne(a, s, in, exact, false, nil, true, lineNow); got != without {
			t.Errorf("NVD's exact release: outcome %v, want %v", got, without)
		}
	}
	// the OpenJDK advisories limit every statement to builds of OpenJDK's source and name no parts: Oracle's Java 17 is told nothing
	v := Vuln{CVE: "CVE-2026-91001", Published: openjdkDay, NVDAnswered: true, LineCovers: []LineCover{openjdkCover},
		Lines: []LineRow{{Source: openjdkCover.Source, Product: openjdkCover.Product, Line: "17", Status: "affected", LastAffected: "17.0.19", Explicit: true}}}
	a := Asset{ID: "pc", Name: "pc.example.com", Software: []Software{javaRow("Java(TM) SE Development Kit 17.0.21 (64-bit)", "17.0.21")}}
	s := a.Software[0]
	in := swInfoOn(s, a)
	base := v
	base.Lines, base.LineCovers = nil, nil
	_, without := matchOne(a, s, in, base, false, nil, true, lineNow)
	if lr := lineJudge(a, s, in, v); lr.verdict != lineNone || len(lr.parts) > 0 {
		t.Errorf("Oracle 17 under the OpenJDK advisories: verdict %d, parts %v", lr.verdict, lr.parts)
	}
	if _, got := matchOne(a, s, in, v, false, nil, true, lineNow); got != without {
		t.Errorf("Oracle 17 under the OpenJDK advisories: outcome %v, want %v", got, without)
	}
}

// The rows hold parts the build does not ship wherever the matcher reads them as affected, not only where their ranges cover the
// version: NVD writes Oracle's newest affected release of a train as one exact release (cpe:...:oracle:jre:1.8.0:update491), which the
// Java scheme reads as the whole train up to it (oracleTrains), so Temurin's 8u482 gets the answer it gets without the line source
// (a finding where the exploited list names the product, with both named; never a close); its 8u495, past the train NVD lists, is told
// nothing by the rows and is not affected. The record's own rows in the product's scheme hold the same way.
func TestLineJudge_PartsHeldByTheRowsInTheScheme(t *testing.T) {
	t.Parallel()
	jfx := Vuln{CVE: "CVE-2023-41993", Published: oracleDay, NVDAnswered: true, Lines: []LineRow{oracleRow("8", "affected", "1.8.0_491", true)}, LineCovers: []LineCover{partsCover("JavaFX")}}
	nvd := jfx
	nvd.Affected = []Affected{{CPE: "cpe:2.3:a:oracle:jre:1.8.0:update491:*:*:*:*:*:*"}}
	span, ok := versionscheme.Java.Span("1.8.0", "", "1.8.0_491")
	if !ok {
		t.Fatal("the record's span does not read")
	}
	record := jfx
	record.Schemed = []SchemedRange{{Product: "oracle|java se", Scheme: versionscheme.Java, Span: span, Origin: RangeCNA, VendorCNA: true}}
	const said = "Oracle places CVE-2023-41993 in JavaFX (https://www.oracle.com/security-alerts/cpujul2026.html), which Temurin builds of Java do not include (https://adoptium.net/docs/migration/); "
	for _, c := range []struct {
		name, display, ver string
		v                  Vuln
		clash              string // "": not held, the parts decide
	}{
		{"NVD's 8u491 over Temurin 8u482", "Eclipse Temurin JDK with Hotspot 8u482-b08 (x64)", "1.8.0_482", nvd, said + "according to NVD, version 1.8.0_482 is affected."},
		{"NVD's 8u491 under Temurin 8u495", "Eclipse Temurin JDK with Hotspot 8u495-b07 (x64)", "1.8.0_495", nvd, ""},
		{"the record's train 8 up to 8u491 over Temurin 8u482", "Eclipse Temurin JDK with Hotspot 8u482-b08 (x64)", "1.8.0_482", record, said + "according to the CVE.org record, version 1.8.0_482 is affected."},
		{"the record's train 8 up to 8u491 under Temurin 8u495", "Eclipse Temurin JDK with Hotspot 8u495-b07 (x64)", "1.8.0_495", record, ""},
	} {
		for _, exploited := range []bool{false, true} {
			v := c.v
			if exploited {
				v.Vendor, v.Product, v.Source = "Oracle", "Java SE", "cisa-kev"
			}
			a := Asset{ID: "pc", Name: "pc.example.com", Software: []Software{javaRow(c.display, c.ver)}}
			s := a.Software[0]
			in := swInfoOn(s, a)
			lr := lineJudge(a, s, in, v)
			base := v
			base.Lines, base.LineCovers = nil, nil
			_, without := matchOne(a, s, in, base, exploited, keyIDs(base), true, lineNow)
			m, got := matchOne(a, s, in, v, exploited, keyIDs(v), true, lineNow)
			if c.clash == "" {
				if lr.verdict != lineUnaffected || len(lr.parts) == 0 || got != outNotAffected {
					t.Errorf("%s, exploited=%v: verdict %d, parts %v, outcome %v, want not affected", c.name, exploited, lr.verdict, lr.parts, got)
				}
				continue
			}
			if lr.verdict != lineNone || lr.clash != c.clash+" Vedette does not close a finding on its own data when another source disagrees, so this stays open until someone checks it." {
				t.Errorf("%s, exploited=%v: verdict %d, clash %q", c.name, exploited, lr.verdict, lr.clash)
			}
			if got != without || exploited && (got != outMatch || !strings.Contains(m.Evidence.Summary, c.clash)) {
				t.Errorf("%s, exploited=%v: outcome %v (%q), without the line source %v", c.name, exploited, got, m.Evidence.Summary, without)
			}
			if res := MatchAsset(a, []Vuln{v}, map[string]bool{v.CVE: true}, lineNow); len(res.NotAffected) != 0 {
				t.Errorf("%s, exploited=%v: closed %+v", c.name, exploited, res.NotAffected)
			}
		}
	}
}
