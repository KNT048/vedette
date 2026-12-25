package findings

import (
	"testing"
)

// A row of another edition than the line's own rules the line out only when the CVE's rows of that product also speak for the line's
// own edition. When they name the other edition alone, they say nothing about this build, in either direction: the row is not set
// aside as "about another build" (which would close the pair) and the version it compares is no proof either. The rule is read from
// the rows, whatever the product: here a product no audit names, with the edition the box derived for the line.
func TestInstallAttrs_AnEditionTheRowsDoNotNameIsNotRuledOut(t *testing.T) {
	t.Parallel()
	const (
		plain = "cpe:2.3:a:examplesoft:lanternview:*:*:*:*:-:*:*:*"
		esr   = "cpe:2.3:a:examplesoft:lanternview:*:*:*:*:esr:*:*:*"
	)
	row := func(cpe, start, end string) Affected {
		return Affected{CPE: cpe, Range: VersionRange{StartIncl: start, EndExcl: end}}
	}
	esrBuild := installAttrs{edition: mozillaESR, esrLine: 35}
	plainBuild := installAttrs{edition: mozillaPlain}
	for _, tc := range []struct {
		name    string
		at      installAttrs
		rows    []Affected
		judged  int  // the index of the row judged
		applies bool // judge keeps the row (pinned or not)
		unknown bool // the row says nothing about the build: neither inside nor outside
	}{
		{"ESR build, normal-release rows only", esrBuild, []Affected{row(plain, "", "50.0")}, 0, true, true},
		// ESR 35 branched from release 35.0, after the normal release's fix on 30: the row reads as for the normal release
		{"ESR build, a normal-release fix on an earlier major", esrBuild, []Affected{row(plain, "", "30.0")}, 0, true, false},
		// a fix on the ESR line's own major may have come after the ESR branched: still unknown, inside or past it
		{"ESR build, a normal-release fix on its own major, past it", esrBuild, []Affected{row(plain, "", "35.1.0")}, 0, true, true},
		{"ESR build, a normal-release fix on a later major", esrBuild, []Affected{row(plain, "", "36.0")}, 0, true, true},
		// the last affected release, no fix: unknown
		{"ESR build, a normal-release row with an included end", esrBuild, []Affected{{CPE: plain, Range: VersionRange{EndIncl: "30.0"}}}, 0, true, true},
		// a normal-release row for another system does not apply to a desktop build whatever its edition
		{"ESR build on Windows, a normal-release row for Android", installAttrs{edition: mozillaESR, esrLine: 35, platform: "windows"},
			[]Affected{row("cpe:2.3:a:examplesoft:lanternview:*:*:*:*:-:android:*:*", "", "50.0")}, 0, false, false},
		{"ESR build, an ESR row spans its line", esrBuild, []Affected{row(plain, "", "50.0"), row(esr, "35.0", "35.6.0")}, 0, false, false},
		{"ESR build, ESR rows of other lines only", esrBuild, []Affected{row(plain, "", "50.0"), row(esr, "45.0", "45.2.0")}, 0, true, true},
		// the CVE states its ESR lines: a version past the normal release's row is read by that row, as an end-of-life line always was
		{"ESR build, ESR rows of other lines, past the normal row", esrBuild, []Affected{row(plain, "", "30.0"), row(esr, "45.0", "45.2.0")}, 0, true, false},
		{"normal build, ESR rows only", plainBuild, []Affected{row(esr, "", "40.6.0")}, 0, true, true},
		{"normal build, ESR row the version is past", plainBuild, []Affected{row(esr, "", "20.0")}, 0, true, true},
		{"normal build, a normal-release row too", plainBuild, []Affected{row(esr, "", "40.6.0"), row(plain, "", "50.0")}, 0, false, false},
		{"normal build, a row of every edition too", plainBuild, []Affected{row(esr, "", "40.6.0"), row("cpe:2.3:a:examplesoft:lanternview:*:*:*:*:*:*:*:*", "", "50.0")}, 0, false, false},
	} {
		v := Vuln{CVE: "CVE-2099-0401", Affected: tc.rows}
		sib := siblingsOf(&v)
		c, err := tc.rows[tc.judged].cpe()
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := tc.at.judge(c, tc.rows[tc.judged].Range, CPE{}, false, sib); ok != tc.applies {
			t.Errorf("%s: judge keeps the row = %v, want %v", tc.name, ok, tc.applies)
		}
		in := swInfo{install: tc.at}
		ver := "35.2.0"
		if tc.at.edition == mozillaPlain {
			ver = "35.0"
		}
		t1, _ := in.eval(c, tc.rows[tc.judged], ver, sib)
		if got := t1 == Unknown; got != tc.unknown {
			t.Errorf("%s: %s read as %v, want unknown = %v", tc.name, ver, t1, tc.unknown)
		}
	}
}

// NVD's rows of seven Mozilla CVEs name the normal release only ("-" in sw_edition), while each record's own text states a fix on an
// ESR line too ("fixed in Firefox 150.0.3, Firefox ESR 115.36, Firefox ESR 140.11, and Thunderbird 140.11"). An ESR build of a line
// those rows do not speak for (Firefox ESR 128.11.0, Thunderbird 115.9.0) is not proved unaffected by them: each pair is asked, the
// edition known and the line unlisted, and none is closed.
func TestMatchAsset_ESRBuildsAreNotClosedByNormalReleaseRows(t *testing.T) {
	t.Parallel()
	ff := func(end string) Affected {
		return Affected{CPE: "cpe:2.3:a:mozilla:firefox:*:*:*:*:-:*:*:*", Range: VersionRange{EndExcl: end}}
	}
	tb := func(end string) Affected {
		return Affected{CPE: "cpe:2.3:a:mozilla:thunderbird:*:*:*:*:-:*:*:*", Range: VersionRange{EndExcl: end}}
	}
	cve := func(id string, aff ...Affected) Vuln {
		return Vuln{CVE: id, NVDAnswered: true, Published: uncNew, Affected: aff}
	}
	vulns := []Vuln{
		cve("CVE-2025-14327", ff("146.0"), tb("146.0")),
		cve("CVE-2026-8388", ff("150.0.3")),
		cve("CVE-2026-8391", ff("150.0.3")),
		cve("CVE-2026-8401", ff("150.0.3")),
		cve("CVE-2026-15718", ff("152.0.6")),
		cve("CVE-2026-15719", ff("152.0.6")),
		cve("CVE-2026-74952", ff("154.0.0"), tb("154.0")),
	}
	have := map[string]bool{}
	for _, v := range vulns {
		have[v.CVE] = true
	}
	for _, tc := range []struct {
		display, product, ver string
		asked                 []string
	}{
		{"Mozilla Firefox ESR (x64 en-US)", "Firefox", "128.11.0", []string{"CVE-2025-14327", "CVE-2026-15718", "CVE-2026-15719", "CVE-2026-74952",
			"CVE-2026-8388", "CVE-2026-8391", "CVE-2026-8401"}},
		{"Mozilla Thunderbird (x64 vi)", "Thunderbird", "115.9.0", []string{"CVE-2025-14327", "CVE-2026-74952"}},
	} {
		a := Asset{ID: "pc", Name: "pc", Software: []Software{{ID: "s", Display: tc.display, Vendor: "Mozilla", Product: tc.product, Version: tc.ver, Source: "agent"}}}
		r := MatchAsset(a, vulns, have, t0)
		for _, m := range r.NotAffected {
			t.Errorf("%s %s: %s closed as not affected (%s)", tc.product, tc.ver, m.CVE, m.Evidence.Summary)
		}
		if len(r.New) != 0 {
			t.Errorf("%s %s: %d findings, want none (the rows say nothing of the ESR line)", tc.product, tc.ver, len(r.New))
		}
		asked := map[string]string{}
		for _, u := range r.Unchecked {
			asked[u.CVE] = u.Attribute
		}
		for _, c := range tc.asked {
			if got, ok := asked[c]; !ok || got != AttrUnlistedLine {
				t.Errorf("%s %s: %s asked = %v with %q, want asked whether the ESR line is affected (%q)", tc.product, tc.ver, c, ok, got, AttrUnlistedLine)
			}
		}
		if len(asked) != len(tc.asked) {
			t.Errorf("%s %s: asked %v, want %v", tc.product, tc.ver, asked, tc.asked)
		}
	}
	// ESR 153 branched from release 153.0, after every normal-release fix on 146 to 152: those rows read as for the normal release
	// (not affected); the fix on 154 may have come after the branch, so CVE-2026-74952 stays asked
	a := Asset{ID: "pc", Name: "pc", Software: []Software{{ID: "s", Display: "Mozilla Firefox ESR (x64 en-US)", Vendor: "Mozilla", Product: "Firefox",
		Version: "153.8.0", Source: "agent"}}}
	r := MatchAsset(a, vulns, have, t0)
	closed := map[string]bool{}
	for _, m := range r.NotAffected {
		closed[m.CVE] = true
	}
	for _, v := range vulns {
		if want := v.CVE != "CVE-2026-74952"; closed[v.CVE] != want {
			t.Errorf("Firefox ESR 153.8.0: %s closed = %v, want %v", v.CVE, closed[v.CVE], want)
		}
	}
	if len(r.Unchecked) != 1 || r.Unchecked[0].CVE != "CVE-2026-74952" || r.Unchecked[0].Attribute != AttrUnlistedLine {
		t.Errorf("Firefox ESR 153.8.0: asked %+v, want CVE-2026-74952 only", r.Unchecked)
	}
}

// The edition a line's name states is its build's: NVD's row for that edition is read by the version alone, and the rows beside it for
// another edition, for the plain product or for a release the product is named by are not this build's. A row for the enterprise
// edition alone says nothing of the community build. What the name does not state stays asked.
func TestMatchAsset_TheEditionTheNameStates(t *testing.T) {
	t.Parallel()
	row := func(version, edition, end string) Affected {
		return Affected{CPE: "cpe:2.3:a:quillstack:fernwheel_server:" + version + ":*:*:*:" + edition + ":*:*:*", Range: VersionRange{EndExcl: end}}
	}
	named := []Affected{row("*", "subscription", "16.0.18526.20508"), row("2016", "enterprise", ""), row("2019", "*", "")}
	pair := []Affected{row("*", "community", "17.1.2"), row("*", "enterprise", "17.1.4")}
	beside := []Affected{row("*", "-", "17.1.4"), row("*", "enterprise", "17.0.6")}
	renewedOnly := named[:1]
	paid := []Affected{row("*", "enterprise", "17.1.4")}
	free := []Affected{row("*", "community", "17.1.4")}
	for _, c := range []struct {
		name, display, version string
		rows                   []Affected
		found                  int
		basis                  Basis
		asked                  int
	}{
		{"its own row, fixed", "Fernwheel Server Subscription Edition", "16.0.18526.20508", named, 0, "", 0},
		{"its own row, before the fix", "Fernwheel Server Subscription Edition", "16.0.18526.20424", named, 1, BasisVersion, 0},
		{"enterprise, fixed for the community", "Fernwheel Server Enterprise", "17.1.3", pair, 1, BasisVersion, 0},
		{"community, fixed", "Fernwheel Server Community Edition", "17.1.3", pair, 0, "", 0},
		{"the short form of a package's name", "fernwheel-server-ee", "17.1.3", pair, 1, BasisVersion, 0},
		{"enterprise beside the plain product, fixed", "Fernwheel Server Enterprise", "17.0.6", beside, 0, "", 0},
		{"community, only the paid edition is listed", "Fernwheel Server Community Edition", "17.1.3", paid, 0, "", 0},
		{"enterprise, only the community edition is listed", "Fernwheel Server Enterprise", "17.1.3", free, 0, "", 1},
		{"no edition stated", "Fernwheel Server", "17.1.3", paid, 0, "", 1},
		{"a release named by its year, the subscription's row", "Fernwheel Server 2019", "16.0.10417.20000", renewedOnly, 0, "", 0},
		{"no year in the name, the subscription's row", "Fernwheel Server", "16.0.10417.20000", renewedOnly, 0, "", 1},
		{"a year inside a version is no release year", "Fernwheel Server 2019.2", "16.0.10417.20000", renewedOnly, 0, "", 1},
		{"a release named by its year, a tier its name leaves out", "Fernwheel Server 2019", "16.0.10417.20000", paid, 0, "", 1},
	} {
		s := Software{ID: "s1", Display: c.display, Vendor: "Quillstack", Product: "Fernwheel Server", Version: c.version, Source: "agent"}
		r := MatchAsset(formsAsset(s), []Vuln{formsVuln("CVE-2026-0009", "", "", c.rows...)}, nil, formsNow)
		if len(r.New) != c.found || len(r.Unchecked) != c.asked || c.found == 1 && len(r.New) == 1 && r.New[0].Basis != c.basis {
			t.Errorf("%s: %d findings and %d questions, want %d (%s) and %d: %+v %+v", c.name, len(r.New), len(r.Unchecked), c.found, c.basis, c.asked, r.New, r.Unchecked)
		}
	}
}

// NVD writes a product's release channels in sw_edition too. The channels number their releases apart, so the version says which one a
// build is: a row of any channel that holds it decides, except where another channel's row ends on the version's own line at or below it. A
// version another channel may have numbered, past the release that channel lists, is asked about.
// "-" where no row of the CVE names an edition, and a target that is only what the program is written for, name every build.
func TestMatchAsset_TheVersionSaysTheReleaseChannel(t *testing.T) {
	t.Parallel()
	row := func(edition, target string, r VersionRange) Affected {
		return Affected{CPE: "cpe:2.3:a:quillstack:fernwheel:*:*:*:*:" + edition + ":" + target + ":*:*", Range: r}
	}
	before := func(v string) VersionRange { return VersionRange{EndExcl: v} }
	upTo := func(v string) VersionRange { return VersionRange{EndIncl: v} }
	weekly := []Affected{row("-", "*", before("2.442")), row("lts", "*", before("2.426.3"))}
	router := []Affected{row("-", "*", VersionRange{StartIncl: "6.34", EndExcl: "6.49.7"}), row("ltr", "*", upTo("6.48.7"))}
	extended := []Affected{row("*", "*", before("121.0.2277.83")), row("extended_stable", "*", before("120.0.2210.160"))}
	tracks := []Affected{row("continuous", "*", VersionRange{StartIncl: "15.008.20082", EndIncl: "20.009.20074"}), row("classic", "*", upTo("17.011.30171")),
		{CPE: "cpe:2.3:a:quillstack:fernwheel:20.001.30002:*:*:*:classic:*:*:*"}}
	oneAfterTheOther := []Affected{row("-", "*", VersionRange{StartIncl: "4.0.0", EndIncl: "4.1.2"}), row("lts", "*", VersionRange{StartIncl: "4.2.0", EndExcl: "4.9.0"})}
	twoNames := []Affected{tracks[0], tracks[1], {CPE: "cpe:2.3:a:quillstack:fernwheel_reader:20.001.30002:*:*:*:classic:*:*:*"}}
	for _, c := range []struct {
		name, version string
		rows          []Affected
		found, asked  int
	}{
		{"the long-term line's fix", "2.426.3", weekly, 0, 0},
		{"below the long-term line's fix", "2.426.2", weekly, 1, 0},
		{"an older long-term line", "2.414.3", weekly, 1, 0},
		{"the main channel, below its fix", "2.441", weekly, 1, 0},
		{"the main channel's fix", "2.442", weekly, 0, 0},
		{"above the long-term row, inside the main one", "6.49.6", router, 1, 0},
		{"the last affected long-term release", "6.48.7", router, 1, 0},
		{"the next long-term release", "6.48.8", router, 0, 0},
		{"a line two channels number, past what one lists", "20.005.30539", tracks, 0, 1},
		{"a line one channel numbers alone", "19.010.20069", tracks, 1, 0},
		{"a channel's release under another name of the product", "20.005.30539", twoNames, 0, 1},
		{"the release a channel lists", "20.001.30002", tracks, 1, 0},
		{"a channel that numbers on from the other's last release", "4.8.7", oneAfterTheOther, 1, 0},
		{"a channel beside a row of every edition, fixed", "120.0.2210.160", extended, 0, 0},
		{"a channel beside a row of every edition", "120.0.2210.159", extended, 1, 0},
		{"no edition named, inside", "8.0.4", []Affected{row("-", "*", before("8.0.5"))}, 1, 0},
		{"no edition named, fixed", "8.0.5", []Affected{row("-", "*", before("8.0.5"))}, 0, 0},
		{"another build of the same release", "8.0.4", []Affected{row("fips", "*", before("8.0.5"))}, 0, 1},
		{"beside another build of the same release", "8.0.4", []Affected{row("-", "*", before("8.0.4")), row("fips", "*", before("8.0.5"))}, 0, 1},
		{"what the program is written for", "8.0.4", []Affected{row("*", "node.js", before("8.0.5"))}, 1, 0},
		{"the program it adds to", "8.0.4", []Affected{row("*", "wordpress", before("8.0.5"))}, 0, 1},
		{"one package for each language", "8.0.4", []Affected{row("*", "python", before("8.0.5")), row("*", "ruby", before("8.0.3"))}, 0, 1},
	} {
		s := Software{ID: "s1", Display: "Fernwheel", Vendor: "Quillstack", Product: "Fernwheel", Version: c.version, Source: "agent"}
		r := MatchAsset(formsAsset(s), []Vuln{formsVuln("CVE-2026-0010", "", "", c.rows...)}, nil, formsNow)
		if len(r.New) != c.found || len(r.Unchecked) != c.asked {
			t.Errorf("%s: %d findings and %d questions, want %d and %d: %+v %+v", c.name, len(r.New), len(r.Unchecked), c.found, c.asked, r.New, r.Unchecked)
		}
	}
}

// Windows shows the release of .NET Framework installed, and its updates change neither the release nor its build: a list that names the
// release, or bounds it by the file version of an update, is asked about, for an exploited CVE too, and never a finding nor a "not affected".
func TestMatchAsset_DotNetFrameworksUpdatesAreNotInItsVersion(t *testing.T) {
	t.Parallel()
	exact := func(release string) Affected {
		return Affected{CPE: "cpe:2.3:a:microsoft:.net_framework:" + release + ":*:*:*:*:*:*:*"}
	}
	fixed := Affected{CPE: "cpe:2.3:a:microsoft:.net_framework:*:*:*:*:*:*:*:*", Range: VersionRange{StartIncl: "4.8", EndExcl: "4.8.04690.02"}}
	for _, c := range []struct {
		name, release, version string
		kev                    string
		row                    Affected
		asked                  int
	}{
		{"the release is listed", "4.7.2", "4.7.2", "", exact("4.7.2"), 1},
		{"the release is listed, exploited", "4.7.2", "4.7.2", ".NET Framework", exact("4.7.2"), 1},
		{"the release with its build, exploited", "4.8", "4.8.03761", ".NET Framework", exact("4.8"), 1},
		{"bounded by an update's file version", "4.8", "4.8.03761", "", fixed, 1},
		{"an older release line than the listed one", "4.7.2", "4.7.2", "", fixed, 1},
	} {
		vendor := ""
		if c.kev != "" {
			vendor = "Microsoft"
		}
		s := formsLine("agent", "Microsoft Corporation", "Microsoft .NET Framework "+c.release, c.version)
		r := MatchAsset(formsAsset(s), []Vuln{formsVuln("CVE-2026-0012", vendor, c.kev, c.row)}, nil, formsNow)
		if len(r.New) != 0 || len(r.NotAffected) != 0 || len(r.Unchecked) != c.asked {
			t.Errorf("%s: %d findings, %d not affected and %d questions, want %d questions alone: %+v %+v", c.name, len(r.New), len(r.NotAffected), len(r.Unchecked), c.asked, r.New, r.Unchecked)
		}
	}
}
