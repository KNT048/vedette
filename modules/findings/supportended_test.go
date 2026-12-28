package findings

import (
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// A made-up program with two release lines: 6.0 out of support since 2024, 8.0 still supported.
const (
	cveLineAnchor  = "CVE-2026-995001" // NVD's range decides 6.0.19 affected; its fix is the test's
	cveLineQuiet   = "CVE-2026-995002" // undecided, on no exploited list
	cveLineLater   = "CVE-2026-995003" // undecided: every release it lists is on a later line
	cveLineKEV     = "CVE-2026-995004" // undecided, on an exploited list
	cveLineTagged  = "CVE-2026-995005" // undecided, its record tagged unsupported when assigned, covering the installed release
	lanternProduct = "Quillfeather Lantern"
)

func lanternAt(id, version string) Software {
	return Software{ID: id, Display: lanternProduct, Vendor: "Quillfeather", Product: "Lantern", Version: version, Source: "agent",
		CPE: "cpe:2.3:a:quillfeather:lantern:" + version + ":*:*:*:*:*:*:*"}
}

func lanternLines(end6 string) []ProductReleases {
	day := func(s string) time.Time {
		if s == "" {
			return time.Time{}
		}
		d, err := time.Parse(time.DateOnly, s)
		if err != nil {
			panic(err)
		}
		return d
	}
	return []ProductReleases{{Product: ProductRef{Vendor: "quillfeather", Product: "lantern"}, Lines: []ReleaseLine{
		{Line: "6.0", Released: day("2021-11-08"), EOL: day(end6)}, {Line: "8.0", Released: day("2023-11-14")}}}}
}

// lanternWorld is devices running Lantern 6.0.19, matched against cves. anchorFix, when set, is the end of the anchor's range (the
// release its finding says to install); end6 is the day line 6.0 lost support ("" when nothing says).
func lanternWorld(t *testing.T, devices []string, end6, anchorFix string, cves ...string) (*env, *fakeChecker) {
	t.Helper()
	e := newEnv(t)
	e.inv.assets, e.inv.match = map[string]AssetView{}, map[string]Asset{}
	for _, d := range devices {
		e.inv.assets[d] = AssetView{ID: d, Hostname: ptr(d), IP: "192.0.2.10", Kind: "workstation", Approved: true}
		e.inv.match[d] = Asset{ID: d, Name: d, OS: "Microsoft Windows 11 Pro", Software: []Software{lanternAt("s-"+d, "6.0.19")}}
	}
	cpe := "cpe:2.3:a:quillfeather:lantern:*:*:*:*:*:*:*:*"
	e.feeds.vulns, e.feeds.unlisted, e.feeds.signalled, e.feeds.unsupported = nil, map[string]bool{}, map[string]bool{}, map[string]bool{}
	fc := &fakeChecker{budget: ReadBudget{Auto: true}, pages: map[string][]FetchedPage{}, records: map[string]CVERecordText{}}
	for _, c := range cves {
		v := Vuln{CVE: c, NVDAnswered: true, Origin: RangeNVD, Affected: []Affected{{CPE: "cpe:2.3:a:quillfeather:lantern:-:*:*:*:*:*:*:*"}},
			Releases: lanternLines(end6)}
		switch c {
		case cveLineAnchor:
			v.Affected = []Affected{{CPE: cpe, Range: VersionRange{StartIncl: "6.0.0", EndExcl: anchorFix}}}
		case cveLineLater:
			v.Affected = []Affected{{CPE: cpe, Range: VersionRange{StartIncl: "8.0.0", EndExcl: "8.0.11"}, AffectedOnly: true}}
		}
		if c != cveLineKEV {
			e.feeds.unlisted[c] = true
		}
		e.feeds.vulns = append(e.feeds.vulns, v)
		fc.records[c] = CVERecordText{Description: "A flaw in Quillfeather Lantern.", Rows: []RecordRow{{Vendor: "quillfeather", Product: "lantern", Text: "quillfeather lantern [nvd]"}}}
	}
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	e.svc.SetChecker(fc)
	return e, fc
}

func badge(t *testing.T, e *env, device string) DeviceCounts {
	t.Helper()
	m, err := e.svc.deviceCounts(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if m[device] == nil {
		return DeviceCounts{}
	}
	return *m[device]
}

// A program on a line out of support is one item over all its devices: its undecided CVEs are no rows, count in no possible CVE and
// are not researched; an exploited one keeps its own row. Skip takes it off a device's badge, and off the page once every device's is
// skipped.
func TestSupportEnded_ALineOutOfSupportIsOneItem(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, fc := lanternWorld(t, []string{"pc-01", "pc-02"}, "2024-11-12", "", cveLineQuiet, cveLineLater, cveLineKEV)
		rows, counts := possibleRows(t, e)
		if len(counts.SupportEnded) != 1 {
			t.Fatalf("support ended: %+v", counts.SupportEnded)
		}
		got := counts.SupportEnded[0]
		if got.Software != lanternProduct || got.Line != "6.0" || got.Ended == nil || *got.Ended != "2024-11-12" || got.CVE != nil || !slices.Equal(got.CVEs, []string{cveLineLater, cveLineQuiet}) ||
			len(got.Devices) != 2 || got.Devices[0].Count != 2 || got.Skipped {
			t.Errorf("entry %+v", got)
		}
		if len(rows) != 2 || rows["pc-01|"+cveLineKEV].CVE == "" || counts.Possible != 2 || counts.Deferred != 0 || counts.Unchecked != 2 {
			t.Errorf("rows %v, counts %+v: want the exploited CVE's two rows alone", rows, counts)
		}
		if counts.Groups.You != 1 || counts.Groups.Checking != 2 || counts.Groups.Undecided != 0 {
			t.Errorf("groups %+v: want the program for a person, the two exploited rows being read", counts.Groups)
		}
		if b := badge(t, e, "pc-01"); b.SupportEnded != 1 || b.Possible != 1 {
			t.Errorf("badge %+v", b)
		}
		// a search by the whole ID finds what the box knows of the CVE, in no group; a shorter one only the rows of the list
		for q, want := range map[string]string{strings.ToLower(cveLineQuiet): cveLineQuiet, cveLineQuiet[:len(cveLineQuiet)-1]: cveLineKEV} {
			found, err := e.svc.Possible(t.Context(), PossibleFilter{Q: q}, Page{Limit: PageMax})
			if err != nil || len(found.Items) != 2 || found.Counts.Groups != counts.Groups {
				t.Fatalf("search %q: %+v %v", q, found, err)
			}
			for _, r := range found.Items {
				if folded := want == cveLineQuiet; r.CVE != want || (r.Group == nil) != folded || r.Checkable == folded {
					t.Errorf("search %q: %+v", q, r)
				}
			}
		}
		runCheck(t, e)
		if got := researchedCVEs(fc); !slices.Equal(got, []string{cveLineKEV}) {
			t.Errorf("researched %v, want the exploited CVE alone", got)
		}
		skip := func(d string) PossibleCounts {
			if err := e.svc.SkipVersion(t.Context(), "ana@example.com", []versionLine{{d, "s-" + d}}, true); err != nil {
				t.Fatal(err)
			}
			_, c := possibleRows(t, e)
			return c
		}
		if c := skip("pc-01"); c.SupportEnded[0].Skipped || badge(t, e, "pc-01").SupportEnded != 0 || badge(t, e, "pc-02").SupportEnded != 1 {
			t.Errorf("one device skipped: %+v", c.SupportEnded)
		}
		if c := skip("pc-02"); !c.SupportEnded[0].Skipped || c.Groups.You != 2 || badge(t, e, "pc-02").SupportEnded != 0 {
			t.Errorf("both skipped: %+v groups %+v", c.SupportEnded, c.Groups)
		}
		one, err := e.svc.Possible(t.Context(), PossibleFilter{Device: "pc-02"}, Page{Limit: PageMax})
		if err != nil || len(one.Counts.SupportEnded) != 1 || len(one.Counts.SupportEnded[0].Devices) != 1 {
			t.Errorf("the device filter: %+v %v", one.Counts.SupportEnded, err)
		}
	})
}

// Who says what the line needs: an update onto a supported line is the action and the CVEs it covers stay under it; an update on the
// ended line is not, so the program says move; with no end of support, or one still to come, nothing changes.
func TestSupportEnded_AnUpdateToASupportedLineWins(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, end, fix  string
		ended, deferred int
	}{
		{"fix on the ended line", "2024-11-12", "6.0.35", 1, 0},
		{"fix on a supported line", "2024-11-12", "8.0.4", 0, 1},
		{"no end of support known", "", "6.0.35", 0, 1},
		{"end of support still to come", "2099-01-01", "6.0.35", 0, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e, _ := lanternWorld(t, []string{"pc-01"}, tc.end, tc.fix, cveLineAnchor, cveLineQuiet)
			_, counts := possibleRows(t, e)
			if len(counts.SupportEnded) != tc.ended || counts.Deferred != tc.deferred {
				t.Errorf("entries %+v, deferred %d; want %d entries, %d deferred", counts.SupportEnded, counts.Deferred, tc.ended, tc.deferred)
			}
		})
	}
}

// With no release dates, a record tagged unsupported when assigned says the same: the other CVEs of the line are one item naming it,
// and the tagged CVE keeps its row.
func TestSupportEnded_ARecordTaggedUnsupportedJoinsTheSameItem(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	py := Software{ID: "s-py", Display: "Python", Vendor: "Python Software Foundation", Product: "Python", Version: "3.6.15", Source: "agent"}
	e.inv.assets = map[string]AssetView{"pc-01": {ID: "pc-01", Hostname: ptr("pc-01"), IP: "192.0.2.10", Kind: "workstation", Approved: true}}
	e.inv.match = map[string]Asset{"pc-01": {ID: "pc-01", Name: "pc-01", OS: "Microsoft Windows 11 Pro", Software: []Software{py}}}
	row := func(ver string) Affected { return Affected{CPE: "cpe:2.3:a:python:python:" + ver + ":*:*:*:*:*:*:*"} }
	e.feeds.vulns = []Vuln{
		{CVE: cveLineTagged, NVDAnswered: true, Origin: RangeNVD, Affected: []Affected{row("3.6.2")}},
		{CVE: cveLineQuiet, NVDAnswered: true, Origin: RangeNVD, Affected: []Affected{row("-")}},
	}
	e.feeds.unlisted = map[string]bool{cveLineTagged: true, cveLineQuiet: true}
	e.feeds.signalled, e.feeds.unsupported = map[string]bool{}, map[string]bool{cveLineTagged: true}
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	rows, counts := possibleRows(t, e)
	if len(counts.SupportEnded) != 1 {
		t.Fatalf("entries %+v, rows %v", counts.SupportEnded, rows)
	}
	got := counts.SupportEnded[0]
	if got.Ended != nil || got.CVE == nil || *got.CVE != cveLineTagged || got.Line != "" || !slices.Equal(got.CVEs, []string{cveLineQuiet}) {
		t.Errorf("entry %+v", got)
	}
	if _, ok := rows["pc-01|"+cveLineTagged]; !ok || len(rows) != 1 || counts.Deferred != 0 {
		t.Errorf("rows %v, deferred %d: want the tagged CVE's row alone", rows, counts.Deferred)
	}
}

// Only the maker's own build of a program is dated by the maker's release days.
func TestMakersBuild(t *testing.T) {
	t.Parallel()
	windows := Asset{ID: "a", OS: "Microsoft Windows 11 Pro"}
	ubuntu := Asset{ID: "a", OS: "Ubuntu 24.04.1 LTS", AgentOS: "Ubuntu 24.04.1 LTS"}
	distro := lanternAt("s", "6.0.19")
	distro.Packaged, distro.PkgVersion, distro.PkgSource, distro.PkgOrigin = true, "6.0.19-0ubuntu1", "lantern", PkgOriginDistribution
	other := lanternAt("s", "6.0.19")
	other.Vendor = "Otherco"
	beta := lanternAt("s", "6.0.19-rc1")
	system := lanternAt("s", "6.0.19")
	system.CPE = "cpe:2.3:o:quillfeather:lantern:6.0.19:*:*:*:*:*:*:*"
	rebuild := Software{ID: "s", Display: "Eclipse Temurin JDK with Hotspot 20", Vendor: "Oracle", Product: "Java SE", Version: "20.0.2.9", Source: "agent"}
	for _, tc := range []struct {
		name string
		a    Asset
		s    Software
		want bool
	}{
		{"the maker's build", windows, lanternAt("s", "6.0.19"), true},
		{"a distribution's package", ubuntu, distro, false},
		{"another maker's build", windows, other, false},
		{"a rebuild of a runtime", windows, rebuild, true},
		{"a pre-release", windows, beta, false},
		{"an operating system", windows, system, false},
		{"no version", windows, lanternAt("s", ""), false},
	} {
		if _, got := makersBuild(tc.a, tc.s); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

// The line's end is the latest its names give, and a name that says the line is still supported wins.
func TestSupportLineOf_NamesThatDisagree(t *testing.T) {
	t.Parallel()
	inst, ok := makersBuild(Asset{ID: "a", OS: "Microsoft Windows 11 Pro"}, lanternAt("s", "6.0.19"))
	if !ok {
		t.Fatal("no build")
	}
	other := ProductRef{Vendor: "quillfeather", Product: "lantern_core"}
	names := append(slices.Clone(inst.names), other)
	rs := lanternLines("2024-11-12")
	for _, tc := range []struct {
		name, end string
		ended     bool
	}{{"the other name ended later", "2025-05-01", true}, {"the other name is supported", "", false}} {
		lines := lanternLines(tc.end)
		lines[0].Product = other
		l, found := supportLineOf(append(slices.Clone(rs), lines...), inst.product, names, "6.0.19")
		if !found || endedAt(l, t0) != tc.ended || tc.ended && l.EOL.Format(time.DateOnly) != tc.end {
			t.Errorf("%s: %+v %v", tc.name, l, found)
		}
	}
}

// A rebuild of a runtime is out of support when every maker who dates the product has ended the line: a short-term release is, one whose
// first maker alone went on to the next is not.
func TestSupportLineOf_ARebuild(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, ver string
		ends      [2]string // the line's end by the runtime's first maker, and by another one
		ended     bool
	}{
		{"Eclipse Temurin JDK with Hotspot 20", "20.0.2.9", [2]string{"2023-09-19", "2023-09-19"}, true},
		{"Eclipse Temurin JDK with Hotspot 17", "17.0.21.10", [2]string{"2022-03-22", "2029-09-30"}, false},
		{"Amazon Corretto 17", "17.0.21.10", [2]string{"2022-03-22", ""}, false},
		{"SapMachine 17 JDK", "17.0.21", [2]string{"2022-03-22", "2029-09-30"}, false},
	} {
		s := Software{ID: "s", Display: tc.name, Vendor: "Oracle", Product: "Java SE", Version: tc.ver, Source: "agent"}
		inst, ok := makersBuild(Asset{ID: "a", OS: "Microsoft Windows 11 Pro"}, s)
		if !ok {
			t.Fatal("no build")
		}
		var rs []ProductReleases
		for i, product := range []string{"openjdk", "jdk"} {
			l := ReleaseLine{Line: tc.ver[:2], Released: time.Date(2020, 3, 1, 0, 0, 0, 0, time.UTC)}
			if tc.ends[i] != "" {
				l.EOL, _ = time.Parse(time.DateOnly, tc.ends[i])
			}
			rs = append(rs, ProductReleases{Product: ProductRef{Vendor: "oracle", Product: product}, Lines: []ReleaseLine{l}})
		}
		if l, found := supportLineOf(rs, inst.product, inst.names, inst.ver); !found || endedAt(l, t0) != tc.ended {
			t.Errorf("%s, ends %v: %+v %v, want ended %v", tc.name, tc.ends, l, found, tc.ended)
		}
	}
}

// An update covers a CVE only at or past an end or a listed release the CVE states; a range of a later line never raises the target.
func TestUpdateTarget_CoversOnlyWhatTheCVEStates(t *testing.T) {
	t.Parallel()
	a := Asset{ID: "a", OS: "Microsoft Windows 11 Pro"}
	vuln := func(cve string, rows ...Affected) Vuln {
		return Vuln{CVE: cve, NVDAnswered: true, Origin: RangeNVD, Affected: rows, Releases: lanternLines("")}
	}
	cpe := func(ver string) string { return "cpe:2.3:a:quillfeather:lantern:" + ver + ":*:*:*:*:*:*:*" }
	rng := func(from, to string) Affected {
		return Affected{CPE: cpe("*"), Range: VersionRange{StartIncl: from, EndExcl: to}, AffectedOnly: true}
	}
	for _, tc := range []struct {
		name, installed, fix, target string
		v                            Vuln
		covered                      bool
	}{
		{"states nothing", "6.0.19", "6.0.35", "6.0.35", vuln("c"), true},
		{"ends before the fix", "6.0.19", "6.0.35", "6.0.35", vuln("c", rng("6.0.0", "6.0.30")), true},
		{"ends on the line after the fix", "6.0.19", "6.0.35", "6.0.36", vuln("c", rng("6.0.0", "6.0.36")), true},
		{"later lines only", "6.0.19", "6.0.35", "6.0.35", vuln("c", rng("8.0.0", "8.0.11"), rng("9.0.0", "9.0.1")), false},
		{"everything listed is newer", "1.3.0", "1.3.8.1", "1.3.8.1", vuln("c", rng("1.8.2.4", "1.8.2.6")), false},
		{"lists an older release", "6.0.19", "6.0.35", "6.0.35", vuln("c", Affected{CPE: cpe("6.0.12")}), true},
		{"lists a release of a later line", "6.0.19", "6.0.35", "6.0.35", vuln("c", Affected{CPE: cpe("9.0.2")}), false},
	} {
		got, covered := updateTarget(a, lanternAt("s", tc.installed), []Vuln{tc.v}, tc.fix, "quillfeather|lantern")
		if got != tc.target || covered[tc.v.CVE] != tc.covered {
			t.Errorf("%s: target %s covered %v, want %s %v", tc.name, got, covered[tc.v.CVE], tc.target, tc.covered)
		}
	}
}
