package feeds

import (
	"slices"
	"strings"
	"testing"
)

// The generic rows of one entry of product Gateway by Acme with these versions, each "status version", or "status version < end" and
// "status version <= end", as the reader gives them: "from <7.2", ">=1.0 <=2.0"; "part" when they only say "affected".
func readVersions(t *testing.T, defaultStatus string, versions ...string) []string {
	t.Helper()
	got, err := ParseCVERecord(record(gatewayEntry(defaultStatus, versions...)), "CVE-2026-1000")
	if err != nil {
		t.Fatal(err)
	}
	return rowTexts(genericRows(got.Ranges))
}

// gatewayEntry is an affected entry of Acme Gateway with versions written "status version", "status start |<| end" or "status start |<=| end".
func gatewayEntry(defaultStatus string, versions ...string) string {
	list := make([]string, 0, len(versions))
	for _, v := range versions {
		status, text, _ := strings.Cut(v, " ")
		field := `"version":"` + text + `"`
		for _, op := range []struct{ sign, field string }{{" |<=| ", "lessThanOrEqual"}, {" |<| ", "lessThan"}} {
			if start, end, ok := strings.Cut(text, op.sign); ok {
				field = `"version":"` + start + `","` + op.field + `":"` + end + `"`
			}
		}
		list = append(list, `{"status":"`+status+`",`+field+`,"versionType":"custom"}`)
	}
	return `{"vendor":"Acme","product":"Gateway","defaultStatus":"` + defaultStatus + `","versions":[` + strings.Join(list, ",") + `]}`
}

func rowTexts(rows []Range) []string {
	out := []string{}
	for _, r := range rows {
		var s []string
		for _, b := range []struct{ sign, v string }{{">=", r.StartIncl}, {">", r.StartExcl}, {"<=", r.EndIncl}, {"<", r.EndExcl}} {
			if b.v != "" {
				s = append(s, b.sign+b.v)
			}
		}
		if len(s) == 0 {
			s = append(s, "every version")
		}
		if r.Lost() {
			s = append(s, "part")
		}
		out = append(out, strings.Join(s, " "))
	}
	return out
}

// A version written in words, in any field, reads into the bounds the fields would give; one word that may turn or limit the statement in a
// way the reader does not know leaves that version unread.
func TestParseCVERecord_VersionsInWords(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name     string
		versions []string
		want     []string
	}{
		{"before a release", []string{"affected All driver versions prior to 591.59"}, []string{"<591.59"}},
		{"before, in a sign", []string{"affected < v2.4"}, []string{"<v2.4"}},
		{"up to a release", []string{"affected up to and including 13.0.2"}, []string{"<=13.0.2"}},
		{"and earlier", []string{"affected Ver.9.4.7.1 and all earlier versions"}, []string{"<=9.4.7.1"}},
		{"the word joined to the number", []string{"affected prior to Ver.4.7.0", "affected Ver.4.8.1"}, []string{"<4.7.0", ">=4.8.1 <=4.8.1"}},
		{"after its product's name", []string{"affected Acme Gateway versions before 1.1.1w"}, []string{"<1.1.1w"}},
		{"and later", []string{"affected 7.2 or later"}, []string{">=7.2"}},
		{"and later, in a sign", []string{"affected 3.2+"}, []string{">=3.2"}},
		{"between two releases", []string{"affected 13.0.1 to 13.0.2"}, []string{">=13.0.1 <=13.0.2"}},
		{"from one before another", []string{"affected from 3.2 and before 4.1"}, []string{">=3.2 <4.1"}},
		{"a line", []string{"affected 6.1.x"}, []string{">=6.1 <6.2"}},
		{"a line of two wildcards", []string{"affected 13.x.x.x |<| 13.0.5.0"}, []string{">=13 <13.0.5.0"}},
		{"builds before a release, from it", []string{"affected 2.5.0 |<| 2.5.0b4", "affected 2.4.0 |<| 2.4.0p26"}, []string{">=2.5.0-0 <2.5.0b4", ">=2.4.0 <2.4.0p26"}},
		{"a line in words", []string{"affected 5.2 series"}, []string{">=5.2 <5.3"}},
		{"lines", []string{"affected 5.x, 4.5.x"}, []string{">=5 <6", ">=4.5 <4.6"}},
		{"a line and earlier", []string{"affected 4.5.x and earlier"}, []string{"<4.6"}},
		{"a list of releases", []string{"affected 1.0.1, 1.0.2 and 1.0.4"}, []string{">=1.0.1 <=1.0.1", ">=1.0.2 <=1.0.2", ">=1.0.4 <=1.0.4"}},
		{"a build of a release", []string{"affected before V5.3.8 build 260825"}, []string{"<V5.3.8 build 260825"}},
		{"a hotfix of a release", []string{"affected 0 |<| 2026.4.1 HF3"}, []string{"<2026.4.1 HF3"}},
		{"a release with its full number", []string{"affected 0 |<| 10.3 HF1 (10.3.0.105)"}, []string{"<10.3.0.105"}},
		{"the fixed release, said again", []string{"affected 0 |<| 4.0.0.0 or later"}, []string{"<4.0.0.0"}},
		{"a sign in a field that says otherwise", []string{"affected 1.0 |<=| < 26.2.7"}, []string{">=1.0 <26.2.7"}},
		{"a sign in its field", []string{"affected 1.0 |<| < 26.2.7"}, []string{">=1.0 <26.2.7"}},
		{"the end of a line", []string{"affected 12.5.0 |<| 12.6.*"}, []string{">=12.5.0 <12.7"}},
		{"words that only lead to the end", []string{"affected all versions prior to |<| 23.4"}, []string{"<23.4"}},
		{"a start after a release", []string{"affected next of 1.3.0 |<| 7.4.17"}, []string{">1.3.0 <7.4.17"}},
		{"a year's release with its number", []string{"affected 2019 (14.0) |<| 14.0.36"}, []string{">=14.0 <14.0.36"}},

		// for whom it holds: read for every device
		{"a note of whom it is about", []string{"affected prior to 582.78 Only GPUs based on the Maxwell, Volta, and Pascal architectures are affected."}, []string{"<582.78"}},
		{"the day it came out", []string{"affected 5.0.x.x |<| 5.0.0.4 ( 2026/01/20 )"}, []string{">=5.0 <5.0.0.4"}},
		{"a note in brackets", []string{"affected 15.64.0 |<| 15.64.10 (Legacy Windows 7 & 8)"}, []string{">=15.64.0 <15.64.10"}},
		// a release of which some builds may be meant: affected, and no whole list
		{"one build of a release", []string{"affected 24.08 (x64)", "affected 22.0.5 (Build 63914)"}, []string{">=24.08 <=24.08 part", ">=22.0.5 <=22.0.5 part"}},
		{"where in the release it ends", []string{"affected 0 |<| 7.0.3 Interim Fix 18"}, []string{"<7.0.3 part"}},
		{"the last affected build of the release it ends in", []string{"affected 0 |<=| 7.0.3 Interim Fix 18", "affected 8.0 |<=| 11.0 M030"}, []string{"<=7.0.3 part", ">=8.0 <=11.0 part"}},
		{"the channel a release came out on", []string{"affected 9.4.0.0 |<=| 9.4.0.25 LTS", "affected 9.1.0.0 |<=| 9.1.0.37 CD", "affected 25.2 RTM"}, []string{">=9.4.0.0 <=9.4.0.25", ">=9.1.0.0 <=9.1.0.37", ">=25.2 <=25.2"}},
		{"which build it ends at", []string{"affected 0 |<| 7.0.3 (build 1234)"}, []string{"<7.0.3 part"}},

		// one version it cannot read leaves the others their word, and no more
		{"beside words it cannot read", []string{"affected 0 |<| 2.4", "affected 3.x with the March rollup"}, []string{"<2.4 part"}},
		{"beside a commit", []string{"affected 0 |<| 2.4", "affected < c14231d801407640bc42c2dcf92783409ea6a7c7"}, []string{"<2.4 part"}},

		{"a release it does not hold for", []string{"affected before 2.4 except 2.3.9"}, []string{}},
		{"a word that turns it", []string{"affected 2.4 unaffected"}, []string{}},
		{"another release in a note", []string{"affected 2.4 (fixed in 2.5)"}, []string{}},
		{"builds of some days", []string{"affected 2.3.4 downloaded between 20260630 and 20260703"}, []string{}},
		{"a day", []string{"affected before 2026-04-28"}, []string{}},
		{"a bare build number", []string{"affected before 268273"}, []string{}},
		{"two fixed releases in one text", []string{"affected before 4.1 and 3.9.2"}, []string{}},
		{"every later version beside one of them", []string{"affected >= 5.1.0, 5.21.5"}, []string{}},
		{"an end below its start: another notation, for every range of the entry", []string{"affected 14.1 |<| 12.35", "affected 13.1 |<| 51.15"}, []string{}},
	} {
		if got := readVersions(t, "unknown", c.versions...); !slices.Equal(got, c.want) {
			t.Errorf("%s: %q read as %q, want %q", c.name, c.versions, got, c.want)
		}
	}
}

// A range written in two halves, as records of the older format were converted, is one range: each start half goes with the end half after it.
func TestParseCVERecord_RangesInHalves(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name     string
		versions []string
		want     []string
	}{
		{"each line in two halves", []string{"affected unspecified |<| 7.4.10", "affected 7.5.0 |<| unspecified", "affected unspecified |<| 7.12.3"}, []string{"<7.4.10", ">=7.5.0 <7.12.3"}},
		{"an included end", []string{"affected v8.3 |<| unspecified", "affected unspecified |<=| v8.4.4"}, []string{">=v8.3 <=v8.4.4"}},
		{"from the first release", []string{"affected 0 |<| unspecified", "affected unspecified |<| 3.6.13", "affected 3.7.0 |<| unspecified", "affected unspecified |<| 3.7.10"},
			[]string{"<3.6.13", ">=3.7.0 <3.7.10"}},
		{"a start alone", []string{"affected 0.14 |<| unknown"}, []string{}},
		{"a whole range after a start half", []string{"affected 0.14 |<| unknown", "affected 0 |<| 0.9"}, []string{"<0.9 part"}},
		{"a range without either end says nothing", []string{"affected unspecified |<=| None", "affected 0 |<=| 0.9"}, []string{"<=0.9"}},
	} {
		if got := readVersions(t, "unknown", c.versions...); !slices.Equal(got, c.want) {
			t.Errorf("%s: %q read as %q, want %q", c.name, c.versions, got, c.want)
		}
	}
}

// An entry that names commits only says nothing of a release: it neither spoils the product's entry that names releases nor makes it less than
// the product's whole list. Releases typed as commits are releases.
func TestParseCVERecord_CommitsBesideReleases(t *testing.T) {
	t.Parallel()
	const releases = `{"vendor":"Acme","product":"Gateway","defaultStatus":"unaffected","versions":[{"version":"7.1","lessThan":"8.5.0","status":"affected","versionType":"semver"}]}`
	const commits = `{"vendor":"Acme","product":"Gateway","defaultStatus":"unaffected","versions":[{"version":"5d1a2b3c","lessThan":"9f8e7d6a","status":"affected","versionType":"git"}]}`
	for _, c := range []struct {
		name, affected string
		want           []string
		def            string
	}{
		{"an entry of commits beside one of releases", releases + "," + commits, []string{">=7.1 <8.5.0"}, DefaultUnaffected},
		{"an entry of commits alone", commits, []string{}, ""},
		{"releases typed as commits", `{"vendor":"Acme","product":"Gateway","defaultStatus":"unaffected","versions":[{"version":"6.9.0","lessThanOrEqual":"7.14.0","status":"affected","versionType":"git"}]}`,
			[]string{">=6.9.0 <=7.14.0"}, DefaultUnaffected},
	} {
		got, err := ParseCVERecord(record(c.affected), "CVE-2026-1000")
		rows := genericRows(got.Ranges)
		if err != nil || !slices.Equal(rowTexts(rows), c.want) || len(rows) > 0 && rows[0].DefaultStatus != c.def {
			t.Errorf("%s: %+v %v, want %q %s", c.name, rows, err, c.want, c.def)
		}
	}
}

// A release with the name of an operating system after it is that system's: each has its own numbers.
func TestParseCVERecord_AVersionOfOneSystem(t *testing.T) {
	t.Parallel()
	const versions = `"versions":[{"version":"15.0","lessThan":"15.84","status":"affected"},{"version":"13.2.0 (Windows)","lessThan":"13.2.36232 (Windows)","status":"affected"},` +
		`{"version":"13.2.0 (Linux)","lessThan":"13.2.154021 (Linux)","status":"affected"}]`
	for _, c := range []struct {
		name, entry string
		want        []string
	}{
		{"of those the entry is for", `{"vendor":"Acme","product":"Client","platforms":["Windows","Linux"],` + versions + `}`,
			[]string{"linux >=15.0 <15.84", "linux >=13.2.0 <13.2.154021", "windows >=15.0 <15.84", "windows >=13.2.0 <13.2.36232"}},
		{"of an entry that names none", `{"vendor":"Acme","product":"Client",` + versions + `}`,
			[]string{" >=15.0 <15.84", "windows >=13.2.0 <13.2.36232", "linux >=13.2.0 <13.2.154021"}},
		{"of a system the entry is not for: a note", `{"vendor":"Acme","product":"Client","platforms":["MacOS"],"versions":[{"version":"13.2.0","lessThan":"13.2.36232 (Windows)","status":"affected"}]}`,
			[]string{"macos >=13.2.0 <13.2.36232"}},
		{"two systems in one version", `{"vendor":"Acme","product":"Client","versions":[{"version":"13.2.0 (Linux)","lessThan":"13.2.36232 (Windows)","status":"affected"}]}`, nil},
	} {
		got, err := ParseCVERecord(record(c.entry), "CVE-2026-1000")
		if err != nil {
			t.Fatal(err)
		}
		var rows []string
		generic := genericRows(got.Ranges)
		for i, s := range rowTexts(generic) {
			rows = append(rows, strings.Join(generic[i].Platforms, ",")+" "+s)
		}
		if !slices.Equal(rows, c.want) {
			t.Errorf("%s: %q, want %q", c.name, rows, c.want)
		}
	}
}

// What the rows of an entry leave out stays as its CNA states it, beside them: a page that shows the record shows all of it.
func TestParseCVERecord_WhatIsLeftOutStaysAsStated(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name     string
		versions []string
		stated   []string
	}{
		{"every version reads", []string{"affected 1.0 |<| 2.4", "affected 3.0 |<| 3.1"}, []string{}},
		{"a version without an order", []string{"affected 1.0 |<| 2.4", "affected 7.6-patchA |<| 7.6-patchB"}, []string{">=7.6-patchA <7.6-patchB"}},
		{"words that do not read", []string{"affected 1.0 |<| 2.4", "affected 3.x with the March rollup"}, []string{">=3.x with the March rollup <=3.x with the March rollup"}},
	} {
		got, err := ParseCVERecord(record(gatewayEntry("unaffected", c.versions...)), "CVE-2026-1000")
		if err != nil {
			t.Fatal(err)
		}
		stated := slices.DeleteFunc(slices.Clone(got.Ranges), Range.Generic)
		if texts := rowTexts(stated); !slices.Equal(texts, c.stated) || len(genericRows(got.Ranges)) == 0 {
			t.Errorf("%s: stated %q, want %q beside the rows it reads", c.name, texts, c.stated)
		}
		if slices.ContainsFunc(stated, func(r Range) bool { return r.DefaultStatus != DefaultUnknown }) {
			t.Errorf("%s: a stated row speaks for versions it does not list: %+v", c.name, stated)
		}
	}
}
