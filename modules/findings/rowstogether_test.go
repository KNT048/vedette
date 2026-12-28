package findings

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	foxRecord  = "cpe:2.3:*:mozilla:firefox:*:*:*:*:*:*:*:*"
	foxESRName = "cpe:2.3:*:mozilla:firefoxesr:*:*:*:*:*:*:*:*"
	foxNVD     = "cpe:2.3:a:mozilla:firefox:*:*:*:*:*:*:*:*"
	foxAndroid = "cpe:2.3:a:mozilla:firefox:*:*:*:*:*:android:*:*"
	foxESR     = "cpe:2.3:a:mozilla:firefox:*:*:*:*:esr:*:*:*"
	foxPlain   = "cpe:2.3:a:mozilla:firefox:*:*:*:*:-:*:*:*"
)

// foxFixed is what the feeds give of one of the maker's records since 2025: the ranges it states unaffected ("115.47-116", "162-"), and the stretches
// before them, read as affected.
func foxFixed(v *Vuln, fixed ...string) {
	from := ""
	for _, f := range fixed {
		start, end, _ := strings.Cut(f, "-")
		v.StatedUnaffected = append(v.StatedUnaffected, Affected{CPE: foxRecord, VendorCNA: true, Range: VersionRange{StartIncl: start, EndExcl: end}})
		if start != from {
			v.Affected = append(v.Affected, Affected{CPE: foxRecord, CNARow: true, VendorCNA: true, VendorList: true, DefaultUnaffected: true,
				Range: VersionRange{StartIncl: from, EndExcl: start}})
		}
		from = end
	}
}

func foxRow(cpe, start, end string) Affected {
	return Affected{CPE: cpe, VendorCNA: true, Range: VersionRange{StartIncl: start, EndExcl: end}}
}

func foxEntry(cpe, start, end string) Affected {
	af := foxRow(cpe, start, end)
	af.CNARow, af.AffectedOnly = true, true
	return af
}

func rowWords(rows []Affected) []string {
	out := make([]string, len(rows))
	for i, af := range rows {
		f := strings.Split(af.CPE, ":")
		out[i] = fmt.Sprintf("%s %s %s: %s", f[4], f[9], f[10], af.Range)
	}
	return out
}

// The rows of a product its maker builds in editions are read by the maker's own list of fixed releases, one row for the normal release and one for each
// stretch of ESR builds without a fix; rows limited to a system stay, and the record's rows are read on the systems NVD's name.
func TestReadTogether(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name string
		rows []Affected // NVD's
		list []string   // the maker's list (foxFixed), or its entries (own)
		own  []Affected
		want []string
	}{
		{"a list, beside NVD's row of no edition", []Affected{foxRow(foxNVD, "", "162.0")}, []string{"115.47-116", "153.9-154", "162-"}, nil,
			[]string{"firefox - *: before 162", "firefox esr *: before 115.47", "firefox_esr * *: before 115.47", "firefox esr *: 116 or later, before 153.9", "firefox_esr * *: 116 or later, before 153.9", "firefox esr *: 154 or later, before 162", "firefox_esr * *: 154 or later, before 162"}},
		{"a list, no NVD row", nil, []string{"140.1-141", "141-"}, nil, []string{"firefox - *: before 141", "firefox esr *: before 140.1", "firefox_esr * *: before 140.1"}},
		{"NVD ends the normal release at the ESR's fix", []Affected{foxRow(foxNVD, "", "153.1.0"), foxRow(foxESR, "", "153.1.0")}, []string{"153.1-154", "154-"}, nil,
			[]string{"firefox - *: before 154", "firefox esr *: before 153.1", "firefox_esr * *: before 153.1"}},
		{"NVD's mark of the normal release in another attribute", []Affected{foxRow("cpe:2.3:a:mozilla:firefox:*:*:*:*:*:-:*:*", "", "139.0")}, []string{"128.11-129", "139-"}, nil,
			[]string{"firefox - *: before 139", "firefox esr *: before 128.11", "firefox_esr * *: before 128.11", "firefox esr *: 129 or later, before 139", "firefox_esr * *: 129 or later, before 139"}},
		{"an entry per edition, NVD's product per edition", []Affected{foxRow(foxNVD, "", "128.0"), foxRow("cpe:2.3:a:mozilla:firefox_esr:*:*:*:*:*:*:*:*", "", "115.13")}, nil,
			[]Affected{foxEntry(foxRecord, "", "128"), foxEntry(foxESRName, "", "115.13")},
			[]string{"firefox - *: before 128", "firefox esr *: before 115.13", "firefox_esr * *: before 115.13", "firefox esr *: 116 or later, before 128", "firefox_esr * *: 116 or later, before 128"}},
		{"a line whose row the feeds leave out of the record beside NVD's", []Affected{foxRow(foxESR, "", "115.16.1"), foxRow(foxPlain, "", "131.0.2"), foxRow(foxESR, "128.1.0", "128.3.1")}, nil,
			[]Affected{foxEntry(foxRecord, "", "131.0.2"), foxEntry(foxESRName, "", "115.16.1")},
			[]string{"firefox - *: before 131.0.2", "firefox esr *: before 115.16.1", "firefox_esr * *: before 115.16.1", "firefox esr *: 116 or later, before 128.3.1",
				"firefox_esr * *: 116 or later, before 128.3.1", "firefox esr *: 129 or later, before 131.0.2", "firefox_esr * *: 129 or later, before 131.0.2"}},
		{"a record read in part", []Affected{foxRow(foxNVD, "", "131.0.2")}, nil,
			[]Affected{foxEntry(foxRecord, "", "131.0.2"), {CPE: foxESRName, VendorCNA: true, CNARow: true, AffectedOnly: true, Lost: true, Range: VersionRange{EndExcl: "115.16.1"}}},
			[]string{"firefox * *: before 131.0.2", "firefox * *: before 131.0.2", "firefoxesr * *: before 115.16.1"}},
		{"the normal release alone", []Affected{foxRow(foxNVD, "", "160.0")}, []string{"160-"}, nil, []string{"firefox * *: before 160.0", "firefox * *: before 160"}},
		{"an ESR alone", []Affected{foxRow(foxESR, "", "140.12")}, []string{"140.12-"}, nil, []string{"firefox esr *: before 140.12", "firefox * *: before 140.12"}},
		{"on a phone only", []Affected{foxRow(foxAndroid, "", "148.0.2")}, []string{"148.0.2-"}, nil, []string{"firefox * android: before 148.0.2", "firefox * android: before 148.0.2"}},
		{"a phone's row beside the others", []Affected{foxRow(foxAndroid, "", "118.1"), foxRow(foxPlain, "", "118.0.1"), foxRow(foxESR, "", "115.3.1")}, []string{"115.3.1-116", "118.0.1-"}, nil,
			[]string{"firefox * android: before 118.1", "firefox - *: before 118.0.1", "firefox esr *: before 115.3.1", "firefox_esr * *: before 115.3.1", "firefox esr *: 116 or later, before 118.0.1", "firefox_esr * *: 116 or later, before 118.0.1"}},
		{"no word of the maker's", []Affected{{CPE: foxNVD, Range: VersionRange{EndExcl: "50.0"}}, {CPE: foxESR, Range: VersionRange{EndExcl: "45.5"}}}, nil, nil,
			[]string{"firefox * *: before 50.0", "firefox esr *: before 45.5"}},
		{"another product on one system in NVD's rows", []Affected{foxRow("cpe:2.3:a:acme:reader:*:*:*:*:*:windows:*:*", "", "5.0"), foxRow("cpe:2.3:a:acme:reader:*:*:*:*:*:macos:*:*", "", "5.0")}, nil,
			[]Affected{foxEntry("cpe:2.3:*:acme:reader:*:*:*:*:*:*:*:*", "", "5.0"), foxEntry("cpe:2.3:*:acme:writer:*:*:*:*:*:*:*:*", "", "2.0")},
			[]string{"reader * windows: before 5.0", "reader * macos: before 5.0", "reader * windows: before 5.0", "reader * macos: before 5.0", "writer * *: before 2.0"}},
		{"another product on every system in one of NVD's rows", []Affected{foxRow("cpe:2.3:a:acme:reader:*:*:*:*:*:windows:*:*", "", "5.0"), foxRow("cpe:2.3:a:acme:reader:*:*:*:*:*:*:*:*", "", "4.0")}, nil,
			[]Affected{foxEntry("cpe:2.3:*:acme:reader:*:*:*:*:*:*:*:*", "", "5.0")}, []string{"reader * windows: before 5.0", "reader * *: before 4.0", "reader * *: before 5.0"}},
	} {
		vs := []Vuln{{CVE: "CVE-2026-1000", Affected: slices.Clone(c.rows)}}
		vs[0].Affected = append(vs[0].Affected, c.own...)
		foxFixed(&vs[0], c.list...)
		ParseCPEs(vs)
		if got := rowWords(vs[0].Affected); !slices.Equal(got, c.want) {
			t.Errorf("%s:\n got %q\nwant %q", c.name, got, c.want)
		}
		ParseCPEs(vs)
		if got := rowWords(vs[0].Affected); !slices.Equal(got, c.want) {
			t.Errorf("%s, read twice: %q", c.name, got)
		}
	}
}

// What the match says of Firefox and Thunderbird builds: a normal release is judged by the release the fix is in, whatever ESR fixes stand beside it; an ESR
// build by its own line's fix. A line the maker's list does not name while it was still released opens nothing (esrUnnamed); one whose end had come is
// matched by the next line's fix.
func TestMatch_EditionsByTheMakersOwnList(t *testing.T) {
	t.Parallel()
	day := func(s string) time.Time { d, _ := time.Parse(time.DateOnly, s); return d }
	dates := []ProductReleases{{Product: ProductRef{Vendor: "mozilla", Product: "firefox"}, Lines: []ReleaseLine{
		{Line: "115", Released: day("2023-07-04")}, {Line: "128", Released: day("2024-07-09"), EOL: day("2025-09-16")},
		{Line: "140", Released: day("2025-06-24"), EOL: day("2026-09-29")}, {Line: "153", Released: day("2026-07-21")}}}}
	all := func(published string, fixed ...string) Vuln { // the maker's list beside NVD's "firefox before X", which names no edition
		start, _, _ := strings.Cut(fixed[len(fixed)-1], "-")
		v := silCVE("CVE-2026-2000", false, foxRow(foxNVD, "", start))
		v.Published, v.Releases = day(published), dates
		foxFixed(&v, fixed...)
		return v
	}
	// says is what the match opens for the line, "closes" when it opens nothing and an open finding of the pair closes on the data
	says := func(s Software, v Vuln) string {
		t.Helper()
		vs := []Vuln{v}
		ParseCPEs(vs)
		a := Asset{ID: "a", Name: "pc", Software: []Software{s}}
		got := silOutcome(t, a, vs)[v.CVE]
		if got == "-" {
			f := Finding{ID: "f", AssetID: "a", CVE: v.CVE, SoftwareID: "s", Detected: true, Basis: DetectDeviceVersion, RangeOrigin: RangeNVD, MatchedVersion: "1.0"}
			via := goneVia(a, deviceLines(a), f, nil, false).via
			if gateGoneOf(a, deviceLines(a), map[string]Vuln{v.CVE: vs[0]}, nil, f, via, false, nil, silNow).closes() {
				return "closes"
			}
		}
		return got
	}
	const unnamed = "ruled out line_not_stated"
	for _, c := range []struct {
		display, ver string
		v            Vuln
		want         string
	}{
		{"Mozilla Firefox (x64 en-US)", "160.0.1", all("2026-12-08", "115.47-116", "153.9-154", "162-"), "finding"},
		{"Mozilla Firefox (x64 en-US)", "162.0.2", all("2026-12-08", "115.47-116", "153.9-154", "162-"), "closes"},
		{"Mozilla Firefox (x64 en-US)", "153.0.3", all("2026-12-08", "115.47-116", "153.9-154", "162-"), "finding"}, // ESR or not: inside both
		{"Mozilla Firefox ESR (x64 en-US)", "115.47.0", all("2026-12-08", "115.47-116", "153.9-154", "162-"), "closes"},
		{"Mozilla Firefox ESR (x64 en-US)", "115.46.0", all("2026-12-08", "115.47-116", "153.9-154", "162-"), "finding"},
		{"Mozilla Firefox ESR (x64 en-US)", "153.9.0", all("2026-12-08", "115.47-116", "153.9-154", "162-"), "closes"},
		{"Mozilla Firefox ESR (x64 en-US)", "140.17.0", all("2026-12-08", "115.47-116", "153.9-154", "162-"), "finding"}, // its line's end had come
		{"Mozilla Firefox ESR (x64 en-US)", "115.47.0", all("2026-12-08", "153.9-154", "162-"), unnamed},                 // came out with 162
		{"Mozilla Firefox ESR (x64 en-US)", "115.30.0", all("2026-12-08", "153.9-154", "162-"), unnamed},                 // an older build of a line still released
		{"Mozilla Firefox ESR (x64 en-US)", "128.14.0", all("2026-12-08", "153.9-154", "162-"), "finding"},
		{"Mozilla Firefox ESR (x64 en-US)", "153.9.0", all("2026-12-08", "162-"), unnamed},  // the fix is in the normal release alone
		{"Mozilla Firefox ESR (x64 en-US)", "128.14.0", all("2026-12-08", "162-"), unnamed}, // so no ESR update answers it, out of support or not
		{"Mozilla Firefox ESR (x64 en-US)", "128.14.0", all("2026-12-08", "115.47-116", "162-"), unnamed},
		{"Mozilla Firefox ESR (x64 en-US)", "128.14.0", all("2025-08-19", "140.2-141", "142-"), unnamed},
		{"Mozilla Firefox ESR (x64 en-US)", "128.14.0", all("2025-09-16", "140.3-141", "143-"), "finding"}, // the day its line ended
		{"Mozilla Firefox ESR (x64 en-US)", "153.9.0", all("2025-07-22", "128.13-129", "140.1-141", "141-"), "closes"},
	} {
		if got := says(silProgram("s", c.display, "Mozilla", "Firefox", c.ver, "mozilla|firefox"), c.v); got != c.want {
			t.Errorf("%s %s, fixed in %q, published %s: %s, want %s", c.display, c.ver, rowWords(c.v.StatedUnaffected), c.v.Published.Format(time.DateOnly), got, c.want)
		}
	}

	// the feeds leave the record's "before 128.3.1" out beside NVD's rows: that line is not one the maker leaves out
	cut := silCVE("CVE-2026-2005", true, foxRow(foxESR, "", "115.16.1"), foxRow(foxPlain, "", "131.0.2"), foxRow(foxESR, "128.1.0", "128.3.1"),
		foxEntry(foxRecord, "", "131.0.2"), foxEntry(foxESRName, "", "115.16.1"))
	cut.Published, cut.Releases = day("2024-10-09"), dates
	for ver, want := range map[string]string{"128.3.0": "finding", "128.3.1": "closes", "115.16.0": "finding", "115.16.1": "closes"} {
		if got := says(silProgram("s", "Mozilla Firefox ESR (x64 en-US)", "Mozilla", "Firefox", ver, "mozilla|firefox"), cut); got != want {
			t.Errorf("ESR %s beside a record without its line: %s, want %s", ver, got, want)
		}
	}

	// a program its installer registers as "Firefox ESR" is a product of its own in some lists
	for ver, want := range map[string]string{"115.46.0": "finding", "115.47.0": "closes", "115.46.0esr": "finding", "153.9.0": "closes", "140.17.0": "finding"} {
		if got := says(silProgram("s", "Firefox ESR", "Mozilla", "Firefox ESR", ver, "mozilla|firefox esr"), all("2026-12-08", "115.47-116", "153.9-154", "162-")); got != want {
			t.Errorf("Firefox ESR %s: %s, want %s", ver, got, want)
		}
	}
	if got := says(silProgram("s", "Firefox ESR", "Mozilla", "Firefox ESR", "153.9.0", "mozilla|firefox esr"), all("2026-12-08", "162-")); got != unnamed {
		t.Errorf("Firefox ESR 153.9.0, fixed in the normal release alone: %s", got)
	}

	// the record names the product for a phone alone, NVD's row the product: NVD's row is the list
	phone := silCVE("CVE-2026-2003", false, foxRow(foxNVD, "", "131.2"), foxEntry("cpe:2.3:*:mozilla:firefoxforios:*:*:*:*:*:*:*:*", "", "131.2"))
	if got := says(silProgram("s", "Mozilla Firefox ESR (x64 en-US)", "Mozilla", "Firefox", "115.47.0", "mozilla|firefox"), phone); got != unnamed {
		t.Errorf("ESR 115.47.0 beside NVD's row of a phone's flaw: %s", got)
	}

	// without the source's days (it has no Thunderbird): the build's own number, or the next ESR not out yet
	bird := func(ver string, fixed ...string) string {
		v := silCVE("CVE-2026-2001", false)
		foxFixed(&v, fixed...)
		for _, afs := range [][]Affected{v.Affected, v.StatedUnaffected} {
			for i := range afs {
				afs[i].CPE = strings.Replace(afs[i].CPE, "firefox", "thunderbird", 1)
			}
		}
		v.Origin, v.RangesFrom = RangeCNA, RangesCVEOrg
		return says(silProgram("s", "Mozilla Thunderbird ESR (x64 en-US)", "Mozilla", "Thunderbird", ver, "mozilla|thunderbird"), v)
	}
	for _, c := range []struct {
		ver   string
		fixed []string
		want  string
	}{
		{"153.9.0", []string{"153.9-154", "162-"}, "closes"},
		{"153.5.0", []string{"153.9-154", "162-"}, "finding"},
		{"153.5.0", []string{"162-"}, unnamed},                     // the next ESR is after 162
		{"140.17.0", []string{"162-"}, unnamed},                    // no later ESR has a fix to go to
		{"140.17.0", []string{"153.4-154", "157-"}, unnamed},       // it came out with 157
		{"140.17.0", []string{"153.3-154", "156.0.2-"}, unnamed},   // after the point release
		{"140.16.0", []string{"153.3-154", "156.0.2-"}, "finding"}, // came out with 156.0, before it
	} {
		if got := bird(c.ver, c.fixed...); got != c.want {
			t.Errorf("Thunderbird ESR %s, fixed in %v: %s, want %s", c.ver, c.fixed, got, c.want)
		}
	}
}

// The sentence of an ESR line the maker's list leaves out names the releases that fix the CVE and the line.
func TestESRUnnamed_Sentence(t *testing.T) {
	t.Parallel()
	v := silCVE("CVE-2026-2002", false, foxRow(foxNVD, "", "162.0"))
	foxFixed(&v, "140.17-141", "153.9-154", "162-")
	vs := []Vuln{v}
	ParseCPEs(vs)
	s := silProgram("s", "Mozilla Firefox ESR (x64 en-US)", "Mozilla", "Firefox", "115.47.0", "mozilla|firefox")
	a := Asset{ID: "a", Name: "pc", Software: []Software{s}}
	res := MatchAsset(a, vs, map[string]bool{v.CVE: true}, silNow) // an open finding of the pair carries the sentence
	if len(res.Unlisted) != 1 {
		t.Fatalf("ruled out %+v, new %+v, not affected %+v", res.Unlisted, res.New, res.NotAffected)
	}
	want := "Mozilla's own record of CVE-2026-2002 names the releases that fix it (162, ESR 140.17 and ESR 153.9) and none of ESR 115, which it still released then, " +
		"so no update of Mozilla Firefox ESR (x64 en-US) 115.47.0 answers it and Vedette opens nothing for it."
	if got := res.Unlisted[0].Evidence.Summary; got != want {
		t.Errorf("got  %q\nwant %q", got, want)
	}

	v = silCVE("CVE-2026-2006", false, foxRow(foxNVD, "", "162.0"))
	v.Published = time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)
	foxFixed(&v, "162-")
	vs = []Vuln{v}
	ParseCPEs(vs)
	a.Software[0].Version = "140.10.0"
	res = MatchAsset(a, vs, map[string]bool{v.CVE: true}, silNow)
	want = "Mozilla's own record of CVE-2026-2006 names the releases that fix it (162) and none of ESR 140, nor of a later ESR, so no ESR update of " +
		"Mozilla Firefox ESR (x64 en-US) 140.10.0 answers it and Vedette opens nothing for it."
	if len(res.Unlisted) != 1 || res.Unlisted[0].Evidence.Summary != want {
		t.Errorf("an ESR out of support: %+v, want %q", res.Unlisted, want)
	}
}

// The update a finding names is of the build's own edition: the normal release's, or the ESR's of its line, or of the next line that has one.
func TestFixOf_TheBuildsOwnEdition(t *testing.T) {
	t.Parallel()
	v := silCVE("CVE-2026-2004", false, foxRow(foxNVD, "", "162.0"))
	foxFixed(&v, "115.47-116", "153.9-154", "162-")
	vs := []Vuln{v}
	ParseCPEs(vs)
	for _, c := range []struct{ display, product, ver, want string }{
		{"Mozilla Firefox (x64 en-US)", "Firefox", "160.0.1", "162"},
		{"Mozilla Firefox (x64 en-US)", "Firefox", "145.0", "162"},
		{"Mozilla Firefox (x64 en-US)", "Firefox", "153.0.3", "162"},
		{"Mozilla Firefox ESR (x64 en-US)", "Firefox", "115.46.0", "115.47"},
		{"Mozilla Firefox ESR (x64 en-US)", "Firefox", "153.0", "153.9"},
		{"Mozilla Firefox ESR (x64 en-US)", "Firefox", "153.5.0", "153.9"},
		{"Mozilla Firefox ESR (x64 en-US)", "Firefox", "140.17.0", "153.9"},
		{"Firefox ESR", "Firefox ESR", "115.46.0esr", "115.47"},
	} {
		s := silProgram("s", c.display, "Mozilla", c.product, c.ver, "mozilla|firefox")
		if got := FixOf(Asset{ID: "a", Name: "pc", Software: []Software{s}}, s, vs[0]); got.Version != c.want {
			t.Errorf("%s %s: update to %q (%s), want %q", c.display, c.ver, got.Version, got.Kind, c.want)
		}
	}
}
