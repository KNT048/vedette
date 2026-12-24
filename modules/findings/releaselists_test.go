package findings

import (
	"slices"
	"strings"
	"testing"
	"time"
)

// A made-up vendor that lists the last affected release of each line, read by the same data row the shipped ones are.
func init() {
	releaseLists["acme"] = releaseList{Vendor: "acme", Name: "Acme", Listed: listedPerLine, Ref: "https://acme.example/advisories"}
}

var relPublished = silNow.AddDate(0, -2, 0)

// relLines are the release lines of a made-up product: 6.1 and 7.0 out of support before relPublished, 7.1 out of support after it,
// 7.2 and 7.3 supported.
func relLines(vendor, product string, lines ...ReleaseLine) []ProductReleases {
	if len(lines) == 0 {
		day := func(y int) time.Time { return time.Date(y, 1, 15, 0, 0, 0, 0, time.UTC) }
		lines = []ReleaseLine{{Line: "6.1", Released: day(2019), EOL: day(2024)}, {Line: "7.0", Released: day(2022), EOL: day(2026)},
			{Line: "7.1", Released: day(2024), EOL: silNow.AddDate(0, -1, 0)}, {Line: "7.2", Released: day(2025)}, {Line: "7.3", Released: day(2026)}}
	}
	return []ProductReleases{{Product: ProductRef{Vendor: vendor, Product: product}, Lines: lines}}
}

func relCVE(kev bool, rels []string, edit ...func(*Vuln)) Vuln {
	var cpes []string
	for _, r := range rels {
		cpes = append(cpes, "cpe:2.3:a:acme:widget:"+r+":*:*:*:*:*:*:*")
	}
	v := silCVE("CVE-2026-90001", false, silExact(true, cpes...)...)
	v.Published, v.Releases = relPublished, relLines("acme", "widget")
	if kev {
		v.Vendor, v.Product, v.Source = "Acme", "Widget", "cisa-kev"
	}
	for _, f := range edit {
		f(&v)
	}
	return v
}

func relWidget(ver string) Software {
	return silProgram("s-w", "Acme Widget", "Acme", "Widget", ver, "acme|widget")
}

func relOutcome(t *testing.T, sw Software, os string, v Vuln) string {
	t.Helper()
	a := Asset{ID: "d-1", Name: "host-01", OS: os, AgentOS: os, Software: []Software{sw}}
	res := MatchAsset(a, []Vuln{v}, map[string]bool{v.CVE: true}, silNow) // a finding of it is held: a proof is listed
	for _, m := range res.NotAffected {
		if m.CVE == v.CVE {
			return "proof"
		}
	}
	return silOutcome(t, a, []Vuln{v})[v.CVE]
}

func TestReleaseList_ALineIsAffectedUpToItsListedRelease(t *testing.T) {
	t.Parallel()
	listed := []string{"7.1.14", "7.2.2"}
	for _, kev := range []bool{false, true} {
		for ver, want := range map[string]string{
			"7.1.4": "finding", "7.1.14": "finding", "7.2.0": "finding", "7.2.2": "finding",
			"7.1.14.172425": "finding", // an appended build compares by the listed numbers
			"7.1.16":        "proof", "7.2.4.172425": "proof",
			"7.0.2": "finding", // an older line, out of support before the CVE, the list naming a later one
		} {
			if got := relOutcome(t, relWidget(ver), "", relCVE(kev, listed)); got != want {
				t.Errorf("kev=%v %s: %q, want %q", kev, ver, got, want)
			}
		}
		// what the list does not reach is read as without release lines: an older major, a later line, a line alone
		for _, ver := range []string{"6.1.50", "7.3.0", "7.1", "8.0.1", "7.1.4-rc1"} {
			without := relCVE(kev, listed, func(v *Vuln) { v.Releases = nil })
			if got, want := relOutcome(t, relWidget(ver), "", relCVE(kev, listed)), relOutcome(t, relWidget(ver), "", without); got != want {
				t.Errorf("kev=%v %s: %q, want today's %q", kev, ver, got, want)
			}
		}
	}
}

// Every guard leaves exactly the answer given without release-line data.
func TestReleaseList_Guards(t *testing.T) {
	t.Parallel()
	listed := []string{"7.1.14", "7.2.2"}
	row := func(rel string) string { return "cpe:2.3:a:acme:widget:" + rel + ":*:*:*:*:*:*:*" }
	edit := func(f func(*Vuln)) Vuln { return relCVE(true, listed, f) }
	day := func(y int) time.Time { return time.Date(y, 1, 15, 0, 0, 0, 0, time.UTC) }
	lines := func(rels []string, ls ...ReleaseLine) Vuln {
		return relCVE(true, rels, func(v *Vuln) { v.Releases = relLines("acme", "widget", ls...) })
	}
	for name, c := range map[string]struct {
		ver string
		v   Vuln
	}{
		"another party's record": {"7.1.4", edit(func(v *Vuln) { v.Affected[0].VendorCNA = false })},
		"a lost row":             {"7.1.4", edit(func(v *Vuln) { v.Affected[1].Lost = true })},
		"an open row": {"7.1.4", edit(func(v *Vuln) {
			v.Affected = append(v.Affected, Affected{CPE: row("*"), Range: VersionRange{StartIncl: "7.0.0"}, VendorCNA: true})
		})},
		"a ranged row": {"7.1.4", edit(func(v *Vuln) {
			v.Affected = append(v.Affected, Affected{CPE: row("*"), Range: VersionRange{StartIncl: "6.0.0", EndIncl: "6.1.2"}, VendorCNA: true})
		})},
		"unlisted versions stated unaffected": {"7.1.16", edit(func(v *Vuln) { v.Affected[0].DefaultUnaffected = true })},
		"two lists that disagree": {"7.1.4", edit(func(v *Vuln) {
			v.Affected = append(v.Affected, Affected{CPE: row("7.1.12"), VendorCNA: true, AffectedOnly: true})
		})},
		"a vendor with no list": {"7.1.4", func() Vuln {
			v := relCVE(true, listed)
			for i := range v.Affected {
				v.Affected[i].CPE = strings.Replace(v.Affected[i].CPE, ":acme:", ":globex:", 1)
			}
			v.Releases = relLines("globex", "widget")
			return v
		}()},
		"a value that is only a line": {"11.4.42", lines([]string{"11.4"}, ReleaseLine{Line: "11", Released: day(2018)}, ReleaseLine{Line: "11.4", Released: day(2019)})},
		"a two-number value":          {"8.62.07", lines([]string{"8.62"}, ReleaseLine{Line: "8.62", Released: day(2024)})},
		"releases of a line the data does not name": {"14.1.1.0.240101",
			lines([]string{"14.1.1.0.0", "14.1.2.0.0"}, ReleaseLine{Line: "14.1", Released: day(2020)})},
		"a patch level after the listed release": {"12.2.1.4.0.240101",
			lines([]string{"12.2.1.4.0"}, ReleaseLine{Line: "12.2", Released: day(2015)})},
		"no line data": {"7.1.16", relCVE(true, listed, func(v *Vuln) { v.Releases = nil })},
	} {
		without := c.v
		without.Releases = nil
		got, want := relOutcome(t, relWidget(c.ver), "", c.v), relOutcome(t, relWidget(c.ver), "", without)
		if got != want {
			t.Errorf("%s (%s): %q, want today's %q", name, c.ver, got, want)
		}
	}
}

// An older line is affected only where its support ended before the CVE was published and the list names a later line of its major.
func TestReleaseList_AnOlderLine(t *testing.T) {
	t.Parallel()
	day := func(y int) time.Time { return time.Date(y, 1, 15, 0, 0, 0, 0, time.UTC) }
	with := func(eol time.Time) Vuln {
		return relCVE(true, []string{"7.2.2"}, func(v *Vuln) {
			v.Releases = relLines("acme", "widget", ReleaseLine{Line: "7.0", Released: day(2022), EOL: eol}, ReleaseLine{Line: "7.2", Released: day(2025)})
		})
	}
	for name, c := range map[string]struct {
		eol  time.Time
		want bool
	}{
		"out of support before the CVE": {day(2026), true},
		"supported at publication":      {silNow.AddDate(0, -1, 0), false},
		"end of support not known":      {time.Time{}, false},
	} {
		if got := relOutcome(t, relWidget("7.0.4"), "", with(c.eol)); (got == "finding") != c.want {
			t.Errorf("%s: %q", name, got)
		}
	}
}

func TestReleaseList_TheEvidenceSaysWhatTheVendorListed(t *testing.T) {
	t.Parallel()
	a := func(ver string) MatchResult {
		return MatchAsset(Asset{ID: "d-1", Name: "host-01", Software: []Software{relWidget(ver)}}, []Vuln{relCVE(true, []string{"7.1.14", "7.2.2"})},
			map[string]bool{"CVE-2026-90001": true}, silNow)
	}
	for ver, want := range map[string]string{
		"7.1.4": "Acme lists 7.1.14 as affected by CVE-2026-90001, and lists the last affected release of each line",
		"7.0.2": "Acme lists only 7.1.14, 7.2.2 as affected by CVE-2026-90001. It does not test releases out of support",
		"7.2.4": "is later than 7.2.2, the release of line 7.2 that Acme lists as affected",
	} {
		r := a(ver)
		var got []string
		for _, m := range slices.Concat(r.New, r.Existing, r.NotAffected) {
			got = append(got, m.Evidence.Summary)
		}
		if len(got) != 1 || !strings.Contains(got[0], want) || !strings.Contains(got[0], "https://acme.example/advisories") ||
			strings.Contains(got[0], "NVD lists") {
			t.Errorf("%s: %q, want it to say %q", ver, got, want)
		}
	}
}

// A distribution's package is never read by the vendor's list: its version is the distribution's build.
func TestReleaseList_NeverADistributionsPackage(t *testing.T) {
	t.Parallel()
	sw := silPkg("s-p", "Acme", "Widget", "7.1.4", "7.1.4-1ubuntu2", "acme-widget", "acme|widget")
	v := silFresh(relCVE(true, []string{"7.1.14"}))
	without := v
	without.Releases = nil
	if got, want := relOutcome(t, sw, silUbuntu, v), relOutcome(t, sw, silUbuntu, without); got != want {
		t.Errorf("%q, want %q", got, want)
	}
}

// The finding of an affected release closes once the device runs a release past the listed one; an older line's never names a fix.
func TestReleaseList_TheFindingClosesPastTheListedRelease(t *testing.T) {
	t.Parallel()
	w := newSilWorld(t, "", relWidget("7.1.4"))
	v := relCVE(true, []string{"7.1.14", "7.2.2"})
	fs, _ := w.pass(t, v)
	if len(fs) != 1 || fs[0].State != StateOpen {
		t.Fatalf("setup: %+v", fs)
	}
	w.dev.Software[0].Version = "7.1.16"
	fs, _ = w.pass(t, v)
	if len(fs) != 1 || fs[0].State == StateOpen {
		t.Fatalf("past the listed release: %+v (held %q)", fs, fs[0].held())
	}
}

// The shipped entry, on the catalogue's Windows name: Oracle's list of single releases, NVD's rows and the record's beside them.
func TestReleaseList_OracleVirtualBox(t *testing.T) {
	t.Parallel()
	cpe := func(r string) string { return "cpe:2.3:a:oracle:vm_virtualbox:" + r + ":*:*:*:*:*:*:*" }
	v := silCVE("CVE-2026-90002", false, silExact(true, cpe("7.1.14"), cpe("7.2.2"), cpe("7.1.14"), cpe("7.2.2"))...)
	v.Affected[2].AffectedOnly, v.Affected[3].AffectedOnly = true, true
	v.Published, v.Releases = relPublished, relLines("oracle", "vm_virtualbox")
	for ver, want := range map[string]string{"7.1.4": "finding", "7.1.14.172425": "finding", "7.1.16.172425": "proof"} {
		sw := silProgram("s-v", "Oracle VirtualBox "+ver, "Oracle", "VirtualBox", ver)
		if got := relOutcome(t, sw, silWin, v); got != want {
			t.Errorf("%s: %q, want %q", ver, got, want)
		}
	}
	a := Asset{ID: "d-1", Name: "host-01", Software: []Software{silProgram("s-v", "Oracle VirtualBox", "Oracle", "VirtualBox", "7.1.4")}}
	v.Vendor, v.Product = "Oracle", "VirtualBox"
	if f := FixedInFor(a, v); f == nil || f.Kind != "up_to" || f.Fixed != "7.1.14" {
		t.Errorf("fixed in %+v, want up to 7.1.14", f)
	}
}

func TestLoadReleaseLists(t *testing.T) {
	t.Parallel()
	if releaseListsErr != nil || releaseLists["oracle"].Name != "Oracle" {
		t.Fatalf("the shipped file: %v %+v", releaseListsErr, releaseLists["oracle"])
	}
	for _, bad := range []string{
		`{"vendors":[]}`,
		`{"vendors":[{"vendor":"a","name":"A","listed":"last_affected_per_line","ref":"https://a.example","extra":1}]}`,
		`{"vendors":[{"vendor":"a","name":"A","listed":"every_affected","ref":"https://a.example"}]}`,
		`{"vendors":[{"vendor":"a","name":"A","listed":"last_affected_per_line","ref":""}]}`,
	} {
		if _, err := loadReleaseLists([]byte(bad)); err == nil {
			t.Errorf("read %s", bad)
		}
	}
}
