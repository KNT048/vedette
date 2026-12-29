package bulletinfacts

import (
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// testdata/channel-builds.json is the facts read from Microsoft's security update notes for September to December 2026.
func realChannels(t *testing.T) ChannelSource {
	t.Helper()
	data, err := os.ReadFile("testdata/channel-builds.json")
	if err != nil {
		t.Fatal(err)
	}
	f, err := ParseChannels(data)
	if err != nil {
		t.Fatal(err)
	}
	return f.Sources[0]
}

// testdata/channel-builds-all.json is the facts of every entry of the page, 2018 to December 2026.
func wholePage(t *testing.T) ChannelSource {
	t.Helper()
	data, err := os.ReadFile("testdata/channel-builds-all.json")
	if err != nil {
		t.Fatal(err)
	}
	f, err := ParseChannels(data)
	if err != nil {
		t.Fatal(err)
	}
	return f.Sources[0]
}

func inSpans(t *testing.T, spans []Span, v string) bool {
	t.Helper()
	nums := func(s string) []int {
		var out []int
		for f := range strings.SplitSeq(s, ".") {
			out = append(out, atoi(f))
		}
		return out
	}
	return slices.ContainsFunc(spans, func(s Span) bool {
		return (s.From == "" || slices.Compare(nums(v), nums(s.From)) >= 0) && slices.Compare(nums(v), nums(s.Fixed)) < 0
	})
}

// Every build the page lists for a month is free of that month's CVEs and of every earlier month's, on every channel; the build the
// same line had the month before still has the month's CVEs.
func TestChannelAffected_ListedBuildsAreFixed(t *testing.T) {
	t.Parallel()
	src := realChannels(t)
	affected := src.Affected()
	latest := map[string]int{}
	for i, r := range src.Releases {
		for _, c := range r.CVEs {
			latest[c] = i
		}
	}
	prev := map[int]string{} // line -> its build of the month before
	checked := 0
	for i, r := range src.Releases {
		for _, b := range r.Builds {
			v := src.Prefix + b
			for cve, j := range latest {
				if j <= i && inSpans(t, affected[cve], v) {
					t.Errorf("%s: build %s of %s is called affected by %s of %s", r.Date, b, r.Date, cve, src.Releases[j].Date)
				}
			}
			line, _, _ := Build(b)
			if old, ok := prev[line]; ok && old != b { // the page lists some builds two months running: its word is kept
				for cve, j := range latest {
					if j == i {
						checked++
						if !inSpans(t, affected[cve], src.Prefix+old) {
							t.Errorf("%s: build %s of the month before is not called affected by %s", r.Date, old, cve)
						}
					}
				}
			}
			prev[line] = b
		}
	}
	if checked < 500 {
		t.Fatalf("only %d older builds checked", checked)
	}
}

func TestChannelAffected_Lines(t *testing.T) {
	t.Parallel()
	src := ChannelSource{Prefix: "16.0.", Releases: []ChannelRelease{
		{Date: "2026-11-10", Builds: []string{"14334.21048", "20527.20192"}, CVEs: []string{"CVE-2026-0001"}},
		{Date: "2026-12-08", Builds: []string{"14334.21116", "19725.20796", "20625.20202"}, CVEs: []string{"CVE-2026-0002"}},
	}}
	got := src.Affected()
	for v, want := range map[string][2]bool{
		"16.0.14334.21047": {true, true},
		"16.0.14334.21048": {false, true},
		"16.0.18000.20000": {true, true}, // an older line with no fix: update to the next line
		"16.0.19725.20000": {true, true}, // fixed for November only by the December build of its line
		"16.0.19725.20796": {false, false},
		"16.0.20625.20000": {false, true}, // newer than any line November lists
		"16.0.20625.20202": {false, false},
		"16.0.21000.20000": {false, false},
	} {
		if a := inSpans(t, got["CVE-2026-0001"], v); a != want[0] {
			t.Errorf("November's CVE, %s: affected %v", v, a)
		}
		if a := inSpans(t, got["CVE-2026-0002"], v); a != want[1] {
			t.Errorf("December's CVE, %s: affected %v", v, a)
		}
	}
}

func TestChannelComplete(t *testing.T) {
	t.Parallel()
	src := ChannelSource{Releases: []ChannelRelease{
		{Date: "2026-10-13", Builds: []string{"14334.20974"}, CVEs: []string{"CVE-2026-0001"}},
		{Date: "2026-11-10", Builds: []string{"14334.21048"}, CVEs: []string{"CVE-2026-0002"}},
	}}
	got := src.Complete(map[string]string{
		"CVE-2026-0001": "14334.21048", // listed: the page's word stays
		"CVE-2026-0003": "14334.20974",
		"CVE-2026-0004": "14334.21000",
		"CVE-2026-0005": "5561.1001", // an MSI edition's build: no line of the page
	})
	if !slices.Equal(got.Releases[0].CVEs, []string{"CVE-2026-0001", "CVE-2026-0003"}) || !slices.Equal(got.Releases[1].CVEs, []string{"CVE-2026-0002", "CVE-2026-0004"}) {
		t.Errorf("releases: %v", got.Releases)
	}
	if len(src.Releases[0].CVEs) != 1 {
		t.Error("Complete changed its source")
	}
}

func TestParseChannels_RefusesWhatItDoesNotKnow(t *testing.T) {
	t.Parallel()
	good, err := os.ReadFile("testdata/channel-builds.json")
	if err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string][2]string{
		"unknown field": {`"schema":`, `"new":1,"schema":`},
		"bad build":     {`"20625.20202"`, `"20625"`},
		"other schema":  {ChannelsSchema, "vedette.channel-builds.v2"},
		"not https":     {`"https://`, `"http://`},
	} {
		if _, err := ParseChannels([]byte(strings.Replace(string(good), edit[0], edit[1], 1))); err == nil {
			t.Errorf("%s: read", name)
		}
	}
}

// The two entries of the real page that list few lines after a CVE's own entry (April 2025, August 2021): the lines of the earlier
// entry stay, so an unpatched Current Channel build is affected, and Office 2013 (15.0) is not spoken for.
func TestChannelAffected_OutOfBandEntries(t *testing.T) {
	t.Parallel()
	src := ChannelSource{Prefix: "16.0.", Releases: []ChannelRelease{
		{Date: "2021-08-10", Builds: []string{"10377.20023", "12527.22017", "13127.21736", "13801.20864", "14026.20352", "14131.20360", "14228.20250"}, CVEs: []string{"CVE-2021-34478"}},
		{Date: "2021-08-17", Builds: []string{"12527.22021"}, CVEs: []string{"CVE-2021-34478"}},
		{Date: "2025-03-11", Builds: []string{"18526.20168", "18623.20100"}, CVEs: []string{"CVE-2025-24057"}},
		{Date: "2025-04-08", Builds: []string{"18526.20264", "18623.20178"}, CVEs: []string{"CVE-2025-27751"}},
		{Date: "2025-04-15", Builds: []string{"18526.20286"}, CVEs: []string{"CVE-2025-27751", "CVE-2025-99999"}},
	}}
	got := src.Affected()
	for _, c := range []struct {
		cve, ver string
		affected bool
	}{
		{"CVE-2025-27751", "16.0.18623.20100", true},
		{"CVE-2025-27751", "16.0.18623.20178", false},
		{"CVE-2025-27751", "16.0.18526.20264", true}, // the later entry's build replaces the line it names
		{"CVE-2025-27751", "16.0.18526.20286", false},
		{"CVE-2025-99999", "16.0.18623.20100", true}, // listed only by the out-of-band entry: the newer line got no fix yet
		{"CVE-2021-34478", "16.0.14228.20226", true},
		{"CVE-2021-34478", "16.0.14228.20250", false},
		{"CVE-2021-34478", "16.0.12527.22017", true},
		{"CVE-2021-34478", "15.0.5603.1000", false},
		{"CVE-2025-27751", "15.0.5603.1000", false},
	} {
		if a := inSpans(t, got[c.cve], c.ver); a != c.affected {
			t.Errorf("%s on %s: affected %v", c.cve, c.ver, a)
		}
	}
}

// Over every entry of the page: for every CVE and every line an entry listing it names, the fixed build (the latest of those entries
// that names the line) is not affected and the build before it is; and for every line the page listed before the CVE's first entry,
// the line's last build before that day is affected.
func TestChannelAffected_EveryCVEAndLine(t *testing.T) {
	t.Parallel()
	for name, src := range map[string]ChannelSource{"four months": realChannels(t), "the whole page": wholePage(t)} {
		affected := src.Affected()
		fixed := map[string]map[int]int{} // CVE -> line -> the revision that fixes it
		first := map[string]int{}         // CVE -> its first entry
		for i, r := range src.Releases {
			for _, c := range r.CVEs {
				if fixed[c] == nil {
					fixed[c], first[c] = map[int]int{}, i
				}
				for _, b := range r.Builds {
					line, rev, _ := Build(b)
					fixed[c][line] = rev
				}
			}
		}
		pairs, wrong := 0, 0
		check := func(cve string, line, rev int, want bool) {
			pairs++
			v := src.Prefix + strconv.Itoa(line) + "." + strconv.Itoa(rev)
			if inSpans(t, affected[cve], v) != want {
				if wrong++; wrong <= 10 {
					t.Errorf("%s: %s on %s: affected %v", name, cve, v, !want)
				}
			}
		}
		for cve, lines := range fixed {
			for line, rev := range lines {
				check(cve, line, rev, false)
				check(cve, line, rev-1, true)
			}
			before := map[int]int{}
			for _, r := range src.Releases[:first[cve]] {
				for _, b := range r.Builds {
					line, rev, _ := Build(b)
					before[line] = rev
				}
			}
			for line, rev := range before {
				if f, ok := lines[line]; !ok || rev < f { // the page lists some builds again with a later month: its word is kept
					check(cve, line, rev, true)
				}
			}
		}
		// the rule for CVEs older than the page: from each line's lowest listed build on fixed, below it nothing stated
		day, held := src.Floor()
		lowest := map[int]int{}
		for _, r := range src.Releases {
			for _, b := range r.Builds {
				if line, rev, _ := Build(b); lowest[line] == 0 || rev < lowest[line] {
					lowest[line] = rev
				}
			}
		}
		var spans []Span
		for _, h := range held {
			spans = append(spans, Span{From: h.From, Fixed: h.Before})
		}
		for line, rev := range lowest {
			for r, want := range map[int]bool{rev: true, rev - 1: false} {
				pairs++
				v := src.Prefix + strconv.Itoa(line) + "." + strconv.Itoa(r)
				// every line newer than all of the first entry's is later than the fix, listed or not
				newer := !want && newerThanEvery(src.Releases[0], line)
				if inSpans(t, spans, v) != (want || newer) {
					wrong++
					t.Errorf("%s: held before %s: %s: %v", name, day, v, !want)
				}
			}
		}
		t.Logf("%s: %d CVEs, %d (CVE, line) checks, %d wrong", name, len(fixed), pairs, wrong)
	}
}

func newerThanEvery(r ChannelRelease, line int) bool {
	return !slices.ContainsFunc(r.Builds, func(b string) bool { l, _, _ := Build(b); return l >= line })
}
