package findings

import (
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func factsDay(s string) time.Time {
	t, err := time.Parse(time.DateOnly, s)
	if err != nil {
		panic(err)
	}
	return t
}

// quillFacts is an entry of a CVE on CISA's list whose rows name two products, each with its release lines and a fix bound. The mail
// bound's day is NVD's last change of the record, years after the fix shipped.
func quillFacts() Vuln {
	mail, browser := ProductRef{Vendor: "quillfeather", Product: "mail"}, ProductRef{Vendor: "quillfeather", Product: "browser"}
	return Vuln{CVE: cveQuill, Vendor: "Quillfeather", Product: "Mail", Source: "cisa-kev", DateAdded: factsDay("2022-03-25"),
		RequiredAction: "Apply updates per vendor instructions.",
		Releases: []ProductReleases{
			{Product: mail, Lines: []ReleaseLine{{Line: "7", Released: factsDay("2010-01-05")}, {Line: "9", Released: factsDay("2014-03-18")}}},
			{Product: browser, Lines: []ReleaseLine{{Line: "9", Released: factsDay("2013-01-01")}}},
		},
		FixBounds: []FixBound{
			{Product: mail, At: time.Date(2025, 6, 4, 22, 30, 0, 0, time.UTC), Origin: RangeNVD, Fixes: []string{"7.7"}},
			{Product: browser, At: time.Date(2012, 9, 1, 0, 0, 0, 0, time.UTC), Origin: RangeCNA, Fixes: []string{"8.1"}},
		}}
}

// The facts give what Vedette holds that places the installed line against the fix: the publication day (said not to be the fix's), the
// first release day of the line that holds the installed versions (once for both), the fixed releases, and CISA's entry. Only the line's
// own product: the other product's line and fix stay out, and so does a line no version is on.
func TestResearch_TheFactsGiveTheDatesVedetteHolds(t *testing.T) {
	t.Parallel()
	got := researchFacts(CVERecordText{Published: factsDay("2012-08-01")}, quillFacts(), "quillfeather|mail", []string{"9.2.1", "9.3.0"})
	want := strings.Join([]string{
		"Published: the CVE was published on 2012-08-01 (the day of its record, not of its fix).",
		"Release line: quillfeather mail 9 was first released on 2014-03-18 (endoflife.date).",
		"Fixes stated: NVD's or the vendor's own rows of quillfeather mail state the fixed releases 7.7.",
		"Exploited: the CVE is on CISA's Known Exploited Vulnerabilities catalog, added on 2022-03-25. CISA's required action: Apply updates per vendor instructions.",
	}, "\n")
	if got != want {
		t.Errorf("facts:\n%s\nwant:\n%s", got, want)
	}
}

// An old fix, a newer line and a bound whose day is long after both (NVD changed the record in 2025, or the box read the CNA's record
// today): the fixes go with no day. Read as the fix's day, the bound would put line 9 (2014) before a fix that shipped in 2012.
func TestResearch_AFixBoundsLateDayIsNeverSent(t *testing.T) {
	t.Parallel()
	for _, origin := range []string{RangeNVD, RangeCNA} {
		v := quillFacts()
		v.FixBounds[0].Origin = origin
		got := researchFacts(CVERecordText{Published: factsDay("2012-08-01")}, v, "quillfeather|mail", []string{"9.2.1"})
		if !strings.Contains(got, "fixed releases 7.7.") || !strings.Contains(got, "first released on 2014-03-18") {
			t.Errorf("%s: the fix or the line is missing: %q", origin, got)
		}
		for _, never := range []string{"stated on", "at the latest", "2025"} {
			if strings.Contains(got, never) {
				t.Errorf("%s: the facts carry %q: %q", origin, never, got)
			}
		}
	}
}

// A fact Vedette does not hold is not written: no publication day, no line holding the version, no fixed release, no list; a
// pre-release build gets no line's day (it ships before its line's first release), as the closing gate's rule.
func TestResearch_AFactVedetteDoesNotHoldIsLeftOut(t *testing.T) {
	t.Parallel()
	if got := researchFacts(CVERecordText{}, Vuln{CVE: cveQuill}, "quillfeather|mail", []string{"9.2.1"}); got != "" {
		t.Errorf("nothing known, facts %q", got)
	}
	v := quillFacts()
	v.Vendor, v.Product, v.Source, v.Published = "", "", "", factsDay("2012-08-02")
	v.FixBounds[0].Fixes = nil
	got := researchFacts(CVERecordText{}, v, "quillfeather|mail", []string{"10.0.1"})
	if got != "Published: the CVE was published on 2012-08-02 (the day of its record, not of its fix)." {
		t.Errorf("only NVD's publication day is known, facts %q", got)
	}
	for _, pre := range []string{"9.0b1", "9.0.0-rc1", "9.0.0.dev3"} {
		got := researchFacts(CVERecordText{}, quillFacts(), "quillfeather|mail", []string{pre})
		if strings.Contains(got, "Release line") || !strings.Contains(got, "Fixes stated") {
			t.Errorf("pre-release %s, facts %q", pre, got)
		}
	}
}

// More fixed releases than a fact lists: the ones nearest the installed release are kept (its own major release first, then the nearest
// below or above it), in the version order, and the rest counted with where they are, so neither the fix on the installed train nor the
// next one above it is cut while older trains fill the list. A release too long to list is counted, never cut.
func TestResearch_ALongFixListKeepsTheFixesNearestTheLine(t *testing.T) {
	t.Parallel()
	seven := func() []string {
		var fixes []string
		for i := range 10 {
			fixes = append(fixes, fmt.Sprintf("7.%d.1", i))
		}
		return fixes
	}
	long := "9.1." + strings.Repeat("1", 50)
	for _, c := range []struct {
		name  string
		fixes []string
		want  string
	}{
		{"older trains left out", append(seven(), "8.6.3", "9.0.1", "10.1.2"),
			"the fixed releases 7.5.1, 7.6.1, 7.7.1, 7.8.1, 7.9.1, 8.6.3, 9.0.1, 10.1.2 and 5 more below 7.5.1."},
		{"both sides left out, one too long", append(seven(), "9.0.1", "10.1.2", "11.1.2", "12.1.2", "13.1.2", "14.1.2", long),
			"the fixed releases 7.7.1, 7.8.1, 7.9.1, 9.0.1, 10.1.2, 11.1.2, 12.1.2, 13.1.2 and 7 more below 7.7.1 and 1 more above 13.1.2 " +
				"and 1 more too long to list."},
		{"a short list, one too long", []string{"7.7", long}, "the fixed releases 7.7 and 1 more too long to list."},
	} {
		v := quillFacts()
		v.FixBounds[0].Fixes = c.fixes
		got := researchFacts(CVERecordText{}, v, "quillfeather|mail", []string{"9.2.1"})
		if !strings.Contains(got, "Fixes stated: NVD's or the vendor's own rows of quillfeather mail state "+c.want) {
			t.Errorf("%s: facts %q, want %q", c.name, got, c.want)
		}
		if strings.Contains(got, "9.1.111") {
			t.Errorf("%s: a release too long to list was cut into the facts: %q", c.name, got)
		}
	}
}

// Past the budget the fixed releases go first and the line's first release day stays: the digest's rows state the fixes too, only the
// facts give the day. The publication day and CISA's entry are always kept.
func TestResearch_PastTheBudgetTheLinesDayStaysAndTheFixesGo(t *testing.T) {
	t.Parallel()
	facts := factsOf(CVERecordText{Published: factsDay("2012-08-01")}, quillFacts(), "quillfeather|mail", []string{"9.2.1"})
	size, ranks := 0, map[string]int{}
	for _, f := range facts {
		head, _, _ := strings.Cut(f.text, ":")
		ranks[head] = f.rank
		if f.rank < 2 {
			size += len(f.text) + 1
		}
	}
	if ranks["Fixes stated"] <= ranks["Release line"] {
		t.Fatalf("ranks %v: the fixes are not left out before the line's day", ranks)
	}
	got := wholeFacts(facts, size-1) // room for every fact but the fixes
	if !strings.Contains(got, "Release line: quillfeather mail 9") || strings.Contains(got, "Fixes stated") ||
		!strings.Contains(got, "Published: ") || !strings.Contains(got, "Exploited: ") {
		t.Errorf("facts %q", got)
	}
	if got := wholeFacts(facts, size-2); strings.Contains(got, "Release line") || !strings.Contains(got, "Exploited: ") {
		t.Errorf("one byte short of the line's day, facts %q", got)
	}
}

// The facts are whole lines within the budget: past it a whole fact is left out, never cut in the middle (a release "115.12" never
// becomes "115.1"), and the text stays valid UTF-8 whatever its letters.
func TestResearch_TheFactsDropAWholeFactPastTheBudget(t *testing.T) {
	t.Parallel()
	v := quillFacts()
	mail := ProductRef{Vendor: strings.Repeat("ö", 40) + "quillfeather", Product: "mail"}
	var lines []ReleaseLine
	var versions []string
	for i := range 20 {
		lines = append(lines, ReleaseLine{Line: fmt.Sprintf("%d", 100+i), Released: factsDay("2014-03-18")})
		versions = append(versions, fmt.Sprintf("%d.0.1", 100+i))
	}
	v.Releases = []ProductReleases{{Product: mail, Lines: lines}}
	got := researchFacts(CVERecordText{Published: factsDay("2012-08-01")}, v, "quillfeather|mail", versions)
	if len(got) > factsBudget || !utf8.ValidString(got) {
		t.Fatalf("%d bytes, valid UTF-8 %v", len(got), utf8.ValidString(got))
	}
	n := 0
	for _, l := range strings.Split(got, "\n") {
		if !strings.HasSuffix(l, ".") {
			t.Errorf("a fact cut in the middle: %q", l)
		}
		if strings.HasPrefix(l, "Release line: ") {
			n++
			if !strings.HasSuffix(l, "(endoflife.date).") {
				t.Errorf("a release line cut: %q", l)
			}
		}
	}
	if n == 0 || n == 20 || !strings.Contains(got, "Exploited: ") || !strings.Contains(got, "Published: ") {
		t.Errorf("%d release lines of 20, facts %q", n, got)
	}
}

// Feed text is one clean line: a required action with line breaks, bidi controls and 1,000 characters is one line of at most 300
// characters with no control left, a vendor's name is cut at 60 characters; a product is the line's only by its normalised name, so a
// name with a colon in it never passes as the line's product (a CPE string built from it would).
func TestResearch_TheFactsAreCleanAndOnlyTheLinesOwn(t *testing.T) {
	t.Parallel()
	v := quillFacts()
	v.RequiredAction = "Apply\nupdates \u202eper vendor\u200b instructions. " + strings.Repeat("x", 1000)
	v.Releases = []ProductReleases{
		{Product: ProductRef{Vendor: "quill" + strings.Repeat("-", 80) + "feather\u202e", Product: "mail"}, Lines: []ReleaseLine{{Line: "9", Released: factsDay("2014-03-18")}}},
		{Product: ProductRef{Vendor: "quillfeather:mail", Product: "x"}, Lines: []ReleaseLine{{Line: "9", Released: factsDay("2001-01-01")}}},
	}
	got := researchFacts(CVERecordText{}, v, "quillfeather|mail", []string{"9.2.1"})
	for _, never := range []string{"\u202e", "\u200b", "\r", "2001-01-01", ":mail"} {
		if strings.Contains(got, never) {
			t.Errorf("the facts carry %q: %q", never, got)
		}
	}
	lines := strings.Split(got, "\n")
	if len(lines) != 3 || !strings.HasPrefix(lines[0], "Release line: quill----") || !strings.HasPrefix(lines[2], "Exploited: ") {
		t.Fatalf("facts %q", got)
	}
	if vendor := strings.Fields(strings.TrimPrefix(lines[0], "Release line: "))[0]; utf8.RuneCountInString(vendor) != 60 {
		t.Errorf("vendor %q is %d characters, want 60", vendor, utf8.RuneCountInString(vendor))
	}
	if _, action, _ := strings.Cut(lines[2], "CISA's required action: "); utf8.RuneCountInString(action) != 300 ||
		!strings.HasPrefix(action, "Apply updates per vendor instructions.") {
		t.Errorf("required action %q", action)
	}
}

// An entry of VulnCheck's list alone sends nothing of it: not that it is listed, not its date, not its required action (its data stays
// on the box). The facts of the public sources still go.
func TestResearch_AVulnCheckEntrySendsNothingOfVulnCheck(t *testing.T) {
	t.Parallel()
	v := quillFacts()
	v.Source, v.DateAdded, v.RequiredAction = SourceVulnCheck, factsDay("2023-06-07"), "Apply the remediation VulnCheck lists."
	got := researchFacts(CVERecordText{Published: factsDay("2012-08-01")}, v, "quillfeather|mail", []string{"9.2.1"})
	for _, leak := range []string{"2023-06-07", "VulnCheck", "Exploited", "remediation", "required action"} {
		if strings.Contains(got, leak) {
			t.Errorf("the facts carry %q: %q", leak, got)
		}
	}
	if !strings.Contains(got, "Release line: quillfeather mail 9") || !strings.Contains(got, "Fixes stated:") {
		t.Errorf("the public facts are missing: %q", got)
	}
}

// The research request carries the facts apart from the digest, read from the CVE's entry: the digest, where a quote is credited to the
// record, holds none of them, and neither carries a device's name or address.
func TestResearch_TheFactsTravelApartFromTheDigest(t *testing.T) {
	t.Parallel()
	e, fc := quillWorld(t, "115.9.0")
	mail := ProductRef{Vendor: "quillfeather", Product: "mail"}
	e.feeds.vulns[0].Releases = []ProductReleases{{Product: mail, Lines: []ReleaseLine{{Line: "115", Released: factsDay("2023-07-11")}}}}
	e.feeds.vulns[0].FixBounds = []FixBound{{Product: mail, At: time.Date(2026, 2, 3, 8, 0, 0, 0, time.UTC), Origin: RangeNVD, Fixes: []string{"115.12"}}}
	rec := fc.records[cveQuill]
	rec.Published = factsDay("2026-01-20")
	fc.records[cveQuill] = rec
	runCheck(t, e)
	if len(fc.research) != 1 {
		t.Fatalf("%d researches, want 1", len(fc.research))
	}
	req := fc.research[0]
	for _, f := range []string{"Published: the CVE was published on 2026-01-20 (the day of its record, not of its fix).",
		"Release line: quillfeather mail 115 was first released on 2023-07-11 (endoflife.date).",
		"Fixes stated: NVD's or the vendor's own rows of quillfeather mail state the fixed releases 115.12."} {
		if !strings.Contains(req.Facts, f) {
			t.Errorf("the facts lack %q: %q", f, req.Facts)
		}
	}
	for _, f := range []string{"Published:", "endoflife.date", "2023-07-11", "Fixes stated"} {
		if strings.Contains(req.Digest, f) {
			t.Errorf("the digest carries the fact %q", f)
		}
	}
	for _, leak := range []string{"pc-01", "192.0.2."} {
		if strings.Contains(req.Facts, leak) {
			t.Errorf("the facts carry %q", leak)
		}
	}
}
