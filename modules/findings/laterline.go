package findings

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/knt048/vedette/core/orgtime"
	"github.com/knt048/vedette/core/productid"
	"github.com/knt048/vedette/core/versionscheme"
)

// A line first released after every fix, researched by the customer's AI. A vendor's list of affected releases often leaves out the lines that did not exist
// yet: a 2012 CVE listing "7.0 through 7.6, fixed in 7.7" says nothing of line 9, first released in 2014, which came with the fix.
// The vendor never names that line, so the box cannot read it as stated; the research answers it with the ground
// GroundReleasedAfterFix, and the box checks the claim itself before a person sees it:
//
//   - the vendor's statement (the reading's quote) was found word for word, is this product's (not inferred from another product's
//     row), names a fixed or last affected release, and every installed release of the line is past each release it names;
//   - the CVE record has no row of this product on the line (its own row decides);
//   - a second sentence (ResearchAnswer.ReleaseQuote), found word for word on a page the research read, names this product's line and a
//     date, and the earliest day that date allows is after the CVE's publication day (the box's own date: a fix the vendor stated
//     existed by then) and after every date the vendor's statement gives;
//   - for an exploited CVE (on an exploited list or named by any exploitation signal), which is often published before its fix ships,
//     also a sentence found word for word that names the fixed release or the CVE and dates the vendor's fix, and the line's first
//     release after the latest day that date allows.
//
// Then the reading is "not affected", basis inferred: a proposal in Review AI answers with the box's sentence, both quotes and both
// pages, which a person confirms (an exploited CVE only by name). Anything short of it is unsure, with the reason. An older line the
// list leaves out (released before the fix: often end of life, never fixed) and a parallel line with a higher number released before
// the fix fail the date check, so they stay unsure as before.

// GroundReleasedAfterFix is the research's ground of a line first released after every stated fix (ai.GroundReleasedAfterFix).
const GroundReleasedAfterFix = "released_after_fix"

// ReleasedAfterFix is the box's check of that ground, kept in the research detail of the reading it decided (fnd_line_research).
type ReleasedAfterFix struct {
	Line      string `json:"line"`      // the installed line as the release sentence names it ("9")
	Released  string `json:"released"`  // the earliest day the release sentence's date allows (2006-01-02)
	Published string `json:"published"` // the day the CVE was published
	After     string `json:"after"`     // the latest of the publication day and the dates the vendor's statement gives
	Fix       string `json:"fix"`       // the fixed or last affected release the vendor's statement names
	Quote     string `json:"quote"`     // the release sentence, as the box found it
	URL       string `json:"url"`       // its page ("" when it is from the CVE record or a reference page in the digest)
	Host      string `json:"host"`
	// QuoteCheck is where the box found the release sentence (tool, digest or live).
	QuoteCheck string `json:"quote_check"`
	// FixDay, FixQuote, FixURL, FixHost and FixCheck: the sentence dating the vendor's fix and the latest day it allows, set when the
	// CVE is exploited (only then is it required); empty otherwise.
	FixDay   string `json:"fix_day,omitempty"`
	FixQuote string `json:"fix_quote,omitempty"`
	FixURL   string `json:"fix_url,omitempty"`
	FixHost  string `json:"fix_host,omitempty"`
	FixCheck string `json:"fix_check,omitempty"`
}

// sentence is the reading's reason as a person reads it in Review AI answers.
func (ev ReleasedAfterFix) sentence(product string) string {
	head := "Line " + ev.Line
	if p, ok := productid.ByKey(product); ok && p.Display != "" {
		head = p.Display + " " + ev.Line
	}
	when := "this CVE was published on " + humanDay(ev.Published)
	fixed := "Vedette did not check the day the fix itself shipped"
	if ev.FixDay != "" { // an exploited CVE: the fix's own day was checked
		when += " and after the fix shipped on " + humanDay(ev.FixDay)
		fixed = "The fix's day is from the sentence dating the fix"
	}
	if ev.After != ev.Published && ev.After != ev.FixDay {
		when += " and after " + humanDay(ev.After) + ", the latest date the vendor's statement gives"
	}
	// only what the box checked: the dated sentences, the CVE's publication day and the releases the statement names
	return oneLine(fmt.Sprintf("%s was first released on %s, as the release sentence below says: after %s, and on a later line than every "+
		"release the vendor's statement names (the latest: %s), which leaves the line out. %s, and the vendor does not name this line: "+
		"confirm it, or reject it if the line is affected.", head, humanDay(ev.Released), when, ev.Fix, fixed), 600)
}

func humanDay(day string) string {
	t, err := time.Parse(time.DateOnly, day)
	if err != nil {
		return day
	}
	return orgtime.CalendarDay(t)
}

// laterLine says the reading is "not affected" for id's version because its line was first released after every stated fix: the box's
// check stands for the reading's own line, and the version is past the fix it named.
func (st LineStatement) laterLine(id CheckID) bool {
	if st.Research == nil || st.Research.Detail.ReleasedAfterFix == nil || st.Line != id.Line || !st.QuoteFound {
		return false
	}
	later, ok := lineAfter(id, st.Research.Detail.ReleasedAfterFix.Fix)
	return ok && later
}

// decidesEvery says the reading already decides each version of the line by what its quote states.
func decidesEvery(st LineStatement, ids []CheckID) bool {
	for _, id := range ids {
		if st.verdictFor(id) == "" {
			return false
		}
	}
	return len(ids) > 0
}

// releasedAfterFix checks a research answer whose ground is GroundReleasedAfterFix for the versions ids of one line (st is the reading
// as the box made it: quote found, bounds kept only where named, basis): the evidence when every check holds, else why not ("" when
// the answer claims nothing). names, editions and vendors are the product's own (ownNames, the item's edition, ownVendors).
func releasedAfterFix(rec CVERecordText, ids []CheckID, st LineStatement, ans ResearchAnswer, exploited bool, names, editions, vendors []string,
	now time.Time) (*ReleasedAfterFix, string) {
	if ans.Ground != GroundReleasedAfterFix || len(ids) == 0 {
		return nil, ""
	}
	id := ids[0]
	switch {
	case st.Status != StatementNotAffected && st.Status != StatementFixed:
		return nil, "the research did not answer not affected"
	case !st.QuoteFound:
		return nil, "the vendor's statement of the affected or fixed releases was not found word for word"
	case st.Basis == BasisInferred:
		return nil, "the statement it rests on is another product's"
	case ownRowOnLine(rec, id.Product, id.Line):
		return nil, "the CVE record has a row of this product on line " + id.Line + ", which decides it"
	}
	fix := ""
	for _, b := range []string{st.FixedIn, st.Last} {
		if b != "" && namesToken(st.Quote, b) {
			fix = b
			break
		}
	}
	if fix == "" {
		return nil, "the vendor's statement names no fixed or last affected release"
	}
	stated := append([]string{fix}, reVersionToken.FindAllString(st.Quote, -1)...)
	for _, x := range ids {
		for _, r := range stated {
			if atMost, ok := versionAtMost(x, r); ok && atMost {
				return nil, fmt.Sprintf("release %s is not past %s, which the vendor's statement names", x.Release(), r)
			}
		}
	}
	for _, x := range ids { // the release the statement rests on must be one the box orders below the installed line
		if past, ok := lineAfter(x, fix); !ok || !past {
			return nil, fmt.Sprintf("release %s is not on a line the box can place after %s, which the vendor's statement names", x.Release(), fix)
		}
	}
	rq := strings.TrimSpace(ans.ReleaseQuote)
	if rq == "" || !quoteChecked(ans.ReleaseCheck) {
		return nil, "no dated sentence of the line's first release was found word for word on a page the research read"
	}
	line := ""
	for _, c := range trainNames(id) {
		if pairedInQuote(rq, c, names, editions, vendors) {
			line = c
			break
		}
	}
	if line == "" {
		return nil, "the release sentence does not name this product's line " + id.Line
	}
	for _, x := range ids { // the train the sentence dates holds every installed release of the line
		if !slices.Contains(trainNames(x), line) {
			return nil, fmt.Sprintf("the release sentence names %s, not the train of %s", line, x.Release())
		}
	}
	released, ok := firstDay(rq)
	if !ok {
		return nil, "the release sentence gives no date"
	}
	if rec.Published.IsZero() {
		return nil, "the day the CVE was published is not known"
	}
	published := utcDay(rec.Published)
	after := published
	if d, ok := lastDay(st.Quote); ok && d.After(after) {
		after = d
	}
	// an exploited CVE is often published before its fix ships: its publication day proves nothing, so the vendor's fix must be dated
	// by a sentence the box found that names the fixed release or the CVE
	var fixDay time.Time
	fq := strings.TrimSpace(ans.FixQuote)
	if exploited {
		if fq == "" || !quoteChecked(ans.FixCheck) {
			return nil, "this CVE is exploited, and no sentence dating the vendor's fix was found word for word on a page the research read"
		}
		if names, _ := cveMentions(fq, st.CVE); !namesToken(fq, fix) && !names {
			return nil, "the sentence dating the fix names neither " + fix + " nor " + st.CVE
		}
		d, ok := lastDay(fq)
		if !ok {
			return nil, "the sentence dating the fix gives no date"
		}
		fixDay = d
		if d.After(after) {
			after = d
		}
	}
	if !released.After(after) || released.After(now) {
		return nil, fmt.Sprintf("line %s was first released on %s, not after %s", line, orgtime.CalendarDay(released), orgtime.CalendarDay(after))
	}
	ev := &ReleasedAfterFix{Line: line, Released: released.Format(time.DateOnly), Published: published.Format(time.DateOnly), After: after.Format(time.DateOnly),
		Fix: fix, Quote: oneLine(rq, 400), URL: clipBytes(ans.ReleaseURL, 2000), Host: hostOf(ans.ReleaseURL), QuoteCheck: ans.ReleaseCheck}
	if !fixDay.IsZero() {
		ev.FixDay, ev.FixQuote, ev.FixURL, ev.FixHost, ev.FixCheck = fixDay.Format(time.DateOnly), oneLine(fq, 400), clipBytes(ans.FixURL, 2000), hostOf(ans.FixURL), ans.FixCheck
	}
	return ev, ""
}

// trainNames is how a sentence may name the release train of id, the one whose first release dates every release of it: for a product
// with a version scheme its release line as the scheme names it, with and without trailing ".0" parts ("8.0" is "8"); for any other
// product the major release ("9" of 9.2.1, also written "9.0" or "9.0.0"), or the minor one where the catalogue installs one train per
// minor release ("3.13" of Python 3.13.2). Never a release inside the train ("9.2", "9.2.1"): a parallel line first released before
// the fix has later point releases, and their dates say nothing of when the line itself branched off.
func trainNames(id CheckID) []string {
	var out []string
	add := func(s string) {
		if s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	if productScheme(id.Product) != nil {
		for l := id.Line; l != ""; l = strings.TrimSuffix(l, ".0") {
			add(l)
			if !strings.HasSuffix(l, ".0") {
				break
			}
		}
		return out
	}
	m := reLeadingNums.FindString(id.Version)
	if m == "" {
		return nil
	}
	parts := strings.Split(m, ".")
	n := 1
	if p, ok := productOfKey(id.Product); ok && p.Trains == productid.TrainsMajorMinor && len(parts) >= 2 {
		n = 2
	}
	base := strings.Join(parts[:n], ".")
	add(base)
	add(base + ".0")
	if n == 1 {
		add(base + ".0.0")
	}
	return out
}

// reLeadingNums is the dotted numbers a version starts with ("9.2.1" of "9.2.1a").
var reLeadingNums = regexp.MustCompile(`^[0-9]+(?:\.[0-9]+)*`)

// lineAfter says id's installed release is after release x (ok false when the two cannot be ordered): with the product's version scheme
// its line is after x's line (Java 8u491 after 7u6, not 7u10 after it), else by the generic order. A release the box cannot order proves
// nothing.
func lineAfter(id CheckID, x string) (later, ok bool) {
	if scheme := productScheme(id.Product); scheme != nil {
		iv, okI := scheme.Installed(id.Version, id.Build)
		xv, okX := scheme.Parse(x)
		if m := reLeadingNums.FindString(x); !okX && m != "" && m != x {
			xv, okX = scheme.Parse(m) // "7 Update 6": only its line counts, and the line is the number it starts with
		}
		if !okI || !okX {
			return false, false
		}
		c, ok := versionscheme.Compare(versionscheme.LineStart(iv), versionscheme.LineStart(xv)) // a later line, not a later place on it
		return c > 0, ok
	}
	if id.Build != "" {
		return false, false
	}
	c, ok := CompareVersions(id.Version, x)
	return c > 0, ok
}

// The dates a sentence writes: 2014-03-18, March 18, 2014, 18 March 2014, and March 2014 (the whole month). A year alone is no date
// (it may be a release: "Server 2014"), nor a numeric day and month in either order.
var (
	monthNames = map[string]time.Month{"jan": 1, "january": 1, "feb": 2, "february": 2, "mar": 3, "march": 3, "apr": 4, "april": 4, "may": 5,
		"jun": 6, "june": 6, "jul": 7, "july": 7, "aug": 8, "august": 8, "sep": 9, "sept": 9, "september": 9, "oct": 10, "october": 10,
		"nov": 11, "november": 11, "dec": 12, "december": 12}
	reMonth   = `(january|february|march|april|may|june|july|august|september|october|november|december|jan|feb|mar|apr|jun|jul|aug|sept|sep|oct|nov|dec)\.?`
	reISODate = regexp.MustCompile(`\b(\d{4})-(\d{2})-(\d{2})\b`)
	reMDY     = regexp.MustCompile(`(?i)\b` + reMonth + `\s+(\d{1,2})(?:st|nd|rd|th)?,?\s+(\d{4})\b`)
	reDMY     = regexp.MustCompile(`(?i)\b(\d{1,2})(?:st|nd|rd|th)?\s+` + reMonth + `,?\s+(\d{4})\b`)
	reMY      = regexp.MustCompile(`(?i)\b` + reMonth + `,?\s+(\d{4})\b`)
)

// dateSpan is the days a written date allows: one day, or a whole month.
type dateSpan struct{ first, last time.Time }

// datesIn is every date the text writes, each once.
func datesIn(text string) []dateSpan {
	var out []dateSpan
	day := func(y, m, d string) (time.Time, bool) {
		yy, err1 := strconv.Atoi(y)
		dd, err2 := strconv.Atoi(d)
		mm, ok := monthNames[strings.ToLower(m)]
		if !ok {
			if n, err := strconv.Atoi(m); err == nil && n >= 1 && n <= 12 {
				mm, ok = time.Month(n), true
			}
		}
		if err1 != nil || err2 != nil || !ok || yy < 1980 || yy > 2200 || dd < 1 {
			return time.Time{}, false
		}
		t := time.Date(yy, mm, dd, 0, 0, 0, 0, time.UTC)
		return t, t.Day() == dd // 31 April is no day
	}
	rest := []byte(text)
	take := func(re *regexp.Regexp, parse func(m []string) (dateSpan, bool)) {
		for _, at := range re.FindAllSubmatchIndex(rest, -1) {
			m := make([]string, len(at)/2)
			for i := range m {
				if at[2*i] >= 0 {
					m[i] = string(rest[at[2*i]:at[2*i+1]])
				}
			}
			if s, ok := parse(m); ok {
				out = append(out, s)
			}
			for i := at[0]; i < at[1]; i++ { // a date is read once: the month of "March 18, 2014" is not "March 2014" again
				rest[i] = ' '
			}
		}
	}
	one := func(t time.Time, ok bool) (dateSpan, bool) { return dateSpan{t, t}, ok }
	take(reISODate, func(m []string) (dateSpan, bool) { return one(day(m[1], m[2], m[3])) })
	take(reMDY, func(m []string) (dateSpan, bool) { return one(day(m[3], m[1], m[2])) })
	take(reDMY, func(m []string) (dateSpan, bool) { return one(day(m[3], m[2], m[1])) })
	take(reMY, func(m []string) (dateSpan, bool) {
		t, ok := day(m[2], m[1], "1")
		return dateSpan{t, t.AddDate(0, 1, -1)}, ok
	})
	return out
}

// firstDay is the earliest day any date of the text allows: a sentence naming several dates is read as early as it may be.
func firstDay(text string) (time.Time, bool) {
	ds := datesIn(text)
	if len(ds) == 0 {
		return time.Time{}, false
	}
	first := ds[0].first
	for _, d := range ds[1:] {
		if d.first.Before(first) {
			first = d.first
		}
	}
	return first, true
}

// lastDay is the latest day any date of the text allows.
func lastDay(text string) (time.Time, bool) {
	ds := datesIn(text)
	if len(ds) == 0 {
		return time.Time{}, false
	}
	last := ds[0].last
	for _, d := range ds[1:] {
		if d.last.After(last) {
			last = d.last
		}
	}
	return last, true
}
