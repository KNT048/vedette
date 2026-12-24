package findings

import (
	"strings"
	"testing"
	"time"
)

// A line the vendor's list leaves out, first released after every fix it states (laterline.go). The synthetic Quillfeather Mail: the
// vendor's 2012 advisory lists 7.0 through 7.6, fixed in 7.7; line 9 came out in 2014, line 8 (a parallel branch) before the fix and
// line 6 (an older, unsupported one) long before.
const (
	laterList    = "Quillfeather Mail 7.0 through 7.6 is affected; the issue is fixed in Quillfeather Mail 7.7."
	laterSA      = "https://quillfeather.example/security/qsa-2012-04"
	laterSAText  = "Quillfeather Security Advisory QSA-2012-04 (CVE-2026-991001).\n" + laterList
	laterHistory = "https://quillfeather.example/mail/release-history"
	laterNine    = "Quillfeather Mail 9 was first released on March 18, 2014."
)

var laterPublished = time.Date(2012, 8, 28, 0, 0, 0, 0, time.UTC)

// laterWorld is quillWorld at version whose record the vendor's advisory answers, published on laterPublished, the CVE exploited when
// asked, and the research's answer: not affected by a line released after the fix, with the release sentence and its quote check.
func laterWorld(t *testing.T, version string, exploited bool, releaseQuote, releaseCheck string) (*env, *fakeChecker) {
	t.Helper()
	e, fc := quillWorld(t, version)
	if exploited {
		delete(e.feeds.unlisted, cveQuill) // on the exploited list
		e.feeds.vulns[0].DateAdded = time.Now().UTC().AddDate(0, 0, -3)
		if _, err := e.svc.Reconcile(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	fc.records[cveQuill] = CVERecordText{Description: "Remote code execution in the message renderer.", Published: laterPublished,
		Rows: []RecordRow{{Vendor: "quillfeather", Product: "mail", Text: "quillfeather mail: affected from 7.0 before 7.7 [cna]"}}}
	a := quillResearch(StatementNotAffected, QuoteTool, laterList, laterSAText)
	a.URL, a.Basis = laterSA, BasisInferred
	a.Verdict.Line, a.Verdict.Introduced, a.Verdict.FixedIn = "7", "7.0", "7.7"
	a.Verdict.Reason = "Line 9 came after the fix; the vendor's list leaves it out."
	a.Ground, a.ReleaseQuote, a.ReleaseURL, a.ReleaseCheck = GroundReleasedAfterFix, releaseQuote, laterHistory, releaseCheck
	fc.answers = map[string]ResearchAnswer{cveQuill + "|" + version: a}
	return e, fc
}

// A later line whose release date the box checked reaches a person as a "not affected" proposal: the box's own sentence, the vendor's
// quote and the release sentence with their pages, basis inferred and confidence likely; nothing is closed or answered.
func TestLaterLine_ACheckedReleaseDateIsAProposal(t *testing.T) {
	t.Parallel()
	e, _ := laterWorld(t, "9.2.1", false, laterNine, QuoteTool)
	runCheck(t, e)
	it := quillItem(t, e)
	if it.State != PossibleProposal || it.Check == nil || it.Check.Verdict != VerdictNotAffected || it.Check.Confidence != ConfidenceLikely {
		t.Fatalf("item %+v check %+v: want a likely not-affected proposal", it, it.Check)
	}
	if n := e.count(`SELECT count(*) FROM fnd_question WHERE cve = '` + cveQuill + `' AND answer IS NOT NULL`); n != 0 {
		t.Error("the proposal answered the question")
	}
	rev, err := e.svc.Review(t.Context(), ReviewFilter{}, Page{Limit: PageMax})
	if err != nil || rev.Total != 1 {
		t.Fatalf("review %+v %v", rev, err)
	}
	c := rev.Items[0].Check
	for _, want := range []string{"was first released on 18 Mar 2014", "published on 28 Aug 2012", "did not check the day the fix itself", "7.7"} {
		if !strings.Contains(c.Reason, want) {
			t.Errorf("reason %q lacks %q", c.Reason, want)
		}
	}
	if c.Quote != laterList || len(c.Sources) != 1 || c.Sources[0].URL != laterSA {
		t.Errorf("the vendor's quote %q and page %+v", c.Quote, c.Sources)
	}
	r := c.Reading.Research
	if r == nil || r.Detail.Basis != BasisInferred || r.Detail.ReleasedAfterFix == nil {
		t.Fatalf("research %+v: want basis inferred and the release check", r)
	}
	ev := r.Detail.ReleasedAfterFix
	if ev.Quote != laterNine || ev.URL != laterHistory || ev.Host != "quillfeather.example" || ev.Released != "2014-03-18" || ev.Published != "2012-08-28" ||
		ev.Line != "9" || ev.Fix != "7.7" || ev.QuoteCheck != QuoteTool {
		t.Errorf("release check %+v", ev)
	}
	if got, err := e.svc.ConfirmReview(t.Context(), []string{rev.Items[0].ID}, nil, "ana@example.com", false); err != nil || got.Confirmed != 1 {
		t.Fatalf("a person's confirmation: %+v %v", got, err)
	}
}

// The model's basis does not matter: an answer that calls the list "stated" (read as a fixed line, past whose fix the version is not
// on the same train) is checked the same way and proposed the same way.
func TestLaterLine_TheModelsBasisDoesNotMatter(t *testing.T) {
	t.Parallel()
	e, fc := laterWorld(t, "9.2.1", false, laterNine, QuoteTool)
	a := fc.answers[cveQuill+"|9.2.1"]
	a.Basis = BasisStated
	fc.answers[cveQuill+"|9.2.1"] = a
	runCheck(t, e)
	it := quillItem(t, e)
	if it.State != PossibleProposal || it.Check == nil || it.Check.Verdict != VerdictNotAffected || it.Check.Reading.Research.Detail.Basis != BasisInferred {
		t.Fatalf("check %+v: want an inferred not-affected proposal", it.Check)
	}
}

// Short of the box's own checks the answer decides nothing and says why: no dated sentence, a sentence the box could not find (an
// excerpt's claim a page text talked the model into), an older line left out of the list, or a parallel line with a higher number
// released before the fix.
func TestLaterLine_WhatTheBoxCannotCheckStaysUnsure(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name, version, quote, check, why string
	}{
		{"no dated sentence", "9.2.1", "", QuoteNone, "no dated sentence"},
		{"a release date the quote check cannot find", "9.2.1", laterNine, QuoteNotFound, "no dated sentence"},
		{"an older line the list leaves out", "6.4.2", "Quillfeather Mail 6 was first released on May 2, 2010.", QuoteTool, "is not past"},
		{"a parallel line released before the fix", "8.1.0", "Quillfeather Mail 8 was first released on June 4, 2012.", QuoteTool, "not after 28 Aug 2012"},
		{"another product's line", "9.2.1", "Quillfeather Browser 9 was first released on March 18, 2014.", QuoteTool, "does not name this product's line"},
		{"a year alone", "9.2.1", "Quillfeather Mail 9, released 2014.", QuoteTool, "gives no date"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			e, _ := laterWorld(t, c.version, false, c.quote, c.check)
			runCheck(t, e)
			it := quillItem(t, e)
			if it.CVE != cveQuill || it.Check == nil || it.Check.Verdict != VerdictUnsure {
				t.Fatalf("item %+v: want unsure", it.Check)
			}
			if !strings.Contains(it.Check.Reason, c.why) || !strings.HasPrefix(it.Check.Reason, "Not proposed as not affected") {
				t.Errorf("reason %q, want it to say %q", it.Check.Reason, c.why)
			}
			if rev, _ := e.svc.Review(t.Context(), ReviewFilter{}, Page{Limit: PageMax}); rev.Total != 0 {
				t.Errorf("review %+v: an unchecked later line reached it", rev)
			}
		})
	}
}

// An exploited CVE's later-line proposal is confirmed in bulk only when the person names it.
func TestLaterLine_AnExploitedProposalNeedsItsName(t *testing.T) {
	t.Parallel()
	e, fc := laterWorld(t, "9.2.1", true, laterNine, QuoteTool)
	withFixQuote(fc, "9.2.1", laterFixDated, QuoteTool)
	runCheck(t, e)
	rev, err := e.svc.Review(t.Context(), ReviewFilter{}, Page{Limit: PageMax})
	if err != nil || rev.Total != 1 || rev.Exploited != 1 {
		t.Fatalf("review %+v %v: want the exploited proposal", rev, err)
	}
	id := rev.Items[0].ID
	if got, err := e.svc.ConfirmReview(t.Context(), []string{id}, nil, "ana@example.com", false); err != nil || got.Confirmed != 0 || got.Skipped[0].Reason != "exploited" {
		t.Fatalf("without naming it: %+v %v", got, err)
	}
	if got, err := e.svc.ConfirmReview(t.Context(), []string{id}, []string{cveQuill}, "ana@example.com", false); err != nil || got.Confirmed != 1 {
		t.Fatalf("naming it: %+v %v", got, err)
	}
}

// laterFixDated dates the vendor's fix release; laterFixPage is its page.
const (
	laterFixDated = "Quillfeather Mail 7.7 was released on September 3, 2012 with the fix for CVE-2026-991001."
	laterFixPage  = "https://quillfeather.example/mail/7.7-release-notes"
)

// withFixQuote gives the research answer of version a sentence dating the vendor's fix, with its quote check.
func withFixQuote(fc *fakeChecker, version, quote, check string) {
	a := fc.answers[cveQuill+"|"+version]
	a.FixQuote, a.FixURL, a.FixCheck = quote, laterFixPage, check
	fc.answers[cveQuill+"|"+version] = a
}

// For an exploited CVE the publication day is not enough (a CVE exploited before its fix is often published before the fix ships):
// the proposal also needs a sentence the box found that dates the vendor's fix, naming the fixed release or the CVE, and the line must
// be first released after that day. A CVE on no exploited list keeps the publication day alone.
func TestLaterLine_AnExploitedCVENeedsTheFixDated(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name, quote, check string
		proposal           bool
		why                string
	}{
		{"no dated fix", "", QuoteNone, false, "exploited"},
		{"a dated fix the box could not find", laterFixDated, QuoteNotFound, false, "exploited"},
		{"a fix sentence with no date", "Quillfeather Mail 7.7 fixes CVE-2026-991001.", QuoteTool, false, "gives no date"},
		{"a dated sentence of another release", "Quillfeather Mail 7.5 was released on May 2, 2012.", QuoteTool, false, "names neither"},
		{"a fix shipped after the line", "Quillfeather Mail 7.7 was released on April 1, 2014 with the fix for CVE-2026-991001.", QuoteTool, false, "not after"},
		{"a fix dated before the line", laterFixDated, QuoteTool, true, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			e, fc := laterWorld(t, "9.2.1", true, laterNine, QuoteTool)
			withFixQuote(fc, "9.2.1", c.quote, c.check)
			runCheck(t, e)
			it := quillItem(t, e)
			if it.Check == nil {
				t.Fatal("no check")
			}
			if !c.proposal {
				if it.Check.Verdict != VerdictUnsure || !strings.Contains(it.Check.Reason, c.why) {
					t.Fatalf("check %s %q: want unsure saying %q", it.Check.Verdict, it.Check.Reason, c.why)
				}
				return
			}
			if it.State != PossibleProposal || it.Check.Verdict != VerdictNotAffected {
				t.Fatalf("check %s %q: want a proposal", it.Check.Verdict, it.Check.Reason)
			}
			ev := it.Check.Reading.Research.Detail.ReleasedAfterFix
			if ev.FixQuote != laterFixDated || ev.FixURL != laterFixPage || ev.FixDay != "2012-09-03" || ev.After != "2012-09-03" {
				t.Errorf("evidence %+v", ev)
			}
			if !strings.Contains(it.Check.Reason, "fix shipped on 3 Sep 2012") {
				t.Errorf("reason %q does not say the day the fix shipped", it.Check.Reason)
			}
		})
	}
	// on no exploited list the same answer without a dated fix is a proposal
	e, _ := laterWorld(t, "9.2.1", false, laterNine, QuoteTool)
	runCheck(t, e)
	if it := quillItem(t, e); it.Check == nil || it.Check.Verdict != VerdictNotAffected {
		t.Fatalf("not exploited: %+v", it.Check)
	}
}

// A research of the version before the later line's check is asked again once when it opened nothing; one that opened a finding stays.
func TestLaterLine_AnOlderResearchThatOpenedNothingIsAskedOnce(t *testing.T) {
	t.Parallel()
	of := func(reader int, status string, found bool) LineStatement {
		return LineStatement{Status: status, QuoteFound: found, Research: &LineResearch{Detail: ResearchDetail{Reader: reader}}}
	}
	for _, c := range []struct {
		st   LineStatement
		want bool
	}{
		{of(3, StatementUnsure, false), true},
		{of(3, StatementNotAffected, true), true},
		{of(3, StatementAffected, true), false},
		{of(3, StatementFixed, true), false},
		{of(2, StatementAffected, true), true},
		{of(researchReader, StatementUnsure, false), false},
	} {
		if got := c.st.toResearch(); got != c.want {
			t.Errorf("reader %d %s found %v: toResearch %v, want %v", c.st.Research.Detail.Reader, c.st.Status, c.st.QuoteFound, got, c.want)
		}
	}
}

// The dates a sentence writes, as early (firstDay) and as late (lastDay) as each allows; a year alone, a numeric day and month and an
// impossible day are none.
func TestLaterLine_DatesInASentence(t *testing.T) {
	t.Parallel()
	day := func(s string) time.Time { d, _ := time.Parse(time.DateOnly, s); return d }
	for _, c := range []struct {
		text        string
		first, last string // "" when no date
	}{
		{"Quillfeather Mail 9 was first released on March 18, 2014.", "2014-03-18", "2014-03-18"},
		{"Quillfeather Mail 9 | 18 Mar. 2014 | end of support March 2030", "2014-03-18", "2030-03-31"},
		{"General availability: 2014-03-18", "2014-03-18", "2014-03-18"},
		{"Released in Sept 2014", "2014-09-01", "2014-09-30"},
		{"Server 2014 SP3 shipped 31 April 2016", "", ""},
		{"Released 03/18/2014", "", ""},
	} {
		f, ok := firstDay(c.text)
		l, _ := lastDay(c.text)
		switch {
		case c.first == "" && ok:
			t.Errorf("%q: read %v as a date", c.text, f)
		case c.first != "" && (!ok || !f.Equal(day(c.first)) || !l.Equal(day(c.last))):
			t.Errorf("%q: %v..%v, want %s..%s", c.text, f, l, c.first, c.last)
		}
	}
}

// The dated sentence must date the line's own train, never a release inside it: a parallel line 8, first released before the fix, has
// later point releases (8.1, 8.1.0) whose dates say nothing of when the line itself branched off.
func TestLaterLine_AReleaseInsideTheLineDatesNothing(t *testing.T) {
	t.Parallel()
	for _, quote := range []string{
		"Quillfeather Mail 8.1 was first released on March 4, 2013.",
		"Quillfeather Mail 8.1.0 was released on March 4, 2013.",
	} {
		t.Run(quote, func(t *testing.T) {
			t.Parallel()
			e, _ := laterWorld(t, "8.1.0", false, quote, QuoteTool)
			runCheck(t, e)
			it := quillItem(t, e)
			if it.Check == nil || it.Check.Verdict != VerdictUnsure {
				t.Fatalf("check %+v: a point release of a parallel line was proposed not affected", it.Check)
			}
			if !strings.Contains(it.Check.Reason, "does not name this product's line") {
				t.Errorf("reason %q", it.Check.Reason)
			}
		})
	}
}

// Only an answer of "not affected" may become the proposal: a research that answered "unsure" or "affected" keeps its answer, whatever
// ground it names.
func TestLaterLine_OnlyANotAffectedAnswerIsProposed(t *testing.T) {
	t.Parallel()
	for _, status := range []string{StatementUnsure, StatementAffected} {
		t.Run(status, func(t *testing.T) {
			t.Parallel()
			e, fc := laterWorld(t, "9.2.1", false, laterNine, QuoteTool)
			a := fc.answers[cveQuill+"|9.2.1"]
			a.Verdict.Status = status
			fc.answers[cveQuill+"|9.2.1"] = a
			runCheck(t, e)
			it := quillItem(t, e)
			if it.Check != nil && it.Check.Verdict == VerdictNotAffected {
				t.Fatalf("check %+v: an %s answer became a not-affected proposal", it.Check, status)
			}
		})
	}
}

// The release the vendor's statement rests on must be ordered below the installed one: one the box cannot order (a wording its
// scheme does not read) proves nothing, so an older Java line the list leaves out stays unsure even with a dated update sentence.
func TestLaterLine_AFixTheBoxCannotOrderProvesNothing(t *testing.T) {
	t.Parallel()
	rec := CVERecordText{Published: time.Date(2012, 8, 30, 0, 0, 0, 0, time.UTC)}
	quote := "Java SE 7 Update 6 and earlier"
	ans := ResearchAnswer{Ground: GroundReleasedAfterFix, ReleaseCheck: QuoteTool}
	names, vendors := []string{"java se", "java"}, []string{"oracle"}
	now := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		name, version, line, last, release string
		want                               bool
	}{
		{"an older line, a fix the box cannot order", "1.6.0_45", "6", "Update 6", "Java SE 6 Update 45 was released on April 16, 2013.", false},
		{"a later line, a fix the box cannot order", "1.8.0_491", "8", "Update 6", "Java SE 8 was first released on March 18, 2014.", false},
		{"an older line, fix in words", "1.6.0_45", "6", "7 Update 6", "Java SE 6 Update 45 was released on April 16, 2013.", false},
		{"a later line, fix in words", "1.8.0_491", "8", "7 Update 6", "Java SE 8 was first released on March 18, 2014.", true},
		{"a later line, the stated line", "1.8.0_491", "8", "7", "Java SE 8 was first released on March 18, 2014.", true},
		{"a later place on the stated line", "1.7.0_10", "7", "7 Update 6", "Java SE 7 Update 10 was released on December 11, 2012.", false},
	} {
		id := CheckID{Product: "oracle|java se", Version: c.version, Line: c.line}
		st := LineStatement{Status: StatementNotAffected, QuoteFound: true, Basis: BasisUnpaired, Quote: quote, Last: c.last, Line: c.line}
		a := ans
		a.ReleaseQuote = c.release
		ev, why := releasedAfterFix(rec, []CheckID{id}, st, a, false, names, nil, vendors, now)
		if got := ev != nil; got != c.want {
			t.Errorf("%s: proposed %v (%q), want %v", c.name, got, why, c.want)
		}
	}
}
