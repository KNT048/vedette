package findings

import (
	"slices"
	"strings"
	"testing"
)

// A held answer of a made-up product: the AI answered, the box found the quote, and no rule let it decide the version.
func heldReading(verdict, status, quote string) LineStatement {
	return LineStatement{CVE: cveQuill, Product: "quillfeather|mail", Line: "115", Status: status, Basis: BasisStated, Quote: quote, QuoteFound: true,
		Reason: "The vendor states it.", Research: &LineResearch{QuoteCheck: QuoteDigest, Detail: ResearchDetail{Verdict: verdict, Guarded: true}}}
}

func TestHeld_EachGuard(t *testing.T) {
	t.Parallel()
	id := CheckID{Product: "quillfeather|mail", Line: "115", Version: "115.9.0"}
	const vague = "Use-after-free in the layout engine."
	for _, tc := range []struct {
		name string
		st   LineStatement
		edit func(st *LineStatement)
		want string
	}{
		{name: "affected, the quote names no release", st: heldReading(StatementAffected, StatementUnsure, vague), want: VerdictAffected},
		{name: "not affected, the quote names no release", st: heldReading(StatementNotAffected, StatementNotAffected, vague), want: VerdictNotAffected},
		{name: "the vendor's page", st: heldReading(StatementAffected, StatementUnsure, vague),
			edit: func(st *LineStatement) { st.URL, st.VendorPage = quillSA, true }, want: VerdictAffected},
		{name: "quote not found", st: heldReading(StatementAffected, StatementUnsure, vague),
			edit: func(st *LineStatement) { st.QuoteFound = false }},
		{name: "a record quote the box did not place", st: heldReading(StatementAffected, StatementUnsure, vague),
			edit: func(st *LineStatement) { st.Research.QuoteCheck = QuoteTool }},
		{name: "a third party's page", st: heldReading(StatementAffected, StatementUnsure, vague),
			edit: func(st *LineStatement) { st.URL = "https://blog.example.org/x" }},
		{name: "another line", st: heldReading(StatementAffected, StatementUnsure, vague),
			edit: func(st *LineStatement) { st.Line = "140" }},
		{name: "the AI was unsure", st: heldReading(StatementUnsure, StatementUnsure, vague)},
		{name: "rejected", st: heldReading(StatementAffected, StatementUnsure, vague),
			edit: func(st *LineStatement) { st.RejectedBy = "ana@example.com" }},
		{name: "a page about another CVE", st: heldReading(StatementAffected, StatementUnsure, vague),
			edit: func(st *LineStatement) { st.Reason = pageNotAboutCVE + cveQuill + " nor an advisory" }},
		{name: "a passage about another CVE", st: heldReading(StatementAffected, StatementUnsure, vague),
			edit: func(st *LineStatement) { st.Reason = pageOfSeveralCVEs + " and the quote" }},
		{name: "the later-line check refused it", st: heldReading(StatementNotAffected, StatementUnsure, vague),
			edit: func(st *LineStatement) { st.Reason = notProposed + "no date" }},
		{name: "the record has its own row on the line", st: heldReading(StatementAffected, StatementUnsure, vague),
			edit: func(st *LineStatement) { st.Research.Detail.OwnRow = true }},
		{name: "an unsure page reading never checked", st: heldReading(StatementAffected, StatementUnsure, vague),
			edit: func(st *LineStatement) { st.URL, st.VendorPage, st.Research.Detail.Guarded = quillSA, true, false }},
		{name: "affected, but before a release the version is past", st: heldReading(StatementAffected, StatementAffected, "all versions before 115.4 are affected")},
		{name: "affected, but fixed in a release the version is past", st: heldReading(StatementAffected, StatementUnsure, "It was fixed in Quillfeather Mail 115.9.")},
		{name: "affected, but fixed in this very release", st: heldReading(StatementAffected, StatementUnsure, "It was fixed in Quillfeather Mail 115.9.0.")},
		{name: "affected, but only from a later release", st: heldReading(StatementAffected, StatementUnsure, "Affected from 115.20.")},
		{name: "not affected, but fixed only later", st: heldReading(StatementNotAffected, StatementUnsure, "It was fixed in Quillfeather Mail 115.12.")},
		{name: "not affected, but before a later release", st: heldReading(StatementNotAffected, StatementUnsure, "versions before 115.12 are affected")},
		{name: "a rule decides it", st: heldReading(StatementAffected, StatementAffected, "Quillfeather Mail 115.9.0 is affected")},
	} {
		st := tc.st
		if tc.edit != nil {
			tc.edit(&st)
		}
		if got := st.heldVerdict(id); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
		if tc.want != "" {
			c := st.asCheck(id)
			if !c.Proposal() || !strings.HasPrefix(c.Reason, "Vedette could not check this answer by itself. ") || st.verdictFor(id) != "" {
				t.Errorf("%s: check %+v", tc.name, c)
			}
		}
	}
}

// What a held answer is shown with says nothing the quote beside it can contradict: a list of fixed releases that names the very version
// is held (no rule reads it), and an inference is shown with the AI's reason, not with the rule that kept it back.
func TestHeld_TheReasonHoldsBesideEveryQuote(t *testing.T) {
	t.Parallel()
	id := CheckID{Product: "quillfeather|mail", Line: "115", Version: "115.9.0"}
	listed := heldReading(StatementNotAffected, StatementFixed, "Upgrade to versions 114.8.1, 115.9.0 or above.")
	listed.FixedIn, listed.Reason = "115.9.0", "115.9.0 is the fixed release of its train."
	inferred := heldReading(StatementAffected, StatementUnsure, "A weakness has been identified in Quillfeather Mail up to 116.6.")
	inferred.Basis, inferred.Reason = BasisInferred, "An inference from quillfeather mail"+inferredNoLine+"115.9.0 is before 116.6."
	for _, tc := range []struct {
		st   LineStatement
		want string
	}{
		{listed, "Vedette could not check this answer by itself. 115.9.0 is the fixed release of its train."},
		{inferred, "Vedette could not check this answer by itself. 115.9.0 is before 116.6."},
	} {
		if tc.st.heldVerdict(id) == "" {
			t.Fatalf("%q is not held: the case proves nothing", tc.st.Quote)
		}
		if got := tc.st.asCheck(id).Reason; got != tc.want {
			t.Errorf("%q: %q, want %q", tc.st.Quote, got, tc.want)
		}
	}
}

func TestHeld_TheRecordsOwnRow(t *testing.T) {
	t.Parallel()
	rec := func(text string) CVERecordText {
		return CVERecordText{Rows: []RecordRow{{Vendor: "Quillfeather", Product: "Mail", Text: text}}}
	}
	for text, want := range map[string]bool{
		"quillfeather mail: affected from 115.0 before 115.6":                          true,
		"quillfeather mail: affected before 157.0":                                     false,
		"quillfeather mail: affected from 115.0.0 before https://quillfeather.example": false,
	} {
		if got := recordSpeaksOfLine(rec(text), "quillfeather|mail", "115", ""); got != want {
			t.Errorf("%s: %v, want %v", text, got, want)
		}
	}
}

// An inference that names no release of the line: a proposal that opens nothing, asks the AI nothing again, and is answered by a
// person.
func heldWorld(t *testing.T, verdict string) (*env, *fakeChecker) {
	t.Helper()
	e, fc := quillWorld(t, "115.9.0")
	fc.verdicts[cveQuill+"|115.9.0"] = ProposeVerdict{Status: verdict, Line: "115", InferredFrom: "Quillfeather Browser ESR",
		Quote: "Use-after-free in the layout engine.", Source: 0, Reason: "The mail client shares the engine."}
	runCheck(t, e)
	return e, fc
}

func TestHeld_AnAffectedAnswerIsAProposalAPersonAccepts(t *testing.T) {
	t.Parallel()
	e, fc := heldWorld(t, StatementAffected)
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	it := quillItem(t, e)
	if it.State != PossibleProposal || it.Check.Verdict != VerdictAffected || it.Deferred != nil || quillFindings(t, e) != 0 {
		t.Fatalf("item %+v check %+v: want an affected proposal and no finding", it, it.Check)
	}
	if it.Check.Reason != "Vedette could not check this answer by itself. The mail client shares the engine." {
		t.Errorf("reason %q", it.Check.Reason)
	}
	items, err := e.svc.possibleItems(t.Context(), "")
	if err != nil {
		t.Fatal(err)
	}
	asked := len(fc.research)
	if units := e.svc.unitsToCheck(t.Context(), e.svc.researchItems(t.Context(), items)); len(units) != 0 {
		t.Errorf("%d units to research again for a held answer", len(units))
	}
	rev, err := e.svc.Review(t.Context(), ReviewFilter{}, Page{Limit: PageMax})
	if err != nil || rev.Total != 1 {
		t.Fatalf("review %+v %v", rev, err)
	}
	id := rev.Items[0].ID
	got, err := e.svc.ConfirmReview(t.Context(), []string{id}, nil, "ana@example.com", false)
	if err != nil || got.Confirmed != 0 || len(got.Skipped) != 1 || got.Skipped[0].Reason != "needs_admin" {
		t.Fatalf("without admin: %+v %v", got, err)
	}
	if got, err = e.svc.ConfirmReview(t.Context(), []string{id}, nil, "ana@example.com", true); err != nil || got.Confirmed != 1 || got.Findings != 1 {
		t.Fatalf("with admin: %+v %v", got, err)
	}
	for range 2 {
		if _, err := e.svc.Reconcile(t.Context()); err != nil {
			t.Fatal(err)
		}
		var evidence string
		if err := e.db.Reader().QueryRowContext(t.Context(), `SELECT evidence FROM fnd_finding WHERE cve = ? AND range_origin = ? AND state = 'open'`,
			cveQuill, RangeAIConfirmed).Scan(&evidence); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(evidence, "Use-after-free in the layout engine.") {
			t.Errorf("evidence %s: want the confirmed quote", evidence)
		}
	}
	if len(fc.research) != asked {
		t.Errorf("%d more researches", len(fc.research)-asked)
	}
}

func TestHeld_ARejectedAnswerStaysRejected(t *testing.T) {
	t.Parallel()
	e, _ := heldWorld(t, StatementNotAffected)
	e2, _ := heldWorld(t, StatementAffected)
	for _, w := range []*env{e, e2} {
		it := quillItem(t, w)
		if it.State != PossibleProposal {
			t.Fatalf("item %+v %+v: want a proposal", it, it.Check)
		}
		if err := w.svc.RejectProposal(t.Context(), it.Check.Key, "ana@example.com"); err != nil {
			t.Fatal(err)
		}
		it = quillItem(t, w)
		if it.State != PossibleOpen || it.Check.RejectedBy == "" || quillFindings(t, w) != 0 {
			t.Errorf("after rejecting: %+v %+v", it, it.Check)
		}
	}
	sts, err := statementsOf(t.Context(), e2.db.Reader(), []string{cveQuill})
	if err != nil || len(sts) != 1 {
		t.Fatalf("%d readings %v", len(sts), err)
	}
	again := sts[0] // the same answer read from the same record, under another key
	again.RejectedBy, again.Key = "", "other"
	id := CheckID{Product: again.Product, Line: again.Line, Version: "115.9.0"}
	r := readingFor([]LineStatement{again, sts[0]}, cveQuill, id)
	if c := r.applied.asCheck(id); c.Proposal() || c.RejectedBy == "" {
		t.Errorf("proposed again after a rejection: %+v", c)
	}
}

// An exploited CVE's held "not affected" is confirmed in bulk only when named.
func TestHeld_ExploitedNotAffectedOnlyWhenNamed(t *testing.T) {
	t.Parallel()
	e, fc := quillWorld(t, "115.9.0")
	delete(e.feeds.unlisted, cveQuill) // listed as exploited
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	fc.verdicts[cveQuill+"|115.9.0"] = ProposeVerdict{Status: StatementNotAffected, Line: "115", InferredFrom: "Quillfeather Browser ESR",
		Quote: "Use-after-free in the layout engine.", Source: 0, Reason: "The mail client shares the engine."}
	runCheck(t, e)
	it := quillItem(t, e)
	if it.State != PossibleProposal || it.Bulk() {
		t.Fatalf("item %+v %+v", it, it.Check)
	}
	got, err := e.svc.ConfirmReview(t.Context(), []string{it.Question.ID}, nil, "ana@example.com", true)
	if err != nil || got.Confirmed != 0 || !slices.ContainsFunc(got.Skipped, func(s ReviewSkip) bool { return s.Reason == "exploited" }) {
		t.Fatalf("%+v %v", got, err)
	}
}

// The record's own row of the product on the line, and a page about another CVE, keep the answer unsure.
func TestHeld_ARowOfTheLineOrAnotherCVEsPageStaysUnsure(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		page string
		row  string
	}{
		{name: "the record's own row on the line", row: "quillfeather mail: affected from 115.0 before 115.20 [cna]"},
		{name: "a page about another CVE", page: "Release notes. The renderer was hardened."},
	} {
		e, fc := quillWorld(t, "115.9.0")
		v := ProposeVerdict{Status: StatementAffected, Line: "115", InferredFrom: "Quillfeather Browser ESR", Quote: "Use-after-free in the layout engine.",
			Reason: "The mail client shares the engine."}
		if tc.row != "" {
			r := fc.records[cveQuill]
			r.Rows = append(r.Rows, RecordRow{Vendor: "Quillfeather", Product: "Mail", Text: tc.row})
			fc.records[cveQuill] = r
		}
		if tc.page != "" {
			fc.pages[cveQuill] = []FetchedPage{{URL: quillSA, Status: "ok", Text: tc.page}}
			fc.tags = map[string][]string{quillSA: {"vendor-advisory"}}
			v.Source, v.Quote = 1, "The renderer was hardened."
		}
		fc.verdicts[cveQuill+"|115.9.0"] = v
		runCheck(t, e)
		if it := quillItem(t, e); it.State != PossibleOpen {
			t.Errorf("%s: %+v %+v", tc.name, it, it.Check)
		}
	}
}

// A newer held "not affected" beside the finding an older reading opened: the finding stays until a person confirms.
func TestHeld_ANotAffectedBesideAnAIFindingWaitsInReview(t *testing.T) {
	t.Parallel()
	e, fc := quillWorld(t, "115.9.0")
	fc.answers = map[string]ResearchAnswer{cveQuill + "|115.9.0": quillResearch(StatementAffected, QuoteTool, quillAffected, quillSAText)}
	fc.pages["elsewhere"] = []FetchedPage{{URL: quillSA, Status: "ok", Text: quillSAText}}
	runCheck(t, e)
	const revised = "QSA-2026-17 (CVE-2026-991001): the mail client does not ship the layout engine."
	held := quillResearch(StatementNotAffected, QuoteTool, "the mail client does not ship the layout engine", revised)
	held.Verdict.Introduced, held.Verdict.FixedIn = "", ""
	fc.answers[cveQuill+"|115.9.0"] = held
	fc.pages["elsewhere"][0].Text = revised
	e.feeds.vulns[0].Stamp = "revised"
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	runCheck(t, e)
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	rev, err := e.svc.Review(t.Context(), ReviewFilter{}, Page{Limit: PageMax})
	if err != nil || quillFindings(t, e) != 1 || rev.Total != 1 || rev.Items[0].Finding == nil || rev.Items[0].Check.Verdict != VerdictNotAffected {
		t.Fatalf("review %+v %v, %d findings", rev, err, quillFindings(t, e))
	}
	if got, err := e.svc.ConfirmReview(t.Context(), []string{rev.Items[0].ID}, nil, "ana@example.com", false); err != nil || got.Confirmed != 1 || got.Findings != 0 {
		t.Fatalf("confirm %+v %v", got, err)
	}
	if quillFindings(t, e) != 0 {
		t.Error("the person's confirmation did not close the finding")
	}
}

// A stored unsure answer becomes a proposal where it is read, with no research; on a row an update covers, the research worker is asked
// no more than while the row was folded under that update.
func TestHeld_AStoredAnswerAsksTheResearchNothingMore(t *testing.T) {
	t.Parallel()
	e, fc := coveredWorld(t, []string{"pc-01"}, cveAnchor, cveCovered)
	items, err := e.svc.possibleItems(t.Context(), "")
	if err != nil || len(items) != 1 || items[0].Deferred == nil {
		t.Fatalf("setup: %+v %v", items, err)
	}
	id := *items[0].Question.Detail.Check
	st := LineStatement{CVE: cveCovered, Product: id.Product, Line: id.Line, RecordHash: id.Record, PageHash: pageHash("x"), Status: StatementUnsure,
		Basis: BasisInferred, Reason: "An inference from another product" + inferredNoLine + "it shares the engine.", Quote: "A flaw in Quillfeather Mail.",
		QuoteFound: true, Model: "m", Profile: "p", AskedBy: SystemUser, AskedAt: e.svc.now(), SeenAt: e.svc.now(),
		Research: &LineResearch{Layer: "quick", QuoteCheck: QuoteDigest, Detail: ResearchDetail{Verdict: StatementAffected, Reader: 1}}}
	if err := e.svc.storeChecks(t.Context(), nil, []LineStatement{st}, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	if items, err = e.svc.possibleItems(t.Context(), ""); err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].State != PossibleProposal || items[0].Deferred != nil || !items[0].Due {
		t.Fatalf("want a due proposal, not folded under the update: %+v %+v", items[0], items[0].Check)
	}
	if units := e.svc.unitsToCheck(t.Context(), items); len(units) != 1 {
		t.Fatalf("setup: %d units for the items as listed, want the line due", len(units))
	}
	if units := e.svc.unitsToCheck(t.Context(), e.svc.researchItems(t.Context(), items)); len(units) != 0 {
		t.Errorf("%d units: an answer shown to a person must not be researched because of that", len(units))
	}
	if units := e.svc.dueUnits(t.Context()); len(units) != 0 {
		t.Errorf("%d units queued by the worker", len(units))
	}
	if len(fc.research) != 0 {
		t.Errorf("%d researches", len(fc.research))
	}
	if _, ok := readingClaim(st, fc.records[cveCovered]); ok {
		t.Error("a held answer is shared as a decided one")
	}
}
