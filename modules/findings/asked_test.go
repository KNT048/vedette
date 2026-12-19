package findings

import (
	"context"
	"database/sql"
	"testing"
	"time"
)

const askedCVE = "CVE-2026-82002"

// unsureWorld is possibleWorld whose AI reads CVE-2026-82002 as unsure with no quote: the line keeps an answer that decides nothing.
func unsureWorld(t *testing.T) (*env, *fakeChecker) {
	t.Helper()
	e, fc := possibleWorld(t)
	fc.verdicts[askedCVE+"|7.2.1-69057-5"] = ProposeVerdict{Status: StatementUnsure, Reason: "The page states nothing for this release line."}
	return e, fc
}

// restampCVE gives the CVE's record a new stamp in the catalogue (a new NVD change time, status or reference tag) and runs a pass.
func restampCVE(t *testing.T, e *env, cve, stamp string) {
	t.Helper()
	for i := range e.feeds.vulns {
		if e.feeds.vulns[i].CVE == cve {
			e.feeds.vulns[i].Stamp = stamp
		}
	}
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// autoReadIfDue runs the automatic reading when it starts.
func autoReadIfDue(t *testing.T, e *env) {
	t.Helper()
	if e.svc.AutoRead(t.Context()) {
		autoReadToEnd(t, e)
	}
}

// An answer that decides nothing (unsure) is not asked again because the text of its page changed (a date, a counter, other products):
// the page's text is not what the question is about.
func TestResearch_AnUnsureReadingIsNotAskedAgainWhenItsPageChanges(t *testing.T) {
	t.Parallel()
	e, fc := unsureWorld(t)
	// unsure, citing the vendor's page (a sentence of it that decides nothing for the line)
	fc.verdicts[askedCVE+"|7.2.1-69057-5"] = ProposeVerdict{Status: StatementUnsure, Reason: "The page names DSM 7.2 only.", Quote: "DSM 7.2 is not affected by this issue", Source: 1}
	runCheck(t, e)
	if sentFor(fc, askedCVE) != 1 {
		t.Fatalf("%d calls, want 1", sentFor(fc, askedCVE))
	}
	e.advance(31 * 24 * time.Hour)
	fc.pages[askedCVE][0].Text += " Last updated 2026-12-01. 1,234 readers."
	runCheck(t, e)
	if n := sentFor(fc, askedCVE); n != 1 {
		t.Errorf("%d calls: an unsure answer was asked again for a page whose other words changed", n)
	}
}

// A new stamp of the CVE record (NVD's change time, status or a reference's tags) that changes nothing the research reads asks
// nothing: the reading moves to the record as it is now. A change in what the research reads (the description) asks once.
func TestResearch_ARecordStampAloneAsksNothingAndARealChangeAsksOnce(t *testing.T) {
	t.Parallel()
	e, fc := unsureWorld(t)
	autoReadToEnd(t, e)
	if sentFor(fc, askedCVE) != 1 {
		t.Fatalf("%d calls, want 1", sentFor(fc, askedCVE))
	}
	restampCVE(t, e, askedCVE, "nvd-status-edit")
	autoReadIfDue(t, e)
	if n := sentFor(fc, askedCVE); n != 1 {
		t.Fatalf("%d calls: a stamp-only change of the record asked again", n)
	}
	fc.records = map[string]CVERecordText{askedCVE: {Description: "A flaw in the photo service of Synology DiskStation Manager 7.2.1 before 7.2.1-69057-6."}}
	restampCVE(t, e, askedCVE, "new-description")
	autoReadIfDue(t, e)
	if n := sentFor(fc, askedCVE); n != 2 {
		t.Fatalf("%d calls: a new description is a new input, asked once", n)
	}
	restampCVE(t, e, askedCVE, "another-status-edit")
	autoReadIfDue(t, e)
	if n := sentFor(fc, askedCVE); n != 2 {
		t.Errorf("%d calls after another stamp-only change", n)
	}
}

// A failed research is remembered by the ai module's ledger, not in memory: a restart of the service does not ask it again before its
// wait, and an unusable answer of the line's own call is final for the automatic research.
func TestResearch_AFailedLineWaitsAfterARestart(t *testing.T) {
	t.Parallel()
	e, fc := unsureWorld(t)
	fc.refuse = map[string]error{askedCVE: &ItemRefused{Reason: "The AI answered, but not in the format Vedette needs.", Systemic: true}}
	autoReadToEnd(t, e)
	if sentFor(fc, askedCVE) != 1 {
		t.Fatalf("%d calls, want 1", sentFor(fc, askedCVE))
	}
	fc.refuse = nil
	e.restart()
	e.svc.SetChecker(fc)
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, wait := range []time.Duration{0, 25 * time.Hour, 40 * 24 * time.Hour} {
		e.advance(wait)
		autoReadIfDue(t, e)
	}
	if n := sentFor(fc, askedCVE); n != 1 {
		t.Errorf("%d calls: a final line was asked again by the automatic research after a restart", n)
	}
	it := possibleByCVE(t, e)[askedCVE]
	if it.Held == nil || it.Held.Reason != HeldAnswerUnusable || !it.Held.Until.IsZero() {
		t.Errorf("held %+v: want answer_unusable, waiting for a person", it.Held)
	}
}

// A person's check of a line the automatic research no longer asks (final) asks it: a person's request always goes through.
func TestPossibleCheck_APersonsCheckOfAFinalLineAsks(t *testing.T) {
	t.Parallel()
	e, fc := unsureWorld(t)
	fc.refuse = map[string]error{askedCVE: &ItemRefused{Reason: "The AI answered, but not in the format Vedette needs.", Systemic: true}}
	autoReadToEnd(t, e)
	fc.refuse = nil
	autoReadIfDue(t, e)
	if n := sentFor(fc, askedCVE); n != 1 {
		t.Fatalf("%d calls: a final line was asked again by itself", n)
	}
	if _, err := e.svc.StartPossibleCheck(t.Context(), "", "ana@example.com"); err != nil {
		t.Fatal(err)
	}
	units := e.svc.check.rq.pushed
	e.svc.check.rq.pushed = nil
	for _, p := range units {
		e.svc.runPossibleCheck(t.Context(), []checkUnit{p.unit}, p.actor)
	}
	if n := sentFor(fc, askedCVE); n != 2 {
		t.Errorf("%d calls: a person's check of a final line was not sent", n)
	}
}

// A final line whose record only gets a new stamp is looked at once (its record and pages read, no AI call) and then not taken again
// at every pass until the record moves on.
func TestResearchWorker_AFinalLineIsNotTakenAgainAfterAStampOnlyEdit(t *testing.T) {
	t.Parallel()
	e, fc := unsureWorld(t)
	fc.refuse = map[string]error{askedCVE: &ItemRefused{Reason: "The AI answered, but not in the format Vedette needs.", Systemic: true}}
	autoReadToEnd(t, e)
	restampCVE(t, e, askedCVE, "status-edit")
	reads := func() int {
		fc.mu.Lock()
		defer fc.mu.Unlock()
		n := 0
		for _, c := range fc.recorded {
			if c == askedCVE {
				n++
			}
		}
		return n
	}
	autoReadIfDue(t, e)
	first := reads()
	for range 3 {
		e.advance(20 * time.Minute)
		autoReadIfDue(t, e)
	}
	if reads() != first || sentFor(fc, askedCVE) != 1 {
		t.Errorf("record read %d times after the first look (want %d), %d calls: a final line is taken at every pass", reads(), first, sentFor(fc, askedCVE))
	}
}

// A stop after a paid answer (the budget ran out before the escalation) keeps the answer, stops the run, and leaves the line due once
// for the layer that was left.
func TestCheckCVE_StoresThePaidAnswerThenStops(t *testing.T) {
	t.Parallel()
	e, fc := unsureWorld(t)
	fc.paidStop = map[string]*CheckStop{askedCVE: {Reason: "The research share of this month's AI budget is used up."}}
	run := autoReadToEnd(t, e)
	if run.Stopped == nil {
		t.Fatalf("run %+v: want it stopped", run)
	}
	sts, err := statementsOf(t.Context(), e.db.Reader(), []string{askedCVE})
	if err != nil || len(sts) != 1 || sts[0].Research == nil || sts[0].Research.Detail.Partial != "strong" {
		t.Fatalf("readings %+v: want the paid answer kept with the layer it left", sts)
	}
	fc.paidStop = nil
	e.svc.ResumeResearch()
	autoReadIfDue(t, e)
	if n := sentFor(fc, askedCVE); n != 2 {
		t.Errorf("%d calls: the line is researched once more for the layer that was left", n)
	}
	autoReadIfDue(t, e)
	if n := sentFor(fc, askedCVE); n != 2 {
		t.Errorf("%d calls: a whole research is not asked again", n)
	}
}

// A shared "not affected" stored beside the box's own research of the line that a person rejected does not make the line due again:
// the box's research answered it, and asking again would give the answer the person rejected.
func TestLineReading_ASharedNotAffectedBesideARejectedOwnReadingIsNotDue(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	id := CheckID{Product: "synology|diskstation_manager", Line: "7.2.1", Version: "7.2.1-69057-5", Record: recordHash("s1")}
	own := LineStatement{Key: "own", CVE: askedCVE, Product: id.Product, Line: id.Line, RecordHash: id.Record, Status: StatementAffected, QuoteFound: true,
		AskedAt: now.Add(-time.Hour), SeenAt: now.Add(-time.Hour), RejectedBy: "ana@example.com", RejectedAt: now.Add(-30 * time.Minute),
		Research: &LineResearch{Detail: ResearchDetail{Mode: "balanced", Verdict: VerdictAffected, Reader: researchReader}}}
	shared := LineStatement{Key: "shared", CVE: askedCVE, Product: id.Product, Line: id.Line, RecordHash: id.Record, Status: StatementNotAffected,
		AskedAt: now.Add(-time.Millisecond), SeenAt: now.Add(-time.Millisecond),
		Research: &LineResearch{Detail: ResearchDetail{Mode: ModeCommunity, Verdict: VerdictNotAffected, Reader: researchReader}}}
	r := lineReading{applied: &shared, rejected: &own}
	if r.due(id, now) {
		t.Error("a shared not-affected beside the box's rejected research makes the line due again")
	}
	if !(lineReading{applied: &shared}).due(id, now) {
		t.Error("a shared not-affected with no research of the box's own is not researched once")
	}
}

// After the upgrade that brings the ledger, an answer from before it whose record did not move is adopted at the first start (no call
// when only the record's stamp moves later), while a reading made to be researched once (one from before the research, deciding
// nothing) is still researched once.
func TestCheckCVE_AReadingFromBeforeTheLedgerIsAdoptedOrResearchedOnce(t *testing.T) {
	t.Parallel()
	e, fc := unsureWorld(t)
	fc.records = map[string]CVERecordText{askedCVE: {Description: "A flaw in Synology DiskStation Manager.", Stamp: "s0"}}
	restampCVE(t, e, askedCVE, "s0") // the match and the catalogue hold the same record
	ledger := fc.asks
	fc.asks = nil // the box before the upgrade: no ledger
	autoReadToEnd(t, e)
	// a reading from before the research (no research behind it, unsure) on another line, made before the upgrade
	q := possibleByCVE(t, e)["CVE-2026-82003"].Question
	if q.Detail.Check == nil {
		t.Fatal("no checkable question of the second CVE in this world")
	}
	legacy := LineStatement{CVE: "CVE-2026-82003", Product: q.Detail.Check.Product, Line: q.Detail.Check.Line, RecordHash: cmpNonEmpty(q.Detail.Check.Record, recordHash("")),
		PageHash: pageHash(""), Status: StatementUnsure, Reason: "Nothing for this line.", AskedAt: e.svc.now().Add(time.Minute), Model: "m", Profile: "p", AskedBy: SystemUser}
	legacy.Key = legacy.identity()
	if err := e.db.Write(t.Context(), func(tx *sql.Tx) error { return storeStatement(context.Background(), tx, legacy) }); err != nil {
		t.Fatal(err)
	}
	before := sentFor(fc, "CVE-2026-82003")
	upgrade(t, e, fc, ledger)
	autoReadIfDue(t, e)                                                                                       // the first start on the release: the answer that stands for its record is adopted
	fc.records[askedCVE] = CVERecordText{Description: "A flaw in Synology DiskStation Manager.", Stamp: "s1"} // a new stamp, the same words
	restampCVE(t, e, askedCVE, "s1")
	autoReadIfDue(t, e)
	if n := sentFor(fc, askedCVE); n != 1 {
		t.Errorf("%d calls: a stamp-only change after the upgrade asked again", n)
	}
	// the reading from before the research is researched once after the upgrade
	e.advance(25 * time.Hour) // past the day a CVE whose pages could not be read waits
	autoReadIfDue(t, e)
	if n := sentFor(fc, "CVE-2026-82003"); n != before+1 {
		t.Errorf("%d calls: a reading from before the research is researched once after the upgrade", n-before)
	}
}

// upgrade is the box's start on the release that brings the ledger: the service starts again over the same database with it.
func upgrade(t *testing.T, e *env, fc *fakeChecker, ledger *fakeLedger) {
	t.Helper()
	fc.asks = ledger
	e.restart()
	e.svc.SetChecker(fc)
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// After the upgrade, a real change of what the research reads of the record (here the description; a vendor advisory's address the
// record adds is the same) is researched once, whether or not the ledger knew the line before: only an answer whose record did not
// move since it was made is adopted.
func TestCheckCVE_ARealRecordChangeAfterTheUpgradeIsResearchedOnce(t *testing.T) {
	t.Parallel()
	e, fc := unsureWorld(t)
	fc.records = map[string]CVERecordText{askedCVE: {Description: "A flaw in Synology DiskStation Manager.", Stamp: "s0"}}
	restampCVE(t, e, askedCVE, "s0") // the match and the catalogue hold the same record
	ledger := fc.asks
	fc.asks = nil
	autoReadToEnd(t, e)
	upgrade(t, e, fc, ledger)
	autoReadIfDue(t, e) // the first start on the release: the answer that stands for its record is adopted
	fc.records[askedCVE] = CVERecordText{Description: "A flaw in Synology DiskStation Manager.", Stamp: "s1",
		Refs: []RefLink{{URL: "https://www.synology.com/security/advisory/Synology_SA_26_01", Tags: []string{"vendor-advisory"}}}}
	restampCVE(t, e, askedCVE, "s1")
	autoReadIfDue(t, e)
	if n := sentFor(fc, askedCVE); n != 2 {
		t.Fatalf("%d calls after a real change of the record after the upgrade, want 2", n)
	}
}

// An identification stored before the ledger (its candidates written the old way) is adopted at the first pass after the upgrade and
// tagged with its input: no pass after it asks the name again.
func TestIdentify_AnAnswerFromBeforeTheLedgerIsNotAskedAgain(t *testing.T) {
	t.Parallel()
	e, fc, fi := identityWorld(t)
	ledger := fc.asks
	fc.asks, fi.asks = nil, nil
	runIdentify(t, e)
	if len(fi.sent) != 1 {
		t.Fatalf("%d calls before the upgrade, want 1", len(fi.sent))
	}
	if err := e.db.Write(t.Context(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(t.Context(), `UPDATE fnd_identity SET candidates = '1a2b3c4d 5e6f7a8b' WHERE kind = 'ai'`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	fc.asks, fi.asks = ledger, ledger
	e.restart() // the start on the release that brings the ledger
	e.svc.SetChecker(fc)
	e.svc.SetIdentifier(fi)
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		runIdentify(t, e)
	}
	if len(fi.sent) != 1 {
		t.Errorf("%d calls: an answer from before the ledger was asked again after the upgrade", len(fi.sent))
	}
}
