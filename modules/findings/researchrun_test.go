package findings

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// manyQuill is quillWorld with n CVEs of Quillfeather Mail 115.9.0 on the workstation, each its own release line to research, in CVE
// order (no CVSS score sets another order).
func manyQuill(t *testing.T, n int) (*env, *fakeChecker, []string) {
	t.Helper()
	e := newEnv(t)
	sw := Software{ID: "s-quill", Display: "Quillfeather Mail", Vendor: "Quillfeather", Product: "Mail", Version: "115.9.0", Source: "agent"}
	e.inv.assets = map[string]AssetView{"pc-01": {ID: "pc-01", Hostname: ptr("pc-01"), IP: "192.0.2.10", Kind: "workstation", Approved: true}}
	e.inv.match = map[string]Asset{"pc-01": {ID: "pc-01", Name: "pc-01", OS: "Microsoft Windows 11 Pro", Software: []Software{sw}}}
	e.feeds.vulns, e.feeds.unlisted = nil, map[string]bool{}
	fc := &fakeChecker{budget: ReadBudget{Auto: true}, pages: map[string][]FetchedPage{}, records: map[string]CVERecordText{}}
	var cves []string
	for i := 1; i <= n; i++ {
		cve := fmt.Sprintf("CVE-2026-99200%d", i)
		cves = append(cves, cve)
		e.feeds.vulns = append(e.feeds.vulns, Vuln{CVE: cve, NVDAnswered: true, Origin: RangeNVD, Affected: []Affected{{CPE: "cpe:2.3:a:quillfeather:mail:-:*:*:*:*:*:*:*"}}})
		e.feeds.unlisted[cve] = true
		fc.records[cve] = CVERecordText{Description: "A flaw in Quillfeather Mail.", Rows: []RecordRow{{Vendor: "quillfeather", Product: "mail", Text: "quillfeather mail: affected before 157.0 [nvd]"}}}
	}
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	fc.asks = newFakeLedger(e.svc.now)
	e.svc.SetChecker(fc)
	return e, fc, cves
}

func researchedCVEs(fc *fakeChecker) []string {
	fc.mu.Lock()
	defer fc.mu.Unlock()
	var out []string
	for _, r := range fc.research {
		out = append(out, r.CVE)
	}
	return out
}

// startWorker runs the research worker until the returned stop is called (which waits for it to return).
func startWorker(t *testing.T, e *env) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		_ = e.svc.ResearchWorker(ctx)
		close(done)
	}()
	return func() {
		cancel()
		<-done
	}
}

func checkRun(t *testing.T, e *env) CheckRun {
	t.Helper()
	run, _ := e.svc.CheckStatus(t.Context())
	if run == nil {
		t.Fatal("no check ran")
	}
	return *run
}

func possibleOf(t *testing.T, e *env, cve string) PossibleItem {
	t.Helper()
	items, err := e.svc.possibleItems(t.Context(), "")
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range items {
		if it.CVE == cve {
			return it
		}
	}
	t.Fatalf("%s is not possible", cve)
	return PossibleItem{}
}

// The worker researches every due line as soon as it starts, two CVEs at a time, with no hourly tick: the queue is empty before any
// time passes, and the check's state counts every line answered.
func TestResearchWorker_DrainsTheQueueWithoutTicks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, fc, cves := manyQuill(t, 5)
		start := time.Now()
		stop := startWorker(t, e)
		defer stop()
		synctest.Wait()
		got := researchedCVEs(fc)
		slices.Sort(got)
		if !slices.Equal(got, cves) {
			t.Fatalf("researched %v, want each of %v once", got, cves)
		}
		if waited := time.Since(start); waited != 0 {
			t.Errorf("the queue took %v of the clock to drain, want none", waited)
		}
		if run := checkRun(t, e); run.Running || run.LinesDone != 5 || run.LinesTotal != 5 || run.Readings != 5 || run.Stopped != nil {
			t.Errorf("run %+v: want 5 of 5 lines answered", run)
		}
		<-time.After(3 * time.Hour) // synctest time: the worker rests without asking again
		synctest.Wait()
		if n := len(researchedCVEs(fc)); n != 5 {
			t.Errorf("%d calls after resting, want 5", n)
		}
	})
}

// The research share used up stops the worker after the calls in flight: no new line starts, the reason is in the check's state, the
// possible CVEs show the cause ai_budget, and a wake does not start it again.
func TestResearchWorker_StopsAtTheBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, fc, cves := manyQuill(t, 5)
		fc.stop = &CheckStop{Reason: "The research share of this month's AI budget is used up."}
		stop := startWorker(t, e)
		defer stop()
		synctest.Wait()
		calls := len(researchedCVEs(fc))
		if calls == 0 || calls > researchParallel {
			t.Fatalf("%d calls, want at most the %d in flight", calls, researchParallel)
		}
		run := checkRun(t, e)
		if run.Running || run.Stopped == nil || !strings.Contains(*run.Stopped, "research share") {
			t.Errorf("run %+v: want stopped by the budget", run)
		}
		fc.mu.Lock()
		fc.budget.ResearchReached = true
		fc.mu.Unlock()
		e.svc.wakeResearch()
		<-time.After(2 * time.Hour) // synctest time
		synctest.Wait()
		if n := len(researchedCVEs(fc)); n != calls {
			t.Errorf("%d calls after the stop, want %d", n, calls)
		}
		if c := PossibleCause(possibleOf(t, e, cves[4]), e.svc.ReadState(t.Context())); c != CauseAIBudget {
			t.Errorf("cause %q, want ai_budget", c)
		}
	})
}

// Shutting down while a call runs starts no new call, keeps every answer stored, and the cut line (its request was sent) waits as a
// failed try: a new worker researches it after the wait, not at once.
func TestResearchWorker_ShutdownKeepsTheQueue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, fc, cves := manyQuill(t, 4)
		fc.tick = func(ctx context.Context, req ResearchRequest) error {
			if req.CVE == cves[1] {
				<-ctx.Done()
				return ctx.Err()
			}
			return nil
		}
		stop := startWorker(t, e)
		synctest.Wait() // every other line answered beside the long call
		if n := len(researchedCVEs(fc)); n != 4 {
			t.Fatalf("%d calls before the shutdown, want 4 (one still running)", n)
		}
		stop()
		if n := len(researchedCVEs(fc)); n != 4 {
			t.Errorf("%d calls after the shutdown, want no new one", n)
		}
		if n := e.count(`SELECT count(*) FROM fnd_line_statement`); n != 3 {
			t.Errorf("%d readings stored, want the 3 answered", n)
		}
		if n := e.count(`SELECT count(*) FROM fnd_line_statement WHERE cve = '` + cves[1] + `'`); n != 0 {
			t.Error("the cut line has a reading")
		}
		// the cut call had been sent: a try that may have been paid, so the line waits (in the ledger) instead of being asked again at
		// once by the next start
		if st, _ := askStateOf(fc, cves[1]); !st.Until.After(e.svc.now()) {
			t.Errorf("the cut line is not held: %+v", st)
		}
		fc.mu.Lock()
		fc.tick, fc.research = nil, nil
		fc.mu.Unlock()
		stop = startWorker(t, e)
		defer stop()
		synctest.Wait()
		if got := researchedCVEs(fc); len(got) != 0 {
			t.Errorf("the next worker researched %v at once, want none before the wait", got)
		}
		*e.clock = e.clock.Add(61 * time.Minute)
		e.svc.wakeResearch()
		synctest.Wait()
		if got := researchedCVEs(fc); !slices.Equal(got, cves[1:2]) {
			t.Errorf("after the wait the worker researched %v, want %s", got, cves[1])
		}
	})
}

// One line is never asked twice at once: a person's check of a line being researched is not queued again, two requests in a row make
// one call, and no two calls of one CVE run together, whatever is due beside them.
func TestResearchWorker_OneCallPerLineUnderConcurrency(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, fc, cves := manyQuill(t, 4)
		release, releaseSecond := make(chan struct{}), make(chan struct{})
		var mu sync.Mutex
		running, most, perCVE, mostPerCVE, firstCalls := 0, 0, map[string]int{}, 0, 0
		fc.tick = func(_ context.Context, req ResearchRequest) error {
			mu.Lock()
			running++
			perCVE[req.CVE]++
			most, mostPerCVE = max(most, running), max(mostPerCVE, perCVE[req.CVE])
			n := 0
			if req.CVE == cves[0] {
				firstCalls++
				n = firstCalls
			}
			mu.Unlock()
			switch n {
			case 1:
				<-release
			case 2:
				<-releaseSecond // the second research runs while the second request arrives: queued or in flight, never done yet
			}
			mu.Lock()
			running--
			perCVE[req.CVE]--
			mu.Unlock()
			return nil
		}
		stop := startWorker(t, e)
		defer stop()
		synctest.Wait()                // cves[0] is being researched; the others went on beside it
		unitOf := func() []checkUnit { // the line of cves[0] as a person's check queues it
			items, err := e.svc.possibleItems(t.Context(), "")
			if err != nil {
				t.Fatal(err)
			}
			var out []checkUnit
			for _, u := range e.svc.unitsToCheck(t.Context(), items) {
				if u.cve == cves[0] {
					out = append(out, u)
				}
			}
			if len(out) == 0 {
				t.Fatal("no unit of the line")
			}
			return out
		}
		for range 2 {
			e.svc.push(unitOf(), "ana@example.com")
		}
		synctest.Wait()
		close(release)
		synctest.Wait()
		count := func() (n int) {
			for _, c := range researchedCVEs(fc) {
				if c == cves[0] {
					n++
				}
			}
			return n
		}
		if n := count(); n != 1 {
			t.Errorf("%d calls for %s while it was being researched, want 1", n, cves[0])
		}
		// not in flight now: two requests in a row are one call (the line's reading made one of an older version, so it is due again)
		if err := e.db.Write(t.Context(), func(tx *sql.Tx) error {
			_, err := tx.ExecContext(t.Context(), `UPDATE fnd_line_research SET detail = json_set(detail, '$.reader', 2)`)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		for range 2 {
			e.svc.push(unitOf(), "ana@example.com")
		}
		synctest.Wait()
		close(releaseSecond)
		synctest.Wait()
		if n := count(); n != 2 {
			t.Errorf("%d calls for %s after two requests in a row, want 2", n, cves[0])
		}
		if most > researchParallel || mostPerCVE != 1 {
			t.Errorf("%d calls at once (%d of one CVE), want at most %d and 1", most, mostPerCVE, researchParallel)
		}
		if got := len(researchedCVEs(fc)); got != 5 {
			t.Errorf("%d calls in all, want 5", got)
		}
	})
}

// A line whose call timed out is not done: nothing is stored, its error is kept, the others go on, and it is asked again after 1 h, then
// 6 h, with no call in between.
func TestResearchWorker_ATimedOutLineBacksOff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, fc, cves := manyQuill(t, 2)
		fc.refuse = map[string]error{cves[0]: errors.New("the AI provider did not answer Research CVEs in time")}
		stop := startWorker(t, e)
		defer stop()
		synctest.Wait()
		if run := checkRun(t, e); run.Failed != 1 || run.Readings != 1 || run.LinesDone != 1 || run.LinesTotal != 2 || run.Stopped != nil {
			t.Errorf("run %+v: want the timed-out line failed, the other read", run)
		}
		if n := e.count(`SELECT count(*) FROM fnd_line_statement WHERE cve = '` + cves[0] + `'`); n != 0 {
			t.Error("the timed-out line has a reading")
		}
		if st, _ := askStateOf(fc, cves[0]); st.Fail == "" || st.Until.Sub(e.svc.now()) != time.Hour {
			t.Errorf("held %+v: want the failure kept and 1 h", st)
		}
		*e.clock = e.clock.Add(30 * time.Minute)
		e.svc.wakeResearch()
		synctest.Wait()
		if n := len(researchedCVEs(fc)); n != 2 {
			t.Errorf("%d calls before the retry time, want 2", n)
		}
		*e.clock = e.clock.Add(31 * time.Minute)
		e.svc.wakeResearch()
		synctest.Wait()
		if n := len(researchedCVEs(fc)); n != 3 {
			t.Fatalf("%d calls after 1 h, want 3", n)
		}
		if st, _ := askStateOf(fc, cves[0]); st.Until.Sub(e.svc.now()) != 6*time.Hour {
			t.Errorf("second wait %v, want 6 h", st.Until.Sub(e.svc.now()))
		}
		fc.mu.Lock()
		fc.refuse = nil
		fc.mu.Unlock()
		*e.clock = e.clock.Add(6*time.Hour + time.Minute)
		e.svc.wakeResearch()
		synctest.Wait()
		if n := e.count(`SELECT count(*) FROM fnd_line_statement WHERE cve = '` + cves[0] + `'`); n != 1 {
			t.Error("the line was not read after its retry time")
		}
	})
}

// A stop for a budget rests the worker, but an admin raising a budget or turning the automatic research on resumes it at once: the
// rest ends and the lines left are researched with no time passing. A resume while the stop still holds makes no call.
func TestResearchWorker_ARaisedBudgetResumesAtOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, fc, cves := manyQuill(t, 4)
		fc.stop = &CheckStop{Reason: "The monthly budget of the AI model Quick is used up."}
		stop := startWorker(t, e)
		defer stop()
		synctest.Wait()
		calls := len(researchedCVEs(fc))
		fc.mu.Lock()
		fc.budget.ResearchReached = true // the research share is still used up
		fc.mu.Unlock()
		e.svc.ResumeResearch()
		synctest.Wait()
		if n := len(researchedCVEs(fc)); n != calls {
			t.Errorf("%d calls after a resume while the share is still used up, want %d", n, calls)
		}
		fc.mu.Lock()
		fc.stop, fc.research, fc.budget.ResearchReached = nil, nil, false
		fc.mu.Unlock()
		start := time.Now()
		e.svc.ResumeResearch()
		synctest.Wait()
		if n := e.count(`SELECT count(*) FROM fnd_line_statement`); n != len(cves) {
			t.Errorf("%d lines read after the budget was raised, want %d", n, len(cves))
		}
		if waited := time.Since(start); waited != 0 {
			t.Errorf("the worker waited %v after the budget was raised, want no wait", waited)
		}
	})
}

// A person's queue stops at the first budget refusal: the calls in flight end, nothing more is tried, the reason is said once in the
// check's state, and the worker does not try the queued lines again in a loop.
func TestResearchWorker_APersonsQueueStopsAtTheBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, fc, _ := manyQuill(t, 8)
		fc.mu.Lock()
		fc.budget.Auto = false // only the person's queue runs
		fc.stop = &CheckStop{Reason: "This month's AI budget is used up."}
		fc.mu.Unlock()
		stop := startWorker(t, e)
		defer stop()
		if _, err := e.svc.StartPossibleCheck(t.Context(), "", "ana@example.com"); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		<-time.After(2 * time.Hour) // synctest time
		synctest.Wait()
		if n := len(researchedCVEs(fc)); n == 0 || n > researchParallel {
			t.Errorf("%d calls after a budget refusal, want at most the %d in flight", n, researchParallel)
		}
		run := checkRun(t, e)
		if run.Running || run.Stopped == nil || !strings.Contains(*run.Stopped, "budget") {
			t.Errorf("run %+v: want stopped by the budget", run)
		}
		if e.svc.hasPushed() {
			t.Error("the person's queue is still waiting after the stop")
		}
	})
}

// A stop that names when the AI can be asked again (the automatic research's share of the hour used up) rests the worker only that
// long, not the whole researchPause: no line is dropped, the queue goes on once the time comes.
func TestResearchWorker_AStopWithARetryTimeRestsOnlyThatLong(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, fc, cves := manyQuill(t, 5)
		fc.stop = &CheckStop{Reason: "The automatic research used its share of the hourly AI limit.", RetryAfter: 10 * time.Minute}
		stop := startWorker(t, e)
		defer stop()
		synctest.Wait()
		calls := len(researchedCVEs(fc))
		if calls == 0 || calls > researchParallel {
			t.Fatalf("%d calls, want at most the %d in flight", calls, researchParallel)
		}
		fc.mu.Lock()
		fc.stop = nil
		fc.mu.Unlock()
		*e.clock = e.clock.Add(9 * time.Minute)
		e.svc.wakeResearch()
		synctest.Wait()
		if n := len(researchedCVEs(fc)); n != calls {
			t.Fatalf("%d calls before the retry time, want %d", n, calls)
		}
		*e.clock = e.clock.Add(2 * time.Minute)
		e.svc.wakeResearch()
		synctest.Wait()
		got := researchedCVEs(fc)
		for _, c := range cves {
			if !slices.Contains(got, c) {
				t.Errorf("%s was not researched after the retry time: %v", c, got)
			}
		}
	})
}

// The automatic research's share of the hour holds the automatic research only: a person's request queued while it stops (Check with
// AI pressed while both slots were busy) is kept and runs at once, while the automatic research rests.
func TestResearchWorker_TheHoursShareKeepsAPersonsQueue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, fc, cves := manyQuill(t, 5)
		items, err := e.svc.possibleItems(t.Context(), "")
		if err != nil {
			t.Fatal(err)
		}
		var mine []checkUnit
		for _, u := range e.svc.unitsToCheck(t.Context(), items) {
			if u.cve == cves[4] {
				mine = append(mine, u)
			}
		}
		if len(mine) == 0 {
			t.Fatal("no unit of the last CVE")
		}
		var once sync.Once
		fc.tick = func(context.Context, ResearchRequest) error { // a person asks while the automatic calls are in flight
			once.Do(func() { e.svc.push(mine, "ana@example.com") })
			return nil
		}
		fc.stopAuto = &CheckStop{Reason: "The automatic research used its share of the hourly AI limit.", RetryAfter: 30 * time.Minute}
		stop := startWorker(t, e)
		defer stop()
		synctest.Wait()
		if got := researchedCVEs(fc); !slices.Contains(got, cves[4]) {
			t.Errorf("the person's request was dropped at the hour's stop: researched %v", got)
		}
		if n := e.count(`SELECT count(*) FROM fnd_line_statement WHERE cve = '` + cves[4] + `'`); n != 1 {
			t.Errorf("%d readings of the person's line, want 1", n)
		}
	})
}

// matchCounter is a log handler that counts each device's matches (the line every match writes).
type matchCounter struct {
	mu sync.Mutex
	n  map[string]int
}

func (c *matchCounter) Enabled(context.Context, slog.Level) bool { return true }

func (c *matchCounter) Handle(_ context.Context, r slog.Record) error {
	if r.Message != "findings: a device was matched" {
		return nil
	}
	device, skipped := "", false
	r.Attrs(func(a slog.Attr) bool {
		switch a.Key {
		case "device":
			device = a.Value.String()
		case "skipped":
			skipped = a.Value.Bool()
		}
		return true
	})
	if !skipped {
		c.mu.Lock()
		c.n[device]++
		c.mu.Unlock()
	}
	return nil
}

func (c *matchCounter) WithAttrs([]slog.Attr) slog.Handler { return c }
func (c *matchCounter) WithGroup(string) slog.Handler      { return c }

func (c *matchCounter) of(device string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.n[device]
}

// A research pass that finds every line's reading still standing (the CVE record changed with each quote still in it, or the page read
// the same after statementRecheck) only moves the reading's record identity or its last look: nothing a match reads changed, so no
// device is matched again for it, however many CVEs the pass walks (a box that started on new record stamps walked 47 CVEs of one
// workstation and matched it 47 times in a row). A CVE whose research stores a new reading matches its device once.
func TestResearchWorker_ALookThatChangesNothingMatchesNoDevice(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const n = 6
		e, fc, cves := manyQuill(t, n)
		const quote = "A flaw in Quillfeather Mail."
		fc.verdicts = map[string]ProposeVerdict{}
		for _, cve := range cves {
			fc.verdicts[cve+"|115.9.0"] = ProposeVerdict{Status: StatementUnsure, Reason: "The record names no fixed release.", Quote: quote}
		}
		mc := &matchCounter{n: map[string]int{}}
		e.svc.cfg.Log = slog.New(mc)
		pass := func() (matched, asked int) {
			t.Helper()
			m, a := mc.of("pc-01"), len(researchedCVEs(fc))
			stop := startWorker(t, e)
			synctest.Wait()
			stop()
			return mc.of("pc-01") - m, len(researchedCVEs(fc)) - a
		}
		restamp := func(stamp string, which ...string) {
			t.Helper()
			for i, v := range e.feeds.vulns {
				if len(which) == 0 || slices.Contains(which, v.CVE) {
					e.feeds.vulns[i].Stamp = stamp
					r := fc.records[v.CVE]
					r.Stamp = stamp
					fc.records[v.CVE] = r
				}
			}
			if _, err := e.svc.Reconcile(t.Context()); err != nil {
				t.Fatal(err)
			}
		}

		// the first look: every line gets its first reading; the device is matched for the first one at once, and for all the others
		// together before the run ends (laterMatch)
		if matched, asked := pass(); asked != n || matched != 2 {
			t.Fatalf("first look: %d lines asked, device matched %d times; want %d and 2", asked, matched, n)
		}
		if got := e.count(`SELECT count(*) FROM fnd_line_statement WHERE quote_found = 1`); got != n {
			t.Fatalf("%d readings with their quote, want %d", got, n)
		}

		// every record changed and every quote is still in it: each reading moves to the new record, no AI call, no match
		restamp("records-v2")
		if !possibleOf(t, e, cves[0]).Due {
			t.Fatal("a changed record leaves the line not due")
		}
		before := deviceRowsOf(t, e, "pc-01") // the match of the new record, as the walks below must leave it
		if matched, asked := pass(); asked != 0 || matched != 0 {
			t.Errorf("record re-read, quotes still there: %d lines asked, device matched %d times; want none", asked, matched)
		}
		if got := e.count(`SELECT count(*) FROM fnd_line_statement WHERE record_hash = '` + recordHash("records-v2") + `'`); got != n {
			t.Errorf("%d readings moved to the new record, want %d", got, n)
		}

		// a month on, the record reads the same: each reading's look moves on, no AI call, no match
		e.advance(statementRecheck + 24*time.Hour)
		if !possibleOf(t, e, cves[0]).Due {
			t.Fatal("a reading older than statementRecheck is not due")
		}
		if matched, asked := pass(); asked != 0 || matched != 0 {
			t.Errorf("an unchanged record after a month: %d lines asked, device matched %d times; want none", asked, matched)
		}
		if possibleOf(t, e, cves[0]).Due {
			t.Error("the line is still due after its look")
		}
		if after := deviceRowsOf(t, e, "pc-01"); after != before {
			t.Errorf("the device's findings and questions moved:\n%s\nwant\n%s", after, before)
		}

		// one record loses its quote: that line is asked again and its new reading matches the device once
		r := fc.records[cves[2]]
		r.Description = "A flaw in the mail client."
		fc.records[cves[2]] = r
		restamp("records-v3", cves[2])
		if matched, asked := pass(); asked != 1 || matched != 1 {
			t.Errorf("one record changed its words: %d lines asked, device matched %d times; want 1 and 1", asked, matched)
		}
	})
}

// deviceRowsOf is the device's findings (CVE, line, state) and questions (CVE, kind, check key), one per row, as a match leaves them.
func deviceRowsOf(t *testing.T, e *env, device string) string {
	t.Helper()
	var b strings.Builder
	for _, q := range []string{
		`SELECT cve || '|' || ifnull(software_id, '') || '|' || state FROM fnd_finding WHERE asset_id = ? ORDER BY 1`,
		`SELECT ifnull(cve, '') || '|' || kind || '|' || check_key FROM fnd_question WHERE asset_id = ? ORDER BY 1`,
	} {
		rows, err := e.db.Reader().QueryContext(t.Context(), q, device)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var s string
			if err := rows.Scan(&s); err != nil {
				t.Fatal(err)
			}
			b.WriteString(s + "\n")
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			t.Fatal(err)
		}
	}
	return b.String()
}

// A finding's line whose reading is due again stays due when its check reads nothing (the CVE record cannot be read), with no match to
// note it: the worker's next pass leaves it while it settles and takes it once it has. Once read, a page that says the same moves the
// reading's look on, the finding stays and no device is matched.
func TestResearchWorker_AFindingsDueLineStaysDueAfterAFailedRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, fc := lineWorld(t)
		runCheck(t, e)
		if aiReadFindings(t, e, "nas-01") != 1 {
			t.Fatal("no finding from the reading")
		}
		e.advance(statementRecheck + 24*time.Hour)
		if !possibleItemDue(t, e) {
			t.Fatal("a reading older than statementRecheck is not noted due")
		}
		mc := &matchCounter{n: map[string]int{}}
		e.svc.cfg.Log = slog.New(mc)
		noted := func() bool {
			e.svc.check.mu.Lock()
			defer e.svc.check.mu.Unlock()
			return slices.ContainsFunc(slices.Collect(maps.Values(e.svc.check.due)), func(u checkUnit) bool { return u.cve == "CVE-2026-82002" })
		}
		seenAt := func() string {
			var s string
			if err := e.db.Reader().QueryRowContext(t.Context(), `SELECT seen_at FROM fnd_line_statement WHERE cve = 'CVE-2026-82002' AND rejected_by IS NULL`).Scan(&s); err != nil {
				t.Fatal(err)
			}
			return s
		}
		recorded := func() int {
			fc.mu.Lock()
			defer fc.mu.Unlock()
			n := 0
			for _, c := range fc.recorded {
				if c == "CVE-2026-82002" {
					n++
				}
			}
			return n
		}
		pass := func() {
			stop := startWorker(t, e)
			synctest.Wait()
			stop()
		}
		before := seenAt()
		fc.recordErr = map[string]error{"CVE-2026-82002": errors.New("the record store is busy")}
		r0 := recorded()
		pass()
		if recorded() == r0 {
			t.Fatal("the worker did not take the finding's due line")
		}
		if !noted() {
			t.Error("after a worker pass that could not read the record, the finding's line is no longer due")
		}
		if n := mc.of("nas-01"); n != 0 {
			t.Errorf("nas-01 matched %d times after a check that read nothing, want 0", n)
		}
		fc.recordErr = nil
		e.advance(researchSettle + time.Minute)
		calls := len(fc.sent)
		pass()
		if seenAt() == before {
			t.Error("the finding's reading was never looked at again once the record could be read")
		}
		if noted() || len(fc.sent) != calls || aiReadFindings(t, e, "nas-01") != 1 {
			t.Errorf("the page read the same: still due %v, %d calls, %d findings; want the look moved on, no call, the finding kept",
				noted(), len(fc.sent)-calls, aiReadFindings(t, e, "nas-01"))
		}
		if n := mc.of("nas-01"); n != 0 {
			t.Errorf("nas-01 matched %d times after a look that changed nothing, want 0", n)
		}
	})
}

// A re-read of the CVE record that leaves a reading standing moves the readings a person rejected of the same line, record and page
// with it: the rejection that covers the same answer stored again (coveredBy) still covers it, so no finding opens, after the check, the
// hourly pass or a match of the device. A new statement (the page changed and the AI's quote with it) is not the one the person
// rejected: it opens the finding.
func TestResearch_ARecordReReadKeepsAPersonsRejection(t *testing.T) {
	t.Parallel()
	e, fc := lineWorld(t)
	ctx := t.Context()
	runCheck(t, e)
	if aiReadFindings(t, e, "nas-01") != 1 {
		t.Fatal("no finding from the reading")
	}
	sts, err := statementsOf(ctx, e.db.Reader(), []string{"CVE-2026-82002"})
	if err != nil || len(sts) != 1 {
		t.Fatalf("%d readings, %v", len(sts), err)
	}
	r := sts[0]
	if err := e.svc.RejectProposal(ctx, r.Key, "ana@example.com"); err != nil {
		t.Fatal(err)
	}
	if n := aiReadFindings(t, e, "nas-01"); n != 0 {
		t.Fatalf("%d findings after the rejection", n)
	}
	// the same answer again, from the same record and page, stored after the rejection: covered by it
	n := r
	n.Key = hashHex("the-same-answer-again")
	n.AskedAt, n.SeenAt = r.AskedAt.Add(time.Second), r.AskedAt.Add(time.Second)
	n.RejectedBy, n.RejectedAt = "", time.Time{}
	if err := e.db.Write(ctx, func(tx *sql.Tx) error {
		if err := storeStatement(ctx, tx, n); err != nil {
			return err
		}
		if n.Research != nil {
			return storeResearch(ctx, tx, n.Key, *n.Research)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	match := func() {
		t.Helper()
		e.svc.stamps.drop("nas-01")
		if _, err := e.svc.OnMatchChanged(ctx, "nas-01"); err != nil {
			t.Fatal(err)
		}
	}
	match()
	if n := aiReadFindings(t, e, "nas-01"); n != 0 {
		t.Fatalf("%d findings from a reading the rejection covers", n)
	}
	restamp := func(stamp string) {
		t.Helper()
		for i := range e.feeds.vulns {
			if e.feeds.vulns[i].CVE == "CVE-2026-82002" {
				e.feeds.vulns[i].Stamp = stamp
			}
		}
		for range 2 {
			if _, err := e.svc.Reconcile(ctx); err != nil {
				t.Fatal(err)
			}
		}
	}
	restamp("changed")
	if n := aiReadFindings(t, e, "nas-01"); n != 0 {
		t.Fatalf("%d findings after the record changed", n)
	}
	calls := len(fc.sent)
	runCheck(t, e)
	if len(fc.sent) != calls {
		t.Fatal("the AI was asked again though the quote is still on the page")
	}
	moved := func(key string) int {
		return e.count(`SELECT count(*) FROM fnd_line_statement WHERE statement_key = '` + key + `' AND record_hash = '` + recordHash("changed") + `'`)
	}
	if moved(n.Key) != 1 || moved(r.Key) != 1 {
		t.Errorf("moved to the new record: the reading %d, the rejected one %d; want both", moved(n.Key), moved(r.Key))
	}
	afterCheck := aiReadFindings(t, e, "nas-01")
	if _, err := e.svc.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	afterPass := aiReadFindings(t, e, "nas-01")
	match()
	if forced := aiReadFindings(t, e, "nas-01"); afterCheck+afterPass+forced != 0 {
		t.Errorf("findings after the re-read: %d after the check, %d after the hourly pass, %d after a match; want none (the person said no)",
			afterCheck, afterPass, forced)
	}

	// the vendor rewrites the page and the record changes: the AI reads a new statement, which opens the finding
	fc.pages["CVE-2026-82002"][0].Text = "DSM 7.2.1 is affected by CVE-2026-82002. Update to DSM 7.2.1-69057-7 or later."
	fc.verdicts["CVE-2026-82002|7.2.1-69057-5"] = ProposeVerdict{Status: StatementFixed, FixedIn: "7.2.1-69057-7", Line: "7.2.1",
		Reason: "Fixed in 7.2.1-69057-7.", Quote: "Update to DSM 7.2.1-69057-7 or later.", Source: 1}
	restamp("rewritten")
	calls = len(fc.sent)
	runCheck(t, e)
	if len(fc.sent) == calls {
		t.Fatal("the AI was not asked about the rewritten page")
	}
	if n := aiReadFindings(t, e, "nas-01"); n != 1 {
		t.Errorf("%d findings from a new statement after the person's rejection of the old one, want 1", n)
	}
}

// Three readings of one line from the same record and page: r rejected, then m and n (newer, the same verdict, other bounds, so the
// store keeps both), both covered by r. A record re-read keeps n (the newest); r and m move with it, so r still covers m and no finding
// opens on an answer the person rejected.
func TestResearch_ARecordReReadKeepsTheRejectionForEveryReadingItCovers(t *testing.T) {
	t.Parallel()
	e, _ := lineWorld(t)
	ctx := t.Context()
	runCheck(t, e)
	if aiReadFindings(t, e, "nas-01") != 1 {
		t.Fatal("no finding from the reading")
	}
	sts, err := statementsOf(ctx, e.db.Reader(), []string{"CVE-2026-82002"})
	if err != nil || len(sts) != 1 {
		t.Fatalf("%d readings, %v", len(sts), err)
	}
	r := sts[0]
	if err := e.svc.RejectProposal(ctx, r.Key, "ana@example.com"); err != nil {
		t.Fatal(err)
	}
	m := r
	m.Key = hashHex("covered-m")
	m.AskedAt = r.AskedAt.Add(time.Second)
	m.RejectedBy, m.RejectedAt = "", time.Time{}
	n := m
	n.Key = hashHex("covered-n")
	n.AskedAt = r.AskedAt.Add(2 * time.Second)
	n.Status, n.FixedIn = StatementAffected, ""
	for _, st := range []LineStatement{m, n} {
		if err := e.db.Write(ctx, func(tx *sql.Tx) error {
			if err := storeStatement(ctx, tx, st); err != nil {
				return err
			}
			if st.Research != nil {
				return storeResearch(ctx, tx, st.Key, *st.Research)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	if c := e.count(`SELECT count(*) FROM fnd_line_statement WHERE cve = 'CVE-2026-82002'`); c != 3 {
		t.Fatalf("%d readings stored, want 3", c)
	}
	match := func() {
		e.svc.stamps.drop("nas-01")
		if _, err := e.svc.OnMatchChanged(ctx, "nas-01"); err != nil {
			t.Fatal(err)
		}
	}
	match()
	if c := aiReadFindings(t, e, "nas-01"); c != 0 {
		t.Fatalf("%d findings from readings the rejection covers", c)
	}
	for i := range e.feeds.vulns {
		if e.feeds.vulns[i].CVE == "CVE-2026-82002" {
			e.feeds.vulns[i].Stamp = "changed"
		}
	}
	for range 2 {
		if _, err := e.svc.Reconcile(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if c := aiReadFindings(t, e, "nas-01"); c != 0 {
		t.Fatalf("%d findings after the record changed", c)
	}
	runCheck(t, e)
	hashOf := func(k string) string {
		var h string
		if err := e.db.Reader().QueryRowContext(ctx, `SELECT record_hash FROM fnd_line_statement WHERE statement_key = ?`, k).Scan(&h); err != nil {
			t.Fatal(err)
		}
		if h == recordHash("changed") {
			return "new"
		}
		return "old"
	}
	afterCheck := aiReadFindings(t, e, "nas-01")
	if _, err := e.svc.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	afterPass := aiReadFindings(t, e, "nas-01")
	match()
	forced := aiReadFindings(t, e, "nas-01")
	t.Logf("record of r %s, m %s, n %s; ai_read findings: after the check %d, after the hourly pass %d, after a forced match %d",
		hashOf(r.Key), hashOf(m.Key), hashOf(n.Key), afterCheck, afterPass, forced)
	if afterCheck != 0 || afterPass != 0 || forced != 0 {
		t.Errorf("a record re-read lifted the person's rejection: %d / %d / %d findings, want 0", afterCheck, afterPass, forced)
	}
	for _, k := range []string{r.Key, m.Key, n.Key} {
		if hashOf(k) != "new" {
			t.Errorf("reading %s stayed on the old record", k[:8])
		}
	}
}

// A pass that stops (a budget, the AI unavailable) before it reaches a finding's due line leaves it due: a line leaves check.due only
// once a check read it, and no match runs to note it again.
func TestResearchWorker_AStoppedPassKeepsTheDueLinesItNeverReached(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const n = 4
		e, fc, cves := manyQuill(t, n)
		fc.verdicts = map[string]ProposeVerdict{}
		for _, cve := range cves[:n-1] {
			fc.verdicts[cve+"|115.9.0"] = ProposeVerdict{Status: StatementUnsure, Reason: "The record names no fixed release.", Quote: "A flaw in Quillfeather Mail."}
		}
		last := cves[n-1]
		r := fc.records[last]
		r.Description = "A flaw in Quillfeather Mail. Quillfeather Mail 115.9.0 is affected."
		fc.records[last] = r
		fc.verdicts[last+"|115.9.0"] = ProposeVerdict{Status: StatementAffected, Reason: "The record names the version.", Quote: "Quillfeather Mail 115.9.0 is affected."}
		stop := startWorker(t, e)
		synctest.Wait()
		stop()
		if c := e.count(`SELECT count(*) FROM fnd_finding WHERE asset_id = 'pc-01' AND cve = '` + last + `' AND range_origin = 'ai_read' AND state = 'open'`); c != 1 {
			t.Fatalf("%d ai_read findings on %s, want 1", c, last)
		}
		// a month on: the finding's reading is due (noted by the match); the other records lost their quote, so their lines are asked
		e.advance(statementRecheck + 24*time.Hour)
		for i, v := range e.feeds.vulns {
			if v.CVE != last {
				e.feeds.vulns[i].Stamp = "v2"
				x := fc.records[v.CVE]
				x.Description, x.Stamp = "The mail client mishandles a header.", "v2"
				fc.records[v.CVE] = x
			}
		}
		if _, err := e.svc.Reconcile(t.Context()); err != nil {
			t.Fatal(err)
		}
		noted := func() bool {
			e.svc.check.mu.Lock()
			defer e.svc.check.mu.Unlock()
			return slices.ContainsFunc(slices.Collect(maps.Values(e.svc.check.due)), func(u checkUnit) bool { return u.cve == last })
		}
		if !noted() {
			t.Fatal("the finding's reading is not noted due")
		}
		fc.mu.Lock()
		fc.stopAuto = &CheckStop{Reason: "The daily research budget is used up."}
		fc.mu.Unlock()
		reads := func() (lastReads, asked int) {
			fc.mu.Lock()
			defer fc.mu.Unlock()
			for _, c := range fc.recorded {
				if c == last {
					lastReads++
				}
			}
			return lastReads, len(fc.research)
		}
		l0, a0 := reads()
		stop = startWorker(t, e)
		synctest.Wait()
		stop()
		l1, a1 := reads()
		run, _ := e.svc.CheckStatus(t.Context())
		stopped := ""
		if run != nil {
			if run.Stopped != nil {
				stopped = *run.Stopped
			}
		}
		t.Logf("after a pass that stopped (%q): %d research calls, %s's record read %d times; the finding's line still noted due: %v", stopped, a1-a0, last, l1-l0, noted())
		if !noted() {
			t.Error("a pass that stopped before the finding's due line dropped it: only a match of the device notes it again")
		}
	})
}

// A person's check takes at most possibleCheckMax lines, the possible CVEs first: a finding's due line past the cut stays due for the
// worker, as it was before the person asked.
func TestResearch_APersonsCheckCutKeepsTheDueLinesItLeaves(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := possibleCheckMax + 1
		e, fc, cves := manyQuill(t, n)
		last := cves[n-1]
		r := fc.records[last]
		r.Description = "A flaw in Quillfeather Mail. Quillfeather Mail 115.9.0 is affected."
		fc.records[last] = r
		fc.verdicts = map[string]ProposeVerdict{last + "|115.9.0": {Status: StatementAffected, Reason: "The record names the version.",
			Quote: "Quillfeather Mail 115.9.0 is affected."}}
		stop := startWorker(t, e)
		synctest.Wait()
		stop()
		if c := e.count(`SELECT count(*) FROM fnd_finding WHERE asset_id = 'pc-01' AND cve = '` + last + `' AND range_origin = 'ai_read' AND state = 'open'`); c != 1 {
			t.Fatalf("%d ai_read findings on %s, want 1", c, last)
		}
		// a month on: the finding's reading is due (noted by the match), and every other record changed, so their lines are possible again
		e.advance(statementRecheck + 24*time.Hour)
		for i, v := range e.feeds.vulns {
			if v.CVE != last {
				e.feeds.vulns[i].Stamp = "v2"
			}
		}
		if _, err := e.svc.Reconcile(t.Context()); err != nil {
			t.Fatal(err)
		}
		noted := func() bool {
			e.svc.check.mu.Lock()
			defer e.svc.check.mu.Unlock()
			return slices.ContainsFunc(slices.Collect(maps.Values(e.svc.check.due)), func(u checkUnit) bool { return u.cve == last })
		}
		if !noted() {
			t.Fatal("the finding's reading is not noted due")
		}
		run, err := e.svc.StartPossibleCheck(t.Context(), "", "ana@example.com")
		if err != nil {
			t.Fatal(err)
		}
		if run.Total != possibleCheckMax {
			t.Fatalf("the person's check took %d lines, want the cut at %d", run.Total, possibleCheckMax)
		}
		e.svc.check.mu.Lock()
		pushed := slices.ContainsFunc(e.svc.check.rq.pushed, func(p pushedUnit) bool { return p.unit.cve == last })
		e.svc.check.mu.Unlock()
		if pushed {
			t.Fatal("the finding's line was not past the cut")
		}
		if !noted() {
			t.Error("a person's check cut at possibleCheckMax dropped the finding's due line it left")
		}
	})
}

// A record re-read keeps the cover of a person's rejection for every version a device has on the line, not only those of the check
// that re-read it: x, covered by the rejection only for nas-02's older build, moves with the rejection when a person's check of nas-01
// alone re-reads the record, so neither device's finding opens on an answer the person rejected.
func TestResearch_ARecordReReadKeepsTheCoverForVersionsOutsideTheCheck(t *testing.T) {
	t.Parallel()
	e, _ := lineWorld(t)
	ctx := t.Context()
	runCheck(t, e)
	if aiReadFindings(t, e, "nas-01") != 1 {
		t.Fatal("no finding from the reading")
	}
	// a second NAS on an older build of the same line
	nas2 := e.inv.match["nas-01"]
	nas2.ID, nas2.Name = "nas-02", "nas-02"
	nas2.Software = slices.Clone(nas2.Software)
	nas2.Software[0].ID, nas2.Software[0].Version = "s-nas2", "7.2.1-69057-3"
	e.inv.match["nas-02"] = nas2
	v := e.inv.assets["nas-01"]
	v.ID, v.Name, v.Hostname, v.IP = "nas-02", "nas-02", ptr("nas-02"), "192.0.2.99"
	e.inv.assets["nas-02"] = v
	if _, err := e.svc.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	if aiReadFindings(t, e, "nas-02") != 1 {
		t.Fatal("no finding on nas-02 from the reading")
	}
	sts, err := statementsOf(ctx, e.db.Reader(), []string{"CVE-2026-82002"})
	if err != nil || len(sts) != 1 {
		t.Fatalf("%d readings, %v", len(sts), err)
	}
	r := sts[0]
	if err := e.svc.RejectProposal(ctx, r.Key, "ana@example.com"); err != nil {
		t.Fatal(err)
	}
	// x: affected up to -4 (says affected for -3, nothing for -5); n: the line affected (both versions); both from r's record and page
	x := r
	x.Key = hashHex("covered-x")
	x.AskedAt = r.AskedAt.Add(time.Second)
	x.RejectedBy, x.RejectedAt = "", time.Time{}
	x.Status, x.FixedIn, x.Last = StatementAffected, "", "7.2.1-69057-4"
	x.Quote = "DSM 7.2.1 up to 7.2.1-69057-4 is affected."
	n := r
	n.Key = hashHex("covered-n3")
	n.AskedAt = r.AskedAt.Add(2 * time.Second)
	n.RejectedBy, n.RejectedAt = "", time.Time{}
	n.Status, n.FixedIn = StatementAffected, ""
	for _, st := range []LineStatement{x, n} {
		if err := e.db.Write(ctx, func(tx *sql.Tx) error {
			if err := storeStatement(ctx, tx, st); err != nil {
				return err
			}
			if st.Research != nil {
				return storeResearch(ctx, tx, st.Key, *st.Research)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	if c := e.count(`SELECT count(*) FROM fnd_line_statement WHERE cve = 'CVE-2026-82002'`); c != 3 {
		t.Fatalf("%d readings stored, want 3", c)
	}
	matchAll := func() {
		for _, d := range []string{"nas-01", "nas-02"} {
			e.svc.stamps.drop(d)
			if _, err := e.svc.OnMatchChanged(ctx, d); err != nil {
				t.Fatal(err)
			}
		}
	}
	matchAll()
	if a, b := aiReadFindings(t, e, "nas-01"), aiReadFindings(t, e, "nas-02"); a+b != 0 {
		t.Fatalf("%d/%d findings from readings the rejection covers", a, b)
	}
	for i := range e.feeds.vulns {
		if e.feeds.vulns[i].CVE == "CVE-2026-82002" {
			e.feeds.vulns[i].Stamp = "changed"
		}
	}
	for range 2 {
		if _, err := e.svc.Reconcile(ctx); err != nil {
			t.Fatal(err)
		}
	}
	// a person's check of nas-01 alone (as StartPossibleCheck takes it)
	items, err := e.svc.possibleItems(ctx, "nas-01")
	if err != nil {
		t.Fatal(err)
	}
	units := e.svc.unitsToCheck(ctx, items)
	e.svc.check.run = &CheckRun{Running: true}
	e.svc.runPossibleCheck(ctx, units, "ana@example.com")
	hashOf := func(k string) string {
		var h string
		if err := e.db.Reader().QueryRowContext(ctx, `SELECT record_hash FROM fnd_line_statement WHERE statement_key = ?`, k).Scan(&h); err != nil {
			t.Fatal(err)
		}
		if h == recordHash("changed") {
			return "new"
		}
		return "old"
	}
	matchAll()
	a, b := aiReadFindings(t, e, "nas-01"), aiReadFindings(t, e, "nas-02")
	t.Logf("record of r %s, x %s, n %s; after a forced match: nas-01 %d, nas-02 %d ai_read findings", hashOf(r.Key), hashOf(x.Key), hashOf(n.Key), a, b)
	if a+b != 0 {
		t.Errorf("a record re-read lifted the person's rejection for a version outside the check: nas-01 %d, nas-02 %d", a, b)
	}
	if hashOf(x.Key) != "new" {
		t.Error("the reading the rejection covers for nas-02's version stayed on the old record")
	}
}

// A finding's due line whose pages could not be read (unread) waits a day before the worker takes it again, like a possible CVE's
// line: no page is fetched every settle time, and the line stays due all the while.
func TestResearchWorker_AnUnreadDueLineWaitsADay(t *testing.T) {
	t.Parallel()
	e, _ := lineWorld(t)
	runCheck(t, e)
	if aiReadFindings(t, e, "nas-01") != 1 {
		t.Fatal("no finding from the reading")
	}
	e.advance(statementRecheck + 24*time.Hour)
	if !possibleItemDue(t, e) {
		t.Fatal("a reading older than statementRecheck is not noted due")
	}
	const cve = "CVE-2026-82002"
	e.svc.check.mu.Lock()
	var key string
	for k, u := range e.svc.check.due {
		if u.cve == cve {
			key = k
		}
	}
	e.svc.check.mu.Unlock()
	if key == "" || !slices.ContainsFunc(e.svc.dueUnits(t.Context()), func(u checkUnit) bool { return u.key == key }) {
		t.Fatal("the worker does not take the finding's due line")
	}
	e.svc.markUnread([]string{key}, true, e.svc.now()) // its pages could not be read
	taken := func() bool {
		return slices.ContainsFunc(e.svc.dueUnits(t.Context()), func(u checkUnit) bool { return u.key == key })
	}
	noted := func() bool {
		e.svc.check.mu.Lock()
		defer e.svc.check.mu.Unlock()
		_, ok := e.svc.check.due[key]
		return ok
	}
	e.advance(researchSettle + time.Minute)
	if taken() || !noted() {
		t.Errorf("after the settle time: taken %v, still due %v; want it left for a day, still due", taken(), noted())
	}
	e.advance(24 * time.Hour)
	if !taken() || !noted() {
		t.Errorf("a day on: taken %v, still due %v; want it taken, still due", taken(), noted())
	}
}
