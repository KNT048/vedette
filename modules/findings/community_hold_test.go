package findings

import (
	"testing"
	"time"

	"github.com/knt048/vedette/core/communityfeed"
)

// A reading of the box's own research waits shareHold before it may leave the box, so a person has time to see it and say no: the share
// run goes once a day, and a reading made this morning must not go out tonight. Its product claims wait with it, a "no" said while it
// waits keeps it off the feed for good, and the share position never passes a reading that is still waiting.

// shareRun is SharedReadings as the share run calls it once the hold has passed for every reading the test stored (they are seconds
// from the box's clock): the clock moves past the hold for the call and is put back, as the call only reads.
func shareRun(t *testing.T, e *env, since communityfeed.Mark, limit int) ([]communityfeed.Claim, []communityfeed.Mark, communityfeed.Mark, error) {
	t.Helper()
	was := *e.clock
	*e.clock = was.Add(shareHold + time.Hour)
	defer func() { *e.clock = was }()
	return e.svc.SharedReadings(t.Context(), since, limit)
}

// sharedNow is the statement key of each reading SharedReadings gives claims of at the box's clock as it is, and the mark of the last
// reading it looked at.
func sharedNow(t *testing.T, e *env, since communityfeed.Mark, limit int) ([]string, communityfeed.Mark) {
	t.Helper()
	claims, marks, last, err := e.svc.SharedReadings(t.Context(), since, limit)
	if err != nil {
		t.Fatal(err)
	}
	if len(claims) != len(marks) {
		t.Fatalf("%d claims, %d marks", len(claims), len(marks))
	}
	return readingKeys(marks), last
}

// quillReadingAt stores a reading of the same line, record and page as st that states the fix fixed, made at asked.
func quillReadingAt(t *testing.T, e *env, st LineStatement, fixed string, asked time.Time) LineStatement {
	t.Helper()
	st.Key = hashHex("quill-fixed-in-" + fixed)
	st.AskedAt = asked
	st.FixedIn, st.Quote = fixed, "Quillfeather Mail 115 is fixed in Quillfeather Mail "+fixed+"."
	storeQuillReading(t, e, st)
	return st
}

// A reading the research made an hour before the share run stays on the box; it goes once it is shareHold old, not a moment before,
// and the share position does not move while it waits.
func TestCommunity_AResearchReadingIsSharedOnlyOnceTheHoldHasPassed(t *testing.T) {
	t.Parallel()
	e, _ := quillShared(t)
	sts := quillReadings(t, e)
	if len(sts) != 1 {
		t.Fatalf("%d readings, want the research's one", len(sts))
	}
	made := sts[0]
	for _, tc := range []struct {
		age  time.Duration
		want int
	}{{time.Hour, 0}, {shareHold - time.Millisecond, 0}, {shareHold, 1}} {
		*e.clock = made.AskedAt.Add(tc.age)
		keys, last := sharedNow(t, e, communityfeed.Mark{}, 500)
		if len(keys) != tc.want {
			t.Errorf("%v after the research: shared %v, want %d reading(s)", tc.age, short(keys), tc.want)
		}
		if tc.want == 0 && !last.At.IsZero() {
			t.Errorf("%v after the research: the share position moved to %v past a reading still waiting", tc.age, last)
		}
	}
}

// A person who says no while the reading waits keeps it off the feed: once the hold has passed it is looked at and never sent.
func TestCommunity_ANoSaidWhileAReadingWaitsKeepsItOffTheFeed(t *testing.T) {
	t.Parallel()
	e, _ := quillShared(t)
	made := quillReadings(t, e)[0]
	e.advance(time.Hour)
	if keys, _ := sharedNow(t, e, communityfeed.Mark{}, 500); len(keys) != 0 {
		t.Fatalf("shared %v an hour after the research", short(keys))
	}
	e.advance(24 * time.Hour)
	if err := e.svc.RejectProposal(t.Context(), made.Key, "ana@example.com"); err != nil {
		t.Fatal(err)
	}
	*e.clock = made.AskedAt.Add(shareHold + 24*time.Hour)
	keys, last := sharedNow(t, e, communityfeed.Mark{}, 500)
	if len(keys) != 0 {
		t.Errorf("shared %v: the person rejected %s while it waited", short(keys), short1(made.Key))
	}
	if want := (communityfeed.Mark{At: made.AskedAt, Key: made.Key}); last.Compare(want) != 0 {
		t.Errorf("share position %v, want the rejected reading looked at once (%v)", last, want)
	}
}

// The product claims of a research wait with its reading: a "not affected" reading gives no range of its own, only the trains its sources
// state, and none of them leaves before the hold has passed.
func TestCommunity_ProductClaimsWaitWithTheirReading(t *testing.T) {
	t.Parallel()
	const version = "115.9.0"
	e, fc := quillWorld(t, version)
	rec := fc.records[cveQuill]
	rec.Stamp, rec.Modified = "stamp-1", quillModified
	fc.records[cveQuill] = rec
	ans := quillResearch(StatementNotAffected, QuoteTool, quillSharedQuote, quillSharedText+" "+quillTrainsQuote)
	ans.Verdict.Introduced, ans.Verdict.FixedIn = "", ""
	claim := answerClaim(communityfeed.StatusAffected, "128.4", "", quillTrainsQuote)
	claim.URL = quillSA
	ans.Claims = []AnswerClaim{claim}
	fc.answers = map[string]ResearchAnswer{cveQuill + "|" + version: ans}
	runCheck(t, e)
	sts := quillReadings(t, e)
	if len(sts) != 1 || sts[0].Research == nil || len(sts[0].Research.Detail.Claims) != 1 {
		t.Fatalf("%d readings: want one whose research kept the 128 train's claim", len(sts))
	}
	made := sts[0]
	for _, tc := range []struct {
		age  time.Duration
		want int
	}{{time.Hour, 0}, {shareHold - time.Millisecond, 0}, {shareHold, 1}} {
		*e.clock = made.AskedAt.Add(tc.age)
		claims, _, _, err := e.svc.SharedReadings(t.Context(), communityfeed.Mark{}, 500)
		if err != nil {
			t.Fatal(err)
		}
		if len(claims) != tc.want || tc.want == 1 && claims[0].Fixed != "128.4" {
			t.Errorf("%v after the research: shared %d claims %+v, want %d (the 128 train's)", tc.age, len(claims), claims, tc.want)
		}
	}
}

// The daily share run, one reading a call (limit 1) as long as the position moves, over readings of mixed ages: each reading goes once,
// on the first run it is shareHold old, and the position never passes a reading still waiting, so none is skipped.
func TestCommunity_TheSharePositionNeverPassesAWaitingReading(t *testing.T) {
	t.Parallel()
	e, _ := quillShared(t)
	a := quillReadings(t, e)[0] // made at t0
	b := quillReadingAt(t, e, a, "115.5", a.AskedAt.Add(50*time.Hour))
	c := quillReadingAt(t, e, a, "115.7", a.AskedAt.Add(60*time.Hour))
	want := map[string]int{a.Key: 3, b.Key: 6, c.Key: 6} // the day of the first run each is at least shareHold old (the run at t0 + day + 1 h)
	got := map[string]int{}
	var at communityfeed.Mark
	for day := range 8 {
		now := a.AskedAt.Add(time.Duration(day)*24*time.Hour + time.Hour)
		*e.clock = now
		for range 10 {
			keys, last := sharedNow(t, e, at, 1)
			if last.Compare(at) < 0 {
				t.Fatalf("day %d: the position moved back from %v to %v", day, at, last)
			}
			if last.At.After(now.Add(-shareHold)) {
				t.Fatalf("day %d: the position %v passed the readings younger than %v", day, last, shareHold)
			}
			for _, k := range keys {
				if d, ok := got[k]; ok {
					t.Errorf("%s shared again on day %d (first on day %d)", short1(k), day, d)
					continue
				}
				got[k] = day
			}
			if last.Compare(at) == 0 {
				break
			}
			at = last
		}
	}
	for k, d := range want {
		if g, ok := got[k]; !ok || g != d {
			t.Errorf("%s shared on day %d (sent: %v), want day %d", short1(k), g, ok, d)
		}
	}
	if len(got) != len(want) {
		t.Errorf("shared %d readings, want %d", len(got), len(want))
	}
}

// The research looks at the line again every day (its CVE record changes daily, as an exploited CVE's often does in its first days, and
// the reading's quote still stands on its page): the reading is kept, not asked again, so its asked time stays the time the box made it
// and it goes out once, on the run 72 hours after that, not pushed back by each look. A line whose reading stands is asked again with
// the same record and page only after statementRecheck (then the same answer is stored again under its key with a new asked time),
// which must stay longer than the hold, or a reading asked again within every hold would never leave.
func TestCommunity_AReadingLookedAtAgainDailyKeepsItsAskedTimeAndGoesAfterTheHold(t *testing.T) {
	t.Parallel()
	if statementRecheck <= shareHold {
		t.Fatalf("statementRecheck %v is not longer than shareHold %v: a reading asked again within every hold would never be shared",
			statementRecheck, shareHold)
	}
	e, fc := quillShared(t)
	made := quillReadings(t, e)[0]
	fc.pages["elsewhere"] = []FetchedPage{{URL: quillSA, Status: "ok", Text: quillSharedText}} // the quote still stands
	got := map[string]int{}
	var at communityfeed.Mark
	for day := 1; day <= 5; day++ {
		*e.clock = made.AskedAt.Add(time.Duration(day) * 24 * time.Hour)
		stamp := "stamp-day-" + string(rune('0'+day))
		e.feeds.vulns[0].Stamp = stamp
		rec := fc.records[cveQuill]
		rec.Stamp, rec.Modified = stamp, quillModified.Add(time.Duration(day)*time.Hour)
		fc.records[cveQuill] = rec
		if _, err := e.svc.Reconcile(t.Context()); err != nil {
			t.Fatal(err)
		}
		runCheck(t, e)
		sts := quillReadings(t, e)
		if len(sts) != 1 || sts[0].Key != made.Key || sts[0].RecordHash != recordHash(stamp) {
			t.Fatalf("day %d: %d readings: want the one reading kept and moved to the day's record", day, len(sts))
		}
		if !sts[0].AskedAt.Equal(made.AskedAt) {
			t.Fatalf("day %d: the look moved the reading's asked time from %v to %v", day, made.AskedAt, sts[0].AskedAt)
		}
		for range 10 { // the day's share run
			keys, last := sharedNow(t, e, at, 1)
			for _, k := range keys {
				if d, ok := got[k]; ok {
					t.Errorf("%s shared again on day %d (first on day %d)", short1(k), day, d)
					continue
				}
				got[k] = day
			}
			if last.Compare(at) == 0 {
				break
			}
			at = last
		}
	}
	if len(fc.research) != 1 {
		t.Errorf("%d researches: the daily looks asked the AI again", len(fc.research))
	}
	if d, ok := got[made.Key]; !ok || d != 3 || len(got) != 1 {
		t.Errorf("shared %v (day %d), want the reading once on day 3, the first run it is %v old", got, d, shareHold)
	}
}
