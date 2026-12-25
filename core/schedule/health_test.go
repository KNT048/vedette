package schedule_test

import (
	"testing"
	"time"

	"github.com/knt048/vedette/core/run"
	"github.com/knt048/vedette/core/schedule"
)

// Skips for something broken are counted in a row and kept; a run that has not ended says nothing; a start or a skip a person
// chose ends the row.
func TestFaultStreak(t *testing.T) {
	t.Parallel()
	b := newBox(t, "UTC")
	must(t, b.svc.Start(t.Context()))
	b.svc.Close()
	tick := func(fail error) schedule.State {
		t.Helper()
		b.fail = fail
		b.clock.t = b.clock.t.Add(24 * time.Hour)
		if _, err := b.svc.Tick(t.Context()); err != nil {
			t.Fatal(err)
		}
		st, ok, err := schedule.ReadState(t.Context(), b.db.Reader(), "scan.vuln")
		if err != nil || !ok {
			t.Fatal(ok, err)
		}
		return st
	}
	tick(schedule.Fault("The scanner is not available."))
	st := tick(schedule.Fault("The scanner is not available."))
	if st.FaultStreak != 2 || st.SkipReason == "" || st.FaultSince.IsZero() {
		t.Fatalf("two faults: %+v", st)
	}
	if st = tick(schedule.Skip("Scanning is off.")); st.FaultStreak != 0 || st.SkipReason != "" {
		t.Fatalf("a chosen skip: %+v", st)
	}
	tick(schedule.Fault("gone"))
	if st = tick(nil); st.FaultStreak != 0 {
		t.Fatalf("a start: %+v", st)
	}
	// the run it started is still queued: the next due time is an overlap, which neither counts nor resets
	b.exec(`UPDATE core_schedule SET fault_streak = 2 WHERE owner_key = 'scan.vuln'`)
	if st = tick(nil); st.FaultStreak != 2 {
		t.Fatalf("an overlap: %+v", st)
	}
}

func TestUnfinished(t *testing.T) {
	t.Parallel()
	at := func(trigger run.Trigger, status run.Status, msg string) schedule.Ended {
		return schedule.Ended{Trigger: trigger, Status: status, Error: msg}
	}
	failed := at(run.Schedule, run.Failed, "x")
	partial := at(run.Schedule, run.Partial, "some devices")
	for name, c := range map[string]struct {
		runs            []schedule.Ended
		failed, partial int
	}{
		"stopped and a person's failure between": {[]schedule.Ended{failed, at(run.Schedule, run.Stopped, ""), at(run.Manual, run.Failed, "x"),
			at(run.Schedule, run.Partial, run.ModuleOffReason), failed}, 2, 0},
		"a person's good run ends it":  {[]schedule.Ended{failed, at(run.Manual, run.Done, ""), failed}, 1, 0},
		"partial ends a row of failed": {[]schedule.Ended{failed, partial, failed}, 1, 0},
		"two partly done":              {[]schedule.Ended{partial, partial, at(run.Schedule, run.Done, "")}, 0, 2},
	} {
		f, p := schedule.Unfinished(c.runs, nil)
		if len(f) != c.failed || len(p) != c.partial {
			t.Errorf("%s: failed %d partial %d", name, len(f), len(p))
		}
	}
}
