package findings

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// A check whose AI calls fail tells it: the check's state carries the last failed call (the box's sentence for it) and, once calls
// failed in a row and the worker rests, until when. Shown only: the items keep their state and wait for their retry.
func TestCheckStateTellsTheLastFailedCallAndThePause(t *testing.T) {
	e, fc := possibleWorld(t)
	if st := e.svc.CheckState(t.Context()); st.LastFailure != nil || st.PausedUntil != nil {
		t.Fatalf("nothing failed yet: %+v", st.CheckHealth)
	}
	fc.tick = func(context.Context, ResearchRequest) error {
		return errors.New("The AI provider returned an error for researching CVEs (Gateway model: provider server error (HTTP 524))")
	}
	run := runCheck(t, e)
	st := e.svc.CheckState(t.Context())
	if run.Failed == 0 || st.LastFailure == nil || !strings.Contains(st.LastFailure.Reason, "HTTP 524") || st.LastFailure.At == "" {
		t.Fatalf("run %+v, state %+v", run, st.CheckHealth)
	}
	if run.Stopped == nil || st.PausedUntil == nil { // every call failed: the check stops after aiFailStreak and the worker rests
		t.Fatalf("calls failed in a row: the check stops and the state names until when the worker rests: run %+v, state %+v", run, st.CheckHealth)
	}
}
