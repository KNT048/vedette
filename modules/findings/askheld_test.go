package findings

import (
	"slices"
	"testing"
	"time"
)

// A provider's refusal of the request is its own reason on the lists, never a hook's: the page says the provider refused the request.
func TestAskHeldOf_ARequestRefusalIsNotAHookRefusal(t *testing.T) {
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	for fail, want := range map[string]string{"request_refused": HeldRequestRefused, "hook_question": HeldHookRefused, "bad_format": HeldAnswerUnusable, "provider": HeldAIFailed} {
		h, ok := askHeldOf(AskState{Fail: fail, Until: now.Add(time.Hour)}, now)
		if !ok || h.Reason != want || !h.Until.Equal(now.Add(time.Hour)) {
			t.Errorf("%s waiting: %+v %v, want %s until the wait ends", fail, h, ok, want)
		}
		if h, ok := askHeldOf(AskState{Fail: fail, Final: true}, now); !ok || h.Reason != want || !h.Until.IsZero() {
			t.Errorf("%s final: %+v %v, want %s with no time", fail, h, ok, want)
		}
	}
}

// A line the ledger asks alone goes in a call of its own; the others still go five to a call.
func TestFirstBatches_ALineAskedAloneHasACallOfItsOwn(t *testing.T) {
	var due []firstDue
	for i := range 7 {
		due = append(due, firstDue{q: AskQuery{Item: string(rune('a' + i))}, alone: i == 2})
	}
	var sizes []int
	for _, b := range firstBatches(due) {
		sizes = append(sizes, len(b))
	}
	if !slices.Equal(sizes, []int{1, 5, 1}) {
		t.Errorf("calls of %v lines, want [1 5 1]: the alone line by itself, five, then the rest", sizes)
	}
}
