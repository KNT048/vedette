package inventory

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/knt048/vedette/core/apierr"
)

// fakeAsks is the ai module's ledger of the texts' questions as the tests need it (ai asked.go): an answer waits for AskDone; a
// background call of a text that is not due is refused; a hook's refusal waits a day and is asked alone; an unusable answer of a
// batch waits a day and is asked alone once, of a one-text call it is final; a stop (the AI unavailable, a budget) gives it back; any
// other failure waits 1 h, 6 h, then is final.
type fakeAsks struct {
	now  func() time.Time
	rows map[string]*fakeAskRow // item|print
	last map[string]bool        // item
}

type fakeAskRow struct {
	state        string // asking, kept, failed
	fail         string
	tries        int
	until        time.Time
	final, alone bool
}

func newFakeAsks(now func() time.Time) *fakeAsks {
	return &fakeAsks{now: now, rows: map[string]*fakeAskRow{}, last: map[string]bool{}}
}

func (l *fakeAsks) state(q AskQuery) AskState {
	r, ok := l.rows[q.Item+"|"+q.Print]
	if !ok {
		return AskState{Known: l.last[q.Item], Due: true}
	}
	st := AskState{Known: true, Alone: r.alone}
	switch {
	case r.state == "kept":
		st.Due = !q.Have && r.tries == 0 // another print's reading is held: once
	case r.state == "asking" || r.final || l.now().Before(r.until):
	default:
		st.Due = true
	}
	return st
}

func (l *fakeAsks) AskStates(_ context.Context, qs []AskQuery) (map[string]AskState, error) {
	out := map[string]AskState{}
	for _, q := range qs {
		out[q.Item] = l.state(q)
	}
	return out, nil
}

func (l *fakeAsks) AskAdopt(_ context.Context, qs []AskQuery) error {
	for _, q := range qs {
		if _, ok := l.rows[q.Item+"|"+q.Print]; !ok {
			l.rows[q.Item+"|"+q.Print], l.last[q.Item] = &fakeAskRow{state: "kept"}, true
		}
	}
	return nil
}

func (l *fakeAsks) AskDone(_ context.Context, qs []AskQuery) error {
	for _, q := range qs {
		if r, ok := l.rows[q.Item+"|"+q.Print]; ok && r.state == "asking" {
			r.state, r.fail, r.alone = "kept", "", false
		}
	}
	return nil
}

// call is the gate and the outcome of one call of items.
func (l *fakeAsks) call(items []TextAsk, read func() error) error {
	for _, it := range items {
		if it.Ask != nil && !l.state(*it.Ask).Due {
			return apierr.New(http.StatusConflict, "already_asked", "asked before")
		}
	}
	for _, it := range items {
		if it.Ask != nil {
			r := l.rows[it.Ask.Item+"|"+it.Ask.Print]
			if r == nil {
				r = &fakeAskRow{}
			}
			r.state, r.until = "asking", time.Time{}
			l.rows[it.Ask.Item+"|"+it.Ask.Print], l.last[it.Ask.Item] = r, true
		}
	}
	err := read()
	var ae *apierr.Error
	for _, it := range items {
		if it.Ask == nil {
			continue
		}
		r := l.rows[it.Ask.Item+"|"+it.Ask.Print]
		switch {
		case err == nil:
		case errors.Is(err, ErrReadsUsedUp) || errors.As(err, &ae) && (ae.Code == "budget_reached" || ae.Code == "ai_unavailable"):
			delete(l.rows, it.Ask.Item+"|"+it.Ask.Print)
		case errors.As(err, &ae) && ae.Code == "blocked_by_hook" && len(items) > 1:
			r.state, r.fail, r.until, r.alone = "failed", "hook_question", l.now(), true // free: each alone, at once
		case errors.As(err, &ae) && ae.Code == "blocked_by_hook":
			r.state, r.fail, r.until, r.alone = "failed", "hook_question", l.now().Add(24*time.Hour), true
		case errors.As(err, &ae) && (ae.Code == "ai_bad_format" || ae.Code == "ai_cut_off"):
			r.state, r.fail, r.tries = "failed", "bad_format", r.tries+1
			if len(items) > 1 && r.tries == 1 {
				r.until, r.alone = l.now().Add(24*time.Hour), true
			} else {
				r.final = true
			}
		default:
			r.state, r.fail, r.tries = "failed", "provider", r.tries+1
			if r.tries >= 3 {
				r.final = true
			} else {
				r.until = l.now().Add([]time.Duration{time.Hour, 6 * time.Hour}[r.tries-1])
			}
		}
	}
	return err
}

// A reading kept before the ledger (its candidate set written the old way) is adopted at the first pass after the upgrade and tagged
// with its input: no pass after it asks the text again.
func TestAIReadingFromBeforeTheLedgerIsNotAskedAgain(t *testing.T) {
	t.Parallel()
	e, f := readerEnv(t)
	asks := f.asks
	f.asks = nil
	e.device("a1", "", "", "")
	h := e.say("a1", "sysdescr", printerText, e.now)
	e.pass()
	if len(f.calls) != 1 {
		t.Fatalf("%d calls before the upgrade, want 1", len(f.calls))
	}
	k := f.kept[h]
	k.Set = "0123456789abcdef" // the candidate set's name, as a reading before the ledger keeps it
	f.kept[h] = k
	f.asks = asks
	for range 3 {
		e.pass()
	}
	if len(f.calls) != 1 {
		t.Errorf("%d calls: a reading from before the ledger was asked again after the upgrade", len(f.calls))
	}
}
