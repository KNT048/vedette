package findings

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"
)

// fakeLedger is the ai module's ledger as the tests need it (ai asked.go): one row per kind, item and print; an answer waits for
// AskDone; a background call of a question that is not due is refused (already asked); a hook's refusal waits a day, an unusable answer
// of a one-question call is final, any other failure waits 1 h, 6 h, then is final; a stop gives the question back.
type fakeLedger struct {
	mu   sync.Mutex
	now  func() time.Time
	rows map[string]*fakeAsk // kind|item|print
	last map[string]string   // kind|item -> the newest print
	mark map[string]string   // kind|item -> the marker
}

type fakeAsk struct {
	state  string // asking, kept, failed
	fail   string
	tries  int
	until  time.Time
	final  bool
	alone  bool   // a batch it was in failed in a way one item may cause: asked alone once more
	lost   bool   // asked once more because the caller held another input's answer (Have false): never again
	resume string // a research a stop cut after a paid answer: due once for the rest
}

func newFakeLedger(now func() time.Time) *fakeLedger {
	return &fakeLedger{now: now, rows: map[string]*fakeAsk{}, last: map[string]string{}, mark: map[string]string{}}
}

func (l *fakeLedger) state(kind string, q AskQuery) AskState {
	r, ok := l.rows[kind+"|"+q.Item+"|"+q.Print]
	_, known := l.last[kind+"|"+q.Item]
	if !ok {
		return AskState{Known: known, Due: true}
	}
	st := AskState{Known: true, Fail: r.fail, Mark: l.mark[kind+"|"+q.Item]}
	switch {
	case r.state == "asking":
		st.Asking, st.Until = true, l.now().Add(time.Hour)
	case r.state == "kept":
		st.Kept = true
		switch {
		case r.resume != "":
			st.Due, st.Resume = true, r.resume
		case !q.Have && !r.lost: // the caller holds another input's answer: asked once
			st.Due = true
		}
	case r.final:
		st.Final = true
	case l.now().Before(r.until):
		st.Until = r.until
	default:
		st.Due = true
	}
	st.Alone = r.alone && !r.final
	return st
}

func (l *fakeLedger) AskStates(_ context.Context, kind string, qs []AskQuery) (map[string]AskState, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := map[string]AskState{}
	for _, q := range qs {
		out[q.Item] = l.state(kind, q)
	}
	return out, nil
}

func (l *fakeLedger) AskHeld(_ context.Context, kind string, items []string) (map[string]AskState, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := map[string]AskState{}
	for _, it := range items {
		if p, ok := l.last[kind+"|"+it]; ok {
			out[it] = l.state(kind, AskQuery{Item: it, Print: p})
		}
	}
	return out, nil
}

func (l *fakeLedger) put(kind string, q AskQuery, r *fakeAsk) {
	l.rows[kind+"|"+q.Item+"|"+q.Print] = r
	l.last[kind+"|"+q.Item] = q.Print
}

func (l *fakeLedger) AskAdopt(_ context.Context, kind string, qs []AskQuery) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, q := range qs {
		if _, ok := l.rows[kind+"|"+q.Item+"|"+q.Print]; !ok {
			l.put(kind, q, &fakeAsk{state: "kept"})
		}
	}
	return nil
}

func (l *fakeLedger) AskDone(_ context.Context, kind string, qs []AskQuery) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, q := range qs {
		if r, ok := l.rows[kind+"|"+q.Item+"|"+q.Print]; ok && r.state == "asking" {
			r.state, r.tries, r.fail = "kept", 0, ""
		}
	}
	return nil
}

func (l *fakeLedger) AskMark(_ context.Context, kind string, items []string, mark string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, it := range items {
		l.mark[kind+"|"+it] = mark
	}
	return nil
}

// ask is the gate of one call: a background call of a question that is not due is refused (the ai module's 409 already_asked, an item
// refusal for findings); otherwise the question is claimed.
func (l *fakeLedger) ask(kind string, q *AskQuery, person bool) error {
	if q == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if !person && !l.state(kind, *q).Due {
		return &ItemRefused{Reason: "already asked"}
	}
	r := l.rows[kind+"|"+q.Item+"|"+q.Print]
	if r == nil {
		r = &fakeAsk{}
	}
	if r.state == "kept" && r.resume == "" && !q.Have {
		r.lost = true
	}
	r.state, r.final, r.until = "asking", false, time.Time{}
	l.put(kind, *q, r)
	return nil
}

// settle records a call's outcome.
func (l *fakeLedger) settle(kind string, q *AskQuery, err error) { l.settleIn(kind, q, err, 1) }

// settleIn records the outcome of a call of n questions: an unusable answer of a batch is tried once more alone a day later.
func (l *fakeLedger) settleIn(kind string, q *AskQuery, err error, n int) {
	if q == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	r := l.rows[kind+"|"+q.Item+"|"+q.Print]
	if r == nil {
		return
	}
	var stop *CheckStop
	var refused *ItemRefused
	switch {
	case err == nil:
		r.resume = ""
	case errors.As(err, &stop):
		delete(l.rows, kind+"|"+q.Item+"|"+q.Print) // the box's own state: the question is given back
	case errors.As(err, &refused) && refused.Systemic && n > 1 && r.tries == 0:
		r.state, r.fail, r.tries, r.alone, r.until = "failed", "bad_format", 1, true, l.now().Add(24*time.Hour)
	case errors.As(err, &refused) && refused.Systemic:
		r.state, r.fail, r.tries, r.final = "failed", "bad_format", r.tries+1, true
	case errors.As(err, &refused):
		r.state, r.fail, r.until = "failed", "hook_question", l.now().Add(24*time.Hour)
	default:
		r.state, r.fail, r.tries = "failed", "provider", r.tries+1
		if r.tries >= 3 {
			r.final = true
		} else {
			r.until = l.now().Add([]time.Duration{time.Hour, 6 * time.Hour}[r.tries-1])
		}
	}
}

// askStateOf is the state of the newest research question of a line of cve in the checker's ledger.
func askStateOf(fc *fakeChecker, cve string) (AskState, bool) {
	l := fc.asks
	l.mu.Lock()
	defer l.mu.Unlock()
	for k, p := range l.last {
		if item, ok := strings.CutPrefix(k, AskKindResearch+"|"); ok && strings.HasPrefix(item, cve+"\x1f") {
			return l.state(AskKindResearch, AskQuery{Item: item, Print: p}), true
		}
	}
	return AskState{}, false
}

// partial records an answer a stop cut before the layer left (the ai module keeps it with what is left to run).
func (l *fakeLedger) partial(kind string, q *AskQuery, layer string) {
	if q == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if r := l.rows[kind+"|"+q.Item+"|"+q.Print]; r != nil {
		r.resume = layer
	}
}
