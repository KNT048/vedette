package honeypot_test

import (
	"testing"

	"github.com/knt048/vedette/core/health"
)

func (e *env) traps() map[string]string {
	e.t.Helper()
	reg := health.NewRegistry()
	for _, c := range e.svc.HealthChecks() {
		if err := reg.Add(c); err != nil {
			e.t.Fatal(err)
		}
	}
	problems, known, err := reg.Checks()[0].Run(e.ctx())
	if err != nil || !known {
		e.t.Fatal(known, err)
	}
	out := map[string]string{}
	for _, p := range problems {
		if !p.Unknown {
			out[p.ObjectID] = string(p.Code)
		}
	}
	return out
}

func TestTrapsThatListenAreNoProblemAndAStoppedHostIsOne(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	if got := e.traps(); len(got) != 0 {
		t.Fatalf("no trap set up: %v", got)
	}
	e.setup()
	if err := e.svc.Apply(e.ctx()); err != nil {
		t.Fatal(err)
	}
	if got := e.traps(); len(got) != 0 {
		t.Fatalf("listening: %v", got)
	}
	e.host.mu.Lock()
	e.host.status.Available = false
	e.host.status.Reason = "the host program does not answer"
	e.host.mu.Unlock()
	if err := e.svc.Apply(e.ctx()); err != nil {
		t.Log(err)
	}
	if got := e.traps(); len(got) != 1 || got[""] != "honeypot.down" {
		t.Fatalf("%v, want one problem for all the traps", got)
	}
	if err := e.enable(e.main, false); err != nil {
		t.Fatal(err)
	}
	if got := e.traps(); len(got) != 0 {
		t.Fatalf("turned off: %v", got)
	}
	ended := e.svc.HealthChecks()[0].Ended
	if r, err := ended(e.ctx(), "honeypot.down", e.main); err != nil || r != health.EndTurnedOff {
		t.Fatal(r, err)
	}
	if r, err := ended(e.ctx(), "honeypot.down", "gone"); err != nil || r != health.EndRemoved {
		t.Fatal(r, err)
	}
}

// Before the host has answered to this process nothing says that the traps as a whole listen.
func TestTrapsAreNotJudgedBeforeTheHostAnswered(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.setup()
	problems, known, err := e.svc.HealthChecks()[0].Run(e.ctx())
	if err != nil || !known {
		t.Fatal(known, err)
	}
	for _, p := range problems {
		if p.Code == "honeypot.down" && p.ObjectID == "" && p.Unknown {
			return
		}
	}
	t.Fatalf("all the traps together are not left unknown: %+v", problems)
}
