package exposure

import (
	"testing"
	"time"
)

// OpenVAS that is still starting, as after a restart of the box, is not known to work.
func TestOpenVASIsNotJudgedWhileItStarts(t *testing.T) {
	t.Parallel()
	e, _ := gbEnv(t)
	e.enable()
	g := e.svc.gb()
	g.mu.Lock()
	g.state, g.upErr, g.probeAt = GBStarting, "", e.svc.clock()
	g.mu.Unlock()
	problems, known, err := e.svc.openVASProblems(e.ctx())
	if err != nil || !known || len(problems) != 1 || !problems[0].Unknown {
		t.Fatalf("%+v, %v, %v", problems, known, err)
	}
}

// After a restart nobody may open the page for days: the check asks OpenVAS itself, so what was told can end.
func TestTheCheckAsksOpenVASWhenNothingElseDoes(t *testing.T) {
	t.Parallel()
	e, _ := gbEnv(t)
	e.enable()
	g := e.svc.gb()
	g.mu.Lock()
	g.state, g.probeAt = "", time.Time{}
	g.mu.Unlock()
	problems, known, err := e.svc.openVASProblems(e.ctx())
	if err != nil || !known || len(problems) != 0 {
		t.Fatalf("%+v, %v, %v", problems, known, err)
	}
}
