package exposure

import "testing"

// OpenVAS that is still starting, as after a restart of the box, is not known to work.
func TestOpenVASIsNotJudgedWhileItStarts(t *testing.T) {
	t.Parallel()
	e, _ := gbEnv(t)
	e.enable()
	g := e.svc.gb()
	g.mu.Lock()
	g.state, g.upErr = GBStarting, ""
	g.mu.Unlock()
	problems, known, err := e.svc.openVASProblems(e.ctx())
	if err != nil || !known || len(problems) != 1 || !problems[0].Unknown {
		t.Fatalf("%+v, %v, %v", problems, known, err)
	}
}
