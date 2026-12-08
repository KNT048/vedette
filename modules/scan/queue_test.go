package scan

import (
	"slices"
	"testing"

	"github.com/knt048/vedette/modules/scan/nucleiargv"
)

// INV-3: a second Scan now while a check runs is queued, never refused (409 already_running): it starts once the first ends, and
// its devices are checked then; the two never send at once.
func TestASecondScanNowQueues(t *testing.T) {
	t.Parallel()
	r := newRunEnv(t)
	started := r.eng.blockRuns()
	first := r.start("a-web01")
	<-started
	second, err := r.svc.StartRun(r.ctx(), "it@acme.example", []string{"a-nas02"})
	if err != nil {
		t.Fatalf("a second Scan now was refused: %v", err)
	}
	if second.ID == first.ID || len(r.eng.sent()) != 1 {
		t.Fatalf("second %+v, %d jobs sent", second, len(r.eng.sent()))
	}
	r.eng.mu.Lock()
	r.eng.blocked = false
	r.eng.mu.Unlock()
	if _, err := r.svc.StopRun(r.ctx(), "it@acme.example", first.ID); err != nil {
		t.Fatal(err)
	}
	r.wait()
	if v := r.run(second.ID); v.Status != "done" {
		t.Fatalf("the queued check ended %s", v.Status)
	}
	if !slices.ContainsFunc(r.eng.sent(), func(j nucleiargv.Job) bool {
		return slices.ContainsFunc(j.Targets, func(x nucleiargv.Target) bool { return x.Host == "192.168.10.21" })
	}) {
		t.Fatalf("the queued check sent nothing to its device: %+v", r.eng.sent())
	}
}
