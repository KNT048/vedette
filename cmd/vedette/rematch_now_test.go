package main

import (
	"testing"

	"github.com/knt048/vedette/modules/findings"
)

// An administrator's "Rematch now" wakes the findings match job, and that run has the inventory identify every device's software
// again as that administrator before it matches: the two modules are connected here, findings never imports inventory.
func TestWiringRematchNowIdentifiesEveryDeviceFirst(t *testing.T) {
	var woke []string
	s := newStackWith(t, func(d *deps) { d.Wake = func(module, job string) { woke = append(woke, module+"/"+job) } })
	if c, b := s.do("POST", "/findings/rematch", "admin", ""); c != 200 {
		t.Fatalf("rematch: %d %v", c, b)
	}
	if len(woke) != 1 || woke[0] != "findings/reconcile" {
		t.Fatalf("woke %v, want the findings match job", woke)
	}
	if n := s.count(`SELECT count(*) FROM core_audit WHERE action = 'inventory.software_identified_again'`); n != 0 {
		t.Fatalf("identified before the pass ran: %d audit rows", n)
	}
	for _, j := range findings.Jobs(s.d.Findings) {
		if j.Name == "reconcile" {
			if err := j.Run(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
	}
	if n := s.count(`SELECT count(*) FROM core_audit WHERE action = 'inventory.software_identified_again' AND user = 'admin@acme.example'`); n != 1 {
		t.Errorf("%d audit rows of the identification by the administrator, want 1", n)
	}
	if s.d.Findings.MatchRunning() {
		t.Error("the pass still reads as running after the job")
	}
}
