package sensoractive_test

import (
	"fmt"
	"net/netip"
	"testing"

	sa "github.com/knt048/vedette/modules/sensor-active"
)

// Every automatic path that queues a device check (a new device, a scan turned on, the gentle scans still to come, the owed checks)
// keeps to the one scope rule: a device the policy refuses for a reason of its own (outside the networks and not included, excluded,
// never, the box) is not queued, so no check fails at its turn for a rule known when it was queued. A device included one by one
// outside the networks is queued, and one only the box's state holds back (scanning off) waits in the queue as before.
func TestEnqueueKeepsToTheScope(t *testing.T) {
	t.Parallel()
	e := newEnv(t, fakeOpts{})
	e.inv.mu.Lock()
	e.inv.assets["a-included"] = netip.MustParseAddr("10.9.9.10")
	e.inv.assets["a-never"] = netip.MustParseAddr("192.168.10.21")
	e.inv.assets["a-held"] = netip.MustParseAddr("192.168.10.22")
	e.inv.assets["a-held-far"] = netip.MustParseAddr("10.9.9.11")
	e.inv.decision["a-included"] = sa.Decision{Allowed: true, Rate: 100, Reason: "ok", Scope: "included"}
	e.inv.decision["a-never"] = sa.Decision{Reason: "regular_scan_never", Never: true, Scope: "inside_network"}
	e.inv.decision["a-held"] = sa.Decision{Reason: "scanning_off", Scope: "inside_network"}
	e.inv.decision["a-held-far"] = sa.Decision{Reason: "scanning_off", Scope: "outside_networks"}
	e.inv.mu.Unlock()
	for _, c := range []struct {
		id, reason string
		queued     bool
	}{
		{"a-web", "discovered", true},       // inside the networks
		{"a-far", "discovered", false},      // outside every network, not included: refused out_of_scope
		{"a-included", "scan_on", true},     // included one by one outside the networks
		{"a-never", "gentle_titles", false}, // set to never be scanned
		{"a-held", "discovered", true},      // scanning off: the check waits for it
		{"a-held-far", "discovered", false}, // scanning off and outside the scope: nothing waits to fail once it is on
		{"a-missing", "discovered", false},  // gone since the event
		{"a-far", "first_check", false},     // the window's own reasons hold to it too
	} {
		if err := e.svc.Enqueue(e.ctx(), c.id, c.reason); err != nil {
			t.Fatalf("%s: %v", c.id, err)
		}
		got := e.count(fmt.Sprintf(`SELECT count(*) FROM core_run WHERE kind = '%s' AND subject_id = '%s' AND status IN ('queued', 'waiting')`, sa.RunCheck, c.id)) > 0
		if got != c.queued {
			t.Errorf("%s (%s): queued = %v, want %v", c.id, c.reason, got, c.queued)
		}
	}
}
