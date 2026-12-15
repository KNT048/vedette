package scan

import "testing"

// Reach reads the policy of the one device (never the device list) and names why the scan does not reach it: outside the automatic
// scope (a pick with consent still reaches it) apart from never scan, which nothing crosses.
func TestReach_PerDevice(t *testing.T) {
	t.Parallel()
	r := newRunEnv(t)
	r.inv.setPolicy(func(id string, explicit bool) Decision {
		if id == "a-far" {
			return Decision{Reason: reasonOutOfScope, Scope: "outside_networks", Consentable: true}
		}
		return samplePolicy(id, explicit)
	})
	for id, want := range map[string]Reach{
		"a-far":   ReachOutside,
		"a-never": ReachNever,
		"a-web01": ReachUnknown, // allowed: the page says nothing about the scan
	} {
		got, err := r.svc.Reach(r.ctx(), id)
		if err != nil || got != want {
			t.Errorf("%s: reach %q (err %v), want %q", id, got, err, want)
		}
	}
	r.inv.mu.Lock()
	single, batches := r.inv.single, r.inv.batches
	r.inv.mu.Unlock()
	if single != 3 || batches != 0 {
		t.Errorf("policy reads: single %d, batches %d; want 3 single reads and no list", single, batches)
	}
}
