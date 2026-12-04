package inventory_test

import (
	"net/netip"
	"testing"
	"time"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/modules/inventory"
)

// A person's OS stands for every reading the matcher takes while it holds (INV-41): the agent's other OS leaves the device's match input
// as it was. The agent's newer version ends it (INV-52) and matches the device again, and the same OS again is no change.
func TestContract_TheAgentsOSUnderAPersonsOS(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ip := netip.MustParseAddr("192.0.2.1")
	rec := func(v string) []inventory.AssetEvent {
		t.Helper()
		e.tick(time.Minute)
		e.ev.reset()
		if err := e.svc.Record(e.ctx(), []observe.Observation{{AssetHint: observe.AssetHint{IP: ip}, Field: observe.OS, Value: v, Source: observe.Agent, Confidence: 0.9}}); err != nil {
			t.Fatal(err)
		}
		var out []inventory.AssetEvent
		for _, ev := range e.ev.named(inventory.EventAssetUpdated) {
			out = append(out, ev.Data.(inventory.AssetEvent))
		}
		return out
	}
	rec("Alpine Linux 3.15")
	dev := deviceAt(t, e, ip)
	e.tick(time.Minute)
	if err := e.svc.PatchDevice(e.ctx(), "op@example.com", dev, inventory.Patch{OS: ptr("Alpine Linux 3.20")}); err != nil {
		t.Fatal(err)
	}
	in := func() inventory.MatchDevice {
		t.Helper()
		d, ok, err := e.svc.MatchInput(e.ctx(), dev)
		if err != nil || !ok {
			t.Fatalf("match input: %v %v", err, ok)
		}
		return d
	}
	rec("Debian GNU/Linux 12")
	if d := in(); d.AgentOS != "Alpine Linux 3.20" || d.ManualOS != "Alpine Linux 3.20" {
		t.Fatalf("the person's OS must stand for the agent's reading: %+v", d)
	}
	if up := rec("Alpine Linux 3.23"); len(up) != 1 || !up[0].Match {
		t.Fatalf("the agent's newer version must match the device again: %+v", up)
	}
	if d := in(); d.AgentOS != "Alpine Linux 3.23" || d.ManualOS != "" || d.OS != "Alpine Linux 3.23" {
		t.Fatalf("the agent's newer version must end the person's OS: %+v", d)
	}
	for _, up := range rec("Alpine Linux 3.23") {
		if up.Match {
			t.Fatalf("the same OS again is no change: %+v", up)
		}
	}
}
