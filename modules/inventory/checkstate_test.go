package inventory_test

import (
	"net/netip"
	"testing"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/modules/inventory"
)

// A device found by a sensor is matched at once, not by the next hourly pass: its discovered event asks for a match.
func TestCheckState_NewDeviceAsksForAMatchAtOnce(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.record(obs(netip.MustParseAddr("192.168.10.91"), "", observe.Hostname, "camera", observe.Passive, 0.7))
	ev := e.ev.named(inventory.EventAssetDiscovered)
	if len(ev) != 1 || !ev[0].Data.(inventory.AssetEvent).Match {
		t.Fatalf("discovered events = %+v: want one that asks for a match", ev)
	}
}
