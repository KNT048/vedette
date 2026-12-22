package inventory_test

import (
	"testing"
	"time"
)

// A machine with two network cards, joined into one device: its agent reports the cards that are up, never the other one. The
// agent is still bound to the device, whichever of the two cards it reports and whichever the device took as its main card.
func TestContract_AnAgentIsBoundToADeviceWithAnotherCard(t *testing.T) {
	for _, tc := range []struct{ name, main, mainIP, other, otherIP, reportsFrom string }{
		{"reports the main card", burnt1, "10.0.18.20", burnt2, "10.0.18.30", "10.0.18.20"},
		{"reports the other card", burnt2, "10.0.18.30", burnt1, "10.0.18.20", "10.0.18.20"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			e.record(dhcp(tc.main, tc.mainIP, "")...)
			e.record(dhcp(tc.other, tc.otherIP, "")...)
			id := e.idOf(tc.mainIP)
			if err := e.svc.Merge(e.ctx(), admin, id, e.idOf(tc.otherIP)); err != nil {
				t.Fatal(err)
			}
			e.tick(time.Minute)
			e.record(osq(tc.reportsFrom)...) // the agent reports burnt1 only
			if d := e.only(); d.ID != id || e.count(`SELECT count(*) FROM inv_asset WHERE id = ? AND agent_key = 'osquery:node-a'`, id) != 1 {
				t.Errorf("device %s (want %s): the agent is not bound to it", d.ID, id)
			}
		})
	}
}

// DHCP gave a device's address to another machine that no sensor has seen yet. That machine's agent reports again and again, and
// its own claim becomes the row's main card: the row is still the first machine's, so the agent is never bound to it and never
// moves it to where the second machine goes next.
func TestContract_AnAgentsOwnClaimNeverBindsItToAnotherMachinesRow(t *testing.T) {
	const third = "3c:22:fb:00:00:03"
	for _, joined := range []bool{false, true} {
		e := newEnv(t)
		e.record(dhcp(burnt2, "10.0.18.20", "")...)
		id := e.idOf("10.0.18.20")
		if joined {
			e.record(dhcp(third, "10.0.18.30", "")...)
			if err := e.svc.Merge(e.ctx(), admin, id, e.idOf("10.0.18.30")); err != nil {
				t.Fatal(err)
			}
		}
		for _, ip := range []string{"10.0.18.20", "10.0.18.20", "10.0.18.60"} {
			e.tick(time.Minute)
			e.record(osq(ip)...) // the other machine: card burnt1
		}
		if e.count(`SELECT count(*) FROM inv_asset WHERE id = ? AND agent_key IS NULL AND ip IS NOT '10.0.18.60'`, id) != 1 {
			t.Errorf("joined=%v: the other machine's agent took the device's row", joined)
		}
	}
}
