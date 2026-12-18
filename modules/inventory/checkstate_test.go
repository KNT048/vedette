package inventory_test

import (
	"context"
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

// badges is a RiskSource that also gives check states in the same read (BadgeSource), and remembers what it was asked.
type badges struct {
	asked [][]string
	risks fakeRisk
	check map[string]inventory.DeviceCheck
}

func (b *badges) DeviceStatuses(context.Context) (map[string]inventory.Risk, error) {
	return b.risks, nil
}

func (b *badges) DeviceBadges(_ context.Context, ids []string) (map[string]inventory.Risk, map[string]inventory.DeviceCheck, error) {
	b.asked = append(b.asked, ids)
	return b.risks, b.check, nil
}

// The Devices list reads the badges and the check states in one call for every device; the device page asks for its own device only.
func TestCheckState_OneReadForTheListAndTheDevicePage(t *testing.T) {
	t.Parallel()
	b := &badges{risks: fakeRisk{}, check: map[string]inventory.DeviceCheck{}}
	e := newEnv(t, withRisk(b))
	a, _, _ := riskDevices(e)
	b.check[a] = inventory.DeviceCheck{State: "cannot_check"}
	page, err := e.svc.DevicesPage(e.ctx(), inventory.DeviceFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(b.asked) != 1 || b.asked[0] != nil {
		t.Fatalf("the list asked %v, want one read of every device", b.asked)
	}
	for _, d := range page.Items {
		if d.ID == a && (d.Check == nil || d.Check.State != "cannot_check") {
			t.Fatalf("row check = %+v", d.Check)
		}
	}
	b.asked = nil
	d, err := e.svc.DetailPage(e.ctx(), a)
	if err != nil || d.Check == nil || d.Check.State != "cannot_check" {
		t.Fatalf("detail %+v %v", d.Check, err)
	}
	if len(b.asked) != 1 || len(b.asked[0]) != 1 || b.asked[0][0] != a {
		t.Fatalf("the device page asked %v, want its own device once", b.asked)
	}
}
