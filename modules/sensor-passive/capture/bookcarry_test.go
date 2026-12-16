package capture

import (
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/modules/sensor-passive/internal/pktgen"
)

// A device's steady value, once passed on, is passed on again in every later window without a slot: a sender that spends the four
// new values at the start of each window (forged OS values from the switch's MAC) never starves the switch's own OS.
func TestBook_ASteadyValueIsNeverStarved(t *testing.T) {
	t.Parallel()
	b := newDeviceBook(bookLimits{PerMinute: 60, PerHour: 200})
	m := mac{0x00, 0x00, 0x0c, 1, 2, 3}
	t0 := pktgen.T0
	if b.admit(m, t0) != admitNew || !b.allowValue(m, observe.OS, "Cisco IOS XE 17.3.1", t0) {
		t.Fatal("the switch's first value")
	}
	for w := 1; w <= 5; w++ { // five more windows, the forger first in each
		start := t0.Add(time.Duration(w)*time.Hour + time.Millisecond)
		for i := range maxNewValuesPerHour {
			b.allowValue(m, observe.OS, fmt.Sprintf("Cisco IOS XR 99.%d.%d", w, i), start.Add(time.Duration(i)*time.Millisecond))
		}
		if !b.allowValue(m, observe.OS, "Cisco IOS XE 17.3.1", start.Add(30*time.Second)) {
			t.Fatalf("window %d: the switch's own OS was refused", w)
		}
		if b.allowValue(m, observe.OS, fmt.Sprintf("Cisco IOS XR 98.%d", w), start.Add(time.Minute)) {
			t.Fatalf("window %d: a fifth new value passed", w)
		}
	}
	// a value not said for a whole window is no longer carried: it needs a slot again
	b.allowValue(m, observe.Model, "C9300", t0)
	later := t0.Add(10 * time.Hour)
	for i := range maxNewValuesPerHour {
		b.allowValue(m, observe.Model, fmt.Sprintf("X%d", i), later.Add(time.Duration(i)*time.Millisecond))
	}
	if b.allowValue(m, observe.Model, "C9300", later.Add(time.Second)) {
		t.Error("a value silent for hours was carried")
	}
}

// A refused value is reported once a window (observe.Refused), never for a field the book does not count and never for an unknown
// device.
func TestBook_ARefusalIsReportedOnceAWindow(t *testing.T) {
	t.Parallel()
	b := newDeviceBook(bookLimits{PerMinute: 60, PerHour: 200})
	m := mac{0x00, 0x00, 0x0c, 1, 2, 4}
	t0 := pktgen.T0
	b.admit(m, t0)
	for i := range maxNewValuesPerHour {
		b.allowValue(m, observe.OS, fmt.Sprintf("v%d", i), t0)
	}
	if !b.refusal(m, observe.OS, t0, false) || !b.refusal(m, observe.OS, t0.Add(time.Second), false) {
		t.Fatal("asking records nothing")
	}
	if b.allowValue(m, observe.OS, "v9", t0) || !b.refusal(m, observe.OS, t0, true) || b.refusal(m, observe.OS, t0.Add(time.Minute), true) {
		t.Fatal("one report in the window")
	}
	b.refusalLost(m, observe.OS)
	if !b.refusal(m, observe.OS, t0.Add(2*time.Minute), true) {
		t.Fatal("a lost report is made again")
	}
	if !b.refusal(m, observe.OS, t0.Add(time.Hour+time.Second), true) {
		t.Error("a new window reports again")
	}
	if b.refusal(m, observe.SelfIP, t0, true) || b.refusal(mac{0x00, 0x00, 0x0c, 9, 9, 9}, observe.OS, t0, true) {
		t.Error("an address claim or an unknown device")
	}
}

// Core's budget reads a carried value as the book does: Decide passes it after the window's new values are spent.
func TestFloodBudget_ACarriedValuePasses(t *testing.T) {
	t.Parallel()
	f := NewFloodBudget()
	now := pktgen.T0
	steady := Claim{MAC: "00:00:0c:01:02:05", Field: observe.OS, Value: "Cisco IOS XE 17.3.1"}
	f.Commit([]Claim{steady}, f.Decide([]Claim{steady}, now), now)
	next := now.Add(time.Hour + time.Second)
	var forged []Claim
	for i := range maxNewValuesPerHour {
		forged = append(forged, Claim{MAC: steady.MAC, Field: observe.OS, Value: fmt.Sprintf("Cisco IOS XR 99.%d", i)})
	}
	f.Commit(forged, f.Decide(forged, next), next)
	more := Claim{MAC: steady.MAC, Field: observe.OS, Value: "Cisco IOS XR 98.0"}
	v := f.Decide([]Claim{steady, more}, next.Add(time.Minute))
	if !v[0].Pass || v[1].Pass {
		t.Fatalf("carried %+v, fifth new %+v", v[0], v[1])
	}
	if !f.RefusalDue(more, next.Add(time.Minute)) || !f.RefusalDue(more, next.Add(time.Minute+time.Second)) {
		t.Error("core's refusal: due until recorded")
	}
	f.RefusalRecorded(more, next.Add(time.Minute))
	if f.RefusalDue(more, next.Add(2*time.Minute)) {
		t.Error("core's refusal: once a window")
	}
}

// The engine sends one refusal mark for a device whose new values it drops, on the device's MAC alone.
func TestEngine_ADroppedValueSendsOneRefusalMark(t *testing.T) {
	t.Parallel()
	e, _ := newEngine(strictCfg(newDeviceBook(defaultLimits)))
	dhcp := func(at time.Duration, name string) {
		req := pktgen.DHCP(1, pktgen.PC, netip.Addr{}, netip.Addr{}, pktgen.DHCPOpts{Type: 3, Hostname: name})
		e.Handle(Packet{At: pktgen.T0.Add(at), Data: pktgen.UDPFrame(pktgen.Bcast, pktgen.PC, netip.MustParseAddr("0.0.0.0"), netip.MustParseAddr("255.255.255.255"), 68, 67, req)})
	}
	dhcp(0, "pc")
	dhcp(3*time.Second, "pc")
	for i := range 20 {
		dhcp(4*time.Second+time.Duration(i)*time.Millisecond, fmt.Sprintf("n%05d", i))
	}
	marks := 0
	for _, o := range first(e.Drain(pktgen.T0.Add(time.Minute), true)) {
		if o.Field == observe.Refused {
			marks++
			if o.Value != string(observe.Hostname) || o.AssetHint.IP.IsValid() || o.AssetHint.MAC == "" {
				t.Errorf("mark %+v", o)
			}
		}
	}
	if marks != 1 {
		t.Errorf("%d refusal marks, want 1", marks)
	}
}

// A refusal mark the sensor's full queue drops is made again at the next refusal of the window: it is reported once it can be.
func TestEngine_ARefusalMarkTheQueueDropsIsMadeAgain(t *testing.T) {
	t.Parallel()
	e, _ := newEngine(strictCfg(newDeviceBook(defaultLimits)))
	dhcp := func(at time.Duration, name string) {
		req := pktgen.DHCP(1, pktgen.PC, netip.Addr{}, netip.Addr{}, pktgen.DHCPOpts{Type: 3, Hostname: name})
		e.Handle(Packet{At: pktgen.T0.Add(at), Data: pktgen.UDPFrame(pktgen.Bcast, pktgen.PC, netip.MustParseAddr("0.0.0.0"), netip.MustParseAddr("255.255.255.255"), 68, 67, req)})
	}
	dhcp(0, "pc")
	dhcp(3*time.Second, "pc")
	for i := range 6 {
		dhcp(4*time.Second+time.Duration(i)*time.Millisecond, fmt.Sprintf("n%05d", i))
	}
	e.mu.Lock()
	e.discardOldest(len(e.obs)) // the queue was full: everything, the mark too, is dropped
	e.mu.Unlock()
	dhcp(5*time.Second, "n99999")
	marks := 0
	for _, o := range first(e.Drain(pktgen.T0.Add(time.Minute), true)) {
		if o.Field == observe.Refused {
			marks++
		}
	}
	if marks != 1 {
		t.Errorf("%d refusal marks after the dropped one, want 1", marks)
	}
}
