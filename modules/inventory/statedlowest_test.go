package inventory_test

import (
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/knt048/vedette/core/observe"
)

const (
	routerboardMAC = "48:a9:8a:12:34:56" // Routerboard.com (MikroTik)
	ciscoMAC       = "00:00:0c:12:34:56" // Cisco Systems, Inc
)

// cardAt records a sighting of the card mac at ip (a scan's binding: it confirms the address with that card, ip_mac) and returns the
// device.
func cardAt(e *env, ip netip.Addr, mac string, at time.Time) string {
	e.t.Helper()
	e.record(observe.Observation{AssetHint: observe.AssetHint{IP: ip, MAC: mac}, Field: observe.MAC, Value: mac, Source: observe.Nmap, Confidence: 0.9, SeenAt: at})
	return e.idOf(ip.String())
}

// announceAt records the OS the device with chassis mac announces in a frame of its own (LLDP, CDP, MNDP) at at.
func announceAt(e *env, mac, os string, at time.Time) {
	e.t.Helper()
	e.record(observe.Observation{AssetHint: observe.AssetHint{MAC: mac}, Field: observe.OS, Value: os, Source: observe.Passive, Confidence: 0.5, SeenAt: at})
}

// announced is what matching reads of the device's announcement: StatedOS, when, and the version and source of its OS line
// (display), "" when there is none.
func announced(t *testing.T, e *env, id, display string) (os, at, line, source string) {
	t.Helper()
	d, ok, err := e.svc.MatchInput(e.ctx(), id)
	if err != nil || !ok {
		t.Fatalf("MatchInput: %v %v", ok, err)
	}
	for _, s := range d.Software {
		if s.Display == display {
			line, source = s.Version, s.Source
		}
	}
	return d.StatedOS, d.StatedOSAt, line, source
}

// A frame forged with a newer version (the device's own chassis MAC, "JUNOS 21.4R3-S5") closes nothing: while the switch still
// announces 15.1R7.9, the lowest version announced within a day of the newest counts, for findings' StatedOS and the OS line alike.
func TestAnnouncedOS_AForgedNewerVersionClosesNothing(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	t0 := e.now.Add(-2 * time.Hour)
	id := cardAt(e, netip.MustParseAddr("192.168.40.47"), juniperMAC, t0)
	announceAt(e, juniperMAC, "JUNOS 15.1R7.9", t0)
	announceAt(e, juniperMAC, "JUNOS 21.4R3-S5", t0.Add(time.Minute))
	announceAt(e, juniperMAC, "JUNOS 15.1R7.9", t0.Add(2*time.Minute))
	announceAt(e, juniperMAC, "JUNOS 22.4R3", t0.Add(3*time.Minute))
	os, at, line, src := announced(t, e, id, "Juniper Junos OS")
	if os != "JUNOS 15.1R7.9" || at != "2026-11-09T08:02:00.000Z" || line != "15.1R7.9" || src != "passive" {
		t.Fatalf("StatedOS %q at %q, line %q (%s); want the real 15.1R7.9 at its last announcement", os, at, line, src)
	}
}

// A real upgrade counts once the older version has not been announced for a day (findings stay open up to that day); the window
// follows the device's own announcements, so a device that falls silent keeps the OS it last announced.
func TestAnnouncedOS_ARealUpgradeCountsAfterADay(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := cardAt(e, netip.MustParseAddr("192.168.40.48"), juniperMAC, e.now)
	announceAt(e, juniperMAC, "JUNOS 15.1R7.9", e.now)
	for _, step := range []struct {
		after time.Duration
		want  string
	}{
		{time.Hour, "15.1R7.9"},            // upgraded: 21.4R3-S5 from now on
		{23 * time.Hour, "15.1R7.9"},       // 24 h after the last 15.1R7.9: still inside
		{time.Minute, "21.4R3-S5"},         // past the day
		{30 * 24 * time.Hour, "21.4R3-S5"}, // silent for a month, then once more: the same
	} {
		e.tick(step.after)
		announceAt(e, juniperMAC, "JUNOS 21.4R3-S5", e.now)
		if _, _, line, _ := announced(t, e, id, "Juniper Junos OS"); line != step.want {
			t.Fatalf("after %v more: line %q, want %q", step.after, line, step.want)
		}
	}
	e.tick(30 * 24 * time.Hour) // nothing announced for a month: the clock alone changes nothing
	if os, _, line, _ := announced(t, e, id, "Juniper Junos OS"); os != "JUNOS 21.4R3-S5" || line != "21.4R3-S5" {
		t.Fatalf("silent: StatedOS %q, line %q", os, line)
	}
}

// The device's answer to Vedette's own SNMP read still wins over any announcement: the OS line is SNMP's, and StatedOS is the
// announcement alone (findings reads SNMPOS first).
func TestAnnouncedOS_SNMPStillWins(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ip := netip.MustParseAddr("192.168.40.49")
	id := cardAt(e, ip, juniperMAC, e.now)
	announceAt(e, juniperMAC, "JUNOS 15.1R7.9", e.now)
	e.record(observe.Observation{AssetHint: observe.AssetHint{IP: ip}, Field: observe.OS, Value: "JUNOS 21.4R3-S5", Source: observe.SNMP, Confidence: 0.9, SeenAt: e.now})
	d, ok, err := e.svc.MatchInput(e.ctx(), id)
	if err != nil || !ok || d.SNMPOS != "JUNOS 21.4R3-S5" || d.StatedOS != "JUNOS 15.1R7.9" {
		t.Fatalf("SNMPOS %q, StatedOS %q (%v %v)", d.SNMPOS, d.StatedOS, ok, err)
	}
	if _, _, line, src := announced(t, e, id, "Juniper Junos OS"); line != "21.4R3-S5" || src != "snmp" {
		t.Fatalf("line %q (%s), want SNMP's", line, src)
	}
}

// An announcement counts only on a card its row's vendor made, confirmed at the device's address: no address (a device known only by
// its frames), another maker's card, or a version the row does not order never counts.
func TestAnnouncedOS_OnlyOnTheConfirmedCardOfItsVendor(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	announceAt(e, juniperMAC, "JUNOS 15.1R7.9", e.now)
	if os, _, line, _ := announced(t, e, e.idByMAC(juniperMAC), "Juniper Junos OS"); os != "" || line != "" {
		t.Errorf("no confirmed card: StatedOS %q, line %q", os, line)
	}
	other := cardAt(e, netip.MustParseAddr("192.168.40.50"), vmwareMAC, e.now)
	announceAt(e, vmwareMAC, "JUNOS 15.1R7.9", e.now)
	if os, _, line, _ := announced(t, e, other, "Juniper Junos OS"); os != "" || line != "" {
		t.Errorf("another maker's card: StatedOS %q, line %q", os, line)
	}
	pc := cardAt(e, netip.MustParseAddr("192.168.40.53"), "00:15:5d:12:34:56", e.now)
	announceAt(e, "00:15:5d:12:34:56", "Microsoft Windows", e.now) // a DHCP family hint is no announcement of a network OS
	if os, _, _, _ := announced(t, e, pc, ""); os != "" {
		t.Errorf("a family hint: StatedOS %q", os)
	}
	mt := cardAt(e, netip.MustParseAddr("192.168.40.51"), routerboardMAC, e.now)
	announceAt(e, routerboardMAC, "RouterOS 7.14rc1", e.now)
	if os, _, _, _ := announced(t, e, mt, "MikroTik RouterOS"); os != "" {
		t.Errorf("a release candidate does not order: StatedOS %q", os)
	}
	e.tick(time.Minute)
	announceAt(e, routerboardMAC, "RouterOS 7.25.2", e.now)
	if os, _, line, src := announced(t, e, mt, "MikroTik RouterOS"); os != "RouterOS 7.25.2" || line != "7.25.2" || src != "passive" {
		t.Errorf("RouterOS on its own card: StatedOS %q, line %q (%s)", os, line, src)
	}
}

// Another OS of the same maker, announced from now on (a forged IOS XR frame on a Cisco IOS XE switch's card), does not displace the
// OS the device has announced longest while that one is still announced.
func TestAnnouncedOS_TheOSAnnouncedLongestStays(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := cardAt(e, netip.MustParseAddr("192.168.40.52"), ciscoMAC, e.now)
	announceAt(e, ciscoMAC, "Cisco IOS XE 17.3.1", e.now)
	e.tick(time.Minute)
	announceAt(e, ciscoMAC, "Cisco IOS XR 7.3.2", e.now)
	if os, _, line, _ := announced(t, e, id, "Cisco IOS XE"); os != "Cisco IOS XE 17.3.1" || line != "17.3.1" {
		t.Fatalf("StatedOS %q, IOS XE line %q", os, line)
	}
	if _, _, line, _ := announced(t, e, id, "Cisco IOS XR"); line != "" {
		t.Fatalf("an IOS XR line %q", line)
	}
}

// A frame of another OS of the same maker, forged from before a real upgrade (a Cisco IOS XR frame from an IOS XE switch's MAC, every
// hour), does not take over once the older real version leaves the window: the OS the device has announced all along still counts,
// at its new version, and the IOS XE findings stay.
func TestAnnouncedOS_AnotherOSForgedBeforeAnUpgradeDoesNotTakeOver(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := cardAt(e, netip.MustParseAddr("192.168.40.54"), ciscoMAC, e.now)
	announceAt(e, ciscoMAC, "Cisco IOS XE 17.3.1", e.now)
	for h := 1; h <= 30; h++ {
		e.tick(time.Hour)
		announceAt(e, ciscoMAC, "Cisco IOS XR 7.3.2", e.now)
		if h >= 2 {
			announceAt(e, ciscoMAC, "Cisco IOS XE 17.9.4", e.now) // upgraded
		}
	}
	if os, _, line, _ := announced(t, e, id, "Cisco IOS XE"); os != "Cisco IOS XE 17.9.4" || line != "17.9.4" {
		t.Fatalf("StatedOS %q, IOS XE line %q; want the upgraded IOS XE", os, line)
	}
	if _, _, line, _ := announced(t, e, id, "Cisco IOS XR"); line != "" {
		t.Fatalf("an IOS XR line %q", line)
	}
}

// The OS the device's line holds is kept while the device still announces it, even when its first value was pushed out of the series
// (a device keeps 32 OS values per source): a forger re-sends one IOS XR value from before the upgrade, so its first_seen stays the
// earliest, and adds a new one every time until the switch's old 17.3.1 is pruned.
func TestAnnouncedOS_TheHeldOSOutlastsAPrunedSeries(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := cardAt(e, netip.MustParseAddr("192.168.40.55"), ciscoMAC, e.now)
	announceAt(e, ciscoMAC, "Cisco IOS XE 17.3.1", e.now)
	e.tick(time.Minute)
	announceAt(e, ciscoMAC, "Cisco IOS XR 7.3.1", e.now) // forged before the upgrade
	for i := 2; i <= 40; i++ {
		e.tick(10 * time.Minute)
		announceAt(e, ciscoMAC, "Cisco IOS XR 7.3.1", e.now)
		announceAt(e, ciscoMAC, fmt.Sprintf("Cisco IOS XR 7.4.%d", i), e.now)
		announceAt(e, ciscoMAC, "Cisco IOS XE 17.9.4", e.now)
	}
	if n := e.count(`SELECT count(*) FROM inv_observation WHERE asset_id = ? AND value = 'Cisco IOS XE 17.3.1'`, id); n != 0 {
		t.Fatalf("the first IOS XE value is still in the series (%d): the test proves nothing", n)
	}
	if os, _, line, _ := announced(t, e, id, "Cisco IOS XE"); os != "Cisco IOS XE 17.9.4" || line != "17.9.4" {
		t.Fatalf("StatedOS %q, IOS XE line %q; want the IOS XE the line held", os, line)
	}
}

// Two Junos trains of one release do not order against each other: a forged "15.1X49-D200" frame sent from before a real upgrade
// from 12.3R12.4 to 15.1R7.9 does not take over once 12.3R12.4 leaves the window.
func TestAnnouncedOS_AForgedJunosTrainDoesNotTakeOver(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := cardAt(e, netip.MustParseAddr("192.168.40.56"), juniperMAC, e.now)
	announceAt(e, juniperMAC, "JUNOS 12.3R12.4", e.now)
	for h := 1; h <= 30; h++ {
		e.tick(time.Hour)
		announceAt(e, juniperMAC, "JUNOS 15.1X49-D200", e.now)
		if h >= 2 {
			announceAt(e, juniperMAC, "JUNOS 15.1R7.9", e.now)
		}
	}
	if os, _, line, _ := announced(t, e, id, "Juniper Junos OS"); os != "JUNOS 15.1R7.9" || line != "15.1R7.9" {
		t.Fatalf("StatedOS %q, line %q; want the R train it moved along", os, line)
	}
}

// A Junos OS Evolved switch announces "JUNOS 21.4R1.12-EVO", which no row reads. A frame forged from its MAC with the plain Junos
// release does not make it a Junos OS device (whose statement would rule other systems out): while the switch announces Evolved,
// no plain Junos announcement counts.
func TestAnnouncedOS_AForgedPlainJunosOnAnEvolvedSwitchCountsNot(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := cardAt(e, netip.MustParseAddr("192.168.40.57"), juniperMAC, e.now)
	announceAt(e, juniperMAC, "JUNOS 21.4R1.12-EVO", e.now)
	e.tick(time.Minute)
	announceAt(e, juniperMAC, "JUNOS 21.4R1.12", e.now) // forged, once
	for h := 1; h <= 50; h++ {
		e.tick(time.Hour)
		announceAt(e, juniperMAC, "JUNOS 21.4R1.12-EVO", e.now)
		if os, _, line, _ := announced(t, e, id, "Juniper Junos OS"); os != "" || line != "" {
			t.Fatalf("after %d h: StatedOS %q, line %q; want none", h, os, line)
		}
	}
}
