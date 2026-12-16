package inventory_test

import (
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/modules/inventory"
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

// refusedAt records the passive sensor's mark that it dropped a new OS value of the device with chassis mac at at.
func refusedAt(e *env, mac string, at time.Time) {
	e.t.Helper()
	e.record(observe.Observation{AssetHint: observe.AssetHint{MAC: mac}, Field: observe.Refused, Value: string(observe.OS), Source: observe.Passive, Confidence: 0.5, SeenAt: at})
}

// matchOf is the device as findings reads it.
func matchOf(t *testing.T, e *env, id string) inventory.MatchDevice {
	t.Helper()
	d, ok, err := e.svc.MatchInput(e.ctx(), id)
	if err != nil || !ok {
		t.Fatalf("MatchInput: %v %v", ok, err)
	}
	return d
}

// statedOSes are the device's announced OSes, as text.
func statedOSes(d inventory.MatchDevice) []string {
	var out []string
	for _, a := range d.StatedOS {
		out = append(out, a.OS)
	}
	return out
}

// lineOf is the version and the source of the device's line display ("" when it has none).
func lineOf(d inventory.MatchDevice, display string) (version, source string) {
	for _, s := range d.Software {
		if s.Display == display {
			return s.Version, s.Source
		}
	}
	return "", ""
}

// versionsOf are every version the device's lines of display hold (two Junos trains of one release are two readings of one line).
func versionsOf(d inventory.MatchDevice, display string) []string {
	var out []string
	for _, s := range d.Software {
		if s.Display == display {
			out = append(out, s.Version)
		}
	}
	slices.Sort(out)
	return out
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
	d := matchOf(t, e, id)
	line, src := lineOf(d, "Juniper Junos OS")
	if !slices.Equal(statedOSes(d), []string{"JUNOS 15.1R7.9"}) || d.StatedOS[0].At != "2026-11-09T08:02:00.000Z" || line != "15.1R7.9" || src != "passive" || d.StatedOSDisputed {
		t.Fatalf("StatedOS %v (disputed %v), line %q (%s); want the real 15.1R7.9 at its last announcement", d.StatedOS, d.StatedOSDisputed, line, src)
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
		if line, _ := lineOf(matchOf(t, e, id), "Juniper Junos OS"); line != step.want {
			t.Fatalf("after %v more: line %q, want %q", step.after, line, step.want)
		}
	}
	e.tick(30 * 24 * time.Hour) // nothing announced for a month: the clock alone changes nothing
	d := matchOf(t, e, id)
	if line, _ := lineOf(d, "Juniper Junos OS"); !slices.Equal(statedOSes(d), []string{"JUNOS 21.4R3-S5"}) || line != "21.4R3-S5" {
		t.Fatalf("silent: StatedOS %v, line %q", d.StatedOS, line)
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
	d := matchOf(t, e, id)
	if d.SNMPOS != "JUNOS 21.4R3-S5" || !slices.Equal(statedOSes(d), []string{"JUNOS 15.1R7.9"}) {
		t.Fatalf("SNMPOS %q, StatedOS %v", d.SNMPOS, d.StatedOS)
	}
	if line, src := lineOf(d, "Juniper Junos OS"); line != "21.4R3-S5" || src != "snmp" {
		t.Fatalf("line %q (%s), want SNMP's", line, src)
	}
}

// An announcement counts only on a card its row's vendor made, confirmed at the device's address: no address (a device known only by
// its frames), another maker's card, a family hint, or a version the row does not order never counts.
func TestAnnouncedOS_OnlyOnTheConfirmedCardOfItsVendor(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	announceAt(e, juniperMAC, "JUNOS 15.1R7.9", e.now)
	if d := matchOf(t, e, e.idByMAC(juniperMAC)); len(d.StatedOS) != 0 {
		t.Errorf("no confirmed card: StatedOS %v", d.StatedOS)
	}
	other := cardAt(e, netip.MustParseAddr("192.168.40.50"), vmwareMAC, e.now)
	announceAt(e, vmwareMAC, "JUNOS 15.1R7.9", e.now)
	if d := matchOf(t, e, other); len(d.StatedOS) != 0 {
		t.Errorf("another maker's card: StatedOS %v", d.StatedOS)
	}
	pc := cardAt(e, netip.MustParseAddr("192.168.40.53"), "00:15:5d:12:34:56", e.now)
	announceAt(e, "00:15:5d:12:34:56", "Microsoft Windows", e.now) // a DHCP family hint is no announcement of a network OS
	if d := matchOf(t, e, pc); len(d.StatedOS) != 0 {
		t.Errorf("a family hint: StatedOS %v", d.StatedOS)
	}
	mt := cardAt(e, netip.MustParseAddr("192.168.40.51"), routerboardMAC, e.now)
	announceAt(e, routerboardMAC, "RouterOS 7.14rc1", e.now)
	if d := matchOf(t, e, mt); len(d.StatedOS) != 0 {
		t.Errorf("a release candidate does not order: StatedOS %v", d.StatedOS)
	}
	e.tick(time.Minute)
	announceAt(e, routerboardMAC, "RouterOS 7.25.2", e.now)
	d := matchOf(t, e, mt)
	if line, src := lineOf(d, "MikroTik RouterOS"); !slices.Equal(statedOSes(d), []string{"RouterOS 7.25.2"}) || line != "7.25.2" || src != "passive" {
		t.Errorf("RouterOS on its own card: StatedOS %v, line %q (%s)", d.StatedOS, line, src)
	}
}

// Another OS of the same maker (a forged IOS XR frame from an IOS XE switch's MAC) is added beside the real one, never in its place: both
// are lines, matched each at its lowest version, and the announcements are disputed (no closed platform).
func TestAnnouncedOS_AnotherOSIsAddedNeverInPlace(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := cardAt(e, netip.MustParseAddr("192.168.40.52"), ciscoMAC, e.now)
	announceAt(e, ciscoMAC, "Cisco IOS XE 17.3.1", e.now)
	e.tick(time.Minute)
	announceAt(e, ciscoMAC, "Cisco IOS XR 7.3.2", e.now)
	d := matchOf(t, e, id)
	xe, _ := lineOf(d, "Cisco IOS XE")
	xr, _ := lineOf(d, "Cisco IOS XR")
	if len(d.StatedOS) != 2 || !d.StatedOSDisputed || xe != "17.3.1" || xr != "7.3.2" {
		t.Fatalf("StatedOS %v (disputed %v), IOS XE line %q, IOS XR line %q", d.StatedOS, d.StatedOSDisputed, xe, xr)
	}
}

// The real OS stays whatever is forged beside it, and whatever clears its line in between: a burst of distinct forged values that
// pushes the real one out of the series, a person setting then clearing the OS, another card's ARP claiming the switch's address for a
// moment. Each time the switch announces its OS again, its line is back at the version it announces.
func TestAnnouncedOS_TheRealOSStaysWhateverIsForgedOrCleared(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ip := netip.MustParseAddr("192.168.40.55")
	id := cardAt(e, ip, ciscoMAC, e.now)
	announceAt(e, ciscoMAC, "Cisco IOS XE 17.3.1", e.now)
	e.tick(time.Minute)
	announceAt(e, ciscoMAC, "Cisco IOS XR 7.3.1", e.now) // forged before the upgrade, re-sent so its first_seen stays the earliest
	for i := 2; i <= 40; i++ {
		e.tick(time.Hour)
		announceAt(e, ciscoMAC, "Cisco IOS XR 7.3.1", e.now)
		announceAt(e, ciscoMAC, fmt.Sprintf("Cisco IOS XR 7.4.%d", i), e.now)
		announceAt(e, ciscoMAC, "Cisco IOS XE 17.9.4", e.now) // upgraded
	}
	if n := e.count(`SELECT count(*) FROM inv_observation WHERE asset_id = ? AND value = 'Cisco IOS XE 17.3.1'`, id); n != 0 {
		t.Fatalf("the first IOS XE value is still in the series (%d): the test proves nothing", n)
	}
	check := func(when string) {
		t.Helper()
		if xe, _ := lineOf(matchOf(t, e, id), "Cisco IOS XE"); xe != "17.9.4" {
			t.Fatalf("%s: IOS XE line %q, want 17.9.4", when, xe)
		}
	}
	check("after the burst")
	if err := e.svc.PatchDevice(e.ctx(), "it@acme.example", id, inventory.Patch{OS: ptr("Cisco IOS XE 17.9.4")}); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.PatchDevice(e.ctx(), "it@acme.example", id, inventory.Patch{OS: ptr("")}); err != nil {
		t.Fatal(err)
	}
	e.tick(time.Hour)
	announceAt(e, ciscoMAC, "Cisco IOS XR 7.3.1", e.now)
	announceAt(e, ciscoMAC, "Cisco IOS XE 17.9.4", e.now)
	check("after a person's OS set and cleared")
	e.tick(time.Minute)
	e.record(observe.Observation{AssetHint: observe.AssetHint{IP: ip, MAC: "02:11:22:33:44:55"}, Field: observe.MAC, Value: "02:11:22:33:44:55", Source: observe.Passive, Confidence: 0.9, SeenAt: e.now})
	e.tick(time.Second)
	announceAt(e, ciscoMAC, "Cisco IOS XE 17.9.4", e.now) // no card at an address: nothing counts for a moment
	e.tick(time.Minute)
	cardAt(e, ip, ciscoMAC, e.now) // the switch answers at its address again
	for h := 0; h < 30; h++ {
		e.tick(time.Hour)
		announceAt(e, ciscoMAC, "Cisco IOS XE 17.9.4", e.now)
		if h%20 == 0 {
			announceAt(e, ciscoMAC, "Cisco IOS XR 7.3.1", e.now)
		}
	}
	check("after another card's ARP")
}

// A device's very first frames forged with another OS of the same maker do not keep its real OS out: the real one is a line as soon
// as the device announces it.
func TestAnnouncedOS_AForgedFirstFrameKeepsNothingOut(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := cardAt(e, netip.MustParseAddr("192.168.40.58"), ciscoMAC, e.now)
	announceAt(e, ciscoMAC, "Cisco IOS XR 7.3.1", e.now) // forged, before the switch's first frame
	e.tick(time.Minute)
	announceAt(e, ciscoMAC, "Cisco IOS XE 17.3.1", e.now)
	if xe, _ := lineOf(matchOf(t, e, id), "Cisco IOS XE"); xe != "17.3.1" {
		t.Fatalf("IOS XE line %q", xe)
	}
}

// Two Junos trains of one release do not order against each other: a forged "15.1X49-D200" frame does not take the place of the R
// train the switch moves along; each is a reading of the Junos line.
func TestAnnouncedOS_AForgedJunosTrainIsAddedBeside(t *testing.T) {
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
	d := matchOf(t, e, id)
	if got := versionsOf(d, "Juniper Junos OS"); !slices.Equal(got, []string{"15.1R7.9", "15.1X49-D200"}) || !d.StatedOSDisputed {
		t.Fatalf("Junos readings %v, StatedOS %v (disputed %v); want the R train it moved along beside the forged one", got, d.StatedOS, d.StatedOSDisputed)
	}
}

// Junos OS Evolved ("JUNOS 22.2R3-S1.3-EVO", which no row reads) disputes the announcements, and never takes one away: one forged
// Evolved frame on a plain Junos switch leaves its Junos line as it is (only no closed platform); a forged plain Junos frame on an
// Evolved switch adds a Junos line (more findings), never a closed platform.
func TestAnnouncedOS_EvolvedDisputesButTakesNothingAway(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	plain := cardAt(e, netip.MustParseAddr("192.168.40.80"), juniperMAC, e.now)
	announceAt(e, juniperMAC, "JUNOS 15.1R7.9", e.now)
	e.tick(time.Minute)
	announceAt(e, juniperMAC, "JUNOS 22.2R3-S1.3-EVO", e.now) // forged once
	for h := 1; h <= 20; h++ {
		e.tick(time.Hour)
		announceAt(e, juniperMAC, "JUNOS 15.1R7.9", e.now)
	}
	d := matchOf(t, e, plain)
	if line, _ := lineOf(d, "Juniper Junos OS"); !slices.Equal(statedOSes(d), []string{"JUNOS 15.1R7.9"}) || line != "15.1R7.9" || !d.StatedOSDisputed {
		t.Fatalf("plain switch, forged Evolved: StatedOS %v (disputed %v), line %q", d.StatedOS, d.StatedOSDisputed, line)
	}
	const evoMAC = "3c:8a:b0:9c:85:01"
	evo := cardAt(e, netip.MustParseAddr("192.168.40.57"), evoMAC, e.now)
	announceAt(e, evoMAC, "JUNOS 22.2R3-S1.3-EVO", e.now)
	e.tick(time.Minute)
	announceAt(e, evoMAC, "JUNOS 22.2R3-S1.3", e.now) // forged, once
	for h := 1; h <= 50; h++ {
		e.tick(time.Hour)
		announceAt(e, evoMAC, "JUNOS 22.2R3-S1.3-EVO", e.now)
		if d := matchOf(t, e, evo); !d.StatedOSDisputed {
			t.Fatalf("after %d h: StatedOS %v not disputed", h, d.StatedOS)
		}
	}
}

// While the sensor refused an OS value of the device lately (more new values than its budget: the real one may be among those
// dropped), the line keeps its version or goes down, never up, and stays when its version leaves the window; once no refusal is
// left in the window, the lines follow the announcements again.
func TestAnnouncedOS_ARefusalKeepsTheLineFromRisingOrGoing(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := cardAt(e, netip.MustParseAddr("192.168.40.59"), ciscoMAC, e.now)
	announceAt(e, ciscoMAC, "Cisco IOS XE 17.3.1", e.now)
	// the switch is upgraded, but a forger's fresh values take the sensor's budget at each window: only the forged ones get through
	for h := 1; h <= 30; h++ {
		e.tick(time.Hour)
		announceAt(e, ciscoMAC, fmt.Sprintf("Cisco IOS XE 99.%d", h), e.now)
		refusedAt(e, ciscoMAC, e.now)
	}
	d := matchOf(t, e, id)
	if xe, _ := lineOf(d, "Cisco IOS XE"); xe != "17.3.1" || !d.StatedOSDisputed {
		t.Fatalf("under refusals: IOS XE line %q (disputed %v), want 17.3.1 kept", xe, d.StatedOSDisputed)
	}
	for h := 1; h <= 26; h++ { // the forger leaves; the switch's own value gets through, no refusal any more
		e.tick(time.Hour)
		announceAt(e, ciscoMAC, "Cisco IOS XE 17.9.4", e.now)
	}
	d = matchOf(t, e, id)
	if xe, _ := lineOf(d, "Cisco IOS XE"); xe != "17.9.4" || d.StatedOSDisputed {
		t.Fatalf("after the refusals: IOS XE line %q (disputed %v), want 17.9.4", xe, d.StatedOSDisputed)
	}
}

// A refusal mark is about a device the MAC already is: it never makes one.
func TestAnnouncedOS_ARefusalMakesNoDevice(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	refusedAt(e, "00:00:0c:99:99:99", e.now)
	if n := e.count(`SELECT count(*) FROM inv_asset WHERE is_box = 0`); n != 0 {
		t.Fatalf("%d devices", n)
	}
}
