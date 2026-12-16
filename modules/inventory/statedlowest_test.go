package inventory_test

import (
	"database/sql"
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
	if !slices.Equal(statedOSes(d), []string{"JUNOS 15.1R7.9"}) || d.StatedOS[0].At != "2026-11-09T08:02:00.000Z" || line != "15.1R7.9" || src != "passive" {
		t.Fatalf("StatedOS %v, line %q (%s); want the real 15.1R7.9 at its last announcement", d.StatedOS, line, src)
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
// are lines, matched each at its lowest version.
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
	if len(d.StatedOS) != 2 || xe != "17.3.1" || xr != "7.3.2" {
		t.Fatalf("StatedOS %v, IOS XE line %q, IOS XR line %q", d.StatedOS, xe, xr)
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
	if got := versionsOf(d, "Juniper Junos OS"); !slices.Equal(got, []string{"15.1R7.9", "15.1X49-D200"}) {
		t.Fatalf("Junos readings %v, StatedOS %v; want the R train it moved along beside the forged one", got, d.StatedOS)
	}
}

// Junos OS Evolved ("JUNOS 22.2R3-S1.3-EVO", which no row reads) takes nothing away: one forged Evolved frame on a plain Junos switch
// leaves its Junos line as it is; a forged plain Junos frame on an Evolved switch adds a Junos line (more findings, the side Vedette
// errs on). No announcement rules other systems out (findings networkStated reads SNMP and a person only).
func TestAnnouncedOS_EvolvedTakesNothingAway(t *testing.T) {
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
	if line, _ := lineOf(d, "Juniper Junos OS"); !slices.Equal(statedOSes(d), []string{"JUNOS 15.1R7.9"}) || line != "15.1R7.9" {
		t.Fatalf("plain switch, forged Evolved: StatedOS %v, line %q", d.StatedOS, line)
	}
	const evoMAC = "3c:8a:b0:9c:85:01"
	evo := cardAt(e, netip.MustParseAddr("192.168.40.57"), evoMAC, e.now)
	announceAt(e, evoMAC, "JUNOS 22.2R3-S1.3-EVO", e.now)
	e.tick(time.Minute)
	announceAt(e, evoMAC, "JUNOS 22.2R3-S1.3", e.now) // forged, once
	if line, _ := lineOf(matchOf(t, e, evo), "Juniper Junos OS"); line != "22.2R3-S1.3" {
		t.Fatalf("Evolved switch, forged plain Junos: line %q, want the added Junos line", line)
	}
}

// While the sensor refused an OS value of the device lately (more new values than its budget: the real one may be among those
// dropped), the line keeps the lowest version it held (its floor) and stays when its version leaves the window; once no refusal is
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
	if xe, _ := lineOf(d, "Cisco IOS XE"); xe != "17.3.1" {
		t.Fatalf("under refusals: IOS XE line %q, want 17.3.1 kept", xe)
	}
	for h := 1; h <= 26; h++ { // the forger leaves; the switch's own value gets through, no refusal any more
		e.tick(time.Hour)
		announceAt(e, ciscoMAC, "Cisco IOS XE 17.9.4", e.now)
	}
	d = matchOf(t, e, id)
	if xe, _ := lineOf(d, "Cisco IOS XE"); xe != "17.9.4" || e.count(`SELECT count(*) FROM inv_os_floor WHERE asset_id = ? AND os = 'Cisco IOS XE 17.9.4'`, id) != 1 {
		t.Fatalf("after the refusals: IOS XE line %q, want 17.9.4 and the floor following it", xe)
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

// starve plays a forger who takes the sensor's budget in every hour from..to: only its forged IOS XE 99.x values get through, and the
// sensor marks each hour's refusal.
func starve(e *env, from, to int) {
	e.t.Helper()
	for h := from; h <= to; h++ {
		e.tick(time.Hour)
		announceAt(e, ciscoMAC, fmt.Sprintf("Cisco IOS XE 99.%d", h), e.now)
		refusedAt(e, ciscoMAC, e.now)
	}
}

// guardedSwitch is a Cisco switch on IOS XE 17.3.1 whose real announcements the forger starves for 30 hours: its line holds 17.3.1.
func guardedSwitch(t *testing.T, e *env, ip netip.Addr) string {
	t.Helper()
	id := cardAt(e, ip, ciscoMAC, e.now)
	announceAt(e, ciscoMAC, "Cisco IOS XE 17.3.1", e.now)
	starve(e, 1, 30)
	if xe, _ := lineOf(matchOf(t, e, id), "Cisco IOS XE"); xe != "17.3.1" {
		t.Fatalf("guarded: IOS XE line %q", xe)
	}
	return id
}

// The guard is kept on the device, not in the line: a person setting then clearing the OS (which rewrites the line) under refusals
// does not let the forged version in.
func TestAnnouncedOS_TheGuardOutlastsAPersonsOS(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := guardedSwitch(t, e, netip.MustParseAddr("192.168.40.59"))
	for _, os := range []string{"Cisco IOS XE 17.3.1", ""} {
		if err := e.svc.PatchDevice(e.ctx(), "it@acme.example", id, inventory.Patch{OS: ptr(os)}); err != nil {
			t.Fatal(err)
		}
	}
	starve(e, 31, 32)
	if xe, _ := lineOf(matchOf(t, e, id), "Cisco IOS XE"); xe != "17.3.1" {
		t.Fatalf("after a person's OS set and cleared under refusals: IOS XE line %q, want 17.3.1", xe)
	}
}

// Another card answering at the switch's address for a moment (its confirmed card gone) under refusals neither removes the line nor
// lets the forged version in once the switch answers again.
func TestAnnouncedOS_TheGuardOutlastsALostCard(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ip := netip.MustParseAddr("192.168.40.60")
	id := guardedSwitch(t, e, ip)
	e.tick(time.Minute)
	e.record(observe.Observation{AssetHint: observe.AssetHint{IP: ip, MAC: "02:11:22:33:44:55"}, Field: observe.MAC, Value: "02:11:22:33:44:55", Source: observe.Passive, Confidence: 0.9, SeenAt: e.now})
	e.tick(time.Second)
	announceAt(e, ciscoMAC, "Cisco IOS XE 99.30", e.now)
	if xe, _ := lineOf(matchOf(t, e, id), "Cisco IOS XE"); xe != "17.3.1" {
		t.Fatalf("while another card holds the address: IOS XE line %q, want 17.3.1", xe)
	}
	e.tick(time.Minute)
	cardAt(e, ip, ciscoMAC, e.now)
	starve(e, 31, 32)
	if xe, _ := lineOf(matchOf(t, e, id), "Cisco IOS XE"); xe != "17.3.1" {
		t.Fatalf("after another card's ARP under refusals: IOS XE line %q, want 17.3.1", xe)
	}
}

// A merge keeps the later refusal and the lower floor of each OS: the kept device's line stays at the guarded version.
func TestAnnouncedOS_AMergeKeepsTheGuard(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := guardedSwitch(t, e, netip.MustParseAddr("192.168.40.61"))
	other := cardAt(e, netip.MustParseAddr("192.168.40.62"), "00:00:0c:aa:bb:cc", e.now)
	if err := e.svc.Merge(e.ctx(), admin, other, id); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM inv_asset WHERE id = ? AND os_refused_at IS NOT NULL`, other); n != 1 {
		t.Fatalf("the kept device lost the refusal")
	}
	if xe, _ := lineOf(matchOf(t, e, other), "Cisco IOS XE"); xe != "17.3.1" {
		t.Fatalf("right after the merge: IOS XE line %q, want 17.3.1", xe)
	}
	e.tick(time.Minute)
	e.record(observe.Observation{AssetHint: observe.AssetHint{IP: netip.MustParseAddr("192.168.40.61"), MAC: ciscoMAC}, Field: observe.MAC, Value: ciscoMAC, Source: observe.Nmap, Confidence: 0.9, SeenAt: e.now})
	starve(e, 31, 32)
	if xe, _ := lineOf(matchOf(t, e, other), "Cisco IOS XE"); xe != "17.3.1" {
		t.Fatalf("after a merge under refusals: IOS XE line %q, want 17.3.1", xe)
	}
}

// A device first seen while the sensor refuses its values (a forger out-shouting it from its first frame) gets no line from its
// announcements: nothing is claimed with confidence, and the device asks what it runs (nothing to check).
func TestAnnouncedOS_FirstContactUnderRefusalsMakesNoLine(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := cardAt(e, netip.MustParseAddr("192.168.40.63"), ciscoMAC, e.now)
	refusedAt(e, ciscoMAC, e.now)
	starve(e, 1, 3)
	if d := matchOf(t, e, id); len(d.StatedOS) != 0 {
		t.Fatalf("StatedOS %v, want none", d.StatedOS)
	}
}

// A device whose confirmed card is gone keeps the lines its announcements held, frozen: they do not age while the card does not count,
// whatever the device or a forger announces meanwhile; and a mark that arrives late never moves the refusal back.
func TestAnnouncedOS_ALostCardFreezesTheLinesAndALateMarkStays(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ip := netip.MustParseAddr("192.168.40.64")
	id := cardAt(e, ip, ciscoMAC, e.now)
	announceAt(e, ciscoMAC, "Cisco IOS XE 17.3.1", e.now)
	e.tick(time.Minute)
	e.record(observe.Observation{AssetHint: observe.AssetHint{IP: ip, MAC: "02:11:22:33:44:56"}, Field: observe.MAC, Value: "02:11:22:33:44:56", Source: observe.Passive, Confidence: 0.9, SeenAt: e.now})
	for h := 1; h <= 50; h++ {
		e.tick(time.Hour)
		announceAt(e, ciscoMAC, fmt.Sprintf("Cisco IOS XE 99.%d", h), e.now) // a forger's values: no card counts them
	}
	if xe, _ := lineOf(matchOf(t, e, id), "Cisco IOS XE"); xe != "17.3.1" {
		t.Fatalf("two days with no card: IOS XE line %q, want 17.3.1 frozen", xe)
	}
	late := e.now
	refusedAt(e, ciscoMAC, late)
	refusedAt(e, ciscoMAC, late.Add(-10*time.Hour))
	if n := e.count(`SELECT count(*) FROM inv_asset WHERE id = ? AND os_refused_at = ?`, id, late.UTC().Format("2006-01-02T15:04:05.000Z")); n != 1 {
		t.Fatalf("a late mark moved the refusal back")
	}
}

// A person's OS set before any refusal, a flood while it stands, then the person's OS cleared: the device's real OS, announced and
// counted before, comes back (its floor was kept from its announcements all along, whatever won the line).
func TestAnnouncedOS_APersonsOSBeforeTheGuardKeepsTheRealOS(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := cardAt(e, netip.MustParseAddr("192.168.40.90"), ciscoMAC, e.now)
	announceAt(e, ciscoMAC, "Cisco IOS XE 17.3.1", e.now)
	if err := e.svc.PatchDevice(e.ctx(), "it@acme.example", id, inventory.Patch{OS: ptr("Cisco IOS XE 17.3.1")}); err != nil {
		t.Fatal(err)
	}
	for h := 1; h <= 3; h++ {
		e.tick(time.Hour)
		announceAt(e, ciscoMAC, "Cisco IOS XE 17.3.1", e.now)
		announceAt(e, ciscoMAC, "Cisco IOS XE 99.1", e.now)
		refusedAt(e, ciscoMAC, e.now)
	}
	if err := e.svc.PatchDevice(e.ctx(), "it@acme.example", id, inventory.Patch{OS: ptr("")}); err != nil {
		t.Fatal(err)
	}
	e.tick(time.Minute)
	announceAt(e, ciscoMAC, "Cisco IOS XE 17.3.1", e.now)
	if xe, _ := lineOf(matchOf(t, e, id), "Cisco IOS XE"); xe != "17.3.1" {
		t.Fatalf("after the person's OS cleared under refusals: IOS XE line %q, want 17.3.1", xe)
	}
}

// An attacker keeps the switch's card lost for a day, then floods: the card comes back while guarded, and the real OS announced all
// along still has its line (frozen while the card was lost, then its floor).
func TestAnnouncedOS_ALostCardThenAFloodKeepsTheRealOS(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ip := netip.MustParseAddr("192.168.40.93")
	id := cardAt(e, ip, ciscoMAC, e.now)
	announceAt(e, ciscoMAC, "Cisco IOS XE 17.3.1", e.now)
	e.tick(time.Minute)
	e.record(observe.Observation{AssetHint: observe.AssetHint{IP: ip, MAC: "02:11:22:33:44:57"}, Field: observe.MAC, Value: "02:11:22:33:44:57", Source: observe.Passive, Confidence: 0.9, SeenAt: e.now})
	for h := 1; h <= 25; h++ {
		e.tick(time.Hour)
		announceAt(e, ciscoMAC, "Cisco IOS XE 17.3.1", e.now)
	}
	for h := 1; h <= 2; h++ {
		e.tick(time.Hour)
		announceAt(e, ciscoMAC, "Cisco IOS XE 17.3.1", e.now)
		announceAt(e, ciscoMAC, "Cisco IOS XE 99.1", e.now)
		refusedAt(e, ciscoMAC, e.now)
	}
	e.tick(time.Minute)
	cardAt(e, ip, ciscoMAC, e.now)
	e.tick(time.Minute)
	announceAt(e, ciscoMAC, "Cisco IOS XE 17.3.1", e.now)
	if xe, _ := lineOf(matchOf(t, e, id), "Cisco IOS XE"); xe != "17.3.1" {
		t.Fatalf("card back under refusals: IOS XE line %q, want 17.3.1", xe)
	}
}

// A guarded device merged into another and split back off keeps the guard: the device split off has the refusal and the floors, so
// the forged version gets no line on it. The device it was split from may keep the OS line until its next unguarded sync (more
// findings, the side Vedette errs on).
func TestAnnouncedOS_ASplitKeepsTheGuard(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ipA := netip.MustParseAddr("192.168.40.91")
	id := guardedSwitch(t, e, ipA)
	other := cardAt(e, netip.MustParseAddr("192.168.40.92"), "00:00:0c:aa:bb:cd", e.now)
	if err := e.svc.Merge(e.ctx(), admin, other, id); err != nil {
		t.Fatal(err)
	}
	newID, err := e.svc.Split(e.ctx(), admin, other, ciscoMAC)
	if err != nil {
		t.Fatal(err)
	}
	if e.count(`SELECT count(*) FROM inv_asset WHERE id = ? AND os_refused_at IS NOT NULL`, newID) != 1 ||
		e.count(`SELECT count(*) FROM inv_os_floor WHERE asset_id = ? AND os = 'Cisco IOS XE 17.3.1'`, newID) != 1 {
		t.Fatal("the device split off lost the guard")
	}
	e.tick(time.Minute)
	cardAt(e, ipA, ciscoMAC, e.now)
	e.tick(time.Minute)
	announceAt(e, ciscoMAC, "Cisco IOS XE 99.40", e.now)
	if xe, _ := lineOf(matchOf(t, e, e.idOf(ipA.String())), "Cisco IOS XE"); xe != "17.3.1" {
		t.Fatalf("the device split off: IOS XE line %q, want 17.3.1", xe)
	}
}

// A device split off takes only the floors of the OSes its own card vouches for: a PC wrongly joined to a Cisco switch and split off
// again keeps no Cisco IOS XE line (its card, another maker's, would freeze it there for good) and no refusal time.
func TestAnnouncedOS_ASplitOffDeviceTakesOnlyTheOSesOfItsCard(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	sw := cardAt(e, netip.MustParseAddr("192.168.40.120"), ciscoMAC, e.now)
	announceAt(e, ciscoMAC, "Cisco IOS XE 17.3.1", e.now)
	refusedAt(e, ciscoMAC, e.now)
	pcIP := netip.MustParseAddr("192.168.40.121")
	pc := cardAt(e, pcIP, vmwareMAC, e.now)
	if err := e.svc.Merge(e.ctx(), admin, sw, pc); err != nil {
		t.Fatal(err)
	}
	newID, err := e.svc.Split(e.ctx(), admin, sw, vmwareMAC)
	if err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM inv_os_floor WHERE asset_id = ?`, newID); n != 0 {
		t.Fatalf("the PC split off took %d floors of the switch's OS", n)
	}
	if n := e.count(`SELECT count(*) FROM inv_asset WHERE id = ? AND os_refused_at IS NOT NULL`, newID); n != 0 {
		t.Fatal("the PC split off took the switch's refusal time")
	}
	for day := 1; day <= 3; day++ {
		e.tick(24 * time.Hour)
		cardAt(e, pcIP, vmwareMAC, e.now)
		announceAt(e, ciscoMAC, "Cisco IOS XE 17.3.1", e.now)
	}
	if xe, src := lineOf(matchOf(t, e, newID), "Cisco IOS XE"); xe != "" {
		t.Fatalf("the PC split off keeps the switch's OS line %q (%s) three days on", xe, src)
	}
	if xe, _ := lineOf(matchOf(t, e, sw), "Cisco IOS XE"); xe != "17.3.1" {
		t.Fatalf("the switch: IOS XE line %q, want 17.3.1", xe)
	}
}

// A device silent for a few hours (maintenance) while a forger sends four new higher values an hour (within the sensor's budget:
// no refusal) loses the row of its real value to pruning (the newest 32 of each device), never its floor: the floor counts until
// its own announcement leaves the window, so the real version stays the line, and stays it under the refusals when the device
// comes back and the forger starves it.
func TestAnnouncedOS_AFloodThatPrunesTheRealValueKeepsItsFloor(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := cardAt(e, netip.MustParseAddr("192.168.40.90"), ciscoMAC, e.now)
	announceAt(e, ciscoMAC, "Cisco IOS XE 17.3.1", e.now)
	n := 0
	for h := 1; h <= 8; h++ {
		e.tick(time.Hour)
		for k := range 4 {
			n++
			announceAt(e, ciscoMAC, fmt.Sprintf("Cisco IOS XE 99.%d", n), e.now.Add(time.Duration(k)*time.Second))
		}
	}
	if c := e.count(`SELECT count(*) FROM inv_observation WHERE asset_id = ? AND field = 'os' AND source = 'passive' AND value = 'Cisco IOS XE 17.3.1'`, id); c != 0 {
		t.Fatalf("the flood left the real value's row (%d): the test no longer prunes it", c)
	}
	if xe, _ := lineOf(matchOf(t, e, id), "Cisco IOS XE"); xe != "17.3.1" {
		t.Fatalf("after the flood: IOS XE line %q, want 17.3.1", xe)
	}
	e.tick(time.Hour)
	announceAt(e, ciscoMAC, "Cisco IOS XE 99.33", e.now)
	refusedAt(e, ciscoMAC, e.now)
	for h := 34; h <= 40; h++ {
		e.tick(time.Hour)
		announceAt(e, ciscoMAC, fmt.Sprintf("Cisco IOS XE 99.%d", h), e.now)
		refusedAt(e, ciscoMAC, e.now)
	}
	if xe, _ := lineOf(matchOf(t, e, id), "Cisco IOS XE"); xe != "17.3.1" {
		t.Fatalf("starved under the refusals: IOS XE line %q, want 17.3.1", xe)
	}
}

// Unguarded, a floor whose row was pruned still ages by its own time: once a day has passed since its last announcement the
// window's lowest is the line again, as a real upgrade does.
func TestAnnouncedOS_APrunedFloorAgesByItsOwnTime(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := cardAt(e, netip.MustParseAddr("192.168.40.93"), ciscoMAC, e.now)
	announceAt(e, ciscoMAC, "Cisco IOS XE 17.3.1", e.now)
	for k := 1; k <= 33; k++ {
		e.tick(time.Minute)
		announceAt(e, ciscoMAC, fmt.Sprintf("Cisco IOS XE 17.9.%d", k), e.now)
	}
	if xe, _ := lineOf(matchOf(t, e, id), "Cisco IOS XE"); xe != "17.3.1" {
		t.Fatalf("within the day: IOS XE line %q, want 17.3.1", xe)
	}
	e.tick(25 * time.Hour)
	announceAt(e, ciscoMAC, "Cisco IOS XE 17.9.4", e.now)
	if xe, _ := lineOf(matchOf(t, e, id), "Cisco IOS XE"); xe != "17.9.4" {
		t.Fatalf("a day on: IOS XE line %q, want 17.9.4", xe)
	}
}

// SNMP or an agent winning the device's OS line changes no floor: the floors follow the announcements only, and the line comes back
// from them when the announcement decides again.
func TestAnnouncedOS_SNMPOrAnAgentWinningTheLineKeepsTheFloors(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ip := netip.MustParseAddr("192.168.40.94")
	id := guardedSwitch(t, e, ip)
	e.record(observe.Observation{AssetHint: observe.AssetHint{IP: ip}, Field: observe.OS, Value: "Cisco IOS XE 17.9.4", Source: observe.SNMP, Confidence: 0.9, SeenAt: e.now})
	e.record(observe.Observation{AssetHint: observe.AssetHint{IP: ip}, Field: observe.OS, Value: "Ubuntu 24.04", Source: observe.Agent, Confidence: 0.9, SeenAt: e.now})
	starve(e, 31, 32)
	if n := e.count(`SELECT count(*) FROM inv_os_floor WHERE asset_id = ? AND os = 'Cisco IOS XE 17.3.1'`, id); n != 1 {
		t.Fatalf("SNMP and an agent winning the line moved the floor (%d)", n)
	}
	if d := matchOf(t, e, id); !slices.Equal(statedOSes(d), []string{"Cisco IOS XE 17.3.1"}) {
		t.Fatalf("StatedOS %v, want the floor", d.StatedOS)
	}
}

// A confirmed card that is the device's but not the OS vendor's counts none of that OS's announcements: what it held stays frozen,
// and a forged version of it is no line.
func TestAnnouncedOS_AnotherVendorsCardFreezesTheOS(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ip := netip.MustParseAddr("192.168.40.95")
	id := cardAt(e, ip, ciscoMAC, e.now)
	announceAt(e, ciscoMAC, "Cisco IOS XE 17.3.1", e.now)
	e.tick(time.Minute)
	if err := e.db.Write(e.ctx(), func(tx *sql.Tx) error { // the card at the address is now another card of the device, of another maker
		_, err := tx.ExecContext(e.ctx(), `UPDATE inv_asset SET ip_mac = ? WHERE id = ?`, vmwareMAC, id)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for h := 1; h <= 30; h++ {
		e.tick(time.Hour)
		announceAt(e, ciscoMAC, fmt.Sprintf("Cisco IOS XE 99.%d", h), e.now)
	}
	d := matchOf(t, e, id)
	if !slices.Equal(statedOSes(d), []string{"Cisco IOS XE 17.3.1"}) {
		t.Fatalf("StatedOS %v on another maker's card, want 17.3.1 frozen", d.StatedOS)
	}
}

// A catalogue revision identifies the stored lines again; the floors (statements, read again at every read) are untouched and the
// guarded line keeps its version.
func TestAnnouncedOS_ReidentifyingTheLinesKeepsTheGuard(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := guardedSwitch(t, e, netip.MustParseAddr("192.168.40.96"))
	if err := e.svc.ReidentifyLines(e.ctx()); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM inv_catalogue_pass`); n != 1 {
		t.Fatalf("no catalogue pass stored (%d): the test proves nothing", n)
	}
	if err := e.db.Write(e.ctx(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(e.ctx(), `UPDATE inv_catalogue_pass SET revision = 'an-older-catalogue'`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.ReidentifyLines(e.ctx()); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM inv_catalogue_pass WHERE revision = 'an-older-catalogue'`); n != 0 {
		t.Fatal("the pass did not run")
	}
	starve(e, 31, 32)
	if xe, _ := lineOf(matchOf(t, e, id), "Cisco IOS XE"); xe != "17.3.1" || e.count(`SELECT count(*) FROM inv_os_floor WHERE asset_id = ?`, id) != 1 {
		t.Fatalf("after identifying the lines again: IOS XE line %q", xe)
	}
}

// Deleting a device deletes its floors.
func TestAnnouncedOS_DeletingADeviceDeletesItsFloors(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := guardedSwitch(t, e, netip.MustParseAddr("192.168.40.97"))
	if err := e.svc.DeleteDevice(e.ctx(), "it@acme.example", id, ""); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM inv_os_floor WHERE asset_id = ?`, id); n != 0 {
		t.Fatalf("%d floors left", n)
	}
}
