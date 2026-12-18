package inventory_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/modules/inventory"
)

// The texts a device announces on the network and the passive sensor hands over (LLDP, CDP, mDNS, DHCP vendor class, the SERVER line of
// a UPnP announcement), each as the sensor sends it: role passive, by the MAC of the card that said it.

func passiveSay(mac string, k observe.SaysKind, text string, at time.Time) observe.Says {
	return observe.Says{Role: observe.SaysFromPassive, Kind: k, MAC: mac, Text: text, HeardAt: at}
}

// passiveTexts are texts of each kept passive kind in the shape the sensor sends; the first of each kind is read as something.
var passiveTexts = map[observe.SaysKind][]string{
	observe.SaysLLDP:       {"MikroTik RouterOS 7.25.2 (stable) 2026-11-20 11:11:10 RB760iGS", "MikroTik RouterOS 7.24.1 (stable) RB760iGS", "MikroTik RouterOS 7.23 (stable) RB760iGS"},
	observe.SaysCDP:        {ciscoText, strings.Replace(ciscoText, "SE11", "SE10", 1), strings.Replace(ciscoText, "SE11", "SE12", 1)},
	observe.SaysMDNS:       {"usb_MFG=Brother", "usb_MDL=HL-L2350DW series", "ty=Brother HL-L2350DW series", "product=(Brother HL-L2350DW series)", "mfg=Brother", "mdl=HL-L2350DW", "pdl=application/pdf", "txtvers=1", "qtotal=1", "priority=50"},
	observe.SaysSSDPServer: {"Linux UPnP/1.0 Sonos/47.2-59120 (ZPS3)", "Linux UPnP/1.0 Sonos/47.3-59120 (ZPS3)", "Linux UPnP/1.0 Sonos/47.4-59120 (ZPS3)"},
}

var passiveKept = []observe.SaysKind{observe.SaysLLDP, observe.SaysCDP, observe.SaysMDNS, observe.SaysSSDPServer}

// A DHCP vendor class that carries a serial and a location is read and its reading kept; the text itself is never stored, through the
// passive path end to end, also when it comes in one batch with other texts of the card and after the kept texts are read again.
func TestDHCP60NeverStored(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := e.nakedDevice(vmCard1, "192.0.2.10")
	e.say(passiveSay(vmCard1, observe.SaysDHCPVendor, "Mfg=Xerox;Typ=MFP;Mod=VersaLink C405;Ser=ABC123456;Loc=Print Room", e.now),
		passiveSay(vmCard1, observe.SaysSSDPServer, "Linux UPnP/1.0 Sonos/47.2-59120 (ZPS3)", e.now))
	if n := e.count(`SELECT count(*) FROM inv_says WHERE kind = 'dhcp60'`); n != 0 {
		t.Errorf("the vendor class was kept (%d rows)", n)
	}
	if n := e.count(`SELECT count(*) FROM inv_says WHERE text LIKE '%ABC123456%' OR text LIKE '%Print Room%'`); n != 0 {
		t.Errorf("a serial or location reached inv_says")
	}
	if n := e.count(`SELECT count(*) FROM inv_recog WHERE asset_id = ? AND kind = 'dhcp60' AND field = 'model' AND value = 'C405'`, id); n != 1 {
		t.Errorf("the reading of the vendor class was not kept")
	}
	if n := e.count(`SELECT count(*) FROM inv_recog WHERE value LIKE '%ABC123456%' OR value LIKE '%Print Room%'`); n != 0 {
		t.Errorf("a serial or location reached inv_recog")
	}
	if err := e.db.Write(e.ctx(), func(tx dbTx) error {
		_, err := tx.ExecContext(e.ctx(), `INSERT INTO inv_recog_state (key, value, updated_at, updated_by) VALUES ('pass:says', 'old-revision', '2026-01-01T00:00:00.000Z', 'system')`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.RecogPass(e.ctx()); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM inv_recog WHERE asset_id = ? AND kind = 'dhcp60'`, id); n == 0 {
		t.Errorf("a pass lost the reading of a text it cannot read again")
	}
}

// Each kind has its sender: a passive kind sent by SNMP or a scan is dropped, an SNMP or scan kind sent by the passive sensor too; a
// passive text names the card, so a passive text with no MAC is dropped, and a card that is a device's second card finds that device.
func TestPassiveKindRoleBinding(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := e.foundDevice(vmCard1, "192.0.2.10")
	for _, k := range observe.SaysKinds() {
		for _, role := range []observe.SaysRole{observe.SaysFromSNMP, observe.SaysFromPassive, observe.SaysFromScan} {
			e.tick(time.Second)
			x := observe.Says{Role: role, Kind: k, Device: id, MAC: vmCard1, Text: "usb_MFG=Brother", HeardAt: e.now}
			before := e.svc.SaysStats().Dropped
			e.say(x)
			dropped := e.svc.SaysStats().Dropped - before
			if !observe.SaysAllowed(k, role) && dropped == 0 {
				t.Errorf("kind %s accepted from %s", k, role)
			}
			if wrong := e.wrongRoleRows(); wrong != "" {
				t.Errorf("kept from a role that may not send the kind: %s", wrong)
			}
		}
	}
	for _, k := range passiveKept {
		before := e.svc.SaysStats().Dropped
		e.say(observe.Says{Role: observe.SaysFromPassive, Kind: k, Device: id, Text: passiveTexts[k][0], HeardAt: e.now})
		if e.svc.SaysStats().Dropped-before != 1 {
			t.Errorf("kind %s: a passive text naming a device and no card was not dropped", k)
		}
	}
	// a second card of a device: its text belongs to that device
	other := "52:54:00:76:6d:44"
	if err := e.db.Write(e.ctx(), func(tx dbTx) error {
		_, err := tx.ExecContext(e.ctx(), `INSERT INTO inv_asset_address (id, asset_id, ip, mac, source, first_seen, last_seen) VALUES ('addr-test', ?, '192.0.2.44', ?, 'passive', '2026-11-09T10:00:00.000Z', '2026-11-09T10:00:00.000Z')`, id, other)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	e.say(passiveSay(other, observe.SaysLLDP, passiveTexts[observe.SaysLLDP][0], e.now))
	if n := e.count(`SELECT count(*) FROM inv_says WHERE asset_id = ? AND kind = 'lldp' AND mac = ?`, id, other); n != 1 {
		t.Errorf("the text of a device's second card did not reach it")
	}
}

// A passive text never makes a device, an observation or an audit row: a text of a card no device has is only counted.
func TestPassiveSaysNeverCreateDevicesOrObservations(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.foundDevice(vmCard1, "192.0.2.10")
	count := func() string {
		return fmt.Sprint(e.count(`SELECT count(*) FROM inv_asset`), e.count(`SELECT count(*) FROM inv_observation`), e.count(`SELECT count(*) FROM core_audit`), e.count(`SELECT count(*) FROM inv_says`), e.count(`SELECT count(*) FROM inv_recog`))
	}
	before, dropped := count(), e.svc.SaysStats().Dropped
	n := 0
	for _, k := range observe.SaysKinds() {
		if observe.SaysRoleOf(k) != observe.SaysFromPassive {
			continue
		}
		text := "MSFT 5.0"
		if ts := passiveTexts[k]; len(ts) > 0 {
			text = ts[0]
		}
		e.say(passiveSay("02:00:00:aa:bb:cc", k, text, e.now))
		n++
	}
	if after := count(); after != before {
		t.Errorf("rows (devices, observations, audit, texts, readings) %s -> %s", before, after)
	}
	if got := e.svc.SaysStats().Dropped - dropped; got != int64(n) {
		t.Errorf("dropped %d of %d", got, n)
	}
}

// The kept passive kinds through every path a text takes: the cap per kind, the 30 days, a merge, a split and a delete.
func TestPassiveKindsLifecycle(t *testing.T) {
	t.Parallel()
	for _, k := range passiveKept {
		t.Run(string(k), func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			e.suggestionsOnly() // the suggestion card itself: what Recog applies is TestRecog*, TestAppliedIdentity*
			kept := e.foundDevice(vmCard1, "192.0.2.10")
			e.tick(time.Minute)
			gone := e.nakedDevice(vmCard2, "192.0.2.11")
			for _, text := range passiveTexts[k] {
				e.tick(time.Minute)
				e.say(passiveSay(vmCard2, k, text, e.now))
			}
			capOf := map[observe.SaysKind]int{observe.SaysMDNS: 8}[k]
			if capOf == 0 {
				capOf = 2
			}
			if n := e.count(`SELECT count(*) FROM inv_says WHERE asset_id = ? AND kind = ?`, gone, string(k)); n != capOf {
				t.Errorf("%d rows, want the cap %d", n, capOf)
			}
			if g := e.suggestions(gone); len(g) != 1 || g[0].SourceKind != string(k) {
				t.Fatalf("suggestions %+v", g)
			}
			if err := e.svc.Merge(e.ctx(), admin, kept, gone); err != nil {
				t.Fatal(err)
			}
			if e.count(`SELECT count(*) FROM inv_says WHERE asset_id = ? AND kind = ?`, kept, string(k)) != capOf || e.count(`SELECT count(*) FROM inv_recog WHERE asset_id = ? AND kind = ?`, kept, string(k)) == 0 {
				t.Error("a merge must give the kept device the texts and their reading")
			}
			nw, err := e.svc.Split(e.ctx(), admin, kept, vmCard2)
			if err != nil {
				t.Fatal(err)
			}
			if e.count(`SELECT count(*) FROM inv_says WHERE asset_id = ?`, kept) != 0 || e.count(`SELECT count(*) FROM inv_recog WHERE asset_id = ?`, kept) != 0 {
				t.Error("a split leaves the card's texts or reading on the kept device")
			}
			if g := e.suggestions(nw); len(g) != 1 || g[0].SourceKind != string(k) {
				t.Errorf("a split gives the card's texts to its device: %+v", g)
			}
			e.tick(inventory.SaysTTL + time.Hour)
			if err := e.svc.PruneSays(e.ctx()); err != nil {
				t.Fatal(err)
			}
			if e.count(`SELECT count(*) FROM inv_says`) != 0 || e.count(`SELECT count(*) FROM inv_recog`) != 0 {
				t.Error("texts or readings outlive 30 days")
			}
			e.say(passiveSay(vmCard2, k, passiveTexts[k][0], e.now))
			if err := e.svc.DeleteDevice(e.ctx(), admin, nw, ""); err != nil {
				t.Fatal(err)
			}
			for _, tbl := range []string{"inv_says", "inv_recog"} {
				if n := e.count(`SELECT count(*) FROM ` + tbl); n != 0 {
					t.Errorf("%s keeps %d rows of a deleted device", tbl, n)
				}
			}
		})
	}
}

// A data update reads the kept passive texts again: a pass of a new revision gives every kind its reading back.
func TestPassiveKindsReadAgainAfterADataUpdate(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := e.nakedDevice(vmCard1, "192.0.2.10")
	for _, k := range passiveKept {
		e.say(passiveSay(vmCard1, k, passiveTexts[k][0], e.now))
	}
	want := e.count(`SELECT count(DISTINCT kind) FROM inv_recog WHERE asset_id = ?`, id)
	if want != len(passiveKept) {
		t.Fatalf("%d kinds read, want %d", want, len(passiveKept))
	}
	if err := e.db.Write(e.ctx(), func(tx dbTx) error {
		if _, err := tx.ExecContext(e.ctx(), `DELETE FROM inv_recog`); err != nil {
			return err
		}
		_, err := tx.ExecContext(e.ctx(), `INSERT INTO inv_recog_state (key, value, updated_at, updated_by) VALUES ('pass:says', 'old-revision', '2026-01-01T00:00:00.000Z', 'system')`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.RecogPass(e.ctx()); err != nil {
		t.Fatal(err)
	}
	if got := e.count(`SELECT count(DISTINCT kind) FROM inv_recog WHERE asset_id = ?`, id); got != want {
		t.Errorf("after the pass %d kinds are read, want %d", got, want)
	}
}

// The names a device gave itself never reach a kept text; a name that is its maker's ("MikroTik", the default name) stays, and the text
// is still read.
func TestOwnNamesNeverKept(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.suggestionsOnly() // the suggestion card itself: what Recog applies is TestRecog*, TestAppliedIdentity*
	e.record(dhcp(vmCard1, "192.0.2.10", "FPT")...)
	renamed := e.idOf("192.0.2.10")
	e.record(dhcp(vmCard2, "192.0.2.11", "MikroTik")...)
	plain := e.idOf("192.0.2.11")
	e.say(passiveSay(vmCard1, observe.SaysLLDP, "FPT RouterOS 7.25.2 (stable) 2026-11-20 11:11:10 RB760iGS", e.now),
		passiveSay(vmCard2, observe.SaysLLDP, "MikroTik RouterOS 7.25.2 (stable) 2026-11-20 11:11:10 RB760iGS", e.now))
	texts := func(id string) string {
		var s string
		if err := e.db.Reader().QueryRowContext(e.ctx(), `SELECT group_concat(text, '|') FROM inv_says WHERE asset_id = ?`, id).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	if got := texts(renamed); got != "- RouterOS 7.25.2 (stable) 2026-11-20 11:11:10 RB760iGS" {
		t.Errorf("renamed router kept %q", got)
	}
	if got := texts(plain); got != "MikroTik RouterOS 7.25.2 (stable) 2026-11-20 11:11:10 RB760iGS" {
		t.Errorf("a router named after its maker kept %q", got)
	}
	for _, id := range []string{renamed, plain} {
		if g := e.suggestions(id); len(g) != 1 || g[0].Vendor != "MikroTik" || g[0].Model != "RB760iGS" {
			t.Errorf("suggestions %+v", g)
		}
	}
	// a name heard from any source, in any kind of text the device says
	sw := "52:54:00:76:6d:55"
	e.record(dhcp(sw, "192.0.2.55", "office-sw1")...)
	swID := e.idOf("192.0.2.55")
	e.say(passiveSay(sw, observe.SaysSSDPServer, "Linux UPnP/1.0 office-sw1 Sonos/47.2-59120 (ZPS3)", e.now),
		passiveSay(sw, observe.SaysCDP, "office-sw1 Cisco IOS Software, Version 15.2(7)E3", e.now),
		passiveSay(sw, observe.SaysMDNS, "ty=office-sw1 Printer 2", e.now))
	e.say(observe.Says{Role: observe.SaysFromScan, Kind: observe.SaysHTTPServer, Device: swID, Text: "Acme httpd (office-sw1)", HeardAt: e.now})
	if n := e.count(`SELECT count(*) FROM inv_says WHERE lower(text) LIKE '%office-sw1%'`); n != 0 {
		t.Errorf("%d kept texts hold the device's own name: %q", n, texts(swID))
	}
	if n := e.count(`SELECT count(*) FROM inv_says WHERE asset_id = ?`, swID); n != 3 { // the mDNS row that held the name is dropped whole
		t.Errorf("%d texts kept, want 3: %q", n, texts(swID))
	}
}

// A printer's mDNS keys give its maker, model and kind for a person to confirm; a product key that names no known maker gives a model only.
func TestPassivePrinterSuggestion(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.suggestionsOnly() // the suggestion card itself: what Recog applies is TestRecog*, TestAppliedIdentity*
	id := e.nakedDevice(vmCard1, "192.0.2.10")
	e.say(passiveSay(vmCard1, observe.SaysMDNS, "usb_MFG=Brother", e.now), passiveSay(vmCard1, observe.SaysMDNS, "usb_MDL=HL-L2350DW series", e.now),
		passiveSay(vmCard1, observe.SaysMDNS, "ty=Brother HL-L2350DW series", e.now))
	g := e.suggestions(id)
	if len(g) != 1 || g[0].Vendor != "Brother" || g[0].Model != "HL-L2350DW" || g[0].Type != "printer" || g[0].Certainty >= 0.9 || g[0].SourceKind != "mdns" {
		t.Fatalf("%+v", g)
	}
	e.e1(id, g[0])
	d, err := e.svc.Detail(e.ctx(), id)
	if err != nil {
		t.Fatal(err)
	}
	if d.Asset.Vendor == nil || d.Asset.Vendor.Value != "Brother" || d.Asset.Model == nil || d.Asset.Model.Value != "HL-L2350DW" || d.Asset.Kind != "printer" {
		t.Errorf("confirmed: %+v %+v %s", d.Asset.Vendor, d.Asset.Model, d.Asset.Kind)
	}
	other := e.nakedDevice(vmCard2, "192.0.2.11")
	e.say(passiveSay(vmCard2, observe.SaysMDNS, "product=(LaserJet Pro M404-M405)", e.now))
	if g := e.suggestions(other); len(g) != 1 || g[0].Vendor != "" || g[0].Model != "LaserJet Pro M404-M405" || g[0].Type != "" {
		t.Errorf("a product key with no maker: %+v", g)
	}
}

// The SERVER line of a UPnP announcement is read like a web page's Server line: the hardware it names, as a suggestion from "its UPnP
// announcement".
func TestSSDPServerSuggestion(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := e.nakedDevice(vmCard1, "192.0.2.10")
	e.say(passiveSay(vmCard1, observe.SaysSSDPServer, "Linux UPnP/1.0 Sonos/47.2-59120 (ZPS3)", e.now))
	g := e.suggestions(id)
	if len(g) != 1 || g[0].SourceKind != "ssdpserver" || g[0].Vendor != "Sonos" || g[0].OS != "" || g[0].Certainty >= 0.9 {
		t.Errorf("%+v", g)
	}
	// software alone says nothing of the device
	e.say(passiveSay(vmCard2, observe.SaysSSDPServer, "Linux/3.14 UPnP/1.0 MiniUPnPd/2.2", e.now))
	if n := e.count(`SELECT count(*) FROM inv_recog WHERE kind = 'ssdpserver' AND asset_id <> ?`, id); n != 0 {
		t.Errorf("a software line gave a reading")
	}
	// the lines measured on a real network are kept as they were said: nothing in them names a machine
	for _, line := range []string{"HP-iLO-4/2.77 UPnP/1.0 HP-iLO/2.0", "Linux/3.10.104, UPnP/1.0, Portable SDK for UPnP devices/1.6.21"} {
		e.say(passiveSay(vmCard1, observe.SaysSSDPServer, line, e.now))
		if n := e.count(`SELECT count(*) FROM inv_says WHERE kind = 'ssdpserver' AND text = ?`, line); n != 1 {
			t.Errorf("%q was not kept as said", line)
		}
	}
	if strings.Contains(fmt.Sprint(g), "47.2") {
		t.Errorf("a version of the software line is shown: %+v", g)
	}
}

// An mDNS row is one value a person can set: a value that held an address, a name or a serial is dropped whole, never kept masked.
func TestMDNSRowWithAnIdentifierIsDropped(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.record(dhcp(vmCard1, "192.0.2.10", "anna-tv")...)
	id := e.idOf("192.0.2.10")
	before := e.svc.SaysStats().Dropped
	e.say(passiveSay(vmCard1, observe.SaysMDNS, "md=Anna kitchen 10.1.1.1", e.now), passiveSay(vmCard1, observe.SaysMDNS, "md=anna-tv", e.now),
		passiveSay(vmCard1, observe.SaysMDNS, "ty=Acme Printer S/N ABC123456789", e.now), passiveSay(vmCard1, observe.SaysMDNS, "md=Chromecast", e.now))
	if n := e.count(`SELECT count(*) FROM inv_says WHERE asset_id = ?`, id); n != 1 {
		t.Errorf("%d mDNS rows kept, want only md=Chromecast", n)
	}
	if got := e.svc.SaysStats().Dropped - before; got != 3 {
		t.Errorf("dropped %d, want 3", got)
	}
}

func (e *env) saysOf(id string) []string {
	e.t.Helper()
	rows, err := e.db.Reader().QueryContext(e.ctx(), `SELECT kind || ' ' || text || ' ' || first_seen || ' ' || last_seen FROM inv_says WHERE asset_id = ? ORDER BY kind, text`, id)
	if err != nil {
		e.t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			e.t.Fatal(err)
		}
		out = append(out, s)
	}
	return out
}

// A name learned after a text was kept (a host name heard later, a name a person gives, the names a merge brings) is masked in the
// texts kept before, with their heard times kept; an mDNS row that held it goes, and what was read is read again.
func TestLateNameMasksKeptTexts(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := e.nakedDevice(vmCard1, "192.0.2.10")
	first := e.now
	e.say(passiveSay(vmCard1, observe.SaysSSDPServer, "anna-tv Linux UPnP/1.0 Sonos/47.2-59120 (ZPS3)", e.now),
		passiveSay(vmCard1, observe.SaysMDNS, "md=anna-tv", e.now), passiveSay(vmCard1, observe.SaysMDNS, "md=Chromecast", e.now))
	if n := e.count(`SELECT count(*) FROM inv_says WHERE asset_id = ? AND text LIKE '%anna-tv%'`, id); n != 2 {
		t.Fatalf("control: before the name is known the texts hold it (%d)", n)
	}
	e.tick(time.Hour)
	e.record(dhcp(vmCard1, "192.0.2.10", "anna-tv")...)
	got := strings.Join(e.saysOf(id), "|")
	if strings.Contains(got, "anna-tv") {
		t.Errorf("a host name heard later stays in the kept texts: %s", got)
	}
	if !strings.Contains(got, "ssdpserver - Linux UPnP/1.0 Sonos/47.2-59120 (ZPS3) "+store.FormatTS(first)) || !strings.Contains(got, "mdns md=Chromecast") || strings.Count(got, "mdns") != 1 {
		t.Errorf("texts after the name: %s", got)
	}
	if g := e.suggestions(id); len(g) == 0 {
		t.Errorf("no suggestion after the texts were masked again")
	}

	// a name a person gives
	e.tick(time.Minute)
	e.say(passiveSay(vmCard1, observe.SaysSSDPServer, "Linux UPnP/1.0 Reception Display Sonos/47.2-59120 (ZPS3)", e.now))
	if err := e.rename(id, "Reception Display"); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(e.saysOf(id), "|"); strings.Contains(got, "Reception Display") {
		t.Errorf("a name a person gave stays in the kept texts: %s", got)
	}

	// a merge: the names of the device that joins mask the kept device's texts, and the reverse
	kept := e.nakedDevice("52:54:00:76:6d:71", "192.0.2.71")
	e.say(passiveSay("52:54:00:76:6d:71", observe.SaysLLDP, "hall-cam Lobby camera MikroTik RouterOS 7.25.2 (stable) RB760iGS", e.now))
	if err := e.rename(kept, "Front desk"); err != nil {
		t.Fatal(err)
	}
	e.record(dhcp("52:54:00:76:6d:72", "192.0.2.72", "hall-cam")...)
	gone := e.idOf("192.0.2.72")
	if err := e.rename(gone, "Lobby camera"); err != nil {
		t.Fatal(err)
	}
	e.say(passiveSay("52:54:00:76:6d:72", observe.SaysSSDPServer, "Lobby camera Linux UPnP/1.0 Sonos/47.2-59120 (ZPS3)", e.now))
	if err := e.svc.Merge(e.ctx(), admin, kept, gone); err != nil {
		t.Fatal(err)
	}
	got = strings.Join(e.saysOf(kept), "|")
	if strings.Contains(got, "hall-cam") || strings.Contains(got, "Lobby camera") {
		t.Errorf("a merge left a name of either device in the texts: %s", got)
	}
	if !strings.Contains(got, "lldp - - MikroTik RouterOS") { // the kept device's own name is "Front desk": "Lobby camera" comes only with the merge
		t.Errorf("texts after the merge: %s", got)
	}
}

// wrongRoleRows lists the kept rows whose role may not send their kind ("" when none).
func (e *env) wrongRoleRows() string {
	e.t.Helper()
	rows, err := e.db.Reader().QueryContext(e.ctx(), `SELECT kind, role FROM inv_says`)
	if err != nil {
		e.t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var bad []string
	for rows.Next() {
		var k, r string
		if err := rows.Scan(&k, &r); err != nil {
			e.t.Fatal(err)
		}
		if !observe.SaysAllowed(observe.SaysKind(k), observe.SaysRole(r)) {
			bad = append(bad, k+" from "+r)
		}
	}
	return strings.Join(bad, ", ")
}

// An LLDP text names the device by its chassis MAC; once a join has put that MAC on the device as its chassis mark (an observation,
// not a card of its own), the text still reaches the device, as an observation about the chassis MAC does.
func TestPassiveSaysReachTheDeviceByItsChassisMAC(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.record(seenAt(rtCard, rtMain, "edge-gw")...)
	id := e.idByMAC(rtCard)
	e.tick(time.Minute)
	e.record(lldp(rtBase, "edge-gw")...)
	if e.devices() != 1 {
		t.Fatalf("%d devices after the LLDP frame, want the router alone", e.devices())
	}
	text := "Juniper Networks, Inc. ex4200-48t Ethernet Switch, kernel JUNOS 15.1R7.9"
	e.say(passiveSay(rtBase, observe.SaysLLDP, text, e.now))
	if got := e.count(`SELECT count(*) FROM inv_says WHERE asset_id = ? AND kind = 'lldp'`, id); got != 1 {
		t.Errorf("LLDP texts on the router: %d, want 1", got)
	}
}
