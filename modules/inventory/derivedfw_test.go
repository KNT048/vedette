package inventory_test

import (
	"database/sql"
	"net/netip"
	"testing"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/modules/inventory"
)

const (
	grandstreamMAC = "00:0b:82:e1:cf:26" // an IEEE block of Grandstream Networks
	hikvisionMAC   = "bc:ba:c2:0d:d3:40"
	iloMAC         = "94:57:a5:68:6c:aa" // Hewlett Packard
)

func ipOf(mac string) netip.Addr { return netip.AddrFrom4([4]byte{192, 0, 2, mac[len(mac)-1]}) }

// announceFirmware records what a device's own frame says: its maker (the card's IEEE name), its model and the firmware text.
func announceFirmware(e *env, mac, maker, model, text string) {
	e.t.Helper()
	// a sighting at the device's address confirms the card (ip_mac), as an ARP or a scan does
	e.record(observe.Observation{AssetHint: observe.AssetHint{IP: ipOf(mac), MAC: mac}, Field: observe.MAC, Value: mac,
		Source: observe.Nmap, Confidence: 0.9})
	e.record(obsv(mac, observe.MAC, mac, observe.Passive, 0.9), obsv(mac, observe.Vendor, maker, observe.Passive, 0.4),
		obsv(mac, observe.Model, model, observe.Passive, 0.5), obsv(mac, observe.OS, text, observe.Passive, 0.5))
}

// A device that announces "<maker> <model> firmware <version>" on its maker's card has that firmware as a software line of its own,
// whatever the maker: no row of network-os.json names a Grandstream phone, and the statement is read for the maker and model its
// record gives. The matcher reads the same statement (MatchDevice.StatedOS, Model, MAC).
func TestDerivedFirmwareIsALineOnTheMakersCard(t *testing.T) {
	e := newEnv(t)
	announceFirmware(e, grandstreamMAC, "Grandstream Networks, Inc.", "GXP1610", "Grandstream GXP1610 firmware 1.0.4.152")
	announceFirmware(e, hikvisionMAC, "Hangzhou Hikvision Digital Technology Co.,Ltd.", "DS-2CD2423G0-IW", "Hikvision firmware V5.5.83 build 190221")
	for mac, want := range map[string]struct{ product, version string }{
		grandstreamMAC: {"GXP1610 firmware", "1.0.4.152"},
		hikvisionMAC:   {"DS-2CD2423G0-IW firmware", "V5.5.83 build 190221"},
	} {
		id := e.idByMAC(mac)
		m, ok, err := e.svc.MatchInput(e.ctx(), id)
		if err != nil || !ok {
			t.Fatalf("%s: %v %v", mac, ok, err)
		}
		if len(m.StatedOS) != 1 {
			t.Errorf("%s: stated %v", mac, m.StatedOS)
		}
		if len(m.Software) != 1 || m.Software[0].Product != want.product || m.Software[0].Version != want.version {
			t.Errorf("%s: software %+v, want %s %s", mac, m.Software, want.product, want.version)
		}
	}
}

// A frame names any MAC: a firmware text on a card of another maker counts for no line.
func TestDerivedFirmwareNeedsTheMakersCard(t *testing.T) {
	e := newEnv(t)
	announceFirmware(e, vmwareMAC, "Grandstream Networks, Inc.", "GXP1610", "Grandstream GXP1610 firmware 1.0.4.152")
	id := e.idByMAC(vmwareMAC)
	m, ok, err := e.svc.MatchInput(e.ctx(), id)
	if err != nil || !ok {
		t.Fatalf("%v %v", ok, err)
	}
	if len(m.StatedOS) != 0 || len(m.Software) != 0 {
		t.Errorf("a card of another maker vouched: stated %v software %+v", m.StatedOS, m.Software)
	}
}

// One firmware is one line: a device whose page says the same firmware in a CPE (nmap's reading of an iLO) gets no second line from
// its own announcement.
func TestDerivedFirmwareIsNoSecondLine(t *testing.T) {
	e := newEnv(t)
	ip := ipOf(iloMAC)
	announceFirmware(e, iloMAC, "Hewlett Packard", "iLO 4", "HPE iLO 4 firmware 2.77")
	h := observe.AssetHint{IP: ip, MAC: iloMAC}
	e.record(observe.Observation{AssetHint: h, Field: observe.OS, Value: "HPE iLO 4 firmware 2.77", Source: observe.Nmap, Confidence: 0.95})
	if err := e.svc.ReplaceSoftware(e.ctx(), observe.AssetHint{IP: ip}, observe.Nmap, nil, []observe.Software{{Display: "HPE iLO 4 firmware",
		Vendor: "hp", Product: "integrated lights-out 4 firmware", Version: "2.77", CPE: "cpe:2.3:o:hp:integrated_lights-out_4_firmware:2.77:*:*:*:*:*:*:*",
		Confidence: 0.95}}); err != nil {
		t.Fatal(err)
	}
	announceFirmware(e, iloMAC, "Hewlett Packard", "iLO 4", "HPE iLO 4 firmware 2.77") // the sync that reads both
	id := e.idByMAC(iloMAC)
	list, _ := shown(e, id)
	if len(list) != 1 || list[0] != "integrated lights-out 4 firmware" {
		t.Errorf("software %v, want the one line the page gave", list)
	}
}

// A statement stored by a build that read no line from it (the phone's announcement before a device's own firmware was a line) is a
// line once a build that reads it starts, without waiting for the device to speak again: the catalogue pass reads every device's
// statement again (INV-58) and announces the device to findings. A second pass over the same catalogue moves nothing.
func TestDerivedFirmwareOfAStoredStatementIsALineAfterAnUpdate(t *testing.T) {
	e := newEnv(t)
	announceFirmware(e, grandstreamMAC, "Grandstream Networks, Inc.", "GXP1610", "Grandstream GXP1610 firmware 1.0.4.152")
	id := e.idByMAC(grandstreamMAC)
	if err := e.svc.ReidentifyLines(e.ctx()); err != nil {
		t.Fatal(err)
	}
	// the box as an earlier build left it: the announcement stored, no line, the lines identified under another catalogue
	if err := e.db.Write(e.ctx(), func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(e.ctx(), `DELETE FROM inv_software WHERE asset_id = ?`, id); err != nil {
			return err
		}
		_, err := tx.ExecContext(e.ctx(), `UPDATE inv_catalogue_pass SET revision = 'an-older-catalogue'`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM inv_software WHERE asset_id = ?`, id); n != 0 {
		t.Fatalf("%d lines left: the test proves nothing", n)
	}
	e.ev.reset()
	if err := e.svc.ReidentifyLines(e.ctx()); err != nil {
		t.Fatal(err)
	}
	m, ok, err := e.svc.MatchInput(e.ctx(), id)
	if err != nil || !ok {
		t.Fatalf("%v %v", ok, err)
	}
	if len(m.Software) != 1 || m.Software[0].Product != "GXP1610 firmware" || m.Software[0].Version != "1.0.4.152" {
		t.Errorf("software %+v, want the phone's firmware line", m.Software)
	}
	if sw := e.ev.named(inventory.EventSoftwareChanged); len(sw) != 1 || sw[0].Data.(inventory.AssetEvent).AssetID != id {
		t.Errorf("software changed %+v, want one for the phone", sw)
	}
	e.ev.reset()
	if err := e.db.Write(e.ctx(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(e.ctx(), `UPDATE inv_catalogue_pass SET revision = 'an-older-catalogue'`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.ReidentifyLines(e.ctx()); err != nil {
		t.Fatal(err)
	}
	if sw := e.ev.named(inventory.EventSoftwareChanged); len(sw) != 0 {
		t.Errorf("a pass with the line in place announced %+v", sw)
	}
}
