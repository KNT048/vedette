package inventory_test

import (
	"context"
	"database/sql"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/apierr"
	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/modules/inventory"
)

// manual runs AddManualDevice in a caller transaction, as feeds does.
func (e *env) manual(d inventory.ManualDevice, fail bool) error {
	e.t.Helper()
	err := e.db.Write(e.ctx(), func(tx *sql.Tx) error {
		if _, err := e.svc.AddManualDevice(e.ctx(), tx, "admin@acme.example", d); err != nil {
			return err
		}
		if fail {
			return errors.New("the caller's own write failed")
		}
		return nil
	})
	return err
}

func TestAddManualDeviceCommitsWithTheCallerAndAnnouncesAfterIt(t *testing.T) {
	t.Parallel()
	kev := fakeKEV{cves: map[string][]string{"fortinet|fortios": {"CVE-2024-0001"}}}
	e := newEnv(t, withKEV(kev))
	d := inventory.ManualDevice{Kind: "firewall", Vendor: "Fortinet", Product: "FortiOS", Display: "FortiGate firewall (FortiOS)", Key: "fortinet|fortios"}
	if err := e.manual(d, false); err != nil {
		t.Fatal(err)
	}
	list, err := e.svc.Devices(e.ctx())
	if err != nil || len(list.Items) != 1 {
		t.Fatalf("devices: %v %v", list.Items, err)
	}
	dev := list.Items[0]
	if dev.Origin != "manual" || !dev.Approved || dev.Kind != "firewall" || len(dev.Software) != 1 || dev.Software[0].Display != "FortiGate firewall (FortiOS)" || dev.FirstScanAt != nil {
		t.Errorf("device %+v", dev)
	}
	if !slices.Contains(e.auditActions(), "inventory.add_manual") {
		t.Errorf("audit %v", e.auditActions())
	}
	if n, m := len(e.ev.named(inventory.EventAssetUpdated)), e.ev.named(inventory.EventSoftwareChanged); n != 1 || len(m) != 1 || m[0].Data.(inventory.AssetEvent).AssetID != dev.ID {
		t.Errorf("events: updated %d, software changed %v", n, m)
	}
}

func TestAddManualDeviceRollsBackWithTheCaller(t *testing.T) {
	t.Parallel()
	e := newEnv(t, withKEV(fakeKEV{cves: map[string][]string{"fortinet|fortios": {"CVE-2024-0001"}}}))
	d := inventory.ManualDevice{Vendor: "Fortinet", Product: "FortiOS", Key: "fortinet|fortios"}
	if err := e.manual(d, true); err == nil {
		t.Fatal("the caller failed and the transaction committed")
	}
	if n := e.count(`SELECT count(*) FROM inv_asset`) + e.count(`SELECT count(*) FROM inv_software`) + e.count(`SELECT count(*) FROM core_audit`); n != 0 {
		t.Errorf("%d rows survived the rollback", n)
	}
	if len(e.ev.events) != 0 {
		t.Errorf("events of a rolled-back change: %v", e.ev.events)
	}
}

// The same checks as the normal add: a bad key, a bad kind hint, a name with markup, a long typed name.
func TestAddManualDeviceChecksLikeTheNormalAdd(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	if err := e.manual(inventory.ManualDevice{Vendor: "Fortinet", Product: "FortiOS", Key: "fortinet|other"}, false); err == nil {
		t.Error("a key that is not the product's was accepted")
	}
	if err := e.manual(inventory.ManualDevice{Vendor: "<b>x</b>", Product: "y", Key: "<b>x</b>|y"}, false); err == nil {
		t.Error("markup in the vendor was accepted")
	}
	if n := e.count(`SELECT count(*) FROM inv_asset`); n != 0 {
		t.Fatalf("%d devices after refusals", n)
	}
	// a display name with markup is not used: the device is named after its product
	if err := e.manual(inventory.ManualDevice{Vendor: "Acme", Product: "Box", Display: "<script>", Key: "acme|box"}, false); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM inv_software WHERE display = 'Acme Box'`); n != 1 {
		t.Errorf("software display: %d rows named after the product", n)
	}
	// a kind that is not one of ours is ignored, not an error; the product's own kind applies
	if err := e.manual(inventory.ManualDevice{Kind: "toaster", Vendor: "MikroTik", Product: "RouterOS", Key: "mikrotik|routeros"}, false); err != nil { //nolint:misspell // RouterOS is the product name
		t.Fatal(err)
	}
	// a long name is fine only for an exact pair of the KEV list (data of the CISA list, not typed)
	long := "Adaptive Security Appliance (ASA) and Firepower Threat Defense (FTD)"
	if err := e.manual(inventory.ManualDevice{Vendor: "Cisco", Product: long + " and more words to pass sixty-four characters of text", Key: "cisco|" + long + " and more words to pass sixty-four characters of text"}, false); err == nil {
		t.Error("a long product that is not in the KEV list was accepted")
	}
	if err := e.manual(inventory.ManualDevice{Kind: "firewall", Vendor: "Cisco", Product: long, Key: "cisco|adaptive security appliance (asa) and firepower threat defense (ftd)"}, false); err != nil {
		t.Errorf("a KEV pair longer than 64 characters: %v", err)
	}
}

func TestDevicesRunningYesMaybeNo(t *testing.T) {
	t.Parallel()
	e := newEnv(t, withKEV(fakeKEV{cves: map[string][]string{}}))
	fg := e.addDevice(inventory.AddInput{CatalogID: "fortigate", Version: "7.2.5", IP: "192.168.30.1", Name: "fw1"})
	e.addDevice(inventory.AddInput{CatalogID: "mikrotik-routeros", IP: "192.168.30.2"}) //nolint:misspell // RouterOS is the product name
	q := []inventory.ProductQuery{{Vendor: "Fortinet", Product: "FortiOS"}, {Vendor: "Fortinet", Product: "Multiple Products"}, {Vendor: "MikroTik", Product: "RouterOS"}, {Vendor: "QNAP", Product: "QTS"}}
	got, err := e.svc.DevicesRunning(e.ctx(), q)
	if err != nil {
		t.Fatal(err)
	}
	if m := got["fortinet|fortios"]; len(m) != 1 || m[0].ID != fg || !m[0].Exact || m[0].Display != "FortiGate" || m[0].IP != "192.168.30.1" || m[0].Hostname == nil || *m[0].Hostname != "fw1" {
		t.Errorf("fortios: %+v", m)
	}
	if m := got["fortinet|multiple products"]; len(m) != 1 || m[0].ID != fg || m[0].Exact {
		t.Errorf("multiple products by vendor only must be maybe: %+v", m)
	}
	if m := got["mikrotik|routeros"]; len(m) != 1 || !m[0].Exact { //nolint:misspell // RouterOS is the product name
		t.Errorf("routeros: %+v", m) //nolint:misspell // RouterOS is the product name
	}
	if _, ok := got["qnap|qts"]; ok {
		t.Errorf("a product no device runs has an entry: %+v", got["qnap|qts"])
	}
	// "I have it" for Multiple products declares a device that runs it for sure
	if err := e.manual(inventory.ManualDevice{Vendor: "Fortinet", Product: "Multiple Products", Key: "fortinet|multiple products"}, false); err != nil {
		t.Fatal(err)
	}
	got, _ = e.svc.DevicesRunning(e.ctx(), q[1:2])
	m := got["fortinet|multiple products"]
	if len(m) != 2 || !m[0].Exact || m[1].Exact || m[1].ID != fg {
		t.Errorf("after I have it: %+v (the declared device is yes, the firewall maybe)", m)
	}
}

// A firewall test: the CVE page named an Ubuntu box's match "3cpio" because the device's first
// software row by name was shown; the row that carries the product's key is named, and a package of another name never matches.
func TestDevicesRunningNamesTheMatchingSoftware(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	hint := observe.AssetHint{IP: netip.MustParseAddr("192.0.2.60")}
	sightedBy(t.Context(), t, e.svc, hint, observe.Osquery)
	if err := e.svc.ReplaceSoftware(e.ctx(), hint, observe.Osquery, nil, []observe.Software{
		{Display: "3cpio", Vendor: "3cpio", Product: "3cpio", Version: "0.5.1", Confidence: 0.95, Packaged: true},
		{Display: "OpenSSH", Vendor: "OpenBSD", Product: "OpenSSH", Version: "9.6p1", KevKeys: []string{"openbsd|openssh"}, Confidence: 0.95, Packaged: true},
	}); err != nil {
		t.Fatal(err)
	}
	got, err := e.svc.DevicesRunning(e.ctx(), []inventory.ProductQuery{{Vendor: "OpenBSD", Product: "OpenSSH"}, {Vendor: "3cpio", Product: "OpenSSH"}})
	if err != nil {
		t.Fatal(err)
	}
	if m := got["openbsd|openssh"]; len(m) != 1 || !m[0].Exact || m[0].Display != "OpenSSH" {
		t.Errorf("openssh: %+v, want the device once, exact, named by its OpenSSH row (not 3cpio)", m)
	}
	if m, ok := got["3cpio|openssh"]; ok {
		t.Errorf("a key no row carries matched: %+v", m)
	}
}

func TestMatchInputAndDeviceRefs(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := e.addDevice(inventory.AddInput{CatalogID: "fortigate", Version: "7.2.5", IP: "192.168.30.1"})
	d, ok, err := e.svc.MatchInput(e.ctx(), id)
	if err != nil || !ok || d.Name != "FortiGate" /* a hand-added device is named after its product */ || len(d.Software) != 1 || d.Software[0].Version != "7.2.5" || !slices.Contains(d.Software[0].KevKeys, "fortinet|fortios") {
		t.Fatalf("MatchInput: %+v %v %v", d, ok, err)
	}
	if _, ok, err = e.svc.MatchInput(e.ctx(), "nope"); ok || err != nil {
		t.Errorf("unknown device: %v %v", ok, err)
	}
	refs, err := e.svc.DeviceRefs(e.ctx(), []string{id, "nope"})
	if err != nil || len(refs) != 1 || refs[id].Display != "FortiGate" || refs[id].Kind != "firewall" || refs[id].Hostname != nil {
		t.Errorf("DeviceRefs: %+v %v", refs, err)
	}
	if refs, _ = e.svc.DeviceRefs(e.ctx(), nil); len(refs) != 0 {
		t.Errorf("no ids: %v", refs)
	}
}

// INV-38, review r1 L2 of #955: an ignored device is out of AssetIDs and MatchInput but still in DeviceRefs. Findings' reconcile
// asks DeviceRefs (as Assets) before it deletes the findings of a device missing from AssetIDs; when the ignored list could not be
// read, this answer is all that keeps an ignored device's findings and the decisions on them.
func TestDeviceRefsKeepsAnIgnoredDevice(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := e.addDevice(inventory.AddInput{CatalogID: "fortigate", Version: "7.2.5", IP: "192.168.30.1"})
	if err := e.svc.SetIgnored(e.ctx(), "it@acme.example", id, true); err != nil {
		t.Fatal(err)
	}
	if ids, err := e.svc.AssetIDs(e.ctx()); err != nil || slices.Contains(ids, id) {
		t.Fatalf("AssetIDs = %v, %v: an ignored device is out", ids, err)
	}
	refs, err := e.svc.DeviceRefs(e.ctx(), []string{id})
	if err != nil || refs[id].ID != id {
		t.Fatalf("DeviceRefs = %+v, %v: an ignored device must be present", refs, err)
	}
}

// The OS a device states over SNMP is its SNMPOS for findings, even when nmap's guess wins the OS field; StatedOS is only what it
// announces itself on the network (none here); DeviceRefs says whether a device is approved (sensor-active sends SNMP credentials
// to approved devices only).
func TestSNMPStatedOSAndApproval(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ip := netip.MustParseAddr("192.168.30.47")
	at := time.Date(2026, 11, 13, 8, 0, 0, 0, time.UTC)
	for i, o := range []observe.Observation{
		{Field: observe.OS, Value: "Juniper JUNOS 10.4R1.9 (EX4200 switch)", Source: observe.Nmap, Confidence: 0.9},
		{Field: observe.OS, Value: "JUNOS 15.1R7.9", Source: observe.SNMP, Confidence: 0.9},
		{Field: observe.Model, Value: "EX4200-48T", Source: observe.SNMP, Confidence: 0.9},
	} {
		o.AssetHint, o.SeenAt = observe.AssetHint{IP: ip}, at.Add(time.Duration(i)*time.Minute)
		if err := e.svc.Record(e.ctx(), []observe.Observation{o}); err != nil {
			t.Fatal(err)
		}
	}
	addrs, err := e.svc.AddressMap(e.ctx())
	if err != nil {
		t.Fatal(err)
	}
	id := addrs[ip.String()]
	d, ok, err := e.svc.MatchInput(e.ctx(), id)
	if err != nil || !ok || len(d.StatedOS) != 0 || d.SNMPOS != "JUNOS 15.1R7.9" || d.AgentOS != "" || d.Model != "EX4200-48T" { // SNMPOS is the SNMP read only
		t.Fatalf("MatchInput: %+v %v %v", d, ok, err)
	}
	refs, err := e.svc.DeviceRefs(e.ctx(), []string{id})
	if err != nil || refs[id].Approved {
		t.Fatalf("a discovered device is approved: %+v %v", refs, err)
	}
}

// SNMPOSAt and an announced OS's At are when the device last stated its OS: a repeat of the same SNMP answer moves SNMPOSAt forward;
// an LLDP announcement on the vendor's card confirmed at the device's address gives an announced OS with its time, and no SNMPOSAt.
func TestMatchInputStatedOSTimes(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	at := time.Date(2026, 11, 9, 6, 0, 0, 0, time.UTC) // before the env clock (a later time is clamped to it)
	snmp, lldp := netip.MustParseAddr("192.168.30.60"), netip.MustParseAddr("192.168.30.61")
	card := observe.AssetHint{IP: lldp, MAC: "3c:8a:b0:9c:85:ff"} // Juniper Networks, confirmed at its address
	for _, o := range []observe.Observation{
		{AssetHint: observe.AssetHint{IP: snmp}, Field: observe.OS, Value: "JUNOS 15.1R7.9", Source: observe.SNMP, Confidence: 0.9, SeenAt: at},
		{AssetHint: observe.AssetHint{IP: snmp}, Field: observe.OS, Value: "JUNOS 15.1R7.9", Source: observe.SNMP, Confidence: 0.9, SeenAt: at.Add(time.Hour)},
		{AssetHint: card, Field: observe.MAC, Value: card.MAC, Source: observe.Nmap, Confidence: 0.9, SeenAt: at.Add(time.Hour)},
		{AssetHint: observe.AssetHint{IP: lldp}, Field: observe.OS, Value: "JUNOS 15.1R7.9", Source: observe.Passive, Confidence: 0.8, SeenAt: at.Add(2 * time.Hour)},
	} {
		if err := e.svc.Record(e.ctx(), []observe.Observation{o}); err != nil {
			t.Fatal(err)
		}
	}
	addrs, err := e.svc.AddressMap(e.ctx())
	if err != nil {
		t.Fatal(err)
	}
	d, ok, err := e.svc.MatchInput(e.ctx(), addrs[snmp.String()])
	if err != nil || !ok || d.SNMPOSAt != "2026-11-09T07:00:00.000Z" || len(d.StatedOS) != 0 {
		t.Fatalf("SNMP device: StatedOS %v SNMPOSAt %q %v %v", d.StatedOS, d.SNMPOSAt, ok, err)
	}
	d, ok, err = e.svc.MatchInput(e.ctx(), addrs[lldp.String()])
	if err != nil || !ok || len(d.StatedOS) != 1 || d.StatedOS[0].At != "2026-11-09T08:00:00.000Z" || d.SNMPOSAt != "" {
		t.Fatalf("LLDP device: StatedOS %v SNMPOSAt %q %v %v", d.StatedOS, d.SNMPOSAt, ok, err)
	}
}

// AgentOS is the OS the agent itself reported, empty on a device only nmap guessed, and still the agent's
// when another source's value wins the OS field.
func TestMatchInputAgentOS(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	at := time.Date(2026, 11, 15, 8, 0, 0, 0, time.UTC)
	guessed, agent := netip.MustParseAddr("192.168.30.50"), netip.MustParseAddr("192.168.30.51")
	for i, o := range []observe.Observation{
		{AssetHint: observe.AssetHint{IP: guessed}, Field: observe.OS, Value: "Ubuntu 24.04", Source: observe.Nmap, Confidence: 0.9},
		{AssetHint: observe.AssetHint{IP: agent}, Field: observe.OS, Value: "Alpine Linux v3.23", Source: observe.Agent, Confidence: 0.95},
	} {
		o.SeenAt = at.Add(time.Duration(i) * time.Minute)
		if err := e.svc.Record(e.ctx(), []observe.Observation{o}); err != nil {
			t.Fatal(err)
		}
	}
	addrs, err := e.svc.AddressMap(e.ctx())
	if err != nil {
		t.Fatal(err)
	}
	for ip, want := range map[netip.Addr]string{guessed: "", agent: "Alpine Linux v3.23"} {
		d, ok, err := e.svc.MatchInput(e.ctx(), addrs[ip.String()])
		if err != nil || !ok || d.AgentOS != want {
			t.Fatalf("%s: AgentOS %q, want %q (%v %v)", ip, d.AgentOS, want, ok, err)
		}
	}
}

// Review #715 M4, the union guard: a device is never-touch while ANY trusted observation says router or firewall. SNMP outranks
// nmap and so can change the current kind, but it only ever adds a device to the list: (a) an on-path host answering a router's SNMP
// read as a printer does not take the router off it; (b) an approved PC whose SNMP answer says firewall is added (more protection).
func TestNeverTouchIsTheUnionOfTrustedKinds(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	rec := func(ip, mac, kind string, src observe.Source) {
		h := observe.AssetHint{IP: netip.MustParseAddr(ip), MAC: mac}
		if err := e.svc.Record(e.ctx(), []observe.Observation{
			{AssetHint: h, Field: observe.MAC, Value: mac, Source: src, Confidence: 0.9},
			{AssetHint: h, Field: observe.Kind, Value: kind, Source: src, Confidence: 0.9},
		}); err != nil {
			t.Fatal(err)
		}
	}
	gateways := func() map[string]inventory.KindDevice {
		l, err := e.svc.DevicesOfKind(e.ctx(), []string{"router", "firewall"})
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]inventory.KindDevice{}
		for _, d := range l {
			if d.TrustedKind() {
				out[d.IP] = d
			}
		}
		return out
	}
	approve := func(ip string) {
		addrs, err := e.svc.AddressMap(e.ctx())
		if err != nil {
			t.Fatal(err)
		}
		if err := e.svc.Approve(e.ctx(), "admin@acme.example", addrs[ip]); err != nil {
			t.Fatal(err)
		}
	}
	// (a) the inner router, approved, typed router by nmap; then an SNMP answer says printer and wins the current kind
	rec("192.168.10.1", "02:01:01:01:01:01", "router", observe.Nmap)
	approve("192.168.10.1")
	rec("192.168.10.1", "02:01:01:01:01:01", "printer", observe.SNMP)
	if d, ok := gateways()["192.168.10.1"]; !ok || d.Kind != "router" || d.KindSource != "nmap" {
		t.Errorf("the router left the never-touch list when SNMP said printer: %+v %v", d, ok)
	}
	// (b) an approved PC (kind from osquery) whose SNMP answer says firewall: listed, the agent's kind stays current
	rec("192.168.10.50", "02:50:50:50:50:50", "pc", observe.Agent)
	approve("192.168.10.50")
	rec("192.168.10.50", "02:50:50:50:50:50", "firewall", observe.SNMP)
	if d, ok := gateways()["192.168.10.50"]; !ok || d.Kind != "firewall" || d.KindSource != "snmp" {
		t.Errorf("an approved device SNMP calls a firewall is not never-touch: %+v %v", d, ok)
	}
	// a person's explicit choice wins over older machine claims: an approved device SNMP calls a router, then a person sets printer:
	// off the list; an SNMP router read after that choice puts it back
	rec("192.168.10.70", "02:70:70:70:70:70", "router", observe.SNMP)
	approve("192.168.10.70")
	if _, ok := gateways()["192.168.10.70"]; !ok {
		t.Fatal("an approved SNMP router is not never-touch")
	}
	addrs, err := e.svc.AddressMap(e.ctx())
	if err != nil {
		t.Fatal(err)
	}
	e.tick(time.Minute)
	printer := "printer"
	if err := e.svc.PatchDevice(e.ctx(), "admin@acme.example", addrs["192.168.10.70"], inventory.Patch{Kind: &printer}); err != nil {
		t.Fatal(err)
	}
	if d, ok := gateways()["192.168.10.70"]; ok {
		t.Errorf("a person set printer after the SNMP router and it is still never-touch: %+v", d)
	}
	e.tick(time.Minute)
	rec("192.168.10.70", "02:70:70:70:70:70", "router", observe.SNMP)
	if d, ok := gateways()["192.168.10.70"]; !ok || d.KindSource != "snmp" {
		t.Errorf("an SNMP router read after the person's printer does not put it back: %+v %v", d, ok)
	}
	// an SNMP or nmap claim of a device nobody approved adds nothing
	rec("192.168.10.60", "02:60:60:60:60:60", "pc", observe.Agent)
	rec("192.168.10.60", "02:60:60:60:60:60", "router", observe.SNMP)
	if d, ok := gateways()["192.168.10.60"]; ok {
		t.Errorf("an unapproved device's SNMP router claim is trusted: %+v", d)
	}
}

func TestHasDevice(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	if ok, err := e.svc.HasDevice(e.ctx(), []string{"firewall", "router"}, "fortinet"); ok || err != nil {
		t.Fatalf("empty inventory: %v %v", ok, err)
	}
	e.addDevice(inventory.AddInput{CatalogID: "fortigate"})
	e.addDevice(inventory.AddInput{Vendor: "Synology", Product: "DiskStation Manager"}) // a NAS is not a firewall
	for vendor, want := range map[string]bool{"fortinet": true, "Fortinet": true, "mikrotik": false, "synology": false, "": false} {
		if ok, err := e.svc.HasDevice(e.ctx(), []string{"firewall", "router"}, vendor); ok != want || err != nil {
			t.Errorf("HasDevice(%q) = %v, %v; want %v", vendor, ok, err, want)
		}
	}
}

func TestRematch(t *testing.T) {
	t.Parallel()
	kev := fakeKEV{cves: map[string][]string{"fortinet|fortios": {"CVE-2024-0001", "CVE-2024-0002"}, "mikrotik|routeros": {"CVE-2024-0003"}}} //nolint:misspell // RouterOS is the product name
	e := newEnv(t)                                                                                                                            // no KEV yet: the devices are added without matches
	e.addDevice(inventory.AddInput{CatalogID: "fortigate"})
	if n, err := e.svc.RematchAll(e.ctx()); n != 0 || err != nil {
		t.Fatalf("without KEV: %d %v", n, err)
	}
	e = newEnv(t, withKEV(kev))
	fg := e.addDevice(inventory.AddInput{CatalogID: "fortigate"})
	rt := e.addDevice(inventory.AddInput{CatalogID: "mikrotik-routeros", IP: "192.168.30.2"}) //nolint:misspell // RouterOS is the product name
	e.addDevice(inventory.AddInput{Vendor: "Synology", Product: "DiskStation Manager", IP: "192.168.30.5"})
	e.ev.reset()
	n, err := e.svc.RematchAll(e.ctx())
	if err != nil || n != 2 {
		t.Fatalf("RematchAll = %d, %v; want 2 (one per matching device, review H3)", n, err)
	}
	got := map[string][]string{}
	for _, ev := range e.ev.named(inventory.EventMatchChanged) {
		m := ev.Data.(inventory.MatchEvent)
		got[m.AssetID] = append(got[m.AssetID], m.CVE)
	}
	if !slices.Equal(got[fg], []string{"CVE-2024-0001"}) || !slices.Equal(got[rt], []string{"CVE-2024-0003"}) || len(got) != 2 {
		t.Errorf("events %v", got)
	}
	// review H3: an NVD update of a few CVEs reaches only their devices, each once
	e.ev.reset()
	refs := []inventory.KevRef{{CVE: "CVE-2024-0002", Vendor: "Fortinet", Product: "FortiOS"}, {CVE: "CVE-2024-0001", Vendor: "Fortinet", Product: "FortiOS"}, {CVE: "CVE-2024-0099", Vendor: "Nobody", Product: "Nothing"}}
	if n, err = e.svc.RematchMany(e.ctx(), refs); err != nil || n != 1 {
		t.Fatalf("RematchMany = %d, %v", n, err)
	}
	if ev := e.ev.named(inventory.EventMatchChanged); len(ev) != 1 || ev[0].Data.(inventory.MatchEvent) != (inventory.MatchEvent{AssetID: fg, CVE: "CVE-2024-0001", Basis: "product"}) {
		t.Errorf("events %v", ev)
	}
	// one new CVE of FortiOS reaches the devices that run it only
	e.ev.reset()
	if n, err = e.svc.RematchCVE(e.ctx(), "CVE-2024-0009", "Fortinet", "FortiOS"); err != nil || n != 1 {
		t.Fatalf("RematchCVE = %d, %v", n, err)
	}
	if ev := e.ev.named(inventory.EventMatchChanged); len(ev) != 1 || ev[0].Data.(inventory.MatchEvent) != (inventory.MatchEvent{AssetID: fg, CVE: "CVE-2024-0009", Basis: "product"}) {
		t.Errorf("events %v", ev)
	}
	// a CVE of "Multiple products" reaches every device with software of the vendor
	if n, _ = e.svc.RematchCVE(e.ctx(), "CVE-2024-0010", "Fortinet", "Multiple Products"); n != 1 {
		t.Errorf("multiple products: %d", n)
	}
	if n, _ = e.svc.RematchCVE(e.ctx(), "CVE-2024-0011", "Nobody", "Nothing"); n != 0 {
		t.Errorf("unknown product: %d", n)
	}
}

// DevicesOfKind is the uncapped read the never-touch list needs: devices of the kinds asked, the id, the addresses and the host name,
// beyond the MaxListed rows that Devices stops at; an empty kinds is an empty answer; a read that fails is an error, never a short list.
func TestDevicesOfKindIsUncapped(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	if l, err := e.svc.DevicesOfKind(e.ctx(), []string{"firewall", "router"}); len(l) != 0 || err != nil {
		t.Fatalf("empty inventory: %v %v", l, err)
	}
	fw := e.addDevice(inventory.AddInput{CatalogID: "fortigate", IP: "192.168.10.1"})
	e.addDevice(inventory.AddInput{Vendor: "Synology", Product: "DiskStation Manager", IP: "192.168.10.21"}) // a NAS
	e.exec(`UPDATE inv_asset SET mac = 'aa:bb:cc:dd:ee:ff' WHERE id = ?`, fw)
	l, err := e.svc.DevicesOfKind(e.ctx(), []string{"firewall", "router"})
	if err != nil || len(l) != 1 || l[0].ID != fw || l[0].IP != "192.168.10.1" || l[0].MAC == nil || *l[0].MAC != "aa:bb:cc:dd:ee:ff" || l[0].Kind != "firewall" {
		t.Fatalf("firewall: %+v, %v", l, err)
	}
	if l, err := e.svc.DevicesOfKind(e.ctx(), nil); len(l) != 0 || err != nil {
		t.Fatalf("no kinds: %v %v", l, err)
	}
	e.exec(`WITH RECURSIVE c(n) AS (SELECT 0 UNION ALL SELECT n + 1 FROM c WHERE n < ?)
INSERT INTO inv_asset (id, kind, origin, first_seen, last_seen) SELECT 'bulk-' || n, 'router', 'manual', '2026-11-09T10:00:00.000Z', '2026-11-09T10:00:00.000Z' FROM c`, inventory.MaxListed+99)
	l, err = e.svc.DevicesOfKind(e.ctx(), []string{"router", "firewall"})
	if err != nil || len(l) != inventory.MaxListed+100+1 {
		t.Fatalf("%d devices, want %d (no cap): %v", len(l), inventory.MaxListed+101, err)
	}
	if !slices.ContainsFunc(l, func(d inventory.KindDevice) bool { return d.ID == fw }) {
		t.Fatal("the oldest firewall dropped out of the answer")
	}
	for _, d := range l {
		if d.ID != fw && (d.IP != "—" || d.MAC != nil) {
			t.Fatalf("a device without addresses: %+v", d)
		}
	}
	ctx, cancel := context.WithCancel(e.ctx())
	cancel()
	if l, err := e.svc.DevicesOfKind(ctx, []string{"router"}); err == nil || l != nil {
		t.Fatalf("a failed read answered %d devices without an error", len(l))
	}
}

// The never-touch gateway list takes a device whose kind a person or an agent set, or an approved device whose kind SNMP or
// nmap set. A kind only a passive frame claimed is never enough (even when the device is approved and a later LLDP frame relabels it
// router), and an unapproved device's nmap kind is not either (nmap runs in the untrusted scan container and the target shapes its answer).
func TestDevicesOfKindTellsWhereTheKindCame(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	recKind := func(ip, mac, kind string, src observe.Source, conf float64) {
		a := netip.MustParseAddr(ip)
		h := observe.AssetHint{IP: a, MAC: mac}
		if err := e.svc.Record(e.ctx(), []observe.Observation{
			{AssetHint: h, Field: observe.MAC, Value: mac, Source: src, Confidence: 0.9},
			{AssetHint: h, Field: observe.Kind, Value: kind, Source: src, Confidence: conf},
		}); err != nil {
			t.Fatal(err)
		}
	}
	rec := func(ip, mac string, src observe.Source) { recKind(ip, mac, "router", src, 0.9) }
	get := func(ip string) inventory.KindDevice {
		l, err := e.svc.DevicesOfKind(e.ctx(), []string{"router"})
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range l {
			if d.IP == ip {
				return d
			}
		}
		t.Fatalf("no router at %s in %v", ip, l)
		return inventory.KindDevice{}
	}
	// passive only: not trusted, approved or not
	rec("192.168.10.66", "02:66:66:66:66:66", observe.Passive)
	d := get("192.168.10.66")
	if d.TrustedKind() || d.Approved || d.KindSource != "passive" {
		t.Fatalf("a passive-only router is trusted: %+v", d)
	}
	if err := e.svc.Approve(e.ctx(), "admin@acme.example", d.ID); err != nil {
		t.Fatal(err)
	}
	if d = get("192.168.10.66"); d.TrustedKind() || !d.Approved {
		t.Fatalf("an approved device whose kind is a passive claim is trusted: %+v", d)
	}
	// an approved device whose kind came from passive frames is relabelled router by a later LLDP frame: still not trusted
	recKind("192.168.10.21", "02:21:21:21:21:21", "pc", observe.Passive, 0.5)
	l, err := e.svc.DevicesOfKind(e.ctx(), []string{"pc"})
	if err != nil || len(l) != 1 {
		t.Fatalf("%v %v", l, err)
	}
	if err := e.svc.Approve(e.ctx(), "admin@acme.example", l[0].ID); err != nil {
		t.Fatal(err)
	}
	recKind("192.168.10.21", "02:21:21:21:21:21", "router", observe.Passive, 0.99)
	if d = get("192.168.10.21"); d.TrustedKind() || !d.Approved {
		t.Fatalf("an approved device relabelled router by a passive frame is trusted: %+v", d)
	}
	// nmap: unapproved is not trusted, approved is
	rec("192.168.10.67", "02:67:67:67:67:67", observe.Nmap)
	if d = get("192.168.10.67"); d.TrustedKind() || d.KindSource != "nmap" {
		t.Fatalf("an unapproved nmap router is trusted: %+v", d)
	}
	if err := e.svc.Approve(e.ctx(), "admin@acme.example", d.ID); err != nil {
		t.Fatal(err)
	}
	if d = get("192.168.10.67"); !d.TrustedKind() {
		t.Fatalf("an approved nmap router is not trusted: %+v", d)
	}
	// the operator re-picks the kind the passive-only router already has: it becomes manual and trusted
	r := "router"
	id := get("192.168.10.66").ID
	if err := e.svc.PatchDevice(e.ctx(), "admin@acme.example", id, inventory.Patch{Kind: &r}); err != nil {
		t.Fatal(err)
	}
	if d = get("192.168.10.66"); !d.TrustedKind() || d.KindSource != "manual" {
		t.Fatalf("a router the operator vouched for is not trusted: %+v", d)
	}
}

// AddressInUse and KnownMACs read the whole table: with more than MaxListed newer devices the oldest one still counts. The box
// is not "in use" (it is the page's own address).
func TestAddressInUseAndKnownMACsAreUncapped(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	old := e.addDevice(inventory.AddInput{CatalogID: "fortigate", IP: "192.168.10.1"})
	e.exec(`UPDATE inv_asset SET mac = 'aa:bb:cc:dd:ee:ff', first_seen = '2020-01-01T00:00:00.000Z' WHERE id = ?`, old)
	e.exec(`WITH RECURSIVE c(n) AS (SELECT 0 UNION ALL SELECT n + 1 FROM c WHERE n < ?)
INSERT INTO inv_asset (id, ip, mac, kind, origin, first_seen, last_seen) SELECT 'bulk-' || n, '10.' || (n / 65536) || '.' || ((n / 256) % 256) || '.' || (n % 256), printf('02:00:00:00:%02x:%02x', n / 256, n % 256), 'pc', 'discovered', '2026-11-09T10:00:00.000Z', '2026-11-09T10:00:00.000Z' FROM c`, inventory.MaxListed+10)
	l, err := e.svc.Devices(e.ctx())
	if err != nil || slices.ContainsFunc(l.Items, func(d inventory.Device) bool { return d.ID == old }) {
		t.Fatalf("premise: the capped list still holds the oldest device (%v)", err)
	}
	if in, err := e.svc.AddressInUse(e.ctx(), "192.168.10.1"); err != nil || !in {
		t.Fatalf("the oldest device's address is not in use: %v %v", in, err)
	}
	if in, err := e.svc.AddressInUse(e.ctx(), "192.168.10.250"); err != nil || in {
		t.Fatalf("a free address is in use: %v %v", in, err)
	}
	macs, err := e.svc.KnownMACs(e.ctx())
	if err != nil || len(macs) < inventory.MaxListed+10 || !slices.Contains(macs, "aa:bb:cc:dd:ee:ff") {
		t.Fatalf("%d macs, oldest present %v: %v", len(macs), slices.Contains(macs, "aa:bb:cc:dd:ee:ff"), err)
	}
	if all, err := e.svc.AllDevices(e.ctx()); err != nil || len(all) < inventory.MaxListed+10 {
		t.Fatalf("AllDevices %d: %v", len(all), err)
	}
	ctx, cancel := context.WithCancel(e.ctx())
	cancel()
	if _, err := e.svc.AddressInUse(ctx, "192.168.10.1"); err == nil {
		t.Fatal("a failed read answered")
	}
	if m, err := e.svc.KnownMACs(ctx); err == nil || m != nil {
		t.Fatal("a failed read answered")
	}
}

// exec runs a write statement behind the service, for fixtures.
func (e *env) exec(query string, args ...any) {
	e.t.Helper()
	if err := e.db.Write(e.ctx(), func(tx *sql.Tx) error { _, err := tx.ExecContext(e.ctx(), query, args...); return err }); err != nil {
		e.t.Fatalf("%s: %v", query, err)
	}
}

// A software name with an invisible character drops that item only; the rest of the device's list is kept. Another bad item is
// still refused.
func TestUpsertSoftwareDropsOnlyTheItemWithAnInvisibleCharacter(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := e.addDevice(inventory.AddInput{Vendor: "Synology", Product: "DiskStation Manager", IP: "192.168.10.21"})
	err := e.svc.UpsertSoftware(e.ctx(), id, []inventory.SoftwareItem{
		{Vendor: "Mozilla", Product: "Firefox", Version: "121", Confidence: 0.9},
		{Vendor: "Evil\u200cCorp", Product: "Agent", Confidence: 0.9},
		{Vendor: "OpenBSD", Product: "OpenSSH", Version: "9.6", Confidence: 0.9},
	}, "osquery")
	if err != nil {
		t.Fatal(err)
	}
	var agent, evil int
	for _, sw := range e.detail(id).Asset.Software {
		if sw.Source == "agent" {
			agent++
		}
		if strings.Contains(sw.Display, "Evil") {
			evil++
		}
	}
	if agent != 2 || evil != 0 {
		t.Fatalf("%d agent rows, %d from the bad item; want the 2 clean items only", agent, evil)
	}
	if err := e.svc.UpsertSoftware(e.ctx(), id, []inventory.SoftwareItem{{Vendor: "a", Product: "b", Confidence: 2}}, "osquery"); err == nil {
		t.Fatal("confidence 2 accepted")
	}
}

// setupScope runs SetupScope in a caller transaction like core's first-run setup does, and settles it.
func (e *env) setupScope(ranges []string, confirmed, fail bool) error {
	e.t.Helper()
	err := e.db.Write(e.ctx(), func(tx *sql.Tx) error {
		if err := e.svc.SetupScope(e.ctx(), tx, "ann@acme.example", ranges, confirmed); err != nil {
			return err
		}
		if fail {
			return errors.New("the caller's own write failed")
		}
		return nil
	})
	return err
}

// #350: the ranges and the commitment of the setup wizard are the scope of Scans › Scan policy, in the caller's commit; the
// other settings keep their defaults, no audit row of its own, and inventory.settings.changed goes out only after the commit.
func TestSetupScopeBecomesTheScanScope(t *testing.T) {
	e := newEnv(t)
	before, err := e.svc.Settings(e.ctx())
	if err != nil {
		t.Fatal(err)
	}
	if err := e.setupScope([]string{"192.168.10.0/24", "10.1.0.0/16"}, true, false); err != nil {
		t.Fatal(err)
	}
	st, err := e.svc.Settings(e.ctx())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(st.LANRanges, []string{"192.168.10.0/24", "10.1.0.0/16"}) || st.ScopeConfirmedAt == nil || *st.ScopeConfirmedAt == "" ||
		st.ScopeConfirmedBy == nil || *st.ScopeConfirmedBy != "ann@acme.example" {
		t.Fatalf("settings after setup: %+v", st)
	}
	if !slices.Equal(st.FragileKinds, before.FragileKinds) || st.Active.Rate != before.Active.Rate || st.Active.From != before.Active.From {
		t.Errorf("the other settings changed: %+v, before %+v", st, before)
	}
	if before.Active.Enabled || !st.Active.Enabled { // The commitment ticked at setup turns active scanning on
		t.Errorf("active scanning %v before setup and %v after a confirmed one, want off then on", before.Active.Enabled, st.Active.Enabled)
	}
	if ok, err := e.svc.InScope(e.ctx(), netip.MustParseAddr("192.168.10.7")); err != nil || !ok {
		t.Errorf("an address of the setup range is not in scope: %v %v", ok, err)
	}
	if a := e.auditActions(); len(a) != 0 {
		t.Errorf("SetupScope wrote audit rows of its own: %v", a)
	}
	if ev := e.ev.named(inventory.EventSettingsChanged); len(ev) != 1 || ev[0].Data.(inventory.SettingsEvent).Scope != "scan" {
		t.Errorf("events: %v", e.ev.events)
	}
	// Without the commitment the scope is not confirmed (active scanning stays impossible until someone confirms it).
	e2 := newEnv(t)
	if err := e2.setupScope([]string{"192.168.10.0/24"}, false, false); err != nil {
		t.Fatal(err)
	}
	if st, err := e2.svc.Settings(e2.ctx()); err != nil || st.ScopeConfirmedAt != nil || st.ScopeConfirmedBy != nil || len(st.LANRanges) != 1 || st.Active.Enabled {
		t.Errorf("unconfirmed setup scope: %+v %v", st, err)
	}
}

// The ranges obey INV-6 like PUT /inventory/settings (an overlap is refused with its code, so the caller's setup fails with it), and a
// rolled-back caller leaves no ranges and no event.
func TestSetupScopeRefusesWhatTheScopePageRefusesAndRollsBackWithTheCaller(t *testing.T) {
	e := newEnv(t)
	err := e.setupScope([]string{"192.168.0.0/16", "192.168.10.0/24"}, true, false)
	var ae *apierr.Error
	if !errors.As(err, &ae) || ae.Status != 400 || ae.Code != "overlap_range" {
		t.Fatalf("overlapping ranges = %v", err)
	}
	if err := e.setupScope([]string{"192.168.10.0/24"}, true, true); err == nil {
		t.Fatal("the caller failed and the transaction committed")
	}
	if st, err := e.svc.Settings(e.ctx()); err != nil || len(st.LANRanges) != 0 || st.ScopeConfirmedAt != nil {
		t.Errorf("a refused or rolled-back setup left %+v %v", st, err)
	}
	if len(e.ev.events) != 0 {
		t.Errorf("events of a rolled-back change: %v", e.ev.events)
	}
}

// Two in-transaction calls of one caller transaction both announce their events when it commits.
func TestEveryCallInTheCallersTransactionAnnouncesItsEvents(t *testing.T) {
	e := newEnv(t, withKEV(fakeKEV{cves: map[string][]string{"fortinet|fortios": {"CVE-2024-0001"}}}))
	err := e.db.Write(e.ctx(), func(tx *sql.Tx) error {
		if err := e.svc.SetupScope(e.ctx(), tx, "ann@acme.example", []string{"192.168.10.0/24"}, true); err != nil {
			return err
		}
		_, err := e.svc.AddManualDevice(e.ctx(), tx, "ann@acme.example", inventory.ManualDevice{Vendor: "Fortinet", Product: "FortiOS", Key: "fortinet|fortios"})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(e.ev.named(inventory.EventSettingsChanged)) != 1 || len(e.ev.named(inventory.EventAssetUpdated)) != 1 {
		t.Fatalf("events: %v", e.ev.events)
	}
}

// MatchDevice.MAC is the MAC a device answers with at its address (findings reads its OUI before an LLDP statement of Junos counts);
// a device known only by MAC (an LLDP frame, no address) gives none, and its announcement is no StatedOS.
func TestMatchInputMACAtAnAddress(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	at := time.Date(2026, 11, 15, 8, 0, 0, 0, time.UTC)
	ip := netip.MustParseAddr("192.168.30.47")
	sw := observe.AssetHint{IP: ip, MAC: "3c:8a:b0:9c:85:ff"}
	lldp := observe.AssetHint{MAC: "0c:05:35:00:00:01"} // no address
	for i, o := range []observe.Observation{
		{AssetHint: sw, Field: observe.MAC, Value: sw.MAC, Source: observe.Passive, Confidence: 0.9},
		{AssetHint: lldp, Field: observe.MAC, Value: lldp.MAC, Source: observe.Passive, Confidence: 0.9},
		{AssetHint: lldp, Field: observe.OS, Value: "JUNOS 15.1R7.9", Source: observe.Passive, Confidence: 0.5},
	} {
		o.SeenAt = at.Add(time.Duration(i) * time.Minute)
		if err := e.svc.Record(e.ctx(), []observe.Observation{o}); err != nil {
			t.Fatal(err)
		}
	}
	addrs, err := e.svc.AddressMap(e.ctx())
	if err != nil {
		t.Fatal(err)
	}
	if d, ok, err := e.svc.MatchInput(e.ctx(), addrs[ip.String()]); err != nil || !ok || d.MAC != "3c:8a:b0:9c:85:ff" {
		t.Fatalf("device at an address: %+v %v %v", d, ok, err)
	}
	ids, err := e.svc.AssetIDs(e.ctx())
	if err != nil {
		t.Fatal(err)
	}
	var n int
	for _, id := range ids {
		if d, ok, err := e.svc.MatchInput(e.ctx(), id); err == nil && ok && d.ID != addrs[ip.String()] {
			n++
			if d.MAC != "" || len(d.StatedOS) != 0 {
				t.Errorf("a device without an address: MAC %q, StatedOS %v", d.MAC, d.StatedOS)
			}
		}
	}
	if n != 1 {
		t.Fatalf("LLDP-only device: %d found", n)
	}
}

// "Do you have it?" agrees with the findings: a picked line whose list name is one word longer, a program an agent reports with a
// release year after its name, and a package its vendor built, run the listed product; the distribution's package of that name does not.
func TestDevicesRunning_AFurtherStemOfTheLine(t *testing.T) {
	t.Parallel()
	e := newEnv(t, withKEV(fakeKEV{cves: map[string][]string{}}))
	picked := e.addDevice(inventory.AddInput{Vendor: "Synacor", Product: "Zimbra Collaboration", IP: "192.168.30.9"})
	reported := e.addDevice(inventory.AddInput{Vendor: "Microsoft", Product: "Windows Server", IP: "192.168.30.10"})
	if err := e.svc.ReplaceSoftware(e.ctx(), observe.AssetHint{IP: netip.MustParseAddr("192.168.30.10"), Agent: "osquery:n1"}, observe.Osquery, nil, []observe.Software{{Display: "Microsoft SharePoint Server 2019",
		Vendor: "Microsoft Corporation", Product: "Microsoft SharePoint Server 2019", Version: "16.0.10417.20027", Confidence: 0.95}}); err != nil {
		t.Fatal(err)
	}
	pkg := func(ip, origin string) string {
		id := e.addDevice(inventory.AddInput{Vendor: "Acme", Product: "Server", IP: ip})
		if err := e.svc.ReplaceSoftware(e.ctx(), observe.AssetHint{IP: netip.MustParseAddr(ip), Agent: "osquery:" + origin}, observe.Osquery, nil, []observe.Software{{Display: "zufel-server",
			Vendor: "zufel-server", Product: "zufel-server", Version: "7.1.2", Packaged: true, PkgVersion: "7.1.2-1", PkgSource: "zufel-server", Confidence: 0.95,
			Meta: observe.PkgMeta{Origin: origin, Maint: "quillstack.example"}}}); err != nil {
			t.Fatal(err)
		}
		return id
	}
	vendors := pkg("192.168.30.11", observe.OriginVendor)
	pkg("192.168.30.12", observe.OriginDistribution)
	for _, c := range []struct {
		q    inventory.ProductQuery
		want string
	}{
		{inventory.ProductQuery{Vendor: "Synacor", Product: "Zimbra Collaboration Suite (ZCS)"}, picked},
		{inventory.ProductQuery{Vendor: "Microsoft", Product: "SharePoint"}, reported},
		{inventory.ProductQuery{Vendor: "Quillstack", Product: "Zufel"}, vendors},
	} {
		got, err := e.svc.DevicesRunning(e.ctx(), []inventory.ProductQuery{c.q})
		if err != nil {
			t.Fatal(err)
		}
		if m := got[c.q.Key()]; len(m) != 1 || m[0].ID != c.want || !m[0].Exact {
			t.Errorf("%s: %+v, want the one device, exact", c.q.Product, m)
		}
	}
}

// "Do you have it?" agrees with the findings on a desktop app that goes by its server's or its maker's name: the installed app is not the
// server, and it is what a list calls the maker's desktop app, also once a person corrected its version. A picked product is what was picked.
func TestDevicesRunning_ADesktopAppIsNotTheServerOfItsName(t *testing.T) {
	t.Parallel()
	e := newEnv(t, withKEV(fakeKEV{cves: map[string][]string{}}))
	app := e.addDevice(inventory.AddInput{Vendor: "Microsoft", Product: "Windows 11", IP: "192.168.30.21"})
	if err := e.svc.ReplaceSoftware(e.ctx(), observe.AssetHint{IP: netip.MustParseAddr("192.168.30.21"), Agent: "osquery:n21"}, observe.Osquery, nil, []observe.Software{
		{Display: "ownCloud", Vendor: "ownCloud GmbH", Product: "ownCloud", Version: "5.2.1.13040", Confidence: 0.95},
		{Display: "Quillstack", Vendor: "Quillstack Messenger, LLC", Product: "Quillstack", Version: "7.1.2", Confidence: 0.95}}); err != nil {
		t.Fatal(err)
	}
	server := e.addDevice(inventory.AddInput{Vendor: "ownCloud", Product: "ownCloud", Version: "10.9.0", IP: "192.168.30.22"})
	e.addDevice(inventory.AddInput{Vendor: "Quillstack", Product: "Quillstack", Version: "7.1.2", IP: "192.168.30.23"})
	check := func(when string) {
		t.Helper()
		for q, want := range map[inventory.ProductQuery]string{{Vendor: "ownCloud", Product: "ownCloud"}: server, {Vendor: "Quillstack", Product: "Quillstack Desktop"}: app} {
			got, err := e.svc.DevicesRunning(e.ctx(), []inventory.ProductQuery{q})
			if err != nil {
				t.Fatal(err)
			}
			if m := got[q.Key()]; len(m) != 1 || m[0].ID != want || !m[0].Exact {
				t.Errorf("%s, %s: %+v, want the device %s alone", when, q.Product, m, want)
			}
		}
	}
	check("as the agent reads it")
	for _, l := range e.device(app).Software {
		if v := "5.3.0"; l.Source == "agent" {
			if err := e.svc.EditSoftware(e.ctx(), "it@acme.example", app, l.ID, inventory.SoftwareEdit{Version: &v, Confirm: true}); err != nil {
				t.Fatal(err)
			}
		}
	}
	if n := e.count(`SELECT count(*) FROM inv_software WHERE asset_id = ? AND source = 'manual' AND version = '5.3.0'`, app); n != 2 {
		t.Fatalf("%d lines hold the person's version, want 2", n)
	}
	check("with a person's version")
}

// A device's maker is spelled by its card ("Fortinet, Inc."), a program's publisher ("Fortinet Technologies Inc") and CISA's list
// ("Fortinet"): the CVE page's "Do you have it?" and the firewall vendor check read every spelling as the one maker.
func TestDevicesRunning_AMakersLegalNameIsTheListsMaker(t *testing.T) {
	t.Parallel()
	e := newEnv(t, withKEV(fakeKEV{cves: map[string][]string{}}))
	card := e.addDevice(inventory.AddInput{Vendor: "Acme", Product: "Box", IP: "192.168.30.7"})
	line := e.addDevice(inventory.AddInput{Vendor: "Acme", Product: "Gate", IP: "192.168.30.8"})
	err := e.db.Write(e.ctx(), func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(e.ctx(), `UPDATE inv_asset SET vendor = 'Fortinet, Inc.', kind = 'firewall' WHERE id = ?`, card); err != nil {
			return err
		}
		_, err := tx.ExecContext(e.ctx(), `UPDATE inv_software SET vendor = 'Fortinet Technologies Inc', product = 'FortiOS', product_key = 'fortinet technologies inc|fortios' WHERE asset_id = ?`, line)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := e.svc.DevicesRunning(e.ctx(), []inventory.ProductQuery{{Vendor: "Fortinet", Product: "FortiOS"}, {Vendor: "Fortinet", Product: "Multiple Products"}, {Vendor: "Fortinet", Product: "FortiClient"}})
	if err != nil {
		t.Fatal(err)
	}
	if m := got["fortinet|fortios"]; len(m) != 1 || m[0].ID != line || !m[0].Exact {
		t.Errorf("FortiOS: %+v, want the line of the publisher's legal name, exact", m)
	}
	m := got["fortinet|multiple products"]
	ids := []string{}
	for _, d := range m {
		ids = append(ids, d.ID)
		if d.Exact {
			t.Errorf("a maker-only entry matched %s exactly", d.ID)
		}
	}
	if slices.Sort(ids); !slices.Equal(ids, slices.Sorted(slices.Values([]string{card, line}))) {
		t.Errorf("Multiple Products: %v, want the card maker's device and the publisher's line", ids)
	}
	if _, ok := got["fortinet|forticlient"]; ok {
		t.Errorf("another product of the maker matched: %+v", got["fortinet|forticlient"])
	}
	if ok, err := e.svc.HasDevice(e.ctx(), []string{"firewall", "router"}, "Fortinet"); !ok || err != nil {
		t.Errorf("HasDevice(Fortinet) = %v, %v; want the firewall whose card says Fortinet, Inc.", ok, err)
	}
}
