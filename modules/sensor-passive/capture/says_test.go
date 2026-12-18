package capture

import (
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/core/sensorlink"
	"github.com/knt048/vedette/modules/sensor-passive/internal/pktgen"
)

// The fixtures are synthetic: the texts follow the published layouts of each maker, the MACs are locally administered or the
// documentation ones of pktgen, and no serial, host or MAC of a real network appears.

// saysSet is the says items of obs as "MAC kind=text".
func saysSet(obs []observe.Observation) []string {
	var out []string
	for _, o := range obs {
		if isSays(o.Field) {
			out = append(out, o.AssetHint.MAC+" "+strings.TrimPrefix(string(o.Field), sensorlink.SaysFieldPrefix)+"="+o.Value)
		}
	}
	sort.Strings(out)
	return out
}

func wantSays(t *testing.T, obs []observe.Observation, want ...string) {
	t.Helper()
	sort.Strings(want)
	if got := saysSet(obs); !slices.Equal(got, want) {
		t.Errorf("says items\n got %q\nwant %q", got, want)
	}
}

func at(p Packet, d time.Duration) Packet { p.At = pktgen.T0.Add(d); return p }

func lldpFrom(src pktgen.MAC, desc string) Packet {
	return Packet{At: pktgen.T0, Data: pktgen.LLDP(src, pktgen.LLDPInfo{Chassis: src, Port: "ge-0/0/7", SysName: "sw-floor2", SysDesc: desc, Caps: 1 << 2})}
}

// mdnsTo is an mDNS message from src to 224.0.0.251.
func mdnsTo(src pktgen.MAC, sip netip.Addr, records ...pktgen.DNSRecord) Packet {
	return Packet{At: pktgen.T0, Data: pktgen.UDPFrame(pktgen.Mcast4, src, sip, mdnsGroup, 5353, 5353, pktgen.DNSMessage(0, true, nil, records))}
}

const junosDesc = "Juniper Networks, Inc. ex2300-24t Ethernet Switch, kernel JUNOS 18.2R3.4, Build date: 2019-08-30 12:00:00 UTC Copyright (c) 1996-2019 Juniper Networks, Inc."

// iosDesc is a Cisco IOS system description as IOS sends it in LLDP and CDP: four lines, about 240 bytes.
const iosDesc = "Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version 15.2(7)E8, RELEASE SOFTWARE (fc1)\r\n" +
	"Technical Support: http://www.cisco.com/techsupport\r\nCopyright (c) 1986-2023 by Cisco Systems, Inc.\r\nCompiled Fri 24-Mar-23 02:15 by mcpre"

// A says item is the text and the MAC it is about: no address, no confidence, source passive; on the wire its field is
// "says.<kind>" and it carries no IP.
func TestSaysItemIsTheTextAboutTheMACOnly(t *testing.T) {
	t.Parallel()
	e, _ := newEngine(own)
	e.Handle(lldpFrom(pktgen.Switch, junosDesc))
	obs, _ := e.Drain(pktgen.T0, true)
	wantSays(t, obs, pktgen.Switch.String()+" lldp="+junosDesc)
	var it sensorlink.ObservationItem
	for _, x := range buildRequest(strings.Repeat("a", 32), 1, obs).Items {
		if x.Field == "says.lldp" {
			it = x
		}
	}
	if it.MAC != pktgen.Switch.String() || it.IP != "" || it.Value != junosDesc || it.Confidence != 0 || !it.SeenAt.Equal(pktgen.T0) {
		t.Errorf("wire item %+v", it)
	}
	for _, o := range obs {
		if isSays(o.Field) && (o.Source != observe.Passive || o.AssetHint.IP.IsValid()) {
			t.Errorf("says item %+v", o)
		}
	}
}

// The same text of the same MAC goes once an hour; another text of it goes at once.
func TestSaysAreSentOncePerTextAnHour(t *testing.T) {
	t.Parallel()
	e, _ := newEngine(own)
	sw := pktgen.Switch.String()
	e.Handle(lldpFrom(pktgen.Switch, junosDesc))
	e.Handle(at(lldpFrom(pktgen.Switch, junosDesc), 30*time.Minute))
	obs, _ := e.Drain(pktgen.T0.Add(30*time.Minute), false)
	wantSays(t, obs, sw+" lldp="+junosDesc)
	e.Handle(at(lldpFrom(pktgen.Switch, junosDesc+" (upgraded)"), 31*time.Minute))
	e.Handle(at(lldpFrom(pktgen.Switch, junosDesc), 61*time.Minute))
	obs, _ = e.Drain(pktgen.T0.Add(61*time.Minute), false)
	wantSays(t, obs, sw+" lldp="+junosDesc+" (upgraded)", sw+" lldp="+junosDesc)
}

// One MAC sends at most 12 new texts an hour, all kinds together; the rest is counted.
func TestSaysBudgetOfAMACAnHour(t *testing.T) {
	t.Parallel()
	e, _ := newEngine(own)
	for i := range 13 {
		req := pktgen.DHCP(1, pktgen.PC, netip.Addr{}, netip.Addr{}, pktgen.DHCPOpts{Type: 1, VendorClass: fmt.Sprintf("acme-client-%02d", i)})
		e.Handle(at(frameDHCP(pktgen.PC, pktgen.Bcast, zeroIP, bcastIP, 68, 67, req), time.Duration(i)*time.Second))
	}
	obs, _ := e.Drain(pktgen.T0.Add(time.Minute), false)
	if n := len(saysSet(obs)); n != saysPerMACHour {
		t.Errorf("%d says items, want %d", n, saysPerMACHour)
	}
	if n := e.Counters()["says_budget"]; n != 1 {
		t.Errorf("says_budget = %d, want 1", n)
	}
	req := pktgen.DHCP(1, pktgen.PC, netip.Addr{}, netip.Addr{}, pktgen.DHCPOpts{Type: 1, VendorClass: "acme-client-12"})
	e.Handle(at(frameDHCP(pktgen.PC, pktgen.Bcast, zeroIP, bcastIP, 68, 67, req), 61*time.Minute))
	obs, _ = e.Drain(pktgen.T0.Add(61*time.Minute), false)
	wantSays(t, obs, pktgen.PC.String()+" dhcp60=acme-client-12")
}

// A text that may have been cut (199 bytes or more once cleaned, or a first line longer than the cap) is counted, never sent.
func TestSaysTooLongIsNeverSent(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name string
		n    int
		sent bool
	}{{"198 bytes", 198, true}, {"199 bytes", 199, false}, {"one line of 250 bytes", 250, false}} {
		e, _ := newEngine(own)
		desc := "Acme Switch OS " + strings.Repeat("x", c.n-len("Acme Switch OS "))
		e.Handle(lldpFrom(pktgen.Switch, desc))
		obs, _ := e.Drain(pktgen.T0, true)
		if got := len(saysSet(obs)) == 1; got != c.sent || (e.Counters()["says_too_long"] == 1) == c.sent {
			t.Errorf("%s: sent %v, counters %v", c.name, got, e.Counters())
		}
	}
}

// A multi-line description (Cisco IOS: product and version on the first line, support, copyright and build lines after it) is kept
// by its leading whole lines, not dropped whole; the description of another device's chassis says nothing.
func TestLLDPSaysKeepWholeLinesOfACiscoDescription(t *testing.T) {
	t.Parallel()
	e, _ := newEngine(own)
	e.Handle(lldpFrom(pktgen.Switch, iosDesc))
	other := pktgen.MAC{0x02, 0x99, 0x00, 0x00, 0x00, 0x01}
	e.Handle(Packet{At: pktgen.T0, Data: pktgen.LLDP(pktgen.Router, pktgen.LLDPInfo{Chassis: other, Port: "1", SysDesc: junosDesc})})
	obs, _ := e.Drain(pktgen.T0, true)
	wantSays(t, obs, pktgen.Switch.String()+" lldp=Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version 15.2(7)E8, RELEASE SOFTWARE (fc1) Technical Support: http://www.cisco.com/techsupport")
	if n := e.Counters()["says_too_long"]; n != 0 {
		t.Errorf("says_too_long = %d", n)
	}
}

// CDP's software version is the says text of its sender, by whole lines; the platform is not sent.
func TestCDPSaysSoftwareVersion(t *testing.T) {
	t.Parallel()
	e, _ := newEngine(own)
	ver := "Cisco IOS Software, C3750E Software (C3750E-UNIVERSALK9-M), Version 15.0(2)SE11, RELEASE SOFTWARE (fc3)\n" +
		"Technical Support: http://www.cisco.com/techsupport\nCopyright (c) 1986-2017 by Cisco Systems, Inc.\nCompiled Sat 19-Aug-17 09:34 by prod_rel_team"
	e.Handle(Packet{At: pktgen.T0, Data: cdpFrameOf(pktgen.Switch, cdpTLV(cdpDeviceID, []byte("sw-floor2")), cdpTLV(cdpVersion, []byte(ver)),
		cdpTLV(cdpPlatform, []byte("cisco WS-C3750X-48P")))})
	obs, _ := e.Drain(pktgen.T0, true)
	wantSays(t, obs, pktgen.Switch.String()+" cdp=Cisco IOS Software, C3750E Software (C3750E-UNIVERSALK9-M), Version 15.0(2)SE11, RELEASE SOFTWARE (fc3) Technical Support: http://www.cisco.com/techsupport")
}

var (
	brotherMAC = pktgen.MAC{0x02, 0x00, 0x5e, 0x10, 0x00, 0x22}
	brotherIP  = netip.MustParseAddr("192.168.10.40")
	macbook    = pktgen.MAC{0x02, 0x00, 0x5e, 0x10, 0x00, 0x24}
	macbookIP  = netip.MustParseAddr("192.168.10.41")
)

// brotherPrinter is a Brother printer's announcement: six services, one host, every TXT key such a printer publishes (ids, a typed
// location, an admin URL among them).
func brotherPrinter() Packet {
	const host = "BRW020000000022.local"
	const inst = "Brother DCP-T720DW"
	ipp := pktgen.TXT("txtvers=1", "qtotal=1", "pdl=application/octet-stream,image/urf,image/pwg-raster", "rp=ipp/print", "ty=Brother DCP-T720DW",
		"product=(Brother DCP-T720DW)", "adminurl=http://BRW020000000022.local./net/net/airprint.html", "priority=25", "usb_MFG=Brother",
		"usb_MDL=DCP-T720DW", "usb_CMD=PJL,PCL,PCLXL,URF", "Color=T", "Duplex=F", "Scan=T", "UUID=e3248000-80ce-11db-8000-020000000022",
		"note=Accounting room 2F", "kind=document,envelope,photo", "mopria-certified=1.3")
	var recs []pktgen.DNSRecord
	for _, svc := range []string{"_ipp._tcp", "_ipps._tcp", "_printer._tcp", "_pdl-datastream._tcp", "_uscan._tcp", "_http._tcp"} {
		name := inst + "." + svc + ".local"
		recs = append(recs, pktgen.RR(svc+".local", dnsTypePTR, pktgen.NameRData(name)), pktgen.RR(name, dnsTypeSRV, pktgen.SRV(631, host)))
		switch svc {
		case "_uscan._tcp":
			recs = append(recs, pktgen.RR(name, dnsTypeTXT, pktgen.TXT("txtvers=1", "vers=2.63", "rs=eSCL", "ty=Brother DCP-T720DW", "note=Accounting room 2F",
				"UUID=e3248000-80ce-11db-8000-020000000022", "adminurl=http://BRW020000000022.local./net/net/airprint.html")))
		case "_http._tcp":
			recs = append(recs, pktgen.RR(name, dnsTypeTXT, pktgen.TXT("path=/")))
		default:
			recs = append(recs, pktgen.RR(name, dnsTypeTXT, ipp))
		}
	}
	recs = append(recs, pktgen.RR(host, dnsTypeA, pktgen.A(brotherIP)))
	return mdnsTo(brotherMAC, brotherIP, recs...)
}

// macBookAnnounce is a Mac's announcement: its device-info record (no SRV of its own), AirPlay and RAOP with their identifiers and
// keys, and the companion-link record with its rotating identifiers.
func macBookAnnounce() Packet {
	const host = "Annas-MacBook-Pro.local"
	const inst = "Annas MacBook Pro"
	return mdnsTo(macbook, macbookIP,
		pktgen.RR(inst+"._companion-link._tcp.local", dnsTypeSRV, pktgen.SRV(49152, host)),
		pktgen.RR(inst+"._companion-link._tcp.local", dnsTypeTXT, pktgen.TXT("rpBA=02:11:22:33:44:55", "rpHN=4f1c2a9b77e0", "rpFl=0x20000", "rpVr=410.6", "rpAD=a1b2c3d4e5f6")),
		pktgen.RR(inst+"._airplay._tcp.local", dnsTypeSRV, pktgen.SRV(7000, host)),
		pktgen.RR(inst+"._airplay._tcp.local", dnsTypeTXT, pktgen.TXT("deviceid=02:00:5E:10:00:24", "features=0x4A7FCA00,0xBC354BD0", "model=MacBookPro18,1",
			"pk=f00dfeedc0ffee00f00dfeedc0ffee00f00dfeedc0ffee00f00dfeedc0ffee00", "pi=0b7a3c2e-55aa-4d33-9a1e-020000000024", "gid=7d2f1e00-1234-4abc-9def-020000000024", "psi=11aa22bb-33cc-44dd-55ee-020000000024")),
		pktgen.RR("02005E100024@"+inst+"._raop._tcp.local", dnsTypeSRV, pktgen.SRV(7000, host)),
		pktgen.RR("02005E100024@"+inst+"._raop._tcp.local", dnsTypeTXT, pktgen.TXT("am=MacBookPro18,1", "pk=f00dfeedc0ffee00f00dfeedc0ffee00f00dfeedc0ffee00f00dfeedc0ffee00", "vs=770.8.1")),
		pktgen.RR(inst+"._device-info._tcp.local", dnsTypeTXT, pktgen.TXT("model=MacBookPro18,1", "osxvers=22")),
		pktgen.RR(host, dnsTypeA, pktgen.A(macbookIP)),
	)
}

// Only the allow-listed keys of each service leave the sensor, as "key=value"; no identifier, location, name, URL or key of any TXT
// record is in any item. A printer with six services and one host is one source: its texts are sent.
func TestMDNSOnlyAllowListed(t *testing.T) {
	t.Parallel()
	e, _ := newEngine(own)
	e.Handle(brotherPrinter())
	e.Handle(macBookAnnounce())
	obs, _ := e.Drain(pktgen.T0, true)
	p, m := brotherMAC.String(), macbook.String()
	wantSays(t, obs, p+" mdns=ty=Brother DCP-T720DW", p+" mdns=product=(Brother DCP-T720DW)", p+" mdns=usb_MFG=Brother", p+" mdns=usb_MDL=DCP-T720DW",
		m+" mdns=model=MacBookPro18,1", m+" mdns=osxvers=22", m+" mdns=am=MacBookPro18,1")
	for _, o := range obs {
		for _, secret := range []string{"Accounting", "airprint", "e3248000", "adminurl", "UUID", "note", "rpHN", "4f1c2a9b77e0", "rpBA", "a1b2c3d4e5f6",
			"f00dfeed", "deviceid", "02:00:5E", "0b7a3c2e", "7d2f1e00", "11aa22bb", "pk=", "gid", "psi", "features", "02005E100024", "Annas MacBook"} {
			if strings.Contains(o.Value, secret) {
				t.Errorf("%q left the sensor: %s=%q", secret, o.Field, o.Value)
			}
		}
	}
	if c := e.Counters(); c["says_proxy"]+c["says_unpaired"]+c["says_conflict"]+c["mdns_proxy"] != 0 {
		t.Errorf("a device that speaks for itself was refused: %v", c)
	}
}

// The printer of six services, alone: one host in every SRV record, so it speaks for itself and its model is read by the hand parser
// as before.
func TestSinglePrinterWithSixServicesIsKept(t *testing.T) {
	t.Parallel()
	e, _ := newEngine(own)
	e.Handle(brotherPrinter())
	obs, _ := e.Drain(pktgen.T0, true)
	got := obsSet(obs)
	for _, w := range []string{brotherMAC.String() + " model=Brother DCP-T720DW @192.168.10.40 0.4", brotherMAC.String() + " kind=printer @192.168.10.40 0.5"} {
		if !got[w] {
			t.Errorf("missing %q", w)
		}
	}
	if n := len(saysSet(obs)); n != 4 {
		t.Errorf("%d says items, want 4", n)
	}
}

// An avahi reflector (a gateway repeating the services of another network with its own MAC) names several hosts: nothing it repeats
// is its own, neither as a says text nor as the hand parser's model and kind.
func TestMDNSReflectorSaysNothing(t *testing.T) {
	t.Parallel()
	e, _ := newEngine(own)
	far := func(b byte) netip.Addr { return netip.AddrFrom4([4]byte{10, 20, 30, b}) }
	e.Handle(mdnsTo(pktgen.Router, pktgen.RouterIP,
		pktgen.RR("_ipp._tcp.local", dnsTypePTR, pktgen.NameRData("Office Printer._ipp._tcp.local")),
		pktgen.RR("Office Printer._ipp._tcp.local", dnsTypeSRV, pktgen.SRV(631, "printer-a.local")),
		pktgen.RR("Office Printer._ipp._tcp.local", dnsTypeTXT, pktgen.TXT("ty=Acme LaserWriter 9", "usb_MFG=Acme")),
		pktgen.RR("Living Room._googlecast._tcp.local", dnsTypeSRV, pktgen.SRV(8009, "cast-b.local")),
		pktgen.RR("Living Room._googlecast._tcp.local", dnsTypeTXT, pktgen.TXT("md=Chromecast Ultra", "fn=Living Room")),
		pktgen.RR("Door Cam._hap._tcp.local", dnsTypeSRV, pktgen.SRV(80, "cam-c.local")),
		pktgen.RR("Door Cam._hap._tcp.local", dnsTypeTXT, pktgen.TXT("md=Acme Cam 2", "id=02:AA:BB:CC:DD:EE")),
	))
	// one host only, but its address is another machine's: repeated too
	e.Handle(at(mdnsTo(pktgen.Router, pktgen.RouterIP,
		pktgen.RR("Hall TV._airplay._tcp.local", dnsTypeSRV, pktgen.SRV(7000, "hall-tv.local")),
		pktgen.RR("Hall TV._airplay._tcp.local", dnsTypeTXT, pktgen.TXT("model=AppleTV11,1")),
		pktgen.RR("hall-tv.local", dnsTypeA, pktgen.A(far(9))),
	), time.Minute))
	obs, _ := e.Drain(pktgen.T0.Add(time.Minute), true)
	wantSays(t, obs)
	for _, o := range obs {
		if o.Field == observe.Model || o.Field == observe.Kind {
			t.Errorf("the reflector got a device's %s: %q", o.Field, o.Value)
		}
	}
	if c := e.Counters(); c["says_proxy"] != 2 || c["mdns_proxy"] != 2 {
		t.Errorf("counters %v, want says_proxy and mdns_proxy 2", c)
	}
	// a router that only repeats one far host, with that host's address, is caught on its first message
	r2, _ := newEngine(own)
	r2.Handle(mdnsTo(pktgen.Router, pktgen.RouterIP,
		pktgen.RR("Office Printer._ipp._tcp.local", dnsTypeSRV, pktgen.SRV(631, "printer-a.local")),
		pktgen.RR("Office Printer._ipp._tcp.local", dnsTypeTXT, pktgen.TXT("ty=Acme LaserWriter 9")),
		pktgen.RR("printer-a.local", dnsTypeA, pktgen.A(far(5))),
	))
	obs, _ = r2.Drain(pktgen.T0, true)
	wantSays(t, obs)
	if n := countObs(obs, pktgen.Router.String(), observe.Model); n != 0 {
		t.Errorf("the router got the far printer's model")
	}
}

// A Bonjour Sleep Proxy (an Apple TV answering for a sleeping Mac) states the Mac's records with the Mac's address: from then on,
// for the hour, nothing it states is read as its own.
func TestBonjourSleepProxySaysNothingForTheSleepingMac(t *testing.T) {
	t.Parallel()
	e, _ := newEngine(own)
	tv, tvIP := pktgen.MAC{0x02, 0x00, 0x5e, 0x10, 0x00, 0x30}, netip.MustParseAddr("192.168.10.30")
	own := func(d time.Duration) Packet {
		return at(mdnsTo(tv, tvIP,
			pktgen.RR("Living Room._airplay._tcp.local", dnsTypeSRV, pktgen.SRV(7000, "Living-Room.local")),
			pktgen.RR("Living Room._airplay._tcp.local", dnsTypeTXT, pktgen.TXT("model=AppleTV11,1")),
			pktgen.RR("Living-Room.local", dnsTypeA, pktgen.A(tvIP)),
		), d)
	}
	e.Handle(own(0))
	e.Handle(at(mdnsTo(tv, tvIP,
		pktgen.RR("Annas MacBook Pro._companion-link._tcp.local", dnsTypeSRV, pktgen.SRV(49152, "Annas-MacBook-Pro.local")),
		pktgen.RR("Annas MacBook Pro._device-info._tcp.local", dnsTypeTXT, pktgen.TXT("model=MacBookPro18,1", "osxvers=22")),
		pktgen.RR("Annas-MacBook-Pro.local", dnsTypeA, pktgen.A(macbookIP)),
	), time.Minute))
	e.Handle(own(2 * time.Minute))
	obs, _ := e.Drain(pktgen.T0.Add(2*time.Minute), true)
	wantSays(t, obs, tv.String()+" mdns=model=AppleTV11,1") // its own first announcement, before it answered for anybody
	for _, o := range obs {
		if strings.Contains(o.Value, "MacBookPro") {
			t.Errorf("the sleeping Mac's model reached the proxy: %s=%q", o.Field, o.Value)
		}
	}
	if n := e.Counters()["says_proxy"]; n != 2 {
		t.Errorf("says_proxy = %d, want 2", n)
	}
}

// A TXT record whose instance no SRV record of its sender tied to the sender's host is not read (it may be repeated); a CUPS server
// sharing a queue speaks for the printer attached to it.
func TestMDNSUnpairedAndSharedQueuesSayNothing(t *testing.T) {
	t.Parallel()
	e, _ := newEngine(own)
	e.Handle(mdnsTo(brotherMAC, brotherIP, pktgen.RR("Brother DCP-T720DW._ipp._tcp.local", dnsTypeTXT, pktgen.TXT("ty=Brother DCP-T720DW"))))
	e.Handle(mdnsTo(pktgen.PC, pktgen.PCIP,
		pktgen.RR("Office Laser @ pc-anna._ipp._tcp.local", dnsTypeSRV, pktgen.SRV(631, "pc-anna.local")),
		pktgen.RR("Office Laser @ pc-anna._ipp._tcp.local", dnsTypeTXT, pktgen.TXT("rp=printers/Office_Laser", "ty=Acme LaserWriter 9", "printer-type=0x801046")),
	))
	obs, _ := e.Drain(pktgen.T0, true)
	wantSays(t, obs)
	if c := e.Counters(); c["says_unpaired"] != 1 || c["says_proxy"] != 1 {
		t.Errorf("counters %v", c)
	}
}

// The same host named by two MACs within the hour (a host repeated from elsewhere, one machine on two cards): neither's TXT is read.
func TestMDNSHostOfTwoMACsSaysNothing(t *testing.T) {
	t.Parallel()
	e, _ := newEngine(own)
	e.Handle(brotherPrinter())
	_, _ = e.Drain(pktgen.T0, true)
	e.Handle(at(mdnsTo(pktgen.PC, pktgen.PCIP,
		pktgen.RR("Brother DCP-T720DW._ipp._tcp.local", dnsTypeSRV, pktgen.SRV(631, "BRW020000000022.local")),
		pktgen.RR("Brother DCP-T720DW._ipp._tcp.local", dnsTypeTXT, pktgen.TXT("ty=Brother DCP-T720DW")),
	), time.Minute))
	e.Handle(at(mdnsTo(brotherMAC, brotherIP,
		pktgen.RR("Brother DCP-T720DW._ipp._tcp.local", dnsTypeSRV, pktgen.SRV(631, "BRW020000000022.local")),
		pktgen.RR("Brother DCP-T720DW._ipp._tcp.local", dnsTypeTXT, pktgen.TXT("ty=Brother DCP-T720DW", "usb_MDL=DCP-T720DW rev2")),
	), 2*time.Minute))
	obs, _ := e.Drain(pktgen.T0.Add(2*time.Minute), true)
	wantSays(t, obs)
	if n := e.Counters()["says_conflict"]; n != 2 {
		t.Errorf("says_conflict = %d, want 2", n)
	}
}

// A DHCP request whose client hardware address is not its frame's source (a relay, a forger) states nothing about either MAC.
func TestDHCP60OfAnotherMACIsDropped(t *testing.T) {
	t.Parallel()
	e, _ := newEngine(own)
	req := pktgen.DHCP(1, pktgen.PC, netip.Addr{}, netip.Addr{}, pktgen.DHCPOpts{Type: 1, VendorClass: "MSFT 5.0"})
	e.Handle(frameDHCP(pktgen.Router, pktgen.Bcast, zeroIP, bcastIP, 68, 67, req))
	obs, _ := e.Drain(pktgen.T0, true)
	wantSays(t, obs)
	if n := e.Counters()["dhcp_mac_mismatch"]; n != 1 {
		t.Errorf("dhcp_mac_mismatch = %d", n)
	}
}

// An SSDP announcement a multicast router forwarded (the router's MAC, a far address) gives the router nothing: its MAC is the ARP
// sender of an on-link address. The same from an on-link camera is its text.
func TestSSDPRelayedByARouterSaysNothing(t *testing.T) {
	t.Parallel()
	const server = "Linux/3.10 UPnP/1.0 Acme-Cam/2.1"
	notify := pktgen.SSDPNotify(server, "upnp:rootdevice", "uuid:1", "http://198.51.100.214:49152/rootDesc.xml")
	e, _ := newEngine(own)
	e.Handle(Packet{At: pktgen.T0, Data: arpFrom(pktgen.Router, pktgen.RouterIP)})
	e.Handle(udpTTL(pktgen.Router, offLinkIP, ssdpGroup, 1900, 1900, 4, notify))
	cam := pktgen.MAC{0x02, 0x00, 0x5e, 0x10, 0x00, 0x50}
	e.Handle(udpTTL(cam, netip.MustParseAddr("192.168.10.50"), ssdpGroup, 1900, 1900, 4, notify))
	obs, _ := e.Drain(pktgen.T0, true)
	wantSays(t, obs, cam.String()+" ssdpserver="+server)
	for _, o := range obs {
		if o.AssetHint.MAC == pktgen.Router.String() && o.Field != observe.MAC {
			t.Errorf("the router got %s=%q", o.Field, o.Value)
		}
	}
	if n := e.Counters()["says_off_link"]; n != 1 {
		t.Errorf("says_off_link = %d", n)
	}
}

const fritzServer = "FRITZ!Box 7590 UPnP/1.0 AVM FRITZ!Box 7590 154.07.57"

// A device of another network on the same wire (a VLAN of a trunk read on a SPAN port) sends its announcement with its own MAC and
// its own off-link address: it is read by that MAC only, with no address, as a model and a text.
func TestSSDPFromAnotherVLANIsReadByMACOnly(t *testing.T) {
	t.Parallel()
	e, _ := newEngine(own)
	dev := pktgen.MAC{0x02, 0x00, 0x5e, 0x10, 0x00, 0x60}
	e.Handle(Packet{At: pktgen.T0, Data: arpFrom(pktgen.Router, pktgen.RouterIP)}) // a router elsewhere on the link changes nothing
	e.Handle(udpTTL(dev, offLinkIP, ssdpGroup, 1900, 1900, 4, pktgen.SSDPNotify(fritzServer, "upnp:rootdevice", "uuid:1", "http://198.51.100.214/")))
	obs, _ := e.Drain(pktgen.T0, true)
	wantSays(t, obs, dev.String()+" ssdpserver="+fritzServer)
	if !obsSet(obs)[dev.String()+" model=FRITZ!Box 7590 @ 0.5"] {
		t.Errorf("no model by MAC only: %v", obsSet(obs))
	}
	for _, o := range obs {
		if o.AssetHint.MAC == dev.String() && (o.AssetHint.IP.IsValid() || o.Field == observe.SelfIP) {
			t.Errorf("an off-link address reached the sink: %+v", o)
		}
	}
}

// A MAC whose frames carried two off-link sources within the hour forwards for others (a router heard before its ARP, a gateway that
// never ARPs on this link): its announcements give nothing.
func TestSSDPOfAMACCarryingTwoOffLinkSourcesSaysNothing(t *testing.T) {
	t.Parallel()
	e, _ := newEngine(own)
	gw := pktgen.MAC{0x02, 0x00, 0x5e, 0x10, 0x00, 0x61}
	far := netip.MustParseAddr("203.0.113.9")
	e.Handle(Packet{At: pktgen.T0, Data: pktgen.UDPFrame(pktgen.PC, gw, far, pktgen.PCIP, 443, 50000, []byte("x"))}) // traffic it forwards
	e.Handle(at(udpTTL(gw, offLinkIP, ssdpGroup, 1900, 1900, 4, pktgen.SSDPNotify(fritzServer, "upnp:rootdevice", "uuid:1", "http://198.51.100.214/")), time.Second))
	// two announcements of two far senders through one MAC
	two, _ := newEngine(own)
	other := netip.MustParseAddr("198.51.100.215")
	two.Handle(udpTTL(gw, offLinkIP, ssdpGroup, 1900, 1900, 4, pktgen.SSDPNotify("Linux/3.10 UPnP/1.0 Acme-Cam/2.1", "upnp:rootdevice", "uuid:1", "http://x/")))
	two.Handle(at(udpTTL(gw, other, ssdpGroup, 1900, 1900, 4, pktgen.SSDPNotify(fritzServer, "upnp:rootdevice", "uuid:2", "http://y/")), time.Second))
	for i, eng := range []*Engine{e, two} {
		obs, _ := eng.Drain(pktgen.T0.Add(time.Second), true)
		for _, o := range obs {
			if o.Value == fritzServer || o.Field == observe.Model {
				t.Errorf("case %d: the forwarding MAC got %s=%q", i, o.Field, o.Value)
			}
		}
	}
}

// A MAC the book still holds back (one frame, no second yet) gets neither its text queued nor the text marked as sent: it goes with
// the device's first rows once the MAC is let in.
func TestSaysOfAWaitingMACAreNeitherQueuedNorMarked(t *testing.T) {
	t.Parallel()
	cfg := own
	cfg.Devices = newDeviceBook(bookLimits{PerMinute: maxNewMACsPerMinute, PerHour: maxNewMACsPerHour, ConfirmAfter: confirmAfter})
	e, _ := newEngine(cfg)
	e.Handle(lldpFrom(pktgen.Switch, junosDesc))
	if obs, _ := e.Drain(pktgen.T0, false); len(saysSet(obs)) != 0 {
		t.Fatalf("a waiting MAC's text was queued: %v", saysSet(obs))
	}
	e.Handle(at(lldpFrom(pktgen.Switch, junosDesc), 3*time.Second))
	obs, _ := e.Drain(pktgen.T0.Add(3*time.Second), false)
	wantSays(t, obs, pktgen.Switch.String()+" lldp="+junosDesc)
}

// When the queue is full the says items go first (heard again within the hour), then the oldest observations; a text that went is
// no longer marked as sent. Requeue follows the same order.
func TestAFullQueueDropsSaysFirst(t *testing.T) {
	t.Parallel()
	e, _ := newEngine(own)
	e.Handle(lldpFrom(pktgen.Switch, junosDesc))
	queued, _ := e.Drain(pktgen.T0, false)
	says := queued[slices.IndexFunc(queued, func(o observe.Observation) bool { return isSays(o.Field) })]
	fill := func(n int) []observe.Observation {
		out := make([]observe.Observation, n)
		for i := range out {
			out[i] = obsOf(pktgen.PC.String(), fmt.Sprintf("host-%d", i))
		}
		return out
	}
	e.Requeue(append(append(fill(10), says), fill(maxPending-11)...))
	e.queue(pktgen.T0, mac(pktgen.Router), netip.Addr{}, observe.Hostname, "router-1", 0.6)
	obs, _ := e.Drain(pktgen.T0, false)
	if len(obs) != maxPending || len(saysSet(obs)) != 0 || obs[0].Value != "host-0" || obs[len(obs)-1].Value != "router-1" {
		t.Errorf("%d items, says %v, first %q last %q", len(obs), saysSet(obs), obs[0].Value, obs[len(obs)-1].Value)
	}
	if len(e.says.sent) != 0 {
		t.Error("a discarded text is still marked as sent")
	}
	e.Requeue(append(fill(maxPending), says))
	obs, _ = e.Drain(pktgen.T0, false)
	if len(obs) != maxPending || len(saysSet(obs)) != 0 {
		t.Errorf("Requeue over the bound kept %d items, says %v", len(obs), saysSet(obs))
	}
}

// A says item whose delivery failed or met core's budget is unmarked and may go again.
func TestUnmarkedSaysMayGoAgain(t *testing.T) {
	t.Parallel()
	e, _ := newEngine(own)
	e.Handle(lldpFrom(pktgen.Switch, junosDesc))
	obs, _ := e.Drain(pktgen.T0, false)
	e.Unmark(obs)
	e.say(pktgen.T0.Add(time.Minute), mac(pktgen.Switch), observe.SaysLLDP, junosDesc)
	obs, _ = e.Drain(pktgen.T0.Add(time.Minute), false)
	wantSays(t, obs, pktgen.Switch.String()+" lldp="+junosDesc)
}

// An older core does not know the says fields and rejects each as invalid_item: counted as says_rejected, apart from the observations.
func TestAnOlderCoreRejectsSaysApart(t *testing.T) {
	t.Parallel()
	e := newDeliverEnv(t)
	e.link.post = func(req *sensorlink.ObservationsRequest) (sensorlink.ObservationsReply, error) {
		rep := sensorlink.ObservationsReply{AckSeq: req.Seq, Rejected: []sensorlink.Rejected{}}
		for i, it := range req.Items {
			if strings.HasPrefix(it.Field, sensorlink.SaysFieldPrefix) {
				rep.Rejected = append(rep.Rejected, sensorlink.Rejected{Index: i, Code: "invalid_item"})
			}
		}
		return rep, nil
	}
	batch := append(goodBatch(2), observe.Observation{AssetHint: observe.AssetHint{MAC: "00:00:0c:00:00:01"}, Field: saysField(observe.SaysLLDP),
		Value: junosDesc, Source: observe.Passive, SeenAt: pktgen.T0})
	if got := e.r.deliver(t.Context(), e.eng, batch); got != delivered {
		t.Fatalf("deliver = %v", got)
	}
	if c := e.eng.Counters(); c["says_rejected"] != 1 || c["observation_rejected"] != 0 {
		t.Errorf("counters %v", c)
	}
}

// An avahi reflector may send a far host's SRV and TXT in one message and its address in another: the address of one of the sender's
// SRV hosts at another machine's address, in any message of the hour and in any order, makes it a proxy.
func TestMDNSReflectorAddressInAnotherMessageIsCaught(t *testing.T) {
	t.Parallel()
	far := netip.MustParseAddr("10.20.30.5")
	srv := pktgen.RR("Office Printer._ipp._tcp.local", dnsTypeSRV, pktgen.SRV(631, "printer-a.local"))
	txt := pktgen.RR("Office Printer._ipp._tcp.local", dnsTypeTXT, pktgen.TXT("ty=Acme LaserWriter 9"))
	addr := pktgen.RR("printer-a.local", dnsTypeA, pktgen.A(far))
	for name, msgs := range map[string][][]pktgen.DNSRecord{
		"SRV, then the address, then the TXT": {{srv}, {addr}, {txt}},
		"the address, then SRV and TXT":       {{addr}, {srv, txt}},
	} {
		e, _ := newEngine(own)
		for i, m := range msgs {
			e.Handle(at(mdnsTo(pktgen.Router, pktgen.RouterIP, m...), time.Duration(i)*time.Minute))
		}
		obs, _ := e.Drain(pktgen.T0.Add(time.Hour), true)
		wantSays(t, obs)
		if n := countObs(obs, pktgen.Router.String(), observe.Model); n != 0 {
			t.Errorf("%s: the reflector got the far printer's model", name)
		}
		if n := e.Counters()["says_proxy"]; n != 1 {
			t.Errorf("%s: says_proxy = %d, want 1", name, n)
		}
	}
	// a machine that states its host at its own address and another of its addresses stays its own
	e, _ := newEngine(own)
	e.Handle(mdnsTo(brotherMAC, brotherIP, pktgen.RR("Brother DCP-T720DW._ipp._tcp.local", dnsTypeSRV, pktgen.SRV(631, "BRW020000000022.local"))))
	e.Handle(at(mdnsTo(brotherMAC, brotherIP, pktgen.RR("BRW020000000022.local", dnsTypeA, pktgen.A(brotherIP)),
		pktgen.RR("BRW020000000022.local", dnsTypeA, pktgen.A(netip.MustParseAddr("192.168.20.40")))), time.Minute))
	e.Handle(at(mdnsTo(brotherMAC, brotherIP, pktgen.RR("Brother DCP-T720DW._ipp._tcp.local", dnsTypeTXT, pktgen.TXT("ty=Brother DCP-T720DW"))), 2*time.Minute))
	obs, _ := e.Drain(pktgen.T0.Add(2*time.Minute), true)
	wantSays(t, obs, brotherMAC.String()+" mdns=ty=Brother DCP-T720DW")
}

// The memory of mDNS senders is made only for MACs the book lets in: a flood of forged MACs, each held back, leaves none; a sender's
// memory has a fixed size and keeps names as hashes.
func TestMDNSMemoryIsOnlyForAdmittedSenders(t *testing.T) {
	t.Parallel()
	cfg := own
	cfg.Devices = newDeviceBook(bookLimits{PerMinute: maxNewMACsPerMinute, PerHour: maxNewMACsPerHour, ConfirmAfter: confirmAfter})
	e, _ := newEngine(cfg)
	for i := range 500 {
		m := pktgen.MAC{0x02, 0x66, 0x00, 0x00, byte(i >> 8), byte(i)}
		inst := fmt.Sprintf("%s._ipp._tcp.local", strings.Repeat("x", 60)+fmt.Sprint(i))
		e.Handle(mdnsTo(m, brotherIP, pktgen.RR(inst, dnsTypeSRV, pktgen.SRV(631, strings.Repeat("h", 60)+".local"))))
	}
	if n := len(e.says.mdns); n != 0 {
		t.Errorf("%d senders remembered while the book holds them back", n)
	}
	if n := len(e.says.hosts); n != 0 {
		t.Errorf("%d host names remembered while the book holds their senders back", n)
	}
	// once let in, a sender of many instances keeps a bounded number of them
	e.Handle(mdnsTo(brotherMAC, brotherIP, pktgen.RR("a._ipp._tcp.local", dnsTypeSRV, pktgen.SRV(631, "h.local"))))
	e.Handle(at(mdnsTo(brotherMAC, brotherIP, pktgen.RR("a._ipp._tcp.local", dnsTypeSRV, pktgen.SRV(631, "h.local"))), 3*time.Second))
	for i := range 40 {
		e.Handle(at(mdnsTo(brotherMAC, brotherIP, pktgen.RR(fmt.Sprintf("p%d._ipp._tcp.local", i), dnsTypeSRV, pktgen.SRV(631, "h.local"))), 4*time.Second))
	}
	s := e.says.mdns[mac(brotherMAC)]
	if s == nil {
		t.Fatal("the admitted sender is not remembered")
	}
	kept := 0
	for _, l := range s.labels {
		if within(l.at, pktgen.T0.Add(4*time.Second)) {
			kept++
		}
	}
	if kept != maxMDNSLabels || !e.paired(mac(brotherMAC), "p39", pktgen.T0.Add(4*time.Second)) || e.paired(mac(brotherMAC), "a", pktgen.T0.Add(4*time.Second)) {
		t.Errorf("%d instances kept, want the %d most recent", kept, maxMDNSLabels)
	}
}

// A full queue with no text in it drops the new text, never an observation; the text is not marked as sent and goes when there is room.
func TestAFullQueueWithoutSaysDropsTheNewText(t *testing.T) {
	t.Parallel()
	e, _ := newEngine(own)
	fill := make([]observe.Observation, maxPending)
	for i := range fill {
		fill[i] = obsOf(pktgen.PC.String(), fmt.Sprintf("host-%d", i))
	}
	e.Requeue(fill)
	e.say(pktgen.T0, mac(pktgen.Switch), observe.SaysLLDP, junosDesc)
	obs, _ := e.Drain(pktgen.T0, false)
	if len(obs) != maxPending || len(saysSet(obs)) != 0 || obs[0].Value != "host-0" || obs[maxPending-1].Value != fmt.Sprintf("host-%d", maxPending-1) {
		t.Errorf("says %v, first %q, last %q", saysSet(obs), obs[0].Value, obs[maxPending-1].Value)
	}
	if n := e.Counters()["observations_dropped"]; n == 0 {
		t.Error("the dropped text was not counted")
	}
	e.say(pktgen.T0.Add(time.Minute), mac(pktgen.Switch), observe.SaysLLDP, junosDesc)
	obs, _ = e.Drain(pktgen.T0.Add(time.Minute), false)
	wantSays(t, obs, pktgen.Switch.String()+" lldp="+junosDesc)
}
