package capture

import (
	"fmt"
	"net/netip"
	"sort"
	"testing"
	"time"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/modules/sensor-passive/internal/pktgen"
)

// realLAN is the box of the recording discovery-real.pcap: its card on 192.0.2.0/24. A second subnet, 198.51.100.0/24, shares
// the wire; the box has no address in it.
var realLAN = engineConfig{
	OwnMACs:     []string{pktgen.Box.String()},
	OwnIPs:      []netip.Addr{netip.MustParseAddr("192.0.2.2")},
	OwnPrefixes: []netip.Prefix{netip.MustParsePrefix("192.0.2.2/24")},
}

// discovery-real.pcap holds discovery frames recorded on a real office LAN (the device-specific MAC bytes, the host names, a
// serial, a licence id and a server UUID replaced by neutral values of the same length): a MikroTik RB760iGS branded "ISP" (LLDP
// from its port :8a naming chassis :86, CDP and MNDP from :8a), a Grandstream GXP1610 phone (CDP), two Windows PCs (LLDP with the
// computer name as chassis ID, browse announcements, one of them from the other subnet), a Windows PC's browse and WS-Discovery,
// an HP iLO 4 (SSDP NOTIFY), a Juniper EX4200 (LLDP from a port, management address), an ARP probe, a Brother printer's mDNS
// answer (TTL 255) and a Windows PC's mDNS from the other subnet (TTL 1). The addresses are documentation ranges and the router's
// brand token a neutral one (the cut script rewrites them in every field and recomputes the checksums).
func TestRealDiscoveryFrames(t *testing.T) {
	t.Parallel()
	e := replay(t, "discovery-real.pcap", realLAN)
	obs, _ := e.Drain(pktgen.T0.Add(time.Hour), true)
	got := obsSet(obs)
	const (
		chassis  = "d0:ea:11:00:01:86" // the MikroTik's chassis, named by its LLDP
		port     = realRouterPort      // the MikroTik's port: CDP, MNDP and the LLDP frames' source
		phone    = realPhone
		pc       = realPC
		pcOther  = realPCOther
		pc3      = "e0:2e:0b:00:05:8a"
		ilo      = "94:57:a5:00:07:aa"
		juniper  = "3c:8a:b0:00:08:80"
		prober   = "10:2d:41:00:09:1d"
		printer  = "4c:d5:77:00:0b:f2"
		pcSecond = "bc:0f:f3:00:06:56"
	)
	want := []string{
		// LLDP names the chassis; its management address is stated, its description gives the board and RouterOS 7 (branded "ISP")
		chassis + " mac=" + chassis + " @ 0.9", chassis + " hostname=ISP @ 0.7", chassis + " stated_ip=192.0.2.175 @ 0.6",
		chassis + " model=RB760iGS @ 0.5", chassis + " os=RouterOS 7.25.2 @ 0.5", chassis + " kind=router @ 0.6", // Bridge and Router: its description names RouterOS
		chassis + " vendor=Routerboard.com @ 0.4",
		// CDP and MNDP from the port: MNDP's own address is self_ip; the CDP address and RouterOS come from a MikroTik MAC
		port + " mac=" + port + " @ 0.9", port + " hostname=ISP @ 0.7", port + " stated_ip=192.0.2.175 @ 0.6",
		port + " self_ip=192.0.2.175 @ 0.9", port + " model=RB760iGS @ 0.5", port + " os=RouterOS 7.25.2 @ 0.5",
		port + " vendor=Routerboard.com @ 0.4",
		// the phone: CDP's platform, its firmware in one fixed form, its address; the device ID holds colons: no host name
		phone + " mac=" + phone + " @ 0.9", phone + " model=GXP1610 @ 0.5", phone + " os=Grandstream GXP1610 firmware 1.0.4.152 @ 0.5",
		phone + " stated_ip=192.0.2.109 @ 0.6", phone + " vendor=Grandstream Networks, Inc. @ 0.4",
		// Windows: the computer name from LLDP's chassis ID; the browse announcement says Windows; on-link: its address
		pc + " mac=" + pc + " @ 0.9", pc + " hostname=PC-DESK-2 @ 0.7", pc + " os=Microsoft Windows @ 0.4", pc + " kind=pc @ 0.2",
		pc + " self_ip=192.0.2.113 @ 0.9", pc + " vendor=HP Inc. @ 0.4",
		// the same from the other subnet: name and family, no address
		pcOther + " mac=" + pcOther + " @ 0.9", pcOther + " hostname=PC-OFFICE-1 @ 0.7", pcOther + " os=Microsoft Windows @ 0.4", pcOther + " kind=pc @ 0.2",
		pcOther + " vendor=GIGA-BYTE TECHNOLOGY CO.,LTD. @ 0.4",
		// browse only: the name at the browse confidence; its browse broadcast and WS-Discovery give its address
		pc3 + " hostname=DESKTOP-ABC1234 @ 0.4", pc3 + " os=Microsoft Windows @ 0.4", pc3 + " kind=pc @ 0.2", pc3 + " self_ip=192.0.2.117 @ 0.9",
		pc3 + " vendor=Intel Corporate @ 0.4",
		// the iLO: its NOTIFY names generation and firmware, and gives its address
		ilo + " model=iLO 4 @192.0.2.100 0.5", ilo + " os=HPE iLO 4 firmware 2.77 @192.0.2.100 0.5",
		ilo + " self_ip=192.0.2.100 @ 0.9", ilo + " vendor=Hewlett Packard @ 0.4",
		// the Juniper: LLDP from a port of the chassis' block, its management address stated
		juniper + " mac=" + juniper + " @ 0.9", juniper + " model=EX4200-48T @ 0.5", juniper + " os=JUNOS 15.1R7.9 @ 0.5",
		juniper + " kind=switch @ 0.6", juniper + " stated_ip=192.0.2.47 @ 0.6", juniper + " vendor=Juniper Networks @ 0.4",
		// an ARP probe names the address its sender is about to take
		prober + " mac=" + prober + " @ 0.9", prober + " intended_ip=192.0.2.254 @ 0.6",
		prober + " vendor=Sichuan AI-Link Technology Co., Ltd. @ 0.4",
		// the printer's mDNS answer (TTL 255, on-link): as before, its address, and its model from the TXT key ty (0.4)
		printer + " hostname=brw4cd577000bf2 @192.0.2.200 0.6", printer + " kind=printer @192.0.2.200 0.5", printer + " model=Brother DCP-T720DW @192.0.2.200 0.4",
		printer + " self_ip=192.0.2.200 @ 0.9", printer + " vendor=CHONGQING FUGUI ELECTRONICS CO.,LTD. @ 0.4",
		// a Windows PC's second card on the other subnet: its mDNS to 224.0.0.251 (never forwarded) gives its address
		pcSecond + " self_ip=198.51.100.214 @ 0.9", pcSecond + " vendor=HP Inc. @ 0.4",
		// the texts the devices state about themselves (says.go); the printer's TXT keys are not among them: its answer holds no SRV
		// record tying the TXT records to its host (says_unpaired)
		chassis + " says.lldp=ISP RouterOS 7.25.2 2026-11-20 11:11:10 RB760iGS @ 0.0", port + " says.cdp=7.25.2 2026-11-20 11:11:10 @ 0.0",
		phone + " says.cdp=GXP1610 1.0.4.152 @ 0.0", ilo + " says.ssdpserver=HP-iLO-4/2.77 UPnP/1.0 HP-iLO/2.0 @ 0.0",
		// the iLO's root device names its own address: its description's address goes to core (INV-14); its broken "/(null)" ones do not
		ilo + " upnp.location=http://192.0.2.100:80/upnp/BasicDevice.xml#bc5a4d447aae1e6b @192.0.2.100 0.0",
		juniper + " says.lldp=Juniper Networks, Inc. ex4200-48t Ethernet Switch, kernel JUNOS 15.1R7.9, Build date: 2018-09-11 05:33:40 UTC Copyright (c) 1996-2018 Juniper Networks, Inc. @ 0.0",
	}
	for _, w := range want {
		if !got[w] {
			t.Errorf("missing %q", w)
		}
	}
	if len(got) != len(want) {
		var lines []string
		for g := range got {
			lines = append(lines, g)
		}
		sort.Strings(lines)
		for _, l := range lines {
			t.Log(l)
		}
		t.Errorf("%d distinct observations, want %d", len(got), len(want))
	}
	// that PC's mDNS (TTL 1) names only identifiers: its address is all it gives, and no host name
	if n := countObs(obs, pcSecond, observe.Hostname); n != 0 {
		t.Errorf("an identifier name became a host name (%d)", n)
	}
	if c := e.Counters(); c["malformed_lldp"]+c["malformed_udp"]+c["malformed_ethernet"] != 0 {
		t.Errorf("real frames counted as malformed: %v", c)
	}
}

// fixture box: 192.168.10.2/24 (own). Hosts of 192.168.10.0/24 are on-link; 198.51.100.0/24 shares the wire but not the box's networks.
var (
	offLinkIP = netip.MustParseAddr("198.51.100.214")
	subnetBC  = netip.MustParseAddr("192.168.10.255")
	mdnsGroup = netip.MustParseAddr("224.0.0.251")
)

// udpTTL is a UDP frame from src with the IP TTL ttl.
func udpTTL(src pktgen.MAC, sip, dip netip.Addr, sport, dport uint16, ttl byte, payload []byte) Packet {
	b := pktgen.UDPFrame(pktgen.Bcast, src, sip, dip, sport, dport, payload)
	b[14+8] = ttl
	return Packet{At: pktgen.T0, Data: b}
}

func selfIPs(obs []observe.Observation) []string {
	var out []string
	for _, o := range obs {
		if o.Field == observe.SelfIP {
			out = append(out, o.AssetHint.MAC+"="+o.Value)
		}
	}
	return out
}

func TestSelfIPOnlyFromOnLinkAnnouncementsToTheLink(t *testing.T) {
	t.Parallel()
	pc, ip := pktgen.PC, pktgen.PCIP
	for _, c := range []struct {
		name string
		p    Packet
		want bool
	}{
		{"LLMNR to 224.0.0.252", udpTTL(pc, ip, netip.MustParseAddr("224.0.0.252"), 50000, 5355, 1, nil), true},
		{"mDNS with TTL 255", udpTTL(pc, ip, mdnsGroup, 5353, 5353, 255, nil), true},
		{"mDNS with TTL 1 (224.0.0.251 is never forwarded)", udpTTL(pc, ip, mdnsGroup, 5353, 5353, 1, nil), true},
		{"SSDP NOTIFY", udpTTL(pc, ip, ssdpGroup, 1900, 1900, 4, nil), true},
		{"SSDP from another subnet (a multicast router's frame)", udpTTL(pc, offLinkIP, ssdpGroup, 1900, 1900, 3, nil), false},
		{"WS-Discovery", udpTTL(pc, ip, ssdpGroup, 50000, 3702, 1, nil), true},
		{"NetBIOS name service to the subnet broadcast", udpTTL(pc, ip, subnetBC, 137, 137, 128, nil), true},
		{"NetBIOS to another subnet's broadcast", udpTTL(pc, ip, netip.MustParseAddr("10.0.0.255"), 137, 137, 128, nil), false},
		{"NetBIOS to 255.255.255.255", udpTTL(pc, ip, limitedBroadcast, 137, 137, 128, nil), true},
		{"browse to the subnet broadcast", udpTTL(pc, ip, subnetBC, 138, 138, 128, nil), true},
		{"a unicast LLMNR answer", udpTTL(pc, ip, pktgen.RouterIP, 5355, 50000, 128, nil), false},
		{"another port to the broadcast", udpTTL(pc, ip, limitedBroadcast, 9999, 9999, 64, nil), false},
		{"from the network address", udpTTL(pc, netip.MustParseAddr("192.168.10.0"), limitedBroadcast, 137, 137, 64, nil), false},
		{"from the broadcast address", udpTTL(pc, subnetBC, limitedBroadcast, 137, 137, 64, nil), false},
		{"from the box's own address", udpTTL(pc, pktgen.BoxIP, limitedBroadcast, 137, 137, 64, nil), false},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			e, _ := newEngine(own)
			e.Handle(c.p)
			obs, _ := e.Drain(pktgen.T0, true)
			if got := selfIPs(obs); (len(got) == 1 && got[0] == pc.String()+"="+ip.String()) != c.want || len(got) > 1 {
				t.Errorf("self_ip %v, want it: %v", got, c.want)
			}
		})
	}
	// A host of another subnet on the box's wire (a second card, a second subnet): a packet to 224.0.0.0/24 or 255.255.255.255 never
	// crosses a router, so its source is the sender's own address; to 239.255.255.250 (forwarded by a multicast router) or to a subnet's
	// broadcast it is not. A box that knows none of its networks is the same for these two.
	for _, c := range []struct {
		name string
		cfg  engineConfig
		p    Packet
		want bool
	}{
		{"mDNS to 224.0.0.251", own, udpTTL(pc, offLinkIP, mdnsGroup, 5353, 5353, 1, nil), true},
		{"LLMNR to 224.0.0.252", own, udpTTL(pc, offLinkIP, netip.MustParseAddr("224.0.0.252"), 50000, 5355, 1, nil), true},
		{"NetBIOS to 255.255.255.255", own, udpTTL(pc, offLinkIP, limitedBroadcast, 137, 137, 128, nil), true},
		{"no networks known, to 255.255.255.255", engineConfig{OwnMACs: own.OwnMACs, OwnIPs: own.OwnIPs}, udpTTL(pc, offLinkIP, limitedBroadcast, 137, 137, 128, nil), true},
		{"SSDP to 239.255.255.250", own, udpTTL(pc, offLinkIP, ssdpGroup, 1900, 1900, 4, nil), false},
		{"browse to its own subnet's broadcast", own, udpTTL(pc, offLinkIP, netip.MustParseAddr("198.51.100.255"), 138, 138, 128, nil), false},
		{"no networks known, to a subnet broadcast", engineConfig{OwnMACs: own.OwnMACs, OwnIPs: own.OwnIPs}, udpTTL(pc, ip, subnetBC, 137, 137, 128, nil), false},
		{"a link-local source", own, udpTTL(pc, netip.MustParseAddr("169.254.10.20"), mdnsGroup, 5353, 5353, 255, nil), false},
	} {
		e, _ := newEngine(c.cfg)
		e.Handle(c.p)
		obs, _ := e.Drain(pktgen.T0, true)
		src := c.p.Data[26:30]
		want := pc.String() + "=" + netip.AddrFrom4([4]byte(src)).String()
		if got := selfIPs(obs); (len(got) == 1 && got[0] == want) != c.want || len(got) > 1 {
			t.Errorf("%s: self_ip %v, want it: %v", c.name, got, c.want)
		}
	}
}

// The address an mDNS or SSDP observation already carried binds it to the MAC. An mDNS answer to 224.0.0.251 (never forwarded) that
// names the sender's own address keeps it for the host name, from another subnet on the same wire too; SSDP from another subnet (a
// multicast router forwards it) and the other mDNS records of such a sender are left without one.
func TestMDNSAndSSDPHintsFollowTheLinkRule(t *testing.T) {
	t.Parallel()
	answer := pktgen.DNSMessage(0, true, nil, []pktgen.DNSRecord{pktgen.RR("ws7.local", 1, pktgen.A(offLinkIP))})
	notify := pktgen.SSDPNotify("FRITZ!Box 7590 UPnP/1.0 AVM FRITZ!Box 7590 154.07.57", "upnp:rootdevice", "uuid:1", "http://x/")
	e, _ := newEngine(own)
	e.Handle(udpTTL(pktgen.PC, offLinkIP, mdnsGroup, 5353, 5353, 255, answer))
	e.Handle(Packet{At: pktgen.T0, Data: arpFrom(pktgen.Router, pktgen.RouterIP)}) // the router's LAN face
	e.Handle(udpTTL(pktgen.Router, offLinkIP, ssdpGroup, 1900, 1900, 4, notify))
	obs, _ := e.Drain(pktgen.T0, true)
	got := obsSet(obs)
	for _, w := range []string{pktgen.PC.String() + " hostname=ws7 @" + offLinkIP.String() + " 0.6", pktgen.PC.String() + " self_ip=" + offLinkIP.String() + " @ 0.9"} {
		if !got[w] {
			t.Errorf("missing %q in %v", w, got)
		}
	}
	// A NOTIFY a multicast router forwarded carries the router's MAC and the far sender's address: what it states is about nobody
	// the frame names, so the router gets neither the far device's address nor its model or text (its own ARP gives its MAC row).
	for _, o := range obs {
		if o.AssetHint.MAC == pktgen.Router.String() && o.Field != observe.MAC {
			t.Errorf("a forwarded SSDP sender's announcement reached the router's MAC: %+v", o)
		}
	}
	if n := e.Counters()["says_off_link"]; n != 1 {
		t.Errorf("says_off_link = %d, want 1", n)
	}
	// the same answer sent to one host (not to the link) keeps the on-link rule: no address
	uni, _ := newEngine(own)
	uni.Handle(udpTTL(pktgen.PC, offLinkIP, pktgen.RouterIP, 5353, 5353, 255, answer))
	obs, _ = uni.Drain(pktgen.T0, true)
	for _, o := range obs {
		if o.AssetHint.IP.IsValid() || o.Field == observe.SelfIP {
			t.Errorf("a unicast answer from another subnet gave an address: %+v", o)
		}
	}
	on, _ := newEngine(own)
	on.Handle(udpTTL(pktgen.Router, pktgen.RouterIP, ssdpGroup, 1900, 1900, 4, notify))
	obs, _ = on.Drain(pktgen.T0, true)
	if !obsSet(obs)[pktgen.Router.String()+" model=FRITZ!Box 7590 @192.168.10.1 0.5"] {
		t.Errorf("on-link SSDP lost its address: %v", obsSet(obs))
	}
}

func statedIPs(obs []observe.Observation) []string {
	var out []string
	for _, o := range obs {
		if o.Field == observe.StatedIP {
			out = append(out, o.AssetHint.MAC+"="+o.Value)
			if o.AssetHint.IP.IsValid() {
				out = append(out, "with a hint address")
			}
		}
	}
	return out
}

func intendedIPs(obs []observe.Observation) []string {
	var out []string
	for _, o := range obs {
		if o.Field == observe.IntendedIP {
			out = append(out, o.AssetHint.MAC+"="+o.Value)
			if o.AssetHint.IP.IsValid() {
				out = append(out, "with a hint address")
			}
		}
	}
	return out
}

// An ARP probe names the address its sender is about to take (intended_ip), never a stated management address; a link-local
// probe (IPv4LL, RFC 3927) names nothing the inventory takes, and is dropped here, counted.
func TestARPProbeStatesTheAddress(t *testing.T) {
	t.Parallel()
	zero := netip.IPv4Unspecified()
	for _, c := range []struct {
		name string
		p    []byte
		want string
	}{
		{"probe", pktgen.ARP(pktgen.Bcast, 1, pktgen.PC, zero, pktgen.MAC{}, pktgen.PCIP), pktgen.PC.String() + "=" + pktgen.PCIP.String()},
		{"probe of the box's address", pktgen.ARP(pktgen.Bcast, 1, pktgen.PC, zero, pktgen.MAC{}, pktgen.BoxIP), ""},
		{"probe of a broadcast address", pktgen.ARP(pktgen.Bcast, 1, pktgen.PC, zero, pktgen.MAC{}, bcastIP), ""},
		{"announcement (already a binding)", pktgen.ARP(pktgen.Bcast, 1, pktgen.PC, pktgen.PCIP, pktgen.MAC{}, pktgen.PCIP), ""},
		{"reply from 0.0.0.0", pktgen.ARP(pktgen.Router, 2, pktgen.PC, zero, pktgen.Router, pktgen.PCIP), ""},
		{"link-local probe", pktgen.ARP(pktgen.Bcast, 1, pktgen.PC, zero, pktgen.MAC{}, netip.MustParseAddr("169.254.10.20")), ""},
	} {
		e, _ := newEngine(own)
		e.Handle(Packet{At: pktgen.T0, Data: c.p})
		obs, _ := e.Drain(pktgen.T0, true)
		if got := fmt.Sprint(intendedIPs(obs)); got != fmt.Sprint(nonEmpty(c.want)) {
			t.Errorf("%s: %s, want %v", c.name, got, nonEmpty(c.want))
		}
		if s := statedIPs(obs); len(s) != 0 {
			t.Errorf("%s: a probe stated %v", c.name, s)
		}
		if c.name == "link-local probe" && e.Counters()["non_unicast_ip"] != 1 {
			t.Errorf("a link-local probe not counted: %v", e.Counters())
		}
	}
}

func nonEmpty(s string) []string {
	if s == "" {
		return nil
	}
	return []string{s}
}

func TestDHCPSelectingStatesTheOfferedAddress(t *testing.T) {
	t.Parallel()
	ip, srv := pktgen.PhoneIP, pktgen.RouterIP
	for _, c := range []struct {
		name string
		msg  []byte
		src  pktgen.MAC
		want string
	}{
		{"SELECTING", pktgen.DHCP(1, pktgen.Phone, netip.Addr{}, netip.Addr{}, pktgen.DHCPOpts{Type: 3, Requested: ip, ServerID: srv}), pktgen.Phone, pktgen.Phone.String() + "=" + ip.String()},
		{"INIT-REBOOT (no server id)", pktgen.DHCP(1, pktgen.Phone, netip.Addr{}, netip.Addr{}, pktgen.DHCPOpts{Type: 3, Requested: ip}), pktgen.Phone, ""},
		{"RENEWING (ciaddr)", pktgen.DHCP(1, pktgen.Phone, ip, netip.Addr{}, pktgen.DHCPOpts{Type: 3, Requested: ip, ServerID: srv}), pktgen.Phone, ""},
		{"DISCOVER", pktgen.DHCP(1, pktgen.Phone, netip.Addr{}, netip.Addr{}, pktgen.DHCPOpts{Type: 1, Requested: ip, ServerID: srv}), pktgen.Phone, ""},
		{"another MAC's request", pktgen.DHCP(1, pktgen.Phone, netip.Addr{}, netip.Addr{}, pktgen.DHCPOpts{Type: 3, Requested: ip, ServerID: srv}), pktgen.PC, ""},
	} {
		e, _ := newEngine(own)
		e.Handle(frameDHCP(c.src, pktgen.Bcast, zeroIP, bcastIP, 68, 67, c.msg))
		obs, _ := e.Drain(pktgen.T0, true)
		if got := fmt.Sprint(intendedIPs(obs)); got != fmt.Sprint(nonEmpty(c.want)) {
			t.Errorf("%s: %s, want %v", c.name, got, nonEmpty(c.want))
		}
	}
	// INV-7: an excluded requested address leaves nothing
	e, _ := newEngine(spanCfg(Filter{"host", ip.String()}))
	e.Handle(frameDHCP(pktgen.Phone, pktgen.Bcast, zeroIP, bcastIP, 68, 67, pktgen.DHCP(1, pktgen.Phone, netip.Addr{}, netip.Addr{}, pktgen.DHCPOpts{Type: 3, Requested: ip, ServerID: srv})))
	if obs, _ := e.Drain(pktgen.T0, true); len(obs) != 0 {
		t.Errorf("an excluded address: %+v", obs)
	}
}

func TestLLDPManagementAddressChassisNameAndBlock(t *testing.T) {
	t.Parallel()
	mgmt := netip.MustParseAddr("192.168.10.40")
	desc := "Juniper Networks, Inc. ex2300-24t Ethernet Switch, kernel JUNOS 18.2R3.4, Build date: x"
	port := pktgen.MAC{0xaa, 0xbb, 0xcc, 0x00, 0x00, 0x33} // a port of the switch's block (aa:bb:cc:00:00:xx)
	other := pktgen.MAC{0xaa, 0xbb, 0xcc, 0x00, 0x01, 0x33}
	run := func(src pktgen.MAC, i pktgen.LLDPInfo, cfg engineConfig) map[string]bool {
		e, _ := newEngine(cfg)
		e.Handle(Packet{At: pktgen.T0, Data: pktgen.LLDP(src, i)})
		obs, _ := e.Drain(pktgen.T0, true)
		return obsSet(obs)
	}
	sw := pktgen.Switch.String()
	info := pktgen.LLDPInfo{Chassis: pktgen.Switch, Port: "1", SysDesc: desc, Caps: lldpCapBridge, MgmtIPs: []netip.Addr{mgmt}}
	for name, c := range map[string]struct {
		src     pktgen.MAC
		details bool
	}{"from the chassis' block": {port, true}, "from another block": {other, false}} {
		got := run(c.src, info, own)
		for _, w := range []string{sw + " mac=" + sw + " @ 0.9", sw + " stated_ip=192.168.10.40 @ 0.6"} {
			if !got[w] {
				t.Errorf("%s: missing %q in %v", name, w, got)
			}
		}
		if got[sw+" model=EX2300-24T @ 0.5"] != c.details || got[sw+" os=JUNOS 18.2R3.4 @ 0.5"] != c.details || got[sw+" kind=switch @ 0.6"] != c.details {
			t.Errorf("%s: model, OS and kind given %v, want %v: %v", name, !c.details, c.details, got)
		}
	}
	// Windows: the computer name as chassis ID, no system name: the name of the sender
	got := run(pktgen.PC, pktgen.LLDPInfo{ChassisName: "WS-07", Port: "x"}, own)
	if !got[pktgen.PC.String()+" hostname=WS-07 @ 0.7"] {
		t.Errorf("chassis name: %v", got)
	}
	// the system name wins over the chassis name
	got = run(pktgen.PC, pktgen.LLDPInfo{ChassisName: "WS-07", SysName: "named", Port: "x"}, own)
	if got[pktgen.PC.String()+" hostname=WS-07 @ 0.7"] || !got[pktgen.PC.String()+" hostname=named @ 0.7"] {
		t.Errorf("system name: %v", got)
	}
	// the box's own address and an excluded one
	if got := run(port, pktgen.LLDPInfo{Chassis: pktgen.Switch, MgmtIPs: []netip.Addr{pktgen.BoxIP}}, own); got[sw+" stated_ip="+pktgen.BoxIP.String()+" @ 0.6"] {
		t.Errorf("the box's address was stated for a switch: %v", got)
	}
	if got := run(port, info, spanCfg(Filter{"host", mgmt.String()})); len(got) != 0 {
		t.Errorf("an excluded management address: %v", got)
	}
}

func TestCDPFromTheWire(t *testing.T) {
	t.Parallel()
	mikrotik := pktgen.MAC{0xd0, 0xea, 0x11, 0, 0, 1}    // Routerboard.com
	notMikrotik := pktgen.MAC{0x00, 0x16, 0x3e, 0, 0, 1} // another maker
	addr := netip.MustParseAddr("192.168.10.175")
	frameOf := func(src pktgen.MAC) Packet {
		return Packet{At: pktgen.T0, Data: cdpFrameOf(src, cdpTLV(cdpDeviceID, []byte("ISP")), cdpTLV(cdpAddresses, cdpAddrs(addr)),
			cdpTLV(cdpVersion, []byte("7.25.2 2026-11-20 11:11:10")), cdpTLV(cdpPlatform, []byte("ISP")))}
	}
	e, _ := newEngine(own)
	e.Handle(frameOf(mikrotik))
	e.Handle(frameOf(notMikrotik))
	obs, _ := e.Drain(pktgen.T0, true)
	got := obsSet(obs)
	m, n := pktgen.MAC(mikrotik).String(), pktgen.MAC(notMikrotik).String()
	for _, w := range []string{
		m + " hostname=ISP @ 0.7", m + " stated_ip=192.168.10.175 @ 0.6", m + " os=RouterOS 7.25.2 @ 0.5",
		n + " hostname=ISP @ 0.7", n + " stated_ip=192.168.10.175 @ 0.6", n + " model=ISP @ 0.5",
	} {
		if !got[w] {
			t.Errorf("missing %q in %v", w, got)
		}
	}
	if got[m+" model=ISP @ 0.5"] || countObs(obs, n, observe.OS) != 0 {
		t.Errorf("a MikroTik's brand became its model, or another maker's frame its RouterOS: %v", got)
	}
	// INV-7 on the stated address; a malformed CDP frame is counted
	x, _ := newEngine(spanCfg(Filter{"host", addr.String()}))
	x.Handle(frameOf(mikrotik))
	x.Handle(Packet{At: pktgen.T0, Data: cdpFrameOf(mikrotik, []byte{0, 1, 0, 2})})
	if obs, _ := x.Drain(pktgen.T0, true); len(obs) != 0 || x.Counters()["excluded"] != 1 || x.Counters()["malformed_lldp"] != 1 {
		t.Errorf("excluded: %+v %v", obs, x.Counters())
	}
}

func TestMNDPFromTheWire(t *testing.T) {
	t.Parallel()
	mikrotik := pktgen.MAC{0xd0, 0xea, 0x11, 0, 0, 2}
	other := pktgen.MAC{0x00, 0x16, 0x3e, 0, 0, 2}
	src := netip.MustParseAddr("192.168.10.175")
	payload := func(m pktgen.MAC, ip netip.Addr) []byte {
		raw := ip.As4()
		return mndpOf(mndpTLV(mndpMAC, m[:]), mndpTLV(mndpIdentity, []byte("edge-1")), mndpTLV(mndpVersion, []byte("7.25.2 2026-11-20 11:11:10")),
			mndpTLV(8, []byte("ISP")), mndpTLV(mndpBoard, []byte("RB760iGS")), mndpTLV(mndpIPv4, raw[:]))
	}
	send := func(cfg engineConfig, m pktgen.MAC, sip, dst netip.Addr, body []byte) map[string]bool {
		e, _ := newEngine(cfg)
		e.Handle(udpTTL(m, sip, dst, mndpPort, mndpPort, 64, body))
		obs, _ := e.Drain(pktgen.T0, true)
		return obsSet(obs)
	}
	mt := pktgen.MAC(mikrotik).String()
	got := send(own, mikrotik, src, limitedBroadcast, payload(mikrotik, src))
	for _, w := range []string{mt + " self_ip=192.168.10.175 @ 0.9", mt + " hostname=edge-1 @ 0.7", mt + " model=RB760iGS @ 0.5", mt + " os=RouterOS 7.25.2 @ 0.5"} {
		if !got[w] {
			t.Errorf("missing %q in %v", w, got)
		}
	}
	if got[mt+" stated_ip=192.168.10.175 @ 0.6"] {
		t.Error("the address it is sent from is not also stated")
	}
	// TLV 17 names another address: stated; the source is still its own
	got = send(own, mikrotik, src, limitedBroadcast, payload(mikrotik, netip.MustParseAddr("192.168.10.9")))
	if !got[mt+" stated_ip=192.168.10.9 @ 0.6"] || !got[mt+" self_ip=192.168.10.175 @ 0.9"] {
		t.Errorf("another address: %v", got)
	}
	// another maker's MAC: no RouterOS (the platform is brandable)
	ot := pktgen.MAC(other).String()
	if got := send(own, other, src, limitedBroadcast, payload(other, src)); got[ot+" os=RouterOS 7.25.2 @ 0.5"] || !got[ot+" model=RB760iGS @ 0.5"] {
		t.Errorf("another maker: %v", got)
	}
	// the MAC it names is not the sender's: nothing
	if got := send(own, other, src, limitedBroadcast, payload(mikrotik, src)); len(got) != 0 {
		t.Errorf("an announcement for another card: %v", got)
	}
	// another subnet on the wire: to 255.255.255.255 (never forwarded) its own address; to its subnet's broadcast nothing
	if got := send(own, mikrotik, offLinkIP, limitedBroadcast, payload(mikrotik, offLinkIP)); !got[mt+" self_ip=198.51.100.214 @ 0.9"] || got[mt+" stated_ip=198.51.100.214 @ 0.6"] {
		t.Errorf("another subnet to 255.255.255.255: %v", got)
	}
	if got := send(own, mikrotik, offLinkIP, netip.MustParseAddr("198.51.100.255"), payload(mikrotik, offLinkIP)); got[mt+" self_ip=198.51.100.214 @ 0.9"] {
		t.Errorf("another subnet to its broadcast: %v", got)
	}
	if got := send(own, mikrotik, src, pktgen.BoxIP, payload(mikrotik, src)); got[mt+" self_ip=192.168.10.175 @ 0.9"] {
		t.Errorf("unicast to the box is no announcement to the link: %v", got)
	}
	// INV-7 on TLV 17
	if got := send(spanCfg(Filter{"host", "192.168.10.9"}), mikrotik, src, limitedBroadcast, payload(mikrotik, netip.MustParseAddr("192.168.10.9"))); len(got) != 0 {
		t.Errorf("an excluded address: %v", got)
	}
}

func TestBrowseFromTheWire(t *testing.T) {
	t.Parallel()
	recorded := realUDP(t, realPC, browsePort)
	relayed := append([]byte{}, recorded...)
	copy(relayed[4:8], []byte{192, 168, 10, 99}) // the datagram names another source
	e, _ := newEngine(own)
	e.Handle(udpTTL(pktgen.PC, pktgen.PCIP, subnetBC, 138, 138, 128, relayed))
	obs, _ := e.Drain(pktgen.T0, true)
	for _, o := range obs {
		if o.Field == observe.Hostname || o.Field == observe.OS {
			t.Errorf("a relayed announcement spoke for its sender: %+v", o)
		}
	}
	mine := append([]byte{}, recorded...)
	copy(mine[4:8], pktgen.PCIP.AsSlice())
	e.Handle(udpTTL(pktgen.PC, pktgen.PCIP, subnetBC, 138, 138, 128, mine))
	obs, _ = e.Drain(pktgen.T0, true)
	got := obsSet(obs)
	pc := pktgen.PC.String()
	for _, w := range []string{pc + " hostname=PC-DESK-2 @ 0.4", pc + " os=Microsoft Windows @ 0.4"} {
		if !got[w] {
			t.Errorf("missing %q in %v", w, got)
		}
	}
	// a browse OS stays below what a device states about its own system (0.5)
	if ConfBrowseOS >= ConfLLDPDesc || ConfBrowseName >= ConfDHCPName {
		t.Error("browse confidences must stay below the stated ones")
	}
}

// A MAC that claims many addresses is held to the budget of the addresses it was seen at (book.allowIP): claims and bindings share it.
func TestAddressClaimsShareTheAddressBudget(t *testing.T) {
	t.Parallel()
	e, _ := newEngine(own)
	e.Handle(Packet{At: pktgen.T0, Data: pktgen.ARP(pktgen.Bcast, 1, pktgen.PC, pktgen.PCIP, pktgen.MAC{}, pktgen.RouterIP)}) // one bound address
	for i := range 10 {
		a := netip.AddrFrom4([4]byte{192, 168, 10, byte(100 + i)})
		e.Handle(Packet{At: pktgen.T0, Data: pktgen.ARP(pktgen.Bcast, 1, pktgen.PC, netip.IPv4Unspecified(), pktgen.MAC{}, a)})
	}
	obs, _ := e.Drain(pktgen.T0, true)
	if n := len(intendedIPs(obs)); n != maxNewValuesPerHour-1 {
		t.Errorf("%d intended addresses passed, want %d (the bound one counts)", n, maxNewValuesPerHour-1)
	}
	if e.Counters()["values_dropped"] == 0 {
		t.Errorf("not counted: %v", e.Counters())
	}
}

// The checks every path applies to a value hold for the two address fields too: a unicast IPv4 address in its usual form only, and
// the confidence cap a remote sensor is clamped to.
func TestAddressFieldsAreCheckedLikeAnyValue(t *testing.T) {
	t.Parallel()
	for v, ok := range map[string]bool{
		"192.168.1.5": true, "10.0.0.1": true,
		"224.0.0.1": false, "255.255.255.255": false, "0.0.0.0": false, "127.0.0.1": false, "fe80::1": false,
		"169.254.10.20": false, "169.254.0.1": false, "240.0.0.1": false,
		"192.168.001.005": false, "1.2.3": false, "": false, "::ffff:10.0.0.1": false,
	} {
		for _, f := range []observe.Field{observe.SelfIP, observe.StatedIP, observe.IntendedIP} {
			if UsefulValue(f, v) != ok {
				t.Errorf("%s %q: %v, want %v", f, v, !ok, ok)
			}
		}
	}
	if c, ok := MaxConfidence(observe.SelfIP, "10.0.0.1"); !ok || c != ConfSelfIP {
		t.Errorf("self_ip cap %v %v", c, ok)
	}
	if c, ok := MaxConfidence(observe.StatedIP, "10.0.0.1"); !ok || c != ConfStatedIP {
		t.Errorf("stated_ip cap %v %v", c, ok)
	}
	if c, ok := MaxConfidence(observe.IntendedIP, "10.0.0.1"); !ok || c != ConfIntendedIP {
		t.Errorf("intended_ip cap %v %v", c, ok)
	}
	// core's budget: the fifth new address of one MAC in an hour is refused, whichever field says it
	b := NewFloodBudget()
	var claims []Claim
	for i := range 5 {
		f := observe.SelfIP
		if i%2 == 1 {
			f = observe.StatedIP
		}
		claims = append(claims, Claim{MAC: "aa:bb:cc:00:00:11", Field: f, Value: fmt.Sprintf("10.0.0.%d", i+1)})
	}
	v := b.Decide(claims, pktgen.T0)
	for i, x := range v {
		if x.Pass != (i < maxNewValuesPerHour) {
			t.Errorf("claim %d: pass %v", i, x.Pass)
		}
	}
}
