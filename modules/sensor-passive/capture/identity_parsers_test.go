package capture

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net/netip"
	"testing"

	"github.com/knt048/vedette/modules/sensor-passive/internal/pktgen"
)

// realFrames are the frames of discovery-real.pcap (see TestRealDiscoveryFrames), in order.
func realFrames(t testing.TB) [][]byte {
	t.Helper()
	src, err := OpenFile("../testdata/discovery-real.pcap")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = src.Close() }()
	var out [][]byte
	for {
		p, err := src.Next(context.Background())
		if errors.Is(err, io.EOF) {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, p.Data)
	}
}

// realFrame is the first real frame from src that parseEthernet gives ethType for.
func realFrame(t testing.TB, src string, ethType uint16) frame {
	t.Helper()
	for _, b := range realFrames(t) {
		f, err := parseEthernet(b)
		if err == nil && f.src.String() == src && f.ethType == ethType {
			return f
		}
	}
	t.Fatalf("no frame of type %#x from %s in the recording", ethType, src)
	return frame{}
}

// realUDP is the payload of the first real UDP datagram from src to port dport.
func realUDP(t testing.TB, src string, dport uint16) []byte {
	t.Helper()
	f := realFrame(t, src, etherIPv4)
	ip, err := parseIPv4(f.payload)
	if err != nil {
		t.Fatal(err)
	}
	u, err := parseUDP(ip.payload)
	if err != nil || u.dport != dport {
		t.Fatalf("%s: not a datagram to %d: %v", src, dport, err)
	}
	return u.payload
}

const (
	realRouterPort = "d0:ea:11:00:01:8a" // the MikroTik's port that sends CDP, MNDP and LLDP
	realPhone      = "00:0b:82:00:02:26"
	realPC         = "5c:60:ba:00:04:7a"
	realPCOther    = "40:8d:5c:00:03:5e" // a PC whose browse announcement comes from the other subnet
)

// cdpTLV is one CDP TLV: type, length with its header, value.
func cdpTLV(typ uint16, v []byte) []byte {
	b := binary.BigEndian.AppendUint16(nil, typ)
	b = binary.BigEndian.AppendUint16(b, uint16(4+len(v))) //nolint:gosec // test values are short
	return append(b, v...)
}

// cdpAddrs is a CDP address list of IPv4 addresses (NLPID 0xcc).
func cdpAddrs(addrs ...netip.Addr) []byte {
	b := binary.BigEndian.AppendUint32(nil, uint32(len(addrs))) //nolint:gosec // a few addresses
	for _, a := range addrs {
		raw := a.As4()
		b = append(b, 1, 1, 0xcc, 0, 4)
		b = append(b, raw[:]...)
	}
	return b
}

// cdpFrameOf is a CDP frame from src carrying tlvs, padded like a real one.
func cdpFrameOf(src pktgen.MAC, tlvs ...[]byte) []byte {
	pdu := []byte{2, 180, 0, 0}
	for _, t := range tlvs {
		pdu = append(pdu, t...)
	}
	llc := append(append([]byte{}, cdpSNAP...), pdu...)
	b := append(append([]byte{}, cdpDst[:]...), src[:]...)
	b = binary.BigEndian.AppendUint16(b, uint16(len(llc))) //nolint:gosec // short
	return append(b, llc...)
}

func TestParseEthernetReadsCDPOnly(t *testing.T) {
	t.Parallel()
	good := cdpFrameOf(pktgen.Router, cdpTLV(cdpDeviceID, []byte("sw1")))
	f, err := parseEthernet(append(good, make([]byte, 20)...)) // padding after the 802.3 length is not read
	if err != nil || f.ethType != etherCDP || len(f.payload) != len(good)-14-len(cdpSNAP) {
		t.Fatalf("cdp: %+v %v", f, err)
	}
	otherDst := append([]byte{}, good...)
	otherDst[5] = 0xcd
	notSNAP := append([]byte{}, good...)
	notSNAP[19] = 0x01 // protocol 0x2001
	shortLen := append([]byte{}, good...)
	binary.BigEndian.PutUint16(shortLen[12:14], 4)
	for name, c := range map[string]struct {
		in   []byte
		want error
	}{
		"another LLC frame":       {pktgen.Eth(pktgen.Bcast, pktgen.PC, 100, []byte{0x42, 0x42, 3}), errIgnore},
		"not to the CDP group":    {otherDst, errIgnore},
		"not the CDP protocol":    {notSNAP, errIgnore},
		"length below its header": {shortLen, errMalformed},
	} {
		if _, err := parseEthernet(c.in); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
	tagged := append(append(append([]byte{}, good[:12]...), 0x81, 0, 0, 7), good[12:]...)
	if f, err := parseEthernet(tagged); err != nil || f.ethType != etherCDP {
		t.Errorf("a tagged CDP frame: %+v %v", f, err)
	}
}

// Real CDP frames: a MikroTik RouterOS 7 port, a Grandstream GXP1610 phone.
func TestParseCDPRealFrames(t *testing.T) {
	t.Parallel()
	r, err := parseCDP(realFrame(t, realRouterPort, etherCDP).payload)
	if err != nil || r.deviceID != "ISP" || r.platform != "ISP" || r.version != "7.25.2 2026-11-20 11:11:10" || r.addr != netip.MustParseAddr("192.0.2.175") {
		t.Errorf("router: %+v %v", r, err)
	}
	p, err := parseCDP(realFrame(t, realPhone, etherCDP).payload)
	if err != nil || p.deviceID != "GXP1610_00:0b:82:00:02:26" || p.platform != "GXP1610" || p.version != "GXP1610 1.0.4.152" || p.addr != netip.MustParseAddr("192.0.2.109") {
		t.Errorf("phone: %+v %v", p, err)
	}
}

func TestParseCDP(t *testing.T) {
	t.Parallel()
	a, b := netip.MustParseAddr("10.0.0.5"), netip.MustParseAddr("10.0.0.6")
	pdu := func(tlvs ...[]byte) []byte {
		out := []byte{2, 180, 0, 0}
		for _, x := range tlvs {
			out = append(out, x...)
		}
		return out
	}
	f, err := parseCDP(pdu(cdpTLV(cdpMgmtAddrs, cdpAddrs(b)), cdpTLV(cdpAddresses, cdpAddrs(netip.MustParseAddr("224.0.0.5"), a)),
		cdpTLV(cdpVersion, []byte("Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M), Version 12.2(55)SE5,\r\nTechnical Support")),
		cdpTLV(cdpSysName, []byte("core-sw")), cdpTLV(0x1234, nil)))
	if err != nil || f.addr != a || f.sysName != "core-sw" || f.version != "Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M), Version 12.2(55)SE5, Technical Support" {
		t.Errorf("TLV 2 before 0x16, multicast skipped, lines joined: %+v %v", f, err)
	}
	if f, _ := parseCDP(pdu(cdpTLV(cdpMgmtAddrs, cdpAddrs(b)))); f.addr != b {
		t.Errorf("the management address when there is no TLV 2: %v", f.addr)
	}
	ipv6 := binary.BigEndian.AppendUint32(nil, 1)
	ipv6 = append(ipv6, 2, 8, 0xaa, 0xaa, 3, 0, 0, 0, 0x86, 0xdd, 0, 16)
	ipv6 = append(ipv6, make([]byte, 16)...)
	if f, err := parseCDP(pdu(cdpTLV(cdpAddresses, ipv6))); err != nil || f.addr.IsValid() {
		t.Errorf("an IPv6 entry is no IPv4 address: %+v %v", f, err)
	}
	cut := cdpAddrs(a)
	if f, err := parseCDP(pdu(cdpTLV(cdpAddresses, cut[:len(cut)-1]))); err != nil || f.addr.IsValid() {
		t.Errorf("a cut address entry: %+v %v", f, err)
	}
	huge := binary.BigEndian.AppendUint32(nil, 1<<31)
	if f, err := parseCDP(pdu(cdpTLV(cdpAddresses, huge))); err != nil || f.addr.IsValid() {
		t.Errorf("a count beyond the TLV: %+v %v", f, err)
	}
	if f, err := parseCDP(pdu(cdpTLV(cdpDeviceID, []byte("bad\x00name")))); err != nil || f.deviceID != "" {
		t.Errorf("a control character empties the value: %+v %v", f, err)
	}
	many := pdu()
	for range maxCDPTLVs + 1 {
		many = append(many, cdpTLV(0x0b, []byte{1})...)
	}
	for name, in := range map[string][]byte{
		"empty":           {},
		"version 3":       {3, 180, 0, 0},
		"TLV header cut":  append(pdu(), 0, 1, 0),
		"length below 4":  append(pdu(), 0, 1, 0, 3),
		"length overruns": append(pdu(), 0, 1, 0, 9, 'a'),
		"too many TLVs":   many,
	} {
		if _, err := parseCDP(in); !errors.Is(err, errMalformed) {
			t.Errorf("%s: want malformed, got %v", name, err)
		}
	}
}

func TestCDPModelAndOS(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ platform, version, vendor, model, os string }{
		// Wireshark's CDP dissector documents platforms "cisco WS-C3750X-48P" and "Cisco IP Phone 7975"; the version is show version's.
		{"cisco WS-C3750X-48P", "Cisco IOS Software, C3750E Software (C3750E-UNIVERSALK9-M), Version 15.0(2)SE11, RELEASE SOFTWARE (fc3)", "Cisco Systems, Inc", "WS-C3750X-48P", "Cisco IOS 15.0(2)SE11"},
		{"Cisco IP Phone 7975", "SCCP75.9-4-2SR1-1S", "Cisco Systems, Inc", "IP Phone 7975", ""}, // a load name is neither a model nor an OS
		{"N9K-C93180YC-FX", "Cisco NX-OS(tm) Nexus9000 C93180YC-FX3, Software (NXOS 64-bit), Version 10.5(2), RELEASE SOFTWARE", "Cisco Systems, Inc", "N9K-C93180YC-FX", "Cisco NX-OS 10.5(2)"},
		// the real frames: a MikroTik branded "ISP" and a Grandstream phone
		{"ISP", "7.25.2 2026-11-20 11:11:10", vendorMikroTik, "", "RouterOS 7.25.2"},
		{"MikroTik", "6.49.10 (long-term)", vendorMikroTik, "", "RouterOS 6.49.10"},
		{"ISP", "7.25.2 2026-11-20 11:11:10", "Some Other Maker", "ISP", ""}, // the RouterOS layout counts only from a MikroTik MAC
		{"GXP1610", "GXP1610 1.0.4.152", "Grandstream Networks, Inc.", "GXP1610", "Grandstream GXP1610 firmware 1.0.4.152"},
		{"GXP1610", "GXP1610 1.0.4.152", "Some Other Maker", "GXP1610", ""},
		{"GXP1610", "GXP2170 1.0.4.152", "Grandstream Networks Inc", "GXP1610", ""}, // the version must name the platform
		{"cisco <script>", "x", "", "", ""},
		{"cisco " + string(make([]byte, 50)), "", "", "", ""},
	} {
		model := cdpModel(c.platform, c.vendor)
		descModel, os := cdpOS(c.version, c.platform, c.vendor)
		if model == "" {
			model = descModel
		}
		if model != c.model || os != c.os {
			t.Errorf("%q %q from %q: got %q %q, want %q %q", c.platform, c.version, c.vendor, model, os, c.model, c.os)
		}
	}
}

// mndpTLV is one MNDP TLV: type, value length, value.
func mndpTLV(typ uint16, v []byte) []byte {
	b := binary.BigEndian.AppendUint16(nil, typ)
	b = binary.BigEndian.AppendUint16(b, uint16(len(v))) //nolint:gosec // short
	return append(b, v...)
}

func mndpOf(tlvs ...[]byte) []byte {
	b := []byte{0, 0, 0, 1}
	for _, t := range tlvs {
		b = append(b, t...)
	}
	return b
}

func TestParseMNDP(t *testing.T) {
	t.Parallel()
	r, err := parseMNDP(realUDP(t, realRouterPort, mndpPort))
	if err != nil || !r.hasMAC || r.mac.String() != realRouterPort || r.identity != "ISP" || r.version != "7.25.2 2026-11-20 11:11:10" || r.board != "RB760iGS" || r.ipv4 != netip.MustParseAddr("192.0.2.175") {
		t.Errorf("real announcement: %+v %v", r, err)
	}
	f, err := parseMNDP(mndpOf(mndpTLV(mndpMAC, []byte{1, 2, 3}), mndpTLV(mndpBoard, []byte("RB<script>")), mndpTLV(mndpIPv4, []byte{255, 255, 255, 255}), mndpTLV(mndpIdentity, []byte("a\x00b"))))
	if err != nil || f.hasMAC || f.board != "" || f.ipv4.IsValid() || f.identity != "" {
		t.Errorf("values of the wrong size or shape are left out: %+v %v", f, err)
	}
	if f, err := parseMNDP([]byte{0, 0, 0, 0}); err != nil || f != (mndpFrame{}) {
		t.Errorf("a discovery request (header only): %+v %v", f, err)
	}
	many := mndpOf()
	for range maxMNDPTLVs + 1 {
		many = append(many, mndpTLV(99, nil)...)
	}
	for name, in := range map[string][]byte{
		"short header":   {0, 0},
		"TLV header cut": append(mndpOf(), 0, 1, 0),
		"value overruns": append(mndpOf(), 0, 5, 0, 9, 'a'),
		"too many TLVs":  many,
		"too long":       make([]byte, maxMNDP+1),
	} {
		if _, err := parseMNDP(in); !errors.Is(err, errMalformed) {
			t.Errorf("%s: want malformed, got %v", name, err)
		}
	}
}

func TestRouterOSVersion(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"7.25.2 2026-11-20 11:11:10":            "7.25.2", // the real MNDP and CDP value
		"6.49.10 (long-term)":                   "6.49.10",
		"7.24rc1 (testing) 2026-07-01 13:53:30": "7.24rc1",
		"7.15beta9 (development)":               "7.15beta9",
		"7.14.2":                                "7.14.2",
		"7.14.2 (stable) extra":                 "",
		"ISP 7.25.2":                            "",
		"7.25.2 2026-11-20":                     "",
		"":                                      "",
	} {
		if got := routerOSVersion(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

func TestParseBrowseRealFrames(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		src, name string
		from      string
	}{
		{realPC, "PC-DESK-2", "192.0.2.113"}, // a local master announcement
		{realPCOther, "PC-OFFICE-1", "198.51.100.49"},
		{"e0:2e:0b:00:05:8a", "DESKTOP-ABC1234", "192.0.2.117"}, // a host announcement
	} {
		a, err := parseBrowse(realUDP(t, c.src, browsePort))
		if err != nil || a.name != c.name || a.datagramFrom != netip.MustParseAddr(c.from) || a.osMajor != 10 || a.osMinor != 0 || !a.windows() {
			t.Errorf("%s: %+v %v", c.src, a, err)
		}
	}
}

func TestParseBrowse(t *testing.T) {
	t.Parallel()
	recorded := realUDP(t, realPC, browsePort)
	smbAt := 14 + 34 + 34 // the datagram header and the two encoded names of the real frame
	set := func(off int, v ...byte) []byte {
		b := append([]byte{}, recorded...)
		copy(b[off:], v)
		return b
	}
	dataAt := smbAt + int(binary.LittleEndian.Uint16(recorded[smbAt+33+24:]))
	samba := set(dataAt+24, 0x03, 0x18, 0, 0) // server type with the Unix server bit
	if a, err := parseBrowse(samba); err != nil || a.windows() {
		t.Errorf("Samba is not Windows: %+v %v", a, err)
	}
	if a, err := parseBrowse(set(dataAt+22, 4, 9)); err != nil || a.windows() {
		t.Errorf("an OS 4.9 announcement is not Windows NT: %+v %v", a, err)
	}
	if a, err := parseBrowse(set(dataAt+6, 'b', 'a', 'd', ' ', 'n')); err != nil || a.name != "" {
		t.Errorf("a name that is not a host name is left out: %+v %v", a, err)
	}
	for name, in := range map[string][]byte{
		"another datagram type":  set(0, 0x14),
		"not SMB":                set(smbAt, 0xfe),
		"another mailslot":       set(smbAt+33+2*17+2+10, 'L', 'A', 'N', 'M'),
		"another browse message": set(dataAt, 0x0c),
		"not a transaction":      set(smbAt+4, 0x72),
	} {
		if _, err := parseBrowse(in); !errors.Is(err, errIgnore) {
			t.Errorf("%s: want ignored, got %v", name, err)
		}
	}
	for name, in := range map[string][]byte{
		"short":            recorded[:10],
		"name cut":         recorded[:20],
		"name too long":    set(14, 64),
		"data offset out":  set(smbAt+33+24, 0xff, 0xff),
		"announcement cut": recorded[:dataAt+20],
		"word count low":   set(smbAt+32, 3),
		"too long":         make([]byte, maxBrowse+1),
	} {
		if _, err := parseBrowse(in); !errors.Is(err, errMalformed) {
			t.Errorf("%s: want malformed, got %v", name, err)
		}
	}
}

func TestParseLLDPManagementAddressAndChassisName(t *testing.T) {
	t.Parallel()
	r, err := parseLLDP(realFrame(t, realRouterPort, etherLLDP).payload)
	if err != nil || r.chassisMAC.String() != "d0:ea:11:00:01:86" || r.mgmtIP != netip.MustParseAddr("192.0.2.175") || r.sysName != "ISP" || r.sysDesc != "ISP RouterOS 7.25.2 2026-11-20 11:11:10 RB760iGS" {
		t.Errorf("the router's real LLDP: %+v %v", r, err)
	}
	w, err := parseLLDP(realFrame(t, realPC, etherLLDP).payload)
	if err != nil || w.hasMAC || w.chassisName != "PC-DESK-2" || w.sysName != "" || w.mgmtIP.IsValid() {
		t.Errorf("a Windows PC's real LLDP: %+v %v", w, err)
	}
	v6 := netip.MustParseAddr("fe80::1")
	for name, c := range map[string]struct {
		info pktgen.LLDPInfo
		ip   string
		name string
	}{
		"IPv6 then IPv4":    {pktgen.LLDPInfo{Chassis: pktgen.Switch, MgmtIPs: []netip.Addr{v6, netip.MustParseAddr("10.0.0.9")}}, "10.0.0.9", ""},
		"multicast only":    {pktgen.LLDPInfo{Chassis: pktgen.Switch, MgmtIPs: []netip.Addr{netip.MustParseAddr("224.0.0.9")}}, "", ""},
		"the first unicast": {pktgen.LLDPInfo{Chassis: pktgen.Switch, MgmtIPs: []netip.Addr{netip.MustParseAddr("0.0.0.0"), netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2")}}, "10.0.0.1", ""},
		"a chassis name":    {pktgen.LLDPInfo{ChassisName: "WS-01"}, "", "WS-01"},
		"not a host name":   {pktgen.LLDPInfo{ChassisName: "WS 01"}, "", ""},
	} {
		f, err := parseLLDP(l3(pktgen.LLDP(pktgen.Switch, c.info)))
		ip := ""
		if f.mgmtIP.IsValid() {
			ip = f.mgmtIP.String()
		}
		if err != nil || ip != c.ip || f.chassisName != c.name {
			t.Errorf("%s: %+v %v", name, f, err)
		}
	}
}

// Real descriptions of the layouts added for RouterOS 7, RouterOS over SNMP, Cisco NX-OS, IOS XR and ASA, SonicWall, Arista and
// NetScaler. Sources: LibreNMS's SNMP recordings of real devices (https://github.com/librenms/librenms, tests/snmpsim/<name>.snmprec,
// named in each comment), Rapid7 Recog's snmp_sysdescr.xml (https://github.com/rapid7/recog/blob/main/xml/snmp_sysdescr.xml), the
// MikroTik manual (https://manual.mikrotik.com/docs/7.25/cli-reference/ip/neighbor/lldp) and forum
// (https://forum.mikrotik.com/t/lldp-broken/175074), and the recording discovery-real.pcap.
func TestParseSysDescVendorLayouts(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ desc, model, os string }{
		{"ISP RouterOS 7.25.2 2026-11-20 11:11:10 RB760iGS", "RB760iGS", "RouterOS 7.25.2"},                                        // discovery-real.pcap
		{"MikroTik RouterOS 7.24rc1 (testing) 2026-07-01 13:53:30 CRS812-8DS-2DQ-2DDQ", "CRS812-8DS-2DQ-2DDQ", "RouterOS 7.24rc1"}, // MikroTik manual
		{"MikroTik RouterOS 7.24rc1 (testing) 2026-07-01 13:53:30 L009UiGS", "L009UiGS", "RouterOS 7.24rc1"},                       // MikroTik manual
		{"MikroTik RouterOS 7.15beta9 (development) 2024-03-27 19:55:08 CRS326-24G-2S+", "CRS326-24G-2S+", "RouterOS 7.15beta9"},   // forum
		{"MikroTik RouterOS 6.49.10 (long-term) CRS326-24G-2S+", "CRS326-24G-2S+", "RouterOS 6.49.10"},
		{"RouterOS RB760iGS", "RB760iGS", ""},                                                    // LibreNMS test data, RB760iGS
		{"RouterOS RB5009UPr+S+", "RB5009UPr+S+", ""},                                            // LibreNMS test data, RB5009UPr+S+
		{"RouterOS CCR2004-1G-12S+2XS 7.24.2 (stable)", "CCR2004-1G-12S+2XS", "RouterOS 7.24.2"}, // LibreNMS test data, CCR2004 on 7.24
		{"Cisco NX-OS(tm) Nexus9000 C9336C-FX2, Software (NXOS 64-bit), Version 10.2(3), RELEASE SOFTWARE Copyright (c) 2002-2022 by Cisco Systems, Inc. Compiled 4/24/2022 3:00:00", "C9336C-FX2", "Cisco NX-OS 10.2(3)"},                    // LibreNMS nxos
		{"Cisco NX-OS(tm) n5000, Software (n5000-uk9), Version 7.0(8)N1(1), RELEASE SOFTWARE Copyright (c) 2002-2012 by Cisco Systems, Inc. Device Manager Version 6.0(2)N1(1),  Compiled 2/20/2016 21:00:00", "", "Cisco NX-OS 7.0(8)N1(1)"}, // LibreNMS nxos
		{"Cisco NX-OS(tm) nxos.7.0.3.I7.8.bin, Software (nxos), Version 7.0(3)I7(8), RELEASE SOFTWARE", "", "Cisco NX-OS 7.0(3)I7(8)"},                                                                                                        // LibreNMS nxos
		{"Cisco NX-OS n6000, Software (n6000-uk9), Version 7.3(2)N1(1), RELEASE SOFTWARE", "", "Cisco NX-OS 7.3(2)N1(1)"},                                                                                                                     // LibreNMS nxos
		{"Cisco IOS XR Software (Cisco ASR9K Series),  Version 6.6.3[Default] Copyright (c) 2019 by Cisco Systems, Inc.", "", "Cisco IOS XR 6.6.3"},                                                                                           // LibreNMS iosxr_asr9001
		{"Cisco IOS XR Software (ASR9K), Version 7.4.1  Copyright (c) 2013-2021 by Cisco Systems, Inc.", "", "Cisco IOS XR 7.4.1"},                                                                                                            // Recog
		{"Cisco Adaptive Security Appliance Version 9.12(2)", "", "Cisco ASA 9.12(2)"},                                                                                                                                                        // LibreNMS asa
		{"Cisco Adaptive Security Appliance Version 8.0(2)", "", "Cisco ASA 8.0(2)"},                                                                                                                                                          // Recog
		{"Cisco Firepower Threat Defense, Version 6.4.0 (Build 102), ASA Version 9.12(1)6", "", ""},                                                                                                                                           // FTD: not this layout
		{"SonicWALL TZ 570 (SonicOS 7.0.1-R1456)", "TZ 570", "SonicOS 7.0.1-R1456"},                                                                                                                                                           // LibreNMS sonicwall
		{"SonicWALL TZ 670 (SonicOS 7.1.3-7015-R6965)", "TZ 670", "SonicOS 7.1.3-7015-R6965"},                                                                                                                                                 // Recog
		{"SonicWALL NSv 270 (SonicOSX 7.1.3-7015-R6965)", "NSv 270", "SonicOS 7.1.3-7015-R6965"},                                                                                                                                              // Recog
		{"SonicWALL TZ 300 wireless-AC (SonicOS Enhanced 6.2.4.2-20n)", "TZ 300 wireless-AC", "SonicOS 6.2.4.2-20n"},                                                                                                                          // LibreNMS sonicwall
		{"SonicWALL TZ 210 (SonicOS Enhanced 5.9.1.6-5o)", "TZ 210", "SonicOS 5.9.1.6-5o"},                                                                                                                                                    // LibreNMS sonicwall
		{"SonicWall SMA 400 (8.6.0.3-11sv)", "", ""},                                                                                                                                                                                          // an SMA runs no SonicOS
		{"Arista Networks EOS version 4.28.6.1M running on an Arista Networks DCS-7050QX-32S", "DCS-7050QX-32S", "Arista EOS 4.28.6.1M"},                                                                                                      // Recog
		{"Arista Networks EOS version 4.30.6M running on an Arista vEOS-lab", "vEOS-lab", "Arista EOS 4.30.6M"},                                                                                                                               // Recog
		{"NetScaler NS11.1: Build 51.26.nc, Date: Jan 31 2017, 00:12:01", "", "NetScaler 11.1-51.26"},                                                                                                                                         // LibreNMS netscaler
		// near misses: nothing
		{"ISP RouterOS 7.25.2 2026-11-20 RB760iGS", "", ""},
		{"RouterOS RB760iGS 7.24.2", "", ""},
		{"Arista Networks EOS version 4.28.6.1M running on an Arista Networks DCS 7050", "", ""},
	} {
		if m, o := parseSysDesc(c.desc); m != c.model || o != c.os {
			t.Errorf("%q: got %q, %q; want %q, %q", c.desc, m, o, c.model, c.os)
		}
	}
}
