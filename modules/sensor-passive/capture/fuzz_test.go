package capture

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/core/sensorlink"
	"github.com/knt048/vedette/modules/sensor-passive/internal/pktgen"
)

// One fuzz target per parser (INV-4). Each checks the two promises of a parser: it never panics, and what it
// returns respects its bounds. Run each for at least 30 s: `go test -run '^$' -fuzz FuzzParseARP -fuzztime 30s .`
// (CI runs them longer, see CONTRACT INV-4).

func seeds(f *testing.F, extra ...[]byte) {
	for _, s := range extra {
		f.Add(s)
	}
	f.Add([]byte{})
	f.Add(bytes.Repeat([]byte{0xff}, 64))
	f.Add(bytes.Repeat([]byte{0}, 300))
}

func FuzzParseARP(f *testing.F) {
	seeds(f, l3(pktgen.ARP(pktgen.Bcast, 1, pktgen.PC, pktgen.PCIP, pktgen.MAC{}, pktgen.RouterIP)))
	f.Fuzz(func(t *testing.T, b []byte) {
		a, err := parseARP(b)
		if err == nil && a.op != 1 && a.op != 2 {
			t.Fatalf("operation %d accepted", a.op)
		}
	})
}

func FuzzParseDHCP(f *testing.F) {
	seeds(f,
		pktgen.DHCP(1, pktgen.PC, netip.Addr{}, netip.Addr{}, pktgen.DHCPOpts{Type: 3, Hostname: "PC-01", VendorClass: "MSFT 5.0", ClientID: []byte{1, 2, 3, 4, 5, 6, 7}, Requested: pktgen.PCIP}),
		pktgen.DHCP(2, pktgen.PC, netip.Addr{}, pktgen.PCIP, pktgen.DHCPOpts{Type: 5}))
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := parseDHCP(b)
		if err != nil {
			return
		}
		if m.hostname != "" && !hostnameOK(m.hostname) {
			t.Fatalf("hostname %q is not a host name", m.hostname)
		}
		if len(m.vendorClass) > 200 || !printable(m.vendorClass) || len(m.clientID) > 64 {
			t.Fatalf("out of bounds: %+v", m)
		}
	})
}

func FuzzParseDNS(f *testing.F) {
	seeds(f,
		pktgen.DNSMessage(1, false, [][2]any{{"example.org", uint16(1)}}, nil),
		pktgen.DNSMessage(2, true, nil, []pktgen.DNSRecord{
			pktgen.RR("h.local", 1, pktgen.A(pktgen.PrinterIP)), pktgen.RR("_ipp._tcp.local", 12, pktgen.NameRData("I._ipp._tcp.local")), pktgen.RR("I._ipp._tcp.local", 16, pktgen.TXT("md=X"))}),
		[]byte{0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 1, 0, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := parseDNS(b)
		if err != nil {
			return
		}
		if len(m.questions) > 16 || len(m.records) > maxDNSRecords {
			t.Fatalf("too many entries: %d %d", len(m.questions), len(m.records))
		}
		for _, q := range m.questions {
			if len(q.name) > 253 {
				t.Fatalf("name of %d bytes", len(q.name))
			}
		}
		for _, r := range m.records {
			if len(r.name) > 253 || r.off+len(r.data) > len(b) {
				t.Fatalf("record out of bounds: %+v", r)
			}
			if r.rtype == dnsTypePTR {
				_, _ = m.rdataName(r)
			}
			if r.rtype == dnsTypeTXT {
				_ = txtPairs(r.data)
			}
		}
	})
}

func FuzzParseSSDP(f *testing.F) {
	seeds(f, pktgen.SSDPNotify("Linux/5.4 UPnP/1.0 X/1", "urn:x:InternetGatewayDevice:1", "uuid:1", "http://192.168.10.1/d.xml"),
		[]byte("HTTP/1.1 200 OK\r\nSERVER: a\r\n\r\n"), []byte("M-SEARCH * HTTP/1.1\r\n\r\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if _, err := parseSSDP(b); err == nil && len(b) > maxSSDP {
			t.Fatal("oversize message accepted")
		}
	})
}

func FuzzParseLLDP(f *testing.F) {
	seeds(f, l3(pktgen.LLDP(pktgen.Switch, pktgen.LLDPInfo{Chassis: pktgen.Switch, Port: "Gi1", SysName: "SW1", SysDesc: "OS", Caps: 20})),
		l3(pktgen.LLDP(pktgen.Switch, pktgen.LLDPInfo{ChassisName: "WS-01", Port: "x", MgmtIPs: []netip.Addr{netip.MustParseAddr("fe80::1"), pktgen.RouterIP}})))
	for _, b := range realFrames(f) {
		if fr, err := parseEthernet(b); err == nil && fr.ethType == etherLLDP {
			f.Add(fr.payload)
		}
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		l, err := parseLLDP(b)
		if err == nil && (len(l.sysName) > 255 || len(l.sysDesc) > 255 || !printable(l.sysName) || !printable(l.sysDesc)) {
			t.Fatalf("out of bounds: %+v", l)
		}
		if err == nil && (l.chassisName != "" && !hostnameOK(l.chassisName) || l.mgmtIP.IsValid() && (!l.mgmtIP.Is4() || !UnicastIP(l.mgmtIP))) {
			t.Fatalf("chassis name or management address out of shape: %+v", l)
		}
		if model, os := parseSysDesc(l.sysDesc); len(model) > maxBareDesc || len(os) > 64 || !printable(model) || !printable(os) {
			t.Fatalf("description gave %q, %q", model, os)
		}
	})
}

func FuzzParseCDP(f *testing.F) {
	seeds(f, cdpFrameOf(pktgen.Router, cdpTLV(cdpDeviceID, []byte("sw1")), cdpTLV(cdpAddresses, cdpAddrs(pktgen.RouterIP)))[14+len(cdpSNAP):])
	for _, b := range realFrames(f) {
		if fr, err := parseEthernet(b); err == nil && fr.ethType == etherCDP {
			f.Add(fr.payload)
		}
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		c, err := parseCDP(b)
		if err != nil {
			return
		}
		for _, s := range []string{c.deviceID, c.sysName, c.version, c.platform} {
			if len(s) > 255 || !printable(s) {
				t.Fatalf("text out of bounds: %+v", c)
			}
		}
		if c.addr.IsValid() && (!c.addr.Is4() || !UnicastIP(c.addr)) {
			t.Fatalf("address %v", c.addr)
		}
		for _, vendor := range []string{"", vendorMikroTik, vendorGrandstream + ", Inc."} {
			model := cdpModel(c.platform, vendor)
			dm, os := cdpOS(c.version, c.platform, vendor)
			for _, v := range []string{model, dm, os} {
				if len(v) > 80 || !printable(v) {
					t.Fatalf("model %q / %q, os %q", model, dm, os)
				}
			}
		}
	})
}

func FuzzParseMNDP(f *testing.F) {
	seeds(f, mndpOf(mndpTLV(mndpMAC, pktgen.Router[:]), mndpTLV(mndpIdentity, []byte("r1")), mndpTLV(mndpIPv4, pktgen.RouterIP.AsSlice())))
	f.Add(realUDP(f, realRouterPort, mndpPort))
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := parseMNDP(b)
		if err != nil {
			return
		}
		if len(m.identity) > 255 || len(m.version) > 255 || !printable(m.identity) || !printable(m.version) || (m.board != "" && !boardRE.MatchString(m.board)) {
			t.Fatalf("text out of bounds: %+v", m)
		}
		if m.ipv4.IsValid() && !UnicastIP(m.ipv4) {
			t.Fatalf("address %v", m.ipv4)
		}
		if v := routerOSVersion(m.version); len(v) > 20 {
			t.Fatalf("version %q", v)
		}
	})
}

func FuzzParseBrowse(f *testing.F) {
	seeds(f)
	for _, src := range []string{realPC, realPCOther} {
		f.Add(realUDP(f, src, browsePort))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		a, err := parseBrowse(b)
		if err == nil && a.name != "" && (!hostnameOK(a.name) || len(a.name) > 16) {
			t.Fatalf("name %q", a.name)
		}
	})
}

func FuzzParseClientHelloSNI(f *testing.F) {
	h := pktgen.ClientHello("portal.example.org")
	seeds(f, h, h[:len(h)/2], pktgen.ClientHello(""), []byte{0x16, 3, 1, 0, 3, 1, 0xff, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, b []byte) {
		if n, err := parseClientHelloSNI(b); err == nil && !hostnameOK(n) {
			t.Fatalf("SNI %q is not a host name", n)
		}
	})
}

func FuzzParseHTTPHost(f *testing.F) {
	seeds(f, pktgen.HTTPRequest("GET", "/", "example.org:8080", []string{"Cookie: a=b"}, ""), []byte("GET / HTTP/1.1\r\nHost: [::1]\r\n\r\n"), []byte("POST /x HTTP/1.0\r\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		h, err := parseHTTPHost(b)
		if err != nil {
			return
		}
		if ip, e := netip.ParseAddr(h); e != nil || !ip.Is4() {
			if !hostnameOK(h) {
				t.Fatalf("Host %q is neither an IPv4 address nor a host name", h)
			}
		}
	})
}

// FuzzFileSource reads a recording of any shape: it must fail or end, never panic or allocate wildly.
func FuzzFileSource(f *testing.F) {
	seeds(f, pktgen.WritePCAP(pktgen.LANDiscovery()), pktgen.WritePCAPNG(pktgen.SpanMetadata()), pktgen.WritePCAP(pktgen.Malformed()))
	f.Fuzz(func(t *testing.T, b []byte) {
		s, err := NewFileSource(bytes.NewReader(b))
		if err != nil {
			return
		}
		for range 10000 {
			p, err := s.Next(context.Background())
			if errors.Is(err, io.EOF) {
				return
			}
			if err != nil && !errors.Is(err, ErrDropped) {
				return
			}
			if len(p.Data) > maxRecord {
				t.Fatalf("a packet of %d bytes", len(p.Data))
			}
		}
	})
}

// FuzzEngineHandle pushes arbitrary frames through the whole pipeline with SPAN and every extraction on.
// Everything it keeps must be inside the allowed fields (INV-3): host names, valid MACs, bounded text.
func FuzzEngineHandle(f *testing.F) {
	for _, fr := range [][]pktgen.Frame{pktgen.LANDiscovery(), pktgen.SpanMetadata(), pktgen.Malformed()} {
		for _, p := range fr {
			f.Add(p.Data)
		}
	}
	for _, b := range realFrames(f) {
		f.Add(b)
	}
	f.Add([]byte{})
	f.Add(generalQuery(pktgen.RouterIP))
	f.Add(searchReply(49152, 50123, pktgen.T0).Data)
	for _, n := range []string{"wsd-probematch-onvif-library.xml", "wsd-probematch-wsdd.xml", "mdns-avahi-legacy-answer.bin"} {
		f.Add(pktgen.UDPFrame(pktgen.Box, qDev, iloIP, pktgen.BoxIP, 55589, 50123, golden(f, n)))
	}
	f.Add(pktgen.UDPFrame(qGroupM, qDev, iloIP, qGroup, 3702, 3702, golden(f, "wsd-hello-onvif.xml")))
	sadp := pktgen.UDPFrame(pktgen.Box, qDev, iloIP, pktgen.BoxIP, sadpPort, 50123, golden(f, "sadp-probematch-camera-first-fragment.bin"))
	f.Add(sadp)
	sadp = bytes.Clone(sadp)
	sadp[14+6] = 0x20 // the first fragment
	f.Add(sadp)
	f.Add(pktgen.UDPFrame(pktgen.Bcast, qAP, iloIP, limitedBroadcast, 55586, ubntPort, golden(f, "ubnt-announce-u6-lite.bin")))
	f.Fuzz(func(t *testing.T, b []byte) {
		cfg := spanCfg(Filter{"port", "9"})
		cfg.Extract.Headers = true // and the header reader
		cfg.Clock = func() time.Time { return pktgen.T0 }
		cfg.Heard = &heardClock{} // the IGMP query read runs too
		var port atomic.Uint32
		port.Store(50123) // and the search answer to the query port
		cfg.AskPort = &port
		cfg.Asked = fuzzAsked{} // and the WS-Discovery, mDNS and SADP answers
		e, err := newEngine(cfg)
		if err != nil {
			t.Fatal(err)
		}
		lan := len(b) > 0 && b[len(b)-1]&1 == 1 // half the inputs as frames of the discovery card beside the SPAN card
		e.Handle(Packet{At: pktgen.T0, Data: b, Lan: lan})
		obs, meta := e.Drain(pktgen.T0, true)
		if lan && len(meta) > 0 {
			t.Fatalf("metadata from the discovery card: %+v", meta[0])
		}
		for _, o := range obs {
			if isSays(o.Field) { // a text a device stated: about a MAC, no address, a kind of the passive role, a text core takes
				k := observe.SaysKind(strings.TrimPrefix(string(o.Field), sensorlink.SaysFieldPrefix))
				if _, ok := parseMAC(o.AssetHint.MAC); !ok || o.AssetHint.IP.IsValid() || !observe.SaysAllowed(k, observe.SaysFromPassive) ||
					!observe.ValidSaysText(o.Value) || len(o.Value) >= maxSaysLen || o.Confidence != 0 {
					t.Fatalf("bad says item %+v", o)
				}
				continue
			}
			if isLocation(o.Field) { // a root device's own LOCATION: about its MAC and its address, the LOCATION's host, a value core takes
				l, _, err := sensorlink.ParseUPnPLocationValue(o.Value)
				if _, ok := parseMAC(o.AssetHint.MAC); !ok || err != nil || l.IP != o.AssetHint.IP || !sensorlink.UPnPPortAllowed(l.Port) || o.Confidence != 0 {
					t.Fatalf("bad location item %+v", o)
				}
				continue
			}
			if _, ok := parseMAC(o.AssetHint.MAC); !ok || len(o.Value) > maxValue || !printable(o.Value) || o.Confidence <= 0 || o.Confidence > 1 {
				t.Fatalf("bad observation %+v", o)
			}
			if !UsefulValue(o.Field, o.Value) || observe.AddressField(o.Field) && o.AssetHint.IP.IsValid() {
				t.Fatalf("an observation the backend would refuse: %+v", o)
			}
		}
		for _, m := range meta {
			if m.Name != "" && !hostnameOK(m.Name) {
				if ip, err := netip.ParseAddr(m.Name); err != nil || !ip.Is4() {
					t.Fatalf("bad metadata name %+v", m)
				}
			}
		}
	})
}

// fuzzAsked accepts every identifier: the fuzzer reaches the parsers behind the check.
type fuzzAsked struct{}

func (fuzzAsked) SentMessageID(string) bool { return true }
func (fuzzAsked) SentDNSID(uint16) bool     { return true }
func (fuzzAsked) SentSADPUUID(string) bool  { return true }

func FuzzParseSADP(f *testing.F) {
	g := golden(f, "sadp-probematch-camera-first-fragment.bin")
	f.Add(g, true)
	f.Add(append(bytes.Clone(g), "true</SDKOverTLSServerStatus>\r\n</ProbeMatch>\r\n"...), false)
	f.Add([]byte(`<?xml version="1.0" encoding="UTF-8"?><ProbeMatch><MAC/><Uuid>a&amp;b</Uuid></ProbeMatch>`), false)
	f.Add([]byte(`<ProbeMatch><A><B>x</B></A></ProbeMatch>`), false)
	f.Add([]byte(`<?xml version="1.0" encoding="UTF-16"?><ProbeMatch></ProbeMatch>`), false)
	f.Add([]byte("<ProbeMatch><DeviceDescription>DS-2CD"), true)
	f.Add([]byte{}, true)
	f.Fuzz(func(t *testing.T, b []byte, cut bool) {
		m, err := parseSADP(b, cut)
		if err != nil {
			return
		}
		for _, v := range []string{m.uuid, m.types, m.description, m.mac, m.ipv4, m.software} {
			if len(v) > maxSADPText || strings.ContainsAny(v, "<&") {
				t.Fatalf("value %q out of bounds", v)
			}
		}
		kind, model, os := sadpFacts(m)
		if kind != "" && kind != "camera" || model != "" && (!printable(model) || len(model) > 40) || os != "" && (!printable(os) || len(os) > 60) {
			t.Fatalf("facts %q %q %q", kind, model, os)
		}
		_, _ = sadpMAC(m.mac)
		_ = sadpShaped(b)
	})
}

func FuzzParseUbiquiti(f *testing.F) {
	g := golden(f, "ubnt-announce-u6-lite.bin")
	f.Add(g)
	f.Add(g[:100])
	f.Add([]byte{2, 6, 0, 4, 0x0b, 0, 9, 'U'})
	f.Add([]byte{1, 0, 0, 0})
	f.Add([]byte{2, 8, 0, 0})
	seeds(f)
	f.Fuzz(func(t *testing.T, b []byte) {
		a, err := parseUbnt(b)
		if err != nil {
			return
		}
		if len(a.pairs) > maxUbntPairs {
			t.Fatalf("%d address records", len(a.pairs))
		}
		for _, v := range []string{a.firmware, a.name, a.platform, a.model, a.version} {
			if len(v) > maxUbntText {
				t.Fatalf("text of %d bytes", len(v))
			}
		}
		kind, model, os, hostname := ubntFacts(a)
		if kind != "" && kind != "ap" || model != "" && (!printable(model) || len(model) > 40) || os != "" && (!printable(os) || len(os) > 60) ||
			hostname != "" && !hostnameOK(hostname) {
			t.Fatalf("facts %q %q %q %q", kind, model, os, hostname)
		}
		_ = a.states(mac{}, netip.Addr{})
	})
}
