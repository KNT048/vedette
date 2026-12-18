package capture

import (
	"bytes"
	"compress/gzip"
	"io"
	"io/fs"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	recogdata "github.com/knt048/vedette/content/recog"
	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/modules/sensor-passive/internal/pktgen"
)

// The header reader's fixtures are synthetic: the texts follow the products' published forms, the addresses are pktgen's and the
// documentation ranges.

var (
	hdrPublic  = netip.MustParseAddr("203.0.113.7")
	hdrPublic2 = netip.MustParseAddr("203.0.113.8")
	hdrPhone   = pktgen.MAC{0x02, 0x00, 0x5e, 0x10, 0x00, 0x70}
	hdrPhoneIP = netip.MustParseAddr("192.168.10.70")
)

// headersCfg is a SPAN card with the header reader on (and flows, whose table carries the per-flow mark).
func headersCfg() engineConfig {
	c := own
	c.Span, c.Extract = true, Extract{Flows: true, Headers: true}
	return c
}

func tcpAt(dst, src pktgen.MAC, sip, dip netip.Addr, sport, dport uint16, payload string, d time.Duration) Packet {
	return Packet{At: pktgen.T0.Add(d), Data: pktgen.TCPFrame(dst, src, sip, dip, sport, dport, []byte(payload))}
}

func udpAt(dst, src pktgen.MAC, sip, dip netip.Addr, sport, dport uint16, payload string, d time.Duration) Packet {
	return Packet{At: pktgen.T0.Add(d), Data: pktgen.UDPFrame(dst, src, sip, dip, sport, dport, []byte(payload))}
}

func arpAtTime(m pktgen.MAC, ip netip.Addr, d time.Duration) Packet {
	return Packet{At: pktgen.T0.Add(d), Data: arpFrom(m, ip)}
}

func httpRequest(ua string, extra ...string) string {
	h := "GET /update/check?id=4711 HTTP/1.1\r\nHost: updates.example.org\r\n"
	if ua != "" {
		h += "User-Agent: " + ua + "\r\n"
	}
	for _, x := range extra {
		h += x + "\r\n"
	}
	return h + "\r\n"
}

func httpReply(server string, extra ...string) string {
	h := "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nServer: " + server + "\r\n"
	for _, x := range extra {
		h += x + "\r\n"
	}
	return h + "\r\n<html>body</html>"
}

func sipRegister(ua string, vias ...string) string {
	h := "REGISTER sip:pbx.example.org SIP/2.0\r\n"
	for _, v := range vias {
		h += "Via: " + v + "\r\n"
	}
	return h + "From: <sip:201@pbx.example.org>;tag=1\r\nTo: <sip:201@pbx.example.org>\r\nCall-ID: 1@x\r\nCSeq: 1 REGISTER\r\nUser-Agent: " + ua + "\r\nContent-Length: 0\r\n\r\n"
}

const gxpUA = "Grandstream GXP1610 1.0.4.152"

func viaOf(ip netip.Addr) string {
	return "SIP/2.0/UDP " + ip.String() + ":5060;branch=z9hG4bK776asdhds;rport"
}

func headerCounters(e *Engine) map[string]uint64 {
	out := map[string]uint64{}
	for k, v := range e.Counters() {
		if strings.HasPrefix(k, "headers_") {
			out[k] = v
		}
	}
	return out
}

// A bound on-link client's web request gives the family its User-Agent names, never the text; an on-link server's reply gives its
// Server line; a phone's REGISTER gives its User-Agent.
func TestHeadersReadTheThreeTexts(t *testing.T) {
	t.Parallel()
	e, _ := newEngine(headersCfg())
	e.Handle(arpAtTime(pktgen.PC, pktgen.PCIP, 0))
	e.Handle(arpAtTime(pktgen.Printer, pktgen.PrinterIP, 0))
	e.Handle(arpAtTime(hdrPhone, hdrPhoneIP, 0))
	e.Handle(tcpAt(pktgen.Router, pktgen.PC, pktgen.PCIP, pktgen.WebIP, 50000, 80, httpRequest("Microsoft-CryptoAPI/10.0"), time.Second))
	e.Handle(tcpAt(pktgen.PC, pktgen.Printer, pktgen.PrinterIP, pktgen.PCIP, 80, 50001, httpReply("Acme-Printer-Web/2.1"), time.Second))
	e.Handle(udpAt(pktgen.Router, hdrPhone, hdrPhoneIP, pktgen.RouterIP, 5060, 5060, sipRegister(gxpUA, viaOf(hdrPhoneIP)), time.Second))
	obs, _ := e.Drain(pktgen.T0.Add(time.Second), true)
	wantSays(t, obs, pktgen.PC.String()+" webua=Microsoft Windows", pktgen.Printer.String()+" httpserver=Acme-Printer-Web/2.1",
		hdrPhone.String()+" sipua="+gxpUA)
}

// TestSIPRegisterRead: a phone's REGISTER (one Via, its own address as sent-by) is read; one whose only Via names a host name is not.
func TestSIPRegisterRead(t *testing.T) {
	t.Parallel()
	e, _ := newEngine(headersCfg())
	e.Handle(arpAtTime(hdrPhone, hdrPhoneIP, 0))
	e.Handle(udpAt(pktgen.Router, hdrPhone, hdrPhoneIP, pktgen.RouterIP, 5070, 5060, sipRegister(gxpUA, viaOf(hdrPhoneIP)), time.Second)) // from any port
	e.Handle(udpAt(pktgen.Router, hdrPhone, hdrPhoneIP, pktgen.RouterIP, 5060, 5060, sipRegister("Yealink SIP-T46G 28.81.0.40", "SIP/2.0/UDP phone.example.org:5060;branch=z9hG4bK1"), 2*time.Second))
	obs, _ := e.Drain(pktgen.T0.Add(2*time.Second), true)
	wantSays(t, obs, hdrPhone.String()+" sipua="+gxpUA)
	if n := e.Counters()["headers_proxy"]; n != 1 {
		t.Errorf("headers_proxy = %d", n)
	}
}

// A SIP proxy forwards a phone's request with the phone's User-Agent from its own MAC and address, and adds its own Via: a request
// with two Vias (two lines, or two values in one) is not read.
func TestSIPProxiedRequestNotRead(t *testing.T) {
	t.Parallel()
	e, _ := newEngine(headersCfg())
	e.Handle(arpAtTime(pktgen.Router, pktgen.RouterIP, 0))
	two := sipRegister(gxpUA, viaOf(pktgen.RouterIP), viaOf(hdrPhoneIP))
	oneLine := sipRegister(gxpUA, viaOf(pktgen.RouterIP)+", "+viaOf(hdrPhoneIP))
	e.Handle(udpAt(pktgen.PC, pktgen.Router, pktgen.RouterIP, hdrPublic, 5060, 5060, two, time.Second))
	e.Handle(udpAt(pktgen.PC, pktgen.Router, pktgen.RouterIP, hdrPublic, 5060, 5080, oneLine, 2*time.Second)) // to a PBX on another port
	obs, _ := e.Drain(pktgen.T0.Add(2*time.Second), true)
	wantSays(t, obs)
	if n := e.Counters()["headers_proxy"]; n != 2 {
		t.Errorf("headers_proxy = %d, want 2", n)
	}
}

// A SIP response is never read: a proxy forwards a far server's response from its own MAC with one Via left.
func TestSIPResponseNotRead(t *testing.T) {
	t.Parallel()
	e, _ := newEngine(headersCfg())
	e.Handle(arpAtTime(hdrPhone, hdrPhoneIP, 0))
	ok := "SIP/2.0 200 OK\r\nVia: " + viaOf(hdrPhoneIP) + "\r\nUser-Agent: " + gxpUA + "\r\nServer: " + gxpUA + "\r\nContent-Length: 0\r\n\r\n"
	e.Handle(udpAt(pktgen.Router, hdrPhone, hdrPhoneIP, pktgen.RouterIP, 5060, 5060, ok, time.Second))
	obs, _ := e.Drain(pktgen.T0.Add(time.Second), true)
	wantSays(t, obs)
	if c := headerCounters(e); len(c) != 0 {
		t.Errorf("a response was looked at: %v", c)
	}
}

// The Server of a public SIP server, through the gateway, names nobody on the network; neither does its request.
func TestSIPServerFromPublicHostNeverAttributed(t *testing.T) {
	t.Parallel()
	e, _ := newEngine(headersCfg())
	e.Handle(arpAtTime(pktgen.Router, pktgen.RouterIP, 0))
	ok := "SIP/2.0 200 OK\r\nVia: " + viaOf(hdrPhoneIP) + "\r\nServer: AareSwitch/6.16.14072\r\nContent-Length: 0\r\n\r\n"
	e.Handle(udpAt(hdrPhone, pktgen.Router, hdrPublic, hdrPhoneIP, 5060, 5060, ok, time.Second))
	e.Handle(udpAt(hdrPhone, pktgen.Router, hdrPublic, hdrPhoneIP, 5060, 5060, strings.Replace(sipRegister("AareSwitch/6.16.14072", viaOf(hdrPublic)), "REGISTER", "OPTIONS", 1), 2*time.Second))
	obs, _ := e.Drain(pktgen.T0.Add(2*time.Second), true)
	wantSays(t, obs)
	for _, o := range obs {
		if o.AssetHint.MAC == pktgen.Router.String() && o.Field != observe.MAC {
			t.Errorf("the gateway got %s=%q", o.Field, o.Value)
		}
	}
}

// Replies from internet servers reach the LAN side of a router with the router's MAC: none of their Server lines is the router's.
// They are counted (headers_server_offlink), never read.
func TestHTTPServerFromInternetNeverAttributedToGateway(t *testing.T) {
	t.Parallel()
	e, _ := newEngine(headersCfg())
	e.Handle(arpAtTime(pktgen.Router, pktgen.RouterIP, 0))
	servers := []string{"Apache", "cloudflare", "Angie", "Apache/2.4.58 (Ubuntu)", "nginx", "Microsoft-IIS/10.0", "AmazonS3"}
	for i, s := range servers {
		e.Handle(tcpAt(pktgen.PC, pktgen.Router, hdrPublic, pktgen.PCIP, 80, uint16(50000+i), httpReply(s), time.Second))
	}
	obs, _ := e.Drain(pktgen.T0.Add(time.Second), true)
	wantSays(t, obs)
	if n := e.Counters()["headers_server_offlink"]; n != uint64(len(servers)) {
		t.Errorf("headers_server_offlink = %d, want %d", n, len(servers))
	}
}

// A NAT gateway's MAC carries the requests of others: of internet clients to a forwarded port (the router ARPs its LAN address),
// or of several networks (two off-link sources, no ARP heard). None of their User-Agents names it.
func TestUAFromNATGatewayMACNeverSetsAnything(t *testing.T) {
	t.Parallel()
	e, _ := newEngine(headersCfg())
	e.Handle(arpAtTime(pktgen.Router, pktgen.RouterIP, 0))
	e.Handle(tcpAt(pktgen.PC, pktgen.Router, hdrPublic, pktgen.PCIP, 51000, 80, httpRequest("Mozilla/5.0 (Windows NT 10.0; Win64; x64)"), time.Second))
	gw := pktgen.MAC{0x02, 0x00, 0x5e, 0x10, 0x00, 0x71} // a gateway whose ARP is not heard on this link, carrying two networks' traffic
	e.Handle(Packet{At: pktgen.T0, Data: pktgen.UDPFrame(pktgen.PC, gw, hdrPublic2, pktgen.PCIP, 443, 50000, []byte("x"))})
	e.Handle(tcpAt(pktgen.PC, gw, hdrPublic, pktgen.PCIP, 51001, 80, httpRequest("Debian APT-HTTP/1.3 (2.6.1)"), time.Second))
	e.Handle(udpAt(pktgen.PC, gw, hdrPublic, pktgen.PCIP, 5060, 5060, sipRegister(gxpUA, viaOf(hdrPublic)), time.Second))
	obs, _ := e.Drain(pktgen.T0.Add(time.Second), true)
	wantSays(t, obs)
	for _, o := range obs {
		if (o.AssetHint.MAC == pktgen.Router.String() || o.AssetHint.MAC == gw.String()) && o.Field != observe.MAC {
			t.Errorf("%s got %s=%q", o.AssetHint.MAC, o.Field, o.Value)
		}
	}
	if n := e.Counters()["headers_unbound"]; n != 3 {
		t.Errorf("headers_unbound = %d, want 3", n)
	}
}

// A client of another subnet reaches the box's link through the router: its address is never bound to the router's MAC (only
// addresses of the box's own networks are), and its requests give nothing.
func TestRoutedClientIsNotBoundToTheRouterMAC(t *testing.T) {
	t.Parallel()
	e, _ := newEngine(headersCfg())
	far := netip.MustParseAddr("198.51.100.20")
	e.Handle(arpAtTime(pktgen.Router, pktgen.RouterIP, 0))
	ack := pktgen.DHCP(2, pktgen.Router, netip.Addr{}, far, pktgen.DHCPOpts{Type: 5}) // an ACK to the relay for a client of another subnet
	e.Handle(Packet{At: pktgen.T0, Data: pktgen.UDPFrame(pktgen.Router, pktgen.Switch, pktgen.DNSIP, pktgen.RouterIP, 67, 67, ack)})
	e.Handle(tcpAt(pktgen.PC, pktgen.Router, far, pktgen.PCIP, 51000, 80, httpRequest("Mozilla/5.0 (X11; Linux x86_64)"), time.Second))
	obs, _ := e.Drain(pktgen.T0.Add(time.Second), true)
	wantSays(t, obs)
	if _, ok := e.binds[far]; ok {
		t.Error("a routed client's address was bound")
	}
	if !e.bound(pktgen.RouterIP, mac(pktgen.Router), pktgen.T0) {
		t.Error("the router's own address is not bound to it")
	}
}

// Two MACs for one address within the hour: the address is unreadable for the hour.
func TestBindingConflict(t *testing.T) {
	t.Parallel()
	e, _ := newEngine(headersCfg())
	e.Handle(arpAtTime(pktgen.PC, pktgen.PCIP, 0))
	e.Handle(arpAtTime(pktgen.Laptop, pktgen.PCIP, time.Second))
	e.Handle(arpAtTime(pktgen.PC, pktgen.PCIP, 2*time.Second))
	e.Handle(tcpAt(pktgen.Router, pktgen.PC, pktgen.PCIP, pktgen.WebIP, 50000, 80, httpRequest("Microsoft-CryptoAPI/10.0"), 3*time.Second))
	obs, _ := e.Drain(pktgen.T0.Add(3*time.Second), false)
	wantSays(t, obs)
	if c := headerCounters(e); c["headers_conflict"] == 0 || c["headers_unbound"] != 1 {
		t.Errorf("counters %v", c)
	}
	// an hour after the last conflict, with the address heard again from one MAC, it is read
	e.Handle(arpAtTime(pktgen.PC, pktgen.PCIP, 2*time.Hour))
	e.Handle(tcpAt(pktgen.Router, pktgen.PC, pktgen.PCIP, pktgen.WebIP, 50001, 80, httpRequest("Microsoft-CryptoAPI/10.0"), 2*time.Hour+time.Second))
	obs, _ = e.Drain(pktgen.T0.Add(2*time.Hour+time.Second), false)
	wantSays(t, obs, pktgen.PC.String()+" webua=Microsoft Windows")
}

// A binding lasts an hour: after it, an address not heard again is unbound.
func TestBindingExpires(t *testing.T) {
	t.Parallel()
	e, _ := newEngine(headersCfg())
	e.Handle(arpAtTime(pktgen.PC, pktgen.PCIP, 0))
	e.Handle(tcpAt(pktgen.Router, pktgen.PC, pktgen.PCIP, pktgen.WebIP, 50000, 80, httpRequest("Microsoft-CryptoAPI/10.0"), 61*time.Minute))
	obs, _ := e.Drain(pktgen.T0.Add(61*time.Minute), false)
	wantSays(t, obs)
	if n := e.Counters()["headers_unbound"]; n != 1 {
		t.Errorf("headers_unbound = %d", n)
	}
}

// A reply a proxy or a cache gave (Via, X-Cache, Age) is not the server's own.
func TestProxyReplyDropped(t *testing.T) {
	t.Parallel()
	e, _ := newEngine(headersCfg())
	e.Handle(arpAtTime(pktgen.Printer, pktgen.PrinterIP, 0))
	for i, extra := range []string{"Via: 1.1 squid", "X-Cache: HIT from proxy", "Age: 120"} {
		e.Handle(tcpAt(pktgen.PC, pktgen.Printer, pktgen.PrinterIP, pktgen.PCIP, 3128, uint16(50000+i), httpReply("Apache", extra), time.Second))
	}
	obs, _ := e.Drain(pktgen.T0.Add(time.Second), true)
	wantSays(t, obs)
	if n := e.Counters()["headers_proxy"]; n != 3 {
		t.Errorf("headers_proxy = %d", n)
	}
}

// A request a proxy passed on (Via, X-Forwarded-For, Forwarded) carries another machine's User-Agent: not read.
func TestForwardedHTTPRequestDropped(t *testing.T) {
	t.Parallel()
	e, _ := newEngine(headersCfg())
	e.Handle(arpAtTime(pktgen.Printer, pktgen.PrinterIP, 0))
	for i, extra := range []string{"Via: 1.1 squid", "X-Forwarded-For: 192.168.20.5", "Forwarded: for=192.168.20.5"} {
		e.Handle(tcpAt(pktgen.Router, pktgen.Printer, pktgen.PrinterIP, pktgen.WebIP, uint16(50000+i), 80, httpRequest("Mozilla/5.0 (Windows NT 10.0; Win64; x64)", extra), time.Second))
	}
	obs, _ := e.Drain(pktgen.T0.Add(time.Second), true)
	wantSays(t, obs)
	if n := e.Counters()["headers_proxy"]; n != 3 {
		t.Errorf("headers_proxy = %d", n)
	}
}

// A device of another network on the same wire (a VLAN of a trunk on a SPAN port) sends its requests with its own MAC: read by that
// MAC only; its replies are not (a Server is read on the box's link only).
func TestOtherVLANUAByMACOnly(t *testing.T) {
	t.Parallel()
	e, _ := newEngine(headersCfg())
	dev := pktgen.MAC{0x02, 0x00, 0x5e, 0x10, 0x00, 0x72}
	vlanIP := netip.MustParseAddr("198.51.100.30")
	e.Handle(arpAtTime(dev, vlanIP, 0)) // its ARP is of its own network: not an on-link one
	e.Handle(tcpAt(pktgen.Router, dev, vlanIP, pktgen.WebIP, 50000, 80, httpRequest("Debian APT-HTTP/1.3 (2.6.1)"), time.Second))
	e.Handle(tcpAt(pktgen.PC, dev, vlanIP, pktgen.PCIP, 80, 50001, httpReply("lighttpd/1.4.59"), time.Second))
	e.Handle(udpAt(pktgen.Router, dev, vlanIP, pktgen.RouterIP, 5060, 5060, sipRegister(gxpUA, viaOf(vlanIP)), time.Second))
	obs, _ := e.Drain(pktgen.T0.Add(time.Second), true)
	wantSays(t, obs, dev.String()+" webua=Linux", dev.String()+" sipua="+gxpUA)
	for _, o := range obs {
		if isSays(o.Field) && o.AssetHint.IP.IsValid() {
			t.Errorf("an address in %+v", o)
		}
	}
	if n := e.Counters()["headers_server_offlink"]; n != 1 {
		t.Errorf("headers_server_offlink = %d", n)
	}
}

// With the switch off the parsers are not run: nothing is read and nothing is counted.
func TestHeadersOffReadsNothing(t *testing.T) {
	t.Parallel()
	cfg := headersCfg()
	cfg.Extract.Headers = false
	e, _ := newEngine(cfg)
	e.Handle(arpAtTime(pktgen.PC, pktgen.PCIP, 0))
	e.Handle(arpAtTime(pktgen.Laptop, pktgen.PCIP, 0)) // a conflict the binding table would count: off, it keeps nothing
	e.Handle(tcpAt(pktgen.Router, pktgen.PC, pktgen.PCIP, pktgen.WebIP, 50000, 80, httpRequest("Microsoft-CryptoAPI/10.0"), time.Second))
	e.Handle(udpAt(pktgen.Router, pktgen.PC, pktgen.PCIP, pktgen.RouterIP, 5060, 5060, sipRegister(gxpUA, viaOf(pktgen.PCIP)), time.Second))
	e.Handle(tcpAt(pktgen.PC, pktgen.Router, hdrPublic, pktgen.PCIP, 80, 50000, httpReply("Apache"), time.Second))
	obs, _ := e.Drain(pktgen.T0.Add(time.Second), true)
	wantSays(t, obs)
	if c := headerCounters(e); len(c) != 0 {
		t.Errorf("counters %v", c)
	}
	if len(e.binds) != 0 || len(e.macAddrs) != 0 {
		t.Errorf("the binding table kept %d addresses with the switch off", len(e.binds))
	}
}

// withTTL is p with the IPv4 TTL set (the reader does not check the header checksum, like the rest of the capture).
func withTTL(p Packet, ttl byte) Packet {
	p.Data = bytes.Clone(p.Data)
	p.Data[14+8] = ttl
	return p
}

// A packet a router or NAT forwarded arrives with its TTL decremented: a home router whose SIP ALG rewrote a phone's Via to its own
// address (one Via, sent-by its own source) is not read; a phone (64), a Windows PC (128) and network gear (255) sending directly are.
func TestForwardedPacketsAreNotReadByTheirTTL(t *testing.T) {
	t.Parallel()
	e, _ := newEngine(headersCfg())
	e.Handle(arpAtTime(pktgen.Router, pktgen.RouterIP, 0))
	e.Handle(arpAtTime(hdrPhone, hdrPhoneIP, 0))
	e.Handle(arpAtTime(pktgen.PC, pktgen.PCIP, 0))
	e.Handle(arpAtTime(pktgen.Printer, pktgen.PrinterIP, 0))
	alg := sipRegister("Yealink SIP-T46G 28.81.0.40", viaOf(pktgen.RouterIP))
	e.Handle(withTTL(udpAt(pktgen.Switch, pktgen.Router, pktgen.RouterIP, hdrPublic, 5060, 5060, alg, time.Second), 63))
	e.Handle(withTTL(udpAt(pktgen.Router, hdrPhone, hdrPhoneIP, pktgen.RouterIP, 5060, 5060, sipRegister(gxpUA, viaOf(hdrPhoneIP)), time.Second), 64))
	e.Handle(withTTL(tcpAt(pktgen.Router, pktgen.PC, pktgen.PCIP, pktgen.WebIP, 50000, 80, httpRequest("Microsoft-CryptoAPI/10.0"), time.Second), 128))
	e.Handle(withTTL(tcpAt(pktgen.PC, pktgen.Printer, pktgen.PrinterIP, pktgen.PCIP, 80, 50001, httpReply("Acme-Printer-Web/2.1"), time.Second), 255))
	obs, _ := e.Drain(pktgen.T0.Add(time.Second), true)
	wantSays(t, obs, hdrPhone.String()+" sipua="+gxpUA, pktgen.PC.String()+" webua=Microsoft Windows", pktgen.Printer.String()+" httpserver=Acme-Printer-Web/2.1")
	if n := e.Counters()["headers_forwarded"]; n != 1 {
		t.Errorf("headers_forwarded = %d", n)
	}
}

// A MAC bound to two on-link addresses within the hour carries more than one machine (a Wi-Fi repeater in MAC-NAT mode, proxy ARP):
// nothing of it is read.
func TestRepeaterMACWithTwoAddressesNotRead(t *testing.T) {
	t.Parallel()
	e, _ := newEngine(headersCfg())
	rep := pktgen.MAC{0x02, 0x00, 0x5e, 0x10, 0x00, 0x73}
	a, b := netip.MustParseAddr("192.168.10.80"), netip.MustParseAddr("192.168.10.81")
	e.Handle(arpAtTime(rep, a, 0))
	e.Handle(arpAtTime(rep, b, time.Second))
	e.Handle(udpAt(pktgen.Router, rep, a, pktgen.RouterIP, 5060, 5060, sipRegister(gxpUA, viaOf(a)), 2*time.Second))
	e.Handle(tcpAt(pktgen.Router, rep, b, pktgen.WebIP, 50000, 80, httpRequest("Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X)"), 2*time.Second))
	obs, _ := e.Drain(pktgen.T0.Add(2*time.Second), true)
	wantSays(t, obs)
	if n := e.Counters()["headers_multi_ip"]; n != 2 {
		t.Errorf("headers_multi_ip = %d", n)
	}
}

// Off-link replies are counted once a conversation and never spend the budget of the reads: a bulk of internet replies does not
// starve a phone's REGISTER.
func TestOffLinkRepliesDoNotStarveReads(t *testing.T) {
	t.Parallel()
	e, _ := newEngine(headersCfg())
	e.Handle(arpAtTime(pktgen.Router, pktgen.RouterIP, 0))
	e.Handle(arpAtTime(hdrPhone, hdrPhoneIP, 0))
	for i := range 1000 {
		e.Handle(tcpAt(pktgen.PC, pktgen.Router, hdrPublic, pktgen.PCIP, 80, uint16(20000+i), httpReply("cloudflare"), time.Second))
		e.Handle(tcpAt(pktgen.PC, pktgen.Router, hdrPublic, pktgen.PCIP, 80, uint16(20000+i), httpReply("cloudflare"), time.Second)) // the same conversation again
	}
	e.Handle(udpAt(pktgen.Router, hdrPhone, hdrPhoneIP, pktgen.RouterIP, 5060, 5060, sipRegister(gxpUA, viaOf(hdrPhoneIP)), time.Second))
	obs, _ := e.Drain(pktgen.T0.Add(time.Second), true)
	wantSays(t, obs, hdrPhone.String()+" sipua="+gxpUA)
	if c := headerCounters(e); c["headers_budget"] != 0 || c["headers_server_offlink"] != 1000 {
		t.Errorf("counters %v", c)
	}
}

// A bare CR inside a value would join the next header into it once cleaned: such a value is no value. A last line the window or the
// segment cut (no line feed) may be cut itself: not read.
func TestHeaderValueWithABareCROrCutIsNotRead(t *testing.T) {
	t.Parallel()
	e, _ := newEngine(headersCfg())
	e.Handle(arpAtTime(hdrPhone, hdrPhoneIP, 0))
	e.Handle(arpAtTime(pktgen.Printer, pktgen.PrinterIP, 0))
	cr := "REGISTER sip:pbx.example.org SIP/2.0\r\nVia: " + viaOf(hdrPhoneIP) + "\r\nUser-Agent: Foo\rAuthorization: Digest username=\"201\"\r\n\r\n"
	e.Handle(udpAt(pktgen.Router, hdrPhone, hdrPhoneIP, pktgen.RouterIP, 5060, 5060, cr, time.Second))
	cut := "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nServer: Acme-Printer-Web/2" // the segment ends inside the Server line
	e.Handle(tcpAt(pktgen.PC, pktgen.Printer, pktgen.PrinterIP, pktgen.PCIP, 80, 50001, cut, time.Second))
	long := "HTTP/1.1 200 OK\r\nX-Pad: " + strings.Repeat("p", hdrWindow-40) + "\r\nServer: Acme-Printer-Web/2.1 (build 7)\r\n\r\n" // the window ends inside it
	e.Handle(tcpAt(pktgen.PC, pktgen.Printer, pktgen.PrinterIP, pktgen.PCIP, 80, 50002, long, time.Second))
	obs, _ := e.Drain(pktgen.T0.Add(time.Second), true)
	wantSays(t, obs)
}

// INV-3: of a request full of secrets only the family token leaves; no URL, path, cookie, credential, referrer or body is in any
// item, metadata or counter.
func TestNoCookieAuthURLStored(t *testing.T) {
	t.Parallel()
	cfg := headersCfg()
	cfg.Extract = Extract{DNS: true, TLSSNI: true, HTTPHost: true, Flows: true, Headers: true}
	e, _ := newEngine(cfg)
	e.Handle(arpAtTime(pktgen.PC, pktgen.PCIP, 0))
	e.Handle(arpAtTime(pktgen.Printer, pktgen.PrinterIP, 0))
	req := "POST /login/reset?token=SECRET-TOKEN-1 HTTP/1.1\r\nHost: portal.example.org\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0\r\n" +
		"Cookie: session=SECRET-COOKIE-2\r\nAuthorization: Basic U0VDUkVULUFVVEgtMw==\r\nReferer: http://portal.example.org/SECRET-REFERER-4\r\n\r\nuser=anna&password=SECRET-BODY-5"
	e.Handle(tcpAt(pktgen.Router, pktgen.PC, pktgen.PCIP, pktgen.WebIP, 50000, 80, req, time.Second))
	reply := httpReply("Acme-Web/1.0", "Set-Cookie: sid=SECRET-COOKIE-6", "Location: /SECRET-PATH-7")
	e.Handle(tcpAt(pktgen.PC, pktgen.Printer, pktgen.PrinterIP, pktgen.PCIP, 80, 50001, reply, time.Second))
	obs, meta := e.Drain(pktgen.T0.Add(time.Second), true)
	wantSays(t, obs, pktgen.PC.String()+" webua=Microsoft Windows", pktgen.Printer.String()+" httpserver=Acme-Web/1.0")
	var dump strings.Builder
	for _, o := range obs {
		dump.WriteString(o.Value + " " + string(o.Field) + "\n")
	}
	for _, m := range meta {
		dump.WriteString(m.Name + "\n")
	}
	for k := range e.Counters() {
		dump.WriteString(k + "\n")
	}
	for _, secret := range []string{"SECRET", "U0VDUkVU", "anna", "password", "/login", "Chrome", "120.0", "Windows NT"} {
		if strings.Contains(dump.String(), secret) {
			t.Errorf("%q left the sensor", secret)
		}
	}
}

// One message per direction of a TCP conversation is read (a keep-alive connection's later requests are not), and at most 200 a
// second.
func TestHeadersOneMessagePerFlowAndABudget(t *testing.T) {
	t.Parallel()
	e, _ := newEngine(headersCfg())
	e.Handle(arpAtTime(pktgen.PC, pktgen.PCIP, 0))
	e.Handle(tcpAt(pktgen.Router, pktgen.PC, pktgen.PCIP, pktgen.WebIP, 50000, 80, httpRequest("Microsoft-CryptoAPI/10.0"), time.Second))
	e.Handle(tcpAt(pktgen.Router, pktgen.PC, pktgen.PCIP, pktgen.WebIP, 50000, 80, httpRequest("Debian APT-HTTP/1.3 (2.6.1)"), time.Second))
	obs, _ := e.Drain(pktgen.T0.Add(time.Second), false)
	wantSays(t, obs, pktgen.PC.String()+" webua=Microsoft Windows")
	for i := range hdrPerSecond + 5 {
		e.Handle(tcpAt(pktgen.Router, pktgen.PC, pktgen.PCIP, pktgen.WebIP, uint16(1100+i), 80, httpRequest("Microsoft-CryptoAPI/10.0"), 5*time.Second))
	}
	if n := e.Counters()["headers_budget"]; n != 5 {
		t.Errorf("headers_budget = %d, want 5", n)
	}
}

// The User-Agent rules: system components first, a browser's platform family only, never a version, browser or model.
func TestUAFamilies(t *testing.T) {
	t.Parallel()
	for ua, want := range map[string]string{
		"Microsoft-CryptoAPI/10.0": uaWindows,
		"Microsoft NCSI":           uaWindows,
		"Windows-Update-Agent/10.0.10011.16384 Client-Protocol/2.71":                                                            uaWindows,
		"Microsoft-Delivery-Optimization/10.0":                                                                                  uaWindows,
		"Debian APT-HTTP/1.3 (2.6.1)":                                                                                           uaLinux,
		"libdnf (Fedora Linux 39; workstation; Linux.x86_64)":                                                                   uaLinux,
		"ZYpp 17.31.15 (curl 8.0.1) openSUSE-Leap-15.5-x86_64":                                                                  uaLinux,
		"pacman/6.0.2 (Linux x86_64) libalpm/13.0.2":                                                                            uaLinux,
		"com.apple.trustd/2.0 CFNetwork/1410.0.3 Darwin/22.6.0":                                                                 uaNone,
		"Safari/18617.1.17.11.12 CFNetwork/1474 Darwin/23.0.0 (Macintosh; Intel)":                                               uaMacOS,
		"Dalvik/2.1.0 (Linux; U; Android 13; SM-A536B Build/TP1A.220624.014)":                                                   uaAndroid,
		"okhttp/4.9.2 Android":                                                                                                  uaAndroid,
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36":       uaWindows,
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.1 Safari/605.1.15": uaMacOS,
		"Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148":         uaIOS,
		"Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36":       uaAndroid,
		"Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36":        uaChromeOS,
		"Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0":                                                uaLinux,
		"curl/8.4.0":                          uaNone,
		"Wget/1.21.4":                         uaNone,
		"Mozilla/5.0 (compatible; Googlebot)": uaNone,
	} {
		if got := uaFamily([]byte(ua)); got != want {
			t.Errorf("%q: %q, want %q", ua, got, want)
		}
	}
	for _, f := range uaFamilies {
		if strings.ContainsAny(f, "0123456789") || len(f) > 16+len("Google ") {
			t.Errorf("token %q carries a version or is too long", f)
		}
	}
}

const uaNone = ""

// TestUAFamilyNamesEqualRecogNames: each family token is a system name the Recog fingerprints give (vendor and product, as core/recog
// renders them), so a family read from a User-Agent and one read from another text of the device never differ by spelling alone.
func TestUAFamilyNamesEqualRecogNames(t *testing.T) {
	t.Parallel()
	names := map[string]bool{}
	param := regexp.MustCompile(`name="os\.(vendor|product|family)" value="([^"$]*)"`)
	files, _ := fs.Glob(recogdata.Files, "*.xml.gz")
	for _, name := range files {
		f, err := recogdata.Files.Open(name)
		if err != nil {
			t.Fatal(err)
		}
		zr, err := gzip.NewReader(f)
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(zr)
		_ = f.Close()
		if err != nil {
			t.Fatal(err)
		}
		for _, fp := range bytes.Split(b, []byte("<fingerprint")) {
			v := map[string]string{}
			for _, m := range param.FindAllSubmatch(fp, -1) {
				if _, seen := v[string(m[1])]; !seen {
					v[string(m[1])] = string(m[2])
				}
			}
			for _, sys := range []string{v["product"], v["family"]} {
				if sys == "" {
					continue
				}
				names[sys] = true
				if ven := v["vendor"]; ven != "" && !strings.Contains(strings.ToLower(sys), strings.ToLower(ven)) {
					names[ven+" "+sys] = true
				}
			}
		}
	}
	for _, f := range uaFamilies {
		if !names[f] {
			t.Errorf("token %q is no system name of the Recog data", f)
		}
	}
}

// FuzzHTTPHeaders: the shape test and the header pass never panic, never read past the window, and a value they hand out is a slice
// of the input.
func FuzzHTTPHeaders(f *testing.F) {
	f.Add([]byte(httpRequest("Microsoft-CryptoAPI/10.0", "Via: 1.1 x")))
	f.Add([]byte(httpReply("Apache", "Age: 3")))
	f.Add([]byte("GET / HTTP/1.1\r\nUser-Agent:\r\n\r\n"))
	f.Add([]byte("HTTP/1.1 200 OK\nServer: x\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		_ = headerShape(b)
		h := readHeaderLines(b, false)
		for _, v := range [][]byte{h.userAgent, h.server, h.viaHost} {
			if len(v) > hdrWindow || (v != nil && !bytes.Contains(b, v)) || hasControl(v) {
				t.Fatalf("value %q", v)
			}
		}
		e, _ := newEngine(headersCfg())
		e.Handle(arpAtTime(pktgen.PC, pktgen.PCIP, 0))
		e.Handle(tcpAt(pktgen.Router, pktgen.PC, pktgen.PCIP, pktgen.WebIP, 50000, 80, string(b), time.Second))
		e.Handle(tcpAt(pktgen.Router, pktgen.PC, pktgen.PCIP, pktgen.WebIP, 80, 50001, string(b), time.Second)) // as a reply too
		obs, _ := e.Drain(pktgen.T0.Add(time.Second), true)
		servers := wholeValues(b, "server")
		for _, o := range obs {
			if o.Field == saysField(observe.SaysWebUA) && !slices.Contains(uaFamilies, o.Value) {
				t.Fatalf("a web user agent left as text: %q", o.Value)
			}
			if o.Field == saysField(observe.SaysHTTPServer) && !servers[o.Value] {
				t.Fatalf("a Server text that is not one whole Server line: %q", o.Value)
			}
		}
	})
}

// wholeValues is, cleaned as say cleans it, the value of every line of b named name that ends with a line feed and holds no control
// character: the only texts the reader may hand out for that header. Another header joined into a value is never one of them.
func wholeValues(b []byte, name string) map[string]bool {
	out := map[string]bool{}
	lines := bytes.Split(b, []byte("\n"))
	for _, l := range lines[:len(lines)-1] { // the last piece has no line feed
		l = bytes.TrimRight(l, "\r")
		c := bytes.IndexByte(l, ':')
		if c <= 0 || !eqFold(bytes.TrimRight(l[:c], " \t"), name) {
			continue
		}
		v := bytes.TrimSpace(l[c+1:])
		if hasControl(v) {
			continue
		}
		if text, cut := observe.SaysLines(string(v)); !cut {
			out[text] = true
		}
	}
	return out
}

// FuzzSIP: a SIP datagram never panics the reader, and a sipua text it hands out is cleaned, under the cap and one whole User-Agent
// line (never another header joined in).
func FuzzSIP(f *testing.F) {
	f.Add([]byte(sipRegister(gxpUA, viaOf(hdrPhoneIP))))
	f.Add([]byte("SIP/2.0 200 OK\r\nVia: x\r\n\r\n"))
	f.Add([]byte("INVITE sip:x SIP/2.0\r\nv: SIP/2.0/UDP 192.168.10.70;branch=1\r\nUser-Agent: y\r\n\r\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		e, _ := newEngine(headersCfg())
		e.Handle(arpAtTime(hdrPhone, hdrPhoneIP, 0))
		e.Handle(udpAt(pktgen.Router, hdrPhone, hdrPhoneIP, pktgen.RouterIP, 5060, 5060, string(b), time.Second))
		obs, _ := e.Drain(pktgen.T0.Add(time.Second), true)
		uas := wholeValues(b, "user-agent")
		for _, o := range obs {
			if isSays(o.Field) && (!observe.ValidSaysText(o.Value) || len(o.Value) >= maxSaysLen || !uas[o.Value]) {
				t.Fatalf("says item %+v: not one whole User-Agent line", o)
			}
		}
	})
}

// FuzzUA: the rules give one of the tokens or nothing.
func FuzzUA(f *testing.F) {
	f.Add([]byte("Mozilla/5.0 (Windows NT 10.0; Win64; x64)"))
	f.Add([]byte("Dalvik/2.1.0 (Linux; U; Android 13)"))
	f.Add([]byte("CFNetwork/1474 Darwin/23.0.0"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if got := uaFamily(b); got != "" && !slices.Contains(uaFamilies, got) {
			t.Fatalf("token %q", got)
		}
	})
}
