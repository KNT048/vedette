package capture

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/bpf"

	"github.com/knt048/vedette/content/devicetypes"
	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/modules/sensor-passive/internal/pktgen"
)

// The cast of the question tests: the documentation networks (RFC 5737) and the documentation MAC block (RFC 7042).
var (
	qBox    = pktgen.MAC{0x00, 0x00, 0x5e, 0x00, 0x53, 0x01}
	qBoxIP  = netip.MustParseAddr("192.0.2.10")
	qDev    = pktgen.MAC{0x00, 0x00, 0x5e, 0x00, 0x53, 0x21}
	qDevIP  = netip.MustParseAddr("192.0.2.129")
	qCam    = pktgen.MAC{0x00, 0x00, 0x5e, 0x00, 0x53, 0x22}
	qCamIP  = netip.MustParseAddr("198.51.100.20")
	qGroup  = netip.MustParseAddr("239.255.255.250")
	qGroupM = pktgen.MAC{0x01, 0x00, 0x5e, 0x7f, 0xff, 0xfa}
)

const (
	qPort      = 50123
	qMessageID = "urn:uuid:5e1d0c7a-3f2b-4a96-8c1d-00005a17c0de" // the RelatesTo of the goldens
	qDNSID     = 0x7664
	qSADPUUID  = "5E1D0C7A-3F2B-4A96-8C1D-00035A17C0DE" // the Uuid of the SADP golden
)

// ledger stands for the Asker: the IDs of the box's questions.
type ledger struct {
	messageIDs map[string]bool
	dnsID      uint16
	sadpUUIDs  map[string]bool
}

func (l ledger) SentMessageID(s string) bool { return l.messageIDs[s] }
func (l ledger) SentDNSID(id uint16) bool    { return id == l.dnsID }
func (l ledger) SentSADPUUID(s string) bool  { return l.sadpUUIDs[s] }

func askedLedger() askedIDs {
	return ledger{map[string]bool{qMessageID: true, "urn:uuid:5e1d0c7a-3f2b-4a96-8c1d-00000badf00d": true}, qDNSID,
		map[string]bool{qSADPUUID: true}}
}

// questionCfg is a box at 192.0.2.10/24 whose query socket is qPort and whose questions are in the ledger.
func questionCfg(asked askedIDs) engineConfig {
	var port atomic.Uint32
	port.Store(qPort)
	return engineConfig{OwnMACs: []string{qBox.String()}, OwnIPs: []netip.Addr{qBoxIP}, OwnPrefixes: []netip.Prefix{netip.PrefixFrom(qBoxIP, 24)},
		AskPort: &port, Asked: asked, Clock: func() time.Time { return pktgen.T0 }}
}

func golden(t testing.TB, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name) //nolint:gosec // G304: a fixed name under testdata
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// toBox is a datagram from a device to the box's query socket (qPort).
func toBox(src pktgen.MAC, sip netip.Addr, sport uint16, payload []byte) Packet {
	return Packet{At: pktgen.T0, Data: pktgen.UDPFrame(qBox, src, sip, qBoxIP, sport, qPort, payload)}
}

// drainSet is what the Engine says, without the vendor each new MAC brings along (the OUI table's, not the answer's).
func drainSet(e *Engine) map[string]bool {
	obs, _ := e.Drain(pktgen.T0.Add(time.Minute), true)
	out := obsSet(obs)
	for k := range out {
		if strings.Contains(k, " vendor=") {
			delete(out, k)
		}
	}
	return out
}

func wantSet(t *testing.T, got map[string]bool, want ...string) {
	t.Helper()
	for _, w := range want {
		if !got[w] {
			t.Errorf("missing observation %q", w)
		}
	}
	if len(got) != len(want) {
		for g := range got {
			t.Logf("got %s", g)
		}
		t.Errorf("got %d distinct observations, want %d", len(got), len(want))
	}
}

// The answer of a WS-Discovery library to the Probe for ONVIF devices (a recording, with documentation addresses): from an ephemeral
// port, to the query socket, and sent twice; the device's kind and its hardware scope are read, once.
func TestWSDProbeMatchFromALibraryStack(t *testing.T) {
	t.Parallel()
	e, _ := newEngine(questionCfg(askedLedger()))
	body := golden(t, "wsd-probematch-onvif-library.xml")
	e.Handle(toBox(qDev, qDevIP, 55589, body))
	e.Handle(toBox(qDev, qDevIP, 55589, body))
	m := qDev.String()
	wantSet(t, drainSet(e), m+" self_ip=192.0.2.129 @ 0.9", m+" kind=camera @192.0.2.129 0.5", m+" model=ACE-CAM-2000 @192.0.2.129 0.4")
	if c := e.Counters(); c["malformed_udp"] != 0 {
		t.Errorf("counters %v", c)
	}
}

// wsdd (the stack of Samba and many NAS hosts) answers from 3702 with types only and no XAddrs: a valid answer that names a kind
// this module does not map, so it gives only its sender's own address (a Windows or NAS host reaches inventory by it), and is not
// refused. An answer with no match gives nothing. With a printer's types it is a printer.
func TestWSDProbeMatchWithoutXAddrs(t *testing.T) {
	t.Parallel()
	e, _ := newEngine(questionCfg(askedLedger()))
	e.Handle(toBox(qDev, qDevIP, 55589, golden(t, "wsd-probematch-empty.xml")))
	wantSet(t, drainSet(e))
	e.Handle(toBox(qDev, qDevIP, 3702, golden(t, "wsd-probematch-wsdd.xml")))
	wantSet(t, drainSet(e), qDev.String()+" self_ip=192.0.2.129 @ 0.9")
	printer := strings.Replace(string(golden(t, "wsd-probematch-wsdd.xml")), "wsdp:Device pub:Computer", "wsdp:Device wprt:PrintDeviceType", 1)
	e.Handle(toBox(qDev, qDevIP, 3702, []byte(printer)))
	wantSet(t, drainSet(e), qDev.String()+" kind=printer @192.0.2.129 0.5")
}

// A device's multicast Hello (typed from a public capture of an ONVIF camera) names its kind and model; no question is needed.
func TestWSDHelloOnvif(t *testing.T) {
	t.Parallel()
	cfg := questionCfg(nil)
	cfg.OwnPrefixes = append(cfg.OwnPrefixes, netip.MustParsePrefix("198.51.100.0/24"))
	e, _ := newEngine(cfg)
	e.Handle(Packet{At: pktgen.T0, Data: pktgen.UDPFrame(qGroupM, qCam, qCamIP, qGroup, 3702, 3702, golden(t, "wsd-hello-onvif.xml"))})
	m := qCam.String()
	wantSet(t, drainSet(e), m+" kind=camera @198.51.100.20 0.5", m+" model=DFI6256TE @198.51.100.20 0.4", m+" self_ip=198.51.100.20 @ 0.9")
}

func TestWSDHardwareScopeTable(t *testing.T) {
	t.Parallel()
	for scope, want := range map[string]string{
		"DFI6256TE":               "DFI6256TE", // Hikvision, from a public Hello
		"DS-2CD2143G0-I":          "DS-2CD2143G0-I",
		"DS%2D2CD2143G0":          "DS-2CD2143G0",
		"MODEL":                   "", // Tapo's placeholder
		"model":                   "",
		"IPC":                     "",
		"Camera":                  "",
		"NoDigitsHere":            "", // a model has a digit
		"A1":                      "", // too short
		"a%2Fb12":                 "", // a path, not a model
		"%zz1":                    "",
		"unknown":                 "",
		"ACE-CAM-2000/Profile":    "",
		"ACME-CAM-2000%00":        "",                              // a control character after decoding
		"ACME%E2%80%AECAM-2000":   "",                              // a bidirectional override after decoding
		strings.Repeat("A1", 200): "A1" + strings.Repeat("A1", 49), // cut to 100 bytes
		"":                        "",
	} {
		_, got := wsdFacts(wsdMatch{scopes: []string{"onvif://www.onvif.org/name/x", "onvif://www.onvif.org/hardware/" + scope}})
		if got != want {
			t.Errorf("hardware/%s: model %q, want %q", scope, got, want)
		}
	}
	if _, got := wsdFacts(wsdMatch{scopes: []string{"ONVIF://WWW.ONVIF.ORG/HARDWARE/DFI6256TE"}}); got != "DFI6256TE" {
		t.Errorf("scope in capitals: %q", got)
	}
}

func TestWSDTypesToKind(t *testing.T) {
	t.Parallel()
	for types, want := range map[string]string{
		"NetworkVideoTransmitter":                 "camera",
		"Device PrintDeviceType":                  "printer",
		"Device ScanDeviceType":                   "printer",
		"Device Computer":                         "",
		"NetworkVideoDisplay":                     "",
		"NetworkVideoTransmitter PrintDeviceType": "camera",
		"": "",
	} {
		got, _ := wsdFacts(wsdMatch{types: strings.Fields(types)})
		if got != want {
			t.Errorf("types %q: kind %q, want %q", types, got, want)
		}
	}
	m, err := parseWSD([]byte(strings.Replace(string(golden(t, "wsd-probematch-onvif-library.xml")), "dn:NetworkVideoTransmitter", "x:NetworkVideoTransmitter  y:Device  Bare", 1)))
	if err != nil || fmt.Sprint(m.matches[0].types) != "[NetworkVideoTransmitter Device Bare]" {
		t.Errorf("types %v, %v: the prefix is whatever the sender bound", m.matches, err)
	}
}

func TestWSDForgedXAddrsAddsNothing(t *testing.T) {
	t.Parallel()
	body := string(golden(t, "wsd-probematch-onvif-library.xml"))
	for name, xaddrs := range map[string]string{
		"another host's address": "http://192.0.2.77:80/onvif/device_service",
		"a host name":            "http://camera.example.net/onvif/device_service",
		"IPv6":                   "http://[2001:db8::1]/onvif/device_service",
		"another scheme":         "ftp://192.0.2.129/x",
		"not a URL":              "%zz",
	} {
		e, _ := newEngine(questionCfg(askedLedger()))
		e.Handle(toBox(qDev, qDevIP, 55589, []byte(strings.Replace(body, "http://192.0.2.129:80/onvif/device_service", xaddrs, 1))))
		if got := drainSet(e); len(got) != 0 {
			t.Errorf("%s: %v", name, got)
		}
	}
	// a multi-homed device lists several addresses: one of them being the sender's is enough
	e, _ := newEngine(questionCfg(askedLedger()))
	e.Handle(toBox(qDev, qDevIP, 55589, []byte(strings.Replace(body, "http://192.0.2.129:80/onvif/device_service", "http://10.9.9.9/x http://192.0.2.129/y", 1))))
	if len(drainSet(e)) != 3 { // its address, kind and model
		t.Error("a device that lists its own address among others was refused")
	}
}

func TestWSDOffLinkSourceAddsNothing(t *testing.T) {
	t.Parallel()
	e, _ := newEngine(questionCfg(askedLedger()))
	off := netip.MustParseAddr("203.0.113.9") // a host beyond a router: its frames carry the router's MAC
	body := string(golden(t, "wsd-probematch-onvif-library.xml"))
	e.Handle(toBox(qDev, off, 55589, []byte(strings.Replace(body, "192.0.2.129", "203.0.113.9", 1))))
	if got := drainSet(e); len(got) != 0 {
		t.Errorf("an answer from beyond the link was read: %v", got)
	}
}

// An answer to the query socket counts only when its RelatesTo is a MessageID the box sent (this round or the last).
func TestWSDRelatesToMustMatch(t *testing.T) {
	t.Parallel()
	body := string(golden(t, "wsd-probematch-onvif-library.xml"))
	for name, c := range map[string]struct {
		asked askedIDs
		xml   string
		want  int
	}{
		"the current round":    {askedLedger(), body, 3},
		"the previous round":   {askedLedger(), strings.Replace(body, qMessageID, "urn:uuid:5e1d0c7a-3f2b-4a96-8c1d-00000badf00d", 1), 3},
		"another ID":           {askedLedger(), strings.Replace(body, qMessageID, "urn:uuid:5e1d0c7a-3f2b-4a96-8c1d-00000000beef", 1), 0},
		"no RelatesTo":         {askedLedger(), strings.Replace(body, "RelatesTo>", "Other>", 2), 0},
		"a nonreply relation":  {askedLedger(), strings.Replace(body, "<a:RelatesTo>", `<a:RelatesTo RelationshipType="http://example.net/other">`, 1), 0},
		"the reply relation":   {askedLedger(), strings.Replace(body, "<a:RelatesTo>", `<a:RelatesTo RelationshipType="http://www.w3.org/2005/08/addressing/reply">`, 1), 3},
		"nothing was asked":    {nil, body, 0},
		"the wrong namespace":  {askedLedger(), strings.Replace(body, "http://schemas.xmlsoap.org/ws/2004/08/addressing", "http://example.net/addressing", 1), 0},
		"a Hello to the query": {askedLedger(), strings.Replace(strings.ReplaceAll(body, "ProbeMatches", "Hello"), "<d:ProbeMatch>", "", 1), 0},
	} {
		e, _ := newEngine(questionCfg(c.asked))
		e.Handle(toBox(qDev, qDevIP, 55589, []byte(c.xml)))
		if got := drainSet(e); len(got) != c.want {
			t.Errorf("%s: %d observations, want %d (%v)", name, len(got), c.want, got)
		}
	}
	// a ProbeMatches multicast to the group answers somebody else's Probe: nothing ties it to a question of the box
	e, _ := newEngine(questionCfg(askedLedger()))
	e.Handle(Packet{At: pktgen.T0, Data: pktgen.UDPFrame(qGroupM, qDev, qDevIP, qGroup, 3702, 3702, []byte(body))})
	if got := drainSet(e); len(got) != 1 { // only the self_ip every multicast to 3702 gives
		t.Errorf("%v", got)
	}
}

func TestWSDRejectsDoctypeEntitiesCDATAComments(t *testing.T) {
	t.Parallel()
	good := string(golden(t, "wsd-probematch-onvif-library.xml"))
	if _, err := parseWSD([]byte(good)); err != nil {
		t.Fatal(err)
	}
	for name, doc := range map[string]string{
		"DOCTYPE":                  `<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "b">]>` + good[strings.Index(good, "<s:Envelope"):],
		"an entity":                strings.Replace(good, "<d:MetadataVersion>1", "<d:MetadataVersion>&a;", 1),
		"CDATA":                    strings.Replace(good, "<d:MetadataVersion>1", "<d:MetadataVersion><![CDATA[1]]>", 1),
		"a comment":                strings.Replace(good, "<s:Header>", "<s:Header><!-- x -->", 1),
		"a second declaration":     strings.Replace(good, "<s:Header>", "<s:Header><?xml version=\"1.0\"?>", 1),
		"a processing instruction": strings.Replace(good, "<s:Header>", "<s:Header><?php x?>", 1),
		"a second root":            good + "<x/>",
		"text before the root":     "x" + good,
		"mismatched tags":          strings.Replace(good, "</d:ProbeMatch>", "</d:Probe>", 1),
		"truncated":                good[:len(good)/2],
		"not XML":                  "HTTP",
		"empty":                    "",
	} {
		if _, err := parseWSD([]byte(doc)); !errors.Is(err, errMalformed) {
			t.Errorf("%s: %v, want malformed", name, err)
		}
	}
}

func TestWSDLimits(t *testing.T) {
	t.Parallel()
	good := string(golden(t, "wsd-probematch-onvif-library.xml"))
	match := good[strings.Index(good, "<d:ProbeMatch>"):strings.Index(good, "</d:ProbeMatches>")]
	with := func(inner string) string {
		return strings.Replace(good, match, inner, 1)
	}
	deep := strings.Repeat("<x>", maxWSDDepth) + strings.Repeat("</x>", maxWSDDepth)
	for name, doc := range map[string]string{
		"too many matches": with(strings.Repeat(match, maxWSDMatches+1)),
		"too deep":         strings.Replace(good, "<s:Header>", "<s:Header>"+deep, 1),
		"too many tokens":  strings.Replace(good, "<s:Header>", "<s:Header>"+strings.Repeat("<x/>", maxWSDTokens), 1),
		"too long":         good + strings.Repeat(" ", maxWSD),
		"long text":        strings.Replace(good, "<d:Types>dn:NetworkVideoTransmitter", "<d:Types>"+strings.Repeat("a", maxWSDText+1), 1),
		"a long name":      strings.Replace(good, "<s:Header>", "<s:Header><"+strings.Repeat("n", maxWSDName+1)+"/>", 1),
	} {
		if _, err := parseWSD([]byte(doc)); !errors.Is(err, errMalformed) {
			t.Errorf("%s: %v, want malformed", name, err)
		}
	}
	// what a device may list is cut, not refused
	many := strings.Repeat("a:T ", 40)
	m, err := parseWSD([]byte(strings.Replace(good, "dn:NetworkVideoTransmitter", many, 1)))
	if err != nil || len(m.matches[0].types) != maxWSDTypes {
		t.Errorf("types: %v %v", len(m.matches[0].types), err)
	}
	m, err = parseWSD([]byte(strings.Replace(good, "<d:Scopes>", "<d:Scopes>"+strings.Repeat("onvif://x/y ", 100), 1)))
	if err != nil || len(m.matches[0].scopes) != maxWSDScopes {
		t.Errorf("scopes: %v %v", len(m.matches[0].scopes), err)
	}
	m, err = parseWSD([]byte(strings.Replace(good, "<d:XAddrs>", "<d:XAddrs>"+strings.Repeat("http://192.0.2.1/ ", 20), 1)))
	if err != nil || len(m.matches[0].xaddrs) != maxWSDXAddrs {
		t.Errorf("xaddrs: %v %v", len(m.matches[0].xaddrs), err)
	}
}

func TestWSDOtherEncodingIsIgnoredNotMalformed(t *testing.T) {
	t.Parallel()
	good := string(golden(t, "wsd-probematch-onvif-library.xml"))
	e, _ := newEngine(questionCfg(askedLedger()))
	for name, doc := range map[string]string{
		"latin-1":     strings.Replace(good, `<?xml version="1.0" ?>`, `<?xml version="1.0" encoding="ISO-8859-1"?>`, 1),
		"utf-16 decl": strings.Replace(good, `<?xml version="1.0" ?>`, `<?xml version="1.0" encoding="UTF-16"?>`, 1),
		"utf-16 BOM":  "\xff\xfe<\x00?\x00x\x00m\x00l\x00",
		"utf-16 BE":   "\xfe\xff\x00<\x00?\x00x\x00m\x00l",
	} {
		if _, err := parseWSD([]byte(doc)); !errors.Is(err, errIgnore) {
			t.Errorf("%s: %v, want ignore", name, err)
		}
		e.Handle(toBox(qDev, qDevIP, 55589, []byte(doc)))
	}
	if e.Counters()["malformed_udp"] != 0 {
		t.Errorf("counters %v", e.Counters())
	}
	if _, err := parseWSD([]byte("\xef\xbb\xbf" + strings.Replace(good, `<?xml version="1.0" ?>`, `<?xml version="1.0" encoding="UTF-8"?>`, 1))); err != nil {
		t.Errorf("UTF-8 with a BOM and a declaration: %v", err)
	}
}

func TestWSDOtherMessagesAreIgnored(t *testing.T) {
	t.Parallel()
	good := string(golden(t, "wsd-hello-onvif.xml"))
	for _, c := range [][2]string{{"Hello", "Bye"}, {"Hello", "Probe"}, {"Hello", "Resolve"}, {"Hello", "ResolveMatches"}} {
		doc := strings.ReplaceAll(good, c[0], c[1])
		if _, err := parseWSD([]byte(doc)); !errors.Is(err, errIgnore) {
			t.Errorf("%s: %v, want ignore", c[1], err)
		}
	}
	soap11 := strings.Replace(good, "http://www.w3.org/2003/05/soap-envelope", "http://schemas.xmlsoap.org/soap/envelope/", 1)
	if _, err := parseWSD([]byte(soap11)); !errors.Is(err, errIgnore) {
		t.Errorf("SOAP 1.1: %v", err)
	}
	if m, err := parseWSD([]byte(strings.Replace(good, "http://schemas.xmlsoap.org/ws/2005/04/discovery", nsWSD2009, 2))); err != nil || m.kind != wsdHello {
		t.Errorf("the OASIS 2009 namespace: %v %v", m.kind, err)
	}
}

// The shapes the query-port path tells apart, and what does not reach it.
func TestAskAnswerByShape(t *testing.T) {
	t.Parallel()
	e, _ := newEngine(questionCfg(askedLedger()))
	ssdp := []byte("HTTP/1.1 200 OK\r\n\r\n")
	dns := golden(t, "mdns-avahi-legacy-answer.bin")
	query := append([]byte{0x76, 0x64, 0x00, 0x00}, make([]byte, 8)...)
	for _, c := range []struct {
		name  string
		to    netip.Addr
		dport uint16
		src   netip.Addr
		b     []byte
		want  answerShape
	}{
		{"SSDP", qBoxIP, qPort, qDevIP, ssdp, answerSSDP},
		{"XML", qBoxIP, qPort, qDevIP, []byte("<?xml?><a/>"), answerWSD},
		{"XML after a BOM and a space", qBoxIP, qPort, qDevIP, []byte("\xef\xbb\xbf \r\n<a/>"), answerWSD},
		{"a DNS answer", qBoxIP, qPort, qDevIP, dns, answerMDNS},
		{"a DNS query", qBoxIP, qPort, qDevIP, query, answerNone},
		{"an unknown shape", qBoxIP, qPort, qDevIP, []byte("hello"), answerNone},
		{"another port", qBoxIP, qPort + 1, qDevIP, ssdp, answerNone},
		{"another host", qDevIP, qPort, qCamIP, ssdp, answerNone},
		{"a source off the link", qBoxIP, qPort, netip.MustParseAddr("203.0.113.9"), dns, answerNone},
		{"an empty datagram", qBoxIP, qPort, qDevIP, nil, answerNone},
		{"a SADP answer from 37020", qBoxIP, qPort, qDevIP, sadpAnswer(t), answerSADP},
		{"a ProbeMatches from 37020", qBoxIP, qPort, qDevIP, golden(t, "wsd-probematch-wsdd.xml"), answerWSD},
	} {
		sport := uint16(55589)
		if strings.Contains(c.name, "37020") {
			sport = sadpPort
		}
		got := e.askAnswer(ipv4{src: c.src, dst: c.to}, udpDatagram{sport: sport, dport: c.dport, payload: c.b})
		if got != c.want {
			t.Errorf("%s: shape %d, want %d", c.name, got, c.want)
		}
	}
	e.askPort.Store(0)
	if e.askAnswer(ipv4{src: qDevIP, dst: qBoxIP}, udpDatagram{dport: 0, payload: ssdp}) != answerNone {
		t.Error("an answer with no query socket")
	}
}

// A fragment of an answer is not read, and is not malformed either (INV-4).
func TestFragmentedAnswerIsIgnoredNotMalformed(t *testing.T) {
	t.Parallel()
	e, _ := newEngine(questionCfg(askedLedger()))
	for _, b := range [][]byte{golden(t, "wsd-probematch-onvif-library.xml")[:600], golden(t, "mdns-avahi-legacy-answer.bin")[:300], []byte("HTTP/1.1 200 OK\r\nSERVER: HP-iLO-4/2.77 UPnP/1.0 HP-iLO/2.0\r\n\r\n")} {
		p := toBox(qDev, qDevIP, 55589, b)
		p.Data[14+6] = 0x20 // more fragments, offset 0: the first fragment
		e.Handle(p)
	}
	if got := drainSet(e); len(got) != 0 {
		t.Errorf("a fragment was read: %v", got)
	}
	if c := e.Counters(); c["malformed_udp"] != 0 || c["malformed_mdns"] != 0 || c["malformed_ssdp"] != 0 {
		t.Errorf("a fragment was counted: %v", c)
	}
}

func TestMDNSLegacyUnicastAnswerFromARealStack(t *testing.T) {
	t.Parallel()
	e, _ := newEngine(questionCfg(askedLedger()))
	body := golden(t, "mdns-avahi-legacy-answer.bin") // an Avahi 0.8 answer to the eight-question datagram, from 5353 to the asking port
	e.Handle(toBox(qDev, qDevIP, 5353, body))
	e.Handle(toBox(qDev, qDevIP, 5353, body))
	m := qDev.String()
	wantSet(t, drainSet(e),
		m+" self_ip=192.0.2.129 @ 0.9",
		m+" hostname=example @192.0.2.129 0.6",
		m+" kind=printer @192.0.2.129 0.5",
		m+" model=AceModel1,2 @192.0.2.129 0.5",       // the _device-info record
		m+" model=Ace LaserJet 4000 @192.0.2.129 0.4", // the _ipp record: ty
		// the allow-listed TXT keys as says items: the answer's SRV records name one host, the sender's
		m+" says.mdns=model=AceModel1,2 @ 0.0", m+" says.mdns=ty=Ace LaserJet 4000 @ 0.0", m+" says.mdns=usb_MFG=Ace @ 0.0",
		m+" says.mdns=usb_MDL=LaserJet 4000 @ 0.0", m+" says.mdns=product=(Ace LaserJet 4000) @ 0.0",
	)
}

func TestMDNSIDMustMatch(t *testing.T) {
	t.Parallel()
	body := golden(t, "mdns-avahi-legacy-answer.bin")
	other := append([]byte{0x12, 0x34}, body[2:]...)
	for name, c := range map[string]struct {
		asked askedIDs
		b     []byte
	}{"another ID": {askedLedger(), other}, "nothing was asked": {nil, body}, "ID zero": {askedLedger(), append([]byte{0, 0}, body[2:]...)}} {
		e, _ := newEngine(questionCfg(c.asked))
		e.Handle(toBox(qDev, qDevIP, 5353, c.b))
		if got := drainSet(e); len(got) != 0 {
			t.Errorf("%s: %v", name, got)
		}
	}
	// the multicast path, from 5353 to 224.0.0.251, has no ID to check and reads as it always did
	e, _ := newEngine(questionCfg(askedLedger()))
	e.Handle(Packet{At: pktgen.T0, Data: pktgen.UDPFrame(pktgen.Mcast4, qDev, qDevIP, netip.MustParseAddr("224.0.0.251"), 5353, 5353, other)})
	if got := drainSet(e); len(got) == 0 {
		t.Error("a multicast answer is no longer read")
	}
}

func TestMDNSPrinterKeys(t *testing.T) {
	t.Parallel()
	ipp := "ace printer._ipp._tcp.local"
	for name, c := range map[string]struct {
		rname string
		txt   map[string]string
		want  string
		conf  float64
	}{
		"ty":                  {ipp, map[string]string{"ty": "Ace LaserJet 4000"}, "Ace LaserJet 4000", 0.4},
		"usb pair":            {ipp, map[string]string{"usb_mfg": "Brother", "usb_mdl": "HL-L2350DW series"}, "Brother HL-L2350DW series", 0.4},
		"usb model has maker": {ipp, map[string]string{"usb_mfg": "Canon", "usb_mdl": "Canon LBP712C"}, "Canon LBP712C", 0.4},
		"usb model alone":     {ipp, map[string]string{"usb_mdl": "MF741C/743C"}, "MF741C/743C", 0.4},
		"product":             {ipp, map[string]string{"product": "(Ace LaserJet 4000)"}, "Ace LaserJet 4000", 0.4},
		"ty first":            {ipp, map[string]string{"ty": "A 1", "usb_mdl": "B 2", "product": "(C 3)"}, "A 1", 0.4},
		"model beats ty":      {ipp, map[string]string{"model": "M1", "ty": "A 1"}, "M1", 0.5},
		"md":                  {"x._googlecast._tcp.local", map[string]string{"md": "Chromecast"}, "Chromecast", 0.5},
		"ty of a web server":  {"x._http._tcp.local", map[string]string{"ty": "Ace LaserJet 4000"}, "", 0},
		"placeholder ty":      {ipp, map[string]string{"ty": "Unknown", "product": "(Ace LaserJet 4000)"}, "Ace LaserJet 4000", 0.4},
		"short":               {ipp, map[string]string{"ty": "A1"}, "", 0},
		"a control character": {ipp, map[string]string{"ty": "Ace\x01 4000"}, "", 0},
		"nothing":             {ipp, map[string]string{}, "", 0},
	} {
		got, conf, ok := mdnsModel(c.rname, c.txt)
		if got != c.want || conf != c.conf || ok != (c.want != "") {
			t.Errorf("%s: %q %v %v, want %q %v", name, got, conf, ok, c.want, c.conf)
		}
	}
}

func TestMDNSIconNamesAreNoModel(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		rname string
		txt   map[string]string
		want  string
	}{
		"xserve":                    {"nas._device-info._tcp.local", map[string]string{"model": "Xserve"}, ""},
		"rackmac":                   {"nas._device-info._tcp.local", map[string]string{"model": "RackMac"}, ""},
		"timecapsule":               {"nas._device-info._tcp.local", map[string]string{"model": "TimeCapsule"}, ""},
		"an icon name elsewhere":    {"nas._smb._tcp.local", map[string]string{"model": "Xserve"}, ""},
		"icon then md":              {"nas._smb._tcp.local", map[string]string{"model": "Xserve", "md": "Box 1"}, "Box 1"},
		"device-info without digit": {"nas._device-info._tcp.local", map[string]string{"model": "Macmini"}, ""},
		"device-info with a digit":  {"nas._device-info._tcp.local", map[string]string{"model": "MacBookPro18,2"}, "MacBookPro18,2"},
		"another record, no digit":  {"x._airplay._tcp.local", map[string]string{"model": "AppleTV"}, "AppleTV"},
	} {
		if got, _, _ := mdnsModel(c.rname, c.txt); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

// Every kind a parser emits is a device type the inventory accepts.
func TestEveryEmittedKindIsADeviceType(t *testing.T) {
	t.Parallel()
	for kind := range kindCap {
		if !devicetypes.Valid(kind) {
			t.Errorf("kind %q is not a device type", kind)
		}
		if c, ok := MaxConfidence(observe.Kind, kind); !ok || c > 0.6 {
			t.Errorf("kind %q: cap %v %v", kind, c, ok)
		}
	}
	for _, c := range []float64{ConfWSDKind, ConfWSDModel, ConfMDNSPrinterModel, ConfVendorKind, ConfVendorModel, ConfVendorOS} {
		if c > 0.5 {
			t.Errorf("a discovery answer is trusted at %v: nothing above 0.5", c)
		}
	}
}

// The kernel filter with the query port (a datagram to it passes whatever it carries and wherever it comes from, unless it is a
// fragment), run in a BPF machine.
// runFilter runs a kernel filter program on a frame in a BPF machine: whether the kernel would keep the frame.
func runFilter(t *testing.T, prog []bpfInsn, frame []byte) bool {
	t.Helper()
	var p []bpf.Instruction
	for i, in := range prog {
		d := bpf.RawInstruction{Op: in.Op, Jt: in.Jt, Jf: in.Jf, K: in.K}.Disassemble()
		if _, raw := d.(bpf.RawInstruction); raw {
			t.Fatalf("instruction %d (%+v) is not one the machine knows", i, in)
		}
		p = append(p, d)
	}
	vm, err := bpf.NewVM(p)
	if err != nil {
		t.Fatal(err)
	}
	n, err := vm.Run(frame)
	if err != nil {
		t.Fatal(err)
	}
	return n > 0
}

func TestLanFilterAskPort(t *testing.T) {
	t.Parallel()
	run := func(prog []bpfInsn, frame []byte) bool { return runFilter(t, prog, frame) }
	udp := func(sport, dport uint16, payload []byte) []byte {
		return pktgen.UDPFrame(qBox, qDev, qDevIP, qBoxIP, sport, dport, payload)
	}
	fragment := func(b []byte, flagsAndOffset uint16) []byte {
		b = append([]byte(nil), b...)
		binary.BigEndian.PutUint16(b[14+6:], flagsAndOffset)
		return b
	}
	withOptions := func(b []byte) []byte { // IHL 6: a router alert option, so the ports are not at a fixed offset
		ip := b[14:]
		return append(append(append(append([]byte(nil), b[:14]...), 0x46), ip[1:20]...), append([]byte{0x94, 0x04, 0, 0}, ip[20:]...)...)
	}
	xml := golden(t, "wsd-probematch-onvif-library.xml")
	dns := golden(t, "mdns-avahi-legacy-answer.bin")
	ssdp := []byte("HTTP/1.1 200 OK\r\n\r\n")
	prog := lanFilterFor(qPort)
	for _, c := range []struct {
		name  string
		frame []byte
		want  bool
	}{
		{"SSDP answer from an ephemeral port", udp(49152, qPort, ssdp), true},
		{"WS-Discovery answer from 3702", udp(3702, qPort, xml), true},
		{"WS-Discovery answer from an ephemeral port", udp(55589, qPort, xml), true},
		{"mDNS answer from 5353", udp(5353, qPort, dns), true},
		{"with IP options", withOptions(udp(5353, qPort, dns)), true},
		{"to another port", udp(5353, qPort+1, dns), false},
		{"to port zero", udp(5353, 0, dns), false},
		{"the first fragment", fragment(udp(5353, qPort, dns), 0x2000), false},
		{"a later fragment", fragment(udp(5353, qPort, dns), 0x0010), false},
		{"do not fragment", fragment(udp(5353, qPort, dns), 0x4000), true},
		{"TCP to the port", pktgen.TCPFrame(qBox, qDev, qDevIP, qBoxIP, 5353, qPort, []byte("x")), false},
		{"a tagged answer", pktgen.EthVLAN(qBox, qDev, 10, 0x0800, pktgen.IPv4(qDevIP, qBoxIP, 17, pktgen.UDP(5353, qPort, dns))), false},
		{"mDNS to the group", pktgen.UDPFrame(pktgen.Mcast4, qDev, qDevIP, netip.MustParseAddr("224.0.0.251"), 5353, 5353, dns), true},
		{"a Hello to the discovery group", pktgen.UDPFrame(qGroupM, qDev, qDevIP, qGroup, 3702, 3702, xml), true},
		{"a web request to the box", pktgen.TCPFrame(qBox, qDev, qDevIP, qBoxIP, 50000, 443, []byte("x")), false},
		{"a runt", []byte{0x02, 0, 0, 0, 0, 1}, false},
	} {
		if got := run(prog, c.frame); got != c.want {
			t.Errorf("%s: kept %v, want %v", c.name, got, c.want)
		}
	}
	// with no query socket no unicast datagram passes, port 0 included
	none := lanFilterFor(0)
	for _, f := range [][]byte{udp(49152, qPort, ssdp), udp(5353, 0, dns), udp(5353, 53, dns)} {
		if run(none, f) {
			t.Error("a unicast datagram passed with no query socket")
		}
	}
	if !run(none, pktgen.UDPFrame(qGroupM, qDev, qDevIP, qGroup, 3702, 3702, xml)) {
		t.Error("discovery multicast does not pass with no query socket")
	}
	// only the port clause differs with the port: the jump offsets of the other clauses assume it
	if len(prog) != len(none) || !slices.Equal(prog[:20], none[:20]) || !slices.Equal(prog[21:], none[21:]) {
		t.Errorf("the programs for port %d and for no port differ outside the port clause", qPort)
	}
}

func FuzzParseWSD(f *testing.F) {
	for _, n := range []string{"wsd-probematch-onvif-library.xml", "wsd-probematch-wsdd.xml", "wsd-probematch-empty.xml", "wsd-hello-onvif.xml"} {
		b, err := os.ReadFile("testdata/" + n) //nolint:gosec // G304: a fixed name under testdata
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Add([]byte(`<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "b">]><x>&a;</x>`))
	f.Add([]byte("\xef\xbb\xbf<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\"/>"))
	f.Add([]byte("<<<<<<<<"))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := parseWSD(b)
		if err != nil {
			return
		}
		if m.kind != wsdHello && m.kind != wsdProbeMatch || len(m.matches) > maxWSDMatches || len(m.relatesTo) > maxWSDRelates {
			t.Fatalf("out of bounds: %+v", m)
		}
		for _, x := range m.matches {
			if len(x.types) > maxWSDTypes || len(x.scopes) > maxWSDScopes || len(x.xaddrs) > maxWSDXAddrs {
				t.Fatalf("too many entries: %+v", x)
			}
			for _, s := range x.types {
				if len(s) > maxWSDTypeLen {
					t.Fatalf("type of %d bytes", len(s))
				}
			}
			for _, s := range x.scopes {
				if len(s) > maxWSDScopeLen {
					t.Fatalf("scope of %d bytes", len(s))
				}
			}
			kind, model := wsdFacts(x)
			if kind != "" && !devicetypes.Valid(kind) || model != "" && (!printable(model) || len(model) > 100) {
				t.Fatalf("facts %q %q", kind, model)
			}
			for _, a := range x.xaddrs {
				_, _ = xaddrHost(a)
			}
		}
	})
}

// A camera's mDNS instance name may carry its serial number ("HIKVISION DS-2CD2423G0-IW - <serial>", seen on a real camera), and
// a printer's often does too: no instance name becomes a model or any other value, in an announcement or in an answer to the box's
// question. The printer's model comes from its TXT keys only.
func TestMDNSInstanceNameIsNeverStored(t *testing.T) {
	t.Parallel()
	const serial = "DS7Q2X41XYZ0123456789"
	cam := "HIKVISION DS-2CD2423G0-IW - " + serial + "._http._tcp.local"
	prn := "Brother DCP-T720DW - " + serial + "._ipp._tcp.local"
	records := []pktgen.DNSRecord{
		pktgen.RR("_http._tcp.local", dnsTypePTR, pktgen.NameRData(cam)),
		pktgen.RR(cam, dnsTypeTXT, pktgen.TXT("path=/")),
		pktgen.RR("_ipp._tcp.local", dnsTypePTR, pktgen.NameRData(prn)),
		pktgen.RR(prn, dnsTypeTXT, pktgen.TXT("ty=Brother DCP-T720DW", "rp=ipp/print")),
	}
	for _, answer := range []bool{false, true} {
		e, _ := newEngine(questionCfg(askedLedger()))
		msg := pktgen.DNSMessage(qDNSID, true, nil, records)
		if answer {
			e.Handle(toBox(qDev, qDevIP, 5353, msg))
		} else {
			e.Handle(Packet{At: pktgen.T0, Data: pktgen.UDPFrame(pktgen.Mcast4, qDev, qDevIP, netip.MustParseAddr("224.0.0.251"), 5353, 5353, msg)})
		}
		obs, _ := e.Drain(pktgen.T0.Add(time.Minute), true)
		models := 0
		for _, o := range obs {
			if strings.Contains(o.Value, serial) || strings.Contains(o.Value, "HIKVISION") {
				t.Errorf("answer %v: an instance name was stored: %s=%q", answer, o.Field, o.Value)
			}
			if o.Field == observe.Model {
				models++
				if o.Value != "Brother DCP-T720DW" {
					t.Errorf("answer %v: model %q", answer, o.Value)
				}
			}
		}
		if models != 1 {
			t.Errorf("answer %v: %d models, want the printer's from its TXT keys (%v)", answer, models, obsSet(obs))
		}
	}
}

// A datagram to the query socket is read by askAnswer or by nothing: a routed answer (a second subnet on the same wire: the
// router's MAC, an off-link source) from 5353 or 1900, with the box's ID or another, does not reach the port handlers, which would
// skip the on-link and ID rules and give the router's MAC a printer's facts. Nor does an on-link answer with another ID.
func TestQueryPortDatagramsAreReadOnlyAsAnswers(t *testing.T) {
	t.Parallel()
	router := pktgen.MAC{0x00, 0x00, 0x5e, 0x00, 0x53, 0x99}
	off := netip.MustParseAddr("198.51.100.20")
	mdns := golden(t, "mdns-avahi-legacy-answer.bin")
	otherID := append([]byte{0x12, 0x34}, mdns[2:]...)
	ssdp := []byte("HTTP/1.1 200 OK\r\nST: upnp:rootdevice\r\nUSN: uuid:x::upnp:rootdevice\r\nLOCATION: http://198.51.100.20/\r\nSERVER: HP-iLO-4/2.77 UPnP/1.0 HP-iLO/2.0\r\n\r\n")
	for _, c := range []struct {
		name  string
		src   pktgen.MAC
		sip   netip.Addr
		sport uint16
		body  []byte
	}{
		{"routed mDNS answer, the box's ID", router, off, 5353, mdns},
		{"routed mDNS answer, another ID", router, off, 5353, otherID},
		{"on-link mDNS answer, another ID", qDev, qDevIP, 5353, otherID},
		{"routed SSDP answer from 1900", router, off, 1900, ssdp},
		{"routed SSDP answer from an ephemeral port", router, off, 49152, ssdp},
		{"routed ProbeMatches from 3702", router, off, 3702, golden(t, "wsd-probematch-onvif-library.xml")},
	} {
		e, _ := newEngine(questionCfg(askedLedger()))
		e.Handle(toBox(c.src, c.sip, c.sport, c.body))
		e.Handle(toBox(c.src, c.sip, c.sport, c.body))
		if got := drainSet(e); len(got) != 0 {
			t.Errorf("%s: read %v", c.name, got)
		}
		if n := len(e.Counters()); n != 0 {
			t.Errorf("%s: counters %v", c.name, e.Counters())
		}
	}
	// without a query socket the same port is an ordinary one: an mDNS datagram from 5353 is read as any other
	cfg := questionCfg(askedLedger())
	var none atomic.Uint32
	cfg.AskPort = &none
	e, _ := newEngine(cfg)
	e.Handle(toBox(qDev, qDevIP, 5353, mdns))
	if len(drainSet(e)) == 0 {
		t.Error("with no query socket an mDNS datagram from 5353 was not read")
	}
}

// One message per datagram: a second Hello, or a ProbeMatches after a Hello, is malformed (it would merge into the first's match
// and pass the bound on matches).
func TestWSDOneMessagePerDatagram(t *testing.T) {
	t.Parallel()
	const env = `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery">`
	for name, b := range map[string]string{
		"50 Hellos":  env + `<s:Body>` + strings.Repeat(`<d:Hello/>`, 50) + `</s:Body></s:Envelope>`,
		"two Hellos": env + `<s:Body><d:Hello><d:Types>dn:NetworkVideoTransmitter</d:Types></d:Hello><d:Hello><d:XAddrs>http://192.0.2.77/</d:XAddrs></d:Hello></s:Body></s:Envelope>`,
		"a Hello and a ProbeMatches": env + `<s:Header><a:RelatesTo>` + qMessageID + `</a:RelatesTo></s:Header><s:Body><d:Hello><d:Types>dn:NetworkVideoTransmitter</d:Types></d:Hello>` +
			`<d:ProbeMatches><d:ProbeMatch><d:XAddrs>http://192.0.2.77/</d:XAddrs></d:ProbeMatch></d:ProbeMatches></s:Body></s:Envelope>`,
	} {
		if m, err := parseWSD([]byte(b)); err == nil || errors.Is(err, errIgnore) {
			t.Errorf("%s: %d matches, %v; want malformed", name, len(m.matches), err)
		}
	}
}

// A match whose transport addresses are all past the bounds (longer than 256 bytes, or beyond the eighth) still states addresses:
// it must name the sender among those kept, or it says nothing about the sender.
func TestWSDXAddrsPastTheBoundsAreStillStated(t *testing.T) {
	t.Parallel()
	body := string(golden(t, "wsd-probematch-onvif-library.xml"))
	for name, xaddrs := range map[string]string{
		"too long":           "http://192.0.2.77/" + strings.Repeat("a", 300),
		"too long, sender's": "http://192.0.2.129/" + strings.Repeat("a", 300),
		"the sender's ninth": strings.Repeat("http://192.0.2.77/ ", 8) + "http://192.0.2.129/",
	} {
		e, _ := newEngine(questionCfg(askedLedger()))
		e.Handle(toBox(qDev, qDevIP, 55589, []byte(strings.Replace(body, "http://192.0.2.129:80/onvif/device_service", xaddrs, 1))))
		if got := drainSet(e); len(got) != 0 {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// The first fragment of a Hello holds a cut document: it is not read and not counted malformed (INV-4).
func TestWSDHelloFirstFragmentIsNotRead(t *testing.T) {
	t.Parallel()
	e, _ := newEngine(questionCfg(askedLedger()))
	p := pktgen.UDPFrame(qGroupM, qDev, qDevIP, qGroup, 3702, 3702, golden(t, "wsd-hello-onvif.xml")[:200])
	p[14+6] |= 0x20 // more fragments
	e.Handle(Packet{At: pktgen.T0, Data: p})
	if c := e.Counters(); c["malformed_udp"] != 0 {
		t.Errorf("counters %v", c)
	}
	for k := range drainSet(e) {
		if !strings.Contains(k, "self_ip") { // the source of an announcement to the link is still its own address
			t.Errorf("read from a cut Hello: %s", k)
		}
	}
}
