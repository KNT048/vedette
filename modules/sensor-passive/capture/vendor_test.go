package capture

// The vendor discovery protocols: the Hikvision SADP inquiry and its answer (sadp.go), the UniFi announcement (ubnt.go). The
// goldens are a real camera's and a real access point's datagrams typed again with documentation addresses, a made-up serial
// number and made-up identifiers.

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/linkclass"
	"github.com/knt048/vedette/modules/sensor-passive/internal/pktgen"
)

var (
	qAP   = pktgen.MAC{0x00, 0x00, 0x5e, 0x00, 0x53, 0x23} // the access point of the UniFi golden
	qAPIP = netip.MustParseAddr("192.0.2.142")
)

// The SADP inquiry is the datagram a real camera answered, byte for byte, but for the last eight hex digits of its Uuid: drawn
// per send, uppercase as the maker's tool writes them (the camera repeats the Uuid as sent, and answered the same one twice).
func TestQuestionBytes_SADP(t *testing.T) {
	t.Parallel()
	// the inquiry the camera answered (its Uuid a random one of the capture tool)
	const captured = `<?xml version="1.0" encoding="utf-8"?><Probe><Uuid>2B9E0AE4-D83D-4281-BC6E-275981C38EA6</Uuid><Types>inquiry</Types></Probe>`
	const free = "2B9E0AE4-D83D-4281-BC6E-275981C38EA6" // the one field the capture shows is free
	seen := map[string]bool{}
	for _, id := range []ProbeID{{}, {0xff, 0xff, 0xff, 0xff}, {0x5a, 0x17, 0xc0, 0xde}, newProbeID(), newProbeID()} {
		got := stamp(sadpMessage, id)
		uuid := sadpUUID(id)
		if want := strings.Replace(captured, free, uuid, 1); string(got) != want {
			t.Errorf("inquiry with id %x:\n got %s\nwant %s", id, got, want)
		}
		if len(got) != len(captured) || len(uuid) != len(free) || !strings.HasPrefix(uuid, "5E1D0C7A-3F2B-4A96-8C1D-0003") ||
			strings.ToUpper(uuid) != uuid {
			t.Errorf("Uuid %q: not the fixed template with an uppercase end", uuid)
		}
		if strings.Contains(string(got), sadpIDSlot) || strings.Contains(string(got), probeIDSlot) {
			t.Errorf("a slot is left in %s", got)
		}
		seen[uuid] = true
		wellFormed(t, got)
	}
	if len(seen) != 5 {
		t.Errorf("%d distinct Uuids of 5", len(seen))
	}
	if strings.Count(sadpMessage, sadpIDSlot) != 1 || strings.Contains(sadpMessage, probeIDSlot) {
		t.Error("the inquiry's slot is not there exactly once")
	}
	// the Probes keep their lowercase MessageIDs: the SADP slot is not in them
	for _, p := range []string{probeMessage, probeDeviceMessage, probeONVIFMessage} {
		if strings.Contains(p, sadpIDSlot) {
			t.Errorf("a Probe holds the SADP slot")
		}
	}
	// a Uuid of the inquiry is never a Probe's MessageID
	if probeMessageID(probeMessage, ProbeID{1}) == "urn:uuid:"+strings.ToLower(sadpUUID(ProbeID{1})) {
		t.Error("an inquiry and a Probe share an ID")
	}
}

// sadpAnswer is the golden answer with its Uuid, MAC, address or any other text replaced.
func sadpAnswer(t testing.TB, replace ...string) []byte {
	t.Helper()
	b := string(golden(t, "sadp-probematch-camera-first-fragment.bin"))
	for i := 0; i+1 < len(replace); i += 2 {
		if !strings.Contains(b, replace[i]) {
			t.Fatalf("%q is not in the golden", replace[i])
		}
		b = strings.Replace(b, replace[i], replace[i+1], 1)
	}
	return []byte(b)
}

// sadpWhole is the golden answer completed as an unfragmented datagram (the rest of the camera's answer is in its second fragment,
// which the sensor never reads).
func sadpWhole(t testing.TB) []byte {
	t.Helper()
	return append(sadpAnswer(t), []byte("true</SDKOverTLSServerStatus>\r\n</ProbeMatch>\r\n")...)
}

// sadpFrame is a SADP answer from src to the box's query socket, from sport. cut: the first fragment of a longer datagram, as the
// camera's answer arrives (more fragments, offset 0, the UDP length the whole datagram's).
func sadpFrame(src pktgen.MAC, sip netip.Addr, sport uint16, payload []byte, cut bool) Packet {
	p := toBox(src, sip, sport, payload)
	if cut {
		binary.BigEndian.PutUint16(p.Data[14+6:], 0x2000)
		binary.BigEndian.PutUint16(p.Data[14+20+4:], uint16(8+len(payload)+93)) //nolint:gosec // G115: test payloads are small
	}
	return p
}

// The camera's answer to the inquiry: the first fragment is read up to the cut, its kind, model and firmware with its own address;
// the serial number, the salt, the Uuid and every other element are not in any value. The whole datagram reads the same.
func TestAnswerParse_SADP(t *testing.T) {
	t.Parallel()
	m := qDev.String()
	want := []string{m + " self_ip=192.0.2.129 @ 0.9", m + " kind=camera @192.0.2.129 0.5", m + " model=DS-2CD2423G0-IW @192.0.2.129 0.5",
		m + " os=Hikvision firmware V5.5.83 build 190221 @192.0.2.129 0.5"}
	for name, p := range map[string]Packet{
		"first fragment": sadpFrame(qDev, qDevIP, sadpPort, sadpAnswer(t), true),
		"unfragmented":   sadpFrame(qDev, qDevIP, sadpPort, sadpWhole(t), false),
		"first fragment cut in the closing tag": sadpFrame(qDev, qDevIP, sadpPort, func() []byte {
			w := sadpWhole(t)
			return w[:len(w)-len("atch>\r\n")]
		}(), true),
		"lowercase Uuid digits": sadpFrame(qDev, qDevIP, sadpPort, sadpAnswer(t, qSADPUUID, strings.ToLower(qSADPUUID)), true),
	} {
		t.Run(name, func(t *testing.T) {
			asked := askedLedger()
			if name == "lowercase Uuid digits" { // the real ledger compares without letter case
				var l sentLedger
				l.sadp(qSADPUUID)
				asked = &l
			}
			e, _ := newEngine(questionCfg(asked))
			e.Handle(p)
			e.Handle(p) // the copy a device sends at once is one observation
			obs, _ := e.Drain(pktgen.T0.Add(time.Minute), true)
			for _, o := range obs {
				for _, secret := range []string{"AAWRZ00000000", "00112233445566778899", "5A17C0DE", "5a17c0de", "8000", "141952"} {
					if strings.Contains(o.Value, secret) {
						t.Errorf("%s holds %q", o.Value, secret)
					}
				}
			}
			wantSet(t, withoutVendor(obsSet(obs)), want...)
			if c := e.Counters(); c["malformed_udp"] != 0 {
				t.Errorf("counters %v", c)
			}
		})
	}
	// what the parser keeps of the cut golden: the six elements, and nothing past the cut
	got, err := parseSADP(sadpAnswer(t), true)
	if err != nil || got != (sadpMatch{qSADPUUID, "inquiry", "DS-2CD2423G0-IW", "00-00-5e-00-53-21", "192.0.2.129", "V5.5.83build 190221"}) {
		t.Errorf("parseSADP = %+v, %v", got, err)
	}
}

func withoutVendor(s map[string]bool) map[string]bool {
	for k := range s {
		if strings.Contains(k, " vendor=") {
			delete(s, k)
		}
	}
	return s
}

// What a SADP answer states counts only from the device itself, in answer to the box's own inquiry: anything else adds nothing.
func TestAnswerForged_SADP(t *testing.T) {
	t.Parallel()
	whole := sadpWhole(t)
	cutAt := func(s string) []byte { b := sadpAnswer(t); return b[:bytes.Index(b, []byte(s))+len(s)] }
	for _, c := range []struct {
		name      string
		p         Packet
		malformed bool
	}{
		{"MAC of another device", sadpFrame(qDev, qDevIP, sadpPort, sadpAnswer(t, "00-00-5e-00-53-21", "00-00-5e-00-53-99"), true), false},
		{"MAC with an entity", sadpFrame(qDev, qDevIP, sadpPort, sadpAnswer(t, "00-00-5e-00-53-21", "00-00-5e-00-53-2&#49;"), true), false},
		{"no MAC", sadpFrame(qDev, qDevIP, sadpPort, sadpAnswer(t, "<MAC>00-00-5e-00-53-21</MAC>", ""), true), false},
		{"address of another device", sadpFrame(qDev, qDevIP, sadpPort, sadpAnswer(t, "<IPv4Address>192.0.2.129<", "<IPv4Address>192.0.2.130<"), true), false},
		{"no address", sadpFrame(qDev, qDevIP, sadpPort, sadpAnswer(t, "<IPv4Address>192.0.2.129</IPv4Address>", ""), true), false},
		{"off the link", sadpFrame(qCam, qCamIP, sadpPort, sadpAnswer(t, "00-00-5e-00-53-21", "00-00-5e-00-53-22", "192.0.2.129", qCamIP.String()), true), false},
		{"a Uuid never sent", sadpFrame(qDev, qDevIP, sadpPort, sadpAnswer(t, qSADPUUID, "5E1D0C7A-3F2B-4A96-8C1D-00030BADF00D"), true), false},
		{"no Uuid", sadpFrame(qDev, qDevIP, sadpPort, sadpAnswer(t, "<Uuid>"+qSADPUUID+"</Uuid>", ""), true), false},
		{"another type", sadpFrame(qDev, qDevIP, sadpPort, sadpAnswer(t, "<Types>inquiry</Types>", "<Types>update</Types>"), true), false},
		{"from another port", sadpFrame(qDev, qDevIP, 37021, sadpAnswer(t), true), false},
		{"to the group", Packet{At: pktgen.T0, Data: pktgen.UDPFrame(qGroupM, qDev, qDevIP, qGroup, sadpPort, sadpPort, whole)}, false},
		{"cut before the MAC", sadpFrame(qDev, qDevIP, sadpPort, cutAt("<HttpPort>80</HttpPort>"), true), false},
		{"cut inside the MAC", sadpFrame(qDev, qDevIP, sadpPort, cutAt("<MAC>00-00-5e-00-53-2"), true), false},
		{"cut inside the address end tag", sadpFrame(qDev, qDevIP, sadpPort, cutAt("<IPv4Address>192.0.2.129</IPv4Add"), true), false},
		{"truncated, no fragment", sadpFrame(qDev, qDevIP, sadpPort, sadpAnswer(t), false), true},
		{"truncated mid-element, no fragment", sadpFrame(qDev, qDevIP, sadpPort, cutAt("<SoftwareVersion>V5.5"), false), true},
		{"oversized", sadpFrame(qDev, qDevIP, sadpPort, append(sadpAnswer(t), bytes.Repeat([]byte("<Pad>x</Pad>\r\n"), 300)...), true), true},
		{"MAC twice", sadpFrame(qDev, qDevIP, sadpPort, sadpAnswer(t, "<HttpPort>", "<MAC>00-00-5e-00-53-21</MAC><HttpPort>"), true), true},
		{"model twice", sadpFrame(qDev, qDevIP, sadpPort, sadpAnswer(t, "<HttpPort>", "<DeviceDescription>DS-2CD0000</DeviceDescription><HttpPort>"), true), true},
		{"a nested element", sadpFrame(qDev, qDevIP, sadpPort, sadpAnswer(t, "<DHCP>true</DHCP>", "<DHCP><On>true</On></DHCP>"), true), true},
		{"an attribute", sadpFrame(qDev, qDevIP, sadpPort, sadpAnswer(t, "<DHCP>", `<DHCP a="1">`), true), true},
		{"a comment", sadpFrame(qDev, qDevIP, sadpPort, sadpAnswer(t, "<DHCP>", "<!-- x --><DHCP>"), true), true},
		{"text between elements", sadpFrame(qDev, qDevIP, sadpPort, sadpAnswer(t, "<DHCP>", "x<DHCP>"), true), true},
		{"a value past the bound", sadpFrame(qDev, qDevIP, sadpPort, sadpAnswer(t, "<DHCP>true", "<DHCP>"+strings.Repeat("t", maxSADPText+1)), true), true},
		{"data after the end", sadpFrame(qDev, qDevIP, sadpPort, append(slices.Clone(whole), "<x/>"...), false), true},
		{"a name past the bound", sadpFrame(qDev, qDevIP, sadpPort, sadpAnswer(t, "<DHCP>true</DHCP>", "<"+strings.Repeat("N", maxSADPName+1)+">x</"+strings.Repeat("N", maxSADPName+1)+">"), true), true},
		{"a declaration of another encoding", sadpFrame(qDev, qDevIP, sadpPort, sadpAnswer(t, `encoding="UTF-8"`, `encoding="GB2312"`), true), false},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, _ := newEngine(questionCfg(askedLedger()))
			e.Handle(c.p)
			if got := drainSet(e); len(got) != 0 {
				t.Errorf("read %v", got)
			}
			if got := e.Counters()["malformed_udp"] != 0; got != c.malformed {
				t.Errorf("malformed %v, want %v (%v)", got, c.malformed, e.Counters())
			}
		})
	}
	// the second fragment alone: no UDP header, so nothing is read, and it is not malformed
	rest := []byte("true</SDKOverTLSServerStatus>\r\n<SDKServerStatus>true</SDKServerStatus>\r\n</ProbeMatch>\r\n")
	p := Packet{At: pktgen.T0, Data: pktgen.Eth(qBox, qDev, 0x0800, pktgen.IPv4(qDevIP, qBoxIP, 17, rest))}
	binary.BigEndian.PutUint16(p.Data[14+6:], 1480/8) // the offset of the second fragment, no more fragments
	e, _ := newEngine(questionCfg(askedLedger()))
	e.Handle(p)
	if got := drainSet(e); len(got) != 0 || e.Counters()["malformed_udp"] != 0 {
		t.Errorf("a second fragment: read %v, counters %v", got, e.Counters())
	}
	// no ledger: no inquiry was sent, no answer is read
	cfg := questionCfg(nil)
	cfg.Asked = nil
	e, _ = newEngine(cfg)
	e.Handle(sadpFrame(qDev, qDevIP, sadpPort, sadpAnswer(t), true))
	if got := drainSet(e); len(got) != 0 {
		t.Errorf("read without a ledger: %v", got)
	}
}

// The edges of the extractor: the declarations it takes, a name of exactly the bound, an empty element, a cut in each place.
func TestSADPExtractorEdges(t *testing.T) {
	t.Parallel()
	n40 := strings.Repeat("N", maxSADPName)
	for _, c := range []struct {
		name string
		b    string
		cut  bool
		want sadpMatch
		err  bool
	}{
		{"no declaration", "<ProbeMatch><MAC>m</MAC></ProbeMatch>", false, sadpMatch{mac: "m"}, false},
		{"single quotes, standalone", "<?xml version='1.0' encoding='utf-8' standalone='yes'?>\n<ProbeMatch><MAC>m</MAC></ProbeMatch>", false, sadpMatch{mac: "m"}, false},
		{"a name of the bound", "<ProbeMatch><" + n40 + ">x</" + n40 + "><MAC>m</MAC></ProbeMatch>", false, sadpMatch{mac: "m"}, false},
		{"an empty element", "<ProbeMatch><MAC/><Uuid>u</Uuid></ProbeMatch>", false, sadpMatch{uuid: "u"}, false},
		{"cut after <", "<ProbeMatch><MAC>m</MAC><", true, sadpMatch{mac: "m"}, false},
		{"cut in an empty element", "<ProbeMatch><MAC>m</MAC><Uuid/", true, sadpMatch{mac: "m"}, false},
		{"cut in an end tag", "<ProbeMatch><MAC>m</MAC><Uuid>u</Uu", true, sadpMatch{mac: "m"}, false},
		{"cut in the closing tag", "<ProbeMatch><MAC>m</MAC>\r\n</ProbeMa", true, sadpMatch{mac: "m"}, false},
		{"cut after </", "<ProbeMatch><MAC>m</MAC></", true, sadpMatch{mac: "m"}, false},
		{"the closing tag cut, no fragment", "<ProbeMatch><MAC>m</MAC></ProbeMa", false, sadpMatch{mac: "m"}, true},
		{"another end tag", "<ProbeMatch><MAC>m</MAX></ProbeMatch>", true, sadpMatch{}, true},
		{"an end tag first", "<ProbeMatch></MAC></ProbeMatch>", true, sadpMatch{}, true},
		{"a processing instruction", "<ProbeMatch><?x?><MAC>m</MAC></ProbeMatch>", false, sadpMatch{}, true},
		{"CDATA", "<ProbeMatch><MAC><![CDATA[m]]></MAC></ProbeMatch>", false, sadpMatch{}, true},
		{"another root", "<Probe><Uuid>u</Uuid></Probe>", false, sadpMatch{}, false},
	} {
		got, err := parseSADP([]byte(c.b), c.cut)
		if c.err != (err != nil && !errors.Is(err, errIgnore)) || got != c.want {
			t.Errorf("%s: %+v, %v", c.name, got, err)
		}
	}
}

// The facts of a SADP answer: the model only of Hikvision's form, the kind camera only for the network camera family, the firmware
// only from the layout a real camera stated.
func TestSADPFacts(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		description, software, kind, model, os string
	}{
		{"DS-2CD2423G0-IW", "V5.5.83build 190221", "camera", "DS-2CD2423G0-IW", "Hikvision firmware V5.5.83 build 190221"},
		{"DS-2CD2423G0-IW", "V5.5.83 build 190221", "camera", "DS-2CD2423G0-IW", "Hikvision firmware V5.5.83 build 190221"},
		{"DS-7608NI-K2", "V4.30.005 build 200528", "", "DS-7608NI-K2", "Hikvision firmware V4.30.005 build 200528"}, // a recorder: a model, no kind
		{"DS-7608NI-K2", "V4.30.0005 build 200528", "", "DS-7608NI-K2", ""},
		{"Front door", "V5.5.83build 190221", "", "", "Hikvision firmware V5.5.83 build 190221"}, // a name, not a model
		{"DS-", "V5.5.83", "", "", ""},
		{"", "5.5.83build 190221", "", "", ""},
		{"DS-2CD 2423", "V5.5.83build 19022", "", "", ""},
		{"ds-2cd2423g0-iw", "V5.5.83build190221", "", "", ""},
		{"DS-2CD2423G0-IW\u202e", "V5.5.83build 190221 ", "", "", "Hikvision firmware V5.5.83 build 190221"},
	} {
		kind, model, os := sadpFacts(sadpMatch{description: c.description, software: c.software})
		if kind != c.kind || model != c.model || os != c.os {
			t.Errorf("%q %q: %q %q %q, want %q %q %q", c.description, c.software, kind, model, os, c.kind, c.model, c.os)
		}
	}
}

// The first fragment of a SADP answer to the query port passes the kernel filter of the discovery card beside a SPAN card; every
// other fragment stays in the kernel.
func TestLanFilterSADPFirstFragment(t *testing.T) {
	t.Parallel()
	answer := sadpAnswer(t)
	frag := func(sport, dport uint16, flags uint16) []byte {
		b := pktgen.UDPFrame(qBox, qDev, qDevIP, qBoxIP, sport, dport, answer)
		binary.BigEndian.PutUint16(b[14+6:], flags)
		return b
	}
	prog := lanFilterFor(qPort)
	for _, c := range []struct {
		name  string
		frame []byte
		want  bool
	}{
		{"the first fragment of a SADP answer", frag(sadpPort, qPort, 0x2000), true},
		{"a whole SADP answer", frag(sadpPort, qPort, 0), true},
		{"the first fragment from another port", frag(3702, qPort, 0x2000), false},
		{"the first fragment from 37020 to another port", frag(sadpPort, qPort+1, 0x2000), false},
		{"a later fragment that looks like a SADP answer", frag(sadpPort, qPort, 0x2000|185), false},
		{"the last fragment", frag(sadpPort, qPort, 185), false},
		{"the first fragment with IP options", func() []byte {
			b := frag(sadpPort, qPort, 0x2000)
			ip := b[14:]
			return append(append(append(append([]byte(nil), b[:14]...), 0x46), ip[1:20]...), append([]byte{0x94, 0x04, 0, 0}, ip[20:]...)...)
		}(), true},
	} {
		if got := runFilter(t, prog, c.frame); got != c.want {
			t.Errorf("%s: kept %v, want %v", c.name, got, c.want)
		}
	}
	if runFilter(t, lanFilterFor(0), frag(sadpPort, 0, 0x2000)) {
		t.Error("a first fragment passed with no query socket")
	}
}

// ubntPacket is a version 2 announcement of the records given (type, value).
func ubntPacket(records ...any) []byte {
	b := []byte{2, 6, 0, 0}
	for i := 0; i+1 < len(records); i += 2 {
		v := records[i+1].([]byte)
		b = append(b, records[i].(byte), byte(len(v)>>8), byte(len(v))) //nolint:gosec // G115: test records are small
		b = append(b, v...)
	}
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)-4)) //nolint:gosec // G115: test records are small
	return b
}

// ubntFrame is an announcement broadcast to 255.255.255.255:10001 from an ephemeral port.
func ubntFrame(src pktgen.MAC, sip netip.Addr, payload []byte) Packet {
	return Packet{At: pktgen.T0, Data: pktgen.UDPFrame(pktgen.Bcast, src, sip, limitedBroadcast, 55586, ubntPort, payload)}
}

func macIP(m pktgen.MAC, a netip.Addr) []byte { b := a.As4(); return append(m[:], b[:]...) }

// A fresh UniFi access point's announcement: its model, its firmware and that it is an access point, with its own address.
func TestUbiquitiAnnounceParse(t *testing.T) {
	t.Parallel()
	g := golden(t, "ubnt-announce-u6-lite.bin")
	e, _ := newEngine(questionCfg(askedLedger()))
	e.Handle(ubntFrame(qAP, qAPIP, g))
	m := qAP.String()
	wantSet(t, drainSet(e), m+" self_ip=192.0.2.142 @ 0.9", m+" kind=ap @192.0.2.142 0.5", m+" model=U6-Lite @192.0.2.142 0.5",
		m+" os=Ubiquiti UniFi AP firmware 6.7.57.15670 @192.0.2.142 0.5")
	a, err := parseUbnt(g)
	if err != nil || !a.hasMAC || a.mac != mac(qAP) || len(a.pairs) != 1 || a.firmware != "BZ.mt7621_6.7.57+15670.260722.0519" ||
		a.version != "6.7.57.15670" || a.name != "U6-Lite" || a.platform != "UAL6" || a.model != "UAL6" {
		t.Errorf("parseUbnt = %+v, %v", a, err)
	}
	// from another subnet on the same wire (255.255.255.255 is never forwarded): its own address, the facts about the MAC only
	e, _ = newEngine(questionCfg(askedLedger()))
	other := netip.MustParseAddr("198.51.100.142")
	e.Handle(ubntFrame(qAP, other, bytes.Replace(g, macIP(qAP, qAPIP), macIP(qAP, other), 1)))
	wantSet(t, drainSet(e), m+" self_ip=198.51.100.142 @ 0.9", m+" kind=ap @ 0.5", m+" model=U6-Lite @ 0.5",
		m+" os=Ubiquiti UniFi AP firmware 6.7.57.15670 @ 0.5")
}

// The facts of an announcement, layout by layout.
func TestUbiquitiFacts(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name                      string
		a                         ubntAnnounce
		kind, model, os, hostname string
	}{
		{"fresh", ubntAnnounce{firmware: "BZ.mt7621_6.7.57+15670.260722.0519", version: "6.7.57.15670", name: "U6-Lite", platform: "UAL6", model: "UAL6"},
			"ap", "U6-Lite", "Ubiquiti UniFi AP firmware 6.7.57.15670", ""},
		{"named by its owner", ubntAnnounce{firmware: "BZ.mt7621_6.7.57+15670.260722.0519", name: "office-ap", platform: "UAL6"},
			"ap", "UAL6", "Ubiquiti UniFi AP firmware 6.7.57.15670", "office-ap"},
		{"an owner's name after the model", ubntAnnounce{firmware: "BZ.mt7621_6.7.57+15670.260722.0519", name: "UAP-Lobby-01", platform: "UAL6", model: "UAL6"},
			"ap", "UAL6", "Ubiquiti UniFi AP firmware 6.7.57.15670", "UAP-Lobby-01"},
		{"an owner's name after the model, no firmware", ubntAnnounce{name: "U6-Kitchen", platform: "UAL6"}, "", "UAL6", "", "U6-Kitchen"},
		{"a model's name on another model", ubntAnnounce{name: "U6-Lite", platform: "UAP6", model: "UAP6"}, "", "UAP6", "", "U6-Lite"},
		{"a model's name without a code", ubntAnnounce{name: "U6-Lite"}, "", "", "", "U6-Lite"},
		{"versions disagree", ubntAnnounce{firmware: "BZ.mt7621_6.7.57+15670.260722.0519", version: "6.7.58.15700", name: "U6-Lite", platform: "UAL6"},
			"", "U6-Lite", "", ""},
		{"another firmware line", ubntAnnounce{firmware: "US.mt7621_6.7.57+15670.260722.0519", platform: "USL8"}, "", "USL8", "", ""},
		{"a firmware of another layout", ubntAnnounce{firmware: "UFP-UAP-B.MT7621.v1.1.0.4.0000000000.260722.1133", name: "U6-Lite", platform: "UAL6"}, "", "U6-Lite", "", ""},
		{"codes disagree", ubntAnnounce{platform: "UAL6", model: "UAP6"}, "", "", "", ""},
		{"a code without a digit", ubntAnnounce{platform: "UAPL"}, "", "", "", ""},
		{"a name with a space", ubntAnnounce{name: "Office AP", platform: "UAL6"}, "", "UAL6", "", ""},
		{"nothing", ubntAnnounce{}, "", "", "", ""},
	} {
		kind, model, os, hostname := ubntFacts(c.a)
		if kind != c.kind || model != c.model || os != c.os || hostname != c.hostname {
			t.Errorf("%s: %q %q %q %q, want %q %q %q %q", c.name, kind, model, os, hostname, c.kind, c.model, c.os, c.hostname)
		}
	}
}

// What an announcement states counts only from the device itself: its MAC record must be the frame's source and an address record
// must name that MAC with the packet's source; a malformed one is counted, a packet of another version or command is ignored.
func TestUbiquitiForged(t *testing.T) {
	t.Parallel()
	g := golden(t, "ubnt-announce-u6-lite.bin")
	other := pktgen.MAC{0x00, 0x00, 0x5e, 0x00, 0x53, 0x99}
	fw := []byte("BZ.mt7621_6.7.57+15670.260722.0519")
	for _, c := range []struct {
		name      string
		p         Packet
		malformed bool
	}{
		{"MAC record of another device", ubntFrame(qAP, qAPIP, bytes.Replace(g, []byte{1, 0, 6, 0, 0, 0x5e, 0, 0x53, 0x23}, []byte{1, 0, 6, 0, 0, 0x5e, 0, 0x53, 0x99}, 1)), false},
		{"address record of another address", ubntFrame(qAP, qAPIP, bytes.Replace(g, macIP(qAP, qAPIP), macIP(qAP, netip.MustParseAddr("192.0.2.143")), 1)), false},
		{"address record of another MAC", ubntFrame(qAP, qAPIP, bytes.Replace(g, macIP(qAP, qAPIP), macIP(other, qAPIP), 1)), false},
		{"no MAC record", ubntFrame(qAP, qAPIP, ubntPacket(byte(ubntMACIP), macIP(qAP, qAPIP), byte(ubntFirmware), fw)), false},
		{"no address record", ubntFrame(qAP, qAPIP, ubntPacket(byte(ubntMAC), qAP[:], byte(ubntFirmware), fw)), false},
		{"sent by another MAC", ubntFrame(other, qAPIP, g), false},
		{"to the box, not broadcast", Packet{At: pktgen.T0, Data: pktgen.UDPFrame(qBox, qAP, qAPIP, qBoxIP, 55586, ubntPort, g)}, false},
		{"to a group", Packet{At: pktgen.T0, Data: pktgen.UDPFrame(pktgen.MAC{1, 0, 0x5e, 0x59, 0xbc, 1}, qAP, qAPIP, netip.MustParseAddr("233.89.188.1"), 55586, ubntPort, g)}, false},
		{"a version 1 question", ubntFrame(qAP, qAPIP, []byte{1, 0, 0, 0}), false},
		{"a version 2 question", ubntFrame(qAP, qAPIP, []byte{2, 8, 0, 0}), false},
		{"length longer than the packet", ubntFrame(qAP, qAPIP, append([]byte{2, 6, 1, 0x54}, g[4:]...)), true},
		{"length shorter than the packet", ubntFrame(qAP, qAPIP, append([]byte{2, 6, 1, 0x52}, g[4:]...)), true},
		{"a record past the end", ubntFrame(qAP, qAPIP, []byte{2, 6, 0, 4, 0x0b, 0, 9, 'U'}), true},
		{"a short record", ubntFrame(qAP, qAPIP, []byte{2, 6, 0, 2, 0x0b, 0}), true},
		{"MAC record twice", ubntFrame(qAP, qAPIP, ubntPacket(byte(ubntMAC), qAP[:], byte(ubntMAC), qAP[:], byte(ubntMACIP), macIP(qAP, qAPIP))), true},
		{"MAC record of 5 bytes", ubntFrame(qAP, qAPIP, ubntPacket(byte(ubntMAC), qAP[:5], byte(ubntMACIP), macIP(qAP, qAPIP))), true},
		{"firmware twice", ubntFrame(qAP, qAPIP, ubntPacket(byte(ubntMAC), qAP[:], byte(ubntMACIP), macIP(qAP, qAPIP), byte(ubntFirmware), fw, byte(ubntFirmware), fw)), true},
		{"a text past the bound", ubntFrame(qAP, qAPIP, ubntPacket(byte(ubntMAC), qAP[:], byte(ubntMACIP), macIP(qAP, qAPIP), byte(ubntName), bytes.Repeat([]byte("a"), maxUbntText+1))), true},
		{"too many records", ubntFrame(qAP, qAPIP, func() []byte {
			r := []any{byte(ubntMAC), qAP[:], byte(ubntMACIP), macIP(qAP, qAPIP)}
			for range maxUbntTLVs {
				r = append(r, byte(0x35), []byte{})
			}
			return ubntPacket(r...)
		}()), true},
		{"too many address records", ubntFrame(qAP, qAPIP, func() []byte {
			r := []any{byte(ubntMAC), qAP[:]}
			for range maxUbntPairs + 1 {
				r = append(r, byte(ubntMACIP), macIP(qAP, qAPIP))
			}
			return ubntPacket(r...)
		}()), true},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, _ := newEngine(questionCfg(askedLedger()))
			e.Handle(c.p)
			if got := drainSet(e); len(got) != 0 {
				t.Errorf("read %v", got)
			}
			if got := e.Counters()["malformed_udp"] != 0; got != c.malformed {
				t.Errorf("malformed %v, want %v (%v)", got, c.malformed, e.Counters())
			}
		})
	}
	// many address records of other devices beside the sender's own: the sender's counts, the others are not read
	e, _ := newEngine(questionCfg(askedLedger()))
	e.Handle(ubntFrame(qAP, qAPIP, ubntPacket(byte(ubntMAC), qAP[:], byte(ubntMACIP), macIP(other, netip.MustParseAddr("192.0.2.200")),
		byte(ubntMACIP), macIP(qAP, qAPIP), byte(ubntFirmware), fw)))
	m := qAP.String()
	wantSet(t, drainSet(e), m+" self_ip=192.0.2.142 @ 0.9", m+" kind=ap @192.0.2.142 0.5", m+" os=Ubiquiti UniFi AP firmware 6.7.57.15670 @192.0.2.142 0.5")
}

// The SADP inquiry goes through the same guard as every question: on the discovery card's socket, and not once the SPAN card is
// enslaved under that card, even when that happens right before it.
func TestSADPNeverOnTheSpanCard(t *testing.T) {
	t.Parallel()
	span := card("eno2", "")
	br := routed(kinded(card("br0", "192.168.1.10/24"), linkclass.Bridge, "", true), 100)
	links := &fakeLinks{}
	r, g, f := guardRunner(t, []Interface{span, br}, links, Settings{Interface: "eno2", Span: true})
	ctx := t.Context()
	r.tendDiscovery(ctx)
	if opened, _, _ := f.state(); !slices.Equal(opened, []string{"br0|192.168.1.10"}) {
		t.Fatalf("query sockets %v, want one on br0", opened)
	}
	pass := func() {
		r.dmu.Lock()
		r.lastAsk, r.disc.askerSince = time.Time{}, r.clock().Add(-time.Hour)
		r.dmu.Unlock()
		r.askPass(ctx, nil, askPasses[0])
	}
	pass()
	if qs, _ := f.questions(); !slices.Contains(qs, QSADP) {
		t.Fatalf("asked %v: no SADP inquiry on the discovery card", qs)
	}
	// the SPAN card is enslaved to br0 right after the mDNS question, the one before the inquiry
	r.tendDiscovery(ctx)
	before, _ := f.questions()
	f.mu.Lock()
	f.onAsk = func(q Question) error {
		if q == QMDNS {
			links.set(func(l *fakeLinks) { l.chains = map[string][]string{"br0": {"eno2"}} })
		}
		return nil
	}
	f.mu.Unlock()
	pass()
	qs, _ := f.questions()
	if got := qs[len(before):]; slices.Contains(got, QSADP) || !slices.Equal(got, []Question{QSSDP, QWSD, QWSDDevice, QWSDONVIF, QMDNS}) {
		t.Errorf("asked %v after the SPAN card was enslaved, want the inquiry not sent", got)
	}
	if _, open, _ := f.state(); open != 0 || g.members() != 0 {
		t.Errorf("query sockets open %d, memberships %d after the guard refused", open, g.members())
	}
}

// End to end in the sensor: the Runner's own inquiry Uuid is what lets a SADP answer in; one two rounds old or never sent is not.
func TestAnswerToTheRunnersOwnInquiryIsRead(t *testing.T) {
	t.Parallel()
	r, _, f := guardRunner(t, []Interface{card("eth0", "192.168.10.2/24")}, &fakeLinks{}, Settings{Interface: "eth0"})
	ctx := t.Context()
	r.tendDiscovery(ctx)
	round := func() {
		r.dmu.Lock()
		r.lastAsk, r.disc.askerSince = time.Time{}, r.clock().Add(-time.Hour)
		r.dmu.Unlock()
		r.askPass(ctx, nil, askPasses[0])
	}
	round()
	qs, ids := f.questions()
	first := sadpUUID(ids[slices.Index(qs, QSADP)])
	answer := func(uuid string) map[string]bool {
		e, _ := newEngine(questionCfg(&r.sent))
		e.Handle(sadpFrame(qDev, qDevIP, sadpPort, sadpAnswer(t, qSADPUUID, uuid), true))
		return drainSet(e)
	}
	if got := answer(first); len(got) != 4 {
		t.Errorf("the answer to the Runner's own inquiry: %v", got)
	}
	if got := answer(sadpUUID(ProbeID{0xde, 0xad, 0xbe, 0xef})); len(got) != 0 {
		t.Errorf("an answer to an inquiry never sent was read: %v", got)
	}
	round()
	if got := answer(first); len(got) == 0 {
		t.Error("an answer to the previous round's inquiry was refused")
	}
	round()
	if got := answer(first); len(got) != 0 {
		t.Errorf("an answer to an inquiry two rounds old was read: %v", got)
	}
}
