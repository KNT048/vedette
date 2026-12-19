package capture

// The discovery questions (asker.go): what is sent, when, on which card, and how the answers are read.

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/core/sensorlink"
	"github.com/knt048/vedette/modules/sensor-passive/internal/pktgen"
)

// fakeAskers records the query sockets the Runner opens and what it asks on them.
type fakeAskers struct {
	mu     sync.Mutex
	opened []string // card|address
	asks   []time.Time
	qs     []Question
	ids    []ProbeID
	closes int
	open   int
	port   uint16
	onAsk  func(Question) error // nil: every question goes
}

type fakeAsker struct{ f *fakeAskers }

func (f *fakeAskers) openAsker(card string, addr netip.Addr) (Asker, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.opened = append(f.opened, card+"|"+addr.String())
	f.open++
	if f.port == 0 {
		f.port = 50123
	}
	return fakeAsker{f}, nil
}

func (a fakeAsker) Port() uint16 { a.f.mu.Lock(); defer a.f.mu.Unlock(); return a.f.port }
func (a fakeAsker) Ask(q Question, id ProbeID) error {
	a.f.mu.Lock()
	a.f.asks = append(a.f.asks, time.Now())
	a.f.qs = append(a.f.qs, q)
	a.f.ids = append(a.f.ids, id)
	on := a.f.onAsk
	a.f.mu.Unlock()
	if on != nil {
		return on(q)
	}
	return nil
}

func (f *fakeAskers) questions() ([]Question, []ProbeID) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.qs), slices.Clone(f.ids)
}
func (a fakeAsker) Close() error {
	a.f.mu.Lock()
	a.f.closes++
	a.f.open--
	a.f.mu.Unlock()
	return nil
}

// times are when the passes went out, since since: the questions of one pass go out at one instant of a synctest bubble.
func (f *fakeAskers) times(since time.Time) []time.Duration {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []time.Duration
	for i, t := range f.asks {
		if i == 0 || !t.Equal(f.asks[i-1]) {
			out = append(out, t.Sub(since))
		}
	}
	return out
}

func (f *fakeAskers) state() (opened []string, open, closes int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.opened), f.open, f.closes
}

// The datagrams the sensor sends, byte for byte: the SSDP search; the three Probes as the real-responder gate sent them, with only
// the last eight hex digits of the MessageID drawn per send; the mDNS question as the gate sent it.
func TestQuestionBytes(t *testing.T) {
	t.Parallel()
	const search = "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: upnp:rootdevice\r\n\r\n"
	if searchMessage != search {
		t.Errorf("search message %q", searchMessage)
	}
	const soap = `<?xml version="1.0" encoding="utf-8"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" ` +
		`xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery"%s>` +
		`<s:Header><a:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</a:To>` +
		`<a:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</a:Action>` +
		`<a:MessageID>urn:uuid:%s</a:MessageID></s:Header><s:Body><d:Probe>%s</d:Probe></s:Body></s:Envelope>`
	hex8 := regexp.MustCompile(`^[0-9a-f]{8}$`)
	seen := map[string]bool{}
	for _, c := range []struct {
		probe, ns, uuid4, types string
	}{
		{probeMessage, "", "0000", ""},
		{probeDeviceMessage, ` xmlns:wsdp="http://schemas.xmlsoap.org/ws/2006/02/devprof"`, "0001", "<d:Types>wsdp:Device</d:Types>"},
		{probeONVIFMessage, ` xmlns:dn="http://www.onvif.org/ver10/network/wsdl"`, "0002", "<d:Types>dn:NetworkVideoTransmitter</d:Types>"},
	} {
		if strings.Count(c.probe, probeIDSlot) != 1 {
			t.Fatalf("%q: the ID slot is not there exactly once", c.probe)
		}
		for _, id := range []ProbeID{{}, {0xff, 0xff, 0xff, 0xff}, {0x5a, 0x17, 0xc0, 0xde}, newProbeID(), newProbeID()} {
			end := fmt.Sprintf("%x", id[:])
			if !hex8.MatchString(end) {
				t.Fatalf("id end %q", end)
			}
			uuid := "5e1d0c7a-3f2b-4a96-8c1d-" + c.uuid4 + end
			want := fmt.Sprintf(soap, c.ns, uuid, c.types)
			got := stamp(c.probe, id)
			if string(got) != want {
				t.Errorf("Probe with id %x:\n got %s\nwant %s", id, got, want)
			}
			if len(got) != len(c.probe) || !strings.HasPrefix(string(got), c.probe[:strings.Index(c.probe, probeIDSlot)]) {
				t.Errorf("stamp changed more than the ID slot")
			}
			if mid := probeMessageID(c.probe, id); mid != "urn:uuid:"+uuid {
				t.Errorf("MessageID %q, want urn:uuid:%s", mid, uuid)
			}
			seen["urn:uuid:"+uuid] = true
			wellFormed(t, got)
		}
		if len(c.probe) > 1400 {
			t.Errorf("a Probe of %d bytes", len(c.probe))
		}
	}
	if len(seen) != 15 {
		t.Errorf("%d distinct MessageIDs of 15: the three Probes must never share one", len(seen))
	}
	// the mDNS question: the gate's datagram, and what the parser makes of it
	want := []byte{0x76, 0x64, 0, 0, 0, 8, 0, 0, 0, 0, 0, 0}
	for _, n := range mdnsAsked {
		want = append(append(want, pktgen.NameRData(n+".local")...), 0, 12, 0, 1)
	}
	if mdnsMessage != string(want) {
		t.Errorf("mDNS question %x\nwant %x", mdnsMessage, want)
	}
	m, err := parseDNS([]byte(mdnsMessage))
	if err != nil || m.id != mdnsID || m.response || m.opcode != 0 || len(m.questions) != len(mdnsAsked) || len(m.records) != 0 {
		t.Fatalf("parseDNS(mdnsMessage) = %+v, %v", m, err)
	}
	for i, q := range m.questions {
		if q.name != mdnsAsked[i]+".local" || q.qtype != dnsTypePTR {
			t.Errorf("question %d: %+v", i, q)
		}
	}
}

// mdnsAsked are the service types of the mDNS question, in order.
var mdnsAsked = []string{"_ipp._tcp", "_ipps._tcp", "_printer._tcp", "_pdl-datastream._tcp", "_scanner._tcp", "_googlecast._tcp",
	"_hap._tcp", "_device-info._tcp"}

// The mDNS question asks the service types the parser reads, and _device-info (the model of a host), nothing else: a question
// whose answer is not read only costs the LAN.
func TestMDNSQuestionsAreTheTypesTheParserReads(t *testing.T) {
	t.Parallel()
	read := slices.Sorted(maps.Keys(mdnsKinds))
	read = append(read, "_device-info._tcp")
	slices.Sort(read)
	asked := slices.Sorted(slices.Values(mdnsAsked))
	if !slices.Equal(read, asked) {
		t.Errorf("asked %v, read %v", asked, read)
	}
	// and the TXT keys of _device-info are read (mdnsModel)
	if v, _, ok := mdnsModel("mac._device-info._tcp.local", map[string]string{"model": "MacBookPro18,2"}); !ok || v != "MacBookPro18,2" {
		t.Errorf("_device-info model not read: %q", v)
	}
}

// wellFormed fails t when b is not a well-formed XML document.
func wellFormed(t *testing.T, b []byte) {
	t.Helper()
	d := xml.NewDecoder(bytes.NewReader(b))
	for {
		_, err := d.Token()
		if errors.Is(err, io.EOF) {
			return
		}
		if err != nil {
			t.Fatalf("%s: %v", b, err)
		}
	}
}

// The first round a minute after the query socket opens, two searches 5 s apart, then every 30 minutes; a socket opened again
// (module off and on, another card) asks a minute later but never within 5 minutes of the last round; no socket, no question.
func TestQuestionSchedule(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		g, f := &fakeGroup{}, &fakeAskers{}
		r, err := New(Config{Link: newFakeLink(), Join: g.join, Links: &fakeLinks{}, OpenAsker: f.openAsker,
			Interfaces: func(context.Context) ([]Interface, error) { return []Interface{card("eth0", "192.168.10.2/24")}, nil }})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go r.askLoop(ctx)
		t0 := time.Now()
		r.setWant(Settings{Interface: "eth0"})
		r.tendDiscovery(ctx)
		advance(time.Hour + time.Second)
		synctest.Wait()
		s := time.Second
		want := []time.Duration{60 * s, 65 * s, 60*s + 30*time.Minute, 65*s + 30*time.Minute}
		if got := f.times(t0); !slices.Equal(got, want) {
			t.Fatalf("questions at %v, want %v", got, want)
		}
		// each pass of each round: SSDP, the three Probes, mDNS and the SADP inquiry; every Probe and inquiry a new ID
		qs, ids := f.questions()
		pass := []Question{QSSDP, QWSD, QWSDDevice, QWSDONVIF, QMDNS, QSADP}
		round := slices.Concat(pass, pass)
		if !slices.Equal(qs, slices.Concat(round, round)) {
			t.Fatalf("questions %v, want %v twice", qs, round)
		}
		seen := map[ProbeID]bool{}
		for i, q := range qs {
			if probeOf(q) == "" && q != QSADP {
				continue
			}
			if seen[ids[i]] {
				t.Errorf("question %d (%v) repeats the ID end %x", i, q, ids[i])
			}
			seen[ids[i]] = true
			if q == QSADP {
				if !r.sent.SentSADPUUID(sadpUUID(ids[i])) || r.sent.SentMessageID(sadpUUID(ids[i])) {
					t.Errorf("the ledger does not know the Uuid of inquiry %d as an inquiry's: its answers would be refused", i)
				}
				continue
			}
			if !r.sent.SentMessageID(probeMessageID(probeOf(q), ids[i])) || r.sent.SentSADPUUID(probeMessageID(probeOf(q), ids[i])) {
				t.Errorf("the ledger does not know the MessageID of Probe %d (%v) as a Probe's: its answers would be refused", i, q)
			}
		}
		if !r.sent.SentDNSID(mdnsID) || r.sent.SentDNSID(mdnsID+1) {
			t.Error("the ledger does not hold the mDNS question's ID, or holds another")
		}
		// the module goes off 30 s after the next round and comes back: the floor of 5 minutes holds
		advance(89 * time.Second) // to 1h1m30s; the round at 1h1m0s has been asked
		synctest.Wait()
		last := f.times(t0)
		if len(last) != 6 {
			t.Fatalf("questions at %v, want the third round at 1h1m0s", last)
		}
		lastRound := last[4]
		r.mu.Lock()
		r.off = true
		r.mu.Unlock()
		r.tendDiscovery(ctx)
		if _, open, _ := f.state(); open != 0 {
			t.Fatalf("%d query sockets open while the module is off", open)
		}
		r.mu.Lock()
		r.off = false
		r.mu.Unlock()
		r.tendDiscovery(ctx)
		back := time.Since(t0)
		advance(10 * time.Minute)
		synctest.Wait()
		got := f.times(t0)[len(last):]
		if len(got) != 2 || got[0] != max(back+time.Minute, lastRound+5*time.Minute) || got[1] != got[0]+5*s {
			t.Errorf("after the module came back at %v (last round %v): questions at %v", back, lastRound, got)
		}
		// no socket, no question
		r.setWant(Settings{})
		r.tendDiscovery(ctx)
		n := len(f.times(t0))
		advance(2 * time.Hour)
		synctest.Wait()
		if len(f.times(t0)) != n {
			t.Errorf("%d questions without a query socket", len(f.times(t0))-n)
		}
		opened, open, closes := f.state()
		if open != 0 || closes != len(opened) || len(opened) != 2 {
			t.Errorf("sockets opened %v, open %d, closed %d: one per membership, kept open between rounds", opened, open, closes)
		}
	})
}

// With a SPAN card the questions go out on the other card, from its address, never on the SPAN card; a new address means a new
// socket.
func TestQuestionsNeverOnTheSpanCard(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	cards := []Interface{card("eth0", "192.168.10.2/24"), card("eth1", "")}
	g, f := &fakeGroup{}, &fakeAskers{}
	r, err := New(Config{Link: newFakeLink(), Join: g.join, Links: &fakeLinks{}, OpenAsker: f.openAsker,
		Interfaces: func(context.Context) ([]Interface, error) {
			mu.Lock()
			defer mu.Unlock()
			return slices.Clone(cards), nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	r.setWant(Settings{Interface: "eth1", Span: true})
	r.tendDiscovery(t.Context())
	r.tendDiscovery(t.Context())
	mu.Lock()
	cards[0].Addresses = []netip.Prefix{netip.MustParsePrefix("192.168.10.9/24")}
	mu.Unlock()
	r.tendDiscovery(t.Context())
	opened, open, closes := f.state()
	if !slices.Equal(opened, []string{"eth0|192.168.10.2", "eth0|192.168.10.9"}) || open != 1 || closes != 1 {
		t.Errorf("query sockets %v, open %d, closed %d", opened, open, closes)
	}
	if r.askPort.Load() != 50123 {
		t.Errorf("the Engines are told port %d", r.askPort.Load())
	}
	r.leaveDiscovery()
	if r.askPort.Load() != 0 {
		t.Errorf("port %d after the socket closed", r.askPort.Load())
	}
}

// searchReply is an SSDP answer like an iLO's, sent to the box by unicast from sport.
func searchReply(sport, dport uint16, at time.Time) Packet {
	body := []byte("HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nEXT:\r\nLOCATION: http://192.168.10.100:80/upnp/BasicDevice.xml\r\n" +
		"SERVER: HP-iLO-4/2.77 UPnP/1.0 HP-iLO/2.0\r\nST: upnp:rootdevice\r\nUSN: uuid:00000000-0000-0000-0000-000000000001::upnp:rootdevice\r\n\r\n")
	return Packet{At: at, Data: pktgen.UDPFrame(pktgen.Box, iloMAC, iloIP, pktgen.BoxIP, sport, dport, body)}
}

var (
	iloMAC = pktgen.MAC{0xaa, 0xbb, 0xcc, 0x00, 0x00, 0x64}
	iloIP  = netip.MustParseAddr("192.168.10.100")
)

// An answer to the query port is read from any source port (a UPnP stack that answers from a new unbound socket); one to another
// port, or to another address, or while there is no query socket, is not an answer.
func TestAnswerFromAnEphemeralPort(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name         string
		port         uint32
		sport, dport uint16
		want         bool
	}{
		{"from an ephemeral port", 50123, 49152, 50123, true},
		{"from 1900", 50123, 1900, 50123, true},
		{"to another port", 50123, 49152, 50124, false},
		{"no query socket", 0, 49152, 50123, false},
	} {
		var port atomic.Uint32
		port.Store(c.port)
		cfg := own
		cfg.AskPort = &port
		e, _ := newEngine(cfg)
		e.Handle(searchReply(c.sport, c.dport, pktgen.T0))
		e.Handle(searchReply(c.sport, c.dport, pktgen.T0.Add(4500*time.Millisecond))) // the second search's answer
		obs, _ := e.Drain(pktgen.T0.Add(time.Minute), true)
		got := countObs(obs, iloMAC.String(), observe.Model) == 1 && countObs(obs, iloMAC.String(), observe.OS) == 1
		if got != c.want {
			t.Errorf("%s: iLO model and OS read %v, want %v (%v)", c.name, got, c.want, obsSet(obs))
		}
	}
	// to an address that is not the box's: a reply between two other hosts seen on a SPAN port
	var port atomic.Uint32
	port.Store(50123)
	cfg := spanCfg()
	cfg.AskPort = &port
	e, _ := newEngine(cfg)
	p := searchReply(49152, 50123, pktgen.T0)
	p.Data = pktgen.UDPFrame(pktgen.PC, iloMAC, iloIP, pktgen.PCIP, 49152, 50123, p.Data[42:])
	e.Handle(p)
	if obs, _ := e.Drain(pktgen.T0.Add(time.Minute), true); countObs(obs, iloMAC.String(), observe.Model) != 0 {
		t.Errorf("an answer to another host was read: %v", obsSet(obs))
	}
}

// End to end: the Runner opens the query socket, and an answer from an ephemeral port reaches core as the device's model and OS.
func TestAnswerReachesCoreThroughTheRunner(t *testing.T) {
	t.Parallel()
	g, f := &fakeGroup{}, &fakeAskers{}
	e := newRunEnv(t, sensorlink.Config{Interface: "eth0", Filters: []sensorlink.Filter{}}, withDiscovery(g, nil), func(c *Config) { c.OpenAsker = f.openAsker })
	e.src.frames = []Packet{searchReply(49152, 50123, pktgen.T0), searchReply(49152, 50123, pktgen.T0.Add(4500*time.Millisecond))}
	e.start(t)
	eventually(t, "the iLO's model in core", func() bool {
		e.link.mu.Lock()
		defer e.link.mu.Unlock()
		return e.link.stored[fmt.Sprintf("%s|%s|model|iLO 4", iloMAC, iloIP)] > 0
	})
	if opened, _, _ := f.state(); !slices.Equal(opened, []string{"eth0|192.168.10.2"}) {
		t.Errorf("query sockets %v", opened)
	}
}

// advance lets the fake time of a synctest bubble run on by d.
func advance(d time.Duration) { <-time.After(d) }

// One question that cannot be sent is counted and the others of the pass still go.
func TestOneFailingQuestionDoesNotStopTheOthers(t *testing.T) {
	t.Parallel()
	r, _, f := guardRunner(t, []Interface{card("eth0", "192.168.10.2/24")}, &fakeLinks{}, Settings{Interface: "eth0"})
	f.onAsk = func(q Question) error {
		if q == QWSD {
			return fmt.Errorf("sendto: %w", errNoRoute)
		}
		return nil
	}
	ctx := t.Context()
	r.tendDiscovery(ctx)
	r.dmu.Lock()
	r.disc.askerSince = r.clock().Add(-time.Hour)
	r.dmu.Unlock()
	if a := r.askPass(ctx, nil, askPasses[0]); a == nil {
		t.Fatal("nothing asked")
	}
	if qs, _ := f.questions(); !slices.Equal(qs, askPasses[0]) {
		t.Errorf("asked %v, want %v", qs, askPasses[0])
	}
	if n := r.counters()["discovery_failed"]; n != 1 {
		t.Errorf("discovery_failed %d, want 1", n)
	}
}

var errNoRoute = fmt.Errorf("no route")

// The ledger knows the IDs of the current round and of the one before, no older, and no ID the box did not send.
func TestSentLedgerKeepsTwoRounds(t *testing.T) {
	t.Parallel()
	var l sentLedger
	if l.SentMessageID("") || l.SentDNSID(mdnsID) {
		t.Fatal("an empty ledger knows something")
	}
	a, b, c := probeMessageID(probeMessage, ProbeID{1}), probeMessageID(probeDeviceMessage, ProbeID{2}), probeMessageID(probeMessage, ProbeID{3})
	l.newRound()
	l.probe(a)
	l.mdns()
	l.newRound()
	l.probe(b)
	if !l.SentMessageID(a) || !l.SentMessageID(b) || !l.SentDNSID(mdnsID) || l.SentMessageID(c) || l.SentDNSID(0x1234) {
		t.Error("the current and previous round are not both known, or another ID is")
	}
	l.newRound()
	l.probe(c)
	if l.SentMessageID(a) || l.SentDNSID(mdnsID) || !l.SentMessageID(b) || !l.SentMessageID(c) {
		t.Error("the round before last is still known")
	}
	if l.SentMessageID(strings.ToUpper(c)) || l.SentMessageID(c+" ") {
		t.Error("a RelatesTo that is not the MessageID itself is known")
	}
	// the SADP inquiries' Uuids, by the same two rounds, in either letter case, and apart from the MessageIDs
	u1, u2, u3 := sadpUUID(ProbeID{1}), sadpUUID(ProbeID{2}), sadpUUID(ProbeID{3})
	if l.SentSADPUUID("") || l.SentSADPUUID(u1) {
		t.Fatal("an inquiry not sent is known")
	}
	l.newRound()
	l.sadp(u1)
	l.newRound()
	l.sadp(u2)
	if !l.SentSADPUUID(u1) || !l.SentSADPUUID(strings.ToLower(u2)) || l.SentSADPUUID(u3) || l.SentMessageID(u1) || l.SentSADPUUID(c) {
		t.Error("the inquiries of the current and previous round are not both known, or another Uuid is")
	}
	l.newRound()
	l.sadp(u3)
	if l.SentSADPUUID(u1) || !l.SentSADPUUID(u2) || !l.SentSADPUUID(u3) || l.SentSADPUUID(u3+" ") {
		t.Error("the inquiry of the round before last is still known")
	}
}

// portSource is a capture of the discovery card beside a SPAN card whose filter follows the query port.
type portSource struct {
	mu    sync.Mutex
	ports []uint16
	fail  bool
}

func (s *portSource) Next(ctx context.Context) (Packet, error) {
	select {
	case <-ctx.Done():
		return Packet{}, ctx.Err()
	case <-time.After(time.Second):
		return Packet{}, ErrIdle
	}
}
func (s *portSource) Close() error { return nil }
func (s *portSource) SetAskPort(p uint16) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail {
		s.fail = false
		return fmt.Errorf("SO_ATTACH_FILTER: %w", errNoRoute)
	}
	s.ports = append(s.ports, p)
	return nil
}
func (s *portSource) got() []uint16 { s.mu.Lock(); defer s.mu.Unlock(); return slices.Clone(s.ports) }

// The kernel filter of the discovery card beside a SPAN card keeps the answers to the query socket's port as it is now: named when
// the socket opens, named again when it moves, cleared when it closes; a filter that cannot be changed reopens the card.
func TestLanReaderFollowsTheAskPort(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		r, _, _ := guardRunner(t, []Interface{card("eth0", "192.168.10.2/24")}, &fakeLinks{}, Settings{Interface: "eth1", Span: true})
		eng, err := newEngine(own)
		if err != nil {
			t.Fatal(err)
		}
		src := &portSource{}
		opens := 0
		ctx, cancel := context.WithCancel(t.Context())
		open := func(string) (Source, error) { opens++; return src, ctx.Err() } // a closed reader opens nothing
		done := make(chan struct{})
		go func() {
			defer close(done)
			_ = r.read(ctx, "eth0", open, eng, sideReader{mark: true, note: func(uint64) {}}, make(chan struct{}, 1))
		}()
		advance(3 * time.Second)
		synctest.Wait()
		if got := src.got(); len(got) != 0 {
			t.Fatalf("filter changed to %v with no query socket", got)
		}
		r.askPort.Store(50123)
		advance(2 * time.Second)
		synctest.Wait()
		r.askPort.Store(50999)
		advance(2 * time.Second)
		synctest.Wait()
		r.askPort.Store(0)
		advance(2 * time.Second)
		synctest.Wait()
		if got := src.got(); !slices.Equal(got, []uint16{50123, 50999, 0}) {
			t.Errorf("filter ports %v, want [50123 50999 0]", got)
		}
		src.mu.Lock()
		src.fail = true
		src.mu.Unlock()
		r.askPort.Store(41000)
		advance(time.Minute)
		synctest.Wait()
		if got := src.got(); opens != 2 || got[len(got)-1] != 41000 || r.counters()["lan_capture_failed"] != 1 {
			t.Errorf("after a failed change: opens %d, ports %v, lan_capture_failed %d", opens, got, r.counters()["lan_capture_failed"])
		}
		cancel()
		<-done
	})
}

// End to end in the sensor: the Runner's own Probe IDs are what lets an answer in. A ProbeMatch whose RelatesTo is the MessageID
// of a Probe the Runner just sent is read; one that names a Probe two rounds old, or one the Runner never sent, is not.
func TestAnswerToTheRunnersOwnProbeIsRead(t *testing.T) {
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
	first := probeMessageID(probeMessage, ids[slices.Index(qs, QWSD)])
	golden := string(golden(t, "wsd-probematch-onvif-library.xml"))
	answer := func(relatesTo string) map[string]bool {
		e, _ := newEngine(questionCfg(&r.sent))
		e.Handle(toBox(qDev, qDevIP, 55589, []byte(strings.Replace(golden, qMessageID, relatesTo, 1))))
		return drainSet(e)
	}
	m := qDev.String()
	wantSet(t, answer(first), m+" self_ip=192.0.2.129 @ 0.9", m+" kind=camera @192.0.2.129 0.5", m+" model=ACE-CAM-2000 @192.0.2.129 0.4")
	if got := answer(probeMessageID(probeMessage, ProbeID{0xde, 0xad, 0xbe, 0xef})); len(got) != 0 {
		t.Errorf("an answer to a Probe never sent was read: %v", got)
	}
	round()
	if got := answer(first); len(got) == 0 {
		t.Error("an answer to the previous round's Probe was refused")
	}
	round()
	if got := answer(first); len(got) != 0 {
		t.Errorf("an answer to a Probe two rounds old was read: %v", got)
	}
}

// Why every question is in both passes: a stack answers only the form it matches, twice at once. wsdd answers only the
// wsdp:Device Probe; asked once a round, its host would send two frames in the same instant and, on a loud link, never pass
// the two-frame rule of a new MAC. Asked in both passes, its answers 5 s apart confirm it.
func TestBothPassesConfirmADeviceThatAnswersOneForm(t *testing.T) {
	t.Parallel()
	for _, q := range []Question{QWSD, QWSDDevice, QWSDONVIF, QMDNS, QSSDP, QSADP} {
		if !slices.Contains(askPasses[0], q) || !slices.Contains(askPasses[1], q) {
			t.Errorf("%v is not asked in both passes", q)
		}
	}
	wsdd := golden(t, "wsd-probematch-wsdd.xml") // a Samba host's answer: wsdp:Device pub:Computer, no XAddrs
	for _, c := range []struct {
		name   string
		passes []time.Duration
		want   bool
	}{
		{"asked once", []time.Duration{0}, false},
		{"asked in both passes", []time.Duration{0, askGap}, true},
	} {
		cfg := questionCfg(askedLedger())
		cfg.Devices = newDeviceBook(strictLimits)
		e, _ := newEngine(cfg)
		for _, at := range c.passes {
			for range 2 { // each answer comes twice
				p := toBox(qDev, qDevIP, 3702, wsdd)
				p.At = pktgen.T0.Add(at)
				e.Handle(p)
			}
		}
		obs, _ := e.Drain(pktgen.T0.Add(time.Minute), true)
		if got := countObs(obs, qDev.String(), observe.SelfIP) > 0; got != c.want {
			t.Errorf("%s: the device reached the queue %v, want %v (%v)", c.name, got, c.want, obsSet(obs))
		}
	}
}
