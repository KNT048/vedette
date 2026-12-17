package capture

// The discovery questions (asker.go): what is sent, when, on which card, and how the answers are read.

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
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
	closes int
	open   int
	port   uint16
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
func (a fakeAsker) Ask() error {
	a.f.mu.Lock()
	a.f.asks = append(a.f.asks, time.Now())
	a.f.mu.Unlock()
	return nil
}
func (a fakeAsker) Close() error {
	a.f.mu.Lock()
	a.f.closes++
	a.f.open--
	a.f.mu.Unlock()
	return nil
}

func (f *fakeAskers) times(since time.Time) []time.Duration {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []time.Duration
	for _, t := range f.asks {
		out = append(out, t.Sub(since))
	}
	return out
}

func (f *fakeAskers) state() (opened []string, open, closes int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.opened), f.open, f.closes
}

// The one datagram the sensor sends, byte for byte.
func TestQuestionBytes(t *testing.T) {
	t.Parallel()
	const want = "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: upnp:rootdevice\r\n\r\n"
	if string(searchMessage) != want {
		t.Errorf("search message %q", searchMessage)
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
