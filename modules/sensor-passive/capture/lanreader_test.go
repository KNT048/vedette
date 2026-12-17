package capture

// The Runner with a SPAN card: the membership lives beside the capture, the discovery card is read beside the SPAN card into the
// same Engine, and either card may fail without the other.

import (
	"context"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/knt048/vedette/core/linkclass"

	"github.com/knt048/vedette/core/sensorlink"
	"github.com/knt048/vedette/modules/sensor-passive/internal/pktgen"
)

// lanOpener replays the LAN fixture on any card it is asked for, counting what it opened.
func lanOpener() *recSource { return &recSource{frames: lanFrames()} }

func withDiscovery(g *fakeGroup, lan *recSource) runOpt {
	return func(c *Config) {
		c.Join = g.join
		if lan != nil {
			c.OpenLAN = lan.open
		}
	}
}

func (e *runEnv) lastDrops(k string) int64 {
	e.link.mu.Lock()
	defer e.link.mu.Unlock()
	if e.link.lastHB == nil {
		return 0
	}
	return e.link.lastHB.Drops[k]
}

// The membership lives while the module is on and a card is listened on: a SPAN card that keeps failing, a filter edit, SPAN off
// on the same discovery card leave it alone; interface "" and module_off end it at once.
func TestMembershipOutlivesSettingsAndSpanErrors(t *testing.T) {
	t.Parallel()
	g := &fakeGroup{}
	lan := lanOpener()
	e := newRunEnv(t, sensorlink.Config{Interface: "eth1", Span: true, Filters: []sensorlink.Filter{}}, withDiscovery(g, lan))
	e.src.mu.Lock()
	e.src.fail = true // the SPAN card cannot be opened
	e.src.mu.Unlock()
	e.start(t)
	eventually(t, "the membership on the LAN card", func() bool { return slices.Equal(g.joined(), []string{"eth0"}) })
	eventually(t, "the SPAN card's failures", func() bool { return e.lastDrops("capture_failed") >= 3 })
	eventually(t, "the LAN card's devices while the SPAN card fails", func() bool { return e.link.storedCount() >= 10 })
	e.cfg.set(sensorlink.Config{Interface: "eth1", Span: true, Filters: []sensorlink.Filter{{Type: "port", Value: "443"}}})
	quiet(t, 60*time.Millisecond)
	e.cfg.set(sensorlink.Config{Interface: "eth0", Filters: []sensorlink.Filter{}}) // SPAN off: the discovery card is the same
	quiet(t, 60*time.Millisecond)
	if g.joins() != 1 || g.closed() != 0 || g.members() != 1 {
		t.Fatalf("joins %v, closes %d: a SPAN failure or a settings change touched the membership", g.joined(), g.closed())
	}
	e.cfg.set(sensorlink.Config{Interface: "", Filters: []sensorlink.Filter{}})
	eventually(t, "no membership while no card is listened on", func() bool { return g.members() == 0 })
	e.cfg.set(sensorlink.Config{Interface: "eth0", Filters: []sensorlink.Filter{}})
	eventually(t, "the membership again", func() bool { return g.members() == 1 && g.joins() == 2 })
	e.cfg.fail(sensorlink.NewError(sensorlink.CodeModuleOff))
	eventually(t, "no membership while the module is off", func() bool { return g.members() == 0 })
	quiet(t, 60*time.Millisecond)
	if g.members() != 0 || g.joins() != 2 {
		t.Errorf("joined %v while the module was off", g.joined())
	}
	e.cfg.set(sensorlink.Config{Interface: "eth0", Filters: []sensorlink.Filter{}})
	eventually(t, "the membership once the module is back", func() bool { return g.members() == 1 })
}

// A card with no internal address gives no membership, and the heartbeat says so; a join that fails is counted and tried again.
func TestNoDiscoveryCardIsVisible(t *testing.T) {
	t.Parallel()
	g := &fakeGroup{failing: true}
	e := newRunEnv(t, sensorlink.Config{Interface: "eth1", Filters: []sensorlink.Filter{}}, withDiscovery(g, nil)) // eth1 has no address
	e.start(t)
	eventually(t, "discovery_no_card", func() bool { return e.lastDrops("discovery_no_card") >= 2 })
	if g.joins() != 0 {
		t.Errorf("joined %v on a card with no internal address", g.joined())
	}
	e.cfg.set(sensorlink.Config{Interface: "eth0", Filters: []sensorlink.Filter{}})
	eventually(t, "discovery_failed, tried again", func() bool { return e.lastDrops("discovery_failed") >= 2 && g.joins() >= 2 })
}

// Both readers feed one Engine: the SPAN card's metadata and statistics, the LAN card's discovery, one heartbeat.
func TestReadersFeedOneEngine(t *testing.T) {
	t.Parallel()
	g := &fakeGroup{}
	lan := lanOpener()
	meta := &metaSink{}
	e := newRunEnv(t, sensorlink.Config{Interface: "eth1", Span: true, Extract: sensorlink.Extract{DNS: true, SNI: true, HTTP: true, Flows: true}, Filters: []sensorlink.Filter{}},
		withDiscovery(g, lan), func(c *Config) { c.Meta = meta })
	e.src.frames = nil
	for _, f := range pktgen.SpanMetadata() {
		e.src.frames = append(e.src.frames, Packet{At: f.At, Data: f.Data})
	}
	e.start(t)
	eventually(t, "the LAN card's devices", func() bool { return e.link.storedCount() >= 10 })
	eventually(t, "the SPAN card's metadata", func() bool { return meta.count() > 0 })
	if got := e.src.opens(); !slices.Equal(got, []string{"eth1"}) {
		t.Errorf("the SPAN reader opened %v", got)
	}
	if got := lan.opens(); !slices.Equal(got, []string{"eth0"}) {
		t.Errorf("the LAN reader opened %v", got)
	}
	for _, it := range meta.all() {
		if it.Kind == MetaDNS && it.Name == "example.org" { // the DNS query of the LAN fixture: a LAN frame gives no metadata
			t.Errorf("metadata from the LAN card: %+v", it)
		}
	}
}

// metaSink keeps the metadata handed to it.
type metaSink struct {
	mu    sync.Mutex
	items []MetaItem
}

func (m *metaSink) Metadata(_ context.Context, _ uint64, items []MetaItem) error {
	m.mu.Lock()
	m.items = append(m.items, items...)
	m.mu.Unlock()
	return nil
}
func (m *metaSink) count() int      { m.mu.Lock(); defer m.mu.Unlock(); return len(m.items) }
func (m *metaSink) all() []MetaItem { m.mu.Lock(); defer m.mu.Unlock(); return slices.Clone(m.items) }

// The LAN card that cannot be opened is counted apart and never becomes the SPAN card's capture_error.
func TestLanFailureKeepsSpanCapture(t *testing.T) {
	t.Parallel()
	g := &fakeGroup{}
	lan := &recSource{fail: true}
	e := newRunEnv(t, sensorlink.Config{Interface: "eth1", Span: true, Filters: []sensorlink.Filter{}}, withDiscovery(g, lan))
	e.start(t)
	eventually(t, "lan_capture_failed", func() bool { return e.lastDrops("lan_capture_failed") >= 2 })
	eventually(t, "the SPAN card's devices", func() bool { return e.link.storedCount() >= 10 })
	if e.link.lastCaptureError() != "" || e.lastDrops("capture_failed") != 0 {
		t.Errorf("capture_error %q, capture_failed %d: the LAN card's failure became the SPAN card's", e.link.lastCaptureError(), e.lastDrops("capture_failed"))
	}
}

// kernelLAN is the LAN replay with a kernel drop count.
type kernelLAN struct {
	idleAfter
	drops uint64
}

func (k *kernelLAN) KernelDrops() uint64 { return k.drops }

// The LAN card's kernel drops are a number of their own: kernel_dropped stays the SPAN card's.
func TestLanKernelDropsAreApart(t *testing.T) {
	t.Parallel()
	g := &fakeGroup{}
	o := lanOpener()
	e := newRunEnv(t, sensorlink.Config{Interface: "eth1", Span: true, Filters: []sensorlink.Filter{}}, withDiscovery(g, nil), func(c *Config) {
		c.OpenLAN = func(string) (Source, error) {
			return &kernelLAN{idleAfter: idleAfter{owner: o, frames: o.frames}, drops: 7}, nil
		}
	})
	e.start(t)
	eventually(t, "lan_kernel_dropped", func() bool { return e.lastDrops("lan_kernel_dropped") == 7 })
	if e.lastDrops("kernel_dropped") != 0 {
		t.Errorf("kernel_dropped %d: the LAN card's drops reached the SPAN card's number", e.lastDrops("kernel_dropped"))
	}
}

// watched fails the test when Close is called while Next is running: the descriptor of a live source could then be reused under
// a Recvfrom that has not returned.
type watched struct {
	in, bad *atomic.Bool
	closes  *atomic.Int32
}

func (w watched) Next(ctx context.Context) (Packet, error) {
	w.in.Store(true)
	defer w.in.Store(false)
	select {
	case <-ctx.Done():
		<-time.After(time.Millisecond) // a Recvfrom returns up to a second after the stop: Close must wait for it
		return Packet{}, ctx.Err()
	case <-time.After(2 * time.Millisecond):
		return Packet{}, ErrIdle
	}
}

func (w watched) Close() error {
	if w.in.Load() {
		w.bad.Store(true)
	}
	w.closes.Add(1)
	return nil
}

func TestReaderStopsBeforeClose(t *testing.T) {
	t.Parallel()
	var bad atomic.Bool
	var opens, closes atomic.Int32
	g := &fakeGroup{}
	e := newRunEnv(t, sensorlink.Config{Interface: "eth1", Span: true, Filters: []sensorlink.Filter{}}, withDiscovery(g, nil), func(c *Config) {
		c.Open = func(string) (Source, error) {
			opens.Add(1)
			return watched{in: &atomic.Bool{}, bad: &bad, closes: &closes}, nil
		}
		c.OpenLAN = c.Open
	})
	e.start(t)
	for i := range 6 {
		eventually(t, "both readers", func() bool { return opens.Load() >= int32(2*(i+1)) }) //nolint:gosec // small
		e.cfg.set(sensorlink.Config{Interface: "eth1", Span: true, Filters: []sensorlink.Filter{{Type: "port", Value: "44" + string(rune('0'+i))}}})
	}
	e.cfg.set(sensorlink.Config{Interface: "", Filters: []sensorlink.Filter{}})
	eventually(t, "every source closed", func() bool { return closes.Load() == opens.Load() })
	if bad.Load() {
		t.Error("a source was closed while a reader was still in Next")
	}
}

// A change of the machine's cards: the discovery card moves the membership and the reader beside the SPAN card, an address starts a
// new session, whose Engine knows the new addresses; a cable pulled is not such a change.
func TestCardChangeRestartsTheSession(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	cards := []Interface{
		{Kind: linkclass.Ethernet, Name: "eth0", MAC: pktgen.Box.String(), Link: true, Addresses: []netip.Prefix{netip.PrefixFrom(pktgen.BoxIP, 24)}, DefaultRoute: true, RouteMetric: 100},
		{Kind: linkclass.Ethernet, Name: "eth1", MAC: "02:00:00:00:00:02", Link: true},
		{Kind: linkclass.Ethernet, Name: "eth2", MAC: "02:00:00:00:00:03", Link: true, Addresses: []netip.Prefix{netip.MustParsePrefix("10.0.0.2/24")}},
	}
	set := func(f func()) { mu.Lock(); f(); mu.Unlock() }
	g := &fakeGroup{}
	lan := lanOpener()
	e := newRunEnv(t, sensorlink.Config{Interface: "eth1", Span: true, Filters: []sensorlink.Filter{}}, withDiscovery(g, lan), func(c *Config) {
		c.Interfaces = func(context.Context) ([]Interface, error) {
			mu.Lock()
			defer mu.Unlock()
			return slices.Clone(cards), nil
		}
	})
	e.start(t)
	eventually(t, "the first session", func() bool {
		return slices.Equal(lan.opens(), []string{"eth0"}) && slices.Equal(g.joined(), []string{"eth0"})
	})
	set(func() { cards[1].Link = false })
	quiet(t, 60*time.Millisecond)
	if len(e.src.opens()) != 1 {
		t.Fatalf("a cable pulled restarted the session: %v", e.src.opens())
	}
	set(func() { cards[0].DefaultRoute, cards[2].DefaultRoute, cards[2].RouteMetric = false, true, 50 })
	eventually(t, "the membership moved", func() bool { return slices.Equal(g.joined(), []string{"eth0", "eth2"}) && g.members() == 1 })
	// the reader beside the SPAN card follows the discovery card inside the session: the listened card's reader is not reopened
	eventually(t, "the discovery reader on the new card", func() bool { return slices.Equal(lan.opens(), []string{"eth0", "eth2"}) })
	if len(e.src.opens()) != 1 {
		t.Fatalf("the listened card was reopened for a move of the discovery card: %v", e.src.opens())
	}
	n := len(e.src.opens())
	set(func() { cards[0].Addresses = []netip.Prefix{netip.MustParsePrefix("192.168.10.9/24")} })
	eventually(t, "a new session for a new address", func() bool { return len(e.src.opens()) == n+1 })
	if c := e.lastDrops("capture_failed"); c != 0 {
		t.Errorf("capture_failed %d: a card change is no failure", c)
	}
}
