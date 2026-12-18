package capture

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/knt048/vedette/core/linkclass"
	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/core/sensorlink"
)

// Link is the sensor side of the protocol (sensor-protocol.md section 6, passive role). *sensorlink.Client implements it for
// the sensor binary; core's sensor-passive service implements it in process for the capture job that stays in core until SP-5.
// Errors are the Client's: a *sensorlink.Error is an answer of core (its Code says what), anything else is "no answer".
type Link interface {
	// Config is one long poll of GET /config.
	Config(ctx context.Context, etag string, wait time.Duration) (sensorlink.ConfigReply, error)
	// PostObservations makes one attempt to deliver one batch. The caller decides whether and how to retry.
	PostObservations(ctx context.Context, req *sensorlink.ObservationsRequest) (sensorlink.ObservationsReply, error)
	// PassiveHeartbeat sends one heartbeat.
	PassiveHeartbeat(ctx context.Context, hb *sensorlink.PassiveHeartbeat) (string, error)
}

// Config is what New needs. Link and Interfaces are required.
type Config struct {
	Link Link
	// Interfaces lists the cards of the machine the capture runs on. Their MACs and addresses are "the box itself" (INV-6),
	// and the list is what core is told in each heartbeat and what SetInterface may choose from (INV-9).
	Interfaces func(ctx context.Context) ([]Interface, error)
	// Open opens a Source for an interface name; default OpenLive. Tests pass a replay of a fixture.
	Open func(iface string) (Source, error)
	// Join makes the process a member of the discovery group on a card (INV-1, membership.go); the sensor binary passes
	// JoinDiscoveryGroup. nil: no membership (a replay, the tests that do not look at it).
	Join func(card string) (Membership, error)
	// OpenLAN opens the discovery card beside a SPAN card, for discovery only; the sensor binary passes OpenLAN. nil: with SPAN
	// only the SPAN card is read.
	OpenLAN func(card string) (Source, error)
	// OpenLLDP opens a bridge's uplink port for LLDP only (the sensor binary passes OpenLLDP): a bridge never forwards LLDP to
	// itself, and it is how the box's own switch is identified. nil: no such reader.
	OpenLLDP func(card string) (Source, error)
	// Links reads the kernel's lower links fresh, for the SPAN card guard (guard.go); the sensor binary passes a
	// *linkclass.Classifier. nil with a Join: the guard can show nothing, so with a SPAN card nothing is joined or asked.
	Links LinkFacts
	// OpenAsker opens the query socket of the discovery questions on a card's address (asker.go); the sensor binary passes
	// OpenAsker. nil: no question is asked.
	OpenAsker func(card string, addr netip.Addr) (Asker, error)
	// Meta receives SPAN metadata (the sensor binary: LinkMetadata). nil drops it.
	Meta    MetadataSink
	Clock   func() time.Time
	Log     *slog.Logger
	Version string // SemVer, goes into the heartbeat

	// FlushEvery, HeartbeatEvery and RetryEvery set the pace; zero means 5 s, 30 s and 5 s (the retry grows to 10 min while a
	// capture keeps failing). SummaryEvery is how often a changed drop summary is logged (5 min). ConfigWait is the long-poll
	// wait (25 s), ModuleOffEvery how often a module that is off is asked again (60 s), RetryAfterCap the longest pause a
	// Retry-After from core is allowed to impose (60 s; the cap exists so that tests need not wait seconds).
	FlushEvery, HeartbeatEvery, RetryEvery, SummaryEvery, ConfigWait, ModuleOffEvery, RetryAfterCap time.Duration
}

// Runner is the capture process: it asks core what to do, captures, and reports what it saw. Create it with New and call Run.
// Its memory is the whole queue: there is no disk queue.
type Runner struct {
	link     Link
	ifaces   func(context.Context) ([]Interface, error)
	open     func(string) (Source, error)
	openLAN  func(string) (Source, error)
	openLLDP func(string) (Source, error)
	links    LinkFacts
	join     func(string) (Membership, error)
	// the discovery questions (asker.go)
	openAsker func(string, netip.Addr) (Asker, error)
	askPort   atomic.Uint32 // the query socket's port, read by the Engines (0: none)
	askKick   chan struct{} // the query socket changed
	lastAsk   time.Time     // when the last round began (dmu)
	sent      sentLedger    // the IDs of the questions sent lately, read by the Engines (asked.go)
	meta      MetadataSink
	clock     func() time.Time
	log       *slog.Logger
	version   string
	epoch     string

	flushEvery, beatEvery, retryEvery, summaryEvery, configWait, offEvery, retryCap time.Duration

	devices *deviceBook // devices already reported: outlives the Engines (INV-6, SYS-6)
	heard   *heardClock // the discovery card's last frame and last IGMP query: outlives the Engines

	dmu  sync.Mutex // the membership (disc); taken before mu, never while mu is held
	disc discovery

	mu     sync.Mutex
	eng    *Engine          // the running capture, nil when idle
	capErr string           // why the capture on the chosen card does not run now (sensorlink.CaptureErrors), "" while it runs or none is wanted
	said   map[string]bool  // log lines already written once (sayOnce)
	totals map[string]int64 // counters of finished Engines and of the Runner itself
	seq    uint64           // last batch number handed out
	off    bool             // core said module_off: nothing runs until a config call says the module is on
	want   Settings         // what Run follows now (Interface "": nothing); the membership follows it
	cancel context.CancelCauseFunc

	// delivery state (the session goroutine only): a batch that failed poisonTries times in a row is split in half until the
	// item that makes it fail stands alone, see flush.
	failures   int
	holdUntil  time.Time
	retryAfter time.Duration // what core asked for in its last 429 or 503
	poison     batchKey
	poisonN    int
	batchMax   int // batch size while hunting; 0 means maxSubmitBatch. Back to 0 after any delivery
	sizeMax    int // batch size core said fits (413); stays for the life of the process
}

// New returns a Runner with a new epoch: every process start is a new one (sensor-protocol.md 6.2).
func New(cfg Config) (*Runner, error) {
	if cfg.Link == nil || cfg.Interfaces == nil {
		return nil, errors.New("capture: New needs a Link and Interfaces")
	}
	r := &Runner{link: cfg.Link, ifaces: cfg.Interfaces, open: cfg.Open, openLAN: cfg.OpenLAN, openLLDP: cfg.OpenLLDP, links: cfg.Links, join: cfg.Join, openAsker: cfg.OpenAsker, askKick: make(chan struct{}, 1), meta: cfg.Meta, clock: cfg.Clock, log: cfg.Log, version: cfg.Version,
		flushEvery: cfg.FlushEvery, beatEvery: cfg.HeartbeatEvery, retryEvery: cfg.RetryEvery, summaryEvery: cfg.SummaryEvery,
		configWait: cfg.ConfigWait, offEvery: cfg.ModuleOffEvery, retryCap: cfg.RetryAfterCap,
		devices: newDeviceBook(defaultLimits), heard: &heardClock{}, totals: map[string]int64{}}
	if r.links == nil {
		r.links = refusingLinks{}
	}
	if r.meta == nil {
		r.meta = NoMetadata{}
	}
	if r.clock == nil {
		r.clock = time.Now
	}
	if r.log == nil {
		r.log = slog.New(slog.DiscardHandler)
	}
	if r.open == nil {
		r.open = OpenLive
	}
	if r.version == "" {
		r.version = "0.0.0-dev"
	}
	r.flushEvery = orDefault(r.flushEvery, 5*time.Second)
	r.beatEvery = orDefault(r.beatEvery, DefaultHeartbeatEvery)
	r.retryEvery = orDefault(r.retryEvery, 5*time.Second)
	r.summaryEvery = orDefault(r.summaryEvery, 5*time.Minute)
	r.configWait = orDefault(r.configWait, sensorlink.DefaultWait)
	r.offEvery = orDefault(r.offEvery, 60*time.Second)
	r.retryCap = orDefault(r.retryCap, sensorlink.BackoffCap)
	var b [16]byte
	_, _ = rand.Read(b[:]) // crypto/rand.Read never fails (Go 1.24)
	r.epoch = hex.EncodeToString(b[:])
	return r, nil
}

func orDefault(d, def time.Duration) time.Duration {
	if d <= 0 {
		return def
	}
	return d
}

// Epoch is the epoch of this process (32 hex).
func (r *Runner) Epoch() string { return r.epoch }

var (
	errChanged    = errors.New("capture: settings changed")
	errStopped    = errors.New("capture: capture not wanted")
	errModuleOff  = errors.New("capture: module off")
	errBadFilters = errors.New("capture: filters cannot be read")
)

// ErrNoInterface is wrapped by an Open that cannot find the card it was asked for; the heartbeat then says no_interface.
var ErrNoInterface = errors.New("capture: no such network card on this machine")

// Run asks core for the configuration and follows it until ctx ends: it captures on the interface core names, with the filters
// core sends, and reports what it saw. It returns nil when ctx ends; an unreachable core is not an error (the capture goes
// on with the last configuration, and the batches wait their turn in memory).
//
//   - interface "" in the config: capture stops at once, no last flush (sensor-protocol.md 6.1);
//   - a different interface or filters: the old capture closes after a last flush, the new one opens;
//   - module_off (409) from any call: capture stops, the queue is dropped, no last flush (SYS-5); core is asked again
//     every minute;
//   - filters that cannot be read: no capture, counted as filters_invalid in the heartbeat.
//
// The discovery membership (membership.go) follows the same configuration, beside the capture: a SPAN card that fails, a filter
// edit or SPAN turned on or off leaves it as it is while the discovery card stays the same; module_off and interface "" end it at
// once.
//
// Run starts no goroutine that outlives it.
func (r *Runner) Run(ctx context.Context) error {
	r.setOn()
	defer r.leaveDiscovery()
	var wg sync.WaitGroup
	defer wg.Wait()
	hctx, stopBeats := context.WithCancel(ctx)
	defer stopBeats()
	wg.Add(3)
	go func() { defer wg.Done(); r.heartbeats(hctx) }()
	go func() { defer wg.Done(); r.discoveryLoop(hctx) }()
	go func() { defer wg.Done(); r.askLoop(hctx) }()

	var (
		etag    string
		cur     Settings
		started bool
		done    chan struct{} // closed when the session goroutine has returned
		bo      = sensorlink.NewBackoff(nil)
	)
	stopSession := func(cause error) {
		r.mu.Lock()
		cancel := r.cancel
		r.mu.Unlock()
		if cancel != nil {
			cancel(cause)
		}
		if done != nil {
			<-done
			done = nil
		}
		started = false
	}
	defer stopSession(errStopped)
	for ctx.Err() == nil {
		wasOff := r.isOff()
		rep, err := r.link.Config(ctx, etag, r.configWait)
		switch {
		case ctx.Err() != nil:
			return nil
		case isModuleOff(err):
			r.goOff()
			stopSession(errModuleOff)
			etag, cur = "", Settings{}
			r.setWant(cur)
			r.sleep(ctx, r.offEvery)
			continue
		case err != nil:
			r.log.WarnContext(ctx, "sensor-passive: no configuration from core, going on with the last one", "error", err)
			r.sleep(ctx, bo.Next())
			continue
		}
		bo.Reset()
		if wasOff {
			r.setOn()
		}
		if r.isOff() { // module_off came from another call while this poll was open: the reply says nothing, ask again
			stopSession(errModuleOff)
			etag, cur = "", Settings{}
			r.setWant(cur)
			continue
		}
		if rep.NotModified {
			continue
		}
		etag = rep.ETag
		want := settingsOf(rep.Config)
		if started && sameSettings(cur, want) {
			continue
		}
		switch {
		case !started:
		case want.Interface == "":
			stopSession(errStopped) // not wanted any more: no last flush
		default:
			stopSession(errChanged) // another card or other filters: the old capture says its last words
		}
		cur = want
		r.setWant(want)
		r.tendDiscovery(ctx)
		if want.Interface == "" {
			started = false
			continue
		}
		sctx, cancel := context.WithCancelCause(ctx)
		r.mu.Lock()
		r.cancel = cancel
		r.mu.Unlock()
		done = make(chan struct{})
		started = true
		go func(st Settings, done chan struct{}) {
			defer close(done)
			r.captureLoop(ctx, sctx, st)
		}(want, done)
	}
	return nil
}

func settingsOf(c sensorlink.Config) Settings {
	st := Settings{Interface: c.Interface, Span: c.Span, Extract: Extract{DNS: c.Extract.DNS, TLSSNI: c.Extract.SNI, HTTPHost: c.Extract.HTTP, Flows: c.Extract.Flows, Headers: c.Extract.Headers}}
	for _, f := range c.Filters {
		st.Filters = append(st.Filters, Filter{Type: f.Type, Value: f.Value})
	}
	return st
}

func sameSettings(a, b Settings) bool {
	return a.Interface == b.Interface && a.Span == b.Span && a.Extract == b.Extract && slices.Equal(a.Filters, b.Filters)
}

func isModuleOff(err error) bool {
	var e *sensorlink.Error
	return errors.As(err, &e) && e.Code == sensorlink.CodeModuleOff
}

func (r *Runner) isOff() bool { r.mu.Lock(); defer r.mu.Unlock(); return r.off }
func (r *Runner) setOn()      { r.mu.Lock(); r.off = false; r.mu.Unlock() }

// goOff records that core said module_off and ends the running capture and the membership at once, without a last flush.
func (r *Runner) goOff() {
	r.mu.Lock()
	r.off = true
	cancel := r.cancel
	r.mu.Unlock()
	if cancel != nil {
		cancel(errModuleOff)
	}
	r.leaveDiscovery()
}

func (r *Runner) sleep(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

// DefaultHeartbeatEvery is the heartbeat period when Config.HeartbeatEvery is zero; cmd/vedette-sensor's health check is tied to it.
const DefaultHeartbeatEvery = 30 * time.Second

// maxBackoff is the longest pause between two attempts to open a capture that keeps failing.
const maxBackoff = 10 * time.Minute

// backoff is the pause after the n-th failure in a row: base, 2*base, 4*base ... up to ten minutes. A card
// that is gone must not fill the log every few seconds.
func backoff(base time.Duration, n int) time.Duration {
	if n < 1 {
		n = 1
	}
	d := base
	for range min(n-1, 20) {
		d *= 2
		if d >= maxBackoff {
			return maxBackoff
		}
	}
	return min(d, maxBackoff)
}

// errCardsChanged ends a session whose own cards changed (an address, a MAC, the discovery card): the Engine's own addresses and
// networks (INV-6, onLink) and the card read beside a SPAN card are fixed per session, so a new one starts at once.
var errCardsChanged = errors.New("capture: the cards of the machine changed")

// captureLoop captures on one interface until sctx ends, starting a new session when the cards change and retrying with a
// growing pause when the cards cannot be listed. pctx is the process context: a session that ends because pctx did writes nothing
// more.
func (r *Runner) captureLoop(pctx, sctx context.Context, st Settings) {
	defer r.setCaptureErr("") // the session is over: a new one (another card, other filters, none) says its own; Run waits for this before it starts one
	failures := 0
	for sctx.Err() == nil {
		err := r.session(pctx, sctx, st)
		switch {
		case err == nil: // the recording ended: nothing more until the settings change
			<-sctx.Done()
		case sctx.Err() != nil:
		case errors.Is(err, errCardsChanged):
			failures = 0
			r.log.InfoContext(sctx, "sensor-passive: the cards of the machine changed, capturing again", "interface", st.Interface)
		case errors.Is(err, errBadFilters):
			r.setCaptureErr(sensorlink.CaptureFiltersInvalid)
			r.count("filters_invalid")
			r.log.ErrorContext(sctx, "sensor-passive: the filters from core cannot be read, not capturing", "error", err)
			<-sctx.Done() // nothing to retry: only a new configuration helps
		default:
			failures++
			r.setCaptureErr(captureReason(err))
			r.count("capture_failed")
			wait := backoff(r.retryEvery, failures)
			r.log.WarnContext(sctx, "sensor-passive: capture stopped, will retry", "interface", st.Interface, "retry_in", wait.String(), "error", err)
			r.sleep(sctx, wait)
		}
	}
}

// session is one Engine and its readers, until sctx ends, the recording ends or the machine's cards change. The listened card
// has a reader; with SPAN the discovery card has one too (OpenLAN), each with its own open and retry: either may fail without
// ending the other or the session. Both hand their frames to the one Engine, so a frame heard on both cards is one observation.
// The session's own goroutine flushes; it closes nothing while a reader may still be in Next (each reader closes its source).
func (r *Runner) session(pctx, sctx context.Context, st Settings) error {
	ifaces, err := r.ifaces(sctx)
	if err != nil {
		return fmt.Errorf("list interfaces: %w", err)
	}
	var macs []string
	var ips []netip.Addr
	var nets []netip.Prefix
	for _, i := range ifaces { // every link of the machine is "the box itself" (INV-6): ports, parents, VLANs and bridges too
		macs = append(macs, i.MAC)
		if i.Kind == linkclass.None && i.ContainerSide {
			continue // a container bridge's address is not the box's address on the LAN: a router may hold 172.17.0.1
		}
		for _, p := range i.Addresses {
			ips = append(ips, p.Addr())
			nets = append(nets, p) // and its networks are the box's link (Engine.onLink): a SPAN card has none, its sibling card has
		}
	}
	eng, err := newEngine(engineConfig{Clock: r.clock, Span: st.Span, Extract: st.Extract, Filters: st.Filters, OwnMACs: macs, OwnIPs: ips,
		OwnPrefixes: nets, Devices: r.devices, Heard: r.heard, AskPort: &r.askPort, Asked: &r.sent})
	if err != nil {
		return fmt.Errorf("%w: %w", errBadFilters, err)
	}
	r.setEngine(eng)
	defer func() {
		r.setEngine(nil)
		r.mergeCounters(eng)
	}()

	rctx, stopReaders := context.WithCancel(sctx)
	var wg sync.WaitGroup
	ended := make(chan error, 1) // the listened card's reader: io.EOF when a recording is over
	kick := make(chan struct{}, 1)
	wg.Go(func() { ended <- r.read(rctx, st.Interface, r.open, eng, sideReader{}, kick) })
	wg.Go(func() { r.tendSide(rctx, st, eng, kick) })
	err = r.flushLoop(sctx, eng, ended, kick, cardsKey(ifaces))
	stopReaders()
	wg.Wait()

	cause := context.Cause(sctx)
	switch {
	case pctx.Err() != nil || errors.Is(cause, errModuleOff) || errors.Is(cause, errStopped):
		return pctx.Err() // module off, shutdown, or "do not capture": no final flush, nothing is written after that (SYS-5)
	case errors.Is(cause, errChanged):
		r.flush(pctx, eng, true)
		return nil
	case errors.Is(err, io.EOF):
		r.flush(sctx, eng, true)
		return nil
	case errors.Is(err, errCardsChanged):
		r.flush(sctx, eng, true)
	}
	return err
}

func (r *Runner) linksOrRefuse() LinkFacts {
	if r.links == nil {
		return refusingLinks{}
	}
	return r.links
}

// sideReader is a reader beside the listened card's: the discovery card read ALLMULTI with the discovery filter beside a SPAN
// card, or a bridge's uplink port read for LLDP only. Its failures count lan_capture_failed and never touch capture_error, the
// listened card's health; its kernel drops are lan_kernel_dropped (summed over the side readers). mark: its frames are Packet.Lan.
type sideReader struct {
	mark bool
	note func(total uint64)
}

// sideDrops sums the kernel drops of the side readers into the one lan_kernel_dropped number.
type sideDrops struct {
	eng *Engine
	mu  sync.Mutex
	per map[string]uint64
}

func (d *sideDrops) note(key string) func(uint64) {
	return func(total uint64) {
		d.mu.Lock()
		defer d.mu.Unlock()
		d.per[key] = total
		var sum uint64
		for _, v := range d.per {
			sum += v
		}
		d.eng.NoteLANKernelDrops(sum)
	}
}

// tendSide keeps the readers beside the listened card in step with what sideReaders wants, from inside the session: one that is no
// longer wanted is closed, a new one is opened, each with its own open and retry. A look that fails (the kernel's lower links
// cannot be read for a moment) wants none: the readers close and open again at the next beat, and the capture session, with
// the listened card's reader, is never restarted for it. Whether anything is sent is the guard's own answer, asked where the
// sending is.
func (r *Runner) tendSide(ctx context.Context, st Settings, eng *Engine, kick chan<- struct{}) {
	type run struct {
		cancel context.CancelFunc
		done   chan struct{}
	}
	running := map[lanReader]run{}
	drops := &sideDrops{eng: eng, per: map[string]uint64{}}
	stop := func(rd lanReader) {
		x := running[rd]
		x.cancel()
		<-x.done
		delete(running, rd)
	}
	defer func() {
		for rd := range running {
			stop(rd)
		}
	}()
	step := func() {
		cards, err := r.ifaces(ctx)
		if err != nil {
			return // the readers stay as they are until the list can be read
		}
		want := r.sideReaders(st, cards)
		for rd := range running {
			if !slices.Contains(want, rd) {
				stop(rd)
			}
		}
		for _, rd := range want {
			if _, ok := running[rd]; ok {
				continue
			}
			open := r.openLAN
			if rd.lldp {
				open = r.openLLDP
			}
			rc, cancel := context.WithCancel(ctx)
			done := make(chan struct{})
			running[rd] = run{cancel, done}
			side := sideReader{mark: st.Span, note: drops.note(rd.card)} // beside a SPAN card these frames feed discovery only
			go func() {
				defer close(done)
				_ = r.read(rc, rd.card, open, eng, side, kick)
			}()
		}
	}
	step()
	t := time.NewTicker(r.beatEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			step()
		}
	}
}

// lanReader is one reader beside the listened card (sideReader's card and mode).
type lanReader struct {
	card string
	lldp bool // read for LLDP only (a bridge's uplink port), else the discovery card read for discovery
}

// maxLLDPReaders is how many uplink ports of a bridge are read for LLDP, by name order.
const maxLLDPReaders = 2

// sideReaders are the readers beside the listened card, in this order: the discovery card beside a SPAN card (OpenLAN), then
// the uplink ports of a bridge in the discovery card's chain (OpenLLDP). Every one passes the SPAN guard.
func (r *Runner) sideReaders(st Settings, cards []Interface) []lanReader {
	card, _ := discoveryCard(st, cards)
	if card == "" || r.guard(st, card) != "" {
		return nil
	}
	var out []lanReader
	if st.Span && r.openLAN != nil {
		out = append(out, lanReader{card: card})
	}
	if r.openLLDP == nil {
		return out
	}
	ch, err := r.linksOrRefuse().Chain(card)
	if err != nil {
		return out
	}
	n := 0
	for _, port := range ch.Uplinks { // sorted by name
		if port == st.Interface || port == card || r.guard(st, port) != "" {
			continue // the listened card already reads it; the SPAN card is never read here
		}
		if n++; n > maxLLDPReaders {
			r.sayOnce("lldp:"+card, card)
			break
		}
		out = append(out, lanReader{card: port, lldp: true})
	}
	return out
}

// cardsKey is what a session depends on in the card list: every card's MAC, addresses and master (the box itself). The link state
// is not in it: a cable pulled and plugged again is the same session. A link that is not a card (a container bridge, a veth) is not
// in it: containers coming and going do not restart the capture. Neither is the SPAN guard's verdict or the readers beside the
// listened card: they follow the kernel inside the session (tendSide), so a failed read never restarts the listened card's reader.
func cardsKey(cards []Interface) string {
	var b strings.Builder
	for _, c := range cards {
		if c.Kind == linkclass.None {
			continue
		}
		b.WriteString(c.Name + "|" + strings.ToLower(c.MAC) + "|" + c.Master)
		for _, p := range c.Addresses {
			b.WriteString("|" + p.String())
		}
		b.WriteString(";")
	}
	return b.String()
}

// flushLoop is the session's own goroutine: it flushes every FlushEvery and when a reader says the queue holds a full batch,
// logs the drop summary, and ends the session when the listened card's recording ends or the machine's cards change (read
// every beat). It returns nil when sctx ends.
func (r *Runner) flushLoop(sctx context.Context, eng *Engine, ended <-chan error, kick <-chan struct{}, cards string) error {
	tick := time.NewTicker(min(r.flushEvery, flushTick))
	defer tick.Stop()
	now := r.clock()
	lastFlush, lastSummary, lastCards := now, now, now
	var logged map[string]uint64
	for {
		select {
		case <-sctx.Done():
			return nil
		case err := <-ended:
			return err
		case <-kick:
		case <-tick.C:
		}
		now = r.clock()
		if eng.Pending() >= maxSubmitBatch || now.Sub(lastFlush) >= r.flushEvery {
			r.flush(sctx, eng, false)
			lastFlush = now
		}
		if now.Sub(lastSummary) >= r.summaryEvery {
			lastSummary = now
			if c := eng.Counters(); len(c) > 0 && !maps.Equal(c, logged) { // only when something changed
				r.log.InfoContext(sctx, "sensor-passive: packets dropped or ignored since the capture started", "counters", c)
				logged = c
			}
		}
		if now.Sub(lastCards) >= r.beatEvery {
			lastCards = now
			if c, err := r.ifaces(sctx); err == nil && cardsKey(c) != cards {
				return errCardsChanged
			}
		}
	}
}

func (r *Runner) setEngine(e *Engine) {
	r.mu.Lock()
	r.eng = e
	r.mu.Unlock()
}

func (r *Runner) setCaptureErr(code string) {
	r.mu.Lock()
	r.capErr = code
	r.mu.Unlock()
}

// captureReason maps an error that stopped the capture to the reason the heartbeat carries (sensorlink.CaptureErrors): the error's
// text never leaves the sensor, it is in the sensor's log.
func captureReason(err error) string {
	switch {
	case errors.Is(err, os.ErrPermission): // EPERM, EACCES: no CAP_NET_RAW (a rootless container)
		return sensorlink.CaptureNoPermission
	case errors.Is(err, ErrNoInterface):
		return sensorlink.CaptureNoInterface
	}
	return sensorlink.CaptureFailed
}

// mergeCounters adds the counters of a finished Engine to the totals the heartbeat reports.
func (r *Runner) mergeCounters(e *Engine) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for k, v := range e.Counters() {
		r.totals[k] += int64(v) //nolint:gosec // a packet count does not reach 2^63
	}
}

// count adds one to a counter of the Runner itself (what happens outside any Engine).
// sayOnce logs the many-ports line once per bridge (a verdict that is repeated at every beat is said once).
func (r *Runner) sayOnce(key, bridge string) {
	r.mu.Lock()
	again := r.said[key]
	if r.said == nil {
		r.said = map[string]bool{}
	}
	r.said[key] = true
	r.mu.Unlock()
	if !again {
		r.log.Info("sensor-passive: more than two uplink ports under the bridge, LLDP is read on the first two by name", "bridge", bridge)
	}
}

func (r *Runner) count(why string) {
	r.mu.Lock()
	r.totals[why]++
	r.mu.Unlock()
}

// counters is every counter since the process started: finished Engines, the Runner, and the Engine that runs now.
func (r *Runner) counters() map[string]int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := maps.Clone(r.totals)
	if r.eng != nil {
		for k, v := range r.eng.Counters() {
			out[k] += int64(v) //nolint:gosec // see mergeCounters
		}
	}
	return out
}

func (r *Runner) nextSeq() uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.seq++
	return r.seq
}

// flushTick is how often the session looks whether a flush is due (FlushEvery, when shorter).
const flushTick = 250 * time.Millisecond

// degradedOnce makes the log line about a source that works below its best appear once per process, not once per capture session.
var degradedOnce sync.Once

// read opens a card and hands every frame to the Engine until ctx ends, opening it again with a growing pause when it cannot
// be opened or fails (5 s ... 10 min; a source that had delivered frames starts the pause over). It returns io.EOF when a
// recording ends, else nil. side is set for a reader beside the listened card (sideReader).
func (r *Runner) read(ctx context.Context, card string, open func(string) (Source, error), eng *Engine, side sideReader, kick chan<- struct{}) error {
	lan := side.note != nil
	failures := 0
	var before uint64 // kernel drops of the sources this reader closed: the Engine lives across reopenings
	for ctx.Err() == nil {
		src, err := open(card)
		if err == nil {
			if !lan {
				r.setCaptureErr("") // the card is open: the capture runs
			}
			var got bool
			got, before, err = r.drain(ctx, src, eng, side, before, kick)
			_ = src.Close() // after Next returned, in this goroutine: no other call can be using the descriptor
			switch {
			case ctx.Err() != nil:
				return nil
			case errors.Is(err, io.EOF):
				if lan {
					return nil // a recording of the discovery card ended: the session goes on
				}
				return io.EOF
			}
			if got { // a capture that worked for a while and then failed is a new failure, not the next of a series
				failures = 0
			}
		}
		failures++
		wait := backoff(r.retryEvery, failures)
		if lan {
			r.count("lan_capture_failed")
			r.log.WarnContext(ctx, "sensor-passive: discovery capture beside the SPAN card stopped, will retry", "interface", card, "retry_in", wait.String(), "error", err)
		} else {
			r.setCaptureErr(captureReason(err))
			r.count("capture_failed")
			r.log.WarnContext(ctx, "sensor-passive: capture stopped, will retry", "interface", card, "retry_in", wait.String(), "error", err)
		}
		r.sleep(ctx, wait)
	}
	return nil
}

// drain hands the frames of one open source to the Engine until ctx ends or the source fails or ends. It reports whether any
// frame came, and the kernel's drop total of this reader so far (before plus this source's).
func (r *Runner) drain(ctx context.Context, src Source, eng *Engine, side sideReader, before uint64, kick chan<- struct{}) (bool, uint64, error) {
	lan := side.note != nil
	kd, _ := src.(KernelDropper)
	if dg, ok := src.(Degrader); ok {
		if err := dg.Degraded(); err != nil {
			degradedOnce.Do(func() { r.log.WarnContext(ctx, "sensor-passive: capture works without an optimisation", "error", err) })
		}
	}
	total := before
	noteKernel := func() {
		if kd == nil {
			return
		}
		total = before + kd.KernelDrops()
		if lan {
			side.note(total)
		} else {
			eng.NoteKernelDrops(total)
		}
	}
	got := false
	lastNote := r.clock()
	pf, _ := src.(portFilter)
	var filtered uint16 // the query port the source's filter keeps: none when it opens
	for {
		if pf != nil {
			if port := r.queryPort(); port != filtered {
				if err := pf.SetAskPort(port); err != nil {
					noteKernel()
					return got, total, err // opened again after a pause, and the port named again
				}
				filtered = port
			}
		}
		p, err := src.Next(ctx)
		switch {
		case err == nil:
			p.Lan = side.mark
			eng.Handle(p)
			got = true
			if eng.Pending() >= maxSubmitBatch {
				select {
				case kick <- struct{}{}:
				default:
				}
			}
		case errors.Is(err, ErrIdle):
		case errors.Is(err, ErrDropped):
			eng.CountDrop("unusable_record")
		case ctx.Err() != nil:
			noteKernel()
			return got, total, nil
		default:
			noteKernel()
			return got, total, err // io.EOF ends a recording; anything else is a failure
		}
		if now := r.clock(); now.Sub(lastNote) >= r.flushEvery {
			noteKernel()
			lastNote = now
		}
	}
}

// queryPort is the query socket's port, 0 while there is none.
func (r *Runner) queryPort() uint16 {
	p := r.askPort.Load()
	if p > math.MaxUint16 {
		return 0
	}
	return uint16(p)
}

// maxSubmitBatch is the most items one batch of the protocol carries (sensor-protocol.md section 9).
const maxSubmitBatch = sensorlink.MaxItems

// outcome is what became of one attempt to deliver a batch.
type outcome int

const (
	delivered outcome = iota // core took it; the items it rejected were dropped
	retry                    // core could not take it now (rate limit, updating, unreachable): same items again later, no blame
	busy                     // 503 store_busy: the same, and the only answer that may be about one item of the batch
	tooLarge                 // 413: send fewer
	dropped                  // core refused the batch for good (400 and the like): it was dropped and counted
	wentOff                  // module_off: stop, nothing is sent any more
)

// flush sends what the Engine collected: observations to core (batch by batch, each with its seq) and metadata to the
// MetadataSink. When core cannot be reached the observations go back to the Engine and the next try waits (back-off); a
// batch that keeps failing is split until the item that makes it fail stands alone and is dropped (the poison hunt); items
// core rejects are dropped one by one and never offered again. A final flush (the recording ended, the settings
// changed) tries once and forgets what fails.
func (r *Runner) flush(ctx context.Context, eng *Engine, final bool) {
	if !final && r.clock().Before(r.holdUntil) {
		return
	}
	obs, meta := eng.Drain(r.clock(), final)
	for len(obs) > 0 {
		n := min(len(obs), maxSubmitBatch)
		if r.sizeMax > 0 {
			n = min(n, r.sizeMax)
		}
		if r.batchMax > 0 {
			n = min(n, r.batchMax)
		}
		res := r.deliver(ctx, eng, obs[:n])
		switch res {
		case delivered:
			r.batchMax = 0 // the hunt is over: whatever failed is behind us
			r.poisonN = 0
			obs = obs[n:]
			continue
		case dropped:
			obs = obs[n:]
			continue
		case wentOff:
			return // the queue is dropped with the Engine
		case tooLarge:
			if n > 1 {
				r.sizeMax = max(1, n/2) // the same items again, in smaller batches
				continue
			}
			r.dropBatch(ctx, eng, obs[:1], "a single observation is over the size limit")
			obs = obs[1:]
			continue
		}
		if ctx.Err() != nil { // cut by shutdown: nothing is wrong with core
			eng.Requeue(obs)
			return
		}
		// Only a 503 store_busy can be about the items, and only while core answers a heartbeat (its store takes a write) at this moment: a
		// rate limit, an update window, a certificate being rotated or no answer at all say nothing about any item.
		if res == busy && !final && r.coreTakesWrites(ctx) && r.poisoned(obs[:n]) {
			if n > 1 {
				r.batchMax = max(1, n/2)
				r.failures = 0 // a split is a new attempt with smaller batches: the pause starts over, the hunt must not crawl
			} else {
				r.dropPoison(ctx, eng, obs[0])
				obs = obs[1:]
				continue
			}
		}
		r.holdOff(ctx, eng, obs, final)
		break
	}
	if len(obs) == 0 {
		r.failures, r.holdUntil, r.poisonN, r.batchMax, r.retryAfter = 0, time.Time{}, 0, 0, 0
	}
	// All of a flush's metadata goes to the sink in one call. The sink must not wait for the network here (this is the capture
	// loop): LinkMetadata only queues, and its own goroutine posts at its own pace.
	if len(meta) > 0 {
		if err := r.meta.Metadata(ctx, r.nextSeq(), meta); err != nil {
			eng.CountDrop("metadata_failed")
			r.log.WarnContext(ctx, "sensor-passive: metadata not delivered", "error", err)
		}
	}
}

// holdOff handles observations core could not take for a reason that is not about them (busy, failing, unreachable): they go
// back to the Engine and are sent again as a whole after a pause that doubles with every failure in a row (at least what core
// asked for in Retry-After, at most retryCap). When this was the final flush there is no later, so they are forgotten and counted.
func (r *Runner) holdOff(ctx context.Context, eng *Engine, obs []observe.Observation, final bool) {
	r.failures++
	if final {
		eng.Unmark(obs)
		for range obs {
			eng.CountDrop("observation_failed")
		}
		return
	}
	eng.Requeue(obs)
	wait := min(backoff(r.flushEvery, r.failures), maxDeliverPause)
	wait = max(wait, min(r.retryAfter, r.retryCap))
	r.holdUntil = r.clock().Add(wait)
	r.log.WarnContext(ctx, "sensor-passive: core did not take the observations, will retry", "count", len(obs), "retry_in", wait.String())
}

// poisonTries is how many times in a row the same batch may fail before it is split in half.
const poisonTries = 3

// batchKey tells whether the batch that failed now is the one that failed before: its size and its two ends.
type batchKey struct {
	n           int
	first, last observe.Observation
}

// poisoned records a failure of batch and reports whether it is the poisonTries-th in a row of this same batch.
func (r *Runner) poisoned(batch []observe.Observation) bool {
	k := batchKey{n: len(batch), first: batch[0], last: batch[len(batch)-1]}
	if k != r.poison {
		r.poison, r.poisonN = k, 0
	}
	r.poisonN++
	if r.poisonN < poisonTries {
		return false
	}
	r.poisonN = 0
	return true
}

// dropPoison forgets one observation that keeps core from taking whatever batch it is in, and counts it.
func (r *Runner) dropPoison(ctx context.Context, eng *Engine, o observe.Observation) {
	eng.Unmark([]observe.Observation{o})
	eng.Delivered([]observe.Observation{o})
	eng.CountDrop("observation_failed")
	r.batchMax = 0
	r.log.WarnContext(ctx, "sensor-passive: an observation made every batch fail and was dropped", "field", o.Field)
}

// maxDeliverPause is the longest pause between two tries to hand observations to a failing core.
const maxDeliverPause = time.Minute

// coreTakesWrites says whether core answers and its store accepts a write: a heartbeat is a write there. It tells an item that
// makes a batch fail from a store that fails for everything.
func (r *Runner) coreTakesWrites(ctx context.Context) bool {
	return r.sendHeartbeat(ctx) == nil
}

// deliver makes one attempt to deliver batch under a seq of its own. Every attempt has a new seq: the batch of the next
// attempt may be another set of items, and core drops a seq it has already seen (a repeated seq with other items would
// lose them). Items core rejects are dropped and counted; they stay marked as sent, so they are not offered again for
// fifteen minutes.
func (r *Runner) deliver(ctx context.Context, eng *Engine, batch []observe.Observation) outcome {
	rep, err := r.link.PostObservations(ctx, buildRequest(r.epoch, r.nextSeq(), batch))
	if err == nil {
		seen := map[int]bool{}
		later := map[int]bool{} // rejected for want of budget: not wrong, only too many; it may come again
		for _, rj := range rep.Rejected {
			if rj.Index < 0 || rj.Index >= len(batch) || seen[rj.Index] {
				continue
			}
			seen[rj.Index] = true
			later[rj.Index] = rj.Code == "budget_exhausted"
			if isLocation(batch[rj.Index].Field) { // an older core does not know the LOCATION field either
				eng.CountDrop("upnp_rejected")
			} else if isSays(batch[rj.Index].Field) { // an older core does not know the says fields: invalid_item, counted apart
				eng.CountDrop("says_rejected")
			} else {
				eng.CountDrop("observation_rejected")
			}
			r.log.WarnContext(ctx, "sensor-passive: core rejected an observation, dropped", "field", batch[rj.Index].Field, "reason", rj.Code)
		}
		var done, again []observe.Observation
		for i, o := range batch {
			if later[i] {
				again = append(again, o)
			} else {
				done = append(done, o)
			}
		}
		eng.Delivered(done) // a vendor row refused for good is no longer owed...
		eng.Unmark(again)   // ...but one that only met a budget still is, and may be offered again
		return delivered
	}
	var e *sensorlink.Error
	switch {
	case ctx.Err() != nil:
		return retry
	case isModuleOff(err):
		r.goOff()
		return wentOff
	case errors.As(err, &e):
		switch {
		case e.Status == 413:
			return tooLarge
		case e.Status == 429 || e.Status == 503 || e.Status == 426 || e.Code == sensorlink.CodeCertRetired:
			r.retryAfter = e.RetryAfter
			r.log.WarnContext(ctx, "sensor-passive: core did not take the observations", "count", len(batch), "code", e.Code, "status", e.Status)
			if e.Code == sensorlink.CodeStoreBusy { // 503 not_ready is core not knowing enough yet, never an item
				return busy
			}
			return retry
		}
		r.dropBatch(ctx, eng, batch, fmt.Sprintf("core answered %d %s", e.Status, e.Code))
		return dropped
	}
	r.log.WarnContext(ctx, "sensor-passive: observations not delivered", "count", len(batch), "error", err)
	return retry
}

// dropBatch gives up on a batch core refused for good (OTLP: no retry): counted, and marked as delivered so that the vendor
// debt of its devices does not keep them queued for ever.
func (r *Runner) dropBatch(ctx context.Context, eng *Engine, batch []observe.Observation, why string) {
	for range batch {
		eng.CountDrop("batch_dropped")
	}
	eng.Delivered(batch)
	r.log.WarnContext(ctx, "sensor-passive: a batch was dropped", "count", len(batch), "why", why)
}

func buildRequest(epoch string, seq uint64, batch []observe.Observation) *sensorlink.ObservationsRequest {
	req := &sensorlink.ObservationsRequest{Epoch: epoch, Seq: int64(seq), Items: make([]sensorlink.ObservationItem, 0, len(batch))} //nolint:gosec // seq counts batches, not near 2^63
	for _, o := range batch {
		it := sensorlink.ObservationItem{MAC: o.AssetHint.MAC, Field: string(o.Field), Value: o.Value, Confidence: o.Confidence, SeenAt: o.SeenAt.UTC()}
		if o.AssetHint.IP.IsValid() {
			it.IP = o.AssetHint.IP.String()
		}
		req.Items = append(req.Items, it)
	}
	return req
}

// heartbeats sends one at once and then one per beat, while the module is on.
func (r *Runner) heartbeats(ctx context.Context) {
	for ctx.Err() == nil {
		if !r.isOff() {
			if err := r.sendHeartbeat(ctx); err != nil && ctx.Err() == nil && !isModuleOff(err) {
				r.log.WarnContext(ctx, "sensor-passive: heartbeat not delivered", "error", err)
			}
		}
		r.sleep(ctx, r.beatEvery)
	}
}

func (r *Runner) sendHeartbeat(ctx context.Context) error {
	hb, err := r.heartbeat(ctx)
	if err != nil {
		return err
	}
	if _, err := r.link.PassiveHeartbeat(ctx, hb); err != nil {
		if isModuleOff(err) {
			r.goOff()
		}
		return err
	}
	return nil
}

// listed says whether a card is in the heartbeat: not an address-less card that has something built on it (a bridge or bond port, a
// VLAN's parent). Without a host core then cannot offer such a card to listen on or to be the SPAN card; one that holds an address,
// or a card nothing is built on, stays. The sensor already listens on a stored port (a stored choice always wins).
func listed(i Interface) bool { return len(i.Addresses) > 0 || !i.Upper }

// heartbeat builds what core is told every 30 s: the cards of this machine, the SPAN measurement, the counters (sensor-protocol.md 6.3).
func (r *Runner) heartbeat(ctx context.Context) (*sensorlink.PassiveHeartbeat, error) {
	ifaces, err := r.ifaces(ctx)
	if err != nil {
		return nil, fmt.Errorf("list interfaces: %w", err)
	}
	hb := &sensorlink.PassiveHeartbeat{Version: r.version, Interfaces: []sensorlink.HeartbeatIface{}, Drops: map[string]int64{}, Headers: true}
	for _, i := range ifaces {
		if len(hb.Interfaces) == sensorlink.MaxHeartbeatIfaces {
			break
		}
		if i.Kind == linkclass.None || !listed(i) || !sensorlink.ValidIfaceName(i.Name) || !sensorlink.ValidMAC(strings.ToLower(i.MAC)) {
			continue
		}
		hi := sensorlink.HeartbeatIface{Name: i.Name, MAC: strings.ToLower(i.MAC), Link: i.Link, IPv4: []string{}}
		for _, p := range i.Addresses {
			if p.Addr().Is4() && len(hi.IPv4) < sensorlink.MaxHeartbeatPrefixes {
				hi.IPv4 = append(hi.IPv4, p.String())
			}
		}
		hb.Interfaces = append(hb.Interfaces, hi)
	}
	now := r.clock()
	r.mu.Lock()
	eng := r.eng
	hb.CaptureError = r.capErr
	r.mu.Unlock()
	if eng != nil {
		pps, others, last := eng.Stats(now)
		hb.Span.PPS, hb.Span.OtherMACs = int64(pps), int64(others)
		if !last.IsZero() {
			l := last.UTC()
			hb.Span.LastPacketAt = &l
		}
		hb.DevicesSeen = int64(eng.DevicesSeen(now))
	}
	for k, v := range r.counters() {
		if sensorlink.ValidDropKey(k) {
			hb.Drops[k] = v
		}
	}
	return hb, nil
}
