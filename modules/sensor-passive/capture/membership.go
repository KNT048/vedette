package capture

import (
	"context"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/knt048/vedette/core/linkclass"
	"github.com/knt048/vedette/core/localnet"
)

// The discovery membership (INV-1). An IGMP-snooping switch, the factory default of most managed switches, forwards a group's
// multicast only to the ports that asked for it, so a device that announces itself only to 239.255.255.250 (SSDP NOTIFY,
// WS-Discovery Hello/Bye; an HPE iLO is one) is never heard by a box that is not a member. The sensor joins that one group on
// the discovery card, the box's own card on the LAN: the kernel then sends the IGMP report to the switch and the querier,
// answers their queries, and sends the leave when the socket closes. Nothing is addressed to a device and nothing is sent on a
// SPAN card; the questions to the group are asker.go's.

// discoveryGroup is the one group the sensor joins: SSDP and WS-Discovery. 224.0.0.251 (mDNS) and the rest of 224.0.0.0/24
// are flooded by snooping switches (RFC 4541 2.1.2) and need no membership; other groups have no parser here.
var discoveryGroup = [4]byte{239, 255, 255, 250}

// Membership is this process's membership of the discovery group on one card. It is not a Source and has no way to send:
// Renew and Close only change the membership, and the kernel turns that into IGMP (INV-1).
type Membership interface {
	// Renew leaves and joins again on the same socket, so the kernel reports the membership again: on a LAN without an IGMP
	// querier nobody asks, and a snooping switch ages the port out (Junos 260 s). A second socket joining would send nothing:
	// the kernel reports only a group's first member and answers queries for the rest.
	Renew() error
	// Close ends the membership; the kernel sends the leave when it was the last member.
	Close() error
}

const (
	// readerAlive: the discovery card's capture counts as running while it received a frame this recently. A dead capture hears
	// no query and must not make a LAN that has a querier see a leave and a join every two minutes.
	readerAlive = 60 * time.Second
	// querierGone: no IGMP general query for this long means no querier (the default query interval is 125 s, RFC 2236/3376).
	querierGone = 150 * time.Second
	// renewEvery: the membership is reported again this often while no querier is heard, under the 260 s a snooping switch
	// keeps a port's membership without a report (Junos and RouterOS defaults).
	renewEvery = 120 * time.Second
)

// heardClock is what the Engines tell the Runner about the discovery card: when it last delivered a frame and when an IGMP
// general query was last heard on it. It outlives the Engines (a new session must not forget the querier). Unix nanoseconds, 0:
// never.
type heardClock struct{ frame, query atomic.Int64 }

func (h *heardClock) noteFrame(at time.Time) { h.frame.Store(at.UnixNano()) }
func (h *heardClock) noteQuery(at time.Time) { h.query.Store(at.UnixNano()) }

func (h *heardClock) times() (frame, query time.Time) {
	return unixNanoOrZero(h.frame.Load()), unixNanoOrZero(h.query.Load())
}

func unixNanoOrZero(n int64) time.Time {
	if n == 0 {
		return time.Time{}
	}
	return time.Unix(0, n)
}

// renewDue says whether the membership must be reported again: the discovery card's capture runs (a frame within readerAlive),
// no general query was heard for querierGone since the join or the last query, and the last report is renewEvery old. With a
// querier on the LAN it never is: the kernel answers each query by itself.
func renewDue(now, joined, renewed, lastFrame, lastQuery time.Time) bool {
	if lastFrame.IsZero() || now.Sub(lastFrame) > readerAlive {
		return false
	}
	quietSince := joined
	if lastQuery.After(quietSince) {
		quietSince = lastQuery
	}
	return now.Sub(quietSince) >= querierGone && now.Sub(renewed) >= renewEvery
}

// discoveryCard chooses the card the sensor holds the membership on and, with a SPAN card, also captures for discovery: the
// box's own link on the LAN, the one that holds its internal IPv4 address (core/localnet: RFC 1918 or 100.64/10), whatever the
// kernel says it is (a NIC, bond, team, bridge, VLAN, Open vSwitch port: Interface.Kind), so the sensor never joins a group on a
// provider's segment. Without SPAN it is the listened card, or, when that card holds no address (a port of br0, a bond slave),
// the first link above it (Interface.Master) that does. With SPAN it is never the SPAN card: of the other cards, the one with the
// lowest-metric default route (a tie: the wired one, else none); with no default route, the only wired card. Whether the card
// is under the SPAN card is not decided here: spanGuard decides that, from fresh reads. When there is none it says why, for the log.
func discoveryCard(st Settings, cards []Interface) (string, string) {
	if st.Interface == "" {
		return "", "no card is listened on"
	}
	if !st.Span {
		return addressLink(st.Interface, cards)
	}
	var cands []Interface
	for _, c := range cards {
		if c.Name != st.Interface && internalCard(c) {
			cands = append(cands, c)
		}
	}
	if len(cands) == 0 {
		return "", "no card but the SPAN card has an internal IPv4 address"
	}
	var routed []Interface
	for _, c := range cands {
		if !c.DefaultRoute {
			continue
		}
		switch {
		case len(routed) == 0 || c.RouteMetric < routed[0].RouteMetric:
			routed = []Interface{c}
		case c.RouteMetric == routed[0].RouteMetric:
			routed = append(routed, c)
		}
	}
	pool := routed
	if len(pool) == 0 {
		pool = cands
	}
	if len(routed) == 1 {
		return routed[0].Name, ""
	}
	var wired []string
	for _, c := range pool {
		if wiredCard(c) {
			wired = append(wired, c.Name)
		}
	}
	if len(wired) == 1 {
		return wired[0], ""
	}
	if len(routed) > 1 {
		return "", "several cards carry the default route with the same metric"
	}
	return "", "no default route and not exactly one wired card"
}

// maxAddressHops is how far up the masters of a listened port the address is looked for (port, bond, bridge, VLAN: four).
const maxAddressHops = 4

// addressLink is the link that holds the box's internal address for the listened card: the card itself, else the first link above
// it (Master, at most maxAddressHops) that does. A card that holds no address and has things built on it but is no port (the
// parent of VLAN links) has no unambiguous link above it.
func addressLink(card string, cards []Interface) (string, string) {
	by := map[string]Interface{}
	for _, c := range cards {
		by[c.Name] = c
	}
	cur, ok := by[card]
	if !ok {
		return "", "the listened card has no internal IPv4 address"
	}
	for hop := 0; hop <= maxAddressHops; hop++ {
		if internalCard(cur) {
			return cur.Name, ""
		}
		next, ok := by[cur.Master]
		if cur.Master == "" || !ok {
			break
		}
		cur = next
	}
	if c := by[card]; c.Upper && c.Master == "" {
		return "", "the listened card holds no address and links are built on it (VLANs): there is no one link to join on"
	}
	return "", "the listened card has no internal IPv4 address"
}

// internalCard: a card (the kernel says it reaches the wire, Interface.Kind) with an internal IPv4 address.
func internalCard(c Interface) bool {
	if c.Kind == linkclass.None {
		return false
	}
	for _, p := range c.Addresses {
		if localnet.Addr(p.Addr()) {
			return true
		}
	}
	return false
}

// wiredCard: not a Wi-Fi or mobile broadband card, by the kernel's facts (a Wi-Fi card has a wireless directory).
func wiredCard(c Interface) bool { return c.Kind != linkclass.Wireless }

// firstInternal is the card's first internal IPv4 address, for the log line.
func firstInternal(cards []Interface, name string) netip.Addr {
	for _, c := range cards {
		if c.Name != name {
			continue
		}
		for _, p := range c.Addresses {
			if localnet.Addr(p.Addr()) {
				return p.Addr()
			}
		}
	}
	return netip.Addr{}
}

// discovery is the Runner's membership (Runner.dmu).
type discovery struct {
	card            string
	index           int        // the card's index when it was joined (0: not known)
	m               Membership // nil: not a member
	joined, renewed time.Time
	said            string // what the log last said about the discovery card, so that it says it once per change

	asker      Asker      // the query socket (asker.go), nil while there is none
	askerAddr  netip.Addr // the address and card it is bound to
	askerCard  string
	askerSince time.Time // when it was opened
}

// setWant records the settings Run follows now; the membership follows them.
func (r *Runner) setWant(st Settings) { r.mu.Lock(); r.want = st; r.mu.Unlock() }

// tendDiscovery makes the membership match what Run follows and the machine's cards: joined on the discovery card while the module
// is on and a card is listened on, moved when that card changes, made again when it comes back with another kernel index, ended
// otherwise; renewed when no querier is heard. A settings change that keeps the card (other filters, SPAN on or off) keeps the
// membership. Called by Run when the settings change and by discoveryLoop every beat.
func (r *Runner) tendDiscovery(ctx context.Context) {
	if r.join == nil {
		return
	}
	r.dmu.Lock()
	defer r.dmu.Unlock()
	r.mu.Lock()
	st, off := r.want, r.off
	r.mu.Unlock()
	if off || st.Interface == "" {
		r.leaveLocked()
		r.disc.said = ""
		return
	}
	cards, err := r.ifaces(ctx)
	if err != nil {
		return // the list is read again at the next beat; the membership stays as it is
	}
	card, why := discoveryCard(st, cards)
	if card != "" {
		if g := r.guard(st, card); g != "" {
			card, why = "", g
		}
	}
	now := r.clock()
	if card == "" {
		r.leaveLocked()
		r.count("discovery_no_card")
		if r.disc.said != "none:"+why {
			r.disc.said = "none:" + why
			r.log.InfoContext(ctx, "sensor-passive: no discovery card, announcements a snooping switch forwards only to members are not heard", "reason", why)
		}
		return
	}
	index := cardIndex(cards, card)
	if r.disc.m != nil && r.disc.card == card && (index == 0 || r.disc.index == 0 || index == r.disc.index) {
		frame, query := r.heard.times()
		if renewDue(now, r.disc.joined, r.disc.renewed, frame, query) {
			if g := r.guard(st, card); g != "" { // right before the report goes out
				r.refuseLocked(ctx, g)
				return
			}
			if err := r.disc.m.Renew(); err != nil {
				r.count("discovery_failed")
				r.log.WarnContext(ctx, "sensor-passive: the discovery membership could not be renewed, joining again at the next beat", "card", card, "error", err)
				r.leaveLocked()
				return
			}
			r.disc.renewed = now
		}
		r.tendAskerLocked(ctx, cards)
		return
	}
	r.leaveLocked()
	if g := r.guard(st, card); g != "" { // right before the join
		r.refuseLocked(ctx, g)
		return
	}
	m, err := r.join(card)
	if err != nil {
		r.count("discovery_failed")
		if r.disc.said != "failed:"+card {
			r.disc.said = "failed:" + card
			r.log.WarnContext(ctx, "sensor-passive: cannot join the discovery group, will try again", "card", card, "error", err)
		}
		return
	}
	r.disc.card, r.disc.index, r.disc.m, r.disc.joined, r.disc.renewed = card, index, m, now, now
	r.tendAskerLocked(ctx, cards)
	if r.disc.said != "on:"+card {
		r.disc.said = "on:" + card
		r.log.InfoContext(ctx, "sensor-passive: discovery on the box's own card", "card", card, "address", firstInternal(cards, card).String())
	}
}

// refuseLocked ends the membership and the query socket because the SPAN guard refused, and says why once (Runner.dmu held).
func (r *Runner) refuseLocked(ctx context.Context, why string) {
	r.leaveLocked()
	r.count("discovery_no_card")
	if r.disc.said != "none:"+why {
		r.disc.said = "none:" + why
		r.log.InfoContext(ctx, "sensor-passive: no discovery card, announcements a snooping switch forwards only to members are not heard", "reason", why)
	}
}

// cardIndex is the kernel index the list gives the named card, 0 when it gives none. A membership is made on an index: the same
// name with another index is a card that went away and came back, and the membership must be made again.
func cardIndex(cards []Interface, name string) int {
	for _, c := range cards {
		if c.Name == name {
			return c.Index
		}
	}
	return 0
}

// leaveDiscovery ends the membership at once (module off, Run returning).
func (r *Runner) leaveDiscovery() {
	r.dmu.Lock()
	r.leaveLocked()
	r.dmu.Unlock()
}

func (r *Runner) leaveLocked() {
	r.closeAskerLocked()
	if r.disc.m != nil {
		_ = r.disc.m.Close()
	}
	r.disc.m, r.disc.card = nil, ""
}

// discoveryLoop tends the membership every beat until ctx ends, and ends it then.
func (r *Runner) discoveryLoop(ctx context.Context) {
	defer r.leaveDiscovery()
	if r.join == nil {
		return
	}
	t := time.NewTicker(r.beatEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			r.tendDiscovery(ctx)
		}
	}
}

// DiscoveryCard is the card the sensor would join the discovery group on for these settings and links, and why there is none: the
// rule of discoveryCard, before the SPAN guard (which reads the kernel at run time).
func DiscoveryCard(st Settings, cards []Interface) (card, why string) {
	return discoveryCard(st, cards)
}
