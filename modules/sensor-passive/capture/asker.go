package capture

import (
	"context"
	"net/netip"
	"time"
)

// The discovery questions (INV-1). A device that announces itself only every ten minutes (an iLO: SSDP NOTIFY every 600 s)
// answers a search at once, so the sensor asks the discovery group on the discovery card, as Windows network discovery and media
// and printer apps do: two SSDP M-SEARCH for upnp:rootdevice, 5 s apart, once every 30 minutes. A question goes to the group,
// never to a device, and never on a SPAN card. The answers come back by unicast to the query socket's port and are read only
// through the capture (Engine.searchAnswer); the socket itself is never read.

// Asker is the query socket on the discovery card: bound to the card's address and an ephemeral port, never read, and kept open
// for as long as the membership so that a late answer never meets a closed port (which would make the kernel send an ICMP
// port-unreachable to the device).
type Asker interface {
	// Port is the socket's port: answers go there.
	Port() uint16
	// Ask sends the one search message (searchMessage) to 239.255.255.250:1900, with TTL 1 and no loopback.
	Ask() error
	// Close closes the socket.
	Close() error
}

// searchMessage is the only datagram the sensor sends: one SSDP search for root devices. ST upnp:rootdevice and not ssdp:all: an
// iLO answers only the first, and ssdp:all draws one answer per device, embedded device and service. MX 2: answers spread over
// two seconds. No USER-AGENT.
// A constant: nothing can change it at run time.
const searchMessage = "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: upnp:rootdevice\r\n\r\n"

const (
	askFirstAfter = time.Minute      // the first round waits this long after the query socket opens (a process that crash-loops asks nothing)
	askEvery      = 30 * time.Minute // then one round every 30 minutes
	askFloor      = 5 * time.Minute  // and, within one process, never two rounds closer than this, whatever happens to the membership or the settings
	askGap        = 5 * time.Second  // the second search of a round (UDP may lose one; two answers 2 s or more apart confirm a new MAC)
)

// nextAskLocked is when the next round is due, false while there is no query socket (Runner.dmu held).
func (r *Runner) nextAskLocked() (time.Time, bool) {
	if r.disc.asker == nil {
		return time.Time{}, false
	}
	if !r.lastAsk.IsZero() && !r.disc.askerSince.After(r.lastAsk) {
		return r.lastAsk.Add(askEvery), true
	}
	due := r.disc.askerSince.Add(askFirstAfter) // a new socket (start, module on again, a new card or address)
	if !r.lastAsk.IsZero() && r.lastAsk.Add(askFloor).After(due) {
		due = r.lastAsk.Add(askFloor)
	}
	return due, true
}

// askLoop sends the rounds of questions until ctx ends: each round two searches askGap apart, on the query socket that is open
// then. It sends nothing while there is no socket (module off, no discovery card, no OpenAsker).
func (r *Runner) askLoop(ctx context.Context) {
	if r.openAsker == nil {
		return
	}
	for {
		r.dmu.Lock()
		due, ok := r.nextAskLocked()
		r.dmu.Unlock()
		var wait <-chan time.Time
		var timer *time.Timer
		if ok {
			timer = time.NewTimer(max(due.Sub(r.clock()), 0))
			wait = timer.C
		}
		select {
		case <-ctx.Done():
			return
		case <-r.askKick: // the socket opened, closed or moved: the due time changed
			if timer != nil {
				timer.Stop()
			}
			continue
		case <-wait:
		}
		a := r.askOnce(ctx, nil)
		if a == nil {
			continue
		}
		t := time.NewTimer(askGap)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
		r.askOnce(ctx, a)
	}
}

// askOnce sends one search on the open query socket, under the lock that closes it. first nil: the round's first search, which
// sets the round's time; else only when the socket is still that one. It returns the socket it asked on, nil when it asked none.
func (r *Runner) askOnce(ctx context.Context, first Asker) Asker {
	r.dmu.Lock()
	defer r.dmu.Unlock()
	a := r.disc.asker
	if a == nil || first != nil && a != first {
		return nil
	}
	if first == nil {
		if due, ok := r.nextAskLocked(); !ok || r.clock().Before(due) {
			return nil // the socket changed while the timer ran
		}
		r.lastAsk = r.clock()
	}
	r.mu.Lock()
	st := r.want
	r.mu.Unlock()
	if g := r.guard(st, r.disc.card); g != "" { // right before the datagram: the SPAN card may have been enslaved since the last beat
		r.refuseLocked(ctx, g)
		return nil
	}
	if err := a.Ask(); err != nil {
		r.count("discovery_failed")
		r.log.WarnContext(ctx, "sensor-passive: the discovery question was not sent", "card", r.disc.card, "error", err)
	}
	return a
}

// tendAskerLocked keeps the query socket on the discovery card's address while there is a membership: opened with it, opened
// again when the address changes, closed with it (Runner.dmu held).
func (r *Runner) tendAskerLocked(ctx context.Context, cards []Interface) {
	if r.openAsker == nil {
		return
	}
	addr := netip.Addr{}
	if r.disc.m != nil {
		addr = firstInternal(cards, r.disc.card)
	}
	if r.disc.asker != nil && r.disc.askerAddr == addr && r.disc.askerCard == r.disc.card {
		return
	}
	r.closeAskerLocked()
	if !addr.IsValid() {
		return
	}
	a, err := r.openAsker(r.disc.card, addr)
	if err != nil {
		r.count("discovery_failed")
		r.log.WarnContext(ctx, "sensor-passive: cannot open the discovery query socket, will try again", "card", r.disc.card, "error", err)
		return
	}
	r.disc.asker, r.disc.askerAddr, r.disc.askerCard, r.disc.askerSince = a, addr, r.disc.card, r.clock()
	r.askPort.Store(uint32(a.Port()))
	r.kickAsk()
}

func (r *Runner) closeAskerLocked() {
	if r.disc.asker == nil {
		return
	}
	_ = r.disc.asker.Close()
	r.disc.asker, r.disc.askerAddr, r.disc.askerCard = nil, netip.Addr{}, ""
	r.askPort.Store(0)
	r.kickAsk()
}

func (r *Runner) kickAsk() {
	select {
	case r.askKick <- struct{}{}:
	default:
	}
}
