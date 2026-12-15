package sensoractive

import (
	"net/netip"
	"slices"
	"time"

	"github.com/knt048/vedette/core/schedule"
)

// allowed applies INV-2: no active packet when scanning is off or the scope commitment is not given. The networks are not part of it:
// with none, the devices included one by one are still scanned; only a sweep needs one (sweepAllowed).
func (st Settings) allowed() error {
	switch {
	case !st.Enabled:
		return ErrScanningOff
	case !st.ScopeConfirmed:
		return ErrScopeNotConfirmed
	}
	return nil
}

// sweepAllowed is allowed for a sweep of the networks: there must be one to walk (ErrNoRanges).
func (st Settings) sweepAllowed() error {
	if err := st.allowed(); err != nil {
		return err
	}
	if len(prefixes(st.LANRanges)) == 0 {
		return ErrNoRanges
	}
	return nil
}

// scanWindow is the box's scan window as core/schedule reads it (INV-3): the one window arithmetic of the box.
func (st Settings) scanWindow() schedule.Window {
	return schedule.Window{Days: st.Days, From: st.From, To: st.To}
}

// window returns the window that contains t (INV-3): its start and its end, in t's own location (the organization's
// time zone; the caller passes t in that zone). A window that crosses midnight belongs to the day it
// starts on: "Friday 23:00 to 05:00" runs until Saturday 05:00. ok is false outside every window.
func (st Settings) window(t time.Time) (start, end time.Time, ok bool) {
	w := st.scanWindow()
	if st.From == st.To || !w.Contains(t, t.Location()) { // equal times are no window here, never a whole day
		return time.Time{}, time.Time{}, false
	}
	start, end, ok = w.Span(t, t.Location())
	return start.In(t.Location()), end.In(t.Location()), ok
}

// windowLength is how long one window lasts (To after From on the same day, or across midnight); 0 when the
// times are not valid.
func (st Settings) windowLength() time.Duration {
	if st.From == st.To {
		return 0
	}
	return st.scanWindow().Length()
}

// nextOpening is the first start of a window after t (in t's location); nil when there is none.
func (st Settings) nextOpening(t time.Time) *time.Time {
	if st.From == st.To {
		return nil
	}
	w := st.scanWindow()
	loc := t.Location()
	start, end, ok := w.Span(t, loc)
	if ok && !start.After(t) { // inside a window: the next one opens after this one closes
		start, _, ok = w.Span(end, loc)
	}
	if !ok || !start.After(t) {
		return nil
	}
	start = start.In(loc)
	return &start
}

// prefixes parses the ranges, skipping anything that is not an IPv4 CIDR (the inventory validates them
// already; this is the second look at a value that came from storage).
func prefixes(ranges []string) []netip.Prefix {
	var out []netip.Prefix
	for _, r := range ranges {
		if p, err := netip.ParsePrefix(r); err == nil && p.Addr().Is4() {
			out = append(out, p.Masked())
		}
	}
	return out
}

// exclusionPrefixes parses exclusions, each an IPv4 address or an IPv4 CIDR; anything else is skipped.
func exclusionPrefixes(xs []string) []netip.Prefix {
	var out []netip.Prefix
	for _, x := range xs {
		if p, err := netip.ParsePrefix(x); err == nil && p.Addr().Is4() {
			out = append(out, p.Masked())
		} else if a, err := netip.ParseAddr(x); err == nil && a.Is4() {
			out = append(out, netip.PrefixFrom(a, 32))
		}
	}
	return out
}

// mergePrefixes sorts the prefixes by address and drops those another one contains (CIDR blocks are either
// nested or disjoint), so what is left is disjoint and ascending.
func mergePrefixes(ps []netip.Prefix) []netip.Prefix {
	s := slices.Clone(ps)
	slices.SortFunc(s, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	var out []netip.Prefix
	for _, p := range s {
		if n := len(out); n > 0 && out[n-1].Contains(p.Addr()) {
			continue
		}
		out = append(out, p)
	}
	return out
}

func prefixSize(p netip.Prefix) int { return 1 << (32 - p.Bits()) }

// scope is the scan scope of one settings snapshot, parsed once so that testing an address costs no storage
// read. It follows the inventory's rule (SYS-7): inside a range, outside every exclusion.
type scope struct{ ranges, excl []netip.Prefix }

func newScope(st Settings) scope {
	return scope{ranges: mergePrefixes(prefixes(st.LANRanges)), excl: mergePrefixes(exclusionPrefixes(st.Exclusions))}
}

// excluded reports whether ip is on the exclusion list: the bound of every SNMP read, inside or outside lan_ranges.
func (sc scope) excluded(ip netip.Addr) bool {
	ip = ip.Unmap()
	return slices.ContainsFunc(sc.excl, func(p netip.Prefix) bool { return p.Contains(ip) })
}

func (sc scope) contains(ip netip.Addr) bool {
	ip = ip.Unmap()
	return slices.ContainsFunc(sc.ranges, func(p netip.Prefix) bool { return p.Contains(ip) }) &&
		!slices.ContainsFunc(sc.excl, func(p netip.Prefix) bool { return p.Contains(ip) })
}

// count estimates how many addresses a sweep covers: the ranges minus what the exclusions take out of them.
func (sc scope) count() int {
	n := 0
	for _, r := range sc.ranges {
		n += prefixSize(r)
	}
	for _, x := range sc.excl {
		for _, r := range sc.ranges {
			switch {
			case r.Contains(x.Addr()) && r.Bits() <= x.Bits():
				n -= prefixSize(x)
			case x.Contains(r.Addr()) && x.Bits() <= r.Bits():
				n -= prefixSize(r)
			}
		}
	}
	return max(n, 0)
}

// within is the part of the scope inside the prefixes ps, with the same exclusions (CIDR blocks are nested or disjoint, so
// the overlap of two is the smaller one or nothing).
func (sc scope) within(ps []netip.Prefix) scope {
	var in []netip.Prefix
	for _, r := range sc.ranges {
		for _, p := range ps {
			if !p.Addr().Is4() {
				continue
			}
			p = p.Masked()
			switch {
			case r.Contains(p.Addr()) && r.Bits() <= p.Bits():
				in = append(in, p)
			case p.Contains(r.Addr()) && p.Bits() <= r.Bits():
				in = append(in, r)
			}
		}
	}
	return scope{ranges: mergePrefixes(in), excl: sc.excl}
}

// InScope reports whether ip is inside LANRanges and outside Exclusions, the same rule as the inventory's
// (SYS-7), applied to a settings snapshot already in memory.
func (st Settings) InScope(ip netip.Addr) bool { return newScope(st).contains(ip) }

// walker yields every host address of the ranges once, in ascending order: no network or broadcast address of
// a range wider than /31. It holds no list, so a /8 costs no memory, and it can start after an address (the
// sweep cursor, so a window that cut a pass is continued where it stopped).
type walker struct {
	ps    []netip.Prefix
	after netip.Addr // yield only addresses above this one (invalid: from the start)
	i     int
	cur   netip.Addr
	begun bool
}

func newWalker(ps []netip.Prefix, after netip.Addr) *walker {
	return &walker{ps: mergePrefixes(ps), after: after}
}

// startOf is where p is entered; ok is false when the cursor is already past p.
func (w *walker) startOf(p netip.Prefix) (netip.Addr, bool) {
	if !w.after.IsValid() || w.after.Less(p.Addr()) {
		return p.Addr(), true
	}
	if p.Contains(w.after) {
		n := w.after.Next()
		return n, n.IsValid() && p.Contains(n)
	}
	return netip.Addr{}, false
}

func (w *walker) next() (netip.Addr, bool) {
	for w.i < len(w.ps) {
		p := w.ps[w.i]
		if !w.begun {
			w.begun = true
			var ok bool
			if w.cur, ok = w.startOf(p); !ok {
				w.i, w.begun = w.i+1, false
				continue
			}
		}
		for w.cur.IsValid() && p.Contains(w.cur) {
			a := w.cur
			w.cur = a.Next()
			if p.Bits() <= 30 && (a == p.Addr() || !p.Contains(a.Next())) {
				continue // network and broadcast address
			}
			return a, true
		}
		w.i, w.begun = w.i+1, false
	}
	return netip.Addr{}, false
}
