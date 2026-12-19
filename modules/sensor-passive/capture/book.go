package capture

import (
	"container/list"
	"hash/maphash"
	"sync"
	"time"

	"github.com/knt048/vedette/core/observe"
)

// Limits on new devices and on what one device may say (SYS-6: every source MAC and every field on the wire is
// attacker-controlled, and every new MAC the sensor reports becomes an unapproved device, an audit row and an event).
// Every operation of the book is O(1) under its lock: it runs inside Engine.Handle, on the capture goroutine.
const (
	maxNewMACsPerMinute = 60              // a burst of new devices one minute may add
	maxNewMACsPerHour   = 200             // all that an hour may add; after it new MACs are only counted
	confirmAfter        = 2 * time.Second // on a loud link a MAC is new only after two frames this far apart: a one-frame random MAC creates nothing
	quietFirsts         = 30              // first sightings in a minute up to which the link is quiet: one frame makes a device
	loudHold            = time.Hour       // after a minute with more first sightings, how long a second frame is asked for again
	firstSightingTTL    = 2 * time.Hour   // a first sighting older than this is forgotten
	maxKnown            = 50000           // devices remembered as reported (LRU)
	maxFirstSightings   = 20000           // slots of the ring of first sightings (FIFO)
	maxNewValuesPerHour = 4               // per known MAC and field: new values the sensor passes on in an hour
	maxCarried          = 4               // per known MAC and field: values of the last hour passed on again without a slot
	valueWindow         = time.Hour       // the window of maxNewValuesPerHour
	maxFields           = 6               // the attribute fields of observe.Field (not the address claims)
	ipSlot              = maxFields       // the slot after them: the distinct addresses of a device (maxNewValuesPerHour an hour too)
	budgetSlots         = maxFields + 1
)

// bookLimits are the thresholds of a deviceBook. The zero value of ConfirmAfter means a MAC is accepted at its
// first frame (the unit tests of the engine use it; Service always uses defaultLimits). Quiet is how many first sightings a
// minute may hold while one frame still makes a device (0: a second frame is always asked for, strictLimits).
type bookLimits struct {
	PerMinute, PerHour int
	ConfirmAfter       time.Duration
	Quiet              int
}

var (
	defaultLimits = bookLimits{PerMinute: maxNewMACsPerMinute, PerHour: maxNewMACsPerHour, ConfirmAfter: confirmAfter, Quiet: quietFirsts}
	// strictLimits ask every new MAC for a second frame, as a loud link does (the tests of the two-frame rule).
	strictLimits = bookLimits{PerMinute: maxNewMACsPerMinute, PerHour: maxNewMACsPerHour, ConfirmAfter: confirmAfter}
)

// admission is what the book says about a source MAC.
type admission int

const (
	admitKnown   admission = iota // reported before: goes through
	admitNew                      // reported now for the first time
	admitWait                     // seen once; not yet reported
	admitRefused                  // over the budget: only counted
)

// firstSlot is one slot of the ring of first sightings; used is false for a free or a tombstoned slot.
type firstSlot struct {
	m    mac
	at   time.Time
	used bool
}

// known is the entry of a device the sensor has reported: its place in the LRU list and what it said this hour.
type known struct {
	m    mac
	owed bool                      // the vendor row of this device has not reached the inventory yet
	vals *[budgetSlots]fieldBudget // allocated with the first value
}

// fieldBudget counts the distinct values of one field of one MAC in the current window. Values are kept as keyed
// hashes (8 bytes each, seed chosen at start-up), not as text: 50,000 devices x 7 slots stay at a few tens of megabytes.
//
// A value passed on in the previous window (prev: the values seen again in it first, oldest first, then its new ones) is passed on
// again without a slot, so a device's steady value is never starved by a sender that spends the new-value budget at the start of
// every window: once admitted, it stays admitted while the device keeps saying it. Only maxCarried are carried; the oldest win.
type fieldBudget struct {
	start   time.Time
	n       uint8
	h       [maxNewValuesPerHour]uint64
	np      uint8
	prev    [maxCarried]uint64
	again   uint8 // bit i: prev[i] was seen in this window
	refused bool  // a refusal of this window was reported (refusal)
}

// rolled is fb as it stands at now: when its window has ended, a new window whose prev is what the ended one passed on.
func (fb fieldBudget) rolled(now time.Time) fieldBudget {
	if !fb.start.IsZero() && now.Sub(fb.start) < valueWindow { // a timestamp that goes back never ends a window
		return fb
	}
	next := fieldBudget{start: now}
	if fb.start.IsZero() || now.Sub(fb.start) >= 2*valueWindow { // no window just before this one: nothing is carried
		return next
	}
	for i := range fb.np {
		if fb.again&(1<<i) != 0 && next.np < maxCarried {
			next.prev[next.np] = fb.prev[i]
			next.np++
		}
	}
	for _, h := range fb.h[:fb.n] {
		if next.np < maxCarried {
			next.prev[next.np] = h
			next.np++
		}
	}
	return next
}

// seen says whether h was passed on in this window (new) or in the last one (carried); i is its place in prev, -1 for a new one.
func (fb *fieldBudget) seen(h uint64) (ok bool, i int) {
	for _, x := range fb.h[:fb.n] {
		if x == h {
			return true, -1
		}
	}
	for j := range fb.np {
		if fb.prev[j] == h {
			return true, int(j)
		}
	}
	return false, -1
}

// deviceBook is the set of devices the sensor has already reported. It lives on the Service, so a new Engine
// (settings change, capture reopened after an error) does not forget it and does not hand the flood a fresh
// budget; it is in memory, so a process restart starts it empty (the inventory is not asked, see CONTRACT).
//
// First sightings are a fixed-capacity FIFO ring with a map MAC -> slot: a new one overwrites the oldest and is never
// refused. Known devices are an LRU (list + map): a seen device moves to the front, the least recently seen is evicted.
type deviceBook struct {
	mu   sync.Mutex
	lim  bookLimits
	seed maphash.Seed

	ring  []firstSlot
	head  int // the next slot to write; when the ring is full it holds the oldest first sighting
	slots map[mac]int

	lru   *list.List // of *known, most recently seen first
	index map[mac]*list.Element

	minute, hour   time.Time
	minuteN, hourN int

	// The link's loudness: first sightings in the minute that began at firstMin, and until when a second frame is asked for.
	firstMin  time.Time
	firstN    int
	loudUntil time.Time
}

func newDeviceBook(lim bookLimits) *deviceBook {
	b := &deviceBook{lim: lim, seed: maphash.MakeSeed(), slots: map[mac]int{}, lru: list.New(), index: map[mac]*list.Element{}}
	if lim.ConfirmAfter > 0 { // the ring of first sightings exists only where a second frame is asked for
		b.ring = make([]firstSlot, maxFirstSightings)
	}
	return b
}

// hashOf is the keyed hash the book keeps instead of a value.
func hashOf(b *deviceBook, value string) uint64 { return maphash.String(b.seed, value) }

// admit decides what to do with a source MAC seen at now. Known devices always pass (a flood must not blind the
// sensor to the devices that exist). A new one needs a place in this minute's budget and this hour's, and, on a loud link,
// a second frame at least ConfirmAfter after its first while that is still in the ring. A link is quiet while this minute
// holds at most Quiet first sightings and no minute held more in the last loudHold: a device heard once (one DHCP
// exchange, one burst of announcements, a single ARP) then becomes a device at its first frame. A flood of one-frame MACs
// makes the link loud within its first minute, so it creates at most Quiet devices, then none for an hour.
func (b *deviceBook) admit(m mac, now time.Time) admission {
	b.mu.Lock()
	defer b.mu.Unlock()
	if el, ok := b.index[m]; ok {
		b.lru.MoveToFront(el)
		return admitKnown
	}
	if b.lim.ConfirmAfter > 0 {
		slot, seen := b.slots[m]
		if seen && now.Sub(b.ring[slot].at) > firstSightingTTL {
			b.free(slot)
			seen = false
		}
		if !seen {
			if !b.quiet(now) {
				b.addFirst(m, now)
				return admitWait
			}
		} else if now.Sub(b.ring[slot].at) < b.lim.ConfirmAfter { // too soon, or a timestamp that went back
			return admitWait
		}
	}
	return b.take(m, now)
}

// quiet counts a first sighting at now and says whether the link is quiet (admit). Only time moving forward opens a new
// minute; a minute over Quiet keeps the link loud for loudHold, and a timestamp that goes back stays loud.
func (b *deviceBook) quiet(now time.Time) bool {
	if b.lim.Quiet <= 0 {
		return false
	}
	if b.firstMin.IsZero() || now.Sub(b.firstMin) >= time.Minute {
		b.firstMin, b.firstN = now, 0
	}
	b.firstN++
	if b.firstN > b.lim.Quiet {
		b.loudUntil = now.Add(loudHold)
	}
	return !now.Before(b.loudUntil) && !now.Before(b.firstMin)
}

// take admits m as a new device when the budgets have room.
func (b *deviceBook) take(m mac, now time.Time) admission {
	// A timestamp that goes back never resets a window: only time moving forward does.
	if b.minute.IsZero() || now.Sub(b.minute) >= time.Minute {
		b.minute, b.minuteN = now, 0
	}
	if b.hour.IsZero() || now.Sub(b.hour) >= time.Hour {
		b.hour, b.hourN = now, 0
	}
	if b.minuteN >= b.lim.PerMinute || b.hourN >= b.lim.PerHour {
		return admitRefused
	}
	b.minuteN++
	b.hourN++
	if slot, ok := b.slots[m]; ok {
		b.free(slot)
	}
	b.remember(m)
	return admitNew
}

// addFirst records a first sighting in the oldest slot of the ring.
func (b *deviceBook) addFirst(m mac, now time.Time) {
	if old := &b.ring[b.head]; old.used {
		delete(b.slots, old.m)
	}
	b.ring[b.head] = firstSlot{m: m, at: now, used: true}
	b.slots[m] = b.head
	b.head = (b.head + 1) % len(b.ring)
}

// free forgets the first sighting in slot, leaving a tombstone the ring reuses when its turn comes.
func (b *deviceBook) free(slot int) {
	delete(b.slots, b.ring[slot].m)
	b.ring[slot] = firstSlot{}
}

// remember adds m as the most recently seen device, forgetting the least recently seen when the book is full.
func (b *deviceBook) remember(m mac) {
	if b.lru.Len() >= maxKnown {
		last := b.lru.Back()
		delete(b.index, last.Value.(*known).m)
		b.lru.Remove(last)
	}
	b.index[m] = b.lru.PushFront(&known{m: m, owed: true})
}

// allowValue says whether the sensor may pass on value of field for the known device m: a value it already passed on in
// this window is a repeat and goes on to the repeat filter; a new one counts against maxNewValuesPerHour. One MAC
// that changes a name in every frame thus writes at most that many rows an hour, whatever the speed of the wire.
func (b *deviceBook) allowValue(m mac, field observe.Field, value string, now time.Time) bool {
	return b.allowSlot(m, fieldIndex(field), value, now)
}

// allowIP is allowValue for the addresses of a device: one MAC that says it holds many addresses is as much a flood as one that
// says many names (every address a device claims moves the IP of another).
func (b *deviceBook) allowIP(m mac, ip string, now time.Time) bool {
	return b.allowSlot(m, ipSlot, ip, now)
}

func (b *deviceBook) allowSlot(m mac, i int, value string, now time.Time) bool {
	if i < 0 {
		return true
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	el, ok := b.index[m]
	if !ok {
		return true
	}
	k := el.Value.(*known)
	if k.vals == nil {
		k.vals = new([budgetSlots]fieldBudget)
	}
	fb := &k.vals[i]
	*fb = fb.rolled(now)
	h := maphash.String(b.seed, value)
	if ok, j := fb.seen(h); ok {
		if j >= 0 {
			fb.again |= 1 << j
		}
		return true
	}
	if int(fb.n) >= maxNewValuesPerHour {
		return false
	}
	fb.h[fb.n] = h
	fb.n++
	return true
}

// refusal says whether a refusal of a value of field for the known device m in this window is the first one not reported yet: the
// sensor reports one per window (observe.Refused), so the inventory knows a value of the device may have been lost. record false
// only asks (core's Decide records nothing); record true also marks it reported. A report that is then lost (refusalLost) is
// reported again at the next refusal of the window.
func (b *deviceBook) refusal(m mac, field observe.Field, now time.Time, record bool) bool {
	fb := b.refusalSlot(m, field)
	if fb == nil {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	*fb = fb.rolled(now)
	if fb.refused {
		return false
	}
	fb.refused = record
	return true
}

// refusalLost says the refusal report of m and field in this window never reached core (the sensor's queue dropped it): the next
// refusal of the window reports again.
func (b *deviceBook) refusalLost(m mac, field observe.Field) {
	if fb := b.refusalSlot(m, field); fb != nil {
		b.mu.Lock()
		fb.refused = false
		b.mu.Unlock()
	}
}

// refusalSlot is the budget of field for the known device m, nil when there is none (an unknown device, an address claim).
func (b *deviceBook) refusalSlot(m mac, field observe.Field) *fieldBudget {
	i := fieldIndex(field)
	if i < 0 || i >= maxFields {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	el, ok := b.index[m]
	if !ok {
		return nil
	}
	k := el.Value.(*known)
	if k.vals == nil { // a device seeded as known, with no value yet
		k.vals = new([budgetSlots]fieldBudget)
	}
	return &k.vals[i]
}

func fieldIndex(f observe.Field) int {
	switch f {
	case observe.Hostname:
		return 0
	case observe.MAC:
		return 1
	case observe.Vendor:
		return 2
	case observe.Model:
		return 3
	case observe.OS:
		return 4
	case observe.Kind:
		return 5
	case observe.SelfIP, observe.StatedIP, observe.IntendedIP: // an address a device claims counts with the addresses it was seen at (allowIP)
		return ipSlot
	}
	return -1
}

// size is how many devices the book remembers.
func (b *deviceBook) size() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.lru.Len()
}

// waiting is how many first sightings the ring holds.
func (b *deviceBook) waiting() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.slots)
}

// hasKnown reports whether m is a known device, without touching its place in the LRU.
func (b *deviceBook) hasKnown(m mac) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	_, ok := b.index[m]
	return ok
}

// vendorOwed reports whether the vendor row of the known device m is still owed to the inventory. A device is owed its
// vendor from its admission until a delivery (or a refusal) of that row, so the debt survives the Engine that queued it.
func (b *deviceBook) vendorOwed(m mac) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	el, ok := b.index[m]
	return ok && el.Value.(*known).owed
}

// vendorDone says the vendor row of m reached the inventory, was refused by it, or does not exist.
func (b *deviceBook) vendorDone(m mac) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if el, ok := b.index[m]; ok {
		el.Value.(*known).owed = false
	}
}
