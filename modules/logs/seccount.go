package logs

import (
	"cmp"
	"context"
	"database/sql"
	"net/netip"
	"slices"
	"time"

	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/modules/logs/signature"
	"github.com/knt048/vedette/modules/logs/story"
)

// What came before an accepted sign-in is counted here, from every refused line, whether or not its row is stored: a flood that fills
// the quota of a source must not hide that the address which then got in had been guessing. Bulk names and addresses are the
// attacker's to choose, so the tables are bounded and what goes first is what is quietest.
const (
	maxSecCounted = 4096           // addresses, and as many accounts of a source
	secTimes      = 5              // refusals whose time is kept: the count of the last hour goes no higher
	secWindow     = time.Hour      // "before it"
	secDayHours   = 24             // the day is counted by the hour
	secRebuild    = 24 * time.Hour // the rows read back at a start
)

// refusals is what is kept of one address, or of one account on one source.
type refusals struct {
	times  [secTimes]time.Time // the latest ones
	latest time.Time
	order  uint64 // of its latest refusal among all: what decides between two at the same time
	hour   int64  // the latest hour counted in day
	day    [secDayHours]uint32
	names  []string // tried from this address, at most story.MaxTried
	more   bool
}

func (r *refusals) add(at time.Time, n int, dayToo bool) {
	for range min(n, secTimes) {
		oldest := 0
		for i := range r.times {
			if r.times[i].Before(r.times[oldest]) {
				oldest = i
			}
		}
		if at.After(r.times[oldest]) {
			r.times[oldest] = at
		}
	}
	if at.After(r.latest) {
		r.latest = at
	}
	if !dayToo {
		return
	}
	h := at.Unix() / 3600
	for i := max(r.hour+1, h-secDayHours+1); i <= h; i++ {
		r.day[i%secDayHours] = 0
	}
	r.hour = max(r.hour, h)
	if h > r.hour-secDayHours {
		r.day[h%secDayHours] += uint32(n) //nolint:gosec // a count of lines
	}
}

// recent is how many of the kept refusals were within the hour before at.
func (r *refusals) recent(at time.Time) int {
	n := 0
	for _, t := range r.times {
		if !t.IsZero() && at.Sub(t) <= secWindow {
			n++
		}
	}
	return n
}

// today is the count of the 24 hours that end with the hour of at.
func (r *refusals) today(at time.Time) int {
	h, n := at.Unix()/3600, 0
	for i := max(r.hour-secDayHours+1, h-secDayHours+1); i <= r.hour; i++ {
		n += int(r.day[i%secDayHours])
	}
	return n
}

type refusalTable[K comparable] map[K]*refusals

// of returns the entry of k for a refusal at at, making room for a new one. A full table drops a quarter at once (one walk for many
// new keys): first those with the fewest refusals in the last hour, then in the day, then the ones silent the longest.
func (t refusalTable[K]) of(k K, at time.Time) *refusals {
	if r := t[k]; r != nil {
		if at.Sub(r.latest) > secRebuild {
			*r = refusals{}
		}
		return r
	}
	if len(t) >= maxSecCounted {
		type entry struct {
			k           K
			recent, day int
			r           *refusals
		}
		all := make([]entry, 0, len(t))
		for k, r := range t {
			all = append(all, entry{k, r.recent(at), r.today(at), r})
		}
		slices.SortFunc(all, func(a, b entry) int {
			return cmp.Or(a.recent-b.recent, a.day-b.day, a.r.latest.Compare(b.r.latest), cmp.Compare(a.r.order, b.r.order))
		})
		for _, e := range all[:maxSecCounted/4] {
			delete(t, e.k)
		}
	}
	r := &refusals{}
	t[k] = r
	return r
}

type accountKey struct{ source, who string }

// secCounters is what Ingest remembers between batches about refused sign-ins: how many came from an address and for an account, so that
// an accepted one is stored with what came before it. It is used only inside the write transaction of logs.db, which one batch at a
// time holds.
type secCounters struct {
	loaded bool
	order  uint64
	addrs  refusalTable[netip.Addr]
	whos   refusalTable[accountKey]
	tries  map[tryKey]*tries
}

// Some devices write two or three lines for one wrong password, each in its own words. So the refused lines of one second that name the
// same account and address are as many tries as the wording that comes most often has lines.
type tryKey struct {
	source, who string
	from        netip.Addr
}

type tries struct {
	at      time.Time // of the first line
	lines   map[string]int
	counted int
}

const trySpan = time.Second

// adds says how many tries a refused line adds to those counted: 0 when it tells of one of them in other words.
func (c *secCounters) adds(k tryKey, wording string, at time.Time) int {
	t := c.tries[k]
	if t == nil || at.Sub(t.at).Abs() > trySpan {
		if c.tries == nil || len(c.tries) >= maxSecCounted {
			c.tries = map[tryKey]*tries{}
		}
		t = &tries{at: at, lines: map[string]int{}}
		c.tries[k] = t
	}
	t.lines[wording]++
	if t.lines[wording] <= t.counted {
		return 0
	}
	t.counted++
	return 1
}

// sameSignins puts together what a device tells in several lines about one sign-in, a moment apart. A line that names the account alone
// (partial) goes when another also says from where: one for one, so that no other sign-in is lost with it. The lines of a refusal take
// the most telling class of them: the first does not always say that it was the administrators' page.
func sameSignins(lines []secLine) []secLine {
	type told struct {
		source, name string
		ok           bool
		from         netip.Addr // none: any
		second       int64
	}
	of := func(l secLine) (told, bool) {
		k := told{source: l.source, name: signature.NormAccount(l.ev.Account), ok: l.ev.OK, second: l.at.Unix()}
		return k, l.ev.Type == signature.EventSignin && k.name != ""
	}
	whole, class := map[told]int{}, map[told]string{}
	for _, l := range lines {
		if k, ok := of(l); ok && l.ev.From.IsValid() {
			whole[k]++
			if k.from = l.ev.From; telling(l.ev.Class) >= telling(class[k]) {
				class[k] = l.ev.Class
			}
		}
	}
	out := make([]secLine, 0, len(lines))
	for _, l := range lines {
		k, ok := of(l)
		again := false
		for _, s := range [...]int64{0, 1, -1} { // its own second, the one after, the one before
			near := k
			near.second += s
			if ok && !again && l.partial && !l.ev.From.IsValid() && whole[near] > 0 {
				whole[near]--
				again = true
			}
			if near.from = l.ev.From; ok && !l.ev.OK && telling(class[near]) > telling(l.ev.Class) {
				l.ev.Class = class[near]
			}
		}
		if !again {
			out = append(out, l)
		}
	}
	return out
}

func telling(class string) int {
	return slices.Index([]string{signature.ClassOther, signature.ClassServer, signature.ClassVPN, signature.ClassAdmin}, class)
}

// internetAddr says whether an address is one of the internet: not of an office network, a carrier's shared range, or the box itself.
func internetAddr(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsGlobalUnicast() && !a.IsPrivate() && !netip.MustParsePrefix("100.64.0.0/10").Contains(a)
}

// refused counts n refused sign-ins that name the accounts names (who is the one account as the rules compare it, "" for none or
// several) and reports how many of the last hour the address has.
func (c *secCounters) refused(source, who string, from netip.Addr, names []string, at time.Time, n int) (fromAddr int) {
	c.order++
	if from.IsValid() {
		r := c.addrs.of(signature.ActorAddr(from), at)
		r.add(at, n, true)
		r.order = c.order
		for _, name := range names {
			r.names, r.more = addName(r.names, r.more, name)
		}
		fromAddr = r.recent(at)
	}
	c.refusedWho(source, who, from, at, n)
	return fromAddr
}

// refusedWho counts n refused sign-ins for one account of a source.
func (c *secCounters) refusedWho(source, who string, from netip.Addr, at time.Time, n int) {
	if who == "" {
		return
	}
	r := c.whos.of(accountKey{source, who}, at)
	r.add(at, n, from.IsValid() && internetAddr(from)) // the day of an account counts guesses from the internet only
	r.order = c.order
}

// accepted writes what came before an accepted sign-in on its row.
func (c *secCounters) accepted(row *story.Row) {
	if row.From.IsValid() {
		if r := c.addrs[signature.ActorAddr(row.From)]; r != nil && row.At.Sub(r.latest) <= secRebuild {
			row.RefusedAddr, row.RefusedAddrDay = r.recent(row.At), r.today(row.At)
			if row.RefusedAddrDay > 0 {
				row.Tried, row.MoreTried = slices.Clone(r.names), r.more
			}
		}
	}
	if r := c.whos[accountKey{row.SourceID, row.Who}]; r != nil && row.Who != "" {
		row.RefusedWho, row.RefusedWhoDay = r.recent(row.At), r.today(row.At)
	}
}

// addName adds a name that was tried to a list of at most story.MaxTried, each account once.
func addName(names []string, more bool, name string) ([]string, bool) {
	who := signature.NormAccount(name)
	if who == "" || slices.ContainsFunc(names, func(n string) bool { return signature.NormAccount(n) == who }) {
		return names, more
	}
	if len(names) >= story.MaxTried {
		return names, true
	}
	return append(names, name), more
}

// load fills the counters after a start from the refused rows of the last day: the times of the lines of a row are not kept, so
// all of them count at its latest one. Once a process.
func (c *secCounters) load(ctx context.Context, tx *sql.Tx, now time.Time) error {
	if c.loaded {
		return nil
	}
	rows, err := secRows(ctx, tx, `SELECT `+secColumns+` FROM logs_sec_events WHERE at >= ? AND type = 'signin' AND ok = 0 ORDER BY seq`, store.FormatTS(now.Add(-secRebuild)))
	if err != nil {
		return err
	}
	c.addrs, c.whos, c.loaded = refusalTable[netip.Addr]{}, refusalTable[accountKey]{}, true
	for _, r := range rows {
		c.refused(r.SourceID, r.Who, r.From, r.Tried, r.At, r.Count)
		if r.Who != "" {
			continue
		}
		// several names in one row: each account counts its own refusals
		for i, name := range r.Tried {
			if i < len(r.TriedN) && r.TriedN[i] > 0 {
				c.refusedWho(r.SourceID, clip(signature.NormAccount(name), 64), r.From, r.At, r.TriedN[i])
			}
		}
	}
	return nil
}
