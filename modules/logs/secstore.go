package logs

import (
	"context"
	"database/sql"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/modules/logs/signature"
	"github.com/knt048/vedette/modules/logs/story"
)

// What a source may add to the stored events in an hour, by what the events are (INV-25): a flood of one class cannot push out
// another. Only new rows count: lines that join a row cost nothing. A scan, a listed destination and what a person says have none.
const (
	quotaRefused  = "refused"
	quotaAccepted = "accepted" // accepted sign-ins
	quotaSessions = "sessions" // VPN sessions and sign-outs
	quotaPlain    = "plain"    // changes of settings
	quotaWeighty  = "weighty"
	// quotaLines is not a quota: kept counts the lines read as an event.
	quotaLines = "lines"
	// refusedReserve is the room past the refused quota that only an address with several refusals gets: the one worth a row.
	refusedReserve  = 200
	refusedForExtra = 5
	// acceptedReserve is the room past the accepted quota for a sign-in from the internet, and once more for one that came after refusals
	// of its address or account: however many sign-ins of a program there are, the one of an intruder is stored.
	acceptedReserve = 500
)

var secQuota = map[string]int{quotaRefused: 500, quotaAccepted: 1000, quotaSessions: 500, quotaPlain: 500, quotaWeighty: 500}

// secRoom is how many new rows of its class the source may have in the hour when a comes.
func secRoom(class string, a *secAgg) int {
	room := secQuota[class]
	switch {
	case class == quotaRefused && a.guesses >= refusedForExtra:
		room += refusedReserve
	case class == quotaAccepted:
		if a.row.From.IsValid() && internetAddr(a.row.From) {
			room += acceptedReserve
		}
		if max(a.row.RefusedAddr, a.row.RefusedWho) >= refusedForExtra {
			room += acceptedReserve
		}
	}
	return room
}

func quotaClass(e signature.Event) string {
	switch {
	case e.Type == signature.EventSignin && !e.OK:
		return quotaRefused
	case e.Type == signature.EventSignin:
		return quotaAccepted
	case e.Type == signature.EventSignout || e.Type == signature.EventSession:
		return quotaSessions
	case e.Type == signature.EventSettings:
		return quotaPlain
	case signature.Weighty(e.Type) && e.Type != story.RowScan:
		return quotaWeighty
	}
	return ""
}

// secLine is what one line of a batch says happened.
type secLine struct {
	line    int // its place among the lines kept of the batch
	source  string
	at      time.Time
	ev      signature.Event
	wording string // the signature of the line
	partial bool   // another line tells the same sign-in with the address
	targets int    // of a scan
}

// secAgg is what a batch adds to one row.
type secAgg struct {
	row         story.Row
	fold        string // what makes lines join one row; "": a row of its own
	first, last int    // places of its first and latest line
	guesses     int    // refusals of its address in the last hour, at its latest line
}

type secSourceHour struct {
	source string
	hour   int64
}

// clip shortens a text to n characters: a column refuses a longer one, and that would lose the whole batch.
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for i := range s {
		if n == 0 {
			return s[:i]
		}
		n--
	}
	return s
}

// quotaKey is one row of logs_sec_quota, and quotaCount what a batch adds to it (had: what the row held before).
type quotaKey struct {
	secSourceHour
	class string
}

type quotaCount struct {
	read            bool
	had, kept, over int
}

// cleanEvent makes an event fit the columns, whatever the reader made of a hostile line. ok is false for no event.
func cleanEvent(e signature.Event) (signature.Event, bool) {
	if e.Type == "" || len(e.Type) > 40 || strings.Trim(e.Type, "abcdefghijklmnopqrstuvwxyz_") != "" {
		return e, false
	}
	e.Class, e.Action, e.Form = clip(e.Class, 16), clip(e.Action, 16), clip(e.Form, 40)
	e.Account, e.Object, e.Group = clip(e.Account, 64), clip(e.Object, 120), clip(e.Group, 120)
	if e.From.IsValid() {
		e.From = e.From.Unmap().WithZone("")
	}
	return e, true
}

// foldPrefix begins the key of the folded sign-ins of one outcome from one address of a source: what a sign-in of the other outcome closes.
func foldPrefix(ok bool, source string, from netip.Addr) string {
	kind := "r"
	if ok {
		kind = "a"
	}
	addr := "-"
	if from.IsValid() {
		addr = signature.ActorAddr(from).String()
	}
	return kind + "|" + source + "|" + addr + "|"
}

// foldKey is what rows of the same thing share: refused sign-ins per source, class and address (else account) and 5 minutes,
// accepted ones per source, class, account, address and hour, sessions per source, account, address handed out and hour, sign-outs per
// source, account, address and hour, scans per address and hour. Everything else is one row per line.
func foldKey(r story.Row) string {
	hour := r.At.Unix() / 3600
	assigned := ""
	if r.Assigned.IsValid() {
		assigned = r.Assigned.String()
	}
	switch r.Type {
	case signature.EventSignin:
		if r.OK {
			return clip(fmt.Sprintf("%s%s|%d|%s|%s", foldPrefix(true, r.SourceID, r.From), r.Class, hour, assigned, r.Who), 200)
		}
		who := ""
		if !r.From.IsValid() {
			who = r.Who
		}
		return clip(fmt.Sprintf("%s%s|%d|%s", foldPrefix(false, r.SourceID, r.From), r.Class, r.At.Unix()/bucketSeconds, who), 200)
	case signature.EventSession:
		return clip(fmt.Sprintf("s|%s|%d|%s|%s", r.SourceID, hour, assigned, r.Who), 200)
	case signature.EventSignout:
		return clip(fmt.Sprintf("o|%s|%d|%s|%s", r.SourceID, hour, foldPrefix(true, "", r.From), r.Who), 200)
	case story.RowScan:
		return clip(fmt.Sprintf("n|%s|%d", signature.ActorAddr(r.From), hour), 200)
	}
	return ""
}

// named keeps the account of a refused row: the one name tried, none when there were several.
func named(r *story.Row) {
	r.Account, r.Who = "", ""
	if len(r.Tried) == 1 && !r.MoreTried {
		r.Account = r.Tried[0]
		r.Who = clip(signature.NormAccount(r.Account), 64)
	}
}

// addTried adds the names tried in b to those of a, and how often each was.
func addTried(a *story.Row, b story.Row) {
	for i, n := range b.Tried {
		a.Tried, a.MoreTried = addName(a.Tried, a.MoreTried, n)
		if i >= len(b.TriedN) {
			continue
		}
		at := slices.IndexFunc(a.Tried, func(o string) bool { return signature.NormAccount(o) == signature.NormAccount(n) })
		if at < 0 {
			continue
		}
		a.TriedN = append(a.TriedN, make([]int, max(0, at+1-len(a.TriedN)))...)
		a.TriedN[at] += b.TriedN[i]
	}
}

// join adds b, the later, to a: both are of one fold.
func join(a *story.Row, b story.Row) {
	a.Count += b.Count
	if b.At.After(a.At) {
		a.At = b.At
	}
	if b.FirstAt.Before(a.FirstAt) {
		a.FirstAt = b.FirstAt
	}
	if a.LineFirst == 0 {
		a.LineFirst = b.LineFirst
	}
	if b.LineLast != 0 {
		a.LineLast, a.LineAt = b.LineLast, b.LineAt
	}
	a.Admin, a.Copy, a.General, a.Unsure = a.Admin || b.Admin, a.Copy || b.Copy, a.General || b.General, a.Unsure|b.Unsure
	a.Taught = a.Taught || b.Taught
	a.Targets = max(a.Targets, b.Targets)
	a.RefusedAddr, a.RefusedWho = max(a.RefusedAddr, b.RefusedAddr), max(a.RefusedWho, b.RefusedWho)
	a.RefusedAddrDay, a.RefusedWhoDay = max(a.RefusedAddrDay, b.RefusedAddrDay), max(a.RefusedWhoDay, b.RefusedWhoDay)
	a.MoreTried = a.MoreTried || b.MoreTried
	addTried(a, b)
	if a.Type == signature.EventSignin && !a.OK {
		named(a)
	}
}

// aggregate turns the events of a batch, in line order, into what goes on each row, and counts the refused sign-ins as it goes. An
// accepted sign-in ends the refused rows of its address and of its account, a refused one the accepted rows of the same: what
// follows starts a new row, so no row moves behind something that happened after it.
func (c *secCounters) aggregate(lines []secLine) []*secAgg {
	var out []*secAgg
	open := map[string]*secAgg{}
	bySide := map[bool]map[string]*secAgg{false: {}, true: {}} // the open sign-in rows, by outcome
	for _, l := range sameSignins(lines) {
		r := story.Row{Event: l.ev, SourceID: l.source, FirstAt: l.at, At: l.at, Count: 1, Targets: l.targets, Who: clip(signature.NormAccount(l.ev.Account), 64)}
		signin := r.Type == signature.EventSignin
		if signin {
			same := foldPrefix(!r.OK, r.SourceID, r.From)
			for key, a := range bySide[!r.OK] {
				if a.row.SourceID == r.SourceID && (r.From.IsValid() && strings.HasPrefix(key, same) || r.Who != "" && a.row.Who == r.Who) {
					delete(open, key)
					delete(bySide[!r.OK], key)
				}
			}
		}
		guesses := 0
		switch {
		case signin && !r.OK:
			r.Count = c.adds(tryKey{r.SourceID, r.Who, r.From}, l.wording, r.At)
			if r.Tried, _ = addName(nil, false, r.Account); len(r.Tried) > 0 {
				r.TriedN = []int{r.Count}
			}
			guesses = c.refused(r.SourceID, r.Who, r.From, r.Tried, r.At, r.Count)
		case signin:
			c.accepted(&r)
		}
		key := foldKey(r)
		a := open[key]
		if key == "" || a == nil {
			a = &secAgg{row: r, fold: key, first: l.line, last: l.line, guesses: guesses}
			out = append(out, a)
			if key != "" {
				open[key] = a
				if signin {
					bySide[r.OK][key] = a
				}
			}
			continue
		}
		join(&a.row, r)
		a.last, a.guesses = l.line, guesses
	}
	return out
}

// The open rows of the other outcome, which a sign-in closes: by the range of the fold index for an address, by the index of open
// folds for an account.
const (
	closeByAddr = `UPDATE logs_sec_events SET fold = NULL WHERE fold >= ? AND fold < ?`
	closeByWho  = `UPDATE logs_sec_events INDEXED BY logs_sec_events_open SET fold = NULL WHERE fold IS NOT NULL AND source_id = ? AND who = ? AND type = 'signin' AND ok = ?`
	rowOfFold   = `SELECT ` + secColumns + ` FROM logs_sec_events WHERE fold = ?`
	updateSec   = `UPDATE logs_sec_events SET seq = ?, first_at = ?, at = ?, admin = ?, account = ?, who = ?, detail = ?, count = ?, line_first = ?, line_last = ?, line_at = ? WHERE id = ?`
)

// closeKey names the open rows one statement closes: by the prefix of their fold, or by account and outcome.
type closeKey struct {
	prefix      string
	ok          bool
	source, who string
}

// storeEvents writes what the lines of a batch say happened, in the batch's own transaction: one upsert per row, one write per
// source and class of quota, one step of the change counter. ids are the ids of the stored lines by their place in the batch (0: not
// saved). It reports whether a row was written.
func (s *Service) storeEvents(ctx context.Context, tx *sql.Tx, lines []secLine, ids []int64) (wrote bool, err error) {
	quota := map[quotaKey]*quotaCount{}
	count := func(k quotaKey) *quotaCount {
		if quota[k] == nil {
			quota[k] = &quotaCount{}
		}
		return quota[k]
	}
	for _, l := range lines {
		if l.ev.Type != story.RowScan {
			count(quotaKey{secSourceHour{l.source, l.at.Unix() / 3600}, quotaLines}).kept++
		}
	}
	ps := newPrepared(tx)
	defer ps.close()
	if len(lines) > 0 {
		if err := s.sec.load(ctx, tx, s.ts()); err != nil {
			return false, err
		}
		aggs := s.sec.aggregate(lines)
		seq, err := nextSeq(ctx, tx, len(aggs))
		if err != nil {
			return false, err
		}
		// What was closed and has had no row written since: one address or account that guesses in bulk is closed once a batch.
		closed := map[closeKey]bool{}
		for _, a := range aggs {
			r := &a.row
			if len(ids) > 0 {
				r.LineFirst, r.LineLast = ids[a.first], ids[a.last]
			}
			if r.LineLast != 0 {
				r.LineAt = r.At
			}
			if r.Type == signature.EventSignin {
				addr, who := "", closeKey{ok: !r.OK, source: r.SourceID, who: r.Who}
				if r.From.IsValid() {
					addr = foldPrefix(!r.OK, r.SourceID, r.From)
				}
				if k := (closeKey{prefix: addr}); addr != "" && !closed[k] {
					if _, err := ps.exec(ctx, closeByAddr, addr, strings.TrimSuffix(addr, "|")+"}"); err != nil {
						return false, fmt.Errorf("logs: storing an event: %w", err)
					}
					closed[k] = true
				}
				if r.Who != "" && !closed[who] {
					if _, err := ps.exec(ctx, closeByWho, r.SourceID, r.Who, !r.OK); err != nil {
						return false, fmt.Errorf("logs: storing an event: %w", err)
					}
					closed[who] = true
				}
				// This row is open from here on.
				delete(closed, closeKey{ok: r.OK, source: r.SourceID, who: r.Who})
				if r.From.IsValid() {
					delete(closed, closeKey{prefix: foldPrefix(r.OK, r.SourceID, r.From)})
				}
			}
			if a.fold != "" {
				joined, err := joinStored(ctx, ps, a, seq)
				if err != nil {
					return false, err
				}
				if joined {
					seq, wrote = seq+1, true
					continue
				}
			}
			if r.Count == 0 { // the row before this one tells of the same try in other words
				continue
			}
			if class := quotaClass(r.Event); class != "" {
				k := quotaKey{secSourceHour{r.SourceID, r.At.Unix() / 3600}, class}
				q := count(k)
				if !q.read {
					q.read = true
					if err := ps.row(ctx, `SELECT coalesce(sum(kept), 0) FROM logs_sec_quota WHERE hour = ? AND source_id = ? AND class = ?`, k.hour, k.source, class).Scan(&q.had); err != nil {
						return false, fmt.Errorf("logs: reading the quota of events: %w", err)
					}
				}
				if q.had+q.kept >= secRoom(class, a) {
					q.over += r.Count
					continue
				}
				q.kept++
			}
			if err := insertSec(ctx, ps, *r, seq, a.fold); err != nil {
				return false, err
			}
			seq, wrote = seq+1, true
		}
	}
	for k, q := range quota {
		if q.kept == 0 && q.over == 0 {
			continue
		}
		if _, err := ps.exec(ctx, `INSERT INTO logs_sec_quota (hour, source_id, class, kept, over) VALUES (?, ?, ?, ?, ?)
			ON CONFLICT (hour, source_id, class) DO UPDATE SET kept = kept + excluded.kept, over = over + excluded.over`, k.hour, k.source, k.class, q.kept, q.over); err != nil {
			return false, fmt.Errorf("logs: counting events: %w", err)
		}
	}
	return wrote, nil
}

// joinStored adds a to the stored row of its fold, when there is one.
func joinStored(ctx context.Context, ps *prepared, a *secAgg, seq int64) (bool, error) {
	st, err := ps.stmt(ctx, rowOfFold)
	if err != nil {
		return false, fmt.Errorf("logs: reading events: %w", err)
	}
	rows, err := st.QueryContext(ctx, a.fold)
	if err != nil {
		return false, fmt.Errorf("logs: reading events: %w", err)
	}
	got, err := scanSec(rows)
	if err != nil || len(got) == 0 {
		return false, err
	}
	r := got[0]
	join(&r, a.row)
	detail, err := detailOfRow(r)
	if err != nil {
		return false, err
	}
	if _, err := ps.exec(ctx, updateSec, seq, store.FormatTS(r.FirstAt), store.FormatTS(r.At), r.Admin, r.Account, r.Who, detail, r.Count, r.LineFirst, r.LineLast, lineAtText(r), r.ID); err != nil {
		return false, fmt.Errorf("logs: storing an event: %w", err)
	}
	return true, nil
}

// wakeStories tells the loop of the stories that there are new events. Never blocks: one waiting wake is enough.
func (s *Service) wakeStories() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}
