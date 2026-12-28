package logs

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/knt048/vedette/content/devicetypes"
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/modules/logs/signature"
	"github.com/knt048/vedette/modules/logs/story"
)

// Facts is what the box knows about itself and its network, read once for a pass of the stories.
type Facts struct {
	Devices []Host
	// Gateways are the box's way out. Own are the box's own addresses, its scanner and its decoys. Public are the organization's own
	// public addresses (verified targets): seen from inside, everybody can come from them.
	Gateways, Own, Public []netip.Addr
	LANs                  []netip.Prefix
}

// Host is an inventory device as the rules need it.
type Host struct{ ID, Name, Kind, IP string }

// alarmedSince is how far back an open incident about a computer still counts against it.
const alarmedSince = 72 * time.Hour

// notNetwork are the kinds of source that are a computer or a service, not a piece of the network: an account on one of them does not
// administer it for being there. Every other kind is a firewall, router, switch, wireless controller or hypervisor.
var notNetwork = map[string]bool{"windows": true, "linux-rsyslog": true, "linux-journald": true, "syslog-ng": true, "synology": true, "qnap": true,
	"suricata": true, "zeek": true, "wazuh": true, "crowdsec": true, "nginx": true, "apache": true, "squid": true, "pihole": true, "bind": true,
	"windows-dns": true, "postfix": true, "syslog-generic": true, "cef-leef": true}

// serverName finds, in a device's name, work that means talking to every computer.
var serverName = regexp.MustCompile(`(?i)scan(ner)?\b|vulnscan|monitor|zabbix|nagios|prtg|(^|[^a-z])(dc|dns)[0-9]*([^a-z]|$)`)

// world answers what the rules ask (story.World). It is a snapshot for one pass, read when first asked. A lookup that fails is kept in
// err and makes the pass wait: it is never taken as "no".
type world struct {
	s   *Service
	ctx context.Context
	now time.Time
	err error

	sources map[string]sourceRow
	// sinceOf is when each source was first read; since are the ones learned in this pass, to be saved.
	sinceOf, since map[string]time.Time
	facts          *Facts
	hosts          map[netip.Addr][]Host
	gateways, own  map[netip.Addr]bool
	public         map[netip.Addr]bool
	atRisk         map[string]bool
}

func (s *Service) newWorld(ctx context.Context, now time.Time) *world {
	return &world{s: s, ctx: ctx, now: now, sinceOf: map[string]time.Time{}, since: map[string]time.Time{}, atRisk: map[string]bool{}}
}

func (w *world) fail(err error) {
	if w.err == nil && err != nil {
		w.err = fmt.Errorf("logs: looking up a fact for the stories: %w", err)
	}
}

// readSources reads the declared sources and since when each was read, writing nothing.
func (w *world) readSources() error {
	rows, err := w.s.loadSources(w.ctx)
	if err != nil {
		return err
	}
	w.sources = map[string]sourceRow{}
	for _, r := range rows {
		w.sources[r.ID] = r
	}
	q, err := w.s.cfg.Volume.Reader().QueryContext(w.ctx, `SELECT who, first_at FROM logs_habit WHERE kind = ?`, habitSince)
	if err != nil {
		return fmt.Errorf("logs: reading since when sources are read: %w", err)
	}
	defer func() { _ = q.Close() }()
	for q.Next() {
		var id, first string
		if err := q.Scan(&id, &first); err != nil {
			return fmt.Errorf("logs: reading since when sources are read: %w", err)
		}
		since, err := time.Parse(time.RFC3339Nano, first)
		if err != nil {
			return fmt.Errorf("logs: reading since when sources are read: %w", err)
		}
		if _, declared := w.sources[id]; declared {
			w.sinceOf[id] = since
		}
	}
	if err := errors.Join(q.Err(), q.Close()); err != nil {
		return fmt.Errorf("logs: reading since when sources are read: %w", err)
	}
	return nil
}

// learnSources reads the sources and since when each is read, and writes the learned row of a source that has been read for as long as
// it takes to know what is usual, once.
func (w *world) learnSources() error {
	if err := w.readSources(); err != nil {
		return err
	}
	s := w.s
	db := s.cfg.Volume.Reader()
	q, err := db.QueryContext(w.ctx, `SELECT who, first_at, last_at, flags FROM logs_habit WHERE kind = ?`, habitSince)
	if err != nil {
		return fmt.Errorf("logs: reading since when sources are read: %w", err)
	}
	defer func() { _ = q.Close() }()
	// Since a person said to read a source by learned rules, what is usual of it is learned again.
	again, err := w.s.usedSince(w.ctx)
	if err != nil {
		return err
	}
	var learned, refresh, anew []string
	learn := story.DefaultSettings("").Learn
	if s.learn > 0 {
		learn = s.learn
	}
	for q.Next() {
		var id, first, last string
		var flags int
		if err := q.Scan(&id, &first, &last, &flags); err != nil {
			return fmt.Errorf("logs: reading since when sources are read: %w", err)
		}
		since, err := time.Parse(time.RFC3339Nano, first)
		if err != nil {
			return fmt.Errorf("logs: reading since when sources are read: %w", err)
		}
		src, declared := w.sources[id]
		if !declared {
			continue
		}
		if at, ok := again[id]; ok && since.Before(at) {
			since, flags = at, flags&^flagAsked
			anew = append(anew, id)
		}
		w.sinceOf[id] = since
		// The purge forgets what was not seen for long: the start of a source that is still declared is kept.
		if last < store.FormatTS(w.now.Add(-24*time.Hour)) {
			refresh = append(refresh, id)
		}
		if flags&flagAsked == 0 && w.now.Sub(since) >= learn && s.reads(src.Kind) != signature.ReadsNone {
			learned = append(learned, id)
		}
	}
	if err := errors.Join(q.Err(), q.Close()); err != nil {
		return fmt.Errorf("logs: reading since when sources are read: %w", err)
	}
	// A source that carries only connections has no first event: it is read since its first line.
	seen, err := texts(w.ctx, db, `SELECT source_id FROM logs_source_seen`)
	if err != nil {
		return err
	}
	for _, id := range seen {
		if src, ok := w.sources[id]; ok && w.sinceOf[id].IsZero() && s.reads(src.Kind) == signature.ReadsNone {
			w.sinceOf[id], w.since[id] = w.now, w.now
		}
	}
	if len(learned)+len(refresh)+len(anew) == 0 {
		return nil
	}
	if err := s.cfg.Volume.Write(w.ctx, func(tx *sql.Tx) error {
		for _, id := range anew {
			if _, err := tx.ExecContext(w.ctx, `UPDATE logs_habit SET first_at = ?1, last_at = max(last_at, ?1), flags = flags & ~?2 WHERE kind = ?3 AND who = ?4`,
				store.FormatTS(again[id]), flagAsked, habitSince, id); err != nil {
				return err
			}
		}
		for _, id := range refresh {
			if _, err := tx.ExecContext(w.ctx, `UPDATE logs_habit SET last_at = ? WHERE kind = ? AND who = ?`, store.FormatTS(w.now), habitSince, id); err != nil {
				return err
			}
		}
		for _, id := range learned {
			r := story.Row{Event: signature.Event{Type: story.RowLearned}, SourceID: id, FirstAt: w.now, At: w.now, Count: 1}
			if _, _, err := insertSecRow(w.ctx, tx, r); err != nil {
				return err
			}
			if _, err := tx.ExecContext(w.ctx, `UPDATE logs_habit SET flags = flags | ? WHERE kind = ? AND who = ?`, flagAsked, habitSince, id); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return fmt.Errorf("logs: noting what a source was learned: %w", err)
	}
	return nil
}

// read notes the first event of a source.
func (w *world) read(r story.Row) {
	if _, ok := w.sources[r.SourceID]; !ok || !w.sinceOf[r.SourceID].IsZero() {
		return
	}
	switch r.Type {
	case story.RowAnswer, story.RowReport, story.RowLearned:
		return
	}
	at := r.FirstAt
	if at.IsZero() {
		at = r.At
	}
	w.sinceOf[r.SourceID], w.since[r.SourceID] = at, at
}

// load reads the facts about the box once.
func (w *world) load() *Facts {
	if w.facts != nil {
		return w.facts
	}
	var f Facts
	if w.s.cfg.Facts != nil {
		var err error
		if f, err = w.s.cfg.Facts(w.ctx); err != nil {
			w.fail(err)
		}
	}
	w.facts = &f
	w.hosts, w.gateways, w.own, w.public = map[netip.Addr][]Host{}, addrSet(f.Gateways), addrSet(f.Own), addrSet(f.Public)
	for _, h := range f.Devices {
		if a, err := netip.ParseAddr(h.IP); err == nil {
			a = a.Unmap()
			w.hosts[a] = append(w.hosts[a], h)
		}
	}
	return w.facts
}

func addrSet(in []netip.Addr) map[netip.Addr]bool {
	out := make(map[netip.Addr]bool, len(in))
	for _, a := range in {
		out[a.Unmap()] = true
	}
	return out
}

// Public reports an address of the internet: not one of an office network.
func (w *world) Public(a netip.Addr) bool {
	a = a.Unmap()
	return internetAddr(a) && !slices.ContainsFunc(w.load().LANs, func(p netip.Prefix) bool { return p.Contains(a) })
}

// Shared reports an address that many people come from: the gateway, a firewall or router, the organization's own public address.
func (w *world) Shared(a netip.Addr) bool {
	w.load()
	a = a.Unmap()
	if w.gateways[a] || w.public[a] {
		return true
	}
	if a.Is4() && a.IsPrivate() && a.As4()[3] == 1 {
		return true
	}
	for _, h := range w.hosts[a] {
		if slices.Contains(devicetypes.ActingAs([]string{"firewall", "router"}), h.Kind) {
			return true
		}
	}
	for _, src := range w.sources {
		if !notNetwork[src.Kind] && src.SenderIP == a.String() {
			return true
		}
	}
	return false
}

// Own reports the box itself, its scanner and its decoys.
func (w *world) Own(a netip.Addr) bool {
	w.load()
	return w.own[a.Unmap()]
}

// Server reports a computer whose work is to talk to every computer.
func (w *world) Server(a netip.Addr) bool {
	w.load()
	return slices.ContainsFunc(w.hosts[a.Unmap()], func(h Host) bool { return h.Kind == "domain_controller" || serverName.MatchString(h.Name) })
}

// Name is the device at an inside address, else the address: two devices at one address are not picked from.
func (w *world) Name(a netip.Addr) string {
	w.load()
	if found := w.hosts[a.Unmap()]; len(found) == 1 && found[0].Name != "" {
		return found[0].Name
	}
	return a.String()
}

// sender is the address the lines of a source come from, "" when it is not a declared one.
func (w *world) sender(source string) string { return w.sources[source].SenderIP }

// Source is what the rules know about a log source.
func (w *world) Source(id string) story.SourceInfo {
	if id == MirrorSourceID {
		return story.SourceInfo{Name: "Mirror port", Since: w.sinceOf[id]}
	}
	src, ok := w.sources[id]
	if !ok {
		return story.SourceInfo{}
	}
	return story.SourceInfo{Name: src.Name, Since: w.sinceOf[id], Network: !notNetwork[src.Kind], AtRisk: w.flawed(src.SenderIP)}
}

// flawed reports whether the device at this address has a flaw that is being used in attacks.
func (w *world) flawed(ip string) bool {
	if w.s.cfg.AtRisk == nil {
		return false
	}
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	w.load()
	for _, h := range w.hosts[a.Unmap()] {
		risk, known := w.atRisk[h.ID]
		if !known {
			if risk, err = w.s.cfg.AtRisk(w.ctx, h.ID); err != nil {
				w.fail(err)
			}
			w.atRisk[h.ID] = risk
		}
		if risk {
			return true
		}
	}
	return false
}

// Alarmed reports an open high or critical incident about this computer, the story except aside.
func (w *world) Alarmed(a netip.Addr, except string) bool {
	if w.s.cfg.Alarmed == nil {
		return false
	}
	w.load()
	device := ""
	if found := w.hosts[a.Unmap()]; len(found) == 1 {
		device = found[0].ID
	}
	yes, err := w.s.cfg.Alarmed(w.ctx, device, a.String(), except, w.now.Add(-alarmedSince))
	w.fail(err)
	return yes
}

func (w *world) Habit(kind, who, value string) (story.Habit, bool) {
	h, ok, err := readHabit(w.s.cfg.Volume.Reader().QueryRowContext(w.ctx, habitSQL, kind, clip(who, 200), clip(value, 120)))
	w.fail(err)
	return h, ok
}

func (w *world) Known(kind, source, who string, address netip.Addr) bool {
	yes, err := w.s.isKnown(w.ctx, kind, source, who, address)
	w.fail(err)
	return yes
}

// Values are what is still remembered of one kind of habit of somebody.
func (w *world) Values(kind, who string) []string {
	out, err := texts(w.ctx, w.s.cfg.Volume.Reader(), `SELECT value FROM logs_habit WHERE kind = ? AND who = ?`, kind, clip(who, 200))
	w.fail(err)
	return out
}

// Pairs lists who signed in to a source from the internet, the rarest first.
func (w *world) Pairs(source string) []story.Pair {
	rows, err := secRows(w.ctx, w.s.cfg.Volume.Reader(), `SELECT `+secColumns+` FROM logs_sec_events WHERE source_id = ? AND type = 'signin' AND ok = 1 ORDER BY at`, source)
	if err != nil {
		w.fail(err)
		return nil
	}
	type key struct {
		who  string
		from netip.Addr
	}
	found := map[key]*story.Pair{}
	for _, r := range rows {
		if r.Who == "" || !r.From.IsValid() || !w.Public(r.From) {
			continue
		}
		k := key{r.Who, signature.ActorAddr(r.From)}
		p := found[k]
		if p == nil {
			p = &story.Pair{Who: k.who, From: k.from}
			found[k] = p
		}
		p.Habit = p.Seen(r.At, 0)
	}
	out := make([]story.Pair, 0, len(found))
	for _, p := range found {
		out = append(out, *p)
	}
	slices.SortFunc(out, func(a, b story.Pair) int {
		return cmp.Or(cmp.Compare(a.Days, b.Days), strings.Compare(a.Who, b.Who), a.From.Compare(b.From))
	})
	return out
}

// usedSince is when the learned rules in use of each source were last chosen.
func (s *Service) usedSince(ctx context.Context) (map[string]time.Time, error) {
	rows, err := s.learnedByID(ctx)
	if err != nil {
		return nil, err
	}
	out := map[string]time.Time{}
	for id, r := range rows {
		if len(r.used) == 0 {
			continue
		}
		at, err := time.Parse(time.RFC3339Nano, r.usedAt)
		if err != nil {
			return nil, fmt.Errorf("logs: reading what was learned: %w", err)
		}
		out[id] = at
	}
	return out, nil
}
