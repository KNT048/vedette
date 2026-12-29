package logs

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/knt048/vedette/core/events"
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/modules/logs/signature"
	"github.com/knt048/vedette/modules/logs/story"
)

// IOC matching (S-LOG-2, S-LOG-4 syslog half, INV-7, POST-2, PRE-3). A line of a device with a profile can say which LAN device
// connected to which public address or name (signature.Conn: read only from fields the format names, once, outside quotes). The
// destination is looked up through the Feeds port (an adapter on the feeds module's indicators, in the box: nothing leaves it); a
// listed one is a hit, stored in logs_ioc_hits (once per (device, destination) per 24 hours), shown in the digest with the device
// resolved when it is read, and announced with two events once the batch is committed.
const (
	// EventIocHit is what response's ioc_connection trigger listens to; EventBadAddress is what notify opens an incident from.
	EventIocHit     = "logs.ioc_hit.detected"
	EventBadAddress = "logs.bad_address.detected"
	// IocDedupe is how long one (device, destination) pair is one hit; the destination is the listed name: the subdomains of a
	// name listed with all of its subdomains are one destination.
	IocDedupe = 24 * time.Hour
	// MaxIocRows is the most hits the table keeps; the oldest go first. MaxIocHitsPerBatch is the most new hits one batch stores: the
	// most severe of them (a device that sends hundreds of distinct bad addresses in one batch is one story, and the worst ones tell
	// it). IocEventsPerHour is the most critical hits announced in an hour, and the most of the others: a flood of lesser ones leaves a
	// command-and-control connection its room. A hit past it is stored and shown in the digest, but not announced one by one (the
	// incident that the earlier ones opened is where a person looks, and one summary event says that more came).
	MaxIocRows         = 10_000
	MaxIocHitsPerBatch = 50
	IocEventsPerHour   = 100
	// MaxIocFeeds is how many feed names a hit keeps. MaxIocRead is the most hits IocHits returns.
	MaxIocFeeds = 8
	MaxIocRead  = 1000
	// iocLookupTimeout bounds all the lookups of one batch (Service.iocTimeout, a field so that a test can lower it).
	iocLookupTimeout = 5 * time.Second
	// iocAnnounceTimeout bounds the publishing of the events of one batch.
	iocAnnounceTimeout = 10 * time.Second
	// maxIocParents is how many parent names of a domain destination are looked up: the shortest ones (bad.example,
	// x.bad.example, …), where a list that covers subdomains holds its names. A name has at most 127 labels; ten lookups is the bound.
	maxIocParents = 10
)

// ErrFeedsOff is what Feeds.Lookup returns while the feeds module is off (PRE-3): no lookup is made and there are no hits.
var ErrFeedsOff = errors.New("logs: the Feeds module is off")

// Listing is what the feeds say about one destination: the names of the feeds that list it now, how sure they are together that it is
// bad (0 to 1: each feed's own rating, rising when independent feeds list it), and whether one of them lists it as a botnet
// command-and-control server (C2). SubFeeds, SubConfidence and SubC2 are the same for the feeds among them that list a name for itself
// and all of its subdomains (hagezi TIF, feeds' Source.Subdomains): a subdomain of the name is a hit only through these.
type Listing struct {
	Feeds         []string
	Confidence    float64
	C2            bool
	SubFeeds      []string
	SubConfidence float64
	SubC2         bool
}

// highConfidence is the confidence from which a bad-address incident is high: what the feeds rate at least even odds of being bad
// (a custom feed that gives no confidence, every built-in list but the Tor exit relays). Below it (a Tor exit relay alone, or with
// aggregated blocklists only) the incident is medium: recorded, and not sent by the default alert triggers.
const highConfidence = 0.5

// Severity is the severity of a bad-address incident on this listing: critical for a botnet command-and-control server (the device
// runs malware, blocked or not, as a decoy touch is critical), high from highConfidence, medium below.
func (l Listing) Severity() string {
	switch {
	case l.C2:
		return "critical"
	case clamp01(l.Confidence) >= highConfidence:
		return "high"
	}
	return "medium"
}

// Feeds is what logs reads from the feeds module (an adapter in cmd/vedette on its indicator store): the listing of an address
// (kind "ip", canonical text) or a domain (kind "domain", lower case). found is false for a destination that no feed lists, and for one
// that no feed lists any more. ErrFeedsOff while the module is off. An error is any other failure; logs goes on without it.
type Feeds interface {
	Lookup(ctx context.Context, kind, value string) (l Listing, found bool, err error)
	// On says whether lookups can be answered now (false while the feeds module is off, PRE-3): the digest shows no bad connections then.
	On() bool
	// Listed says whether a switched-on feed lists at least one indicator now (Digest.IOCMatching).
	Listed(ctx context.Context) (bool, error)
	// Subdomains says whether a switched-on feed lists names with all of their subdomains: without one, the parents of an
	// unlisted name are not looked up.
	Subdomains(ctx context.Context) (bool, error)
	// Credits is the name a feed is shown by where it differs from the name stored on a hit, by stored name: a list whose terms ask for
	// credit with a time (Spamhaus DROP) is shown with the time of its feed's last fetch. A hit stores the plain name; the credit is
	// added only where the hit is shown (credited), so one feed stays one name across the days of a row.
	Credits(ctx context.Context) (map[string]string, error)
}

// credits asks the feeds for the names to show (Feeds.Credits); none while the feeds module is off or the answer fails (the plain names
// are shown then).
func (s *Service) credits(ctx context.Context) map[string]string {
	if s.cfg.Feeds == nil || !s.cfg.Feeds.On() {
		return nil
	}
	c, err := s.cfg.Feeds.Credits(ctx)
	if err != nil {
		return nil
	}
	return c
}

// credited is names as shown: each stored feed name replaced by its credit, if it has one. A new slice; names is not changed.
func credited(names []string, c map[string]string) []string {
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = cmp.Or(c[n], n)
	}
	return out
}

// IocHit is a connection to a listed destination as the API shows it (IocHit of contract.ts) and as the event logs.ioc_hit.detected carries it.
type IocHit struct {
	ID        string    `json:"id"`
	TS        time.Time `json:"ts"`
	AssetID   *string   `json:"asset_id"`
	AssetName *string   `json:"asset_name"`
	SrcIP     string    `json:"src_ip"`
	Dest      string    `json:"dest"`
	DestKind  string    `json:"dest_kind"` // ip | domain
	SeenVia   string    `json:"seen_via"`  // syslog:<name of the source>
	Feeds     []string  `json:"feeds"`
	// Confidence is how sure the feeds that list the destination were, together, when the hit was made (Listing.Confidence), between 0 and 1.
	Confidence float64 `json:"confidence"`
	// Blocked says that the device that logged the line stopped the connection (an attempt: a FortiGate deny, a blocked web-filter
	// request; the profile's conn_blocked). False when the line does not say so.
	Blocked bool `json:"blocked"`
	// LookedUp says that the device only asked for the name (a DNS query): no connection to it was seen. Never with Blocked.
	LookedUp bool `json:"looked_up"`
	// ListedAs is the parent name a feed lists with all of its subdomains when Dest is one of them; nil when a feed
	// lists Dest itself. Feeds → Look up finds this name, not Dest.
	ListedAs *string `json:"listed_as"`
}

// Did is what the device did with the destination, as a sentence says it: "PC-1 looked up bad.example".
func (h IocHit) Did() string {
	switch {
	case h.Blocked:
		return "tried to reach"
	case h.LookedUp:
		return "looked up"
	}
	return "connected to"
}

// BadAddressEvent is the data of logs.bad_address.detected: the fields notify opens an incident from (Source, Target, Title, What, Action,
// Severity, Devices: the same as AnomalyEvent) and the fields the SIEM forwarder sends (ID, SrcIP, Dest, DestKind, SeenVia, AssetID).
// Dest and every name are plain text: untrusted names (a device's host name) have their control characters replaced and are cut; each
// consumer escapes what it shows.
type BadAddressEvent struct {
	Source   string       `json:"source"` // always "logs"
	Target   string       `json:"target"` // "ioc:<destination>": its own namespace in notify's dedupe key, like "sig:" for the signatures
	Title    string       `json:"title"`
	What     string       `json:"what"`
	Action   string       `json:"action"`
	Severity string       `json:"severity"`
	Devices  []DeviceInfo `json:"devices"`
	ID       string       `json:"id"`
	SrcIP    string       `json:"src_ip"`
	Dest     string       `json:"dest"`
	DestKind string       `json:"dest_kind"`
	SeenVia  string       `json:"seen_via"`
	AssetID  *string      `json:"asset_id"`
	// Blocked is IocHit.Blocked: the SIEM bad_conn record carries it.
	Blocked bool `json:"blocked"`
	// LookedUp is IocHit.LookedUp: notify and the SIEM bad_conn record carry it.
	LookedUp bool `json:"looked_up"`
	// ListedAs is IocHit.ListedAs: the SIEM bad_conn record carries it, so a SIEM can group the subdomains of one listed name.
	ListedAs *string `json:"listed_as"`
	// Supersedes says that this connection went through and that what was recorded of the destination before, by any device, was only
	// weaker (a name looked up, a blocked attempt): what notify wrote for those sightings is replaced by this.
	Supersedes bool `json:"supersedes,omitempty"`
	// Link opens the connections to this destination on the Logs page (links.go).
	Link string `json:"link,omitempty"`
}

// connKey is a connection seen in a batch; connObs is the line or item that shows it best (the strongest sighting, then the first).
type connKey struct {
	src        netip.Addr
	kind, dest string
}

type connObs struct {
	source            string
	at                time.Time
	blocked, lookedUp bool   // the strongest line of the batch says the device stopped it; that the name was only asked for
	via               string // how it was seen when not in a log line (span_dns, …: MatchMirror); "" is syslog:<the source's name>
}

func (o connObs) strength() int { return sightStrength(o.lookedUp, o.blocked) }

// How strong a sighting of a listed destination is. What the box says about a device and a destination is the strongest thing it saw.
const (
	sightLookup  = iota // the name was asked for (a DNS query): nothing says a connection followed
	sightBlocked        // an attempt that the device that logged it blocked
	sightThrough        // a connection that went through, or was not said to be blocked
)

func sightStrength(lookedUp, blocked bool) int {
	switch {
	case blocked:
		return sightBlocked
	case lookedUp:
		return sightLookup
	}
	return sightThrough
}

// lookedUpSQL says that a stored hit is a lookup: a row of before the column has only its seen_via to say so.
const lookedUpSQL = `(looked_up OR seen_via = 'span_dns')`

// strengthSQL is sightStrength of a stored hit.
const strengthSQL = `(CASE WHEN blocked THEN 1 WHEN ` + lookedUpSQL + ` THEN 0 ELSE 2 END)`

// iocRow is a hit before it is stored. listed is the parent name a feed lists when dest is one of its subdomains, else "". after is
// the time of the newest stored hit of the pair when the incident it counted on was resolved since (the hit is new although that one is
// less than IocDedupe old), else "". sev is the severity of its incident (Listing.Severity of the listing that made it). supersedes is set
// when the hit is stored (BadAddressEvent.Supersedes).
type iocRow struct {
	id, src, dest, kind, via, source, listed, after, sev string
	at                                                   time.Time
	feeds                                                []string
	conf                                                 float64
	blocked, lookedUp, supersedes                        bool
}

func (r iocRow) strength() int { return sightStrength(r.lookedUp, r.blocked) }

type lookupResult struct {
	l     Listing
	found bool
}

// lookups is what one batch has asked the feeds: each value once, and whether a feed listing subdomains is on (asked once, when a
// name first needs its parents).
type lookups struct {
	res map[[2]string]lookupResult
	sub *bool
}

// seenPair is what matchIOC knows of a (device, listed name) pair in a batch, kept or found stored: for each strength, the highest
// confidence of a hit at least that strong, plus one (0 = none). A new hit is a repeat when a hit at least as strong is as sure.
type seenPair [sightThrough + 1]float64

// repeats says whether a hit of this strength and confidence is a repeat of what is known; note records that a hit is known.
func (p seenPair) repeats(strength int, conf float64) bool { return p[strength] >= conf+1 }

func (p seenPair) note(strength int, conf float64) seenPair {
	for i := 0; i <= strength; i++ {
		p[i] = max(p[i], conf+1)
	}
	return p
}

// matchIOC looks up the destinations of a batch (each one once: a flood of lines to the same address is one lookup) and returns the hits,
// one per (device, listed name) pair, worded by the strongest sighting of the pair. It runs before the transaction of the batch (the writer of logs.db is not held while the feeds are read) and never
// fails the batch: with the feeds off there is nothing to do, and any other failure is logged once and the batch is stored without hits.
// The most severe come first, then the strongest, then the oldest.
// complete is false when hits are left out: a lookup failed (not because the feeds are off), so pairs were not looked at, or the batch
// had more than MaxIocHitsPerBatch new hits. A caller that can have its batch sent again (MatchMirror) says so; a log line cannot be.
func (s *Service) matchIOC(ctx context.Context, conns map[connKey]connObs, names map[string]string) (rows []iocRow, complete bool) {
	if s.cfg.Feeds == nil || len(conns) == 0 {
		return nil, true
	}
	keys := make([]connKey, 0, len(conns))
	for k := range conns {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b connKey) int { // the strongest sighting of a pair is met first
		return cmp.Or(cmp.Compare(conns[b].strength(), conns[a].strength()), conns[a].at.Compare(conns[b].at), a.src.Compare(b.src),
			cmp.Compare(a.kind, b.kind), cmp.Compare(a.dest, b.dest))
	})
	ctx, cancel := context.WithTimeout(ctx, s.iocTimeout)
	defer cancel()
	cache := &lookups{res: map[[2]string]lookupResult{}}
	var out []iocRow
	complete = true
	seen := map[[2]string]seenPair{} // the pairs kept or found stored so far: the random subdomains of one listed name are one hit
	picked := map[[2]string]int{}    // the pairs that have a hit in out, by its index
	cutoff := store.FormatTS(s.ts().Add(-IocDedupe))
	for _, k := range keys {
		l, listed, err := s.listing(ctx, cache, k.kind, k.dest)
		if err != nil {
			s.noteLookupFailure(ctx, err)
			complete = errors.Is(err, ErrFeedsOff) // the rest of the batch is stored without a match
			break
		}
		// A listed pair that already has a hit in the last 24 hours does not count toward the cap of the batch: a chatty device that keeps
		// meeting its listed addresses must not use the cap that another device's first hit needs (storeIOC dedupes again inside the
		// transaction). Only listed pairs are checked, after the cached lookup: nearly every pair of real traffic is unlisted (review r2 N1).
		// A stored repeat is remembered for the batch too, so the random subdomains of one listed name read the table once.
		o, conf := conns[k], clamp01(l.Confidence)
		pair := [2]string{k.src.String(), cmp.Or(listed, k.dest)}
		st := o.strength()
		if len(l.Feeds) == 0 || seen[pair].repeats(st, conf) {
			continue
		}
		seen[pair] = seen[pair].note(st, conf)
		if i, ok := picked[pair]; ok { // a weaker sighting than the hit of the pair, but surer: the one hit says both
			out[i].conf, out[i].feeds = conf, cleanFeeds(l.Feeds)
			if sev := l.Severity(); severityRank(sev) > severityRank(out[i].sev) {
				out[i].sev = sev
			}
			continue
		}
		via := o.via
		if via == "" {
			via = "syslog:" + names[o.source]
		}
		r := iocRow{id: store.NewID("ih"), src: k.src.String(), dest: k.dest, kind: k.kind, via: via, source: o.source, at: o.at,
			feeds: cleanFeeds(l.Feeds), conf: conf, blocked: o.blocked, lookedUp: o.lookedUp, listed: listed, sev: l.Severity()}
		if last, ok := s.recentHit(ctx, pair[0], pair[1], st, conf, cutoff); ok {
			// A repeat inside the dedupe time is held back while the incident that hit counted on is open; once it was resolved since,
			// this hit is new and opens a new incident.
			if !s.resolvedSince(ctx, EventBadAddress, badAddressEvent(r.hit(nil), r.sev), last) {
				continue
			}
			r.after = store.FormatTS(last)
		} else if last, ok := s.recentHit(ctx, pair[0], pair[1], sightLookup, 0, cutoff); ok &&
			s.resolvedSince(ctx, EventBadAddress, badAddressEvent(r.hit(nil), r.sev), last) {
			r.after = store.FormatTS(last) // the incident of the weaker hit was resolved: this one is new, not a change of that one
		}
		picked[pair] = len(out)
		out = append(out, r)
	}
	slices.SortStableFunc(out, func(a, b iocRow) int {
		return cmp.Or(cmp.Compare(severityRank(b.sev), severityRank(a.sev)), cmp.Compare(b.strength(), a.strength()), a.at.Compare(b.at))
	})
	if len(out) > MaxIocHitsPerBatch {
		return out[:MaxIocHitsPerBatch], false
	}
	return out, complete
}

// severityRank orders the severities of an event, critical first when sorted from the highest.
func severityRank(sev string) int {
	switch sev {
	case "critical":
		return 3
	case "high":
		return 2
	case "medium":
		return 1
	}
	return 0
}

// listing is what the feeds say about a destination: its own listing; else, for a domain, the listing of its nearest parent by the
// feeds that list a name with all of its subdomains, with that parent as listed. A feed that lists names exactly never makes a
// subdomain a hit. Every lookup goes through the cache of the batch, so the parents that many names of a batch share are read once.
// Without a switched-on feed that lists subdomains the parents are not looked up.
func (s *Service) listing(ctx context.Context, cache *lookups, kind, dest string) (l Listing, listed string, err error) {
	res, err := s.lookup(ctx, cache, kind, dest)
	if err != nil || (res.found && len(res.l.Feeds) > 0) || kind != signature.KindDomain || !s.subdomainsOn(ctx, cache) {
		return res.l, "", err
	}
	for _, p := range parentDomains(dest) {
		if res, err = s.lookup(ctx, cache, kind, p); err != nil {
			return Listing{}, "", err
		}
		if res.found && len(res.l.SubFeeds) > 0 {
			return Listing{Feeds: res.l.SubFeeds, Confidence: res.l.SubConfidence, C2: res.l.SubC2}, p, nil
		}
	}
	return Listing{}, "", nil
}

// subdomainsOn asks the feeds, once per batch, whether a feed that lists subdomains is on. A failure says yes: the walk is what
// happens without this check, and a lookup that fails after it is noted as any other.
func (s *Service) subdomainsOn(ctx context.Context, cache *lookups) bool {
	if cache.sub == nil {
		on, err := s.cfg.Feeds.Subdomains(ctx)
		on = on || err != nil
		cache.sub = &on
	}
	return *cache.sub
}

// lookup asks the feeds about one value, once per batch.
func (s *Service) lookup(ctx context.Context, cache *lookups, kind, value string) (lookupResult, error) {
	ck := [2]string{kind, value}
	if res, ok := cache.res[ck]; ok {
		return res, nil
	}
	l, found, err := s.cfg.Feeds.Lookup(ctx, kind, value)
	if err != nil {
		return lookupResult{}, err
	}
	s.iocWarned.Store(nil) // a lookup that worked: the next failure is news again
	s.iocWorked.Store(true)
	res := lookupResult{l, found && len(l.Feeds) > 0}
	cache.res[ck] = res
	return res, nil
}

// parentDomains returns the parent names of a domain that a feed listing subdomains may hold, nearest first, never a single label
// (a top-level domain): a.b.bad.example → b.bad.example, bad.example. Only the maxIocParents shortest are kept (a listed name is
// near the registrable domain). A public suffix of two labels (co.uk) is never listed: feeds.IOCKey refuses it in the adapter. The
// name is a clean one (signature.CleanDomain: lower case, no trailing dot, at most 253 bytes); one with an empty label has no parents.
func parentDomains(name string) []string {
	labels := strings.Split(name, ".")
	if len(labels) < 3 || slices.Contains(labels, "") {
		return nil
	}
	// the parents keep labels[i:] for i = 1 .. len-2; the shortest maxIocParents of them start at i >= len-1-maxIocParents
	first := max(1, len(labels)-1-maxIocParents)
	out := make([]string, 0, len(labels)-1-first)
	for i := first; i <= len(labels)-2; i++ {
		out = append(out, strings.Join(labels[i:], "."))
	}
	return out
}

// recentHitSQL finds a stored hit of a pair newer than a cutoff that makes a new one a repeat: one at least as strong (sightStrength: a
// name looked up or a blocked attempt must not hide, for 24 hours, the connection that follows) and at least as sure (an exact feed at
// 0.9 after a subdomain feed at 0.6 is news). The pair is (device, listed name): a hit on the listed name itself or on any of its
// subdomains, each found through its index (logs_ioc_hits_pair, logs_ioc_hits_listed). It answers the time of the newest such hit
// (NULL when there is none).
const recentHitSQL = `SELECT max(ts) FROM (SELECT ts FROM logs_ioc_hits WHERE src_ip = ?1 AND dest = ?2 AND ts > ?3 AND ` + strengthSQL + ` >= ?4 AND confidence >= ?5
UNION ALL SELECT ts FROM logs_ioc_hits WHERE src_ip = ?1 AND listed_as = ?2 AND ts > ?3 AND ` + strengthSQL + ` >= ?4 AND confidence >= ?5)`

// recentHit is the time of the newest stored hit of the pair (device, listed name) newer than cutoff that is at least as strong and as
// sure as said (a read on the reader pool; sightLookup and 0: any hit); ok is false when there is none. An error says none.
func (s *Service) recentHit(ctx context.Context, src, name string, strength int, conf float64, cutoff string) (last time.Time, ok bool) {
	var ts sql.NullString
	if err := s.cfg.Volume.Reader().QueryRowContext(ctx, recentHitSQL, src, name, cutoff, strength, conf).Scan(&ts); err != nil || !ts.Valid {
		return time.Time{}, false
	}
	last, err := time.Parse(time.RFC3339Nano, ts.String)
	return last, err == nil
}

// resolvedSince asks Config.Incidents whether the incident of an event was resolved at or after since with none of its key open; nil,
// or a failed read, says no (the repeat stays held back: a failed read never turns into a flood).
func (s *Service) resolvedSince(ctx context.Context, event string, data any, since time.Time) bool {
	if s.cfg.Incidents == nil {
		return false
	}
	ok, err := s.cfg.Incidents(ctx, event, data, since)
	if err != nil {
		s.cfg.Log.WarnContext(ctx, "logs: reading whether an incident was resolved", "err", err)
		return false
	}
	return ok
}

// noteLookupFailure logs a failed lookup, once for a run of the same failure; the feeds being off is not a failure (PRE-3).
func (s *Service) noteLookupFailure(ctx context.Context, err error) {
	if errors.Is(err, ErrFeedsOff) {
		return
	}
	s.iocFailed.Store(s.now().UnixNano())
	msg := err.Error()
	if prev := s.iocWarned.Load(); prev != nil && *prev == msg {
		return
	}
	s.iocWarned.Store(&msg)
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) { // the adapter may not wrap the context's error
		s.cfg.Log.WarnContext(ctx, "logs: the threat feeds answered too slowly; lines are stored without a match for now", "err", err)
		return
	}
	s.cfg.Log.WarnContext(ctx, "logs: the threat feeds could not be read; lines are stored without a match for now", "err", err)
}

func clamp01(f float64) float64 {
	if f != f { //nolint:gocritic // NaN is the only float that differs from itself
		return 0
	}
	return min(1, max(0, f))
}

// cleanFeeds returns the feed names of a listing as plain text, sorted, without repeats, at most MaxIocFeeds of at most 64 characters.
func cleanFeeds(in []string) []string {
	out := make([]string, 0, len(in))
	for _, f := range in {
		if f = clipRunes(plainText(f), 64); f != "" && !slices.Contains(out, f) {
			out = append(out, f)
		}
	}
	slices.Sort(out)
	if len(out) > MaxIocFeeds {
		out = out[:MaxIocFeeds]
	}
	return out
}

// plainText replaces every control, format, line and paragraph separator character with a space and trims: a name that a device or an
// operator chose is shown as one line of text.
func plainText(s string) string {
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp) {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s, "?")))
}

// storedPairSQL is the newest stored hit of a pair newer than a cutoff, the row that a stronger or surer hit changes.
const storedPairSQL = `SELECT id, ts, dest, dest_kind, seen_via, blocked, ` + lookedUpSQL + `, source_id, listed_as, ` + strengthSQL + `
FROM (SELECT * FROM logs_ioc_hits WHERE src_ip = ?1 AND dest = ?2 AND ts > ?3 UNION ALL SELECT * FROM logs_ioc_hits WHERE src_ip = ?1 AND listed_as = ?2 AND ts > ?3)
ORDER BY ts DESC LIMIT 1`

// seenBeforeSQL counts the hits of a destination by any device newer than a cutoff, and those of them that went through.
const seenBeforeSQL = `SELECT count(*), coalesce(sum(` + strengthSQL + ` = 2), 0) FROM logs_ioc_hits WHERE ts > ?1 AND (dest = ?2 OR listed_as = ?2)`

// storeIOC writes the hits of a batch inside its transaction. A (device, listed name) pair has one row for IocDedupe: a hit that a stored
// one covers (recentHitSQL) is not new, and a stronger or surer one changes that row, which keeps its id (a pair whose incident was
// resolved since, iocRow.after, gets a new row). The table is cut to MaxIocRows. fresh gets the hits that are new or changed, in order.
func (s *Service) storeIOC(ctx context.Context, tx *sql.Tx, rows []iocRow, fresh *[]iocRow) error {
	if len(rows) == 0 {
		return nil
	}
	cutoff := store.FormatTS(s.ts().Add(-IocDedupe))
	for _, r := range rows {
		name, since := cmp.Or(r.listed, r.dest), max(cutoff, r.after)
		var last sql.NullString // a hit whose incident was resolved since the newest hit of its pair counts only hits newer than that one
		if err := tx.QueryRowContext(ctx, recentHitSQL, r.src, name, since, r.strength(), r.conf).Scan(&last); err != nil {
			return fmt.Errorf("logs: checking a hit: %w", err)
		}
		if last.Valid {
			continue
		}
		if r.strength() == sightThrough { // read before the row of the pair changes
			var before, through int
			if err := tx.QueryRowContext(ctx, seenBeforeSQL, cutoff, name).Scan(&before, &through); err != nil {
				return fmt.Errorf("logs: checking a hit: %w", err)
			}
			r.supersedes = before > 0 && through == 0
		}
		var old iocRow
		var oldTS string
		var oldStrength int
		err := tx.QueryRowContext(ctx, storedPairSQL, r.src, name, since).Scan(&old.id, &oldTS, &old.dest, &old.kind, &old.via, &old.blocked, &old.lookedUp, &old.source, &old.listed, &oldStrength)
		stored := err == nil
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("logs: checking a hit: %w", err)
		}
		if stored {
			r.id = old.id
			if oldStrength > r.strength() { // surer, but weaker: what was seen stays, how bad it is rises
				at, err := time.Parse(time.RFC3339Nano, oldTS)
				if err != nil {
					return fmt.Errorf("logs: checking a hit: %w", err)
				}
				r.at, r.dest, r.kind, r.via, r.blocked, r.lookedUp, r.source, r.listed = at, old.dest, old.kind, old.via, old.blocked, old.lookedUp, old.source, old.listed
			}
		}
		feeds, err := json.Marshal(r.feeds)
		if err != nil {
			return fmt.Errorf("logs: storing a hit: %w", err)
		}
		q := `INSERT INTO logs_ioc_hits (ts, src_ip, dest, dest_kind, seen_via, feeds, confidence, source_id, blocked, looked_up, listed_as, id, unannounced) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)`
		if stored {
			q = `UPDATE logs_ioc_hits SET ts = ?, src_ip = ?, dest = ?, dest_kind = ?, seen_via = ?, feeds = ?, confidence = ?, source_id = ?, blocked = ?, looked_up = ?, listed_as = ?, unannounced = 1 WHERE id = ?`
		}
		if _, err := tx.ExecContext(ctx, q, store.FormatTS(r.at), r.src, r.dest, r.kind, r.via, string(feeds), r.conf, r.source, r.blocked, r.lookedUp, r.listed, r.id); err != nil {
			return fmt.Errorf("logs: storing a hit: %w", err)
		}
		if err := listedRow(ctx, tx, r); err != nil {
			return err
		}
		*fresh = append(*fresh, r)
	}
	if len(*fresh) == 0 {
		return nil
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM logs_ioc_hits WHERE rowid IN (SELECT rowid FROM logs_ioc_hits ORDER BY ts DESC, rowid DESC LIMIT -1 OFFSET ?)`, MaxIocRows); err != nil {
		return fmt.Errorf("logs: cutting the hits: %w", err)
	}
	return nil
}

// IocSummaryTarget is the start of the target of the summary event of an hour in which hits went past IocEventsPerHour (S-LOG-4); the
// clock hour is appended, so each hour that overflows is its own incident.
const IocSummaryTarget = "more bad connections"

// noteBudgetOut logs, once per clock hour, that hits were stored and not announced because the hourly budget ran out, and announces
// that once as a logs.anomaly.detected event (notify opens a log_anomaly incident from it): "at least N more", the count of the batch
// that first ran over. The hits are in the digest.
// A summary a person resolved while the hour still runs over is announced again (a new incident), once per resolve.
func (s *Service) noteBudgetOut(ctx context.Context, n int, hour int64) {
	ev := AnomalyEvent{Source: "logs", Target: fmt.Sprintf("ioc:%s %d", IocSummaryTarget, hour),
		Title:    fmt.Sprintf("At least %d more known-bad addresses this hour, not announced one by one", n),
		What:     fmt.Sprintf("The limit of %d announced known-bad addresses an hour was reached; more were found and are not announced one by one.", IocEventsPerHour),
		Action:   "Open Logs and read Bad destinations: a device that meets this many listed addresses in an hour is probably infected.",
		Severity: "medium", Devices: []DeviceInfo{}, Link: badView}
	s.iocMu.Lock()
	first := s.iocCapLogged != hour
	again := !first && s.resolvedSince(ctx, EventAnomalyDetected, ev, s.iocCapAt)
	if first || again {
		s.iocCapLogged, s.iocCapAt = hour, s.now()
	}
	s.iocMu.Unlock()
	if !first && !again {
		return
	}
	if first {
		s.cfg.Log.WarnContext(ctx, "logs: more bad connections than the hourly limit of announcements; they are stored and shown in the digest, not announced", "not_announced", n, "limit", IocEventsPerHour)
	}
	if s.cfg.Events == nil {
		return
	}
	s.relayOrKeep(ctx, "the bad connections summary", []events.Event{{Name: EventAnomalyDetected, Data: ev}})
}

// iocBudget says how many of the new critical hits and of the other new hits may be announced now: at most IocEventsPerHour of each
// in a clock hour, and which hour that is (one reading of the clock, so a batch that crosses an hour is never counted in one and
// labelled with the next).
func (s *Service) iocBudget(critical, other int) (int, int, int64) {
	s.iocMu.Lock()
	defer s.iocMu.Unlock()
	h := s.now().Unix() / 3600
	if h != s.iocHour {
		s.iocHour, s.iocSent, s.iocSentCritical = h, 0, 0
	}
	critical = max(0, min(critical, IocEventsPerHour-s.iocSentCritical))
	other = max(0, min(other, IocEventsPerHour-s.iocSent))
	s.iocSentCritical += critical
	s.iocSent += other
	return critical, other, h
}

// listedRow adds the hit to what happened, so that the story of whoever is at that address shows it.
func listedRow(ctx context.Context, tx *sql.Tx, r iocRow) error {
	from, err := netip.ParseAddr(r.src)
	if err != nil {
		return nil //nolint:nilerr // a source that is no address belongs to no computer: the hit itself is stored and announced
	}
	ev, _ := cleanEvent(signature.Event{Type: story.RowListed, From: from})
	_, _, err = insertSecRow(ctx, tx, story.Row{Event: ev, SourceID: r.source, FirstAt: r.at, At: r.at, Count: 1,
		Listed: &story.Listed{Dest: clipRunes(plainText(r.dest), 120), Lists: clipRunes(strings.Join(r.feeds, ", "), 200), Blocked: r.blocked, LookedUp: r.lookedUp}})
	return err
}

// markAnnounced notes that the hits of a relayed announcement were announced.
func (s *Service) markAnnounced(ctx context.Context, unit []events.Event) {
	for _, e := range unit {
		if h, ok := e.Data.(IocHit); ok {
			s.announced(ctx, h.ID)
		}
	}
}

// announced clears the mark that a hit still waits to be announced. A failure costs one repeated announcement after a restart.
func (s *Service) announced(ctx context.Context, ids ...string) {
	raw, _ := json.Marshal(ids)
	if err := s.volumeExec(store.Detach(ctx), `UPDATE logs_ioc_hits SET unannounced = 0 WHERE id IN (SELECT value FROM json_each(?))`, string(raw)); err != nil {
		s.cfg.Log.WarnContext(ctx, "logs: noting what was announced failed", "err", err)
	}
}

// announceLeftover announces the hits that were stored and never announced: a process that stopped in between forgot them. Once,
// when the job starts.
func (s *Service) announceLeftover(ctx context.Context) {
	if s.cfg.Events == nil {
		return
	}
	rows, err := s.cfg.Volume.Reader().QueryContext(ctx, `SELECT id, ts, src_ip, dest, dest_kind, seen_via, feeds, confidence, source_id, blocked, `+lookedUpSQL+`, listed_as
		FROM logs_ioc_hits WHERE unannounced = 1 ORDER BY ts LIMIT ?`, MaxIocHitsPerBatch)
	if err != nil {
		s.cfg.Log.WarnContext(ctx, "logs: reading the hits that wait to be announced failed", "err", err)
		return
	}
	defer func() { _ = rows.Close() }()
	var left []iocRow
	for rows.Next() {
		var r iocRow
		var ts, feeds string
		if err := rows.Scan(&r.id, &ts, &r.src, &r.dest, &r.kind, &r.via, &feeds, &r.conf, &r.source, &r.blocked, &r.lookedUp, &r.listed); err != nil {
			s.cfg.Log.WarnContext(ctx, "logs: reading the hits that wait to be announced failed", "err", err)
			return
		}
		if r.at, err = time.Parse(time.RFC3339Nano, ts); err != nil || json.Unmarshal([]byte(feeds), &r.feeds) != nil {
			continue
		}
		left = append(left, r)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		s.cfg.Log.WarnContext(ctx, "logs: reading the hits that wait to be announced failed", "err", err)
		return
	}
	if len(left) == 0 {
		return
	}
	// The severity is not stored: it is the one of the listing as it is now.
	for i, r := range left {
		left[i].sev = "medium"
		if s.cfg.Feeds != nil {
			if l, found, err := s.cfg.Feeds.Lookup(ctx, r.kind, cmp.Or(r.listed, r.dest)); err == nil && found {
				left[i].sev = l.Severity()
			}
		}
	}
	s.announceIOC(ctx, left)
}

// announceIOC relays the events of the new hits of a committed batch to the event log of the main database (logs.db is another
// database: never inside the batch's transaction, and a rolled-back batch announces nothing). Without a bus nothing is sent. A hit whose
// events cannot be relayed is kept and relayed again with the next batch and by the purge pass (relayOrKeep), so a busy main database
// delays the alert, never loses it; the hit is stored and shown in the digest either way.
func (s *Service) announceIOC(ctx context.Context, fresh []iocRow) {
	if s.cfg.Events == nil {
		return
	}
	if len(fresh) == 0 {
		s.relayKept(ctx)
		return
	}
	// The batch is stored: announcing must not depend on the caller's context (a listener that is stopping cancels it, and the hit would never be
	// announced while the dedupe hides it for 24 hours), so it runs on its own bounded context.
	ctx, cancel := context.WithTimeout(store.Detach(ctx), iocAnnounceTimeout)
	defer cancel()
	critical := 0
	for _, r := range fresh {
		if r.sev == "critical" {
			critical++
		}
	}
	if nc, no, hour := s.iocBudget(critical, len(fresh)-critical); nc+no < len(fresh) {
		s.noteBudgetOut(ctx, len(fresh)-nc-no, hour)
		within := fresh[:0:0]
		var cut []string          // the summary stands for them: they are not announced later either
		for _, r := range fresh { // in the order of matchIOC: the most severe of each room go out
			room := &no
			if r.sev == "critical" {
				room = &nc
			}
			if *room > 0 {
				*room--
				within = append(within, r)
			} else {
				cut = append(cut, r.id)
			}
		}
		s.announced(ctx, cut...)
		fresh = within
	}
	if len(fresh) == 0 {
		return
	}
	ips := make([]string, len(fresh))
	for i, r := range fresh {
		ips[i] = r.src
	}
	devices := s.assetsFor(ctx, ips)
	c := s.credits(ctx)
	units := make([][]events.Event, len(fresh))
	for i, r := range fresh {
		hit := r.hit(devices)
		shown := hit // the incident text credits a list as it is shown
		shown.Feeds = credited(hit.Feeds, c)
		bad := badAddressEvent(shown, r.sev)
		bad.Supersedes = r.supersedes
		units[i] = []events.Event{{Name: EventIocHit, Data: hit}, {Name: EventBadAddress, Data: bad}}
	}
	s.relayOrKeep(ctx, "bad connections", units...)
}

// hit is the API form of a stored row, with the device that has the address (devices: by address; nil or missing = unknown).
func (r iocRow) hit(devices map[string]Device) IocHit {
	h := IocHit{ID: r.id, TS: r.at, SrcIP: r.src, Dest: r.dest, DestKind: r.kind, SeenVia: r.via, Feeds: r.feeds, Confidence: r.conf, Blocked: r.blocked, LookedUp: r.lookedUp}
	if r.listed != "" {
		listed := r.listed
		h.ListedAs = &listed
	}
	if d, ok := devices[r.src]; ok && d.ID != "" {
		id, name := d.ID, plainText(d.Name)
		h.AssetID, h.AssetName = &id, &name
	}
	return h
}

// badAddressEvent is the event notify and the SIEM forwarder read. A blocked attempt (h.Blocked) is said as one: "tried to reach … (blocked
// by <the device that logged it>)", and a name that was only asked for (h.LookedUp) as "looked up …", never "connected to". h.ListedAs is the parent name a feed lists when h.Dest is one of its
// subdomains: the text names it, and the incident is keyed on it, so the many subdomains of one listed name that a device asks
// for are one incident. sev is the severity of the incident (Listing.Severity); one that is not critical, high or medium is medium.
func badAddressEvent(h IocHit, sev string) BadAddressEvent {
	listed := ""
	if h.ListedAs != nil {
		listed = *h.ListedAs
	}
	who := h.SrcIP
	devices := []DeviceInfo{}
	if h.AssetID != nil && h.AssetName != nil && *h.AssetName != "" && len(*h.AssetID) <= MaxDeviceID { // a device notify would refuse makes the whole incident fail
		who = *h.AssetName + " (" + h.SrcIP + ")"
		devices = append(devices, DeviceInfo{ID: *h.AssetID, Name: clipRunes(*h.AssetName, MaxDeviceName)})
	}
	if sev != "critical" && sev != "high" {
		sev = "medium"
	}
	via := clipRunes(strings.TrimPrefix(h.SeenVia, "syslog:"), 120)
	kind, title := destWord(h.DestKind), clipRunes(who, 100)+" "+h.Did()+" "+h.Dest
	seen, mirror := mirrorSeen[h.SeenVia] // seen on the mirror port, not in a log: no device logged it, nothing says it was blocked
	if !mirror {
		seen = "Seen in the log of " + via + "."
	}
	action := "Open Logs and look at this connection. If nobody expected this device to talk to that address, take it off the network and ask its user what it was doing."
	switch {
	case h.Blocked:
		by := "blocked by " + clipRunes(cmp.Or(via, "the device that logged it"), 60)
		kind, title = kind+"; "+by, title+" ("+by+")"
		action = "Open Logs and look at this attempt. It was blocked, but a device that tries to reach a listed address may be infected: find out what on it made the request, and take it off the network if nobody expected it."
	case h.LookedUp:
		if !mirror {
			seen = "Seen in the log of " + via + ": a DNS query for the name."
		}
		seen += " A lookup alone is no connection."
		action = "Open Logs and see what else this device did. A web page or a security tool can cause a lookup alone; a device that keeps asking for this name, or also connects to it, may be infected: take it off the network if nobody expected it."
	}
	as := ""
	if listed != "" {
		as = " (listed as " + listed + ", with all of its subdomains)"
	}
	what := fmt.Sprintf("%s %s %s (%s), which %s%s. Confidence %d%%. %s", clipRunes(who, 300), h.Did(), h.Dest, kind, listedBy(h.Feeds), as, int(h.Confidence*100+0.5), seen)
	title += ", which a threat feed lists"
	return BadAddressEvent{
		Source: "logs", Target: clipRunes("ioc:"+cmp.Or(listed, h.Dest), MaxEventKey),
		Title:    clipRunes(title, MaxEventTitle),
		What:     clipRunes(what, MaxEventText),
		Action:   action,
		Severity: sev, Devices: devices, Link: badLink(cmp.Or(listed, h.Dest)),
		ID: h.ID, SrcIP: h.SrcIP, Dest: h.Dest, DestKind: h.DestKind, SeenVia: h.SeenVia, AssetID: h.AssetID, Blocked: h.Blocked, LookedUp: h.LookedUp, ListedAs: h.ListedAs,
	}
}

// mirrorSeen is how a bad-address event seen on the mirror port was seen, by seen_via.
var mirrorSeen = map[string]string{
	"span_dns":  "Seen on the mirror port: a DNS query for the name.",
	"span_sni":  "Seen on the mirror port: the server name of a TLS connection.",
	"span_http": "Seen on the mirror port: the host of a web request.",
	"span_flow": "Seen on the mirror port: a network flow to the address.",
}

func destWord(kind string) string {
	if kind == "domain" {
		return "a domain name"
	}
	return "an IP address"
}

func listedBy(feeds []string) string {
	if len(feeds) == 0 {
		return "a threat feed lists"
	}
	return "is listed by " + clipRunes(strings.Join(feeds, ", "), 300)
}

// assetsFor is the inventory device with each address, by address; no inventory or a failed read is no device (the hit is still worth showing).
func (s *Service) assetsFor(ctx context.Context, ips []string) map[string]Device {
	if s.cfg.Inventory == nil || len(ips) == 0 {
		return nil
	}
	found, err := s.cfg.Inventory.DevicesAt(ctx, slices.Compact(slices.Sorted(slices.Values(ips))))
	if err != nil {
		s.cfg.Log.WarnContext(ctx, "logs: could not look up the devices of the bad connections", "err", err)
		return nil
	}
	out := make(map[string]Device, len(found))
	for ip, ms := range found {
		if len(ms) == 1 { // a hit names one device: an address two devices have names none rather than a guess
			out[ip] = ms[0].Device
		}
	}
	return out
}

const iocColumns = `id, ts, src_ip, dest, dest_kind, seen_via, feeds, confidence, blocked, ` + lookedUpSQL + ` AS looked_up, listed_as`

// iocHits reads the newest hits since a time with at least minConf, newest first, with the device of each resolved now (INV-7).
func (s *Service) iocHits(ctx context.Context, where string, limit int, args ...any) ([]IocHit, error) {
	rows, err := s.cfg.Volume.Reader().QueryContext(ctx, `SELECT `+iocColumns+` FROM logs_ioc_hits WHERE `+where+` ORDER BY ts DESC, rowid DESC LIMIT `+fmt.Sprint(limit), args...)
	if err != nil {
		return nil, fmt.Errorf("logs: reading the bad connections: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []IocHit{}
	var ips []string
	for rows.Next() {
		var h IocHit
		var ts, feeds, listed string
		if err := rows.Scan(&h.ID, &ts, &h.SrcIP, &h.Dest, &h.DestKind, &h.SeenVia, &feeds, &h.Confidence, &h.Blocked, &h.LookedUp, &listed); err != nil {
			return nil, fmt.Errorf("logs: reading the bad connections: %w", err)
		}
		if listed != "" {
			h.ListedAs = &listed
		}
		if h.TS, err = time.Parse("2006-01-02T15:04:05.000Z", ts); err != nil {
			return nil, fmt.Errorf("logs: reading the bad connections: %w", err)
		}
		if err := json.Unmarshal([]byte(feeds), &h.Feeds); err != nil || h.Feeds == nil {
			h.Feeds = []string{}
		}
		out = append(out, h)
		ips = append(ips, h.SrcIP)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("logs: reading the bad connections: %w", err)
	}
	devices := s.assetsFor(ctx, ips)
	c := s.credits(ctx)
	for i, h := range out {
		if d, ok := devices[h.SrcIP]; ok && d.ID != "" {
			id, name := d.ID, plainText(d.Name)
			out[i].AssetID, out[i].AssetName = &id, &name
		}
		out[i].Feeds = credited(h.Feeds, c)
	}
	return out, nil
}

// IocHits returns the connections to listed destinations since a time whose confidence is at least minConf, newest first, at most
// MaxIocRead, with the device of each address resolved when it is read (INV-7). The read port of response's ioc_connection trigger.
func (s *Service) IocHits(ctx context.Context, since time.Time, minConf float64) ([]IocHit, error) {
	return s.iocHits(ctx, `ts >= ? AND confidence >= ?`, MaxIocRead, store.FormatTS(since), minConf)
}

// IocHit finds one hit by its id (response's evidence lookup: the same value the digest shows). found is false for an id that is not a
// hit, and for one that was purged.
func (s *Service) IocHit(ctx context.Context, id string) (IocHit, bool, error) {
	if id == "" || len(id) > 64 {
		return IocHit{}, false, nil
	}
	hits, err := s.iocHits(ctx, `id = ?`, 1, id)
	if err != nil || len(hits) == 0 {
		return IocHit{}, false, err
	}
	return hits[0], true, nil
}
