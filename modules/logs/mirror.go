package logs

import (
	"context"
	"database/sql"
	"errors"
	"net/netip"
	"time"

	"github.com/knt048/vedette/modules/logs/signature"
)

// Mirror-port matching (S-LOG-4, SPAN half; INV-2, FORBID-1): the passive sensor reads, on a mirror port, which LAN device asked for
// which name (a DNS query, the server name of a TLS connection, the host of a web request) or had a flow to which address, and core
// hands that to MatchMirror. Every destination is looked up in the threat feeds exactly as a firewall line's is (matchIOC: the same
// cache, the same subdomain rule, the same dedupe and the same events) and the matches are stored in logs_ioc_hits with seen_via
// span_dns, span_sni, span_http or span_flow. The metadata itself is stored only when an administrator turned on saving it for the
// mirror port (Policy of MirrorSourceID, off by default): then each item is one line of the log ("192.168.1.20 looked up example.com"),
// kept and bounded like the lines of any source. Off, no name, flow or count that matches nothing is kept anywhere.

// MirrorItem is one piece of mirror-port metadata: Kind is "dns", "sni", "http" (Dest is a name) or "flow" (Dest is an address).
type MirrorItem struct {
	Kind string
	At   time.Time
	Src  netip.Addr
	Dest string
}

// MaxMirrorBatch is the most items one MatchMirror call takes (the sensor protocol's MaxMetadataItems).
const MaxMirrorBatch = 1000

// MirrorSourceID is the source_id of a hit seen on the mirror port and of the lines saved from it: not a row of logs_sources (no
// device sends it), and of the shape the column takes.
const MirrorSourceID = "span"

// mirrorSeenBack is how old a mirror item's time may be; an older one, or one in the future, is dated now (the sensor delivers
// within minutes, so such a time is a wrong clock).
const mirrorSeenBack = time.Hour

// mirrorVia is the seen_via of each kind of item.
var mirrorVia = map[string]string{"dns": "span_dns", "sni": "span_sni", "http": "span_http", "flow": "span_flow"}

// ErrMirrorIncomplete is returned by MatchMirror when part of the batch was not looked at (a feed lookup failed, or the batch
// had more than MaxIocHitsPerBatch new hits): the most severe of the hits found are stored, and the caller should send the batch again.
var ErrMirrorIncomplete = errors.New("logs: part of the mirror batch was not matched; send it again")

// ErrMirrorBatchTooLarge is returned by MatchMirror for more than MaxMirrorBatch items.
var ErrMirrorBatchTooLarge = errors.New("logs: mirror batch has more than the allowed number of items")

// mirrorVerb says, in a saved line, what the device did with the destination.
var mirrorVerb = map[string]string{"dns": "looked up", "sni": "opened a TLS connection to", "http": "sent a web request to", "flow": "connected to"}

// MatchMirror matches a batch of mirror-port metadata against the threat feeds and stores the hits (one per device and listed
// destination a day, as for a firewall line), then announces the new ones. Items it cannot use are skipped one by one: an unknown
// kind, a source that is not a LAN address or is the box, its gateway or a decoy (NeverCount), a destination that no feed can list
// (a private or reserved address, a name of a bad shape). It fails when the hits cannot be stored, and with ErrMirrorIncomplete
// when part of the batch could not be looked at. When the mirror port saves its lines, every usable item is stored too, once: a batch
// that comes again after ErrMirrorIncomplete does not store its items twice.
func (s *Service) MatchMirror(ctx context.Context, items []MirrorItem) error {
	if len(items) > MaxMirrorBatch {
		return ErrMirrorBatchTooLarge
	}
	pol, err := s.policies(ctx)
	if err != nil {
		return err
	}
	save := pol[MirrorSourceID].SaveLines
	if len(items) == 0 || (s.cfg.Feeds == nil && !save) {
		return nil
	}
	never := s.neverCounted(ctx)
	now := s.ts()
	conns := map[connKey]connObs{}
	var lines []mirrorLine
	for _, it := range items {
		via, ok := mirrorVia[it.Kind]
		src := it.Src.Unmap()
		if !ok || !signature.LocalOK(src) || never(src) {
			continue
		}
		var kind, dest string
		if it.Kind == "flow" {
			a, err := netip.ParseAddr(it.Dest)
			if err != nil || !signature.PublicDest(a.Unmap()) {
				continue
			}
			kind, dest = signature.KindIP, a.Unmap().String()
		} else {
			if dest, ok = signature.CleanDomain(it.Dest); !ok {
				continue
			}
			kind = signature.KindDomain
		}
		at := it.At.UTC().Truncate(time.Millisecond)
		if at.IsZero() || at.After(now) || at.Before(now.Add(-mirrorSeenBack)) {
			at = now
		}
		if save {
			lines = append(lines, mirrorLine{at: at, text: src.String() + " " + mirrorVerb[it.Kind] + " " + dest})
		}
		k := connKey{src, kind, dest}
		o, seen := conns[k] // of one pair, the strongest sighting is kept, then the earliest
		n := connObs{source: MirrorSourceID, at: at, via: via, lookedUp: it.Kind == "dns"}
		if st, old := n.strength(), o.strength(); !seen || st > old || st == old && at.Before(o.at) {
			conns[k] = n
		}
	}
	if err := s.saveMirror(ctx, lines, pol); err != nil {
		return err
	}
	if s.cfg.Feeds == nil {
		return nil
	}
	hits, complete := s.matchIOC(ctx, conns, nil) // before the transaction: the writer is not held while the feeds are read
	if len(hits) > 0 {
		var fresh []iocRow
		if err := s.cfg.Volume.Write(ctx, func(tx *sql.Tx) error {
			fresh = fresh[:0]
			return s.storeIOC(ctx, tx, hits, &fresh)
		}); err != nil {
			return err
		}
		s.announceIOC(ctx, fresh)
	}
	if !complete {
		// The hits found so far are stored; the batch comes again and the stored pairs are skipped as repeats, so the rest is
		// looked at then.
		return ErrMirrorIncomplete
	}
	s.mirrorDone(nil)
	return nil
}

// mirrorLine is one item of the mirror port as it is saved.
type mirrorLine struct {
	at   time.Time
	text string
}

// mirrorDone remembers the lines of a batch that will come again (nil: none).
func (s *Service) mirrorDone(lines map[mirrorLine]bool) {
	s.mirrorMu.Lock()
	s.mirrorSaved = lines
	s.mirrorMu.Unlock()
}

// saveMirror stores the lines of a batch that were not stored when the batch came before, and counts them like those of any source.
// Nothing is stored while storing is paused (the disk is nearly full: settlePause); the matching goes on.
func (s *Service) saveMirror(ctx context.Context, all []mirrorLine, pol map[string]namedPolicy) error {
	s.mirrorMu.Lock()
	before := s.mirrorSaved
	s.mirrorMu.Unlock()
	seen := make(map[mirrorLine]bool, len(all))
	lines := make([]Line, 0, len(all))
	buckets := map[int64]int{}
	for _, l := range all {
		if !before[l] && !seen[l] {
			lines = append(lines, Line{SourceID: MirrorSourceID, At: l.at, Text: l.text})
			buckets[l.at.Unix()/bucketSeconds]++
		}
		seen[l] = true
	}
	if len(lines) == 0 {
		return nil
	}
	space, spaceErr := s.spaceNow(ctx)
	if spaceErr == nil && space.paused {
		s.drop(len(lines))
		s.mirrorDone(seen)
		return nil
	}
	var size pages
	var total int64
	var full bool
	if err := s.cfg.Volume.Write(ctx, func(tx *sql.Tx) (err error) {
		if _, full, err = storeLines(ctx, tx, lines, pol); err != nil {
			return err
		}
		for b, n := range buckets {
			if err := countLines(ctx, tx, MirrorSourceID, b, n); err != nil {
				return err
			}
		}
		if total, err = keptBytes(ctx, tx); err != nil {
			return err
		}
		size, err = measure(ctx, tx)
		return err
	}); err != nil {
		return err
	}
	s.mirrorDone(seen)
	if full || (spaceErr == nil && space.over(total, size.used)) {
		s.startPurge()
	}
	return nil
}

// mirrorView is the mirror port for GET /logs/sources: nil when none is set or its state cannot be read (logged).
func (s *Service) mirrorView(ctx context.Context, p namedPolicy, k Kept, perHour int) *MirrorView {
	if s.cfg.Mirror == nil {
		return nil
	}
	m, err := s.cfg.Mirror(ctx)
	if err != nil {
		s.cfg.Log.WarnContext(ctx, "logs: the state of the mirror port could not be read", "err", err)
		return nil
	}
	if m == nil {
		return nil
	}
	v := &MirrorView{ID: MirrorSourceID, Name: p.name, Iface: m.Iface, State: "silent", PacketsPerS: m.PacketsPS, LinesPerHour: perHour, Policy: p.Policy, Kept: k}
	if m.Receiving {
		v.State = "receiving"
	}
	if !m.LastPacket.IsZero() {
		at := m.LastPacket.UTC()
		v.LastPacketAt = &at
	}
	return v
}
