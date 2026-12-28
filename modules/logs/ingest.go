package logs

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/modules/logs/signature"
)

// ErrBatchTooLarge is returned by Ingest for more than MaxBatch lines.
var ErrBatchTooLarge = errors.New("logs: batch has more than the allowed number of lines")

// sanitizeLine turns the text a device sent into the text that is stored (INV-1: a device is an untrusted source). Invalid
// UTF-8 becomes U+FFFD, NUL and other control characters except tab become a space (a line is shown and exported as text;
// it is never interpreted), and a line longer than MaxLineBytes is cut on a character boundary and marked.
func sanitizeLine(s string) string {
	kept, _, _ := sanitizeBoth(s)
	return kept
}

// sanitizeBoth also gives the whole sanitized line when it is not what is stored, at most maxIngestLineBytes of it, for reading what the
// line says happened. A line that reaches that limit was cut, here or by the listener: beyond is true then, and full ends before its last,
// possibly half, word, so that a cut address is never another address. A line that only ends in the words of the mark was not cut: whoever
// can write the end of a line must not be able to say so.
func sanitizeBoth(s string) (kept, full string, beyond bool) {
	early := false
	beyond = len(s) >= maxIngestLineBytes
	if len(s) > maxIngestLineBytes { // before the walks below: a huge line costs 4x the kept size at most
		s, early = s[:runeCut(s, maxIngestLineBytes)], true
	}
	s = strings.ToValidUTF8(s, "\uFFFD")
	if strings.IndexFunc(s, isControl) >= 0 {
		s = strings.Map(func(r rune) rune {
			if isControl(r) {
				return ' '
			}
			return r
		}, s)
	}
	if beyond || len(s) > maxIngestLineBytes { // U+FFFD is longer than the byte it stands for
		beyond = true
		full = s[:runeCut(s, maxIngestLineBytes)]
		full = strings.TrimRight(full[:strings.LastIndexAny(full, " \t,\"|;")+1], " ") + signature.CutMark
	}
	s = strings.TrimRight(s, " ")
	if len(s) <= MaxLineBytes && !early { // a line that was cut before is always marked, whatever is left of it
		return s, full, beyond
	}
	if full == "" {
		full = s
	}
	return s[:runeCut(s, MaxLineBytes-len(signature.CutMark))] + signature.CutMark, full, beyond
}

// runeCut is the most of n bytes of s that ends on a character boundary.
func runeCut(s string, n int) int {
	if len(s) <= n {
		return len(s)
	}
	for k := 0; k < utf8.UTFMax-1 && n > 0 && !utf8.RuneStart(s[n]); k++ { // a rune is at most 4 bytes: three steps back at most
		n--
	}
	return n
}

// isControl says whether a rune must not reach a stored line: every control (Cc: C0, DEL, C1 with NEL), format (Cf: the
// bidirectional overrides and isolates, zero-width characters, byte order mark, soft hyphen) and line or paragraph
// separator (Zl, Zp) except tab. A device could otherwise make a line read reversed, hide text from the search, or
// start what looks like a second line in the page and in the export. They become a space.
func isControl(r rune) bool {
	return r != '\t' && unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp)
}

// Ingest stores a batch of received lines in one transaction on logs.db: at most one write per batch, never on the
// main database, so a flood never waits for the core writer and never holds it. Lines of a source that is not declared
// are dropped and counted (FORBID-5). At most MaxBatch lines (ErrBatchTooLarge). A line's time is its receive time,
// receive time, and one outside [now - what its source keeps, now] (zero, in the future, older) is now: a line
// dated on that boundary would be deleted by the next purge. The lines of a source that does not save them (Policy) are read like the
// others, for the counters, the matching and Received, and are not written. When what the sources keep passes the shared limit, or
// the pages of logs.db the disk room (limits, read from a cache), the purge job is woken (at most one purge at a time, in the job); Ingest
// never waits for it. While storing is paused (the disk is nearly full for reasons other than the logs: settlePause) the lines of
// declared sources are not written to logs_events and are counted (IngestResult.Dropped); the counters, the IOC hits and Received go
// on as usual, and the purge is not woken.
func (s *Service) Ingest(ctx context.Context, lines []Line) (IngestResult, error) {
	var res IngestResult
	if len(lines) > MaxBatch {
		return res, ErrBatchTooLarge
	}
	if len(lines) == 0 {
		return res, nil
	}
	known, senders, names, err := s.sourceKinds(ctx)
	if err != nil {
		return res, err
	}
	now := s.ts()
	pol, err := s.policies(ctx)
	if err != nil {
		return res, err
	}
	type key struct {
		source string
		bucket int64
	}
	buckets := map[key]int{}
	seen := map[string]time.Time{}
	keep := make([]Line, 0, len(lines))
	save := make([]Line, 0, len(lines))
	var savedAs []int // for each kept line, its place in save; -1: not saved
	for _, l := range lines {
		if known[l.SourceID] == "" {
			res.Unknown++
			continue
		}
		if l.At.IsZero() || l.At.After(now) || l.At.Before(now.Add(-pol[l.SourceID].keep())) {
			l.At = now // the time is the receive time: one outside the time its source keeps is a bug of the sender or of the listener
		}
		l.At = l.At.UTC().Truncate(time.Millisecond)
		l.Text, l.full, l.beyond = sanitizeBoth(l.Text)
		keep = append(keep, l)
		savedAs = append(savedAs, -1)
		if pol[l.SourceID].SaveLines {
			savedAs[len(savedAs)-1] = len(save)
			save = append(save, l)
		}
		buckets[key{l.SourceID, l.At.Unix() / bucketSeconds}]++
		if l.At.After(seen[l.SourceID]) {
			seen[l.SourceID] = l.At
		}
	}
	if len(keep) == 0 {
		return res, nil
	}
	// The bounds from the cache (no write, nothing from core's writer). A limit that cannot be read is not a reason to fail a batch: the
	// hourly purge still runs. While storing is paused (the disk is nearly full for reasons other than the logs) the lines are not
	// written and are counted as dropped; the detection that reads them goes on (the bounded counters, the IOC hits, Received), and the
	// purge is not woken for them.
	space, spaceErr := s.spaceNow(ctx)
	paused := spaceErr == nil && space.paused
	sigs := s.tally(known, senders, s.inUse(ctx), keep, s.neverCounted(ctx))
	for k, v := range sigs.daily { // the sample is a copy of a line: none is kept of a source that does not save its lines
		if !pol[k.source].SaveLines {
			v.sample = ""
		}
	}
	hits, _ := s.matchIOC(ctx, sigs.conns, names) // before the transaction: the writer is not held while the feeds are read
	var size pages
	var total int64
	var full bool
	var fresh []iocRow
	var noted bool
	var ids []int64 // by the place of a kept line
	err = s.cfg.Volume.Write(ctx, func(tx *sql.Tx) error {
		fresh = fresh[:0]
		ids = nil
		var saved []int64
		if !paused {
			if saved, full, err = storeLines(ctx, tx, save, pol); err != nil {
				return err
			}
		}
		if len(sigs.events)+len(sigs.missed) > 0 && len(saved) > 0 {
			ids = make([]int64, len(keep))
			for i, n := range savedAs {
				if n >= 0 {
					ids[i] = saved[n]
				}
			}
		}
		if noted, err = s.storeEvents(ctx, tx, sigs.events, ids); err != nil {
			return err
		}
		for k, n := range buckets {
			if err := countLines(ctx, tx, k.source, k.bucket, n); err != nil {
				return err
			}
		}
		for id, at := range seen {
			if _, err := tx.ExecContext(ctx, `INSERT INTO logs_source_seen (source_id, last_received) VALUES (?, ?) ON CONFLICT (source_id) DO UPDATE SET last_received = max(last_received, excluded.last_received)`, id, store.FormatTS(at)); err != nil {
				return fmt.Errorf("logs: noting the last line: %w", err)
			}
		}
		if err := s.storeSignatures(ctx, tx, sigs); err != nil {
			return err
		}
		if err := s.storeIOC(ctx, tx, hits, &fresh); err != nil {
			return err
		}
		if total, err = keptBytes(ctx, tx); err != nil { // one row per source
			return err
		}
		size, err = measure(ctx, tx) // two PRAGMAs of the transaction: no scan
		return err
	})
	if err != nil {
		return IngestResult{}, err
	}
	sigs.commit.apply(s) // the exact counts of the addresses that did not get a row, now that the batch is stored
	for k, i := range sigs.missed {
		if len(ids) > 0 && ids[i] != 0 {
			s.missed.note(k.differs, rawLine{id: ids[i], at: keep[i].At, source: k.source, text: keep[i].Text})
		}
	}
	if noted {
		s.wakeStories()
	}
	s.announceIOC(ctx, fresh)
	if s.cfg.Received != nil {
		out := make([]StoredLine, len(keep))
		for i, l := range keep {
			out[i] = StoredLine{SourceID: l.SourceID, SourceName: names[l.SourceID], Kind: known[l.SourceID], At: l.At, Text: l.Text}
		}
		s.cfg.Received(ctx, out)
	}
	res.Unsaved = len(keep) - len(save)
	if paused {
		s.drop(len(save))
		res.Dropped = len(save)
		return res, nil
	}
	res.Stored = len(save)
	if full || (spaceErr == nil && space.over(total, size.used)) {
		s.startPurge()
	}
	return res, nil
}

// storeLines writes the lines of a batch to logs_events, returns their ids in order, and adds their bytes to the size of their source and to logs_volume.line_bytes
// (an older binary reads it). full says that a source is now over its own limit.
func storeLines(ctx context.Context, tx *sql.Tx, lines []Line, pol map[string]namedPolicy) (ids []int64, full bool, err error) {
	if len(lines) == 0 {
		return nil, false, nil
	}
	ins, err := tx.PrepareContext(ctx, `INSERT INTO logs_events (ts, source_id, line) VALUES (?, ?, ?)`)
	if err != nil {
		return nil, false, fmt.Errorf("logs: storing lines: %w", err)
	}
	defer func() { _ = ins.Close() }()
	ids = make([]int64, len(lines))
	added := int64(0)
	per := map[string]sourceSize{}
	for i, l := range lines {
		added += int64(len(l.Text))
		z := per[l.SourceID]
		z.bytes, z.lines = z.bytes+int64(len(l.Text)), z.lines+1
		per[l.SourceID] = z
		res, err := ins.ExecContext(ctx, store.FormatTS(l.At), l.SourceID, l.Text)
		if err == nil {
			ids[i], err = res.LastInsertId()
		}
		if err != nil {
			return nil, false, fmt.Errorf("logs: storing a line: %w", err)
		}
	}
	for id, z := range per {
		if err := addSize(ctx, tx, id, z.bytes, z.lines); err != nil {
			return nil, false, err
		}
		if limit := pol[id].MaxBytes; limit != nil {
			now := sourceSize{}
			if err := tx.QueryRowContext(ctx, `SELECT bytes, lines FROM logs_source_size WHERE source_id = ?`, id).Scan(&now.bytes, &now.lines); err != nil {
				return nil, false, fmt.Errorf("logs: reading the size of a source: %w", err)
			}
			full = full || now.disk() > *limit
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE logs_volume SET line_bytes = line_bytes + ? WHERE id = 1`, added); err != nil {
		return nil, false, fmt.Errorf("logs: counting bytes: %w", err)
	}
	return ids, full, nil
}

// countLines adds n lines to a source's 5-minute counter.
func countLines(ctx context.Context, tx *sql.Tx, source string, bucket int64, n int) error {
	if _, err := tx.ExecContext(ctx, `INSERT INTO logs_source_buckets (source_id, bucket, lines) VALUES (?, ?, ?) ON CONFLICT (source_id, bucket) DO UPDATE SET lines = lines + excluded.lines`, source, bucket, n); err != nil {
		return fmt.Errorf("logs: counting lines: %w", err)
	}
	return nil
}

// purgeGap is the least time between two purges that a kick starts.
const purgeGap = time.Minute

// startPurge wakes the purge job: a non-blocking send on the buffered kick channel, so a flood over the bound gives one
// wake-up, not one per batch, and Ingest never waits (it holds no lock and may not wait for the core writer that the audit
// rows of the purge need, INV-12). With the module off no job listens and the send just fills the buffer: nothing runs.
// The purge itself runs in the job (Jobs), under core/jobs' context: shutting down cancels it (the job is Housekeeping, so turning the module off does not).
func (s *Service) startPurge() {
	select {
	case s.kick <- struct{}{}:
	default:
	}
}

// sourceKinds maps the id of every declared source to its device kind, and to the address that it sends from (one small read on the main
// database): the sender is the log sender, never the peer a line is about.
func (s *Service) sourceKinds(ctx context.Context) (kinds map[string]string, senders map[string]netip.Addr, names map[string]string, err error) {
	rows, err := s.cfg.Config.Reader().QueryContext(ctx, `SELECT id, kind, sender_ip, name FROM logs_sources`)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("logs: reading sources: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out, senders, names := map[string]string{}, map[string]netip.Addr{}, map[string]string{}
	for rows.Next() {
		var id, kind, ip, name string
		if err := rows.Scan(&id, &kind, &ip, &name); err != nil {
			return nil, nil, nil, fmt.Errorf("logs: reading sources: %w", err)
		}
		out[id], names[id] = kind, name
		if a, err := netip.ParseAddr(ip); err == nil {
			senders[id] = a.Unmap()
		}
	}
	return out, senders, names, rows.Err()
}

// sourceIDs is the set of declared source ids (one small read on the main database; reads do not wait for its writer).
func (s *Service) sourceIDs(ctx context.Context) (map[string]bool, error) {
	rows, err := s.cfg.Config.Reader().QueryContext(ctx, `SELECT id FROM logs_sources`)
	if err != nil {
		return nil, fmt.Errorf("logs: reading sources: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]bool{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("logs: reading sources: %w", err)
		}
		out[id] = true
	}
	return out, rows.Err()
}
