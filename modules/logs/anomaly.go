package logs

import (
	"cmp"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/knt048/vedette/core/events"
	"github.com/knt048/vedette/core/jobs"
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/modules/logs/signature"
)

// The baseline (INV-6). Counters are per UTC day, so the last 24 hours are estimated the way a sliding-window rate limiter does:
// today's lines plus the part of yesterday's that is still inside the window. The baseline is the 7 full days before
// yesterday, so that neither the window nor its edge is part of what it is compared with.
const (
	// BaselineDays is the length of the baseline (baseline_days of the digest).
	BaselineDays = 7
	// WarmUp is how long a source is silent after its first line: no "new", no spike and no event (the first
	// pull is not news). A kind of line seen during it belongs to the baseline.
	WarmUp = 24 * time.Hour
	// SpikeFloor and SpikeFactor: a spike is at least max(SpikeFloor, SpikeFactor x baseline_per_day) lines in 24 hours.
	SpikeFloor  = 20
	SpikeFactor = 5
	// DigestMax is how many new items and how many spikes the digest lists (in the order of rank: bounded first, then the rarest new).
	DigestMax = 20
	// MaxEventText, MaxEventKey, MaxEventTitle, MaxDeviceID and MaxDeviceName are what notify accepts (modules/notify/incidents.go
	// validate): what and action at most 1,000 characters, source and target 200, the title 200, a device id 96 bytes and a name 253.
	MaxEventText  = 1000
	MaxEventKey   = 200
	MaxEventTitle = 200
	MaxDeviceID   = 96
	MaxDeviceName = 253
	// DetectEvery is how often the anomaly job looks.
	// ponytail: a full read of the last 10 days of counters every 5 minutes (measured in TestMeasureDigestCost);
	// past about 200,000 rows read only today and yesterday and keep the baseline in memory.
	DetectEvery = 5 * time.Minute
	// EventAnomalyDetected is the event notify opens an incident from (notify/events.go).
	EventAnomalyDetected = "logs.anomaly.detected"

	day = 24 * time.Hour
)

// AnomalyEvent is the data of logs.anomaly.detected. Source and Target are the key notify groups incidents by (the same kind, source
// and target still open count up instead of opening another), so one event stands for every anomaly of a source that aims at the
// same target. Every string comes from a device's log (untrusted): notify cuts it and shows it as plain text.
type AnomalyEvent struct {
	Source   string       `json:"source"`   // the name of the log source
	Target   string       `json:"target"`   // the address the lines are about, or the signature when they have none
	Title    string       `json:"title"`    // one English sentence, at most 200 characters
	What     string       `json:"what"`     // the signatures with their counts and one example line
	Action   string       `json:"action"`   // what to do
	Severity string       `json:"severity"` // low
	Devices  []DeviceInfo `json:"devices"`  // the inventory devices that match (may be empty)
	// Link opens the lines on the Logs page (links.go); "" or "/logs" when there is nothing to narrow to.
	Link string `json:"link,omitempty"`
}

// DeviceInfo is a device of AnomalyEvent.
type DeviceInfo struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// anomaly is one new or spiking signature of one source.
type anomaly struct {
	Kind      string // "new" or "spike"
	SourceID  string
	Signature string
	Count     int       // lines in the 24 hours (an estimate for a spike)
	Base      float64   // baseline_per_day (spike)
	First     time.Time // first time seen (new)
	Bounded   bool      // the signature comes from a vocabulary of shipped data (a known log id or event id)
}

// ponytail: a spike's ref is the UTC day, so a bounded spike is announced or named best effort within the day it is seen (a spike that goes
// on is evaluated again the next day); upgrade path: key the ref on the day the spike started.
//
// rank orders anomalies for the digest and for the events. A signature that shipped data can name comes before one that the miner made
// (a log id or an event id the product knows is what a person needs to see; what the miner made can be a list of user names), and
// then the rarest first: a burst of new kinds of line (a brute force, a scan) is many signatures of about the same count, and the one
// real event is the one with one line. A spike is the opposite: the one with most lines first. So the order is: bounded new, bounded
// spike, mined new (the rarest first), mined spike (the most lines first), and last the text, so that the order is fixed. Bounded new items are the exception to "rarest first": the one first seen last goes first whatever its
// count, so a real event of 2 or 50 lines is not behind a flood of 1-line items; for the mined new items it breaks ties.
func rank(a, b anomaly) int {
	switch {
	case a.Bounded != b.Bounded:
		if a.Bounded {
			return -1
		}
		return 1
	case a.Kind != b.Kind:
		if a.Kind == "new" {
			return -1
		}
		return 1
	case a.Bounded && a.Kind == "new" && !a.First.Equal(b.First): // bounded new: the newest first whatever the count (a flood of 1-line items must not delay a real event of 2 or 50 lines)
		if a.First.After(b.First) {
			return -1
		}
		return 1
	case a.Count != b.Count && a.Kind == "new":
		return a.Count - b.Count
	case a.Count != b.Count:
		return b.Count - a.Count
	case a.Kind == "new" && !a.First.Equal(b.First): // equal counts: the one first seen last goes first, so a real new event is not behind a flood
		if a.First.After(b.First) {
			return -1
		}
		return 1
	}
	return strings.Compare(a.SourceID+"\x00"+a.Signature, b.SourceID+"\x00"+b.Signature)
}

// anomalies reads the last 9 days of counters, per signature and day, and returns every new kind of line and every spike of the sources that are past
// their warm-up. names maps a declared source to its row; counters of a source that is not declared are not read as news.
func (s *Service) anomalies(ctx context.Context, now time.Time) ([]anomaly, map[string]sourceRow, error) {
	srcs, err := s.loadSources(ctx)
	if err != nil {
		return nil, nil, err
	}
	names := make(map[string]sourceRow, len(srcs))
	for _, r := range srcs {
		names[r.ID] = r
	}
	now = now.UTC()
	today := now.Truncate(day)
	dayStr := func(t time.Time) string { return t.Format("2006-01-02") }
	baseFrom, baseTo := today.Add(-(BaselineDays+1)*day), today.Add(-2*day)
	// The counters are kept for BaselineDays+2 days: the oldest day is read only to know when each source started (the baseline needs
	// the full 7 days after it), not for "new" or the baseline itself.
	rows, err := s.cfg.Volume.Reader().QueryContext(ctx, `SELECT source_id, signature, day, count, first_seen, mined
		FROM logs_signature_daily WHERE day >= ? AND signature <> ?`, dayStr(today.Add(-(BaselineDays+2)*day)), OtherSignature)
	if err != nil {
		return nil, nil, fmt.Errorf("logs: reading signature counters: %w", err)
	}
	defer func() { _ = rows.Close() }()
	type key struct{ source, sig string }
	const span = BaselineDays + 3 // today, yesterday and the 8 days before: back = 0..9
	type sigRow struct {
		n     [span]int // lines of the day that many days back
		first string    // the earliest first_seen of the days from baseFrom on (a fixed-width text: it sorts as time does)
		mined bool
	}
	back := make(map[string]int, span)
	for i := 0; i < span; i++ {
		back[dayStr(today.Add(-time.Duration(i)*day))] = i
	}
	all := map[key]*sigRow{}
	startedAt := map[string]string{} // when each source was first heard from, as far as the counters read go back
	for rows.Next() {
		var k key
		var d, first string
		var n, mined int
		if err := rows.Scan(&k.source, &k.sig, &d, &n, &first, &mined); err != nil {
			return nil, nil, fmt.Errorf("logs: reading signature counters: %w", err)
		}
		if t, ok := startedAt[k.source]; !ok || first < t {
			startedAt[k.source] = first
		}
		i, ok := back[d]
		if !ok || i > BaselineDays+1 {
			continue // the oldest day is read only for the start of the source
		}
		r := all[k]
		if r == nil {
			r = &sigRow{first: first, mined: mined == 1}
			all[k] = r
		}
		if first < r.first {
			r.first = first
		}
		r.n[i] = n
	}
	if err := rows.Err(); err != nil {
		return nil, nil, fmt.Errorf("logs: reading signature counters: %w", err)
	}
	started := make(map[string]time.Time, len(startedAt))
	for id, ts := range startedAt {
		t, err := time.Parse("2006-01-02T15:04:05.000Z", ts)
		if err != nil {
			return nil, nil, fmt.Errorf("logs: reading signature counters: %w", err)
		}
		started[id] = t
	}
	for _, r := range srcs { // a change of kind or sender starts the source again: its signatures mean something else now
		if t, ok := started[r.ID]; ok && r.Since.After(t) {
			started[r.ID] = r.Since
		}
		r.Started = started[r.ID]
		names[r.ID] = r // the digest reads how many days of logs it has from here (history_days)
	}
	frac := float64(now.Sub(today)) / float64(day)
	var out []anomaly
	for k, r := range all {
		if _, ok := names[k.source]; !ok {
			continue
		}
		warmEnd := started[k.source].Add(WarmUp)
		if now.Before(warmEnd) {
			continue // the source is still warming up
		}
		first, err := time.Parse("2006-01-02T15:04:05.000Z", r.first)
		if err != nil {
			return nil, nil, fmt.Errorf("logs: reading signature counters: %w", err)
		}
		if !first.Before(now.Add(-day)) && !first.Before(warmEnd) { // not seen before this window, and not during the warm-up
			out = append(out, anomaly{Kind: "new", SourceID: k.source, Signature: k.sig, Count: r.n[0] + r.n[1], First: first, Bounded: !r.mined})
			continue
		}
		// The baseline: the full days the source existed, among the 7 before yesterday (the day it started is partial and left out).
		lo := baseFrom
		if f := started[k.source].Truncate(day).Add(day); f.After(lo) {
			lo = f
		}
		if lo.After(baseTo) {
			continue // no full day to compare with yet
		}
		n, sum := 0, 0
		for d := lo; !d.After(baseTo); d = d.Add(day) {
			n++
			sum += r.n[back[dayStr(d)]]
		}
		est := float64(r.n[0]) + float64(r.n[1])*(1-frac)
		perDay := float64(sum) / float64(n)
		if est >= math.Max(SpikeFloor, SpikeFactor*perDay) {
			out = append(out, anomaly{Kind: "spike", SourceID: k.source, Signature: k.sig, Count: int(math.Round(est)), Base: math.Round(perDay*10) / 10, Bounded: !r.mined})
		}
	}
	return out, names, nil
}

// detail is what the counters know about one signature of one source, besides its count: where its lines were aimed and an example.
type detail struct {
	dest   string // the destination of the latest line
	sample string // the sample of the newest row
}

// detailOf reads where the latest line of a signature was aimed and its newest sample, over the counters kept (one lookup on the
// index of the source and signature: at most 10 rows, not a read of the source).
func (s *Service) detailOf(ctx context.Context, source, sig string, now time.Time) (detail, error) {
	m, err := s.detailsOf(ctx, source, []string{sig}, now)
	return m[sig], err
}

// detailChunk is how many signatures one detailsOf query names (SQLite allows far more bound values; this keeps a statement small).
const detailChunk = 200

// detailsOf is detailOf for many signatures of one source, one query per detailChunk of them instead of one per signature: a pass
// over a flood (MaxAnomaliesPerPass items) made hundreds of lookups every five minutes.
func (s *Service) detailsOf(ctx context.Context, source string, sigs []string, now time.Time) (map[string]detail, error) {
	out := make(map[string]detail, len(sigs))
	since := now.UTC().Add(-(BaselineDays + 2) * day).Format("2006-01-02")
	for part := range slices.Chunk(sigs, detailChunk) {
		args := make([]any, 0, len(part)+2)
		args = append(args, source, since)
		for _, sig := range part {
			args = append(args, sig)
		}
		rows, err := s.cfg.Volume.Reader().QueryContext(ctx, `SELECT signature, dest, sample FROM logs_signature_daily WHERE source_id = ? AND day >= ? AND signature IN (?`+
			strings.Repeat(", ?", len(part)-1)+`) ORDER BY signature, day`, args...)
		if err != nil {
			return nil, fmt.Errorf("logs: reading signature details: %w", err)
		}
		for rows.Next() { // oldest day first within a signature, so the newest non-empty value wins
			var sig, dest, sample string
			if err := rows.Scan(&sig, &dest, &sample); err != nil {
				_ = rows.Close()
				return nil, fmt.Errorf("logs: reading signature details: %w", err)
			}
			d := out[sig]
			if dest != "" {
				d.dest = dest
			}
			if sample != "" {
				d.sample = sample
			}
			out[sig] = d
		}
		err = rows.Err()
		_ = rows.Close()
		if err != nil {
			return nil, fmt.Errorf("logs: reading signature details: %w", err)
		}
	}
	return out, nil
}

// digestItems turns the anomalies into the lists of the digest: at most DigestMax of each, taken round-robin across the sources (the
// best ranked of each source first, then the second of each, and so on), so that one source's flood cannot hide another source's
// items; within a source the order of rank (bounded first, the rarest new first).
func (s *Service) digestItems(ctx context.Context, found []anomaly, names map[string]sourceRow) ([]NewItem, []SpikeItem, error) {
	news, spikes := []NewItem{}, []SpikeItem{}
	if len(found) == 0 {
		return news, spikes, nil
	}
	now := s.now()
	for _, a := range roundRobin(found, "new", DigestMax) {
		d, err := s.detailOf(ctx, a.SourceID, a.Signature, now)
		if err != nil {
			return nil, nil, err
		}
		news = append(news, NewItem{ID: "n-" + itemID(a), Signature: a.Signature, SourceID: a.SourceID, SourceName: names[a.SourceID].Name, Count: a.Count, FirstSeen: a.First, Sample: d.sample})
	}
	for _, a := range roundRobin(found, "spike", DigestMax) {
		d, err := s.detailOf(ctx, a.SourceID, a.Signature, now)
		if err != nil {
			return nil, nil, err
		}
		spikes = append(spikes, SpikeItem{ID: "s-" + itemID(a), Signature: a.Signature, SourceID: a.SourceID, SourceName: names[a.SourceID].Name, Count: a.Count, BaselinePerDay: a.Base, Sample: d.sample})
	}
	return news, spikes, nil
}

// roundRobin picks up to limit anomalies of one kind: each source's items in the order of rank, the sources in the order of their id,
// one item of each source in turn.
func roundRobin(found []anomaly, kind string, limit int) []anomaly {
	by := map[string][]anomaly{}
	for _, a := range found { // found is the shared snapshot: it is read here, never sorted in place
		if a.Kind == kind {
			by[a.SourceID] = append(by[a.SourceID], a)
		}
	}
	ids := make([]string, 0, len(by))
	for id := range by {
		slices.SortFunc(by[id], rank)
		ids = append(ids, id)
	}
	slices.Sort(ids)
	var out []anomaly
	for i := 0; len(out) < limit; i++ {
		added := false
		for _, id := range ids {
			if i < len(by[id]) && len(out) < limit {
				out = append(out, by[id][i])
				added = true
			}
		}
		if !added {
			break
		}
	}
	return out
}

func itemID(a anomaly) string {
	h := sha256.Sum256([]byte(a.SourceID + "\x00" + a.Signature))
	return hex.EncodeToString(h[:6])
}

// NewMessagesTarget is the target of the event of what is unusual in a source's messages: the same every time, so notify counts them
// up in one incident while it is open.
const NewMessagesTarget = "new messages"

// anomaliesShown is how many of them the event names.
const anomaliesShown = 3

// detect tells of new kinds of message, and of one that comes far more often than usual, on the sources Vedette cannot read changes
// from: what such a source does is otherwise seen nowhere but on the digest page. One low event per source, at most one an hour, naming
// the newest; all of them count as told. A source whose changes are read opens nothing here (the stories do), and the digest keeps
// every new kind and spike of every source.
// It runs only as the job "anomaly", which core/jobs does not start while the module is off (SYS-5).
func (s *Service) detect(ctx context.Context) error {
	now := s.now().UTC()
	gen := s.snapshotGen()
	found, names, err := s.anomalies(ctx, now)
	if err != nil {
		return err
	}
	s.storeSnapshotIfCurrent(gen, now, found, names) // the digest and the events are one reading
	if err := s.messageNews(ctx, now, found, names); err != nil {
		return err
	}
	if s.cfg.Events == nil {
		return nil
	}
	bySource := map[string][]anomaly{}
	for _, a := range found {
		if s.reads(names[a.SourceID].Kind) != signature.ReadsChanges {
			bySource[a.SourceID] = append(bySource[a.SourceID], a)
		}
	}
	ids := make([]string, 0, len(bySource))
	for id := range bySource {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	var errs []error
	for _, id := range ids {
		if err := s.detectSource(ctx, now, names[id], bySource[id]); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// detectSource sends the event of one source for what has not been told yet, unless one went out in the last hour.
func (s *Service) detectSource(ctx context.Context, now time.Time, src sourceRow, items []anomaly) error {
	sent, recent, err := s.readSent(ctx, src.ID, now.Add(-time.Hour))
	if err != nil || recent {
		return err
	}
	ref := func(a anomaly) string { // a kind of message is new once, a spike is told once a day
		if a.Kind == "new" {
			return store.FormatTS(a.First)
		}
		return now.Format("2006-01-02")
	}
	items = slices.DeleteFunc(items, func(a anomaly) bool { return sent[sentKey(a.Kind, a.Signature, ref(a))] })
	if len(items) == 0 {
		return nil
	}
	slices.SortFunc(items, func(a, b anomaly) int { // the newest first, then what grew most
		return cmp.Or(strings.Compare(a.Kind, b.Kind), b.First.Compare(a.First), rank(a, b))
	})
	news := slices.IndexFunc(items, func(a anomaly) bool { return a.Kind != "new" })
	if news < 0 {
		news = len(items)
	}
	shown := slices.Clone(items[:min(news, anomaliesShown-min(len(items)-news, 1))]) // a spike is not hidden behind many new kinds
	shown = append(shown, items[news:min(len(items), news+anomaliesShown-len(shown))]...)
	sigs := make([]string, len(shown))
	for i, a := range shown {
		sigs[i] = a.Signature
	}
	det, err := s.detailsOf(ctx, src.ID, sigs, now)
	if err != nil {
		return err
	}
	// notify refuses a "what" of more than 1,000 characters, so the text is built from parts that each have a budget.
	var what strings.Builder
	for _, a := range shown {
		text := fmt.Sprintf("New: %s (%d lines)", clipRunes(a.Signature, 160), a.Count)
		if a.Kind != "new" {
			text = fmt.Sprintf("Far more than usual: %s (%d lines in 24 hours, usually %g a day)", clipRunes(a.Signature, 110), a.Count, a.Base)
		}
		what.WriteString(clipRunes(text, 200) + "\n")
	}
	if more := len(items) - len(shown); more > 0 {
		fmt.Fprintf(&what, "and %d more.\n", more)
	}
	first := det[sigs[0]]
	if first.sample != "" {
		what.WriteString("Example line: " + clipRunes(first.sample, 300))
	}
	title := " sent messages it has not sent before"
	if news == 0 {
		title = " sent far more messages of one kind than usual"
		if len(items) > 1 {
			title = " sent far more messages of some kinds than usual"
		}
	}
	ev := AnomalyEvent{Source: clipRunes(src.Name, MaxEventKey), Target: NewMessagesTarget, Severity: "low",
		Title:   clipRunes(src.Name, MaxEventTitle-len(title)) + title,
		What:    clipRunes(strings.TrimSpace(what.String()), MaxEventText),
		Action:  "Open Logs, search for this device, and check that the change is expected.",
		Devices: s.devicesOf(ctx, src), Link: s.sourceLink(ctx, src.ID, cmp.Or(first.dest, searchPiece(sigs[0], first.sample)))}
	if err := s.cfg.Events.Relay(ctx, events.Event{Name: EventAnomalyDetected, Data: ev}); err != nil {
		return fmt.Errorf("logs: announcing unusual messages: %w", err) // not recorded: the next pass tries again
	}
	return s.cfg.Volume.Write(ctx, func(tx *sql.Tx) error {
		for _, a := range items {
			if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO logs_anomaly_sent (source_id, kind, signature, ref, target, sent_at, bounded) VALUES (?, ?, ?, ?, ?, ?, ?)`,
				src.ID, a.Kind, a.Signature, ref(a), NewMessagesTarget, store.FormatTS(now), flag(a.Bounded)); err != nil {
				return fmt.Errorf("logs: recording an announcement: %w", err)
			}
		}
		return nil
	})
}

// sentKey is the key of what logs_anomaly_sent holds in the map of readSent.
func sentKey(kind, sig, ref string) string { return kind + "\x00" + sig + "\x00" + ref }

// readSent reads what was told of a source's messages, and whether an event of it went out after since.
func (s *Service) readSent(ctx context.Context, source string, since time.Time) (sent map[string]bool, recent bool, err error) {
	rows, err := s.cfg.Volume.Reader().QueryContext(ctx, `SELECT kind, signature, ref, target, sent_at FROM logs_anomaly_sent WHERE source_id = ? AND kind IN ('new', 'spike')`, source)
	if err != nil {
		return nil, false, fmt.Errorf("logs: reading what was announced: %w", err)
	}
	defer func() { _ = rows.Close() }()
	sent = map[string]bool{}
	for rows.Next() {
		var kind, sig, ref, target, at string
		if err := rows.Scan(&kind, &sig, &ref, &target, &at); err != nil {
			return nil, false, fmt.Errorf("logs: reading what was announced: %w", err)
		}
		sent[sentKey(kind, sig, ref)] = true
		recent = recent || target == NewMessagesTarget && at > store.FormatTS(since)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, false, fmt.Errorf("logs: reading what was announced: %w", err)
	}
	return sent, recent, nil
}

// devicesOf returns the inventory device that sends the log of a source (nil Inventory or a failed read: none; the event is still worth sending).
func (s *Service) devicesOf(ctx context.Context, src sourceRow) []DeviceInfo {
	return s.devicesByIP(ctx, []string{src.SenderIP}, nil)
}

func (s *Service) devicesByIP(ctx context.Context, ips []string, have []DeviceInfo) []DeviceInfo {
	out := []DeviceInfo{}
	if s.cfg.Inventory == nil {
		return out
	}
	found, err := s.cfg.Inventory.DevicesAt(ctx, ips)
	if err != nil {
		s.cfg.Log.WarnContext(ctx, "logs: could not look up the devices of an anomaly", "err", err)
		return out
	}
	seen := map[string]bool{}
	for _, h := range have {
		seen[h.ID] = true
	}
	for _, ip := range ips {
		for _, d := range found[ip] { // every device that has the address: with two, the incident names both
			if !seen[d.ID] && d.ID != "" && len(d.ID) <= MaxDeviceID && strings.TrimSpace(d.Name) != "" { // a device notify would refuse makes the whole incident fail
				seen[d.ID] = true
				out = append(out, DeviceInfo{ID: d.ID, Name: clipRunes(d.Name, MaxDeviceName)})
			}
		}
	}
	return out
}

func clipRunes(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}

// anomalyJob is the job of the module that announces anomalies. Not Housekeeping: with the module off it does not run (SYS-5).
func anomalyJob(svc *Service) jobs.Job {
	// The same pass says which sources look like a device type the box has rules for (learnlike.go).
	return jobs.Job{Module: ModuleID, Name: "anomaly", Every: DetectEvery, Run: func(ctx context.Context) error {
		return errors.Join(svc.detect(ctx), svc.lookLike(ctx))
	}}
}

// snapshot is one reading of the counters (anomalies), shared by the digest and the events: detect stores it after every pass and the
// digest serves it while it is at most DetectEvery old, so the page never shows what the events did not say and the box reads the
// counters once for both. Any change of the sources drops it.
type snapshot struct {
	at    time.Time
	found []anomaly
	names map[string]sourceRow
}

// snapshotGen is the generation of the sources: a reading made after it was taken is current until dropSnapshot makes the next one.
func (s *Service) snapshotGen() uint64 {
	s.snapMu.Lock()
	defer s.snapMu.Unlock()
	return s.snapGen
}

// storeSnapshotIfCurrent stores a reading unless the sources changed (dropSnapshot) since gen was taken: a reading that was already
// being made when a source changed must not be served as if it had come after.
func (s *Service) storeSnapshotIfCurrent(gen uint64, at time.Time, found []anomaly, names map[string]sourceRow) {
	s.snapMu.Lock()
	defer s.snapMu.Unlock()
	if gen == s.snapGen {
		s.snap = &snapshot{at: at, found: found, names: names}
	}
}

// dropSnapshot forgets the stored reading.
func (s *Service) dropSnapshot() {
	s.snapMu.Lock()
	defer s.snapMu.Unlock()
	s.snap = nil
	s.snapGen++
}

// snapshotted returns the stored reading when it is at most DetectEvery old (a clock that went back makes it older, not younger),
// else reads the counters once and stores the result.
func (s *Service) snapshotted(ctx context.Context) ([]anomaly, map[string]sourceRow, error) {
	now := s.now().UTC()
	s.snapMu.Lock()
	gen := s.snapGen
	if sn := s.snap; sn != nil && now.Sub(sn.at) >= 0 && now.Sub(sn.at) <= DetectEvery {
		s.snapMu.Unlock()
		return sn.found, sn.names, nil
	}
	s.snapMu.Unlock()
	found, names, err := s.anomalies(ctx, now)
	if err != nil {
		return nil, nil, err
	}
	s.storeSnapshotIfCurrent(gen, now, found, names)
	return found, names, nil
}
