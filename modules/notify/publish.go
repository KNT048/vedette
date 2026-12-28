package notify

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/knt048/vedette/core/events"
	"github.com/knt048/vedette/core/orgtime"
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/modules/notify/channel"
)

// Delivery works through a queue (table notify_pending): Publish decides, per channel, whether a notice
// goes out now, waits for the grouping window or waits for quiet hours to end, and only queues it.
// Flush (the "deliver" job, every flushEvery) claims what is due in one transaction, sends it, and
// writes the SendRecord and removes the queue row in a second one. Nothing is sent from inside a
// request or an event handler.
//
// Semantics of a send that is interrupted (the run is cancelled, the box stops):
//   - a row that was claimed but never attempted goes back to pending and is sent later: alerts are
//     at-least-once;
//   - a row whose send had started but was not recorded is not sent again: it is recorded as "may or may
//     not have been sent" so the person can resend it;
//   - the record of an attempt that finished is written even when the run was cancelled meanwhile (the
//     write ignores the cancellation, with a short deadline of its own), so every attempt has a record (INV-6).
//
// Approval messages with a link are sent straight from SendApprovalRequest and are at-most-once.

const (
	flushEvery = 15 * time.Second
	// staleClaim is how long a claimed or sending row may wait for its run before Flush treats the run as dead.
	staleClaim  = 15 * time.Minute
	pruneEvery  = time.Hour
	historyDays = 7 // HistoryView.Suppressed counts this many days
	// maxBatchesPerRun is the most messages one channel sends in one run: a flood on one channel cannot hold
	// a run for ever, and what is left waits for the next run (critical first, so a critical notice is never
	// behind a long backlog).
	maxBatchesPerRun = 20

	maxNoticeText  = 4000
	maxNoticeItems = 100

	interruptedText = "The box was interrupted while this message was being sent, so it may or may not have been sent. It was not sent again. Use Resend if it is still needed."

	// A provider that answers "too many requests" (HTTP 429, Zalo -32) is waited for, not given up on: the message goes back to
	// the queue, due when the provider said, and the channel sends nothing else until then. defaultRateWait is the wait when the provider
	// named none; after maxRateTries refusals in a row the message is recorded as failed, so a provider that never lets go cannot hold
	// the queue for ever.
	defaultRateWait = time.Minute
	maxRateTries    = 5
)

// errRateLimited stops a channel's run after its provider asked to slow down; the rest of the run's messages go back to the queue.
var errRateLimited = errors.New("notify: the channel is rate limited")

// validate checks PRE-1 and the size limits of a notice. A notice may have no link: that is how it is when the
// box address is not configured, and the adapters then say to open Vedette.
func (n Notice) validate() error {
	bad := func(why string) error { return fmt.Errorf("%w: %s", ErrInvalidNotice, why) }
	if n.Kind != KindVuln && n.Kind != KindIncident {
		return bad("kind must be vuln or incident")
	}
	if !n.Severity.Valid() {
		return bad("unknown severity")
	}
	if !n.Event.Valid() {
		return bad("unknown event")
	}
	if len(n.CVEs) > maxNoticeItems || len(n.Devices) > maxNoticeItems || len(n.FindingIDs) > maxNoticeItems || len(n.Lines) > channel.MaxItems {
		return bad("too many CVEs, devices, findings or lines")
	}
	for _, s := range append(append(append([]string{n.Title, n.What, n.Action, n.Product, n.Link}, n.CVEs...), append(n.Devices, n.FindingIDs...)...), n.Lines...) {
		if utf8.RuneCountInString(s) > maxNoticeText {
			return bad("a text field is too long")
		}
	}
	return nil
}

// Publish queues a notice for every enabled channel that should receive it (PRE-1, POST-1). A
// vulnerability notice that matched no device is never sent: its CVEs only add to the suppressed count
// (INV-2, FORBID-1). Delivery happens in Flush; each attempt there writes a SendRecord (INV-6). While the
// module is off nothing is queued and ErrModuleOff is returned.
func (s *Service) Publish(ctx context.Context, n Notice) error {
	if !s.on() {
		return ErrModuleOff
	}
	return s.cfg.DB.Write(ctx, func(tx *sql.Tx) error {
		if first, err := events.Claim(ctx, tx); err != nil || !first { // from an event handler: its place is stored with the notice
			return err
		}
		if n.Kind == KindIncident && n.ID != "" {
			if told, err := toldOrQueued(ctx, tx, n.ID); err != nil || told {
				return err
			}
		}
		return s.enqueue(ctx, tx, n)
	})
}

// toldOrQueued says whether a message of this id waits in the queue or has reached a channel: a caller that names its notice
// says one thing, however often it says it. One that only failed, or had no channel to go to, is taken again.
func toldOrQueued(ctx context.Context, tx *sql.Tx, id string) (bool, error) {
	var told bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM notify_pending WHERE notice_id = ?)
		OR EXISTS (SELECT 1 FROM notify_send WHERE kind = 'incident' AND ref_id = ? AND ok = 1)`, id, id).Scan(&told)
	if err != nil {
		return false, fmt.Errorf("notify: read whether a notice was told: %w", err)
	}
	return told, nil
}

// tellsUrgency says whether a notice of this finding event tells the urgency of its findings: the ones a finding is told only once at.
// A reopening and an ended risk acceptance are told whenever they happen (their ids carry the day).
func tellsUrgency(event NoticeEvent) bool {
	return event == NoticeCreated || event == NoticeUrgencyChanged || event == NoticeFirstRun
}

// findingLayers is the layer each finding of the notice is told at.
func (n Notice) findingLayers() []int {
	out := make([]int, len(n.FindingIDs))
	for i := range out {
		out[i] = n.Layer
		if i < len(n.FindingLayers) {
			out[i] = n.FindingLayers[i]
		}
	}
	return out
}

// querier is what a read of the notice history needs: a database or a transaction.
type querier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// toldAt is the most urgent layer a finding was told at (1 most urgent .. 4), 0 when it never was. A notice of an escalation records it
// (notify_notice_finding.layer), so the history of notices is the memory of what was told.
func (s *Service) toldAt(ctx context.Context, q querier, findingID string) (int, error) {
	var layer sql.NullInt64
	if err := q.QueryRowContext(ctx, `SELECT min(nf.layer) FROM notify_notice_finding nf WHERE nf.finding_id = ? AND nf.layer > 0`, findingID).Scan(&layer); err != nil {
		return 0, fmt.Errorf("notify: read what a finding was told at: %w", err)
	}
	return int(layer.Int64), nil
}

func (s *Service) enqueue(ctx context.Context, tx *sql.Tx, n Notice) error {
	if err := n.validate(); err != nil {
		return err
	}
	now := s.now()
	if n.ID == "" {
		n.ID = store.NewID("nt")
	}
	if n.At.IsZero() {
		n.At = now
	}
	if n.Kind == KindVuln {
		// Layer 5 (update recommended) never alerts, and a notice that names no device is never sent (INV-2): the News of the History page
		// counts the exploited CVEs that matched no device from the signals themselves.
		if n.Layer >= layerUpdate || !n.Sendable() {
			return nil
		}
		layers := n.findingLayers()
		if tellsUrgency(n.Event) {
			// One alert per escalation: a finding already told at this layer or a more urgent one is not told again. A notice that tells
			// nothing new is not recorded either.
			fresh := false
			for i, id := range n.FindingIDs {
				told, err := s.toldAt(ctx, tx, id)
				if err != nil {
					return err
				}
				if told == 0 || told > layers[i] {
					fresh = true
				}
			}
			if !fresh && len(n.FindingIDs) > 0 {
				return nil
			}
		}
		cves, err := json.Marshal(n.CVEs)
		if err != nil {
			return fmt.Errorf("notify: encode CVEs: %w", err)
		}
		r, err := tx.ExecContext(ctx, `INSERT INTO notify_notice (id, event, created_at, product, cves, title, severity) VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT (id) DO NOTHING`,
			n.ID, string(n.Event), store.FormatTS(n.At), n.Product, string(cves), nullable(clip(n.Title, 400)), string(n.Severity))
		if err != nil {
			return fmt.Errorf("notify: save notice: %w", err)
		}
		if c, _ := r.RowsAffected(); c == 0 {
			return nil // the same notice again (an event delivered twice): already queued or sent
		}
		for i, f := range n.FindingIDs {
			layer := 0
			if tellsUrgency(n.Event) {
				layer = layers[i]
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO notify_notice_finding (notice_id, finding_id, layer) VALUES (?, ?, ?) ON CONFLICT DO NOTHING`, n.ID, f, layer); err != nil {
				return fmt.Errorf("notify: save notice findings: %w", err)
			}
		}
		// Only a finding exploited in the wild sends an alert (INV-32): the notice of any other is recorded (History, Not sent, with Send
		// now) and told in the daily summary, never queued on a channel.
		if !n.exploited() {
			return markUnsent(ctx, tx, n.ID, UnsentNotExploited, "", "")
		}
	}
	triggers, err := loadTriggers(ctx, tx)
	if err != nil {
		return err
	}
	if held, floor := triggers.holds(n); held { // the administrator turned this kind of alert off, or it is below its minimum (INV-31)
		return markUnsent(ctx, tx, n.ID, UnsentTriggerOff, floor, "")
	}
	rules, err := loadRules(ctx, tx)
	if err != nil {
		return err
	}
	if n.After > 0 {
		n.NotBefore = now.Add(n.After)
	}
	raw, err := json.Marshal(n)
	if err != nil {
		return fmt.Errorf("notify: encode notice: %w", err)
	}
	rows, err := tx.QueryContext(ctx, `SELECT type, min_severity, enabled FROM notify_channel WHERE configured = 1`)
	if err != nil {
		return fmt.Errorf("notify: list channels: %w", err)
	}
	type target struct {
		t     channel.Type
		floor Severity
	}
	var targets []target
	configured := 0
	for rows.Next() {
		var t, f string
		var on bool
		if err := rows.Scan(&t, &f, &on); err != nil {
			_ = rows.Close()
			return fmt.Errorf("notify: list channels: %w", err)
		}
		if configured++; on {
			targets = append(targets, target{channel.Type(t), Severity(f)})
		}
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return fmt.Errorf("notify: list channels: %w", err)
	}
	// The decision is kept on the incident or the notice (INV-24): the Incidents page and the History page say why it went nowhere from
	// the same verdicts.
	unsent, floor, lowest := UnsentNoChannel, Severity(""), channel.Type("")
	if configured > 0 {
		unsent = UnsentChannelsOff
	}
	local := now.In(s.loc(ctx))
	for _, tg := range targets {
		if len(n.Only) > 0 && !slices.Contains(n.Only, tg.t) {
			continue
		}
		minimum := tg.floor
		if n.Asks { // a question goes to every channel that is on, whatever its lowest severity
			minimum = Low
		}
		verdict, release := Decide(local, minimum, rules.Quiet, n.Severity)
		if verdict == Send && n.After > 0 { // quiet hours hold what comes due in them, not only what is queued in them (INV-5)
			verdict, release = Decide(local.Add(n.After), minimum, rules.Quiet, n.Severity)
		}
		reason, due := "now", now
		switch {
		case verdict == Skip:
			if unsent == UnsentNoChannel || unsent == UnsentChannelsOff || (unsent == UnsentBelowMin && tg.floor.rank() < floor.rank()) {
				unsent, floor, lowest = UnsentBelowMin, tg.floor, tg.t
			}
			continue
		case verdict == Hold:
			reason, due = "quiet", release
			if unsent != UnsentQueued {
				unsent, floor, lowest = UnsentQuietHours, "", ""
			}
		case n.Event == NoticeFirstRun: // waits for the next pass of the same load (firstrun.go)
			reason, due = "settle", settleDue(now, n.At)
		case n.After > 0:
			due = now.Add(n.After)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO notify_pending (id, channel, notice_id, notice, reason, due_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (channel, notice_id) DO NOTHING`, store.NewID("pq"), string(tg.t), n.ID, string(raw), reason, store.FormatTS(due), store.FormatTS(now)); err != nil {
			return fmt.Errorf("notify: queue notice: %w", err)
		}
		if reason != "quiet" { // a channel takes it now
			unsent, floor, lowest = UnsentQueued, "", ""
		}
	}
	return markUnsent(ctx, tx, n.ID, unsent, floor, lowest)
}

// markUnsent keeps why an incident or a vulnerability notice went to no channel, or that one took it (INV-24); ch is the channel to fix,
// if one. An id that is neither (a test notice, a system message) changes nothing.
func markUnsent(ctx context.Context, tx *sql.Tx, id string, why NotSentReason, floor Severity, ch channel.Type) error {
	if strings.HasPrefix(id, overPrefix) { // "it works again" says nothing about whether the problem was told
		return nil
	}
	if _, err := tx.ExecContext(ctx, `UPDATE notify_incident SET unsent = ?, unsent_floor = ?, unsent_channel = ? WHERE id IN
		(SELECT incident_id FROM notify_system_notice WHERE notice_id = ?)`, string(why), nullable(string(floor)), nullable(string(ch)), id); err != nil {
		return fmt.Errorf("notify: keep why a system alert was not sent: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE notify_incident SET unsent = ?, unsent_floor = ?, unsent_channel = ? WHERE id = ?`,
		string(why), nullable(string(floor)), nullable(string(ch)), incidentOfNotice(id)); err != nil { // a raise's notice is the incident's
		return fmt.Errorf("notify: keep why an incident was not sent: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE notify_notice SET unsent = ?, unsent_floor = ?, unsent_channel = ? WHERE id = ?`,
		string(why), nullable(string(floor)), nullable(string(ch)), id); err != nil {
		return fmt.Errorf("notify: keep why a notice was not sent: %w", err)
	}
	return nil
}

// claim is one batch taken from the queue, ready to send.
type claim struct {
	channel  channel.Type
	batch    Batch
	rows     []string // notify_pending ids
	attempts int      // the most rate-limit refusals any of its rows had
}

type pendingRow struct {
	id       string
	notice   Notice
	reason   string
	due      string
	attempts int
}

// Flush delivers what is due: held notices when quiet hours have ended, grouped batches at their
// DueAt, everything else at once. It is the body of the "deliver" job. Rows are claimed in one transaction
// before anything is sent, so a notice is never sent twice by two runs. Each channel is served by its own
// goroutine that Flush waits for, so a slow or dead channel does not hold up the others; within a channel
// critical notices go first and at most maxBatchesPerRun messages are sent per run.
func (s *Service) Flush(ctx context.Context) error {
	now := s.now()
	s.sealLegacyURL(ctx)
	s.keepDirect(ctx) // before any write: it is for when writing fails
	if s.reenabled.CompareAndSwap(true, false) {
		if err := s.dropStale(ctx, now); err != nil {
			s.reenabled.Store(true) // try again at the next run
			return err
		}
	}
	if err := s.sweepStale(ctx, now); err != nil {
		return err
	}
	claims, err := s.claim(ctx, now)
	if err != nil {
		return err
	}
	byChannel := map[channel.Type][]claim{}
	var order []channel.Type
	for _, cl := range claims {
		if _, ok := byChannel[cl.channel]; !ok {
			order = append(order, cl.channel)
		}
		byChannel[cl.channel] = append(byChannel[cl.channel], cl)
	}
	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		errs []error
	)
	fail := func(err error) {
		mu.Lock()
		errs = append(errs, err)
		mu.Unlock()
	}
	for _, t := range order {
		list := byChannel[t]
		wg.Add(1)
		go func() { // one per channel type: at most six, all finished before Flush returns
			defer wg.Done()
			defer func() {
				if p := recover(); p != nil {
					fail(fmt.Errorf("notify: delivery on %s stopped: %v", t, p)) // its claimed rows come back through sweepStale
				}
			}()
			for i, cl := range list {
				if ctx.Err() != nil {
					s.release(ctx, list[i:]) // never attempted: the next run sends them
					return
				}
				if err := s.deliver(ctx, cl); errors.Is(err, errRateLimited) {
					s.release(ctx, list[i+1:]) // not attempted: they wait for the provider like the one it refused
					return
				} else if err != nil {
					fail(err)
				}
			}
		}()
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return errors.Join(append(errs, err)...)
	}
	if err := s.clearButtons(ctx, now); err != nil {
		errs = append(errs, err)
	}
	if err := s.clearSlackButtons(ctx, now); err != nil {
		errs = append(errs, err)
	}
	if err := s.prune(ctx, now); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// staleAfter is how old a queued notice may be when the module is turned on again: a notice that waited
// days in the queue is noise, the finding is still in the interface.
const staleAfter = 24 * time.Hour

// dropStale deletes the waiting rows queued more than staleAfter ago, measured from created_at, and audits the
// count in the same transaction. Rows being sent are left to their run. Nothing is audited when nothing is old.
func (s *Service) dropStale(ctx context.Context, now time.Time) error {
	cut := store.FormatTS(now.Add(-staleAfter))
	return s.cfg.DB.Write(ctx, func(tx *sql.Tx) error {
		for _, q := range []string{
			`UPDATE notify_incident SET unsent = ?, unsent_floor = NULL, unsent_channel = NULL WHERE id IN (SELECT m.incident_id FROM notify_system_notice m
				JOIN notify_pending p ON p.notice_id = m.notice_id WHERE m.level <> 'over' AND p.state = 'pending' AND p.created_at < ?)`,
			`UPDATE notify_incident SET unsent = ?, unsent_floor = NULL, unsent_channel = NULL WHERE id IN (SELECT ` + noticeOwner + ` FROM notify_pending WHERE state = 'pending' AND created_at < ?)`,
			`UPDATE notify_notice SET unsent = ?, unsent_floor = NULL, unsent_channel = NULL WHERE id IN (SELECT notice_id FROM notify_pending WHERE state = 'pending' AND created_at < ?)`,
		} {
			if _, err := tx.ExecContext(ctx, q, string(UnsentDroppedStale), cut); err != nil {
				return fmt.Errorf("notify: keep why incidents and notices were not sent: %w", err)
			}
		}
		r, err := tx.ExecContext(ctx, `DELETE FROM notify_pending WHERE state = 'pending' AND created_at < ?`, cut)
		if err != nil {
			return fmt.Errorf("notify: drop stale queued notices: %w", err)
		}
		n, _ := r.RowsAffected()
		if n == 0 {
			return nil
		}
		return s.record(ctx, tx, systemUser, "notify.stale_dropped", "notify_pending", fmt.Sprintf("%d queued notice(s) older than 24 h dropped when the module was turned on", n))
	})
}

// noticeOwner is incidentOfNotice in SQL, over the column notice_id.
const noticeOwner = `CASE WHEN instr(notice_id, '-raised-') > 0 THEN substr(notice_id, 1, instr(notice_id, '-raised-') - 1)
	WHEN instr(notice_id, '-more-') > 0 THEN substr(notice_id, 1, instr(notice_id, '-more-') - 1) ELSE notice_id END`

// release puts claimed rows that were never attempted back to pending.
func (s *Service) release(ctx context.Context, list []claim) {
	wctx, stop := detached(ctx)
	defer stop()
	err := s.cfg.DB.Write(wctx, func(tx *sql.Tx) error {
		for _, cl := range list {
			for _, id := range cl.rows {
				if _, err := tx.ExecContext(wctx, `UPDATE notify_pending SET state = 'pending', claimed_at = NULL WHERE id = ? AND state = 'claimed'`, id); err != nil {
					return fmt.Errorf("notify: return unsent notice to the queue: %w", err)
				}
			}
		}
		return nil
	})
	if err != nil {
		s.cfg.Log.ErrorContext(ctx, "notify: could not return claimed notices to the queue; they return after the stale-claim wait", "error", err.Error())
	}
}

// markSending marks the rows of a claim as being sent, just before the network call. After this a crash is
// recorded as "may or may not have been sent" instead of being retried.
func (s *Service) markSending(ctx context.Context, cl claim, now time.Time) error {
	return s.cfg.DB.Write(ctx, func(tx *sql.Tx) error {
		for _, id := range cl.rows {
			r, err := tx.ExecContext(ctx, `UPDATE notify_pending SET state = 'sending', claimed_at = ? WHERE id = ? AND state = 'claimed'`, store.FormatTS(now), id)
			if err != nil {
				return fmt.Errorf("notify: mark notice as sending: %w", err)
			}
			if n, _ := r.RowsAffected(); n != 1 {
				return errors.New("notify: a claimed notice was taken away")
			}
		}
		return nil
	})
}

func (s *Service) claim(ctx context.Context, now time.Time) ([]claim, error) {
	var out []claim
	err := s.cfg.DB.Write(ctx, func(tx *sql.Tx) error {
		out = nil
		rules, err := loadRules(ctx, tx)
		if err != nil {
			return err
		}
		quiet := rules.Quiet.Active(now.In(s.loc(ctx)))
		rows, err := tx.QueryContext(ctx, `SELECT id, channel, notice, reason, due_at, attempts FROM notify_pending WHERE state = 'pending' ORDER BY channel, created_at, rowid`)
		if err != nil {
			return fmt.Errorf("notify: read queue: %w", err)
		}
		byChannel := map[channel.Type][]pendingRow{}
		var order []channel.Type
		var broken []string
		for rows.Next() {
			var id, ch, raw, reason, due string
			var attempts int
			if err := rows.Scan(&id, &ch, &raw, &reason, &due, &attempts); err != nil {
				_ = rows.Close()
				return fmt.Errorf("notify: read queue: %w", err)
			}
			var n Notice
			if json.Unmarshal([]byte(raw), &n) != nil {
				broken = append(broken, id) // cannot be rebuilt: drop it
				continue
			}
			t := channel.Type(ch)
			if _, ok := byChannel[t]; !ok {
				order = append(order, t)
			}
			byChannel[t] = append(byChannel[t], pendingRow{id, n, reason, due, attempts})
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return fmt.Errorf("notify: read queue: %w", err)
		}
		drop := broken
		for _, t := range order {
			list := byChannel[t]
			c, err := loadChannel(ctx, tx, t)
			if err != nil {
				return err
			}
			if !c.Configured || !c.Enabled { // turned off or removed since the notice was queued
				why := UnsentChannelOff // this channel only: the others were judged when the incident was queued
				if !c.Configured {
					why = UnsentChannelGone
				}
				for _, r := range list {
					drop = append(drop, r.id)
					if err := markUnsent(ctx, tx, r.notice.ID, why, "", t); err != nil {
						return err
					}
				}
				continue
			}
			nowTS := store.FormatTS(now)
			held := false // a message the provider refused waits until its due_at, and the whole channel with it (lasts a restart)
			for _, r := range list {
				held = held || (r.attempts > 0 && r.due > nowTS)
			}
			if held {
				continue
			}
			rowOf, triesOf := map[string]string{}, map[string]int{}
			seen := map[string]bool{}
			var nowN, heldN []Notice
			for _, r := range list {
				rowOf[r.notice.ID], triesOf[r.notice.ID] = r.id, r.attempts
				switch {
				case r.notice.NotBefore.After(now): // its pause is not over, even if the quiet hours it would end in have not begun
					seen[r.notice.ID] = true
				case r.reason == "quiet":
					heldN = append(heldN, r.notice)
				case r.reason == "group" && r.attempts == 0: // queued by an earlier build for its grouping window (gone): it goes now
					nowN = append(nowN, r.notice)
				case r.due > nowTS: // put back after a rate limit, due when the provider said
					seen[r.notice.ID] = true
				default:
					nowN = append(nowN, r.notice)
				}
			}
			var release []Batch
			take := func(bs []Batch, due func(Batch) bool) {
				for _, b := range bs {
					for _, n := range b.Notices {
						seen[n.ID] = true
					}
					if due(b) {
						release = append(release, b)
					}
				}
			}
			always := func(Batch) bool { return true }
			take(Group(nowN, c.MinSeverity), always)
			if quiet { // only what Decide let through (critical with allow_critical) goes during quiet hours
				take(GroupHeld(heldN, c.MinSeverity), func(Batch) bool { return false })
			} else {
				take(GroupHeld(heldN, c.MinSeverity), always)
			}
			for _, r := range list {
				if !seen[r.notice.ID] {
					drop = append(drop, r.id) // below the channel's minimum now: INV-4
					if err := markUnsent(ctx, tx, r.notice.ID, UnsentBelowMin, c.MinSeverity, t); err != nil {
						return err
					}
				}
			}
			// A message the provider already refused stays its own digest with its own refusal count; new notices do not join it.
			var fresh, retried []Batch
			for _, b := range release {
				if slices.ContainsFunc(b.Notices, func(n Notice) bool { return triesOf[n.ID] > 0 }) {
					retried = append(retried, b)
				} else {
					fresh = append(fresh, b)
				}
			}
			release = append(digest(retried, s.link), digest(fresh, s.link)...)
			for k, b := range release { // several findings of one product: the list of what the message names, not its first finding
				if len(b.Notices) > 1 && b.link == "" && b.Notices[0].Kind == KindVuln {
					release[k].link = s.link(findingsListOf(noticeLayers(b.Notices)))
				}
			}
			// Critical first, then the order they were queued in; what does not fit in this run stays pending.
			sort.SliceStable(release, func(i, j int) bool {
				return release[i].Severity() == Critical && release[j].Severity() != Critical
			})
			if len(release) > maxBatchesPerRun {
				release = release[:maxBatchesPerRun]
			}
			for _, b := range release {
				cl := claim{channel: t, batch: b}
				for _, n := range b.Notices {
					cl.rows = append(cl.rows, rowOf[n.ID])
					cl.attempts = max(cl.attempts, triesOf[n.ID])
				}
				for _, id := range cl.rows {
					if _, err := tx.ExecContext(ctx, `UPDATE notify_pending SET state = 'claimed', claimed_at = ? WHERE id = ? AND state = 'pending'`, store.FormatTS(now), id); err != nil {
						return fmt.Errorf("notify: claim: %w", err)
					}
				}
				out = append(out, cl)
			}
		}
		for _, id := range drop {
			if _, err := tx.ExecContext(ctx, `DELETE FROM notify_pending WHERE id = ?`, id); err != nil {
				return fmt.Errorf("notify: drop queued notice: %w", err)
			}
		}
		return nil
	})
	return out, err
}

// refOf is the (kind, ref_id, history link) of the first notice of a send.
func refOf(n Notice) (kind, ref, link string) {
	if n.Kind == KindIncident && n.IncidentKind == string(IncidentSystem) && (n.IncidentID != "" || strings.HasPrefix(n.ID, groupPrefix) || strings.HasPrefix(n.ID, overPrefix)) {
		// The send is kept under the message's own id, so that each level and each grouped message is told apart
		// (notify_system_notice ties it to its incidents).
		if n.IncidentID != "" {
			return "incident", n.ID, "/incidents/" + n.IncidentID
		}
		return "incident", n.ID, systemLink
	}
	if n.Kind == KindIncident {
		id := incidentOfNotice(n.ID) // a raise's or a later notice is a send of that incident
		return "incident", id, "/incidents/" + id
	}
	switch {
	case n.Event == NoticeFirstRun || len(n.FindingIDs) > 1: // a summary opens the list of what it told
		link = findingsListOf(noticeLayers([]Notice{n}))
	case len(n.FindingIDs) == 1:
		link = "/findings/" + n.FindingIDs[0]
	default:
		link = findingsList
	}
	return "vuln", n.ID, link
}

// findingsList is where a notice that names no finding links: every open finding, by device (the Findings page's first tab).
const findingsList = "/findings?tab=device"

// layerStatus is the code of the open status of each urgency layer 1-4, the words of the Findings page's status filter.
var layerStatus = map[int]string{1: "under_attack", 2: "exploited", 3: "public_exploit", 4: "critical_edge"}

// findingsListOf is where a message about several findings links (a digest, a first-run summary): the open findings by device, filtered
// to the statuses of the findings it names, so the list opens on what the message told. A layer it cannot name leaves the list unfiltered.
func findingsListOf(layers []int) string {
	var on []string
	for l := 1; l <= 4; l++ {
		if slices.Contains(layers, l) {
			on = append(on, layerStatus[l])
		}
	}
	for _, l := range layers {
		if layerStatus[l] == "" {
			return findingsList
		}
	}
	if len(on) == 0 {
		return findingsList
	}
	return findingsList + "&status=" + strings.Join(on, ",")
}

// noticeLayers is the urgency layer of each finding the notices name (their findingLayers, else their Layer).
func noticeLayers(ns []Notice) []int {
	var out []int
	for _, n := range ns {
		if len(n.FindingIDs) == 0 {
			out = append(out, n.Layer)
			continue
		}
		out = append(out, n.findingLayers()...)
	}
	return out
}

// fallbackMessage is a single-notice message for a record of an attempt that never rendered one.
func fallbackMessage(n Notice) channel.Message {
	return channel.Message{ID: n.ID, Kind: n.Kind, Severity: string(n.Severity), Title: n.Title, Device: joinDevices(n.Devices), What: n.What, Action: n.Action, Link: n.Link}
}

// toldBefore says whether a message about the incident reached the channel already. A send is kept under the incident, or (Vedette's own
// problems) under the id of the message, which begins with it.
func toldBefore(ctx context.Context, q dbtx, incident string, ch channel.Type) (told bool, err error) {
	if err := q.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM notify_send WHERE kind = 'incident' AND (ref_id = ?1 OR ref_id GLOB ?1 || '-*') AND channel = ?2 AND ok = 1)`,
		incident, string(ch)).Scan(&told); err != nil {
		return false, fmt.Errorf("notify: read what a channel was told: %w", err)
	}
	return told, nil
}

func (s *Service) deliver(ctx context.Context, cl claim) error {
	first := cl.batch.Notices[0]
	msg, merr := cl.batch.Message()
	c, err := loadChannel(ctx, s.cfg.DB.Reader(), cl.channel)
	var snd channel.Sender
	if err == nil && merr == nil {
		snd, err = s.savedSender(ctx, c, nil)
	}
	if merr == nil && msg.Incident != "" && !msg.Resolved {
		told, terr := toldBefore(ctx, s.cfg.DB.Reader(), msg.Incident, cl.channel)
		if terr != nil && ctx.Err() == nil { // the alert goes out all the same, as a new one
			s.cfg.Log.WarnContext(ctx, "notify: reading what a channel was told failed", "error", terr)
		}
		msg.Updated = told
	}
	if err != nil && ctx.Err() != nil { // not attempted because the run ended, not because the settings are bad
		s.release(ctx, []claim{cl})
		return ctx.Err()
	}
	var rec SendRecord
	switch {
	case merr != nil:
		msg = fallbackMessage(first)
		rec = SendRecord{ID: store.NewID("sd"), Channel: cl.channel, To: string(cl.channel), At: s.now(), Error: "The message could not be built."}
	case err != nil:
		rec = SendRecord{ID: store.NewID("sd"), Channel: cl.channel, To: string(cl.channel), At: s.now(), Error: "The channel settings cannot be used: " + userText(err)}
	default:
		if err := s.markSending(ctx, cl, s.now()); err != nil {
			s.release(ctx, []claim{cl})
			return err
		}
		rec = Deliver(ctx, store.NewID("sd"), snd, msg, s.now)
		if !rec.OK && ctx.Err() != nil {
			rec.Error = interruptedText // the answer was cut off: the message may have gone out
		}
		if rec.Limited && ctx.Err() == nil {
			if cl.attempts+1 < maxRateTries {
				return s.delay(ctx, cl, rec, msg)
			}
			rec.Error = fmt.Sprintf("%s kept asking Vedette to send more slowly, so this message was not sent after %d tries. Use Resend.", channelName[cl.channel], maxRateTries)
		}
	}
	kind, ref, link := refOf(first)
	wctx, stop := detached(ctx) // the attempt is over: its record is written even if the run was cancelled
	defer stop()
	err = s.cfg.DB.Write(wctx, func(tx *sql.Tx) error {
		if err := insertSend(wctx, tx, rec, kind, ref, msg.Title, link, "", msg); err != nil {
			return err
		}
		if rec.OK {
			for _, n := range cl.batch.Notices {
				if err := s.markStepsSent(wctx, tx, n); err != nil {
					return err
				}
			}
		}
		if kind == "vuln" {
			told := cl.batch.Listed() // a failure: the findings it would have named, so their page says "Not delivered"
			if rec.OK {
				told = cl.batch.Told(cl.channel, msg) // only the lines the channel sent whole: "Notified" must be true
			}
			for _, n := range told {
				if _, err := tx.ExecContext(wctx, `INSERT INTO notify_send_notice (send_id, notice_id) VALUES (?, ?) ON CONFLICT DO NOTHING`, rec.ID, n.ID); err != nil {
					return fmt.Errorf("notify: link send to notice: %w", err)
				}
			}
		}
		for _, id := range cl.rows {
			if _, err := tx.ExecContext(wctx, `DELETE FROM notify_pending WHERE id = ?`, id); err != nil {
				return fmt.Errorf("notify: finish queued notice: %w", err)
			}
		}
		name := "notify.message.sent"
		if !rec.OK {
			name = "notify.message.failed"
		}
		if err := s.announce(wctx, tx, events.Event{Name: name, Data: map[string]string{"id": rec.ID, "channel": string(rec.Channel)}}); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return err
	}
	return nil
}

// delay handles a send the provider refused with "too many requests": the rows go back to the queue due when the provider
// said (defaultRateWait when it did not), which holds the whole channel until then (claim), and the first time a message is held back the
// history gets one "Delayed (rate limited)" row, not linked to the findings (nothing reached anyone yet). It returns errRateLimited.
func (s *Service) delay(ctx context.Context, cl claim, rec SendRecord, msg channel.Message) error {
	wait := rec.RetryAfter
	if wait <= 0 {
		wait = defaultRateWait
	}
	until := s.now().Add(wait) // the refused rows are due then, and they hold the channel's queue until then (claim): it lasts a restart
	kind, ref, link := refOf(cl.batch.Notices[0])
	rec.Delayed, rec.Error = true, fmt.Sprintf("Delayed (rate limited): %s asked Vedette to wait %s. It is sent again by itself after %s.",
		channelName[cl.channel], wait.Round(time.Second), orgtime.Clock(until, s.loc(ctx)))
	wctx, stop := detached(ctx)
	defer stop()
	err := s.cfg.DB.Write(wctx, func(tx *sql.Tx) error {
		if cl.attempts == 0 {
			if err := insertSend(wctx, tx, rec, kind, ref, msg.Title, link, "", msg); err != nil {
				return err
			}
		}
		for _, id := range cl.rows { // reason "now": due_at is kept to, whatever window it waited for before
			if _, err := tx.ExecContext(wctx, `UPDATE notify_pending SET state = 'pending', claimed_at = NULL, reason = 'now', due_at = ?, attempts = attempts + 1 WHERE id = ?`,
				store.FormatTS(until), id); err != nil {
				return fmt.Errorf("notify: put a rate-limited notice back: %w", err)
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	return errRateLimited
}

// insertSend writes one notify_send row. msg must not carry a secret or an approval token. recipient is the one
// person the message went to (an approver's address), or "" when it went to the channel's own destination.
func insertSend(ctx context.Context, tx *sql.Tx, rec SendRecord, kind, ref, what, link, recipient string, msg channel.Message) error {
	raw, err := keptMessage(msg)
	if err != nil {
		return fmt.Errorf("notify: encode message: %w", err)
	}
	if len(raw) > maxKeptMessage {
		return fmt.Errorf("notify: message of %s is too large to keep", rec.ID)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO notify_send (id, kind, ref_id, channel, "to", at, ok, error, what, link, message, recipient, delayed, signin_refused) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		rec.ID, kind, ref, string(rec.Channel), clip(rec.To, 600), store.FormatTS(rec.At), boolInt(rec.OK), nullable(clip(rec.Error, 1000)), clip(what, 400), clip(link, 400), string(raw), nullable(recipient), boolInt(rec.Delayed), boolInt(rec.Refused)); err != nil {
		return fmt.Errorf("notify: save send record: %w", err)
	}
	return nil
}

// maxKeptMessage is the most bytes of a message a send record keeps.
const maxKeptMessage = 16000

// keptMessage is msg as its send record keeps it: whole, unless it does not fit. Then it lists at most as many devices as a message
// shows (channel.MaxItems; what was sent lists them all), and fewer when their names still do not fit, so that a message is always
// recorded.
func keptMessage(msg channel.Message) ([]byte, error) {
	if raw, err := json.Marshal(msg); err != nil || len(raw) <= maxKeptMessage {
		return raw, err
	}
	msg.Devices = msg.Devices[:min(len(msg.Devices), channel.MaxItems)]
	for {
		raw, err := json.Marshal(msg)
		if err != nil || len(raw) <= maxKeptMessage || len(msg.Devices) == 0 {
			return raw, err
		}
		msg.Devices = msg.Devices[:len(msg.Devices)/2]
		msg.Device = clip(msg.Device, 1000)
	}
}

func clip(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n-1]) + "…"
}

// sweepStale deals with runs that died (the box stopped): a claimed row that was never attempted goes back to
// pending; a sending row may or may not have been sent, so it is recorded as such and removed: it is not sent
// again, and the person sees it in the history and can resend.
func (s *Service) sweepStale(ctx context.Context, now time.Time) error {
	cut := store.FormatTS(now.Add(-staleClaim))
	return s.cfg.DB.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE notify_pending SET state = 'pending', claimed_at = NULL WHERE state = 'claimed' AND claimed_at < ?`, cut); err != nil {
			return fmt.Errorf("notify: return unsent notices to the queue: %w", err)
		}
		rows, err := tx.QueryContext(ctx, `SELECT id, channel, notice FROM notify_pending WHERE state = 'sending' AND claimed_at < ?`, cut)
		if err != nil {
			return fmt.Errorf("notify: find interrupted sends: %w", err)
		}
		type stale struct {
			id, ch string
			n      Notice
		}
		var list []stale
		for rows.Next() {
			var st stale
			var raw string
			if err := rows.Scan(&st.id, &st.ch, &raw); err != nil {
				_ = rows.Close()
				return fmt.Errorf("notify: find interrupted sends: %w", err)
			}
			if json.Unmarshal([]byte(raw), &st.n) != nil {
				st.n = Notice{}
			}
			list = append(list, st)
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return fmt.Errorf("notify: find interrupted sends: %w", err)
		}
		for _, st := range list {
			if st.n.ID != "" {
				kind, ref, link := refOf(st.n)
				rec := SendRecord{ID: store.NewID("sd"), Channel: channel.Type(st.ch), To: st.ch, At: now, Error: interruptedText}
				if err := insertSend(ctx, tx, rec, kind, ref, st.n.Title, link, "", fallbackMessage(st.n)); err != nil {
					return err
				}
				if kind == "vuln" {
					if _, err := tx.ExecContext(ctx, `INSERT INTO notify_send_notice (send_id, notice_id) VALUES (?, ?) ON CONFLICT DO NOTHING`, rec.ID, st.n.ID); err != nil {
						return fmt.Errorf("notify: link send to notice: %w", err)
					}
				}
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM notify_pending WHERE id = ?`, st.id); err != nil {
				return fmt.Errorf("notify: drop interrupted send: %w", err)
			}
		}
		return nil
	})
}

// prune forgets exploited vulnerabilities older than kevKeepDays, at most once an hour.
func (s *Service) prune(ctx context.Context, now time.Time) error {
	s.mu.Lock()
	due := now.Sub(s.lastPrune) >= pruneEvery
	if due {
		s.lastPrune = now
	}
	s.mu.Unlock()
	if !due {
		return nil
	}
	return s.cfg.DB.Write(ctx, func(tx *sql.Tx) error {
		if err := pruneSlackButtons(ctx, tx, now); err != nil {
			return err
		}
		return pruneButtons(ctx, tx, now)
	})
}
