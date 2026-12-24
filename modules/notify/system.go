package notify

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/knt048/vedette/core/events"
	"github.com/knt048/vedette/core/health"
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/modules/notify/channel"
)

// The alerts about Vedette's own problems (INV-39 to INV-44): notify is the health.Sink. One incident of kind system per
// episode; its messages go through the same queue, quiet hours, trigger rule and channel minimums as every other alert.

// IncidentSystem is the kind of the incidents about Vedette's own problems. It is not one of IncidentKinds, which are what
// the box detects on the network.
const IncidentSystem IncidentKind = "system"

// OnAlertSettings calls f after a channel or an alert trigger is saved: what could not be sent may go now.
func (s *Service) OnAlertSettings(f func()) { s.settingsSaved.Store(&f) }

func (s *Service) alertSettingsChanged() {
	if f := s.settingsSaved.Load(); f != nil {
		(*f)()
	}
}

// HealthSink is notify as core/health tells alerts to it. It is a type of its own because Service.Resend is the History
// page's "Send again".
func (s *Service) HealthSink() health.Sink { return systemSink{s} }

type systemSink struct{ *Service }

func (k systemSink) Resend(ctx context.Context, incidentIDs []string) error {
	return k.resendSystem(ctx, incidentIDs)
}

const (
	// systemBurst is the most alerts of one call that are still sent one message each.
	systemBurst = 3
	// overSettle is how long "it works again" waits, so that problems that end together are told in one message.
	overSettle = 30 * time.Second

	levelOver   = "over"
	groupPrefix = "hs-"
	overPrefix  = "hsover-"

	codeChannelFailing health.Code = "channel.failing"

	// systemLink is where an incident points when the problem names no page of its own.
	systemLink = "/incidents"
)

type sysIncident struct {
	id, code, objectID  string
	severity            Severity
	title, what, action string
	status, handledBy   string
	devices, deviceIDs  []string
}

// takes reports whether channel t may tell this incident: a failing channel is told through the others.
func (i sysIncident) takes(t channel.Type) bool {
	return health.Code(i.code) != codeChannelFailing || i.objectID != string(t)
}

func systemTitle(a health.Alert) string {
	if a.Object == "" {
		return clip(a.Title, 200)
	}
	return clip(a.Title+": "+a.Object, 200)
}

func systemPath(link string) string {
	if !strings.HasPrefix(link, "/") || strings.HasPrefix(link, "//") || len(link) > 300 {
		return systemLink
	}
	return link
}

// Open records an incident for each alert and queues its message (health.Sink, INV-39).
func (s *Service) Open(ctx context.Context, alerts []health.Alert, summary bool) ([]string, error) {
	if !s.on() {
		return nil, health.ErrSinkOff
	}
	ids := make([]string, len(alerts))
	err := s.cfg.DB.Write(ctx, func(tx *sql.Tx) error {
		now := s.now()
		var fresh []sysIncident
		for k, a := range alerts {
			var id string
			switch err := tx.QueryRowContext(ctx, `SELECT incident_id FROM notify_system WHERE episode_id = ?`, a.EpisodeID).Scan(&id); {
			case err == nil:
				ids[k] = id
				continue
			case !errors.Is(err, sql.ErrNoRows):
				return fmt.Errorf("notify: find a system incident: %w", err)
			}
			inc, err := s.insertSystem(ctx, tx, a, now)
			if err != nil {
				return err
			}
			ids[k] = inc.id
			fresh = append(fresh, inc)
		}
		return s.queueSystem(ctx, tx, fresh, nil, summary || len(fresh) > systemBurst)
	})
	if err != nil {
		return nil, err
	}
	return ids, nil
}

func (s *Service) insertSystem(ctx context.Context, tx *sql.Tx, a health.Alert, now time.Time) (sysIncident, error) {
	inc := sysIncident{id: store.NewID("in"), code: string(a.Code), objectID: clip(a.ObjectID, 400), severity: Severity(a.Level),
		title: systemTitle(a), what: clip(a.What, maxIncidentText), action: clip(a.Action, maxIncidentText)}
	if a.EpisodeID == "" || !a.Level.Valid() || strings.TrimSpace(inc.title) == "" {
		return inc, fmt.Errorf("%w: a system alert needs an episode, a level and a title", ErrInvalidNotice)
	}
	since := a.Since
	if since.IsZero() || since.After(now) {
		since = now
	}
	key := dedupeKey(IncidentInput{Kind: IncidentSystem, Source: a.EpisodeID, Target: inc.code})
	if _, err := tx.ExecContext(ctx, `INSERT INTO notify_incident (id, kind, attempt, title, link, severity, what, action, first_seen, last_seen, dedupe_key, first_run, active_at) VALUES (?, ?, 0, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)`,
		inc.id, string(IncidentSystem), inc.title, systemPath(a.Link), string(inc.severity), inc.what, inc.action,
		store.FormatTS(since), store.FormatTS(now), key, store.FormatTS(now)); err != nil {
		return inc, fmt.Errorf("notify: save a system incident: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO notify_system (incident_id, episode_id, code, object_id) VALUES (?, ?, ?, ?)`,
		inc.id, a.EpisodeID, inc.code, inc.objectID); err != nil {
		return inc, fmt.Errorf("notify: keep the episode of a system incident: %w", err)
	}
	if err := saveSystemDevices(ctx, tx, &inc, a.Devices); err != nil {
		return inc, err
	}
	if err := s.record(ctx, tx, systemUser, "notify.incident_open", clip(inc.title, 400), string(IncidentSystem)); err != nil {
		return inc, err
	}
	err := s.announce(ctx, tx, events.Event{Name: "notify.incident.created", Data: map[string]string{"id": inc.id, "kind": string(IncidentSystem), "severity": string(inc.severity)}})
	return inc, err
}

func saveSystemDevices(ctx context.Context, tx *sql.Tx, inc *sysIncident, devices []health.Device) error {
	for _, d := range devices {
		if len(inc.deviceIDs) == maxDevices {
			break
		}
		if d.ID == "" || len(d.ID) > 96 || strings.TrimSpace(d.Name) == "" {
			continue
		}
		name := clip(d.Name, 253)
		if _, err := tx.ExecContext(ctx, `INSERT INTO notify_incident_device (incident_id, asset_id, name) VALUES (?, ?, ?) ON CONFLICT DO NOTHING`, inc.id, d.ID, name); err != nil {
			return fmt.Errorf("notify: save incident device: %w", err)
		}
		inc.devices, inc.deviceIDs = append(inc.devices, name), append(inc.deviceIDs, d.ID)
	}
	return nil
}

// queueSystem queues the messages of the incidents on the channels that are on. allow, when not nil, limits each incident to
// those channels (a retry). group sends the incidents a channel takes as one message. An incident no message takes keeps why.
func (s *Service) queueSystem(ctx context.Context, tx *sql.Tx, list []sysIncident, allow map[string][]channel.Type, group bool) error {
	if len(list) == 0 {
		return nil
	}
	triggers, err := loadTriggers(ctx, tx)
	if err != nil {
		return err
	}
	channels, err := channelsNow(ctx, tx)
	if err != nil {
		return err
	}
	takers := map[string][]channel.Type{} // incident id → channels
	perChannel := map[channel.Type][]sysIncident{}
	for _, inc := range list {
		if held, floor := triggers.holds(Notice{Kind: KindIncident, IncidentKind: string(IncidentSystem), Severity: inc.severity}); held {
			if err := markUnsent(ctx, tx, inc.id, UnsentTriggerOff, floor, ""); err != nil {
				return err
			}
			continue
		}
		for _, c := range channels {
			if c.on && MeetsMin(inc.severity, c.floor) && inc.takes(c.t) && (allow == nil || slices.Contains(allow[inc.id], c.t)) {
				takers[inc.id] = append(takers[inc.id], c.t)
				perChannel[c.t] = append(perChannel[c.t], inc)
			}
		}
		if len(takers[inc.id]) == 0 && allow == nil {
			why, floor, ch := judgeSystem(channels, inc)
			if err := markUnsent(ctx, tx, inc.id, why, floor, ch); err != nil {
				return err
			}
		}
	}
	type message struct {
		list []sysIncident
		to   []channel.Type
	}
	var messages []*message
	seen := map[string]*message{}
	add := func(set []sysIncident, to ...channel.Type) {
		var key strings.Builder
		for _, i := range set {
			key.WriteString(i.id + " ")
		}
		m := seen[key.String()]
		if m == nil {
			m = &message{list: set}
			seen[key.String()], messages = m, append(messages, m)
		}
		m.to = append(m.to, to...)
	}
	if group {
		for _, c := range channels {
			set := perChannel[c.t]
			switch {
			case c.t == channel.Webhook: // a system behind it keys on one incident per event
				for _, inc := range set {
					add([]sysIncident{inc}, c.t)
				}
			case len(set) > 0:
				add(set, c.t)
			}
		}
	} else {
		for _, inc := range list {
			if to := takers[inc.id]; len(to) > 0 {
				add([]sysIncident{inc}, to...)
			}
		}
	}
	for _, m := range messages {
		if err := s.enqueueSystem(ctx, tx, s.systemNotice(m.list), m.list, m.to); err != nil {
			return err
		}
	}
	return nil
}

// judgeSystem is why no channel takes an incident its trigger lets through.
func judgeSystem(channels []channelNow, inc sysIncident) (NotSentReason, Severity, channel.Type) {
	others := slices.DeleteFunc(slices.Clone(channels), func(c channelNow) bool { return !inc.takes(c.t) })
	if len(others) == 0 && len(channels) > 0 { // the failing channel is the only one
		return UnsentFailed, "", channels[0].t
	}
	return judgeNow(others, inc.severity)
}

// systemNotice is the message of one incident, or of several as one.
func (s *Service) systemNotice(list []sysIncident) Notice {
	first := list[0]
	if len(list) == 1 {
		// The id names the level too: what a channel got at a lower level does not count for a higher one.
		n := Notice{ID: raisedNoticeID(first.id, first.severity), Kind: KindIncident, IncidentKind: string(IncidentSystem), IncidentID: first.id, Severity: first.severity,
			Title: first.title, What: first.what, Action: first.action, Devices: first.devices, DeviceIDs: first.deviceIDs, Link: s.link("/incidents/" + first.id)}
		return n
	}
	n := Notice{ID: groupPrefix + store.NewID("nt"), Kind: KindIncident, IncidentKind: string(IncidentSystem), Severity: Low,
		Title:  fmt.Sprintf("Vedette has %d problems that need attention", len(list)),
		What:   "Parts of Vedette that worked are failing now.",
		Action: "Open Incidents in Vedette and start with the most serious.", Link: s.link(systemLink)}
	ordered := slices.Clone(list)
	slices.SortStableFunc(ordered, func(a, b sysIncident) int { return b.severity.rank() - a.severity.rank() })
	n.Severity = ordered[0].severity
	for _, i := range ordered {
		if len(n.Lines) < channel.MaxItems {
			n.Lines = append(n.Lines, i.title)
		} else {
			n.More++
		}
	}
	return n
}

func (s *Service) enqueueSystem(ctx context.Context, tx *sql.Tx, n Notice, list []sysIncident, to []channel.Type) error {
	for _, inc := range list {
		if _, err := tx.ExecContext(ctx, `INSERT INTO notify_system_notice (notice_id, incident_id, level) VALUES (?, ?, ?) ON CONFLICT DO NOTHING`,
			n.ID, inc.id, string(inc.severity)); err != nil {
			return fmt.Errorf("notify: keep what a system message names: %w", err)
		}
	}
	n.Only = to
	return s.enqueue(ctx, tx, n)
}

// loadSystem reads a system incident; found is false when it is not there (or is not one).
func loadSystem(ctx context.Context, q dbtx, id string) (inc sysIncident, found bool, err error) {
	var sev string
	var by sql.NullString
	err = q.QueryRowContext(ctx, `SELECT i.id, y.code, y.object_id, i.severity, i.title, i.what, i.action, i.status, i.handled_by
		FROM notify_incident i JOIN notify_system y ON y.incident_id = i.id WHERE i.id = ?`, id).
		Scan(&inc.id, &inc.code, &inc.objectID, &sev, &inc.title, &inc.what, &inc.action, &inc.status, &by)
	if errors.Is(err, sql.ErrNoRows) {
		return inc, false, nil
	}
	if err != nil {
		return inc, false, fmt.Errorf("notify: read a system incident: %w", err)
	}
	inc.severity, inc.handledBy = Severity(sev), by.String
	var d Incident
	d.ID = id
	if err := fillDevices(ctx, q, &d); err != nil {
		return inc, false, err
	}
	for _, x := range d.Devices {
		inc.devices, inc.deviceIDs = append(inc.devices, x.Name), append(inc.deviceIDs, x.ID)
	}
	return inc, true, nil
}

// Raise gives the incident the higher level and sends it again (health.Sink, INV-40). One a person resolved stays as it is.
func (s *Service) Raise(ctx context.Context, incidentID string, a health.Alert) error {
	if !s.on() {
		return health.ErrSinkOff
	}
	return s.cfg.DB.Write(ctx, func(tx *sql.Tx) error {
		inc, found, err := loadSystem(ctx, tx, incidentID)
		if err != nil || !found || inc.status == string(StatusResolved) || Severity(a.Level).rank() <= inc.severity.rank() {
			return err
		}
		if err := s.withdraw(ctx, tx, inc.id); err != nil {
			return err
		}
		inc.severity = Severity(a.Level)
		inc.title, inc.what, inc.action = systemTitle(a), clip(a.What, maxIncidentText), clip(a.Action, maxIncidentText)
		now := store.FormatTS(s.now())
		// What a person acknowledged was the lower level: it is new again.
		if _, err := tx.ExecContext(ctx, `UPDATE notify_incident SET severity = ?, title = ?, what = ?, action = ?, last_seen = ?, active_at = ?,
			status = 'new', handled_by = NULL, handled_at = NULL WHERE id = ?`, string(inc.severity), inc.title, inc.what, inc.action, now, now, inc.id); err != nil {
			return fmt.Errorf("notify: raise a system incident: %w", err)
		}
		if err := saveSystemDevices(ctx, tx, &inc, a.Devices); err != nil {
			return err
		}
		return s.queueSystem(ctx, tx, []sysIncident{inc}, nil, false)
	})
}

// waitingNotice is a queued message not yet taken by a delivery run.
type waitingNotice struct {
	row    string
	ch     channel.Type
	notice Notice
}

func waitingOf(ctx context.Context, tx *sql.Tx, query string, args ...any) ([]waitingNotice, error) {
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("notify: read waiting system messages: %w", err)
	}
	var out []waitingNotice
	for rows.Next() {
		var w waitingNotice
		var ch, raw string
		if err := rows.Scan(&w.row, &ch, &raw); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("notify: read waiting system messages: %w", err)
		}
		if err := json.Unmarshal([]byte(raw), &w.notice); err != nil {
			continue // claim drops it
		}
		w.ch = channel.Type(ch)
		out = append(out, w)
	}
	return out, errors.Join(rows.Err(), rows.Close())
}

// withdraw takes the incident out of the problem messages still waiting: a message of it alone goes, a message of several is
// built again from the others.
func (s *Service) withdraw(ctx context.Context, tx *sql.Tx, id string) error {
	waiting, err := waitingOf(ctx, tx, `SELECT p.id, p.channel, p.notice FROM notify_pending p WHERE p.state = 'pending' AND p.notice_id IN
		(SELECT notice_id FROM notify_system_notice WHERE incident_id = ? AND level <> 'over')`, id)
	if err != nil {
		return err
	}
	for _, w := range waiting {
		ids, err := noticeIncidents(ctx, tx, w.notice.ID)
		if err != nil {
			return err
		}
		var rest []sysIncident
		for _, other := range ids {
			if other == id {
				continue
			}
			inc, found, err := loadSystem(ctx, tx, other)
			if err != nil {
				return err
			}
			if found && inc.status != string(StatusResolved) {
				rest = append(rest, inc)
			}
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM notify_pending WHERE id = ?`, w.row); err != nil {
			return fmt.Errorf("notify: withdraw a message: %w", err)
		}
		if len(rest) == 0 {
			continue
		}
		if err := s.enqueueSystem(ctx, tx, s.systemNotice(rest), rest, []channel.Type{w.ch}); err != nil {
			return err
		}
	}
	return nil
}

func noticeIncidents(ctx context.Context, q dbtx, noticeID string) ([]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT incident_id FROM notify_system_notice WHERE notice_id = ? ORDER BY incident_id`, noticeID)
	if err != nil {
		return nil, fmt.Errorf("notify: read what a message names: %w", err)
	}
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("notify: read what a message names: %w", err)
		}
		out = append(out, id)
	}
	return out, errors.Join(rows.Err(), rows.Close())
}

// gotProblem lists the channels that have the incident's problem message, or are sending it now.
func gotProblem(ctx context.Context, q dbtx, id string) ([]channel.Type, error) {
	rows, err := q.QueryContext(ctx, `SELECT s.channel FROM notify_send s WHERE s.kind = 'incident' AND s.ok = 1 AND s.ref_id IN
			(SELECT notice_id FROM notify_system_notice WHERE incident_id = ?1 AND level <> 'over')
		UNION SELECT p.channel FROM notify_pending p WHERE p.state = 'sending' AND p.notice_id IN
			(SELECT notice_id FROM notify_system_notice WHERE incident_id = ?1 AND level <> 'over')`, id)
	if err != nil {
		return nil, fmt.Errorf("notify: read who got a problem: %w", err)
	}
	var out []channel.Type
	for rows.Next() {
		var t string
		if err := rows.Scan(&t); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("notify: read who got a problem: %w", err)
		}
		out = append(out, channel.Type(t))
	}
	return out, errors.Join(rows.Err(), rows.Close())
}

var endWords = map[health.EndReason]string{
	health.EndRecovered: "Closed by Vedette: it works again.",
	health.EndTurnedOff: "Closed by Vedette: it was turned off.",
	health.EndRemoved:   "Closed by Vedette: it was removed.",
	health.EndReplaced:  "Closed by Vedette: it was replaced.",
	health.EndQuiet:     "Closed by Vedette: it has not happened again.",
	health.EndRestored:  "Closed by Vedette: a backup was restored.",
}

// End resolves the incident (health.Sink, INV-41). It records the end while notify is off too; only the message is left out.
func (s *Service) End(ctx context.Context, incidentID string, reason health.EndReason) error {
	words, ok := endWords[reason]
	if !ok {
		return fmt.Errorf("%w: unknown end reason %q", ErrInvalidNotice, reason)
	}
	return s.cfg.DB.Write(ctx, func(tx *sql.Tx) error {
		inc, found, err := loadSystem(ctx, tx, incidentID)
		if err != nil || !found {
			return err
		}
		if err := s.withdraw(ctx, tx, inc.id); err != nil {
			return err
		}
		if inc.status == string(StatusResolved) {
			return nil // a person's resolve is kept
		}
		got, err := gotProblem(ctx, tx, inc.id)
		if err != nil {
			return err
		}
		if err := s.closeBySystem(ctx, tx, inc.id, inc.title, words); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE notify_incident SET last_seen = ? WHERE id = ?`, store.FormatTS(s.now()), inc.id); err != nil {
			return fmt.Errorf("notify: end a system incident: %w", err)
		}
		if reason != health.EndRecovered || !s.on() {
			return nil
		}
		for _, t := range got {
			if err := s.queueOver(ctx, tx, inc, t); err != nil {
				return err
			}
		}
		return nil
	})
}

// solved heads the message of a problem that is over; "A log source ..." reads on as "Solved: a log source ...".
const solved = "Solved: "

func solvedTitle(title string) string {
	for _, article := range []string{"A ", "An ", "The "} {
		if strings.HasPrefix(title, article) {
			title = strings.ToLower(article) + title[len(article):]
		}
	}
	return clip(solved+title, 200)
}

// solvedLine is the problem a waiting "Solved: ..." message names, as one line of a list.
func solvedLine(title string) string {
	title = strings.TrimPrefix(title, solved)
	for _, article := range []string{"a ", "an ", "the "} {
		if strings.HasPrefix(title, article) {
			return strings.ToUpper(title[:1]) + title[1:]
		}
	}
	return title
}

// queueOver queues "solved" on one channel, joining the one still waiting there. A webhook gets one per incident.
func (s *Service) queueOver(ctx context.Context, tx *sql.Tx, inc sysIncident, t channel.Type) error {
	waiting, err := waitingOf(ctx, tx, `SELECT id, channel, notice FROM notify_pending WHERE channel = ? AND state = 'pending' AND attempts = 0
		AND substr(notice_id, 1, ?) = ?`, string(t), len(overPrefix), overPrefix)
	if err != nil {
		return err
	}
	n := Notice{ID: overPrefix + store.NewID("nt"), Kind: KindIncident, IncidentKind: string(IncidentSystem), IncidentID: inc.id, Severity: inc.severity,
		Title: solvedTitle(inc.title), What: "Vedette checked again and the problem is gone.", Action: "Nothing to do.",
		Link: s.link("/incidents/" + inc.id), Only: []channel.Type{t}, Forced: true, After: overSettle}
	if len(waiting) > 0 && t != channel.Webhook {
		old := waiting[0]
		lines := old.notice.Lines
		if len(lines) == 0 {
			lines = []string{solvedLine(old.notice.Title)}
		}
		total := len(lines) + old.notice.More + 1
		if len(lines) < channel.MaxItems {
			lines = append(lines, inc.title)
		}
		n.IncidentID, n.Lines, n.More, n.Link = "", lines, total-len(lines), s.link(systemLink)
		n.Title, n.What = fmt.Sprintf("%s%d problems", solved, total), "Vedette checked again and these problems are gone."
		if old.notice.Severity.rank() > n.Severity.rank() {
			n.Severity = old.notice.Severity
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO notify_system_notice (notice_id, incident_id, level)
			SELECT ?, incident_id, level FROM notify_system_notice WHERE notice_id = ?`, n.ID, old.notice.ID); err != nil {
			return fmt.Errorf("notify: join recoveries: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM notify_pending WHERE id = ?`, old.row); err != nil {
			return fmt.Errorf("notify: join recoveries: %w", err)
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO notify_system_notice (notice_id, incident_id, level) VALUES (?, ?, ?)`, n.ID, inc.id, levelOver); err != nil {
		return fmt.Errorf("notify: keep what a system message names: %w", err)
	}
	return s.enqueue(ctx, tx, n)
}

// Delivery reports how far the message of the incident's current level got (health.Sink, INV-42).
func (s *Service) Delivery(ctx context.Context, incidentID string) (health.Delivery, error) {
	if !s.on() {
		return health.Delivery{}, health.ErrSinkOff
	}
	db := s.cfg.DB.Reader()
	inc, found, err := loadSystem(ctx, db, incidentID)
	if err != nil {
		return health.Delivery{}, err
	}
	if !found { // resolved long ago and past its retention
		return health.Delivery{State: health.SendDelivered, Closed: true}, nil
	}
	d := health.Delivery{Closed: inc.status == string(StatusResolved) && inc.handledBy != systemUser}
	const named = `(SELECT notice_id FROM notify_system_notice WHERE incident_id = ?1 AND level = ?2)`
	var pending, sent, failed bool
	if err := db.QueryRowContext(ctx, `SELECT
			EXISTS (SELECT 1 FROM notify_pending WHERE notice_id IN `+named+`),
			EXISTS (SELECT 1 FROM notify_send WHERE kind = 'incident' AND ok = 1 AND ref_id IN `+named+`),
			EXISTS (SELECT 1 FROM notify_send WHERE kind = 'incident' AND ok = 0 AND delayed = 0 AND ref_id IN `+named+`)`,
		inc.id, string(inc.severity)).Scan(&pending, &sent, &failed); err != nil {
		return health.Delivery{}, fmt.Errorf("notify: read how far an alert got: %w", err)
	}
	switch {
	case sent:
		d.State = health.SendDelivered
	case pending:
		d.State = health.SendPending
	case failed:
		d.State = health.SendFailed
	default:
		if d.State, err = judgeState(ctx, db, inc); err != nil {
			return health.Delivery{}, err
		}
	}
	return d, nil
}

// judgeState says whether today's settings keep an unsent incident from every channel, or a message is still to be sent.
func judgeState(ctx context.Context, q dbtx, inc sysIncident) (health.SendState, error) {
	triggers, err := loadTriggers(ctx, q)
	if err != nil {
		return "", err
	}
	if held, _ := triggers.holds(Notice{Kind: KindIncident, IncidentKind: string(IncidentSystem), Severity: inc.severity}); held {
		return health.SendWithheld, nil
	}
	channels, err := channelsNow(ctx, q)
	if err != nil {
		return "", err
	}
	if why, _, _ := judgeSystem(channels, inc); why == UnsentBelowMin {
		return health.SendWithheld, nil
	}
	return health.SendFailed, nil
}

// resendSystem queues the messages of these open incidents again on the channels that have neither got them nor hold them
// (health.Sink, INV-42). Nothing is written when there is no such channel.
func (s *Service) resendSystem(ctx context.Context, incidentIDs []string) error {
	if !s.on() {
		return health.ErrSinkOff
	}
	return s.cfg.DB.Write(ctx, func(tx *sql.Tx) error {
		channels, err := channelsNow(ctx, tx)
		if err != nil {
			return err
		}
		triggers, err := loadTriggers(ctx, tx)
		if err != nil {
			return err
		}
		var list []sysIncident
		allow := map[string][]channel.Type{}
		for _, id := range incidentIDs {
			inc, found, err := loadSystem(ctx, tx, id)
			if err != nil {
				return err
			}
			if !found || inc.status == string(StatusResolved) {
				continue
			}
			if held, _ := triggers.holds(Notice{Kind: KindIncident, IncidentKind: string(IncidentSystem), Severity: inc.severity}); held {
				continue
			}
			for _, c := range channels {
				if !c.on || !MeetsMin(inc.severity, c.floor) || !inc.takes(c.t) {
					continue
				}
				var has bool
				if err := tx.QueryRowContext(ctx, `SELECT
						EXISTS (SELECT 1 FROM notify_send s JOIN notify_system_notice m ON m.notice_id = s.ref_id
							WHERE m.incident_id = ?1 AND m.level = ?2 AND s.kind = 'incident' AND s.ok = 1 AND s.channel = ?3)
						OR EXISTS (SELECT 1 FROM notify_pending p JOIN notify_system_notice m ON m.notice_id = p.notice_id
							WHERE m.incident_id = ?1 AND m.level = ?2 AND p.channel = ?3)`, id, string(inc.severity), string(c.t)).Scan(&has); err != nil {
					return fmt.Errorf("notify: read who has an alert: %w", err)
				}
				if !has {
					allow[id] = append(allow[id], c.t)
				}
			}
			if len(allow[id]) > 0 {
				list = append(list, inc)
			}
		}
		return s.queueSystem(ctx, tx, list, allow, len(list) > 1)
	})
}
