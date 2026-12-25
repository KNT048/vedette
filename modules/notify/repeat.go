package notify

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/modules/notify/channel"
)

// What a repeat does to an open incident besides counting: it adds the devices, raises and retells.

// joinsDevices says whether a repeat of the kind adds its devices here: a trap session adds them as it is told (tellSession), a
// discovery summary and a system alert keep their own lists.
func joinsDevices(k IncidentKind) bool {
	return k == IncidentBadAddress || k == IncidentIntrusion || k == IncidentLogAnomaly
}

// addDevices adds the devices the incident does not hold until it holds maxNoticeItems (the most one message can name), and returns
// those it added.
func addDevices(ctx context.Context, tx *sql.Tx, incidentID string, devs []Device) (added []Device, err error) {
	if len(devs) == 0 {
		return nil, nil
	}
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM notify_incident_device WHERE incident_id = ?`, incidentID).Scan(&n); err != nil {
		return nil, fmt.Errorf("notify: count incident devices: %w", err)
	}
	for _, d := range devs {
		if n >= maxNoticeItems {
			break
		}
		r, err := tx.ExecContext(ctx, `INSERT INTO notify_incident_device (incident_id, asset_id, name) VALUES (?, ?, ?) ON CONFLICT DO NOTHING`, incidentID, d.ID, d.Name)
		if err != nil {
			return nil, fmt.Errorf("notify: save incident device: %w", err)
		}
		if c, _ := r.RowsAffected(); c == 1 {
			added, n = append(added, d), n+1
		}
	}
	return added, nil
}

// incidentDevices reads devices of the incident in the order they joined; with untold, only those no queued notice has named.
func incidentDevices(ctx context.Context, q dbtx, incidentID string, untold bool) ([]Device, error) {
	rows, err := q.QueryContext(ctx, `SELECT asset_id, name FROM notify_incident_device WHERE incident_id = ? AND (NOT ? OR told_at IS NULL) ORDER BY rowid`, incidentID, untold)
	if err != nil {
		return nil, fmt.Errorf("notify: read incident devices: %w", err)
	}
	var out []Device
	for rows.Next() {
		var d Device
		if err := rows.Scan(&d.ID, &d.Name); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("notify: read incident devices: %w", err)
		}
		out = append(out, d)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, fmt.Errorf("notify: read incident devices: %w", err)
	}
	return out, nil
}

// splitDevices is the names and the ids of devs, as a notice carries them.
func splitDevices(devs []Device) (names, ids []string) {
	names, ids = make([]string, 0, len(devs)), make([]string, 0, len(devs))
	for _, d := range devs {
		names, ids = append(names, d.Name), append(ids, d.ID)
	}
	return names, ids
}

// alsoFrom starts the line a repeat without a known device adds to the description: the address it came from.
const alsoFrom = "Also from "

// mentions says whether text names the address ip as a whole (192.0.2.1 is not named by a text about 192.0.2.15).
func mentions(text, ip string) bool {
	words := strings.FieldsFunc(text, func(r rune) bool {
		return !strings.ContainsRune("0123456789abcdefABCDEF.:", r)
	})
	return slices.ContainsFunc(words, func(w string) bool { return strings.TrimRight(w, ".:") == ip })
}

// appendLine is what with line added, unless the description would no longer fit.
func appendLine(what, line string) string {
	next := line
	if what != "" {
		next = what + "\n" + line
	}
	if utf8.RuneCountInString(next) > maxIncidentText {
		return what
	}
	return next
}

// keepAlsoFrom is the new description of an incident with the "Also from" lines of the old one that it does not name itself.
func keepAlsoFrom(old, next string) string {
	for _, l := range strings.Split(old, "\n") {
		if ip, ok := strings.CutPrefix(l, alsoFrom); ok && !mentions(next, strings.TrimSuffix(ip, ".")) {
			next = appendLine(next, l)
		}
	}
	return next
}

// addFrom adds the address of a repeat that names no device to the description, once: added says that the incident did not name it.
func addFrom(ctx context.Context, tx *sql.Tx, incidentID, ip string) (added bool, err error) {
	var title, what string
	if err := tx.QueryRowContext(ctx, `SELECT title, what FROM notify_incident WHERE id = ?`, incidentID).Scan(&title, &what); err != nil {
		return false, fmt.Errorf("notify: read an incident: %w", err)
	}
	if mentions(title, ip) || mentions(what, ip) {
		return false, nil
	}
	next := appendLine(what, alsoFrom+ip+".")
	if next == what { // no room: what is not written down is not told either, or every repeat would tell it again
		return false, nil
	}
	if _, err := tx.ExecContext(ctx, `UPDATE notify_incident SET what = ? WHERE id = ?`, next, incidentID); err != nil {
		return false, fmt.Errorf("notify: add the address of a repeat: %w", err)
	}
	return true, nil
}

// backToNew makes an acknowledged incident new again, with its note kept, and audits why: the person acknowledged less than it says
// now. An incident in any other state is left as it is.
func (s *Service) backToNew(ctx context.Context, tx *sql.Tx, id, title, why string) error {
	r, err := tx.ExecContext(ctx, `UPDATE notify_incident SET status = 'new', handled_by = NULL, handled_at = NULL, active_at = ? WHERE id = ? AND status = 'acknowledged'`,
		store.FormatTS(s.now()), id)
	if err != nil {
		return fmt.Errorf("notify: make an incident new again: %w", err)
	}
	if n, _ := r.RowsAffected(); n == 0 {
		return nil
	}
	return s.record(ctx, tx, systemUser, "notify.incident_status", clip(title, 400), "new: "+why)
}

// queueIncident queues a notice of an incident. The devices it names are told from then on, when a channel has it waiting.
func (s *Service) queueIncident(ctx context.Context, tx *sql.Tx, incidentID string, n Notice) error {
	if _, err := fitNotice(&n); err != nil {
		return err
	}
	if err := s.enqueue(ctx, tx, n); err != nil {
		return err
	}
	return s.markTold(ctx, tx, incidentID, n.ID, n.DeviceIDs)
}

func (s *Service) markTold(ctx context.Context, tx *sql.Tx, incidentID, noticeID string, deviceIDs []string) error {
	now := store.FormatTS(s.now())
	for _, d := range deviceIDs {
		if _, err := tx.ExecContext(ctx, `UPDATE notify_incident_device SET told_at = ? WHERE incident_id = ? AND asset_id = ? AND told_at IS NULL
			AND EXISTS (SELECT 1 FROM notify_pending WHERE notice_id = ?)`, now, incidentID, d, noticeID); err != nil {
			return fmt.Errorf("notify: mark devices told: %w", err)
		}
	}
	return nil
}

// waitingNotices are the waiting notices of an incident: the first one, those of its raises and those of its later devices.
func waitingNotices(ctx context.Context, tx *sql.Tx, incidentID string) ([]waitingNotice, error) {
	return waitingOf(ctx, tx, `SELECT id, channel, notice FROM notify_pending WHERE state = 'pending'
		AND (notice_id = ?1 OR notice_id GLOB ?1 || '-raised-*' OR notice_id GLOB ?1 || '-more-*')`, incidentID)
}

// maxQueuedNotice is the most characters the queue takes of a notice (the CHECK of notify_pending).
const maxQueuedNotice = 65536

// fitNotice encodes n for the queue, naming fewer of its devices when their names are so long that all would not fit: a notice
// the queue refuses would hold its event back for ever.
func fitNotice(n *Notice) ([]byte, error) {
	for {
		raw, err := json.Marshal(n)
		if err != nil {
			return nil, fmt.Errorf("notify: encode notice: %w", err)
		}
		if utf8.RuneCount(raw) <= maxQueuedNotice || len(n.Devices) == 0 {
			return raw, nil
		}
		keep := len(n.Devices) * 3 / 4
		n.Devices, n.DeviceIDs = n.Devices[:keep], n.DeviceIDs[:min(keep, len(n.DeviceIDs))]
	}
}

func saveWaiting(ctx context.Context, tx *sql.Tx, w *waitingNotice) error {
	raw, err := fitNotice(&w.notice)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE notify_pending SET notice = ? WHERE id = ?`, string(raw), w.row); err != nil {
		return fmt.Errorf("notify: change a waiting notice: %w", err)
	}
	return nil
}

// Devices that join a serious incident after a message about it wait this long after that message, so that they go together:
// devicePause, or devicePauseAgain after a message that was itself about later devices (a spread over a day is at most one message an
// hour).
const (
	devicePause      = 10 * time.Minute
	devicePauseAgain = time.Hour
)

// tellNewDevices tells the devices of an incident that no notice has named: a channel with a notice of the incident still waiting
// takes them into it when its words hold for them too (as serious, and also about a blocked attempt or also not), the others get one
// more notice with the words of the repeat. newFrom: the repeat comes from an address no known device has and the incident did not name.
func (s *Service) tellNewDevices(ctx context.Context, tx *sql.Tx, incidentID, firstSeen string, in IncidentInput, newFrom bool, at time.Time) error {
	untold, err := incidentDevices(ctx, tx, incidentID, true)
	if err != nil || len(untold) == 0 && !newFrom {
		return err
	}
	waiting, err := waitingNotices(ctx, tx, incidentID)
	if err != nil {
		return err
	}
	has := map[channel.Type]bool{}
	for _, w := range waiting {
		if in.Severity.rank() > w.notice.Severity.rank() || in.Attempt != w.notice.Attempt {
			continue
		}
		has[w.ch] = true
		for _, d := range untold {
			if len(w.notice.Devices) < maxNoticeItems && !slices.Contains(w.notice.DeviceIDs, d.ID) {
				w.notice.Devices, w.notice.DeviceIDs = append(w.notice.Devices, d.Name), append(w.notice.DeviceIDs, d.ID)
			}
		}
		if newFrom && !mentions(w.notice.Title, in.From) && !mentions(w.notice.What, in.From) {
			w.notice.What = appendLine(w.notice.What, alsoFrom+in.From+".")
		}
		if err := saveWaiting(ctx, tx, &w); err != nil {
			return err
		}
		if err := s.markTold(ctx, tx, incidentID, w.notice.ID, w.notice.DeviceIDs); err != nil {
			return err
		}
	}
	var only []channel.Type
	if len(has) > 0 {
		list, err := channelsNow(ctx, tx)
		if err != nil {
			return err
		}
		for _, c := range list {
			if c.on && !has[c.t] {
				only = append(only, c.t)
			}
		}
		if len(only) == 0 {
			return nil
		}
	}
	after, err := s.devicesWait(ctx, tx, incidentID, firstSeen)
	if err != nil {
		return err
	}
	now := s.now()
	untold = untold[:min(len(untold), maxNoticeItems)]
	names, ids := splitDevices(untold)
	about := "-" + string(in.Severity)
	if in.Attempt {
		about += "-attempt"
	}
	return s.queueIncident(ctx, tx, incidentID, Notice{ID: moreNoticeID(incidentID, now, about), Kind: KindIncident, Severity: in.Severity, Title: strings.TrimSpace(in.Title),
		What: in.What, Action: in.Action, Devices: names, DeviceIDs: ids, IncidentKind: string(in.Kind), Link: s.link("/incidents/" + incidentID), At: at,
		Only: only, After: after, Attempt: in.Attempt})
}

// devicesWait is how long the next notice about later devices waits: until the last message about the incident (without one, its
// opening) is devicePause old, or devicePauseAgain when that message was itself about later devices.
func (s *Service) devicesWait(ctx context.Context, tx *sql.Tx, incidentID, firstSeen string) (time.Duration, error) {
	last, notice := firstSeen, ""
	err := tx.QueryRowContext(ctx, `SELECT at, ifnull(json_extract(message, '$.ID'), '') FROM notify_send WHERE kind = 'incident' AND ref_id = ?
		ORDER BY at DESC, rowid DESC LIMIT 1`, incidentID).Scan(&last, &notice)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, fmt.Errorf("notify: read the last message of an incident: %w", err)
	}
	pause := devicePause
	if strings.HasPrefix(notice, incidentID+"-more-") {
		pause = devicePauseAgain
	}
	t, err := time.Parse(time.RFC3339Nano, last)
	if err != nil {
		return 0, nil
	}
	return max(0, t.Add(pause).Sub(s.now())), nil
}

// moreNoticeID is the id of a later notice of an incident (new devices, another visit of the decoy). about tells two of one moment apart:
// a notice whose id is already queued is taken for the same one. Incident ids are store ids (prefix-base32), so none contains "-more-".
func moreNoticeID(incidentID string, at time.Time, about string) string {
	return incidentID + "-more-" + strconv.FormatInt(at.UnixMilli(), 36) + about
}

// raise is a repeat at a higher severity than the incident had: an attack at a device that is affected (critical), a known-bad
// address a feed now rates higher, a log source that says something worse. The incident takes its severity and words and, for a
// logs incident, its link; its devices have joined already. It is new again for a person who acknowledged it, and one notice of the
// raise goes out, with its own id, so that a raise to each level is sent once and never mistaken for the first notice. A held
// incident (INV-23) is sent only from high up: it then leaves the summary and is queued as if it had been opened at that severity.
func (s *Service) raise(ctx context.Context, tx *sql.Tx, r opened, in IncidentInput, at time.Time, held bool) error {
	var title, what, action, link string
	if err := tx.QueryRowContext(ctx, `SELECT title, what, action, link FROM notify_incident WHERE id = ?`, r.id).Scan(&title, &what, &action, &link); err != nil {
		return fmt.Errorf("notify: read an incident to raise: %w", err)
	}
	// A blocked attempt rated higher than the connection it counts on raises it, and the incident still says it connected.
	if !in.Attempt || r.attempt {
		title, what, action, link = strings.TrimSpace(in.Title), keepAlsoFrom(what, in.What), in.Action, newLink(in, link)
	}
	release := held && in.Severity.rank() >= High.rank()
	if _, err := tx.ExecContext(ctx, `UPDATE notify_incident SET severity = ?, title = ?, what = ?, action = ?, link = ?,
		first_run = CASE WHEN ? THEN 0 ELSE first_run END, summary_id = CASE WHEN ? THEN NULL ELSE summary_id END WHERE id = ?`,
		string(in.Severity), title, what, action, link, release, release, r.id); err != nil {
		return fmt.Errorf("notify: raise an incident: %w", err)
	}
	if err := s.backToNew(ctx, tx, r.id, title, "raised to "+string(in.Severity)); err != nil {
		return err
	}
	if held && !release {
		return nil
	}
	devs, err := incidentDevices(ctx, tx, r.id, !held) // a held incident has told none
	if err != nil {
		return err
	}
	id := r.id
	if !held {
		id = raisedNoticeID(r.id, in.Severity)
		// the devices of the repeat, then those no notice has named yet
		untold := slices.DeleteFunc(devs, func(d Device) bool {
			return slices.ContainsFunc(in.Devices, func(x Device) bool { return x.ID == d.ID })
		})
		devs = slices.Concat(in.Devices, untold)
	}
	names, ids := splitDevices(devs[:min(len(devs), maxNoticeItems)])
	return s.queueIncident(ctx, tx, r.id, Notice{ID: id, Kind: KindIncident, Severity: in.Severity, Title: title, What: what, Action: action,
		Devices: names, DeviceIDs: ids, IncidentKind: string(in.Kind), Link: s.link("/incidents/" + r.id), At: at, Attempt: in.Attempt && r.attempt})
}

// newLink is the link an incident takes from a repeat that says more: a logs incident follows the event to its lines, and keeps a
// link that opens some over the bare page.
func newLink(in IncidentInput, old string) string {
	if (in.Kind == IncidentBadAddress || in.Kind == IncidentLogAnomaly) && in.Link != logsPage {
		return in.Link
	}
	return old
}

// logsPage is the Logs page without a search: the link of a logs incident whose event names no better one.
const logsPage = "/logs"

// retell gives the incident, and its notices still waiting, the words of a repeat that knows better (IncidentInput.Retell). Nothing
// more is sent.
func retell(ctx context.Context, tx *sql.Tx, incidentID string, in IncidentInput) error {
	var what, link string
	if err := tx.QueryRowContext(ctx, `SELECT what, link FROM notify_incident WHERE id = ?`, incidentID).Scan(&what, &link); err != nil {
		return fmt.Errorf("notify: read an incident to retell: %w", err)
	}
	title, what := strings.TrimSpace(in.Title), keepAlsoFrom(what, in.What)
	if _, err := tx.ExecContext(ctx, `UPDATE notify_incident SET title = ?, what = ?, action = ?, link = ? WHERE id = ?`,
		title, what, in.Action, newLink(in, link), incidentID); err != nil {
		return fmt.Errorf("notify: retell an incident: %w", err)
	}
	waiting, err := waitingNotices(ctx, tx, incidentID)
	if err != nil {
		return err
	}
	for _, w := range waiting {
		w.notice.Title, w.notice.What, w.notice.Action, w.notice.Attempt = title, what, in.Action, in.Attempt
		if err := saveWaiting(ctx, tx, &w); err != nil {
			return err
		}
	}
	return nil
}
