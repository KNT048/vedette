package notify

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/modules/notify/channel"
)

// The messages of an access incident: its title, at most maxStepLines lines of what happened, what to do and the link. A question is
// asked in the description. Steps a person should hear of (tell) after the incident's last message go out together.

const (
	maxStepLines = 6
	maxLineRunes = 160 // of one step in a message: it is read on a phone
	stepPause    = 15 * time.Minute
	maxStepSends = 3 // such messages in 24 hours; the first log switched off and the first backup deleted do not count
)

// urgentSteps are told at once the first time they happen.
var urgentSteps = []string{"logging_off", "backup_deleted"}

// words is the question as a message asks it. It names who it is about: the incident may hold what somebody else did.
func (q storyQuestion) words() string {
	const answer = " Answer on the incident page."
	switch q.Kind {
	case "scan":
		return "Is this computer" + inBrackets(q.Address) + " meant to look at the others?" + answer
	case "learned":
		return "Do you know all of these?" + answer
	case askNoticed:
		return "Is this expected?" + answer
	}
	who := q.Account
	if q.Address != "" {
		who = strings.TrimSpace(who + " from " + q.Address)
	}
	return "Was this you or your IT provider" + inBrackets(who) + "?" + answer
}

func inBrackets(s string) string {
	if s == "" {
		return ""
	}
	return " (" + s + ")"
}

type keptStep struct {
	key, at, kind, text, level string
	told, urgent               bool
}

// first is the comparison result that puts the first of two elements before the second, or after it.
func first(before bool) int {
	if before {
		return -1
	}
	return 1
}

// everBefore is later than every time a step was told at.
const everBefore = "9999"

// writeSteps picks the lines a message shows, at most maxStepLines, in the order they happened; more counts the others. The newest step
// of each urgent kind not told yet always has a line, then those not told yet, then the most serious, then the newest. Told is what a
// message queued before since named: everBefore for a new message, the time of the message for one that waits and is written again.
// With n.NewOnly the told ones are left out; a message about the whole incident also counts the steps the incident does not hold.
func (s *Service) writeSteps(ctx context.Context, tx *sql.Tx, id string, n *Notice, since string) error {
	rows, err := tx.QueryContext(ctx, `SELECT key, at, type, text, level, ifnull(told_at < ?1, 0) AS told FROM notify_incident_step
		WHERE incident_id = ?2 AND NOT (?3 AND told) ORDER BY at, rowid`, since, id, n.NewOnly)
	if err != nil {
		return fmt.Errorf("notify: read the steps of a message: %w", err)
	}
	var all []keptStep
	for rows.Next() {
		var k keptStep
		if err := rows.Scan(&k.key, &k.at, &k.kind, &k.text, &k.level, &k.told); err != nil {
			_ = rows.Close()
			return fmt.Errorf("notify: read the steps of a message: %w", err)
		}
		all = append(all, k)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return fmt.Errorf("notify: read the steps of a message: %w", err)
	}
	named := map[string]bool{}
	for i := len(all) - 1; i >= 0; i-- {
		if k := &all[i]; !k.told && !named[k.kind] && slices.Contains(urgentSteps, k.kind) {
			k.urgent, named[k.kind] = true, true
		}
	}
	pick := make([]int, len(all))
	for i := range pick {
		pick[i] = i
	}
	slices.SortStableFunc(pick, func(a, b int) int {
		x, y := all[a], all[b]
		if x.urgent != y.urgent {
			return first(x.urgent)
		}
		if x.told != y.told {
			return first(y.told)
		}
		return cmp.Or(cmp.Compare(Severity(y.level).rank(), Severity(x.level).rank()), cmp.Compare(b, a))
	})
	pick = pick[:min(len(pick), maxStepLines)]
	slices.Sort(pick)
	loc := s.loc(ctx)
	today := s.now().In(loc).Format(time.DateOnly)
	n.StepLines, n.Steps = nil, nil
	for _, k := range all {
		n.Steps = append(n.Steps, k.key)
	}
	for _, i := range pick {
		at, err := time.Parse(time.RFC3339Nano, all[i].at)
		if err != nil {
			return fmt.Errorf("notify: read the time of a step: %w", err)
		}
		layout := "15:04"
		if at = at.In(loc); at.Format(time.DateOnly) != today {
			layout = "2 Jan 15:04"
		}
		n.StepLines = append(n.StepLines, clip(at.Format(layout)+" "+all[i].text, maxLineRunes))
	}
	n.More = len(all) - len(pick)
	if !n.NewOnly {
		var left int
		if err := tx.QueryRowContext(ctx, `SELECT more_steps FROM notify_incident WHERE id = ?`, id).Scan(&left); err != nil {
			return fmt.Errorf("notify: read the steps of a message: %w", err)
		}
		n.More += left
	}
	return nil
}

// untell takes "told" back from the steps no message will bring: the one that waited with them was dropped, or did not get out. A step
// stays told while a notice in the queue tells it, and for good once a message with it went out on any channel.
func untell(ctx context.Context, tx *sql.Tx, id string) error {
	if _, err := tx.ExecContext(ctx, `UPDATE notify_incident_step SET told_at = NULL WHERE incident_id = ?1 AND told_at IS NOT NULL AND sent_at IS NULL
		AND key NOT IN (SELECT j.value FROM notify_pending p, json_each(p.notice, '$.Steps') j
			WHERE p.notice_id = ?1 OR p.notice_id GLOB ?1 || '-raised-*' OR p.notice_id GLOB ?1 || '-more-*')`, id); err != nil {
		return fmt.Errorf("notify: take back untold steps: %w", err)
	}
	return nil
}

// markStepsSent keeps that a message with the steps of n went out: they are told whatever happens to the notices still waiting.
func (s *Service) markStepsSent(ctx context.Context, tx *sql.Tx, n Notice) error {
	if len(n.Steps) == 0 {
		return nil
	}
	keys, err := json.Marshal(n.Steps)
	if err != nil {
		return fmt.Errorf("notify: encode the steps of a notice: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE notify_incident_step SET sent_at = ? WHERE incident_id = ? AND key IN (SELECT value FROM json_each(?))`,
		store.FormatTS(s.now()), incidentOfNotice(n.ID), string(keys)); err != nil {
		return fmt.Errorf("notify: mark steps sent: %w", err)
	}
	return nil
}

// accessNotice is the notice of an access incident as it stands now; it asks while the question has no answer.
func (s *Service) accessNotice(ctx context.Context, tx *sql.Tx, id, noticeID string, untoldOnly bool) (Notice, error) {
	r, err := readAccess(ctx, tx, `id = ?`, id)
	if err != nil {
		return Notice{}, fmt.Errorf("notify: read an incident to tell: %w", err)
	}
	devs, err := incidentDevices(ctx, tx, id, false)
	if err != nil {
		return Notice{}, err
	}
	names, ids := splitDevices(devs[:min(len(devs), maxNoticeItems)])
	n := Notice{NewOnly: untoldOnly, ID: noticeID, Kind: KindIncident, IncidentKind: string(IncidentAccess), Severity: r.severity, Title: r.title, Action: r.action,
		Devices: names, DeviceIDs: ids, Link: s.link("/incidents/" + id), At: s.now()}
	if err := untell(ctx, tx, id); err != nil {
		return Notice{}, err
	}
	if err := s.writeSteps(ctx, tx, id, &n, everBefore); err != nil {
		return Notice{}, err
	}
	if r.question != "" && r.answer == "" {
		var q storyQuestion
		if err := json.Unmarshal([]byte(r.question), &q); err != nil {
			return Notice{}, fmt.Errorf("notify: read a question: %w", err)
		}
		// a medium finding of the AI is not asked about by phone
		if q.Kind != askNoticed || r.severity.rank() >= High.rank() {
			n.Asks, n.What = true, q.words()
		}
	}
	return n, nil
}

// tellAccess queues a notice about the whole incident (with untoldOnly, about its steps no message named yet: those of a new incident
// whose story an earlier one already showed); change, when not nil, alters it first.
func (s *Service) tellAccess(ctx context.Context, tx *sql.Tx, id, noticeID string, untoldOnly bool, change func(*Notice)) error {
	n, err := s.accessNotice(ctx, tx, id, noticeID, untoldOnly)
	if err != nil {
		return err
	}
	if change != nil {
		change(&n)
	}
	return s.queueAccess(ctx, tx, id, n)
}

func (s *Service) queueAccess(ctx context.Context, tx *sql.Tx, id string, n Notice) error {
	if err := s.queueIncident(ctx, tx, id, n); err != nil {
		return err
	}
	return s.markStepsTold(ctx, tx, id, n.ID)
}

// markStepsTold marks every step of the incident told once a channel has a notice about it waiting: a step past the lines shown is
// counted in the message.
func (s *Service) markStepsTold(ctx context.Context, tx *sql.Tx, incidentID, noticeID string) error {
	if _, err := tx.ExecContext(ctx, `UPDATE notify_incident_step SET told_at = ? WHERE incident_id = ? AND told_at IS NULL
		AND EXISTS (SELECT 1 FROM notify_pending WHERE notice_id = ?)`, store.FormatTS(s.now()), incidentID, noticeID); err != nil {
		return fmt.Errorf("notify: mark steps told: %w", err)
	}
	return nil
}

// tellSteps tells the steps marked tell among those a state added to a serious incident. A channel with a notice still waiting whose
// words hold for them (as serious) takes them into it; the others get one message 15 minutes after the incident's last one, at most
// maxStepSends a day. The first of an urgent kind goes at once.
func (s *Service) tellSteps(ctx context.Context, tx *sql.Tx, id string, sev Severity, added []storyStep, rev int64) error {
	if err := untell(ctx, tx, id); err != nil {
		return err
	}
	var tell, urgent bool
	for _, t := range added {
		if !t.Tell {
			continue
		}
		tell = true
		if !slices.Contains(urgentSteps, t.Type) {
			continue
		}
		var before int // steps of the kind a message named already
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM notify_incident_step WHERE incident_id = ? AND type = ? AND told_at IS NOT NULL`, id, t.Type).Scan(&before); err != nil {
			return fmt.Errorf("notify: read the steps of a kind: %w", err)
		}
		urgent = urgent || before == 0
	}
	if !tell || sev.rank() < High.rank() {
		return nil
	}
	now := s.now()
	untold := Notice{NewOnly: true}
	if err := s.writeSteps(ctx, tx, id, &untold, everBefore); err != nil || len(untold.Steps) == 0 {
		return err
	}
	waiting, err := waitingNotices(ctx, tx, id)
	if err != nil {
		return err
	}
	has := map[channel.Type]bool{}
	var joined []string
	for _, w := range waiting {
		if sev.rank() > w.notice.Severity.rank() {
			continue
		}
		has[w.ch] = true
		// written again from all it has to tell, so that a step that joins a full message can take a line in it
		if err := s.writeSteps(ctx, tx, id, &w.notice, store.FormatTS(w.notice.At)); err != nil {
			return err
		}
		if urgent { // it goes at once, with what was waiting for its pause (quiet hours still hold it)
			w.notice.NotBefore = time.Time{}
			if _, err := tx.ExecContext(ctx, `UPDATE notify_pending SET due_at = ? WHERE id = ? AND reason <> 'quiet'`, store.FormatTS(now), w.row); err != nil {
				return fmt.Errorf("notify: send a waiting notice now: %w", err)
			}
		}
		if err := saveWaiting(ctx, tx, &w); err != nil {
			return err
		}
		joined = append(joined, w.notice.ID)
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
	}
	if len(has) == 0 || len(only) > 0 {
		about, after := "-more-x-", time.Duration(0)
		send := true
		if !urgent {
			about = "-more-s-"
			if after, send, err = s.stepWait(ctx, tx, id); err != nil {
				return err
			}
		}
		if send {
			n, err := s.accessNotice(ctx, tx, id, id+about+strconv.FormatInt(now.UnixMilli(), 36)+"-"+strconv.FormatInt(rev, 36), true)
			if err != nil {
				return err
			}
			n.Only, n.After = only, after
			if err := s.queueIncident(ctx, tx, id, n); err != nil {
				return err
			}
			joined = append(joined, n.ID)
		}
	}
	for _, noticeID := range joined {
		if err := s.markStepsTold(ctx, tx, id, noticeID); err != nil {
			return err
		}
	}
	return nil
}

// stepWait is how long the next message about new steps waits (until the incident's last one is 15 minutes old), and whether the day's
// allowance of them lets it go at all: the steps then stay untold for a later message.
func (s *Service) stepWait(ctx context.Context, tx *sql.Tx, id string) (time.Duration, bool, error) {
	now := s.now()
	day := store.FormatTS(now.Add(-24 * time.Hour))
	var sent int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM (
		SELECT json_extract(message, '$.ID') AS n FROM notify_send WHERE kind = 'incident' AND ref_id = ?1 AND at > ?2 AND n GLOB ?1 || '-more-s-*'
		UNION SELECT notice_id FROM notify_pending WHERE notice_id GLOB ?1 || '-more-s-*' AND created_at > ?2)`, id, day).Scan(&sent); err != nil {
		return 0, false, fmt.Errorf("notify: count the messages about new steps: %w", err)
	}
	if sent >= maxStepSends {
		return 0, false, nil
	}
	var last sql.NullString
	if err := tx.QueryRowContext(ctx, `SELECT max(at) FROM notify_send WHERE kind = 'incident' AND ref_id = ?`, id).Scan(&last); err != nil {
		return 0, false, fmt.Errorf("notify: read the last message of an incident: %w", err)
	}
	t, err := time.Parse(time.RFC3339Nano, last.String)
	if err != nil {
		return 0, true, nil
	}
	return max(0, t.Add(stepPause).Sub(now)), true, nil
}

// isLater says whether the notice is a later one of the incident (waitingNotices).
func isLater(noticeID, incidentID string) bool {
	return strings.HasPrefix(noticeID, incidentID+"-more-")
}

// dropWaiting removes waiting notices of an incident.
func dropWaiting(ctx context.Context, tx *sql.Tx, list []waitingNotice) error {
	for _, w := range list {
		if _, err := tx.ExecContext(ctx, `DELETE FROM notify_pending WHERE id = ?`, w.row); err != nil {
			return fmt.Errorf("notify: drop a waiting notice: %w", err)
		}
	}
	return nil
}

// dropBelow removes the waiting notices of an incident that rate it lower than sev.
func dropBelow(ctx context.Context, tx *sql.Tx, id string, sev Severity) error {
	waiting, err := waitingNotices(ctx, tx, id)
	if err != nil {
		return err
	}
	return dropWaiting(ctx, tx, slices.DeleteFunc(waiting, func(w waitingNotice) bool { return w.notice.Severity.rank() >= sev.rank() }))
}

// dropQuestion takes the question out of the waiting notices of an incident: one that was queued only to ask (below high) goes, the
// others are sent without it.
func (s *Service) dropQuestion(ctx context.Context, tx *sql.Tx, id string) error {
	waiting, err := waitingNotices(ctx, tx, id)
	if err != nil {
		return err
	}
	for _, w := range waiting {
		if !w.notice.Asks {
			continue
		}
		if w.notice.Severity.rank() < High.rank() || strings.HasSuffix(w.notice.ID, "-more-question") {
			if err := dropWaiting(ctx, tx, []waitingNotice{w}); err != nil {
				return err
			}
			// nothing waits for it any more: the incident says what the trigger keeps from the channels
			if err := markUnsent(ctx, tx, id, UnsentTriggerOff, High, ""); err != nil {
				return err
			}
			continue
		}
		w.notice.Asks, w.notice.What = false, ""
		if err := saveWaiting(ctx, tx, &w); err != nil {
			return err
		}
	}
	return nil
}
