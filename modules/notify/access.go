package notify

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/knt048/vedette/core/store"
)

// Events of the access incidents (what one person did, as the logs tell it).
const (
	// EventLogStory is the state of a story of the logs after it changed; its fields are documented in modules/logs/storyevent.go.
	EventLogStory = "logs.story.changed"
	// EventIncidentAnswered tells the logs what a person answered, or that the incident of a story was closed.
	EventIncidentAnswered = "notify.incident.answered"
)

// maxAlarms is the most open serious incidents OpenAbout reads.
const maxAlarms = 500

// OpenAbout says whether a high or critical incident that is not resolved and was seen after since is about this device ("" for none known)
// or this address, the incident of the story except aside. An access incident names its addresses; another kind only says one in its
// words, so those are searched (never an access incident's, where strangers write account names). An access incident counts only with
// a serious step of the rules or of a person: what only the AI noticed is no alarm for the rules.
func (s *Service) OpenAbout(ctx context.Context, deviceID, address, except string, since time.Time) (found bool, err error) {
	if deviceID == "" && address == "" {
		return false, nil
	}
	rows, err := s.cfg.DB.Reader().QueryContext(ctx, `SELECT kind, title, what,
			EXISTS (SELECT 1 FROM notify_incident_device d WHERE d.incident_id = i.id AND d.asset_id = ?1)
			OR ?2 <> '' AND (ifnull(i.address, '') = ?2 OR EXISTS (SELECT 1 FROM notify_incident_step t WHERE t.incident_id = i.id AND t.address = ?2))
		FROM notify_incident i WHERE status <> 'resolved' AND severity IN ('high', 'critical') AND last_seen > ?3 AND kind <> 'system'
			AND (?4 = '' OR ifnull(story, '') <> ?4)
			AND (kind <> 'access' OR EXISTS (SELECT 1 FROM notify_incident_step t WHERE t.incident_id = i.id AND t.type <> 'noticed' AND t.level IN ('high', 'critical'))
				OR i.answer = 'no')
		ORDER BY last_seen DESC LIMIT ?5`,
		deviceID, address, store.FormatTS(since), except, maxAlarms)
	if err != nil {
		return false, fmt.Errorf("notify: read open incidents: %w", err)
	}
	defer func() { err = errors.Join(err, closeRows(rows)) }()
	for rows.Next() {
		var kind, title, what string
		var about bool
		if err := rows.Scan(&kind, &title, &what, &about); err != nil {
			return false, fmt.Errorf("notify: read open incidents: %w", err)
		}
		if about || address != "" && kind != string(IncidentAccess) && mentions(title+" "+what, address) {
			return true, nil
		}
	}
	return false, rows.Err()
}

// Raised is an incident in the words of the box: what the AI is told of what the box said already.
type Raised struct {
	Title       string
	Severity    Severity
	First, Last time.Time
	Open        bool
}

// OtherIncidents are the incidents of medium or more that were seen since a time and are not of the stories of the logs (the logs tell of
// those) nor about the box itself: a listed address, an intrusion, an unknown device. The latest first.
func (s *Service) OtherIncidents(ctx context.Context, since time.Time, limit int) (out []Raised, err error) {
	rows, err := s.cfg.DB.Reader().QueryContext(ctx, `SELECT title, severity, first_seen, last_seen, status <> 'resolved' FROM notify_incident
		WHERE kind NOT IN ('access', 'system') AND severity IN ('medium', 'high', 'critical') AND last_seen > ? ORDER BY last_seen DESC, id LIMIT ?`,
		store.FormatTS(since), limit)
	if err != nil {
		return nil, fmt.Errorf("notify: read the other incidents: %w", err)
	}
	defer func() { err = errors.Join(err, closeRows(rows)) }()
	for rows.Next() {
		var r Raised
		var first, last string
		if err := rows.Scan(&r.Title, &r.Severity, &first, &last, &r.Open); err != nil {
			return nil, fmt.Errorf("notify: read the other incidents: %w", err)
		}
		r.First, _ = time.Parse(time.RFC3339Nano, first)
		r.Last, _ = time.Parse(time.RFC3339Nano, last)
		out = append(out, r)
	}
	return out, rows.Err()
}

// StoryHandled is what people did about the incidents of a story of the logs: what the AI's findings ask before they are told again.
type StoryHandled struct {
	Open, Acknowledged bool
	// Resolved is when a person last resolved one (closed by Vedette does not count); Answer and Answered what a person last answered.
	Resolved, Answered time.Time
	Answer             string
}

// StoryHandled reads the incidents of a story.
func (s *Service) StoryHandled(ctx context.Context, story string) (out StoryHandled, err error) {
	rows, err := s.cfg.DB.Reader().QueryContext(ctx, `SELECT status, ifnull(handled_by, ''), ifnull(handled_at, ''), ifnull(answer, ''), ifnull(answered_at, '')
		FROM notify_incident WHERE story = ? ORDER BY first_seen DESC, id DESC LIMIT 20`, story)
	if err != nil {
		return out, fmt.Errorf("notify: read the incidents of a story: %w", err)
	}
	defer func() { err = errors.Join(err, closeRows(rows)) }()
	for rows.Next() {
		var status, by, at, answer, answeredAt string
		if err := rows.Scan(&status, &by, &at, &answer, &answeredAt); err != nil {
			return out, fmt.Errorf("notify: read the incidents of a story: %w", err)
		}
		switch status {
		case string(StatusResolved):
			if t, err := time.Parse(time.RFC3339Nano, at); err == nil && by != systemUser && t.After(out.Resolved) {
				out.Resolved = t
			}
		case string(StatusAcknowledged):
			out.Open, out.Acknowledged = true, true
		default:
			out.Open = true
		}
		if t, err := time.Parse(time.RFC3339Nano, answeredAt); err == nil && (answer == AnswerYes || answer == AnswerNo) && t.After(out.Answered) {
			out.Answer, out.Answered = answer, t
		}
	}
	return out, rows.Err()
}

func closeRows(rows *sql.Rows) error {
	if err := rows.Close(); err != nil {
		return fmt.Errorf("notify: close rows: %w", err)
	}
	return nil
}
