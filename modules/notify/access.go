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
	// EventIncidentAnswered tells the logs what a person answered, or that the incident was closed without an answer.
	EventIncidentAnswered = "notify.incident.answered"
)

// maxAlarms is the most open serious incidents OpenAbout reads.
const maxAlarms = 500

// OpenAbout says whether a high or critical incident that is not resolved and was seen after since is about this device ("" for none known)
// or this address, the incident of the story except aside. An access incident names its addresses; another kind only says one in its
// words, so those are searched (never an access incident's, where strangers write account names).
func (s *Service) OpenAbout(ctx context.Context, deviceID, address, except string, since time.Time) (found bool, err error) {
	if deviceID == "" && address == "" {
		return false, nil
	}
	rows, err := s.cfg.DB.Reader().QueryContext(ctx, `SELECT kind, title, what,
			EXISTS (SELECT 1 FROM notify_incident_device d WHERE d.incident_id = i.id AND d.asset_id = ?1)
			OR ?2 <> '' AND (ifnull(i.address, '') = ?2 OR EXISTS (SELECT 1 FROM notify_incident_step t WHERE t.incident_id = i.id AND t.address = ?2))
		FROM notify_incident i WHERE status <> 'resolved' AND severity IN ('high', 'critical') AND last_seen > ?3 AND kind <> 'system'
			AND (?4 = '' OR ifnull(story, '') <> ?4) ORDER BY last_seen DESC LIMIT ?5`,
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

func closeRows(rows *sql.Rows) error {
	if err := rows.Close(); err != nil {
		return fmt.Errorf("notify: close rows: %w", err)
	}
	return nil
}
