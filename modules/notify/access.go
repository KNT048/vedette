package notify

import (
	"context"
	"time"
)

// Events of the access incidents (what one person did, as the logs tell it).
const (
	// EventLogStory is the state of a story of the logs after it changed; its fields are documented in modules/logs/storyevent.go.
	EventLogStory = "logs.story.changed"
	// EventIncidentAnswered tells the logs what a person answered, or that the incident was closed without an answer.
	EventIncidentAnswered = "notify.incident.answered"
)

// OpenAbout says whether a high or critical incident that is not resolved and was seen after since is about this device ("" for none known)
// or this address, the incident of the story except aside.
func (s *Service) OpenAbout(ctx context.Context, deviceID, address, except string, since time.Time) (bool, error) {
	return false, nil
}
