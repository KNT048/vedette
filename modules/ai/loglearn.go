package ai

// The run in which the AI looks at the lines of a device the box has no reader for and says which of them are sign-ins (kind learn of
// ai_log_run, subject: the source). It only points at lines and words; the logs derive the rules, prove them and ask a person.

import (
	"context"
	"time"
)

const runLearn = "learn"

// LogLearnView is the answer of GET /ai/logs/learn/{source}.
type LogLearnView struct {
	State   string          `json:"state"`
	Stopped *logStoppedView `json:"stopped"`
	DueAt   *string         `json:"due_at"`
	Reason  string          `json:"reason"`
}

// LogLearn is GET /ai/logs/learn/{source}: the state of the newest run over the lines of a source.
func (s *Service) LogLearn(ctx context.Context, source string) (LogLearnView, error) {
	panic("not written")
}

// LearnNow is POST /ai/logs/learn/{source}; since is when a person began to try a wrong password on the device, zero when nobody did.
func (s *Service) LearnNow(ctx context.Context, who, source string, since time.Time) (LogLearnView, error) {
	panic("not written")
}
