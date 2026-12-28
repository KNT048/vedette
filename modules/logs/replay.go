package logs

import (
	"context"
	"time"
)

// For a replay of recorded lines (cmd/vedette), where the clock follows the lines and the job of the stories does not run.

// CatchUp reads every stored event the stories have not read, as the job "stories" does when it is woken, and lets the time of the
// rules pass to now. It must not run beside that job.
func (s *Service) CatchUp(ctx context.Context) error {
	for {
		more, err := s.storyPass(ctx)
		if err != nil || !more {
			return err
		}
	}
}

// SetLearning sets how long a source is read before something can be new for it. Call it before the first CatchUp.
func (s *Service) SetLearning(d time.Duration) { s.learn = d }

// Restarted is the service of a box that started again on the same databases: what this one holds in memory is gone. The handlers
// this one subscribed to the event log stay the box's.
func (s *Service) Restarted() (*Service, error) { return NewService(s.cfg) }
