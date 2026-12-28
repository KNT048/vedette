package ai

import "context"

// For a replay of recorded lines (cmd/vedette), where the clock follows the lines and the worker of the log jobs does not run.

// RunDueLogs runs what is due of the queue of the AI watch and check, one run after another, as the job "logs-run" does when it is
// woken. It must not run beside that job.
func (s *Service) RunDueLogs(ctx context.Context) error {
	for {
		ran, err := s.runNextLog(ctx)
		if err != nil || !ran {
			return err
		}
	}
}
