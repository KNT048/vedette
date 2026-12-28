package logs

// Reading lines by the rules a person said to use (learned.go). The rules of every source are kept in memory and read again when somebody
// decides about them, so that a batch of lines costs no read of the main database for them.

import (
	"context"
	"strings"

	"github.com/knt048/vedette/modules/logs/learn"
	"github.com/knt048/vedette/modules/logs/signature"
)

// learnedUse is the reading of each source whose lines are read by learned rules, by its id. It is never changed, only replaced.
type learnedUse map[string]*learn.Reading

// inUse is what lines are read by now. It is empty, never an error, when it cannot be read: lines are then read as they were before
// anything was learned, and the next call tries again.
func (s *Service) inUse(ctx context.Context) learnedUse {
	if p := s.used.Load(); p != nil {
		return *p
	}
	s.usedMu.Lock() // a change that commits while this reads waits in forgetInUse, and drops what was read
	defer s.usedMu.Unlock()
	if p := s.used.Load(); p != nil {
		return *p
	}
	rows, err := s.learnedByID(ctx)
	if err != nil {
		s.cfg.Log.WarnContext(ctx, "logs: the learned rules cannot be read", "err", err)
		return nil
	}
	out := learnedUse{}
	for id, row := range rows {
		if len(row.used) > 0 {
			out[id] = readingOf(row.used)
		}
	}
	s.used.Store(&out)
	return out
}

// forgetInUse is called after a change of what is in use has been committed.
func (s *Service) forgetInUse() {
	s.usedMu.Lock()
	defer s.usedMu.Unlock()
	s.used.Store(nil)
}

// readTaught reads a line that nothing else read by the learned rules of its source. A shipped reader always wins, and a line that was
// cut is never read: what it lost may be that the sign-in failed.
func readTaught(by *learn.Reading, text string, r *signature.Result) {
	if by == nil || r.Read || r.Event.Type != "" || strings.HasSuffix(text, signature.CutMark) {
		return
	}
	if e, rule := by.Read(text); rule != nil {
		r.Event, r.Read = e, true
	}
}

// readAs is what a stored line of a source says: what the shipped readers make of it, else what its learned rules do.
func (s *Service) readAs(use learnedUse, source, kind, text string) signature.Result {
	r := s.read(kind, text)
	readTaught(use[source], text, &r)
	return r
}
