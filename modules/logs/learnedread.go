package logs

// Reading lines by the rules a person said to use (learned.go). The rules of every source are kept in memory and read again when somebody
// decides about them, so that a batch of lines costs no read of the main database for them.

import (
	"context"
	"slices"
	"strings"
	"sync"
	"time"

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
// cut is never read: what it lost may be that the sign-in failed. differs is set for a line of a kind the rules read that says something
// no example had (learn.Look).
func readTaught(by *learn.Reading, text string, r *signature.Result) (differs string) {
	if by == nil || r.Read || r.Event.Type != "" || strings.HasSuffix(text, signature.CutMark) {
		return ""
	}
	e, rule, differs := by.Look(text)
	if rule != nil {
		r.Event, r.Read = e, true
	}
	return differs
}

// missedLines are, for each source whose lines are read by learned rules, the newest stored line of each kind that is nearly one they read:
// somebody is refused for the first time in the same words with another number, or an update changed a word. A source with one is
// learned again, and the line is shown to the model. They are kept in memory only: after a start the next such line is noted again.
type missedLines struct {
	mu sync.Mutex
	by map[string]map[string]rawLine // by source, by what differs
}

const maxMissed = 16 // kinds of a source; the oldest goes

func (m *missedLines) note(differs string, l rawLine) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.by == nil {
		m.by = map[string]map[string]rawLine{}
	}
	of := m.by[l.source]
	if of == nil {
		of = map[string]rawLine{}
		m.by[l.source] = of
	}
	if _, there := of[differs]; !there && len(of) >= maxMissed {
		oldest := ""
		for k, x := range of {
			if oldest == "" || inTime(x, of[oldest]) < 0 {
				oldest = k
			}
		}
		delete(of, oldest)
	}
	of[differs] = l
}

// of are those that came after a moment, oldest first.
func (m *missedLines) of(source string, after time.Time) []rawLine {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.SortedFunc(func(yield func(rawLine) bool) {
		for _, l := range m.by[source] {
			if l.at.After(after) && !yield(l) {
				return
			}
		}
	}, inTime)
}

func (m *missedLines) forget(source string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.by, source)
}

// readAs is what a stored line of a source says: what the shipped readers make of it, else what its learned rules do.
func (s *Service) readAs(use learnedUse, source, kind, text string) signature.Result {
	r := s.read(kind, text)
	readTaught(use[source], text, &r)
	return r
}
