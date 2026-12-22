package ai

import (
	"net/http"
	"slices"
	"sync"

	"github.com/knt048/vedette/core/apierr"
)

// How far a running question is (GET /ai/ask/progress/{id}). It lives in memory and goes with the question. It holds the box's own line on
// each step, never the text of the answer: the after-AI hooks check the answer before anybody reads it (INV-12), so it is not shown as it is written.

// AskProgress is contract.ts AskProgress.
type AskProgress struct {
	Steps   []AskStep `json:"steps"`
	Writing bool      `json:"writing"`
}

// AskStep is one lookup of a running question.
type AskStep struct {
	Tool   string `json:"tool"`
	Area   string `json:"area"`
	Result string `json:"result"`
}

// progressBook holds the running questions by person and id.
type progressBook struct {
	mu sync.Mutex
	m  map[string]*askRun
}

type askRun struct {
	mu    sync.Mutex
	steps []AskStep
	busy  bool
}

// start opens the progress of a question; "" keeps none. The second question under the same id of the same person takes it over.
func (b *progressBook) start(actor, id string) (*askRun, func()) {
	if id == "" {
		return nil, func() {}
	}
	r, key := &askRun{}, actor+"\x00"+id
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.m == nil {
		b.m = map[string]*askRun{}
	}
	b.m[key] = r
	return r, func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		if b.m[key] == r {
			delete(b.m, key)
		}
	}
}

func (r *askRun) begin(tool, area string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.steps, r.busy = append(r.steps, AskStep{Tool: tool, Area: area}), true
}

func (r *askRun) end(result string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if n := len(r.steps); n > 0 {
		r.steps[n-1].Result = result
	}
	r.busy = false
}

// AskProgressOf returns the progress of a running question of this person; another person's is not found.
func (s *Service) AskProgressOf(actor, id string) (AskProgress, error) {
	s.asking.mu.Lock()
	r := s.asking.m[actor+"\x00"+id]
	s.asking.mu.Unlock()
	if r == nil {
		return AskProgress{}, apierr.New(http.StatusNotFound, "not_found", "No question runs under this id.")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return AskProgress{Steps: append([]AskStep{}, slices.Clone(r.steps)...), Writing: !r.busy}, nil
}
