package findings

import (
	"context"
	"database/sql"
	"sync"

	"github.com/knt048/vedette/core/audit"
)

// ErrMatchBusy answers a request to match every device again while a pass runs or is already asked for.
var ErrMatchBusy = &APIError{"busy", 409, "Devices are being matched already."}

// ErrMatchUnavailable answers a request to match again when the box has no way to start the pass (the module is not running it).
var ErrMatchUnavailable = &APIError{"not_started", 409, "Matching cannot start now."}

// passState is the one match pass at a time: asked is a person's request the pass has not started on yet, running is a pass in
// progress (the hourly one or a requested one).
type passState struct {
	mu      sync.Mutex
	asked   bool
	running bool
}

// begin marks a pass started (it satisfies a request waiting for it) and returns the function that ends it.
func (p *passState) begin() func() {
	p.mu.Lock()
	p.asked, p.running = false, true
	p.mu.Unlock()
	return func() {
		p.mu.Lock()
		p.running = false
		p.mu.Unlock()
	}
}

// MatchRunning says whether the match pass runs now or one a person asked for waits to start.
func (s *Service) MatchRunning() bool {
	s.pass.mu.Lock()
	defer s.pass.mu.Unlock()
	return s.pass.asked || s.pass.running
}

// RequestRematch asks for the normal match pass now instead of at the next hour (every device is matched again as the pass does:
// a device nothing moved for keeps its stamp). ErrMatchBusy while a pass runs or one is already asked for; audited
// findings.rematch_requested. The pass itself is the job's: nothing is decided here.
func (s *Service) RequestRematch(ctx context.Context, actor string) error {
	if err := ValidUser(actor); err != nil {
		return err
	}
	if s.cfg.Wake == nil {
		return ErrMatchUnavailable
	}
	s.pass.mu.Lock()
	if s.pass.asked || s.pass.running {
		s.pass.mu.Unlock()
		return ErrMatchBusy
	}
	s.pass.asked = true
	s.pass.mu.Unlock()
	if err := s.cfg.DB.Write(ctx, func(tx *sql.Tx) error {
		return s.cfg.Audit.Append(ctx, tx, audit.Entry{User: actor, Action: "findings.rematch_requested", Target: "match", Detail: "matching every device again now"})
	}); err != nil {
		s.pass.mu.Lock()
		s.pass.asked = false
		s.pass.mu.Unlock()
		return err
	}
	s.cfg.Wake()
	return nil
}
