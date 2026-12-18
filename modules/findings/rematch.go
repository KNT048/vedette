package findings

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sync"

	"github.com/knt048/vedette/core/audit"
)

// ErrMatchBusy answers a request to match every device again while a pass runs or is already asked for.
var ErrMatchBusy = &APIError{"busy", 409, "Devices are being matched already."}

// ErrMatchUnavailable answers a request to match again when the box has no way to start the pass (the module is not running it).
var ErrMatchUnavailable = &APIError{"not_started", 409, "Matching cannot start now."}

// passState is the one match pass at a time: asked is a person's request the pass has not started on yet (by: who asked), running is
// a pass in progress (the hourly one or a requested one).
type passState struct {
	mu      sync.Mutex
	asked   bool
	by      string
	running bool
}

// begin marks a pass started (it satisfies a request waiting for it) and returns who asked for it ("" for the hourly pass) and the
// function that ends it.
func (p *passState) begin() (by string, end func()) {
	p.mu.Lock()
	if p.asked {
		by = p.by
	}
	p.asked, p.by, p.running = false, "", true
	p.mu.Unlock()
	return by, func() {
		p.mu.Lock()
		p.running = false
		p.mu.Unlock()
	}
}

// runPass is the reconcile job's run. The hourly pass matches every device nothing moved for by its stamp (matchstamp.go). A pass a
// person asked for (RequestRematch) first has the inventory identify every device's software again (Identify), then drops every
// stamp, so Reconcile matches every device in full: the same pass, rules and gate, with nothing skipped. The pass counts as running
// to the end of the run (identification, match and the work after it): a request in its tail would be dropped by the scheduler, and
// a panic or an error anywhere still ends it.
func (s *Service) runPass(ctx context.Context) (ReconcileResult, error) {
	by, end := s.pass.begin()
	defer end()
	var failed error
	if by != "" {
		if s.cfg.Identify != nil {
			if err := s.cfg.Identify(ctx, by); err != nil { // the match still runs on what the inventory has
				s.cfg.Log.WarnContext(ctx, "findings: the devices could not all be identified again before the match", "error", err)
				failed = fmt.Errorf("findings: identifying the devices again: %w", err)
			}
		}
		s.stamps.clear()
	}
	res, err := s.Reconcile(ctx)
	if by != "" {
		s.cfg.Log.InfoContext(ctx, "findings: every device matched again, as asked", "devices", res.Devices, "created", res.Created, "closed", res.Closed, "reopened", res.Reopened)
	}
	s.AutoIdentify(ctx) // after the match pass: the AI identifies the software it left without a product, in the background
	s.AutoRead(ctx)     // after the match pass: wakes the research worker for what the pass left undecided
	return res, errors.Join(failed, err)
}

// MatchRunning says whether the match pass runs now or one a person asked for waits to start.
func (s *Service) MatchRunning() bool {
	s.pass.mu.Lock()
	defer s.pass.mu.Unlock()
	return s.pass.asked || s.pass.running
}

// RequestRematch asks for the match pass now instead of at the next hour, in full: the inventory identifies every device's software
// again, then every device is matched, none kept by its stamp (runPass). ErrMatchBusy while a pass runs or one is already asked for;
// audited findings.rematch_requested. The pass itself is the job's: nothing is decided here.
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
	s.pass.asked, s.pass.by = true, actor
	s.pass.mu.Unlock()
	if err := s.cfg.DB.Write(ctx, func(tx *sql.Tx) error {
		return s.cfg.Audit.Append(ctx, tx, audit.Entry{User: actor, Action: "findings.rematch_requested", Target: "match", Detail: "identifying and matching every device again now"})
	}); err != nil {
		s.pass.mu.Lock()
		s.pass.asked, s.pass.by = false, ""
		s.pass.mu.Unlock()
		return err
	}
	s.cfg.Wake()
	return nil
}
