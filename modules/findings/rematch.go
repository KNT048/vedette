package findings

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/knt048/vedette/core/audit"
)

// ErrMatchUnavailable answers a request to match again when the box has no way to start the pass (the module is not running it).
var ErrMatchUnavailable = &APIError{"not_started", 409, "Matching cannot start now."}

// passState is the one match pass at a time: asked is a person's request the pass has not started on yet (by: who asked), running is
// a pass in progress (the hourly one or a requested one).
type passState struct {
	mu      sync.Mutex
	asked   bool
	by      string
	running bool
	// afterLoad is who asked for the pass while the first data load had not ended: it runs, as theirs, when the load ends (watchData).
	afterLoad string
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
	began := s.now()
	defer func() { s.lastPass.Store(int64(s.now().Sub(began))) }()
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
	if s.cfg.StartGate != nil {
		if err := s.cfg.StartGate(ctx); err != nil { // never held for good: the match goes on with the lines as they are
			s.cfg.Log.WarnContext(ctx, "findings: the catalogue's identification of the lines did not end in time; matching on the lines as they are", "error", err)
		}
	}
	res, err := s.Reconcile(ctx)
	if res.Devices > 0 { // a pass that matched nothing (no catalogue yet, or every device failed) is no pass toward "late"
		s.passes.Add(1)
	}
	switch {
	case by != "" && res.Held: // the data started loading again meanwhile (a source turned on before the first load ended): kept for its end
		s.pass.mu.Lock()
		s.pass.afterLoad = by
		s.pass.mu.Unlock()
		s.cfg.Log.InfoContext(ctx, "findings: the match pass asked for waits for the vulnerability data; it runs once the data has loaded")
	case by != "":
		s.cfg.Log.InfoContext(ctx, "findings: every device matched again, as asked", "devices", res.Devices, "created", res.Created, "closed", res.Closed, "reopened", res.Reopened)
	}
	s.AutoIdentify(ctx)   // after the match pass: the AI identifies the software it left without a product, in the background
	s.AutoFirstMatch(ctx) // after the match pass: the AI is asked once about a stated line whose match found no CVE, in the background
	s.AutoRead(ctx)       // after the match pass: wakes the research worker for what the pass left undecided
	return res, errors.Join(failed, err)
}

// MatchRunning says whether the match pass runs now or one a person asked for waits to start.
func (s *Service) MatchRunning() bool {
	s.pass.mu.Lock()
	defer s.pass.mu.Unlock()
	return s.pass.asked || s.pass.running
}

// MatchQueued says whether a person's request waits for the pass that runs now to end (it runs right after).
func (s *Service) MatchQueued() bool {
	s.pass.mu.Lock()
	defer s.pass.mu.Unlock()
	return s.pass.asked && s.pass.running
}

// RematchRequest says what a request to match every device again came to: Queued when a pass runs and the request waits for it to end
// (it runs right after), with EstimateSeconds, the length of the last pass (0 when none ran since the start); not queued, the pass
// starts at once.
type RematchRequest struct {
	Queued          bool
	EstimateSeconds int
	// WaitingData: the first load of the vulnerability data has not ended; the pass runs, as asked, once it has (datawait.go).
	WaitingData bool
}

// RequestRematch asks for the match pass now instead of at the next hour, in full: the inventory identifies every device's software
// again, then every device is matched, none kept by its stamp (runPass). While a pass runs the request is queued and the job runs it
// right after; one request waits at most, and a second one is the first (never an error). audited findings.rematch_requested. The
// pass itself is the job's: nothing is decided here.
func (s *Service) RequestRematch(ctx context.Context, actor string) (RematchRequest, error) {
	if err := ValidUser(actor); err != nil {
		return RematchRequest{}, err
	}
	if s.cfg.Wake == nil {
		return RematchRequest{}, ErrMatchUnavailable
	}
	if s.holdForData(ctx) { // nothing can be matched yet: the request waits for the load's end (the watch runs it then)
		if err := s.cfg.DB.Write(ctx, func(tx *sql.Tx) error {
			return s.cfg.Audit.Append(ctx, tx, audit.Entry{User: actor, Action: "findings.rematch_requested", Target: "match",
				Detail: "identifying and matching every device again once the vulnerability data has loaded"})
		}); err != nil {
			return RematchRequest{}, err
		}
		s.pass.mu.Lock()
		s.pass.afterLoad = actor
		s.pass.mu.Unlock()
		return RematchRequest{WaitingData: true}, nil
	}
	s.pass.mu.Lock()
	running, asked := s.pass.running, s.pass.asked
	if asked { // already on its way (starts now, or runs after the pass that runs)
		s.pass.mu.Unlock()
		return s.rematchAck(running), nil
	}
	s.pass.asked, s.pass.by = true, actor
	s.pass.mu.Unlock()
	if err := s.cfg.DB.Write(ctx, func(tx *sql.Tx) error {
		detail := "identifying and matching every device again now"
		if running {
			detail = "identifying and matching every device again right after the pass that runs"
		}
		return s.cfg.Audit.Append(ctx, tx, audit.Entry{User: actor, Action: "findings.rematch_requested", Target: "match", Detail: detail})
	}); err != nil {
		s.pass.mu.Lock()
		s.pass.asked, s.pass.by = false, ""
		s.pass.mu.Unlock()
		return RematchRequest{}, err
	}
	if !running { // a running pass's job runs the queued one when it ends (Jobs): a wake-up now would be dropped
		s.cfg.Wake()
	}
	return s.rematchAck(running), nil
}

func (s *Service) rematchAck(queued bool) RematchRequest {
	r := RematchRequest{Queued: queued}
	if queued {
		r.EstimateSeconds = int(time.Duration(s.lastPass.Load()).Round(time.Second) / time.Second)
	}
	return r
}

// NoteNews says feed news the hint reader could not hand to the matcher arrived: the match pass runs now, or right after the one that
// runs (a wake-up while the job runs is dropped by the scheduler, so the pass is asked for by a mark the job reads when it ends).
func (s *Service) NoteNews() {
	s.news.Store(true)
	if s.cfg.Wake != nil {
		s.cfg.Wake()
	}
}

// rematchQueued says a person's request waits for the pass that runs (or for the job to start it).
func (s *Service) rematchQueued() bool {
	s.pass.mu.Lock()
	defer s.pass.mu.Unlock()
	return s.pass.asked && !s.pass.running
}
