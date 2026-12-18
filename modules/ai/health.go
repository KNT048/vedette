package ai

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/modules/ai/provider"
)

// Profile health from real calls. A connection test sends a few tokens, so a profile can pass it and still fail every real call (a
// gateway that cuts a long answer, a model that cannot answer in the format a job needs). The router notes every request it hands to a
// profile and how it ended (callLog); the Profiles page shows, next to the last test, what the profile's requests of the last 24 hours
// did, and a profile whose requests of the last hour all failed raises one notice a day. Counted per request, not per activity row: a
// primary that fails before its fallback answers is a failure of the primary. Only the provider's own outcome counts: a request the
// caller cancelled, or one never sent (a cap, the privacy rule), is not the profile's doing. Kept in memory: since the box started.

// healthWindow is the span of requests a profile's health reads.
const healthWindow = 24 * time.Hour

// callLogMax caps the requests kept per profile: a day of a busy box's automatic work fits.
const callLogMax = 2000

// ProfileHealth is what a profile's requests (connection tests left out) did in the last 24 hours since the box started. nil on a
// profile with no request.
type ProfileHealth struct {
	Calls  int     `json:"calls"`   // requests the profile got
	Failed int     `json:"failed"`  // of them, failed by the provider (an error, a timeout, an answer that could not be read)
	LastOK *string `json:"last_ok"` // when its last request answered; nil when none did
	// LastFailure is its last failed request: when, and the box's own sentence (the profile, the kind of failure, the HTTP status, never
	// the provider's text); nil when none failed.
	LastFailure *HealthFailure `json:"last_failure"`
}

// HealthFailure is one failed request as the health shows it.
type HealthFailure struct {
	At     string `json:"at"`
	Reason string `json:"reason"`
}

type callRec struct {
	at     time.Time
	ok     bool
	reason string
}

// callLog is the requests of each profile, by profile id.
type callLog struct {
	mu sync.Mutex
	by map[string][]callRec
}

// note records one request of profile p that ended with err. A refusal is an answer of the model, a cancelled or never-finished call
// the caller's doing: neither counts.
func (l *callLog) note(p Profile, at time.Time, err error) {
	rec := callRec{at: at, ok: err == nil}
	if err != nil {
		var pe *provider.Error
		if !errors.As(err, &pe) || errors.Is(pe, provider.ErrRefused) {
			return
		}
		rec.reason = p.Name + ": " + pe.Kind.Error()
		if pe.Status != 0 {
			rec.reason += fmt.Sprintf(" (HTTP %d)", pe.Status)
		}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.by == nil {
		l.by = map[string][]callRec{}
	}
	rs := append(l.by[p.ID], rec)
	cut := 0
	for cut < len(rs) && (at.Sub(rs[cut].at) > healthWindow || len(rs)-cut > callLogMax) {
		cut++
	}
	l.by[p.ID] = append([]callRec(nil), rs[cut:]...)
}

// health is the health of every profile with a request since `since`.
func (l *callLog) health(since time.Time) map[string]*ProfileHealth {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := map[string]*ProfileHealth{}
	for id, rs := range l.by {
		var h ProfileHealth
		for _, r := range rs {
			if r.at.Before(since) {
				continue
			}
			h.Calls++
			at := store.FormatTS(r.at)
			if r.ok {
				h.LastOK = &at
				continue
			}
			h.Failed++
			h.LastFailure = &HealthFailure{At: at, Reason: r.reason}
		}
		if h.Calls > 0 {
			out[id] = &h
		}
	}
	return out
}

// observed is a provider whose every request is noted in the call log.
type observed struct {
	inner provider.Provider
	p     Profile
	log   *callLog
	now   func() time.Time
}

func (o observed) Complete(ctx context.Context, r provider.Request) (provider.Response, error) {
	resp, err := o.inner.Complete(ctx, r)
	o.log.note(o.p, o.now(), err)
	return resp, err
}

func (o observed) String() string { return "provider(observed)" }

// ProfilesWithHealth is Profiles with each profile's health of the last 24 hours (GET /ai/profiles).
func (s *Service) ProfilesWithHealth(_ context.Context) []ProfileView {
	views := s.Profiles()
	hs := s.calls.health(s.cfg.Clock().Add(-healthWindow))
	for i := range views {
		views[i].Health = hs[views[i].ID]
	}
	return views
}

// failingNoticeCalls is how many requests of the last hour, all failed, make a profile's notice: fewer is a passing fault.
const failingNoticeCalls = 3

// watchFailing raises one notice a day per profile whose requests of the last hour all failed (at least failingNoticeCalls): the box's
// own work (research, identification, reading) and a person's questions are not getting answered, and nothing else would tell. Run by
// the budget watch, every 5 minutes.
func (s *Service) watchFailing(ctx context.Context) error {
	now := s.cfg.Clock()
	hs := s.calls.health(now.Add(-time.Hour))
	day := now.In(s.loc).Format("2006-01-02")
	names := map[string]string{}
	for _, p := range s.snap.Load().profiles {
		names[p.ID] = p.Name
	}
	for id, h := range hs {
		name, ok := names[id]
		if !ok || h.Calls < failingNoticeCalls || h.Failed < h.Calls {
			continue
		}
		title := fmt.Sprintf("The AI model %q failed every call for the last hour", name)
		text := fmt.Sprintf("%d of %d requests to it failed in the last hour, so the box's AI work (checking possible findings, identifying "+
			"software, reading advisories) is not getting done. The last one: %s. The work waits and is asked again later. Open Settings, AI: "+
			"test the model, or route the jobs to another model or add a fallback.", h.Failed, h.Calls, h.LastFailure.Reason)
		if err := s.cfg.Alert(ctx, "ai-profile-failing-"+day+"-"+id, title, text, false); err != nil {
			return err
		}
	}
	return nil
}
