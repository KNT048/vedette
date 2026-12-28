package ai

import (
	"context"
	"fmt"
	"time"

	"github.com/knt048/vedette/core/health"
)

// failingCalls is how many requests of the last hour, all failed, make a model a problem: fewer is a passing fault.
const failingCalls = 3

// HealthChecks returns the module's checks for the system log. Each reads memory or one setting; no model is called.
func (s *Service) HealthChecks() []health.Check {
	check := func(name string, area health.Area, code health.Code, run func(context.Context) ([]health.Problem, bool, error)) health.Check {
		return health.Check{Name: "ai/" + name, Area: area, Module: "ai", Codes: []health.Code{code}, Run: run}
	}
	models := check("models", health.AreaAI, "ai.failing", s.checkModels)
	models.Ended = s.modelEnded
	watch := check("watch", health.AreaAI, "ai.watch_off", s.checkWatch)
	watch.Codes = append(watch.Codes, "ai.watch_held")
	watch.Ended = s.watchEnded
	return []health.Check{
		watch,
		models,
		check("pause", health.AreaAI, "ai.paused", s.checkPaused),
		check("budget", health.AreaAI, "ai.budget", s.checkBudget),
		check("activity", health.AreaBox, "audit.broken", s.checkActivityChain),
	}
}

// checkModels reports a model whose requests of the last hour all failed. Only an answered request ends it: with none since (a
// quiet hour, a restart, which empties the call log) what is open stays.
func (s *Service) checkModels(context.Context) ([]health.Problem, bool, error) {
	now := s.cfg.Clock()
	hour, day := s.calls.health(now.Add(-time.Hour)), s.calls.health(now.Add(-healthWindow))
	var out []health.Problem
	for _, p := range s.snap.Load().profiles {
		h, d := hour[p.ID], day[p.ID]
		switch {
		case h != nil && h.Calls >= failingCalls && h.Failed == h.Calls:
			out = append(out, health.Problem{Code: "ai.failing", ObjectID: p.ID, Object: p.Name, Link: "/settings/ai#ai-profiles",
				Detail: fmt.Sprintf("%d of %d requests failed in the last hour. The last one: %s.", h.Failed, h.Calls, h.LastFailure.Reason)})
		case d != nil && d.LastOK != nil && (d.LastFailure == nil || *d.LastOK > d.LastFailure.At):
		case d == nil && now.Sub(s.started) >= healthWindow: // no request for a day: nothing uses it, so nothing can judge it
		default:
			out = append(out, health.Problem{Code: "ai.failing", ObjectID: p.ID, Unknown: true})
		}
	}
	return out, true, nil
}

func (s *Service) checkPaused(ctx context.Context) ([]health.Problem, bool, error) {
	p, err := s.pause(ctx)
	if err != nil {
		return nil, false, err
	}
	if p == nil {
		return nil, true, nil
	}
	return []health.Problem{{Code: "ai.paused", Object: "Background AI jobs", Link: "/settings/ai",
		Detail: "Paused by the hourly limit. Questions a person asks still run."}}, true, nil
}

// checkBudget reports a monthly budget that is nearly or fully used up, the box's or a model's own.
func (s *Service) checkBudget(context.Context) ([]health.Problem, bool, error) {
	var out []health.Problem
	for _, b := range s.budgets() {
		if b.pct() < budgetWarnPct {
			continue
		}
		level := health.Medium
		if b.pct() >= 100 {
			level = health.High
		}
		p := health.Problem{Code: "ai.budget", Level: level, ObjectID: b.ID, Object: "The box's monthly AI budget", Link: "/settings/ai"}
		if b.Scope == "profile" {
			p.Object = "The monthly limit of the model " + clipRunes(b.Name, 60)
		} else {
			p.ObjectID = "box"
		}
		p.Detail = fmt.Sprintf("%s of %s tokens used. It renews on %s.", number(b.Used), number(b.Budget), s.renewDay())
		out = append(out, p)
	}
	return out, true, nil
}

// checkActivityChain reports the break the daily verify of the AI activity log found (INV-18).
func (s *Service) checkActivityChain(context.Context) ([]health.Problem, bool, error) {
	at := s.alerted.Load()
	if at == nil {
		if !s.verified.Load() {
			return []health.Problem{{Code: "audit.broken", ObjectID: "ai-activity", Unknown: true}}, true, nil
		}
		return nil, true, nil
	}
	detail := "The hash chain of the AI activity log is broken at entry " + *at + "."
	if *at == "tail" {
		detail = "Rows at the end of the AI activity log are missing."
	}
	return []health.Problem{{Code: "audit.broken", ObjectID: "ai-activity", Object: "AI activity log", Detail: detail, Link: "/ai/activity"}}, true, nil
}

// modelEnded tells a model that answers again from one that was removed or that nothing asked any more.
func (s *Service) modelEnded(_ context.Context, _ health.Code, id string) (health.EndReason, error) {
	for _, p := range s.snap.Load().profiles {
		if p.ID != id {
			continue
		}
		if h := s.calls.health(s.cfg.Clock().Add(-healthWindow))[id]; h != nil && h.LastOK != nil {
			return health.EndRecovered, nil
		}
		return health.EndQuiet, nil
	}
	return health.EndRemoved, nil
}

// checkWatch reports an AI watch over the logs that is wanted and does not look: the box has a model and logs, nobody switched it
// off, and it cannot run. A test that is still to come says nothing yet.
func (s *Service) checkWatch(ctx context.Context) ([]health.Problem, bool, error) {
	if s.degraded != "" {
		return nil, false, nil
	}
	st, err := s.logStopped(ctx, JobLogDigest)
	if err != nil {
		return nil, false, err
	}
	var out []health.Problem
	if s.cfg.Logs != nil {
		held, err := s.heldBack(ctx)
		if err != nil {
			return nil, false, err
		}
		if held > 0 {
			things := "1 serious thing"
			if held > 1 {
				things = fmt.Sprintf("%d serious things", held)
			}
			out = append(out, health.Problem{Code: "ai.watch_held", Object: "AI watch over the logs", Link: "/logs?view=ai",
				Detail: things + " the AI noticed today opened no incident: enough were opened. Read the notes under Logs, AI watch."})
		}
	}
	if st == nil {
		return out, true, nil
	}
	switch st.Code {
	case stopOff, stopSkillOff, stopLogsOff, stopNoModel, stopNoSource:
		return out, true, nil
	case stopUntested:
		return append(out, health.Problem{Code: "ai.watch_off", Unknown: true}), true, nil
	}
	return append(out, health.Problem{Code: "ai.watch_off", Object: "AI watch over the logs", Detail: st.Text, Link: "/logs?view=ai"}), true, nil
}

// watchEnded tells a watch that looks again from one a person switched off and one that has nothing to watch with or to watch.
func (s *Service) watchEnded(ctx context.Context, code health.Code, _ string) (health.EndReason, error) {
	if code == "ai.watch_held" {
		return health.EndRecovered, nil // a new day
	}
	st, err := s.logStopped(ctx, JobLogDigest)
	if err != nil || st == nil {
		return health.EndRecovered, err
	}
	switch st.Code {
	case stopOff, stopSkillOff, stopLogsOff:
		return health.EndTurnedOff, nil
	case stopNoModel, stopNoSource:
		return health.EndRemoved, nil
	}
	return health.EndRecovered, nil
}
