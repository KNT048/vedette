package authoidc

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/knt048/vedette/core/health"
)

// failingSignIns is how many sign-ins in a row fail at the provider before it is told.
const failingSignIns = 3

// unusedAfter is how long with no sign-in ends a report that only a sign-in could answer.
const unusedAfter = 24 * time.Hour

// noteProvider records what the provider did at a sign-in: why it failed, or "" when it worked.
func (s *Service) noteProvider(why string) {
	s.healthMu.Lock()
	defer s.healthMu.Unlock()
	s.tried, s.triedAt = true, s.now()
	if why == "" {
		s.failed = 0
		return
	}
	s.failed++
	s.failure = why
}

// HealthChecks returns the module's check for the system log: single sign-on that fails at the provider. Nothing is asked of
// the provider for it.
func (s *Service) HealthChecks() []health.Check {
	return []health.Check{{Name: "auth-oidc/provider", Area: health.AreaAccounts, Module: "auth-oidc", Codes: []health.Code{"sso.failing"},
		Run: s.checkProvider, Ended: s.providerEnded}}
}

func (s *Service) checkProvider(ctx context.Context) ([]health.Problem, bool, error) {
	c, err := s.load(ctx)
	if errors.Is(err, errNotConfigured) {
		return nil, true, nil
	}
	if err != nil {
		return nil, false, err
	}
	s.healthMu.Lock()
	tried, failed, why, idle := s.tried, s.failed, s.failure, s.now().Sub(s.triedAt) >= unusedAfter
	s.healthMu.Unlock()
	switch {
	case failed >= failingSignIns:
		return []health.Problem{{Code: "sso.failing", Object: c.Issuer, Detail: fmt.Sprintf("%d sign-ins in a row failed. %s", failed, why), Link: "/settings/users"}}, true, nil
	case (!tried || failed > 0) && idle: // nobody uses it: it can no longer be judged
		return nil, true, nil
	case !tried || failed > 0: // nobody signed in since the start, or not enough to say
		return []health.Problem{{Code: "sso.failing", Unknown: true}}, true, nil
	}
	return nil, true, nil
}

func (s *Service) providerEnded(ctx context.Context, _ health.Code, _ string) (health.EndReason, error) {
	on, err := s.Configured(ctx)
	if err != nil {
		return "", err
	}
	if !on {
		return health.EndTurnedOff, nil
	}
	s.healthMu.Lock()
	defer s.healthMu.Unlock()
	if s.tried && s.failed == 0 {
		return health.EndRecovered, nil
	}
	return health.EndQuiet, nil
}
