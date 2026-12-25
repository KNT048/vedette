package feeds

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/knt048/vedette/core/health"
)

const (
	failingAfter = 24 * time.Hour // without a good pull
	failingPulls = 3
	refusedPulls = 2
	netRecent    = 2 * time.Hour // the newest network failure is at most this old for the box to count as cut off now
	linkFeeds    = "/settings/feeds"
)

// HealthChecks reports the data sources that fail (feed.failing) or refuse their key (feed.key_refused), a CISA list that is
// out of date (threatdata.stale, the watch of kevwatch.go) and a box whose downloads all fail to connect (internet.down).
// Everything is read from what the pulls stored: no check connects anywhere.
func (s *Service) HealthChecks() []health.Check {
	ended := func(ctx context.Context, _ health.Code, id string) (health.EndReason, error) {
		r, err := s.st.source(ctx, id)
		switch {
		case errors.Is(err, ErrNotFound):
			return health.EndRemoved, nil
		case err != nil:
			return "", err
		case !r.Enabled:
			return health.EndTurnedOff, nil
		}
		return health.EndRecovered, nil
	}
	return []health.Check{
		{Name: "feeds/sources", Area: health.AreaThreatData, Module: "feeds",
			Codes: []health.Code{"feed.failing", "feed.key_refused", "threatdata.stale"}, Run: s.sourceProblems, Ended: ended},
		{Name: "feeds/internet", Area: health.AreaBox, Module: "feeds", Codes: []health.Code{"internet.down"}, Run: s.internetProblems},
	}
}

func (s *Service) sourceProblems(ctx context.Context) ([]health.Problem, bool, error) {
	rows, err := s.st.sources(ctx)
	if err != nil {
		return nil, false, err
	}
	now := s.now()
	watch, _, err := s.sourceWatch(ctx) // the sources its watch found silent, also those whose pulls record no failure
	if err != nil {
		return nil, false, err
	}
	var out []health.Problem
	for _, r := range rows {
		if !r.Enabled {
			continue
		}
		p := health.Problem{ObjectID: r.ID, Object: r.Name, Link: linkFeeds}
		if r.Error != nil {
			p.Detail = clip(*r.Error, 300)
		}
		if r.ID == kevFeedID {
			w, err := s.st.kevWatch(ctx)
			if err != nil {
				return nil, false, err
			}
			if w.Alerted != nil {
				p.Code, p.Detail = "threatdata.stale", "No good pull of the list yet."
				if r.LastSuccess != nil {
					p.Detail = "The list on the box is from " + s.stamp(ctx, *r.LastSuccess) + "."
				}
				out = append(out, p)
			}
			continue // the list has its own rule, never feed.failing
		}
		named, silent := watch.Named[r.ID]
		silent = silent && (r.Failures > 0 || r.LastSuccess == nil || !r.LastSuccess.After(named))
		if r.Status != "error" && !silent {
			continue
		}
		if r.SecretID != nil && r.Failures >= refusedPulls && r.Error != nil && keyRefused(*r.Error) {
			p.Code = "feed.key_refused"
			out = append(out, p)
			continue
		}
		good := r.CreatedAt
		if r.LastSuccess != nil {
			good = *r.LastSuccess
		}
		if silent || r.Failures >= failingPulls && now.Sub(good) >= failingAfter {
			p.Code, p.Level = "feed.failing", health.Low
			if r.Kind == KindVulnerabilities || watchedSource(r.ID) {
				p.Level = health.High
			}
			out = append(out, p)
		}
	}
	return out, true, nil
}

// keyRefused says whether a pull's stored error is the source turning the key down (a rate limit is not).
func keyRefused(msg string) bool {
	return strings.Contains(msg, "HTTP 401") || strings.Contains(msg, "HTTP 403") || strings.Contains(msg, "did not accept the API key")
}

// noConnection says whether a stored pull error is the network, not the source's answer (userError).
func noConnection(msg string) bool {
	return strings.HasPrefix(msg, "Could not reach ") || strings.HasPrefix(msg, "Could not resolve ") || msg == "The source did not answer in time."
}

// siteOf is the last two labels of a host, so two names of one publisher count as one.
func siteOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	labels := strings.Split(u.Hostname(), ".")
	return strings.Join(labels[max(0, len(labels)-2):], ".")
}

// internetProblems says the box is cut off when the latest pulls of sources on two unrelated sites could not connect, at
// least one of them more than once, the newest a short while ago, and nothing has been pulled since the first of them.
func (s *Service) internetProblems(ctx context.Context) ([]health.Problem, bool, error) {
	rows, err := s.st.sources(ctx)
	if err != nil {
		return nil, false, err
	}
	sites := map[string]bool{}
	var first, last time.Time
	again := false
	for _, r := range rows {
		if !r.Enabled || r.Status != "error" || r.Error == nil || r.LastFetch == nil || !noConnection(*r.Error) {
			continue
		}
		sites[siteOf(r.URL)] = true
		again = again || r.Failures > 1
		if first.IsZero() || r.LastFetch.Before(first) {
			first = *r.LastFetch
		}
		if r.LastFetch.After(last) {
			last = *r.LastFetch
		}
	}
	if len(sites) < 2 || !again {
		return nil, true, nil
	}
	for _, r := range rows {
		if r.LastSuccess != nil && r.LastSuccess.After(first) {
			return nil, true, nil
		}
	}
	if s.now().Sub(last) > netRecent { // no pull for a while (the box was off): nothing says the connection is back
		return []health.Problem{{Code: "internet.down", Unknown: true}}, true, nil
	}
	return []health.Problem{{Code: "internet.down", Detail: fmt.Sprintf("Downloads from %d sites could not connect.", len(sites))}}, true, nil
}
