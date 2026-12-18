package ai

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/knt048/vedette/core/store"
)

// Profile health from real calls. A connection test sends a few tokens, so a profile can pass it and still fail every real call (a
// gateway that cuts a long answer, a model that cannot answer in the format a job needs). The Profiles page shows, next to the last
// test, what the profile's real calls of the last 24 hours did, from the activity log; and a profile whose background calls all failed
// for an hour raises one notice a day.

// healthWindow is the span of real calls a profile's health reads.
const healthWindow = 24 * time.Hour

// ProfileHealth is what a profile's real calls (connection tests left out) did in the last 24 hours. nil on a profile with no call.
type ProfileHealth struct {
	Calls  int     `json:"calls"`   // calls that reached the profile
	Failed int     `json:"failed"`  // of them, failed with no usable answer
	LastOK *string `json:"last_ok"` // when its last call answered; nil when none did in the window
	// LastFailure is its last failed call: when, and the box's own sentence for it (the activity log's summary); nil when none failed.
	LastFailure *HealthFailure `json:"last_failure"`
}

// HealthFailure is one failed call as the health shows it.
type HealthFailure struct {
	At     string `json:"at"`
	Reason string `json:"reason"`
}

// failing says whether the profile's last call failed: a failure newer than its last answer.
func (h *ProfileHealth) failing() bool {
	return h != nil && h.LastFailure != nil && (h.LastOK == nil || *h.LastOK < h.LastFailure.At)
}

// profileHealth reads the health of every profile with a real call since `since`, by profile id. Rows of a request that was never sent
// (outcome not_sent or capped) and connection tests are left out. trigger narrows the rows to a trigger prefix ("" = every call).
func (s *Service) profileHealth(ctx context.Context, since time.Time, trigger string) (map[string]*ProfileHealth, error) {
	rows, err := s.cfg.DB.Reader().QueryContext(ctx, `SELECT profile_id, result, ts, summary FROM ai_activity
		WHERE ts >= ? AND profile_id IS NOT NULL AND profile_id <> '' AND job <> 'connection-test' AND outcome IS NULL
		AND substr(trigger, 1, ?) = ? ORDER BY seq`, store.FormatTS(since), len(trigger), trigger)
	if err != nil {
		return nil, fmt.Errorf("ai: read the profiles' calls: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]*ProfileHealth{}
	for rows.Next() {
		var id, result, ts, summary string
		if err := rows.Scan(&id, &result, &ts, &summary); err != nil {
			return nil, fmt.Errorf("ai: read the profiles' calls: %w", err)
		}
		h := out[id]
		if h == nil {
			h = &ProfileHealth{}
			out[id] = h
		}
		h.Calls++
		if result == string(ResultError) {
			h.Failed++
			h.LastFailure = &HealthFailure{At: ts, Reason: failureReason(summary)}
			continue
		}
		at := ts
		h.LastOK = &at
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("ai: read the profiles' calls: %w", err)
	}
	return out, nil
}

// failureReason is the reason of a failed call as the activity log words it, from the profiles' reasons on (without the job's own
// tag and the "No profile answered: " before them).
func failureReason(summary string) string {
	if _, after, ok := strings.Cut(summary, "No profile answered: "); ok {
		summary = after
	}
	return cleanLine(summary, 300)
}

// ProfilesWithHealth is Profiles with each profile's health of the last 24 hours (GET /ai/profiles). A health that cannot be read
// leaves every profile's health nil: the list itself still answers.
func (s *Service) ProfilesWithHealth(ctx context.Context) []ProfileView {
	views := s.Profiles()
	hs, err := s.profileHealth(ctx, s.cfg.Clock().Add(-healthWindow), "")
	if err != nil {
		s.cfg.Log.WarnContext(ctx, "ai: the profiles' health could not be read", "error", err)
		return views
	}
	for i := range views {
		views[i].Health = hs[views[i].ID]
	}
	return views
}

// failingNoticeCalls is how many background calls of the last hour, all failed, make a profile's notice: fewer is a passing fault.
const failingNoticeCalls = 3

// watchFailing raises one notice a day per profile whose background calls of the last hour all failed (at least failingNoticeCalls):
// the box's own work (research, identification, reading) is not getting done, and nothing else would tell a person. Run by the budget
// watch, every 5 minutes.
func (s *Service) watchFailing(ctx context.Context) error {
	now := s.cfg.Clock()
	hs, err := s.profileHealth(ctx, now.Add(-time.Hour), "system:")
	if err != nil {
		return err
	}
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
		title := fmt.Sprintf("The AI model %q failed every background call for the last hour", name)
		text := fmt.Sprintf("%d of %d calls of the box's own AI work (checking possible findings, identifying software, reading advisories) "+
			"failed in the last hour. The last one: %s. The work waits and is asked again later. Open Settings, AI: test the model, or route "+
			"the jobs to another model or add a fallback.", h.Failed, h.Calls, h.LastFailure.Reason)
		if err := s.cfg.Alert(ctx, "ai-profile-failing-"+day+"-"+id, title, text, false); err != nil {
			return err
		}
	}
	return nil
}

