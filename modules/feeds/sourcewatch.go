package feeds

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
)

// A source that decides findings and stops updating is never silent. The admins get one notice (high) naming every such source that a
// device needs and that is in trouble, with its stored error, and one "up to date again" once each of them has pulled. A source is in
// trouble when its pulls failed sourceFailures times in a row and its last good pull is sourceFailedAge old, or when that pull is
// sourceSilentAge old whatever the failures (a pull killed half-way or paused records none) and the box has run sourceSettle. While a
// notice is open, a source that joins is named in a new notice only sourceRepeat after the last one. The CISA list is not among them:
// it has its own alert (kevwatch.go). The state is one setting, recorded before the notice is queued, as kevwatch.go records its own.

const (
	// sourceFailures and sourceFailedAge: a source whose pulls keep failing.
	sourceFailures  = 6
	sourceFailedAge = 48 * time.Hour
	// sourceSilentAge is how long without a good pull is trouble with no failure counted: a distribution's data is not trusted past it.
	sourceSilentAge = DistroFreshAge
	// sourceSettle is how long the box has run before age alone counts: a box that was off pulls before it judges.
	sourceSettle = 6 * time.Hour
	// sourceRepeat is the least time between two notices.
	sourceRepeat = 24 * time.Hour

	sourceWatchKey = "feeds.source_watch"
)

// watchedSource says the built-in source decides whether a device is affected, so its silence is told: the exploited and catalogue
// CVE sources, Windows' releases, every distribution feed and every line source. TestSourceWatch_EveryVulnerabilitySourceIsDecided
// names why each other one is not.
func watchedSource(id string) bool {
	switch id {
	case nvdFeedID, recentFeedID, cveOrgFeedID, winRelFeedID, vulnCheckFeedID:
		return true
	}
	if distroFeeds[id] {
		return true
	}
	cat, err := lineCat()
	if err != nil {
		return false
	}
	_, line := cat.sources[id]
	return line
}

// sourceWatch is the watch as stored (core_setting). Its times are never ahead of the clock that reads them.
type sourceWatch struct {
	Off     map[string]bool      `json:"off,omitempty"`    // watched sources that were off or not needed at the last look
	From    map[string]time.Time `json:"from,omitempty"`   // since when a source never pulled, or needed again, is waited for
	Named   map[string]time.Time `json:"named,omitempty"`  // the sources of the open notice, and when each was last named
	Alerted time.Time            `json:"alerted,omitzero"` // the open notice; zero: none
}

// watchSources is the watch, run after the pulls of the light lane. It does nothing without Deps.Alert.
func (s *Service) watchSources(ctx context.Context) error {
	if s.Alert == nil {
		return nil
	}
	rows, err := s.st.sources(ctx)
	if err != nil {
		return err
	}
	w, stored, err := s.sourceWatch(ctx)
	if err != nil {
		return err
	}
	now := s.now()
	for _, m := range []map[string]time.Time{w.From, w.Named} {
		for id, t := range m {
			if t.After(now) {
				m[id] = now
			}
		}
	}
	if w.Alerted.After(now) {
		w.Alerted = now
	}
	needs := s.distroNeedSet(ctx, false)
	running := now.Sub(s.started)
	var trouble []sourceRow
	named := map[string]sourceRow{}
	for _, r := range rows {
		if !r.Builtin || !watchedSource(r.ID) {
			continue
		}
		needed := r.Enabled && (!isBYOK(r.ID) || r.SecretID != nil) && s.distroNote(r.ID) == "" && (!distroFeeds[r.ID] || needs(r.ID))
		if !needed {
			w.Off[r.ID] = true
			delete(w.From, r.ID)
			delete(w.Named, r.ID)
			continue
		}
		if w.Off[r.ID] { // needed again: its age counts from now, not from a pull made before it was turned off
			delete(w.Off, r.ID)
			w.From[r.ID] = now
		}
		var good time.Time
		if r.LastSuccess != nil && !r.LastSuccess.After(now) {
			good = *r.LastSuccess
		}
		since, ok := w.From[r.ID]
		if !ok && good.IsZero() {
			since, w.From[r.ID] = now, now
		}
		if good.After(since) {
			since = good
		}
		if _, ok := w.Named[r.ID]; ok {
			named[r.ID] = r
		}
		age := now.Sub(since)
		if r.Failures >= sourceFailures && age >= sourceFailedAge || age >= sourceSilentAge && running >= sourceSettle {
			trouble = append(trouble, r)
		}
	}
	for id := range w.Named { // a source this build no longer has
		if _, ok := named[id]; !ok {
			delete(w.Named, id)
		}
	}
	joined := slices.ContainsFunc(trouble, func(r sourceRow) bool { _, ok := w.Named[r.ID]; return !ok })
	switch {
	case joined && (w.Alerted.IsZero() || now.Sub(w.Alerted) >= sourceRepeat):
		before := w.clone()
		for _, r := range trouble {
			w.Named[r.ID] = now
		}
		w.Alerted = now
		return s.tellSources(ctx, stored, before, w, "feeds-sources-stale-"+now.Format("20060102T150405Z"),
			"Vedette cannot update some of its vulnerability data", s.sourcesStaleText(ctx, trouble))
	case !w.Alerted.IsZero() && len(trouble) == 0:
		var names []string
		for _, r := range rows { // in the order the Feeds page lists them
			if at, ok := w.Named[r.ID]; ok {
				if r.Failures > 0 || r.LastSuccess == nil || !r.LastSuccess.After(at) {
					return s.saveSourceWatch(ctx, stored, w)
				}
				names = append(names, r.Name)
			}
		}
		before := w.clone()
		id := "feeds-sources-fresh-" + w.Alerted.Format("20060102T150405Z")
		w.Named, w.Alerted = map[string]time.Time{}, time.Time{}
		if len(names) == 0 { // every source of the notice was turned off or is no longer needed: nothing to say
			return s.saveSourceWatch(ctx, stored, w)
		}
		return s.tellSources(ctx, stored, before, w, id, "The vulnerability data is up to date again",
			strings.Join(names, ", ")+" updated again by "+s.stamp(ctx, now)+". Your devices are matched against the new data.")
	}
	return s.saveSourceWatch(ctx, stored, w)
}

// tellSources records w, then queues the notice; a notice that could not be queued leaves the state at before, so the next run tries
// again.
func (s *Service) tellSources(ctx context.Context, stored string, before, w sourceWatch, id, title, text string) error {
	if err := s.saveSourceWatch(ctx, stored, w); err != nil {
		return err
	}
	err := s.Alert(ctx, id, title, text, false)
	if err == nil {
		return nil
	}
	return errors.Join(quietOff(err), s.saveSourceWatch(ctx, "", before))
}

// sourcesStaleText says what the silence means, then each source, since when, and the error its last pull stored.
func (s *Service) sourcesStaleText(ctx context.Context, rows []sourceRow) string {
	parts := make([]string, len(rows))
	for i, r := range rows {
		last := "never loaded"
		if r.LastSuccess != nil {
			last = "last updated " + s.stamp(ctx, *r.LastSuccess)
		}
		why := "no error recorded"
		if r.Status == "error" && r.Error != nil {
			if e := oneLine(*r.Error, 120); e != nil {
				why = "last error: " + strings.TrimSuffix(*e, ".")
			}
		}
		parts[i] = fmt.Sprintf("%s (%s; %s)", r.Name, last, why)
	}
	return "Until these sources update, Vedette can miss new vulnerabilities on the devices they cover, or keep reporting fixed ones. " +
		"You get one more message when they are up to date again. See Settings, Feeds. Sources: " + strings.Join(parts, "; ") + "."
}

// sourceWatch reads the watch and the text it was stored as; a value that does not read starts a new watch.
func (s *Service) sourceWatch(ctx context.Context) (sourceWatch, string, error) {
	var raw string
	err := s.DB.Reader().QueryRowContext(ctx, `SELECT value FROM core_setting WHERE key = ?`, sourceWatchKey).Scan(&raw)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return sourceWatch{}, "", fmt.Errorf("feeds: read the watch of the sources: %w", err)
	}
	var w sourceWatch
	if raw != "" && json.Unmarshal([]byte(raw), &w) != nil {
		w = sourceWatch{}
	}
	return w.clone(), raw, nil
}

// clone is a copy of w with its own maps, none nil.
func (w sourceWatch) clone() sourceWatch {
	c := sourceWatch{Off: map[string]bool{}, From: map[string]time.Time{}, Named: map[string]time.Time{}, Alerted: w.Alerted}
	maps.Copy(c.Off, w.Off)
	maps.Copy(c.From, w.From)
	maps.Copy(c.Named, w.Named)
	return c
}

// saveSourceWatch stores w unless it is stored so already.
func (s *Service) saveSourceWatch(ctx context.Context, stored string, w sourceWatch) error {
	b, err := json.Marshal(w)
	if err != nil {
		return fmt.Errorf("feeds: store the watch of the sources: %w", err)
	}
	if string(b) == stored {
		return nil
	}
	return writeDB(ctx, s.DB, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO core_setting (key, value, updated_at, updated_by) VALUES (?, ?, ?, 'system')
ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at, updated_by = excluded.updated_by`,
			sourceWatchKey, string(b), s.now().Format("2006-01-02T15:04:05.000Z")); err != nil {
			return fmt.Errorf("feeds: store the watch of the sources: %w", err)
		}
		return nil
	})
}
