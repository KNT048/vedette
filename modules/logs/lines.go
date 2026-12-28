package logs

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/knt048/vedette/core/apierr"
	"github.com/knt048/vedette/core/store"
)

// maxRefs is how many lines one request of GET /logs/lines may name.
const maxRefs = 50

// lineRef names a stored line for the page of a step: its id, source and receive time (unix ms). The three must match, so a
// reference cannot be counted up to read other lines, and one that outlived its line finds nothing. "" for a line that was not saved.
func lineRef(id int64, source string, at time.Time) string {
	if id <= 0 || at.IsZero() {
		return ""
	}
	return strconv.FormatInt(id, 10) + "." + source + "." + strconv.FormatInt(at.UnixMilli(), 10)
}

// sourceNames are the names of every source that may have lines, deleted ones included, and what each keeps.
func (s *Service) sourceNames(ctx context.Context) (map[string]string, map[string]namedPolicy, error) {
	rows, err := s.loadSources(ctx)
	if err != nil {
		return nil, nil, err
	}
	pol, err := s.policies(ctx)
	if err != nil {
		return nil, nil, err
	}
	names := make(map[string]string, len(rows))
	for _, r := range rows {
		names[r.ID] = r.Name
	}
	otherNames(pol, names)
	return names, pol, nil
}

// parseRef reads a reference to a line (lineRef).
func parseRef(ref string) (id int64, source string, at time.Time, ok bool) {
	f := strings.Split(ref, ".")
	if len(f) != 3 || f[1] == "" {
		return 0, "", time.Time{}, false
	}
	id, err1 := strconv.ParseInt(f[0], 10, 64)
	ms, err2 := strconv.ParseInt(f[2], 10, 64)
	if err1 != nil || err2 != nil || id <= 0 || ms <= 0 {
		return 0, "", time.Time{}, false
	}
	return id, f[1], time.UnixMilli(ms).UTC(), true
}

// Lines returns the stored lines that the references name (GET /logs/lines), in the order asked; one that is no longer kept is left out.
func (s *Service) Lines(ctx context.Context, refs string) ([]Event, error) {
	bad := apierr.New(400, "bad_ref", "That is not a reference to a log line.")
	parts := strings.Split(refs, ",")
	if len(parts) > maxRefs {
		return nil, bad
	}
	names, pol, err := s.sourceNames(ctx)
	if err != nil {
		return nil, err
	}
	out := []Event{}
	for _, ref := range parts {
		id, source, at, ok := parseRef(ref)
		if !ok {
			return nil, bad
		}
		if p, ok := pol[source]; ok && at.Before(s.now().Add(-p.keep())) { // past its time, the purge has not come yet
			continue
		}
		got, err := s.readMatches(ctx, s.cfg.Volume.Reader(), "id = ? AND source_id = ? AND ts = ?", []any{id, source, store.FormatTS(at)}, 1, names)
		if err != nil {
			return nil, fmt.Errorf("logs: reading lines: %w", err)
		}
		out = append(out, got...)
	}
	return out, nil
}
