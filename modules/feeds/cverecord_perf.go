//go:build perf

package feeds

import (
	"context"
	"fmt"
)

// RereadStoredRecords reads the stored CVE record copies again with this build's reader, as the pull does after a reader change
// (recordsReparse, no download), for a measurement on a copy of a box database (cmd/vedette TestPerfRematchAll). It reads only the
// copies another reader made; with none it changes nothing. A box whose rows have no copy would download the whole list: that is not
// done here, and the count of such records is returned for the caller to report. before is the number of copies each reader
// revision had when it began.
func (s *Service) RereadStoredRecords(ctx context.Context) (before map[string]int, reread, missing int, err error) {
	before = map[string]int{}
	rows, err := s.DB.Reader().QueryContext(ctx, `SELECT reader, count(*) FROM feeds_cve_copy WHERE body IS NOT NULL GROUP BY reader`)
	if err != nil {
		return nil, 0, 0, fmt.Errorf("feeds: CVE record copies: %w", err)
	}
	for rows.Next() {
		var r string
		var n int
		if err := rows.Scan(&r, &n); err != nil {
			_ = rows.Close()
			return nil, 0, 0, fmt.Errorf("feeds: CVE record copies: %w", err)
		}
		before[r] = n
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, 0, 0, err
	}
	_ = rows.Close()
	left, err := s.st.recordCopiesLeft(ctx)
	if err != nil || left == 0 {
		return before, 0, 0, err
	}
	if missing, err = s.st.recordCopiesMissing(ctx); err != nil || missing > 0 {
		return before, 0, missing, err
	}
	src, err := s.st.source(ctx, cveOrgFeedID)
	if err != nil || !src.Enabled {
		return before, 0, 0, err
	}
	cur, err := s.st.nvdCursor(ctx, selectorRecord)
	if err != nil || cur == nil {
		return before, 0, 0, err
	}
	run := &recordRun{src: src, kevFirst: true, tl: newTally()}
	if err := s.recordsReparse(ctx, run, *cur, s.now()); err != nil {
		return before, run.reparsed, 0, err
	}
	return before, run.reparsed, 0, nil
}
