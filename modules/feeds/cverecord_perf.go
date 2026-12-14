//go:build perf

package feeds

import (
	"context"
	"errors"
	"fmt"
)

// RereadStoredRecords reads the stored CVE record copies again with this build's reader, as the pull does after a reader change
// (recordsReparse, no download), for a measurement on a copy of a box database (cmd/vedette TestPerfRematchAll). It reads only the
// copies another reader made; with none it changes nothing. before is the number of copies each reader revision had when it began and
// reader is this build's revision. A copy that has no stored record for some CVEs, or no cursor, is an error: the box would download
// the whole list there, which the harness never does, and a silent skip would show a reader change as no change. The CVE records
// feed turned off is not: the box does not read again then either (skipped is true).
func (s *Service) RereadStoredRecords(ctx context.Context) (reader string, before map[string]int, reread int, skipped bool, err error) {
	before = map[string]int{}
	rows, err := s.DB.Reader().QueryContext(ctx, `SELECT reader, count(*) FROM feeds_cve_copy WHERE body IS NOT NULL GROUP BY reader`)
	if err != nil {
		return recordReader, nil, 0, false, fmt.Errorf("feeds: CVE record copies: %w", err)
	}
	for rows.Next() {
		var r string
		var n int
		if err := rows.Scan(&r, &n); err != nil {
			_ = rows.Close()
			return recordReader, nil, 0, false, fmt.Errorf("feeds: CVE record copies: %w", err)
		}
		before[r] = n
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return recordReader, nil, 0, false, err
	}
	left, err := s.st.recordCopiesLeft(ctx)
	if err != nil || left == 0 {
		return recordReader, before, 0, false, err
	}
	src, err := s.st.source(ctx, cveOrgFeedID)
	if err != nil {
		return recordReader, before, 0, false, err
	}
	if !src.Enabled {
		return recordReader, before, 0, true, nil
	}
	missing, err := s.st.recordCopiesMissing(ctx)
	if err != nil {
		return recordReader, before, 0, false, err
	}
	if missing > 0 {
		return recordReader, before, 0, false, fmt.Errorf("feeds: %d stored records of this database copy have no stored copy of their record: a box would download the whole list there, which this measurement does not; take a fresh copy (realdata-diff.sh --refresh)", missing)
	}
	cur, err := s.st.nvdCursor(ctx, selectorRecord)
	if err != nil {
		return recordReader, before, 0, false, err
	}
	if cur == nil {
		return recordReader, before, 0, false, errors.New("feeds: this database copy has no CVE records cursor: a box would download the whole list, which this measurement does not; take a fresh copy (realdata-diff.sh --refresh)")
	}
	run := &recordRun{src: src, kevFirst: true, tl: newTally()}
	err = s.recordsReparse(ctx, run, *cur, s.now())
	return recordReader, before, run.reparsed, false, err
}
