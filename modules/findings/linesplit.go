package findings

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/lifecycle"
)

// LineSplit is findings' part of a software line that became two (core/lifecycle LineSplit), inside inventory's write: a second build of
// the line's product and train (another installation: the distribution's own package and a vendor repository's) has its own line now,
// l.Into, and l.Versions are the releases that left l.From with it. Every finding on l.From whose matched version is one of them goes
// to l.Into with the build it was found on, keeping its id, handling, notes and events (the device does not change, so no FindingMoved);
// one already on l.Into for the same CVE folds with it as in a merge. A finding of a release l.From still reads stays: the next match
// pass opens the other build's own finding when that build is exposed too. Nothing is resolved by a split. Questions stay on l.From:
// they keep no release, and the match pass asks again on each line. One audit row findings.moved_with_line.
func (s *Service) LineSplit(ctx context.Context, tx *sql.Tx, l lifecycle.LineSplit) error {
	if l.Device == "" || l.From == "" || l.Into == "" || l.From == l.Into || len(l.Versions) == 0 {
		return nil
	}
	versions, err := json.Marshal(l.Versions)
	if err != nil {
		return err
	}
	fs, err := queryFindings(ctx, tx, `asset_id = ? AND software_id = ? AND matched_version IN (SELECT value FROM json_each(?))`, l.Device, l.From, string(versions))
	if err != nil {
		return err
	}
	var cves []string
	for _, f := range fs {
		held, err := queryFindings(ctx, tx, `asset_id = ? AND cve = ? AND software_id = ? AND id <> ?`, l.Device, f.CVE, l.Into, f.ID)
		if err != nil {
			return err
		}
		if len(held) > 0 {
			kept, err := s.foldGroup(ctx, tx, []Finding{held[0], f}, false)
			if err != nil {
				return err
			}
			if kept.ID != f.ID {
				cves = append(cves, f.CVE)
				continue
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE fnd_finding SET software_id = ? WHERE id = ?`, l.Into, f.ID); err != nil {
			return fmt.Errorf("findings: moving a finding with its build: %w", err)
		}
		cves = append(cves, f.CVE)
	}
	if len(cves) == 0 {
		return nil
	}
	detail := fmt.Sprintf("%d findings moved with the build they were found on (%s) to its own software line (%s)", len(cves),
		strings.Join(l.Versions, ", "), strings.Join(cves, ", "))
	return s.cfg.Audit.Append(ctx, tx, audit.Entry{User: SystemUser, Action: "findings.moved_with_line", Target: l.Device, Detail: clipBytes(detail, 1000)})
}
