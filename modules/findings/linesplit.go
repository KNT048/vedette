package findings

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/lifecycle"
)

// LineSplit is findings' part of a software line that became two (core/lifecycle LineSplit), inside inventory's write: a second build of
// the line's product and train (another installation: the distribution's own package and a vendor repository's, a package and a copy
// outside any package) has its own line now, l.Into, with the readings l.Moved; l.Left still read l.From. Every finding on l.From found on
// the build that moved goes to l.Into with it, keeping its id, handling, notes and events (the device does not change, so no
// FindingMoved); one already on l.Into for the same CVE folds with it as in a merge. The build a finding was found on is told by its
// matched version when only the moved readings read it, else by what the finding's evidence says it read (movedBuild); a finding that
// cannot be told apart stays, and the next match pass opens the other build's own finding when that build is exposed too. Nothing is
// resolved by a split. Questions stay on l.From: they keep no release, and the match pass asks again on each line. One audit row
// findings.moved_with_line.
func (s *Service) LineSplit(ctx context.Context, tx *sql.Tx, l lifecycle.LineSplit) error {
	if l.Device == "" || l.From == "" || l.Into == "" || l.From == l.Into || len(l.Moved) == 0 {
		return nil
	}
	var releases []string
	for _, b := range l.Moved {
		for _, v := range []string{b.Version, b.Pkg} {
			if v != "" && !slices.Contains(releases, v) {
				releases = append(releases, v)
			}
		}
	}
	slices.Sort(releases)
	list, err := json.Marshal(releases)
	if err != nil {
		return err
	}
	all, err := queryFindings(ctx, tx, `asset_id = ? AND software_id = ? AND matched_version IN (SELECT value FROM json_each(?))`, l.Device, l.From, string(list))
	if err != nil {
		return err
	}
	var fs []Finding
	for _, f := range all {
		if movedBuild(f, l) {
			fs = append(fs, f)
		}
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
		strings.Join(releases, ", "), strings.Join(cves, ", "))
	return s.cfg.Audit.Append(ctx, tx, audit.Entry{User: SystemUser, Action: "findings.moved_with_line", Target: l.Device, Detail: clipBytes(detail, 1000)})
}

// movedBuild says whether finding f was found on a reading of l.Moved: its matched version is read only by moved readings, or, when a
// reading left on l.From reads it too, the reading its evidence names (Evidence.Read: source, release, package release) is one of the
// moved readings and none of those left. A finding without that evidence, or one whose evidence fits both, stays.
func movedBuild(f Finding, l lifecycle.LineSplit) bool {
	reads := func(bs []lifecycle.LineBuild, v string) bool {
		return slices.ContainsFunc(bs, func(b lifecycle.LineBuild) bool { return v != "" && (b.Version == v || b.Pkg == v) })
	}
	if !reads(l.Moved, f.MatchedVersion) {
		return false
	}
	if !reads(l.Left, f.MatchedVersion) {
		return true
	}
	if f.Evidence == nil || f.Evidence.Read == nil {
		return false
	}
	rd := f.Evidence.Read
	fits := func(b lifecycle.LineBuild) bool {
		if rd.Source != "" && b.Source != rd.Source {
			return false
		}
		if rd.Pkg != "" {
			return b.Pkg == rd.Pkg
		}
		// compared without a package release: an unpackaged reading, or a package the distribution did not build compared on its upstream
		// release; the distribution's own package is compared with its package release, so it is not the one read
		return b.Version == rd.Version && (b.Pkg == "" || !b.Distro)
	}
	return slices.ContainsFunc(l.Moved, fits) && !slices.ContainsFunc(l.Left, fits)
}
