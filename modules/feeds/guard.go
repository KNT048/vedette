package feeds

import (
	"context"
	"fmt"

	"github.com/knt048/vedette/core/feedguard"
)

// projectFeeds are the line sources whose file the Vedette project builds and signs every day in its feed repository (the OpenJDK,
// bulletin and advisory facts). A new release of one that would take away the affected rows an abnormal share of the box's open
// findings stand on is not applied by a scheduled pull (core/feedguard): the stored statements stay, the Feeds page shows why and
// the administrators get one notice. An administrator's "Fetch now" applies it: that is the way to take a change the project
// announced.
var projectFeeds = map[string]bool{openjdkFeedID: true, bulletinsFeedID: true, advisoriesFeedID: true}

// heldRelease is the failure that holds the release a pull of src read (stmts, version), or nil when it applies: not a project feed,
// started by a person (actor), the version already applied, no open findings known (Deps.OpenCVEs nil), or a normal change.
func (s *Service) heldRelease(ctx context.Context, src sourceRow, actor, version string, stmts []lineStatement) error {
	if !projectFeeds[src.ID] || actor != "" || s.OpenCVEs == nil || version == "" || version == orEmpty(src.CatalogVersion) {
		return nil
	}
	closing, standing, err := s.releaseClosing(ctx, src.ID, stmts)
	if err != nil {
		s.Log.WarnContext(ctx, "feeds: counting what a feed release would close failed; it is applied", "feed", src.ID, "error", err)
		return nil
	}
	if !feedguard.Abnormal(closing, standing) {
		return nil
	}
	text := feedguard.Notice(fmt.Sprintf("The %s release %s", src.Name, version), closing, standing, "CVEs",
		"an administrator can apply it with Fetch now on the Feeds page; otherwise the next release is checked again.")
	s.Log.WarnContext(ctx, "feeds: a feed release was held: it would close too many open findings at once", "feed", src.ID, "version", version,
		"closing", closing, "standing", standing)
	id := "feed-held-" + src.ID + "-" + version
	if _, told := s.heldTold.LoadOrStore(id, true); !told && s.Alert != nil { // one notice per release (since the start)
		if err := s.Alert(ctx, id, "A feed release was held", text, false); err != nil {
			s.Log.InfoContext(ctx, "feeds: the notice of a held feed release was not sent", "error", err)
		}
	}
	return fail(ErrBadSample, "%s", text)
}

// releaseClosing counts, for source id, the CVEs with an open finding that have a stored affected row the new statements no longer
// state exactly (closing; an upper bound: another source may keep the finding open), of the CVEs with an open finding that have a
// stored affected row (standing).
func (s *Service) releaseClosing(ctx context.Context, id string, stmts []lineStatement) (closing, standing int, err error) {
	open, err := s.OpenCVEs(ctx)
	if err != nil {
		return 0, 0, err
	}
	type row struct{ product, cve, line, introduced, lastAffected, fixed string }
	next := map[row]bool{}
	for _, st := range stmts {
		for _, r := range st.Rows {
			if r.Status == "affected" {
				next[row{st.Product, st.CVE, r.Line, r.Introduced, r.LastAffected, r.Fixed}] = true
			}
		}
	}
	rows, err := s.DB.Reader().QueryContext(ctx, `SELECT product, cve, line, ifnull(introduced, ''), ifnull(last_affected, ''), ifnull(fixed, '')
		FROM feeds_line_status WHERE source_id = ? AND status = 'affected'`, id)
	if err != nil {
		return 0, 0, fmt.Errorf("feeds: reading the stored line rows: %w", err)
	}
	defer func() { _ = rows.Close() }()
	stand, gone := map[string]bool{}, map[string]bool{}
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.product, &r.cve, &r.line, &r.introduced, &r.lastAffected, &r.fixed); err != nil {
			return 0, 0, fmt.Errorf("feeds: reading the stored line rows: %w", err)
		}
		if !open[r.cve] {
			continue
		}
		stand[r.cve] = true
		if !next[r] {
			gone[r.cve] = true
		}
	}
	return len(gone), len(stand), rows.Err()
}
