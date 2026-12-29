package feeds

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/knt048/vedette/core/feedguard"
)

// HeldNoticePrefix starts the id of the notice of a held release, so the wiring can tell it from the watches' notices.
const HeldNoticePrefix = "feed-held-"

// projectFeeds are the line sources whose file the Vedette project builds and signs every day in its feed repository (the OpenJDK,
// bulletin and advisory facts). A new release of one that would take away the affected rows an abnormal share of the box's open
// findings stand on is not applied by a scheduled pull (core/feedguard): the stored statements stay, the Feeds page shows why and
// the administrators get one notice. An administrator's "Fetch now" applies it: that is the way to take a change the project
// announced.
var projectFeeds = map[string]bool{openjdkFeedID: true, bulletinsFeedID: true, advisoriesFeedID: true, officeFeedID: true}

// guardSettingKey is the core_setting row of the hold's ledger per project feed (feedguard.Ledger by source id): the hash of the
// statements applied, and what the releases applied in the last week took away.
const guardSettingKey = "feeds.release_guard"

// heldRelease judges the release a pull of src read (sha: factsHash of its file; stmts, version) against the release applied, whatever
// its version: it is held
// (the failure returned) when it has the version applied but other statements, or when with what the releases applied in the last
// week took away it would close an abnormal share of the open findings. ledger is what to store with the statements once they are
// written (nil: nothing to store). Not judged: a source that is not a project feed, or no open findings known (Deps.OpenCVEs nil). An
// administrator's pull (actor) is never held, and is recorded like any other.
func (s *Service) heldRelease(ctx context.Context, src sourceRow, actor, version, sha string, stmts []lineStatement) (ledger *feedguard.Ledger, err error) {
	if !projectFeeds[src.ID] || s.OpenCVEs == nil {
		return nil, nil
	}
	all, err := s.guardLedgers(ctx, s.DB.Reader())
	if err != nil {
		return nil, err
	}
	l := all[src.ID]
	if sha == "" {
		return nil, errors.New("feeds: a project feed's release has no file hash") // every project feed's builder sets it
	}
	if l.SHA != "" && l.SHA == sha {
		return nil, nil
	}
	closing, standing, err := s.releaseClosing(ctx, src.ID, stmts)
	if err != nil {
		return nil, fmt.Errorf("feeds: counting what a feed release would close: %w", err) // the pull fails; the next one counts again
	}
	now := s.now()
	v := l.Judge(now, sha, version == orEmpty(src.CatalogVersion), closing, standing)
	if !v.Hold || actor != "" {
		l.Applied(now, sha, closing)
		return &l, nil
	}
	what := fmt.Sprintf("The %s release %s", src.Name, version)
	const accept = "an administrator can apply it with Fetch now on the Feeds page; otherwise the next release is checked again."
	text := feedguard.Notice(what, v.Closing, v.Standing, "CVEs", accept)
	if v.SameVersion {
		text = feedguard.SameVersionNotice(what, "An administrator can apply it with Fetch now on the Feeds page.")
	}
	s.Log.WarnContext(ctx, "feeds: a feed release was held", "feed", src.ID, "version", version, "same_version", v.SameVersion,
		"closing", v.Closing, "standing", v.Standing)
	id := HeldNoticePrefix + src.ID + "-" + version + "-" + sha[:min(12, len(sha))]
	if _, told := s.heldTold.LoadOrStore(id, true); !told && s.Alert != nil { // one notice per release (since the start)
		if err := s.Alert(ctx, id, "A feed release was held", text, false); err != nil {
			s.Log.InfoContext(ctx, "feeds: the notice of a held feed release was not sent", "error", err)
		}
	}
	return nil, fail(ErrBadSample, "%s", text)
}

// factsHash is the hash of a project feed's release as published: its file and its signature. A new Vedette build that reads the same
// file into other statements (its catalogue or a scheme changed) sees the same release, never "the same version with other content".
func factsHash(data, sig []byte) string {
	h := sha256.New()
	d, g := sha256.Sum256(data), sha256.Sum256(sig)
	h.Write(d[:])
	h.Write(g[:])
	return hex.EncodeToString(h.Sum(nil))
}

type guardQuerier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// guardLedgers reads the hold's ledgers (none stored: empty).
func (s *Service) guardLedgers(ctx context.Context, q guardQuerier) (map[string]feedguard.Ledger, error) {
	var raw string
	err := q.QueryRowContext(ctx, `SELECT value FROM core_setting WHERE key = ?`, guardSettingKey).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return map[string]feedguard.Ledger{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("feeds: reading the hold's ledger: %w", err)
	}
	out := map[string]feedguard.Ledger{}
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, fmt.Errorf("feeds: the hold's ledger does not read: %w", err)
	}
	return out, nil
}

// saveGuardLedger stores source id's ledger in the transaction that writes its statements.
func (s *Service) saveGuardLedger(ctx context.Context, tx *sql.Tx, id string, l feedguard.Ledger, now time.Time) error {
	all, err := s.guardLedgers(ctx, tx)
	if err != nil {
		return err
	}
	all[id] = l
	b, err := json.Marshal(all)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO core_setting (key, value, updated_at, updated_by) VALUES (?, ?, ?, 'system')
		ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at, updated_by = excluded.updated_by`,
		guardSettingKey, string(b), now.UTC().Format("2006-01-02T15:04:05.000Z"))
	if err != nil {
		return fmt.Errorf("feeds: storing the hold's ledger: %w", err)
	}
	return nil
}

// releaseClosing names, for source id, the CVEs with an open finding that have a stored affected row the new statements no longer
// state exactly (closing; an upper bound: another source may keep the finding open), of the CVEs with an open finding that have a
// stored affected row (standing).
func (s *Service) releaseClosing(ctx context.Context, id string, stmts []lineStatement) (closing []string, standing int, err error) {
	open, err := s.OpenCVEs(ctx)
	if err != nil {
		return nil, 0, err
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
		return nil, 0, fmt.Errorf("feeds: reading the stored line rows: %w", err)
	}
	defer func() { _ = rows.Close() }()
	stand, gone := map[string]bool{}, map[string]bool{}
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.product, &r.cve, &r.line, &r.introduced, &r.lastAffected, &r.fixed); err != nil {
			return nil, 0, fmt.Errorf("feeds: reading the stored line rows: %w", err)
		}
		if !open[r.cve] {
			continue
		}
		stand[r.cve] = true
		if !next[r] {
			gone[r.cve] = true
		}
	}
	return slices.Sorted(maps.Keys(gone)), len(stand), rows.Err()
}
