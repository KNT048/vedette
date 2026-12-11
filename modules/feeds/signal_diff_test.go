package feeds

import (
	"database/sql"
	"slices"
	"testing"
	"time"
)

// A pull of an index writes only the rows that changed: the same index again names no CVE to the match journal, and a changed index
// names exactly the CVEs added, dropped, re-addressed or newly qualifying.
func TestApplyPublicSignals_WritesOnlyTheRowsThatChanged(t *testing.T) {
	t.Parallel()
	s, db := newStore(t)
	ctx := t.Context()
	index := func(url0102 string, qualifies0004 bool, cves ...string) []publicSignal {
		var out []publicSignal
		for _, c := range cves {
			g := publicSignal{CVE: c, Date: epoch0, URL: "https://example.test/" + c, Detail: `{"repos":2}`, Qualifies: true, Rule: epoch0}
			if c == "CVE-2026-0002" {
				g.URL = url0102
			}
			if c == "CVE-2026-0004" {
				g.Qualifies = qualifies0004
			}
			out = append(out, g)
		}
		return out
	}
	apply := func(at time.Time, sigs []publicSignal) []string {
		t.Helper()
		before, err := s.MatchChanges(ctx, 0)
		if err != nil {
			t.Fatal(err)
		}
		write(t, db, func(tx *sql.Tx) error { return applyPublicSignals(ctx, tx, at, pocGitHubFeedID, sigs) })
		ch, err := s.MatchChanges(ctx, before.Seq)
		if err != nil {
			t.Fatal(err)
		}
		if ch.All {
			t.Fatalf("a signal write named every CVE")
		}
		return ch.CVEs
	}
	base := index("https://example.test/a", false, "CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003", "CVE-2026-0004")
	if got := apply(epoch0, base); len(got) != 4 {
		t.Fatalf("first pull named %v", got)
	}
	if got := apply(epoch0.Add(24*time.Hour), base); len(got) != 0 {
		t.Fatalf("the same index again named %v, want none", got)
	}
	var stamped int
	if err := db.Reader().QueryRowContext(ctx, `SELECT count(*) FROM feeds_signal WHERE last_seen <> ?`, "2026-11-09T08:00:00.000Z").Scan(&stamped); err != nil || stamped != 0 {
		t.Fatalf("rows written by the second pull: %d %v", stamped, err)
	}
	changed := index("https://example.test/b", true, "CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0004", "CVE-2026-0005")
	want := []string{"CVE-2026-0002", "CVE-2026-0003", "CVE-2026-0004", "CVE-2026-0005"} // url changed, dropped, qualifies, added
	if got := apply(epoch0.Add(48*time.Hour), changed); !slices.Equal(got, want) {
		t.Fatalf("changed index named %v, want %v", got, want)
	}
	if n := count(t, db, `SELECT count(*) FROM feeds_signal WHERE source = ? AND cve = 'CVE-2026-0003'`, pocGitHubFeedID); n != 0 {
		t.Errorf("a dropped CVE's row stayed")
	}
	if n := count(t, db, `SELECT count(*) FROM feeds_signal WHERE source = ?`, pocGitHubFeedID); n != 4 {
		t.Errorf("%d rows, want 4", n)
	}
}

// A shown last_seen of an index row is the last good pull of its feed, as when every pull wrote it, and another kind's stays its own.
func TestSignals_LastSeenOfAnIndexRowIsTheFeedsLastGoodPull(t *testing.T) {
	t.Parallel()
	s, db := newStore(t)
	ctx := t.Context()
	pull := epoch0.Add(72 * time.Hour)
	write(t, db, func(tx *sql.Tx) error {
		return applyPublicSignals(ctx, tx, epoch0, exploitDBFeedID, []publicSignal{{CVE: "CVE-2026-0001", Date: epoch0}})
	})
	write(t, db, func(tx *sql.Tx) error {
		if err := applyPublicSignals(ctx, tx, pull, exploitDBFeedID, []publicSignal{{CVE: "CVE-2026-0001", Date: epoch0}}); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `UPDATE feeds_source SET last_success = ? WHERE id = ?`, pull.Format("2006-01-02T15:04:05.000Z"), exploitDBFeedID)
		return err
	})
	got, err := s.Signals(ctx, []string{"CVE-2026-0001"})
	if err != nil {
		t.Fatal(err)
	}
	if g := got["CVE-2026-0001"]; len(g) != 1 || !g[0].LastSeen.Equal(pull) {
		t.Fatalf("last_seen %v, want the pull %v", g, pull)
	}
}

// The nuclei index is written the same way: the same templates again name no CVE, and the first sighting of a template stays.
func TestApplyTemplates_WritesOnlyTheRowsThatChanged(t *testing.T) {
	t.Parallel()
	s, db := newStore(t)
	ctx := t.Context()
	apply := func(at time.Time, tmpls []Template) []string {
		t.Helper()
		before, err := s.MatchChanges(ctx, 0)
		if err != nil {
			t.Fatal(err)
		}
		write(t, db, func(tx *sql.Tx) error { _, err := applyTemplates(ctx, tx, at, tmpls); return err })
		ch, err := s.MatchChanges(ctx, before.Seq)
		if err != nil || ch.All {
			t.Fatalf("%+v %v", ch, err)
		}
		return ch.CVEs
	}
	list := []Template{{CVE: "CVE-2026-0001", URL: "https://example.test/1"}, {CVE: "CVE-2026-0002", URL: "https://example.test/2"}}
	if got := apply(epoch0, list); len(got) != 2 {
		t.Fatalf("first pull named %v", got)
	}
	if got := apply(epoch0.Add(24*time.Hour), list); len(got) != 0 {
		t.Fatalf("the same templates again named %v", got)
	}
	list = []Template{{CVE: "CVE-2026-0001", URL: "https://example.test/one"}, {CVE: "CVE-2026-0003", URL: "https://example.test/3"}}
	if got, want := apply(epoch0.Add(48*time.Hour), list), []string{"CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003"}; !slices.Equal(got, want) {
		t.Fatalf("changed templates named %v, want %v", got, want)
	}
	var first string
	if err := db.Reader().QueryRowContext(ctx, `SELECT first_seen FROM feeds_signal WHERE cve = 'CVE-2026-0001' AND source = 'nuclei-templates'`).Scan(&first); err != nil || first != "2026-11-09T08:00:00.000Z" {
		t.Fatalf("first_seen %q %v", first, err)
	}
}
