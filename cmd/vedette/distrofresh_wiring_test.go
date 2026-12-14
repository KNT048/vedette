package main

import (
	"database/sql"
	"testing"
	"time"

	"github.com/knt048/vedette/core/cveset"
	"github.com/knt048/vedette/core/store"
)

// What the distributions' files list is read once for the match sets that follow, and again as soon as a distribution feed changes
// (a pull, a failure, switched off): turning ubuntu-vex off stops Ubuntu's silence from deciding at the rematch the switch starts, not a
// minute later.
func TestWiringDistroFreshFollowsAFeedSwitch(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	ctx := t.Context()
	fs, err := feedsService(*s.d)
	if err != nil {
		t.Fatal(err)
	}
	k, _ := cveset.Key("CVE-2026-40001")
	blob := cveset.Of([]uint64{k}).Encode()
	now := store.FormatTS(time.Now().Add(-time.Hour))
	if err := s.d.DB.Write(ctx, func(tx *sql.Tx) error {
		for _, id := range []string{"ubuntu-osv", "ubuntu-vex"} {
			if _, err := tx.ExecContext(ctx, `UPDATE feeds_source SET enabled = 1, status = 'ok', failures = 0, last_success = ? WHERE id = ?`, now, id); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO feeds_distro_listed (source_id, distro, release, cves, cve_count, content_at) VALUES (?, 'ubuntu', '26.04', ?, 1, ?)`,
				id, blob, now); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	feed := findingsFeeds{st: fs.Store(), cache: &vulnCache{}}
	got, err := feed.distroFresh(ctx)
	if u, ok := got["ubuntu"]; err != nil || !ok || !u.Listed["26.04"].Has("CVE-2026-40001") {
		t.Fatalf("fresh Ubuntu data: %+v %v", got, err)
	}
	if err := s.d.DB.Write(ctx, func(tx *sql.Tx) error { // as the feed's switch writes it (PUT /feeds/sources/{id})
		_, err := tx.ExecContext(ctx, `UPDATE feeds_source SET rev = rev + 1, enabled = 0 WHERE id = 'ubuntu-vex'`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if got, err := feed.distroFresh(ctx); err != nil || len(got) != 0 {
		t.Fatalf("ubuntu-vex switched off: still read as fresh %+v %v", got, err)
	}
}
