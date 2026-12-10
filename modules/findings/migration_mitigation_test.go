package findings

import (
	"database/sql"
	"testing"
	"time"

	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/core/store/storetest"
	"github.com/knt048/vedette/modules/core"
	"github.com/knt048/vedette/modules/findings/findingstest"
	"github.com/knt048/vedette/modules/inventory"
)

// Migration 0015 adds a mitigation's review day and marks, columns only. A mitigation stored before it gets a review day 90 days after
// its mark, and at least a week after the update (an update reminds of no older mitigation at once); every other row has none. The
// rows then read and validate as this build writes them.
func TestMigrationMitigationReviewBackfill(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	db := storetest.New(t)
	for _, m := range []storetest.Migration{{Module: "core", FS: core.Migrations}, {Module: "inventory", FS: inventory.Migrations}} {
		// migrates on purpose: the test is about this migration on pre-filled data
		if err := store.Migrate(ctx, db, m.Module, m.FS); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.MigrateTo(ctx, db, "findings", Migrations, 14); err != nil {
		t.Fatal(err)
	}
	findingstest.ParentRows(t, db)
	now := time.Now().UTC()
	old := now.AddDate(0, -6, 0).Format(tsLayout)     // marked half a year ago: 90 days are long over
	recent := now.AddDate(0, 0, -10).Format(tsLayout) // marked ten days ago: due in 80 days
	rows := [][]any{
		{"f-old", "CVE-2026-91001", "handled", "mitigated", "person", "anna@example.com", old, "SSH turned off"},
		{"f-recent", "CVE-2026-91002", "handled", "mitigated", "person", "anna@example.com", recent, "VPN only"},
		{"f-patched", "CVE-2026-91003", "handled", "patched", "person", "anna@example.com", recent, nil},
		{"f-open", "CVE-2026-91004", "open", nil, nil, nil, nil, nil},
	}
	for _, r := range rows {
		if err := db.Write(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `INSERT INTO fnd_finding (id, asset_id, cve, software_id, detected, basis, verified, range_origin,
				fix_kind, fix_key, state, resolution, via, resolved_by, resolved_at, note, urgency, urgency_at, first_seen, last_seen, updated_at)
				VALUES (?1, 'a-1', ?2, 's-ssh', 1, 'banner_version', 'no', 'nvd', 'unknown', 'openbsd|openssh|unknown|', ?3, ?4, ?5, ?6, ?7, ?8, 2,
				?9, ?9, ?9, ?9)`, append(r, old)...)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	// migrates on purpose: the test is about this migration on pre-filled data
	if err := store.Migrate(ctx, db, "findings", Migrations); err != nil {
		t.Fatal(err)
	}
	day := func(d time.Time) string { return d.Format(time.DateOnly) }
	week := day(dayOf(now).AddDate(0, 0, 7))
	recentDue := day(dayOf(now.AddDate(0, 0, -10)).AddDate(0, 0, 90))
	want := map[string]string{"f-old": week, "f-recent": recentDue, "f-patched": "", "f-open": ""}
	fs, err := selectFindings(ctx, db.Reader(), `1 = 1 ORDER BY id`)
	if err != nil || len(fs) != len(want) {
		t.Fatalf("read after the migration: %d findings, %v", len(fs), err)
	}
	for _, f := range fs {
		got := ""
		if !f.ReviewAt.IsZero() {
			got = day(f.ReviewAt)
		}
		if got != want[f.ID] || f.ReviewTold || !f.MitigationSeenAt.IsZero() || f.MitigationSeen != "" {
			t.Errorf("%s: review %q told %v seen %v %q, want review %q and no marks", f.ID, got, f.ReviewTold, f.MitigationSeenAt, f.MitigationSeen, want[f.ID])
		}
		if err := f.Validate(); err != nil {
			t.Errorf("%s: %v", f.ID, err)
		}
	}
}

// After a rollback the older build writes rows that know nothing of the review day: a mitigation without one, a reopened or closed
// finding that kept the marks of the mitigation it was. Such a row reads as this build writes it (the match of its device goes on), and
// the next Reconcile writes it so (the selfcheck holds again).
func TestMitigation_RowsAnOlderBuildWroteHeal(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	id := e.seed()
	if _, _, err := e.svc.Handle(ctx, []string{id}, ResolutionMitigated, "SSH turned off", time.Time{}, "anna@example.com"); err != nil {
		t.Fatal(err)
	}
	exec := func(q string, args ...any) {
		t.Helper()
		if err := e.db.Write(ctx, func(tx *sql.Tx) error { _, err := tx.ExecContext(ctx, q, args...); return err }); err != nil {
			t.Fatal(err)
		}
	}
	// the older build marked it mitigated again: no review day
	exec(`UPDATE fnd_finding SET review_at = NULL, review_told = 0 WHERE id = ?`, id)
	f := e.load(id)
	if err := f.Validate(); err != nil || f.ReviewAt.IsZero() {
		t.Fatalf("a mitigation without a review day reads %v, %v", f.ReviewAt, err)
	}
	if _, err := e.svc.OnMatchChanged(ctx, "a-1"); err != nil {
		t.Fatalf("the device's match on such a row: %v", err)
	}
	if _, _, err := e.svc.expireAcceptances(ctx); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM fnd_finding WHERE resolution = 'mitigated' AND review_at IS NULL`); n != 0 {
		t.Errorf("%d mitigations still without a review day after Reconcile", n)
	}
	// the older build marked it mitigated again over a told review and a sighting: neither can come before the new mark
	exec(`UPDATE fnd_finding SET resolved_at = '2026-12-01T10:00:00.000Z', review_at = '2026-11-30', review_told = 1,
		mitigation_seen_at = '2026-11-30T10:00:00.000Z', mitigation_seen = 'a network scan still saw it' WHERE id = ?`, id)
	f = e.load(id)
	if err := f.Validate(); err != nil || f.ReviewTold || !f.ReviewAt.Equal(time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)) ||
		!f.MitigationSeenAt.IsZero() || f.MitigationSeen != "" || f.MitigationPorts != nil {
		t.Fatalf("a mitigation marked again by an older build reads %+v, %v", f, err)
	}
	if _, _, err := e.svc.expireAcceptances(ctx); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM fnd_finding WHERE review_at = '2027-03-01' AND review_told = 0 AND mitigation_seen_at IS NULL AND mitigation_seen IS NULL
		AND mitigation_ports IS NULL AND mitigation_ports_at IS NULL`); n != 1 {
		t.Errorf("Reconcile left a review day, a sighting or the ports of another mark (%d healed rows)", n)
	}
	// the older build reopened it and left the marks
	exec(`UPDATE fnd_finding SET state = 'open', resolution = NULL, via = NULL, resolved_by = NULL, resolved_at = NULL, note = NULL,
		review_at = '2027-01-01', review_told = 1, mitigation_seen = 'a network scan still saw it',
		mitigation_ports = '22', mitigation_ports_at = '2026-12-01T10:00:00.000Z' WHERE id = ?`, id)
	f = e.load(id)
	if err := f.Validate(); err != nil || !f.ReviewAt.IsZero() || f.ReviewTold || f.MitigationSeen != "" || f.MitigationPorts != nil {
		t.Fatalf("a reopened row with old marks reads %+v, %v", f, err)
	}
	if _, err := e.svc.OnMatchChanged(ctx, "a-1"); err != nil {
		t.Fatalf("the device's match on such a row: %v", err)
	}
	if _, _, err := e.svc.expireAcceptances(ctx); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM fnd_finding WHERE resolution IS NOT 'mitigated' AND (review_at IS NOT NULL OR review_told <> 0 OR mitigation_seen IS NOT NULL
		OR mitigation_ports IS NOT NULL OR mitigation_ports_at IS NOT NULL)`); n != 0 {
		t.Errorf("%d rows keep a mitigation's marks after Reconcile", n)
	}
}
