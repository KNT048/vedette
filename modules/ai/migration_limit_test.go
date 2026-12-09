package ai_test

import (
	"database/sql"
	"testing"

	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/core/store/storetest"
	"github.com/knt048/vedette/modules/ai"
	"github.com/knt048/vedette/modules/core"
)

// A box upgraded with profiles that carry the limit the old form filled in (6,000,000) runs on the box's budget alone: the limit
// becomes "none". A limit an administrator chose is kept. So the box that had a 20M budget and a 6M profile at 13M used runs at once.
func TestUpgradeTurnsTheFilledInProfileLimitIntoNone(t *testing.T) {
	ctx := t.Context()
	db := storetest.New(t)
	// migrates on purpose: the migration runs onto rows the test put there first
	if err := store.Migrate(ctx, db, "core", core.Migrations); err != nil {
		t.Fatal(err)
	}
	if err := store.MigrateTo(ctx, db, "ai", ai.Migrations, 2); err != nil {
		t.Fatal(err)
	}
	ts := "2026-11-28T00:00:00.000Z"
	for _, p := range []struct {
		id    string
		limit int
	}{{"p-default", 6_000_000}, {"p-chosen", 1_000_000}, {"p-other", 6_000_001}} {
		if err := db.Write(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `INSERT INTO ai_profile (id, name, name_key, kind, api_style, base_url, model, location, monthly_budget, created_at, updated_at)
			VALUES (?, ?, ?, 'openai-compatible', 'openai', 'http://192.168.10.5:11434/v1', 'qwen3:8b', 'internal', ?, ?, ?)`, p.id, p.id, p.id, p.limit, ts, ts)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	// migrates on purpose: the migration runs onto rows the test put there first
	if err := store.Migrate(ctx, db, "ai", ai.Migrations); err != nil {
		t.Fatal(err)
	}
	want := map[string]sql.NullInt64{"p-default": {}, "p-chosen": {Int64: 1_000_000, Valid: true}, "p-other": {Int64: 6_000_001, Valid: true}}
	for id, w := range want {
		var got sql.NullInt64
		if err := db.Reader().QueryRowContext(ctx, `SELECT own_limit FROM ai_profile WHERE id = ?`, id).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != w {
			t.Errorf("%s: own limit %+v after the upgrade, want %+v", id, got, w)
		}
	}
}
