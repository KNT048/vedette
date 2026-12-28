package logs

import (
	"database/sql"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/modules/logs/story"
)

func TestPurge_EventsLiveAsLongAsTheirSourceKeepsAndGoWithIt(t *testing.T) {
	t.Parallel()
	e, src := secEnv(t)
	gone := e.addLinux("OLD", "192.168.10.8")
	ctx := t.Context()
	e.feed(src, okLine("anna", "45.9.1.1"), 1)
	e.feed(gone, okLine("anna", "45.9.1.1"), 1)
	purge := func() int {
		t.Helper()
		if _, err := e.svc.Purge(t.Context()); err != nil {
			t.Fatal(err)
		}
		return len(e.events())
	}
	if _, err := e.svc.SetPolicy(ctx, "admin@acme.example", src.ID, Policy{SaveLines: true, KeepHours: 180 * 24}); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.DeleteSource(ctx, "admin@acme.example", gone.ID); err != nil {
		t.Fatal(err)
	}
	if n := purge(); n != 1 {
		t.Fatalf("%d events after the source was deleted", n)
	}
	e.advance(29 * 24 * time.Hour)
	if n := purge(); n != 1 {
		t.Fatal("removed early")
	}
	e.advance(2 * 24 * time.Hour)
	if n := purge(); n != 0 {
		t.Fatal("kept past 30 days")
	}
}

func TestPurge_AnUnreadEventStaysADayAndRefusedOnesGoFirstOverTheLimit(t *testing.T) {
	t.Parallel()
	e, src := secEnv(t)
	ctx := t.Context()
	e.feed(src, evLine("logging_off", "no", "-", "a", "45.9.1.1"), 1)
	e.feed(src, refusedLine("a", "45.9.1.1"), 1)
	e.feed(src, refusedLine("a", "45.9.1.2"), 1)
	purge := func() []story.Row {
		t.Helper()
		if _, err := e.svc.Purge(t.Context()); err != nil {
			t.Fatal(err)
		}
		return e.events()
	}
	e.svc.secRows = 1
	if rows := purge(); len(rows) != 3 {
		t.Fatalf("an unread event was removed: %d", len(rows))
	}
	if err := e.svc.volumeExec(ctx, `UPDATE logs_sec_state SET cursor = seq`); err != nil {
		t.Fatal(err)
	}
	if rows := purge(); len(rows) != 1 || rows[0].Type != "logging_off" {
		t.Fatalf("%+v", rows)
	}
}

func TestPurge_WhatTheRulesKeepIsBounded(t *testing.T) {
	t.Parallel()
	e, src := secEnv(t)
	ctx := t.Context()
	e.feed(src, okLine("anna", "45.9.1.1"), 1)
	old := store.FormatTS(e.svc.now())
	for _, q := range []string{
		`INSERT INTO logs_story (id, kind, key, opened_at, last_at, level, rev, state) VALUES ('low', 'actor', 'a', '` + old + `', '` + old + `', 1, 1, '{}'), ('high', 'actor', 'b', '` + old + `', '` + old + `', 3, 1, '{}')`,
		`UPDATE logs_sec_events SET story = 'low'`,
		`INSERT INTO logs_link (kind, key, value, who, source_id, at) VALUES ('vpn', 'k', '', 'a', 's', '` + old + `')`,
		`INSERT INTO logs_habit (kind, who, value, first_at, last_at, days) VALUES ('place', 'a', 'v', '` + old + `', '` + old + `', 1)`,
	} {
		if err := e.svc.volumeExec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	e.advance(91 * 24 * time.Hour)
	if _, err := e.svc.Purge(ctx); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"logs_story", "logs_link", "logs_habit", "logs_sec_quota"} {
		if n := count(t, e.vol, `SELECT count(*) FROM `+table); n != 0 {
			t.Errorf("%s: %d rows", table, n)
		}
	}
}

// A story whose question is open waits thirty days for the answer.
func TestPurge_AnOpenQuestionIsKeptLonger(t *testing.T) {
	t.Parallel()
	e, _ := secEnv(t)
	ctx := t.Context()
	at := store.FormatTS(e.svc.now())
	if err := e.svc.volumeExec(ctx, `INSERT INTO logs_story (id, kind, key, opened_at, last_at, level, rev, state) VALUES
		('asks', 'actor', 'a', '`+at+`', '`+at+`', 2, 1, '{"question":{"kind":"scan"}}'), ('not', 'actor', 'b', '`+at+`', '`+at+`', 2, 1, '{}')`); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		after time.Duration
		left  int
	}{{4 * 24 * time.Hour, 1}, {27 * 24 * time.Hour, 0}} {
		e.advance(c.after)
		if _, err := e.svc.Purge(ctx); err != nil {
			t.Fatal(err)
		}
		if n := count(t, e.vol, `SELECT count(*) FROM logs_story`); n != c.left {
			t.Fatalf("%d stories, want %d", n, c.left)
		}
	}
}

func TestMigrations_AnOldVolumeGetsTheEvents(t *testing.T) {
	t.Parallel()
	db, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "logs.db"), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := store.MigrateTo(t.Context(), db, "logs", VolumeMigrations, 3); err != nil {
		t.Fatal(err)
	}
	if err := db.Write(t.Context(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(t.Context(), `INSERT INTO logs_events (ts, source_id, line) VALUES ('2026-11-09T10:00:00.000Z', 's', 'old')`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	// migrates on purpose: the test is about the migration
	if err := store.Migrate(t.Context(), db, "logs", VolumeMigrations); err != nil {
		t.Fatal(err)
	}
	if n := count(t, db, `SELECT count(*) FROM logs_events, logs_sec_state WHERE length(epoch) = 8`); n != 1 {
		t.Fatalf("%d", n)
	}
}
