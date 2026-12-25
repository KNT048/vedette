package main

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/secrets"
	"github.com/knt048/vedette/core/store/storetest"
	"github.com/knt048/vedette/modules/core"
	"github.com/knt048/vedette/modules/honeypot"
)

// The session reader hands notify the hits of one source, without test hits, as the honeypot stores them.
func TestNotifySessionHitsKeepOneSourceWithoutTests(t *testing.T) {
	db := storetest.Migrated(t, storetest.Migration{Module: "core", FS: core.Migrations}, storetest.Migration{Module: "honeypot", FS: honeypot.Migrations})
	if err := db.Write(t.Context(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(context.Background(), `INSERT INTO hp_hits (id, ts, kind, service, label, src_ip, is_test, excerpt, trap_ip, trap_hostname) VALUES
			('hit-1', '2026-11-25T09:28:52.734Z', 'token', NULL, 'URL token Router admin', '192.0.2.7', 0, '', '', ''),
			('hit-2', '2026-11-25T09:28:52.765Z', 'service', 'ssh', 'SSH', '192.0.2.8', 0, '', '', ''),
			('hit-3', '2026-11-25T09:28:53.000Z', 'service', 'smb', 'SMB', '192.0.2.7', 1, '', '', ''),
			('hit-4', '2026-11-25T09:28:55.811Z', 'service', 'smb', 'SMB', '192.0.2.7', 0, '', '', '')`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	sec, err := secrets.New([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	// only the database is read: the other ports are never called
	hp, err := honeypot.New(honeypot.Config{DB: db, Audit: audit.New(time.Now), Secrets: sec, Inventory: struct{ honeypot.Inventory }{}, Host: struct{ honeypot.Host }{}})
	if err != nil {
		t.Fatal(err)
	}
	from := time.Date(2026, 11, 25, 9, 0, 0, 0, time.UTC)
	got, err := notifyHits{&deps{Honeypot: hp}}.SourceHits(t.Context(), "192.0.2.7", from, from.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	w := got.Hits
	if got.Total != 2 || len(w) != 2 || w[0].ID != "hit-1" || w[0].Label != "URL token Router admin" || w[0].Service != "" ||
		w[1].ID != "hit-4" || w[1].Service != "smb" || w[1].At.Second() != 55 || !got.First.Equal(w[0].At) {
		t.Fatalf("%+v", got)
	}
}
