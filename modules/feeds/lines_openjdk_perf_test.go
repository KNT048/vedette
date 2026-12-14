//go:build perf

package feeds

import (
	"context"
	"database/sql"
	"log/slog"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/knt048/vedette/core/openjdkfacts"
	"github.com/knt048/vedette/core/store"
)

// TestPerfLoadOpenJDKFacts loads an OpenJDK facts file (VEDETTE_OPENJDK_FACTS) into a box database (VEDETTE_PERF_DB, written in place:
// give it a copy made for the measurement) through the source's own read and apply path: the file signed with a throwaway release
// key and checked as a pull checks it (openjdkRead), its statements written as a pull writes them (applyLines, recordOutcome), so a
// rematch of that copy (cmd/vedette TestPerfRematchAll) reads what a box that pulled the file reads. VEDETTE_PERF_NOW (unix seconds)
// is the moment of the pull (the copy's), so the source is fresh for a rematch run at that moment. Measurement only.
func TestPerfLoadOpenJDKFacts(t *testing.T) {
	path, factsPath := os.Getenv("VEDETTE_PERF_DB"), os.Getenv("VEDETTE_OPENJDK_FACTS")
	if path == "" || factsPath == "" {
		t.Skip("set VEDETTE_PERF_DB to a copy of a box database and VEDETTE_OPENJDK_FACTS to a facts file")
	}
	now := time.Now()
	if sec, err := strconv.ParseInt(os.Getenv("VEDETTE_PERF_NOW"), 10, 64); err == nil {
		now = time.Unix(sec, 0)
	}
	ctx := context.Background()
	db, err := store.Open(ctx, path, slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn})))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if err := NewStore(db).SeedBuiltins(ctx, now); err != nil { // a box that updates seeds the new built-in source, on
		t.Fatal(err)
	}
	data, err := os.ReadFile(factsPath) //nolint:gosec // G304: the facts file the measurement names
	if err != nil {
		t.Fatal(err)
	}
	key, verify := ojSigner(t)
	stmt, err := openjdkfacts.Statement(openjdkfacts.VersionOf(data), data)
	if err != nil {
		t.Fatal(err)
	}
	stmts, st, version, err := openjdkRead(data, key.Sign(stmt), verify, "", openjdkFeedID)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeDB(ctx, db, func(tx *sql.Tx) error {
		if _, err := applyLines(ctx, tx, now, openjdkFeedID, stmts); err != nil {
			return err
		}
		o := outcome{Started: now, Finished: now, OK: true, CatalogVersion: version}
		o.fill(st, len(stmts))
		return recordOutcome(ctx, tx, openjdkFeedID, o)
	}); err != nil {
		t.Fatal(err)
	}
	var covers, rows int
	if err := db.Reader().QueryRowContext(ctx, `SELECT count(*), (SELECT count(*) FROM feeds_line_status WHERE source_id = ?) FROM feeds_line_cve WHERE source_id = ?`,
		openjdkFeedID, openjdkFeedID).Scan(&covers, &rows); err != nil {
		t.Fatal(err)
	}
	t.Logf("version %s: %d statements read (%d rejected), %d catalogue CVEs stored with %d line rows", version, len(stmts), st.Rejected, covers, rows)
}
