package linesql_test

import (
	"context"
	"database/sql"
	"testing"

	"github.com/knt048/vedette/core/linesql"
)

// A process that already started SQLite cannot set the heap limit, and the check says so.
func TestCheckEngineFailsOnceSQLiteRuns(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if err := db.PingContext(context.Background()); err != nil {
		t.Fatal(err)
	}
	if linesql.CheckEngine() == nil {
		t.Fatal("no error")
	}
}
