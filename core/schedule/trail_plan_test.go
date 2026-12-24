package schedule_test

import (
	"context"
	"database/sql"
	"strings"
	"testing"

	"github.com/knt048/vedette/core/schedule"
	"github.com/knt048/vedette/core/store/storetest"
	"github.com/knt048/vedette/modules/core"
)

type explain struct {
	db   *sql.DB
	plan *strings.Builder
}

func (e explain) QueryContext(ctx context.Context, q string, args ...any) (*sql.Rows, error) {
	rows, err := e.db.QueryContext(ctx, "EXPLAIN QUERY PLAN "+q, args...)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var a, b, c int
		var detail string
		if err := rows.Scan(&a, &b, &c, &detail); err != nil {
			return nil, err
		}
		e.plan.WriteString(detail + "\n")
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	return e.db.QueryContext(ctx, q, args...)
}

func (e explain) QueryRowContext(ctx context.Context, q string, args ...any) *sql.Row {
	return e.db.QueryRowContext(ctx, q, args...)
}

// The trail of a kind is read at every pass of the system log: it stops at the newest rows, it does not sort them all.
func TestTrailReadsTheNewestRunsWithoutSorting(t *testing.T) {
	t.Parallel()
	db := storetest.Migrated(t, storetest.Migration{Module: "core", FS: core.Migrations})
	for _, subject := range []string{"", "t1"} {
		e := explain{db.Reader(), &strings.Builder{}}
		if _, err := schedule.Trail(t.Context(), e, "exposure", "scan", subject); err != nil {
			t.Fatal(err)
		}
		if plan := e.plan.String(); strings.Contains(plan, "TEMP B-TREE") {
			t.Errorf("subject %q: %s", subject, plan)
		}
	}
}
