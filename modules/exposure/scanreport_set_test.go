package exposure

import (
	"database/sql"
	"testing"
)

// The set a run used is the one exp_scan.auto kept; a run from before the sets (auto NULL) takes it from its trigger.
func TestScanSetOf(t *testing.T) {
	t.Parallel()
	null, one, zero := sql.NullInt64{}, sql.NullInt64{Int64: 1, Valid: true}, sql.NullInt64{Valid: true}
	for _, c := range []struct {
		name    string
		auto    sql.NullInt64
		trigger string
		want    ScanSet
	}{
		{"automatic by its column, started by hand (Run once now)", one, "manual", SetAutomatic},
		{"automatic by its column", one, "schedule", SetAutomatic},
		{"manual by its column", zero, "manual", SetManual},
		{"no column, a schedule's run", null, "schedule", SetAutomatic},
		{"no column, a person's run", null, "manual", SetManual},
	} {
		if got := scanSetOf(c.auto, c.trigger); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}
