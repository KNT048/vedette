package core_test

import (
	"database/sql"
	"strings"
	"testing"
)

// episode writes one row of the system log; ended "" is open.
func (w *world) episode(id, code, level, object, opened, ended string) {
	w.t.Helper()
	if err := w.env.DB.Write(w.t.Context(), func(tx *sql.Tx) error {
		var end, reason any
		if ended != "" {
			end, reason = ended, "recovered"
		}
		_, err := tx.ExecContext(w.t.Context(), `INSERT INTO core_health_episode (id, code, object_id, object, check_name, level, first_seen, opened_at, ended_at, end_reason, updated_at)
			VALUES (?, ?, ?, ?, 'test/x', ?, ?, ?, ?, ?, ?)`, id, code, object, object, level, opened, opened, end, reason, opened)
		return err
	}); err != nil {
		w.t.Fatal(err)
	}
}

func TestSystemLogListsOpenFirstAndFilters(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	admin := w.setupAdmin()
	viewer, _ := w.signIn("viewer@acme.example", "viewer")
	const day = "2026-11-0"
	w.episode("e1", "backup.failed", "high", "Nightly", day+"1T01:00:00.000Z", day+"2T01:00:00.000Z")
	w.episode("e2", "sensor.offline", "critical", "Sensor HQ", day+"3T01:00:00.000Z", "")
	w.episode("e3", "disk.low", "high", "", day+"4T01:00:00.000Z", "")
	w.episode("e4", "signin.failures", "high", "192.0.2.9", day+"5T01:00:00.000Z", "")
	w.episode("e5", "signin.new_address", "low", "it@acme.example", day+"5T01:00:00.000Z", "")

	ids := func(c *client, query string) string {
		t.Helper()
		r := c.get("/core/health/problems" + query)
		wantOK(t, r, 200)
		var out []string
		for _, x := range r.JSON["items"].([]any) {
			out = append(out, x.(map[string]any)["id"].(string))
		}
		return strings.Join(out, " ")
	}
	for query, want := range map[string]string{
		"":                             "e2 e4 e3 e5 e1", // open first, most serious at the top, then what ended
		"?state=open":                  "e2 e4 e3 e5",
		"?state=ended":                 "e1",
		"?level=high":                  "e4 e3 e1",
		"?area=sensors":                "e2",
		"?q=hq":                        "e2",
		"?from=2026-11-03&state=ended": "",
		"?to=2026-11-02":               "e1",
		"?limit=1&offset=1":            "e4",
	} {
		if got := ids(admin, query); got != want {
			t.Errorf("%q = %q, want %q", query, got, want)
		}
	}
	// Accounts name people and addresses: an administrator only.
	if got := ids(viewer, ""); got != "e2 e3 e1" {
		t.Errorf("viewer = %q", got)
	}
	if got := ids(viewer, "?area=accounts"); got != "" {
		t.Errorf("viewer, accounts = %q", got)
	}
	r := admin.get("/core/health/problems")
	open := r.JSON["open"].(map[string]any)
	// The note about a new address is in the log but nobody has to act on it.
	if open["critical"] != 1.0 || open["high"] != 2.0 || open["low"] != 0.0 || r.JSON["total"] != 5.0 || r.JSON["checked_at"] != nil {
		t.Errorf("open = %v, total = %v, checked_at = %v", open, r.JSON["total"], r.JSON["checked_at"])
	}

	for _, path := range []string{"/core/health/problems/export", "/core/health/lines"} {
		if r := viewer.get(path); r.Code != 403 {
			t.Errorf("viewer %s = %d, want 403", path, r.Code)
		}
	}
	x := admin.get("/core/health/problems/export?state=open&area=sensors")
	wantOK(t, x, 200)
	if body := x.Raw; !strings.Contains(body, "A sensor is not working,Sensor HQ") || strings.Contains(body, "Nightly") {
		t.Errorf("csv = %q", body)
	}
	if n := w.env.Count(t, "SELECT count(*) FROM core_audit WHERE action = 'health.export'"); n != 1 {
		t.Errorf("audit rows of the export = %d", n)
	}
}

func TestTechnicalLinesAreFoldedAndFiltered(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	admin := w.setupAdmin()
	at := "2026-11-09T08:00:00.000Z"
	if err := w.env.DB.Write(t.Context(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(t.Context(), `INSERT INTO core_health_line (id, module, level, message, error, count, first_at, last_at)
			VALUES ('a', 'feeds', 'WARN', 'pull failed', 'timeout', 4, ?, ?), ('b', 'scan', 'ERROR', 'worker gone', '', 1, ?, ?)`, at, at, at, at)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for query, want := range map[string]float64{"": 2, "?level=ERROR": 1, "?module=feeds": 1, "?q=timeout": 1, "?q=nothing": 0} {
		r := admin.get("/core/health/lines" + query)
		wantOK(t, r, 200)
		if r.JSON["total"] != want {
			t.Errorf("%q: total = %v, want %v", query, r.JSON["total"], want)
		}
	}
}
