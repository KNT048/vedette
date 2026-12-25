package main

import (
	"database/sql"
	"fmt"
	"strings"
	"testing"

	"github.com/knt048/vedette/modules/ai"
	"github.com/knt048/vedette/modules/notify"
)

// S-AI-5: every area of the assistant's read_box reads from the wired services, each row has a cell for each column and a page of the app, and a part
// of Vedette that is turned off says so instead of reading as empty.
func TestAskAreasReadTheWiredServices(t *testing.T) {
	s := newStack(t)
	read := aiAskArea(s.d)
	for _, area := range ai.AskAreas() {
		if _, on, err := read(t.Context(), area); err != nil {
			t.Errorf("%s: %v", area, err)
		} else if on != s.d.Reg.Enabled(map[string]string{"incidents": "notify", "scans": "scan", "exploited": "feeds"}[area]) && (area == "incidents" || area == "scans" || area == "exploited") {
			t.Errorf("%s: on = %v", area, on)
		}
	}
	if _, _, err := read(t.Context(), "users"); err == nil {
		t.Error("an unknown area was read")
	}
	enableNotify(t, s.d)
	if _, _, err := newNotify(s.d).OpenIncident(t.Context(), notify.IncidentInput{Kind: notify.IncidentTrap, Source: "203.0.113.9", Target: "Decoy SMB", Title: "203.0.113.9 touched a trap", Severity: notify.High,
		What: "One connection.", Action: "Look at the source.", Link: "/honeypot"}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := newNotify(s.d).OpenIncident(t.Context(), notify.IncidentInput{Kind: notify.IncidentLogAnomaly, Source: "sshd", Target: "auth 203.0.113.9", Title: "9 failed logins from 203.0.113.9 on sshd in 10 minutes", Severity: notify.Medium,
		What: "9 failed login attempts from 203.0.113.9 within 10 minutes (the log of sshd). Accounts tried: Summer2026!, root. Example line: Failed password for bob_admin", Action: "Block the address.", Link: "/logs"}); err != nil {
		t.Fatal(err)
	}
	d, on, err := read(t.Context(), ai.AreaIncidents)
	if err != nil || !on {
		t.Fatalf("incidents: %v %v", on, err)
	}
	if len(d.Rows) != 2 {
		t.Fatalf("rows = %+v", d.Rows)
	}
	all := fmt.Sprint(d.Rows)
	for _, r := range d.Rows { // the same incidents read one by one, as a question about one of them reads it
		one, found, err := aiAskIncident(s.d)(t.Context(), strings.TrimPrefix(r.Href, "/incidents/"))
		if err != nil || !found {
			t.Fatalf("%s: %v %v", r.Href, found, err)
		}
		all += fmt.Sprint(one.Rows)
	}
	if !strings.Contains(all, "One connection.") || !strings.Contains(all, "9 failed logins from 203.0.113.9") {
		t.Errorf("rows = %s", all)
	}
	if strings.Contains(all, "Summer2026") || strings.Contains(all, "bob_admin") { // no line of a log and no account name tried: a password may be typed there; the name has a character no random incident id has
		t.Errorf("an incident carries text of a log: %s", all)
	}
	for _, r := range d.Rows {
		if len(r.Cells) != len(d.Columns) || !strings.HasPrefix(r.Href, "/incidents/") {
			t.Errorf("row = %+v", r)
		}
	}
}

// enableNotify turns the alerts on when the box of the test has them off.
func enableNotify(t *testing.T, d *deps) {
	t.Helper()
	if d.Reg.Enabled("notify") {
		return
	}
	if err := d.DB.Write(t.Context(), func(tx *sql.Tx) error {
		c, err := d.Reg.Enable(t.Context(), tx, "test", "notify", true)
		if err == nil {
			defer d.Reg.Publish(c)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

// openTrap opens a trap incident and returns its id.
func openTrap(t *testing.T, d *deps) string {
	t.Helper()
	inc, _, err := newNotify(d).OpenIncident(t.Context(), notify.IncidentInput{Kind: notify.IncidentTrap, Source: "203.0.113.9", Target: "Decoy SMB", Title: "203.0.113.9 touched a trap", Severity: notify.High,
		What: "One connection.", Action: "Look at the source.", Link: "/honeypot"})
	if err != nil {
		t.Fatal(err)
	}
	return inc
}

// S-AI-5: the list handed to the assistant is cut; a question about an incident, or closing it, reads that one by its id.
func TestAskReadsAnIncidentOlderThanTheListHolds(t *testing.T) {
	s := newStack(t)
	enableNotify(t, s.d)
	oldest := openTrap(t, s.d)
	if err := s.d.DB.Write(t.Context(), func(tx *sql.Tx) error { // 449 newer open ones
		_, err := tx.ExecContext(t.Context(), `WITH RECURSIVE n(k) AS (SELECT 1 UNION ALL SELECT k + 1 FROM n WHERE k < 449)
			INSERT INTO notify_incident (id, kind, title, link, severity, what, action, first_seen, last_seen, dedupe_key)
			SELECT 'i-newer-' || k, kind, 'newer ' || k, link, severity, what, action, first_seen, strftime('%Y-%m-%dT%H:%M:%fZ', last_seen, '+1 hour'), printf('%064d', k)
			FROM notify_incident, n WHERE notify_incident.id = ?`, oldest)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	list, on, err := aiAskArea(s.d)(t.Context(), ai.AreaIncidents)
	if err != nil || !on || len(list.Rows) != askAreaMax || strings.Contains(fmt.Sprint(list.Rows), oldest) {
		t.Fatalf("list: %v %v, %d rows", on, err, len(list.Rows))
	}
	one := aiAskIncident(s.d)
	got, found, err := one(t.Context(), oldest)
	if err != nil || !found || len(got.Rows) != 1 || got.Rows[0].Href != "/incidents/"+oldest || got.Rows[0].Cells[0] != "203.0.113.9 touched a trap" || fmt.Sprint(got.Columns) != fmt.Sprint(list.Columns) {
		t.Fatalf("one: %v %v %+v", found, err, got)
	}
	if _, err := newNotify(s.d).HandleIncident(t.Context(), "test", oldest, notify.StatusResolved, ""); err != nil {
		t.Fatal(err)
	}
	if got, found, err = one(t.Context(), oldest); err != nil || !found || got.Rows[0].Cells[2] != "resolved" {
		t.Errorf("resolved: %v %v %+v", found, err, got.Rows)
	}
	if _, found, err = one(t.Context(), "i-none"); err != nil || found {
		t.Errorf("unknown: %v %v", found, err)
	}
	if err := s.d.DB.Write(t.Context(), func(tx *sql.Tx) error {
		c, err := s.d.Reg.Disable(t.Context(), tx, "test", "notify")
		if err == nil {
			defer s.d.Reg.Publish(c)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, found, err = one(t.Context(), oldest); err != nil || found {
		t.Errorf("notify off: %v %v", found, err)
	}
}

// An incident can name more devices than a row can hold: the row says how many, and a search finds it by any of them.
func TestAskIncidentSaysHowManyDevices(t *testing.T) {
	s := newStack(t)
	enableNotify(t, s.d)
	id := openTrap(t, s.d)
	for _, c := range []struct {
		n    int
		name string // of each device, numbered
		want string // the start of the cell
		end  string
	}{
		{3, "pc-%03d", "pc-001, pc-002, pc-003", "pc-003"},
		{10, "pc-%03d", "pc-001, ", "pc-010"},
		{100, "pc-%03d", "100 devices: pc-001, pc-002, ", "pc-010 and 90 more"},
		{100, "pc-%03d-" + strings.Repeat("x", 80), "100 devices: pc-001-", " more"},
		{4, "pc-%03d-" + strings.Repeat("x", 80), "4 devices: pc-001-", " and 1 more"},
	} {
		if err := s.d.DB.Write(t.Context(), func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(t.Context(), `DELETE FROM notify_incident_device WHERE incident_id = ?`, id); err != nil {
				return err
			}
			for k := 1; k <= c.n; k++ {
				if _, err := tx.ExecContext(t.Context(), `INSERT INTO notify_incident_device (incident_id, asset_id, name) VALUES (?, ?, ?)`, id, fmt.Sprintf("a-%d", k), fmt.Sprintf(c.name, k)); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		got, found, err := aiAskIncident(s.d)(t.Context(), id)
		if err != nil || !found {
			t.Fatalf("%d: %v %v", c.n, found, err)
		}
		cell := got.Rows[0].Cells[3]
		if !strings.HasPrefix(cell, c.want) || !strings.HasSuffix(cell, c.end) || len([]rune(cell)) > 240 {
			t.Errorf("%d devices: %d characters: %s", c.n, len([]rune(cell)), cell)
		}
		if last := fmt.Sprintf(c.name, c.n); !strings.Contains(strings.Join(got.Rows[0].Cells, " ")+" "+got.Rows[0].Find, last[:6]) {
			t.Errorf("%d devices: the last one is not searched: %q", c.n, got.Rows[0].Find)
		}
	}
}

func TestGroupDigits(t *testing.T) {
	for n, want := range map[int]string{0: "0", 999: "999", 1000: "1,000", 1234567: "1,234,567"} {
		if got := groupDigits(n); got != want {
			t.Errorf("groupDigits(%d) = %s, want %s", n, got, want)
		}
	}
}
