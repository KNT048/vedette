package main

import (
	"database/sql"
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
	if !s.d.Reg.Enabled("notify") {
		if err := s.d.DB.Write(t.Context(), func(tx *sql.Tx) error {
			c, err := s.d.Reg.Enable(t.Context(), tx, "test", "notify", true)
			if err == nil {
				defer s.d.Reg.Publish(c)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := newNotify(s.d).OpenIncident(t.Context(), notify.IncidentInput{Kind: notify.IncidentTrap, Source: "203.0.113.9", Target: "Decoy SMB", Title: "203.0.113.9 touched a trap", Severity: notify.High,
		What: "One connection. Example line: Dec 22 app[12]: user alice opened /finance/salaries.xlsx", Action: "Look at the source.", Link: "/honeypot"}); err != nil {
		t.Fatal(err)
	}
	d, on, err := read(t.Context(), ai.AreaIncidents)
	if err != nil || !on {
		t.Fatalf("incidents: %v %v", on, err)
	}
	if len(d.Rows) != 1 || d.Rows[0].Cells[0] != "203.0.113.9 touched a trap" {
		t.Fatalf("rows = %+v", d.Rows)
	}
	if s := strings.Join(d.Rows[0].Cells, "|"); strings.Contains(s, "salaries") || !strings.Contains(s, "One connection.") { // never a log line
		t.Errorf("the incident carries a line of the log: %s", s)
	}
	for _, r := range d.Rows {
		if len(r.Cells) != len(d.Columns) || !strings.HasPrefix(r.Href, "/incidents/") {
			t.Errorf("row = %+v", r)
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
