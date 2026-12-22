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

func TestGroupDigits(t *testing.T) {
	for n, want := range map[int]string{0: "0", 999: "999", 1000: "1,000", 1234567: "1,234,567"} {
		if got := groupDigits(n); got != want {
			t.Errorf("groupDigits(%d) = %s, want %s", n, got, want)
		}
	}
}
