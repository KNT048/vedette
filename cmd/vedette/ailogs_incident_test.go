package main

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/modules/logs"
)

// noticedBox is the wired box with one firewall that saves its lines: send ingests a line and returns the reference of it, notice hands a
// finding to the rules and lets the box take it.
func noticedBox(t *testing.T) (s *stack, clock *manualClock, send func(string) string, notice func(run, what, level string, refs ...string) logs.Told) {
	t.Helper()
	clock = newManualClock(time.Date(2026, 11, 23, 9, 0, 0, 0, time.UTC))
	s = newStackWith(t, func(d *deps) { d.Clock = clock.now })
	s.enableNotify()
	s.setModule("logs", true)
	svc := logsService(*s.d)
	fw, err := svc.AddSource(t.Context(), "admin@acme.example", logs.Input{Kind: "fortigate", Name: "FW-HQ", SenderIP: "192.168.30.1", Proto: "udp", Port: 514})
	if err != nil {
		t.Fatal(err)
	}
	catchUp := func() {
		t.Helper()
		s.idle()
		if err := svc.CatchUp(t.Context()); err != nil {
			t.Fatal(err)
		}
		s.idle()
	}
	send = func(text string) string {
		t.Helper()
		at := clock.now()
		if _, err := svc.Ingest(t.Context(), []logs.Line{{SourceID: fw.ID, At: at, Text: text}}); err != nil {
			t.Fatal(err)
		}
		catchUp()
		var id int64
		if err := s.d.LogsDB.Reader().QueryRowContext(t.Context(), `SELECT max(id) FROM logs_events`).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return fmt.Sprintf("%d.%s.%d", id, fw.ID, at.UnixMilli())
	}
	notice = func(run, what, level string, refs ...string) logs.Told {
		t.Helper()
		got, err := svc.Notice(t.Context(), logs.Finding{Run: run, What: what, Level: level, Refs: refs})
		if err != nil {
			t.Fatal(err)
		}
		catchUp()
		return got
	}
	return s, clock, send, notice
}

func fortiSent(src, dst string) string {
	return fmt.Sprintf(`<189>date=2026-11-23 time=09:00:00 devname="FW-HQ" devid="FG80FTK22091472" logid="0000000013" type="traffic" subtype="forward" level="notice" vd="root" srcip=%s dstip=%s sentbyte=987654321 action="accept"`, src, dst)
}

func incidentsOf(t *testing.T, s *stack) []map[string]any {
	t.Helper()
	code, body := s.do("GET", "/notify/incidents", "viewer", "")
	if code != 200 {
		t.Fatalf("incidents: %d %v", code, body)
	}
	var out []map[string]any
	for _, i := range body["incidents"].([]any) {
		if m := i.(map[string]any); m["kind"] == "access" {
			out = append(out, m)
		}
	}
	return out
}

// A finding is news when it is told, however old its line is: also after a person resolved an incident about the same computer.
func TestWiringAFindingOnAnOlderLineAfterAResolveOpensAnIncident(t *testing.T) {
	t.Parallel()
	s, clock, send, notice := noticedBox(t)
	first := send(fortiSent("10.0.0.5", "1.1.1.1"))
	older := send(fortiSent("10.0.0.5", "8.8.8.8"))
	notice("run-1", "data_leaving", "high", first)
	all := incidentsOf(t, s)
	if len(all) != 1 {
		t.Fatalf("incidents %v", all)
	}
	clock.advance(10 * time.Minute)
	if code, body := s.do("PATCH", fmt.Sprintf("/notify/incidents/%v", all[0]["id"]), "operator", `{"status":"resolved"}`); code != 200 {
		t.Fatalf("resolve: %d %v", code, body)
	}
	s.idle()
	clock.advance(time.Hour)
	if got := notice("run-2", "malware", "high", older); got.Outcome != logs.OutcomeTold {
		t.Fatalf("told %+v", got)
	}
	open := 0
	for _, i := range incidentsOf(t, s) {
		if i["status"] == "new" {
			open++
			if !strings.Contains(i["title"].(string), "harmful program") || i["first_seen"].(string) < "2026-11-23T10:" {
				t.Errorf("the new incident: %v, first seen %v", i["title"], i["first_seen"])
			}
		}
	}
	if open != 1 {
		t.Fatalf("%d open incidents: a finding logs call told reached nobody", open)
	}
}

// After "No, this is not expected" the incident says what to do, and keeps saying it once the logs have taken the answer.
func TestWiringAfterANoTheIncidentNeverAsksWhetherItWasThem(t *testing.T) {
	t.Parallel()
	for _, what := range []string{"break_in", "takeover", "data_leaving", "malware", "logging_off"} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			s, _, send, notice := noticedBox(t)
			notice("run-1", what, "high", send(fortiSent("10.0.0.5", "1.1.1.1")))
			all := incidentsOf(t, s)
			if len(all) != 1 {
				t.Fatalf("incidents %v", all)
			}
			code, body := s.do("POST", fmt.Sprintf("/notify/incidents/%v/answer", all[0]["id"]), "operator", fmt.Sprintf(`{"answer":"no","seen_rev":%v}`, all[0]["rev"]))
			if code != 200 {
				t.Fatalf("answer: %d %v", code, body)
			}
			action := func() (string, string) {
				var title, a string
				if err := s.d.DB.Reader().QueryRowContext(t.Context(), `SELECT title, action FROM notify_incident`).Scan(&title, &a); err != nil {
					t.Fatal(err)
				}
				return title, a
			}
			_, said := action()
			s.idle()
			if err := logsService(*s.d).CatchUp(t.Context()); err != nil {
				t.Fatal(err)
			}
			s.idle()
			title, now := action()
			if !strings.HasPrefix(title, "You said this is not expected") {
				t.Fatalf("title %q: the logs' answer did not arrive", title)
			}
			for _, a := range []string{said, now} {
				if a == "" || strings.Contains(a, "whether") || strings.Contains(a, "Ask whoever") || strings.Contains(a, "If not") || strings.Contains(a, "If nobody") || strings.Contains(a, "If you did not") {
					t.Errorf("after a no: %q", a)
				}
			}
			if said != now {
				t.Errorf("the answer said %q, then the logs %q", said, now)
			}
		})
	}
}

// An address of the internet is where an attack came from, never a computer to disconnect.
func TestWiringAnInternetAddressIsNeverTheComputerToDisconnect(t *testing.T) {
	t.Parallel()
	for name, from := range map[string]string{"ipv4": "203.0.113.77", "ipv6": "2001:db8:99::77"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, _, send, notice := noticedBox(t)
			ref := send(`<189>date=2026-11-23 time=09:00:00 devname="FW-HQ" devid="FG80FTK22091472" logid="0101039426" type="event" subtype="vpn" level="alert" vd="root" logdesc="SSL VPN login fail" action="ssl-login-fail" tunneltype="ssl-web" remip=` + from + ` user="x9" group="N/A" reason="sslvpn_login_permission_denied" msg="SSL user failed to logged in"`)
			notice("run-1", "malware", "high", ref)
			all := incidentsOf(t, s)
			if len(all) != 1 {
				t.Fatalf("incidents %v", all)
			}
			check := func(when string) {
				var title, action string
				if err := s.d.DB.Reader().QueryRowContext(t.Context(), `SELECT title, action FROM notify_incident`).Scan(&title, &action); err != nil {
					t.Fatal(err)
				}
				if !strings.Contains(title, "FW-HQ") || !strings.Contains(title, "from the network 2001:db8:99::/64") && !strings.Contains(title, "from "+from) {
					t.Errorf("%s: title %q", when, title)
				}
				if strings.Contains(action, "that computer") || strings.Contains(strings.ToLower(action), "disconnect") || !strings.Contains(action, "FW-HQ") {
					t.Errorf("%s: action %q", when, action)
				}
			}
			check("asked")
			if code, body := s.do("POST", fmt.Sprintf("/notify/incidents/%v/answer", all[0]["id"]), "operator", fmt.Sprintf(`{"answer":"no","seen_rev":%v}`, all[0]["rev"])); code != 200 {
				t.Fatalf("answer: %d %v", code, body)
			}
			check("answered")
			s.idle()
			if err := logsService(*s.d).CatchUp(t.Context()); err != nil {
				t.Fatal(err)
			}
			s.idle()
			check("after the logs took it")
		})
	}
}
