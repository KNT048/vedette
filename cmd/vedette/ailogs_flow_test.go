package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/knt048/vedette/modules/logs"
)

// The AI reads the logs, from a line to the incident and back (the wired box, a scripted model): a VPN sign-in the rules only note
// is new, a look calls it "now", the second look agrees, the rules of the logs make it an incident that asks "Is this expected?", its
// check stands on the incident, and after a yes the same raised again opens nothing.
func TestWiringWhatTheAINoticesBecomesAnIncidentAndAYesKeepsItQuiet(t *testing.T) {
	t.Parallel()
	clock := newManualClock(time.Date(2026, 11, 23, 9, 0, 0, 0, time.UTC))
	var mu sync.Mutex
	var asked []string // which answer each request wanted
	model := answering(func(a modelAsk) []modelTurn {
		mu.Lock()
		defer mu.Unlock()
		number := ""
		for _, l := range strings.Split(a.Text, "\n") {
			if n, rest, ok := strings.Cut(l, " "); ok && number == "" && strings.HasPrefix(n, "L") && strings.Contains(rest, "anna") {
				number = n
			}
		}
		switch {
		case a.wants("answer_watch"):
			asked = append(asked, "watch")
			return []modelTurn{{Tool: "answer_watch", Args: json.RawMessage(`{"call":"now","what":"takeover","sentence":"anna signed in from a new place.","lines":["` + number + `"],"innocent":"","not_checked":[]}`)}}
		case a.wants("answer_check"):
			asked = append(asked, "check")
			return []modelTurn{{Tool: "answer_check", Args: json.RawMessage(`{"verdict":"likely","text":"The account was used from a new place.","points":[{"text":"A sign-in from outside.","lines":["` + number + `"]}],"more":[],"not_checked":[]}`)}}
		}
		return []modelTurn{{Text: "{}"}}
	})
	s := newStackWith(t, func(d *deps) {
		d.Clock = clock.now
		model(d)
	})
	s.enableNotify()
	s.setModule("logs", true)
	s.setModule("ai", true)
	svc := logsService(*s.d)
	fw, err := svc.AddSource(t.Context(), "admin@acme.example", logs.Input{Kind: "fortigate", Name: "FW-HQ", SenderIP: "192.168.30.1", Proto: "udp", Port: 514})
	if err != nil {
		t.Fatal(err)
	}
	line := func(logid, subtype, rest string) string {
		return `<189>date=2026-11-24 time=09:00:00 devname="FW-HQ" devid="FG80FTK22091472" logid="` + logid + `" type="event" subtype="` + subtype + `" level="notice" vd="root" ` + rest
	}
	signin := func(user, ip string) string {
		return line("0101039947", "vpn", fmt.Sprintf(`logdesc="SSL VPN tunnel up" action="tunnel-up" tunneltype="ssl-tunnel" tunnelid=5 remip=%s tunnelip=10.212.134.200 user=%q group="vpn" msg="SSL tunnel established"`, ip, user))
	}
	send := func(text string) {
		t.Helper()
		if _, err := svc.Ingest(t.Context(), []logs.Line{{SourceID: fw.ID, At: clock.now(), Text: text}}); err != nil {
			t.Fatal(err)
		}
		if err := svc.CatchUp(t.Context()); err != nil {
			t.Fatal(err)
		}
		s.idle()
	}

	giveAI(t, s)
	// work is what the box does by itself: the queue of the AI, then the rules that take its finding.
	work := func() {
		t.Helper()
		s.idle()
		if err := s.d.AI.RunDueLogs(t.Context()); err != nil {
			t.Fatal(err)
		}
		if err := svc.CatchUp(t.Context()); err != nil {
			t.Fatal(err)
		}
		s.idle()
	}
	get := func(path string) map[string]any {
		t.Helper()
		code, body := s.do("GET", path, "viewer", "")
		if code != 200 {
			t.Fatalf("GET %s: %d %v", path, code, body)
		}
		return body
	}

	// A day of an ordinary office: the box learns the source.
	for range 6 {
		send(signin("ben", "203.0.113.20"))
		clock.advance(5 * time.Hour)
	}
	send(signin("anna", "198.51.100.7"))
	if n := s.count(`SELECT count(*) FROM notify_incident`); n != 0 {
		t.Fatalf("the rules alone opened %d incidents", n)
	}
	if !passTheTest(t, s, clock.now()) {
		t.Fatal("the box asked for no test of its model")
	}
	clock.advance(16 * time.Minute)
	lookNow(t, s)
	work()

	if n := s.count(`SELECT count(*) FROM notify_incident WHERE kind = 'access' AND severity = 'high' AND status = 'new' AND account = 'anna' AND question IS NOT NULL AND title LIKE '%(noticed by the AI)'`); n != 1 {
		t.Fatalf("no incident of what the AI noticed; asked %v; watch %v", asked, get("/ai/logs/watch"))
	}
	var story string
	if err := s.d.DB.Reader().QueryRowContext(t.Context(), `SELECT story FROM notify_incident`).Scan(&story); err != nil {
		t.Fatal(err)
	}
	clock.advance(6 * time.Minute)
	work()
	check := get("/ai/logs/checks/" + story)
	result, _ := check["result"].(map[string]any)
	if check["state"] != "done" || result == nil || result["verdict"] != "likely" || len(check["noticed"].([]any)) == 0 {
		t.Fatalf("the check of the incident: %v; asked %v", check, asked)
	}

	incident := get("/notify/incidents")["incidents"].([]any)[0].(map[string]any)
	answer := fmt.Sprintf(`{"answer":"yes","seen_rev":%v}`, incident["rev"])
	if code, body := s.do("POST", fmt.Sprintf("/notify/incidents/%v/answer", incident["id"]), "operator", answer); code != 200 {
		t.Fatalf("answer: %d %v", code, body)
	}
	work()
	if n := s.count(`SELECT count(*) FROM notify_incident WHERE status = 'resolved'`); n != 1 {
		t.Fatal("a yes did not close the incident")
	}

	// The next look raises the same again, on a line of the same person from the same place.
	clock.advance(2 * time.Hour)
	send(signin("anna", "198.51.100.7"))
	before := len(asked)
	if code, body := s.do("POST", "/ai/logs/watch", "operator", ""); code != 200 {
		t.Fatalf("look now: %d %v", code, body)
	}
	work()
	notes := get("/ai/logs/watch")["notes"].([]any)
	if len(asked) == before || notes[0].(map[string]any)["outcome"] != "expected" {
		t.Fatalf("asked %v; the note of the second look: %v", asked[before:], notes[0])
	}
	if n := s.count(`SELECT count(*) FROM notify_incident`); n != 1 {
		t.Fatalf("%d incidents: what a person said is expected was told again", n)
	}
}
