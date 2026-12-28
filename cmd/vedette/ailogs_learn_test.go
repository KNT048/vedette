package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/modules/logs"
)

// A device of a maker nobody wrote rules for, from its lines to the incident and back (the wired box, a scripted model): once it has sent
// lines for a day the box asks its model by itself, shows what it learned, reads by it when an administrator says so, and passwords
// guessed until one fits become an incident: high, never critical by the box's word alone. "stop" gives back what was before.
func TestWiringTheBoxLearnsADeviceNobodyWroteRulesFor(t *testing.T) {
	t.Parallel()
	clock := newManualClock(time.Date(2026, 11, 23, 9, 0, 0, 0, time.UTC))
	packs := 0
	model := answering(func(a modelAsk) []modelTurn {
		if !a.wants("label_lines") {
			return []modelTurn{{Text: "{}"}}
		}
		packs++
		var labels []map[string]any
		had := map[string]bool{}
		for _, l := range strings.Split(a.Text, "\n") {
			number, line, ok := strings.Cut(l, "\t")
			var n int
			if _, err := fmt.Sscan(number, &n); !ok || err != nil || !strings.Contains(line, "authd: session") {
				continue
			}
			field := func(key string) string {
				_, rest, _ := strings.Cut(line, key+"=")
				v, _, _ := strings.Cut(rest, " ")
				return v
			}
			if had[field("rc")] {
				continue
			}
			had[field("rc")] = true
			outcome := "refused"
			if field("rc") == "0" {
				outcome = "accepted"
			}
			labels = append(labels, map[string]any{"line": n, "type": "signin", "outcome": outcome, "account": field("user"), "address": field("peer"),
				"object": "", "says": "rc=" + field("rc")})
		}
		args, err := json.Marshal(map[string]any{"labels": labels})
		if err != nil {
			panic(err)
		}
		return []modelTurn{{Tool: "label_lines", Args: args}}
	})
	s := newStackWith(t, func(d *deps) {
		d.Clock = clock.now
		model(d)
	})
	s.enableNotify()
	s.setModule("logs", true)
	s.setModule("ai", true)
	svc := logsService(*s.d)
	gate, err := svc.AddSource(t.Context(), "admin@acme.example", logs.Input{Kind: "syslog-generic", Name: "GATE", SenderIP: "192.168.30.7", Proto: "udp", Port: 514})
	if err != nil {
		t.Fatal(err)
	}
	send := func(text string) {
		t.Helper()
		at := clock.now()
		if _, err := svc.Ingest(t.Context(), []logs.Line{{SourceID: gate.ID, At: at, Text: "<134>" + at.Format(time.Stamp) + " gate01 " + text}}); err != nil {
			t.Fatal(err)
		}
	}
	session := 0
	signin := func(user, peer, rc string) {
		t.Helper()
		session++
		send(fmt.Sprintf("authd: session user=%s peer=%s rc=%s id=%d", user, peer, rc, 4000+session*7))
	}
	settle := func() {
		t.Helper()
		if err := svc.CatchUp(t.Context()); err != nil {
			t.Fatal(err)
		}
		s.idle()
	}
	call := func(method, path, role, body string, want int) map[string]any {
		t.Helper()
		code, got := s.do(method, path, role, body)
		if code != want {
			t.Fatalf("%s %s: %d %v", method, path, code, got)
		}
		return got
	}
	learned := func() map[string]any {
		t.Helper()
		return call("GET", "/logs/sources/"+gate.ID+"/learned", "viewer", "", 200)
	}
	signins := func() int {
		t.Helper()
		return len(call("GET", "/logs/activity?window=7d&type=signins", "viewer", "", 200)["items"].([]any))
	}

	// Two ordinary days: traffic, people who work there, a mistyped password now and then.
	people := []struct{ user, peer string }{{"anna", "192.168.30.105"}, {"ben", "192.168.30.108"}, {"clara", "192.168.30.121"}}
	for hour := range 48 {
		for i := range 4 {
			send(fmt.Sprintf("fwd: flow in=lan out=wan from=192.168.30.%d to=203.0.113.%d bytes=%d", 100+hour%20+i, 10+i, 900+hour*13+i))
		}
		who := people[hour%len(people)]
		if hour%9 == 4 {
			signin(who.user, who.peer, "3")
		}
		signin(who.user, who.peer, "0")
		clock.advance(time.Hour)
	}
	settle()
	if n := signins(); n != 0 {
		t.Fatalf("%d sign-ins read before anything was learned", n)
	}

	giveAI(t, s)
	for _, j := range logsJobs(*s.d) { // the box compares the lines with the devices it knows, before it asks a model
		if j.Name == "anomaly" {
			if err := j.Run(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
	}
	if !passTheTest(t, s, clock.now()) {
		t.Fatal("the box asked for no test of its model")
	}
	lookNow(t, s)
	if err := s.d.AI.RunDueLogs(t.Context()); err != nil {
		t.Fatal(err)
	}
	if packs != 1 {
		t.Fatalf("the model was asked %d times", packs)
	}
	v := learned()
	ready, _ := v["ready"].(map[string]any)
	if ready == nil || v["used"] != nil || len(ready["rules"].([]any)) != 2 {
		t.Fatalf("what the box learned: %v; its run: %v", v, call("GET", "/ai/logs/learn/"+gate.ID, "viewer", "", 200))
	}
	var ids []string
	for _, r := range ready["rules"].([]any) {
		r := r.(map[string]any)
		example, _ := r["example"].(map[string]any)
		if example == nil || example["account"] == "" || example["from"] == "" || !strings.Contains(example["text"].(string), "authd: session") {
			t.Errorf("a rule without its line: %v", r)
		}
		ids = append(ids, r["id"].(string))
	}
	if n := s.count(`SELECT count(*) FROM logs_learned WHERE ready LIKE '%anna%' OR ready LIKE '%192.168.30.1%'`); n != 0 {
		t.Error("a name or an address of a line stands in the main database")
	}

	// Nobody has looked yet: nothing is read by it.
	signin("anna", "192.168.30.105", "0")
	settle()
	if n := signins(); n != 0 {
		t.Fatalf("%d sign-ins read before somebody said so", n)
	}
	body, err := json.Marshal(map[string]any{"do": "use", "rules": ids})
	if err != nil {
		t.Fatal(err)
	}
	call("POST", "/logs/sources/"+gate.ID+"/learned", "operator", string(body), 403)
	if v := call("POST", "/logs/sources/"+gate.ID+"/learned", "admin", string(body), 200); v["used"] == nil || v["ready"] != nil {
		t.Fatalf("after use: %v", v)
	}

	// Somebody on the internet guesses, and gets in.
	for range 12 {
		clock.advance(20 * time.Second)
		signin("anna", "203.0.113.77", "3")
	}
	clock.advance(20 * time.Second)
	signin("anna", "203.0.113.77", "0")
	settle()
	if n := signins(); n == 0 {
		t.Fatal("no sign-in is read by what was learned")
	}
	if n := s.count(`SELECT count(*) FROM notify_incident WHERE kind = 'access' AND severity = 'high' AND account = 'anna'`); n != 1 {
		t.Fatalf("no high incident of the guessed password: %v", call("GET", "/notify/incidents", "viewer", "", 200))
	}

	call("POST", "/logs/sources/"+gate.ID+"/learned", "admin", `{"do":"stop"}`, 200)
	before := signins()
	clock.advance(2 * time.Hour)
	signin("ben", "192.168.30.108", "0")
	settle()
	if n := signins(); n != before {
		t.Errorf("a sign-in is read after stop: %d, before %d", n, before)
	}
}
