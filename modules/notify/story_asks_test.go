package notify_test

import (
	"testing"

	"github.com/knt048/vedette/modules/notify"
)

// A yes covers what the question asked about: its type, account, address and source. A serious step of anybody else keeps the incident
// open, however the account or the address of the asked sign-in is written.
func TestAYesCoversOnlyWhatTheQuestionAskedAbout(t *testing.T) {
	for _, c := range []struct {
		name, kind string
		set        map[string]any
		keeps      bool
	}{
		{"the same sign-in", "signin", nil, false},
		{"written in capitals with a domain in front", "signin", map[string]any{"account": `OFFICE\Admin`}, false},
		{"written with a domain behind", "signin", map[string]any{"account": "ADMIN@acme.example"}, false},
		{"the same IPv4 address written as IPv6", "signin", map[string]any{"address": "::ffff:203.0.113.7"}, false},
		{"another account", "signin", map[string]any{"account": "bob"}, true},
		{"no account", "signin", map[string]any{"account": ""}, true},
		{"another address", "signin", map[string]any{"address": "203.0.113.8"}, true},
		{"another source", "signin", map[string]any{"source_id": "src-2"}, true},
		{"the scan of the computer", "scan", map[string]any{"account": "", "source_id": "src-2"}, false},
		{"the scan of another computer", "scan", map[string]any{"address": "192.168.10.9"}, true},
		{"another account on the learned list", "learned", map[string]any{"account": "bob", "address": "203.0.113.8"}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			e.svc.Subscribe(e.bus)
			typ := "signin"
			q := signinQuestion()
			switch c.kind {
			case "scan":
				typ, q = "scan", map[string]any{"kind": "scan", "account": "admin", "address": "203.0.113.7", "source_id": "src-1"}
			case "learned":
				q = map[string]any{"kind": "learned", "source_id": "src-1"}
			}
			one, two := e.step("k1", typ, "medium", "one"), e.step("k2", typ, "medium", "two")
			for k, v := range c.set {
				two[k] = v
			}
			e.story(10, "medium", one, two).with("question", q).publish()
			check := func(i notify.Incident) {
				t.Helper()
				if got := i.Question.KeepsOpen != nil; got != c.keeps || got && *i.Question.KeepsOpen != notify.KeptBySteps {
					t.Fatalf("keeps open %v: %+v", c.keeps, i.Question)
				}
			}
			check(e.access())
			d, err := e.answer(e.access().ID, notify.AnswerYes, "", 10)
			if err != nil {
				t.Fatal(err)
			}
			check(d.Incident)
			if open := d.Incident.Status != notify.StatusResolved; open != c.keeps {
				t.Fatalf("status %s", d.Incident.Status)
			}
		})
	}
}

// The message names who the question is about: the incident may hold the sign-in of somebody else.
func TestTheQuestionInAMessageNamesWhatItAsksAbout(t *testing.T) {
	e := newEnv(t)
	e.svc.Subscribe(e.bus)
	e.telegram(notify.Low)
	e.defaultTriggers()
	other := e.step("k2", "signin", "medium", "bob signed in")
	other["account"] = "bob"
	e.story(10, "medium", e.step("k1", "signin", "medium", "admin signed in"), other).with("question", signinQuestion()).publish()
	seen := 0
	wantMessages(t, e.told(&seen), 1, "Was this you or your IT provider (admin from 203.0.113.7)?", "bob signed in")
}
