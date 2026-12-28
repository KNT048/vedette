package logs

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/events"
	"github.com/knt048/vedette/modules/logs/story"
)

const vpnPool, vpnPool2 = "10.212.134.200", "10.212.134.201"

// vpnEnv is a box with a firewall and a VPN gateway.
func vpnEnv(t *testing.T) (e *env, src, gate Source, p *storyPubs) {
	t.Helper()
	e, src, p = storyEnv(t)
	return e, src, e.addKind("zyxel", "VPN-GW", "192.168.10.9"), p
}

// tunnel is the gateway giving somebody who came from outside an address of the office.
func (e *env) tunnel(gate Source, user, outside, pool string) {
	e.t.Helper()
	e.ingest(gate, fmt.Sprintf("<14>x: virtual ip %s for user=%s from %s", pool, user, outside))
}

// theirs says that bob's sign-ins from an address are his, so that no rule heads the story of what the AI notices.
func (e *env) theirs(src Source, from string) {
	e.t.Helper()
	if err := e.svc.remember(e.t.Context(), "op@acme.example", knownSignin, src.ID, "bob", addrOf(e.t, from), story.LevelNone); err != nil {
		e.t.Fatal(err)
	}
}

// yes answers the question of the story told last.
func (e *env) yes(p *storyPubs) StoryQuestion {
	e.t.Helper()
	asked := p.last(e.t)
	if asked.Question == nil {
		e.t.Fatalf("no question: %+v", asked)
	}
	ans := AnswerEvent{Incident: "in-1", Story: asked.Story, Answer: story.AnswerYes, By: "anna@acme.example", Question: *asked.Question}
	if err := e.svc.answered(e.t.Context(), events.Event{Name: EventIncidentAnswered, Data: ans}); err != nil {
		e.t.Fatal(err)
	}
	e.storyStep()
	return *asked.Question
}

// A finding of somebody on the VPN is about the address they came from, as its story says: not the one the VPN gave them, which is
// another one in the next session.
func TestAYesAboutSomebodyOnTheVPNCoversTheirNextSession(t *testing.T) {
	for _, tt := range []struct {
		name string
		line func(pool string) string
		what string
	}{
		{"a line with their name", func(pool string) string { return fortiSignin("bob", pool, true) }, "takeover"},
		{"a line without a name", func(pool string) string { return fortiUpload(pool, "1.1.1.1") }, "data_leaving"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			e, src, gate, p := vpnEnv(t)
			e.theirs(src, outsider)
			e.tunnel(gate, "bob", outsider, vpnPool)
			// Nothing has passed over the sign-in yet: the finding reads it all the same.
			first := e.notice(finding("run-1", tt.what, "high", e.sent(src, tt.line(vpnPool))))
			if first.Outcome != OutcomeTold || first.Who != "bob" {
				t.Fatalf("told %+v", first)
			}
			e.storyStep()
			if q := e.yes(p); q.Account != "bob" || q.Address != outsider {
				t.Fatalf("question %+v", q)
			}
			e.advance(time.Hour)
			if got := e.notice(finding("run-2", tt.what, "high", e.sent(src, tt.line(vpnPool)))); got.Outcome != OutcomeExpected {
				t.Errorf("the same session: %+v", got)
			}
			e.advance(24 * time.Hour)
			e.tunnel(gate, "bob", outsider, vpnPool2)
			if got := e.notice(finding("run-3", tt.what, "high", e.sent(src, tt.line(vpnPool2)))); got.Outcome != OutcomeExpected {
				t.Errorf("a new session: %+v", got)
			}
			e.advance(72 * time.Hour) // past what was said a moment ago
			e.tunnel(gate, "bob", "198.51.100.66", vpnPool)
			if got := e.notice(finding("run-4", tt.what, "high", e.sent(src, tt.line(vpnPool)))); got.Outcome != OutcomeTold {
				t.Errorf("from another place: %+v", got)
			}
		})
	}
}

// What was said before and what was resolved compare the same address, also with a finding whose session has ended since.
func TestAnOldFindingOfAVPNSessionStillComparesByWhereItCameFrom(t *testing.T) {
	for _, tt := range []struct {
		name, want string
		done       func(e *env) Handled
	}{
		{"resolved", OutcomeResolved, func(e *env) Handled { return Handled{Resolved: e.svc.ts()} }},
		{"said before", OutcomeKnown, func(*env) Handled { return Handled{Open: true} }},
		{"a yes", OutcomeKnown, func(*env) Handled { return Handled{Answer: story.AnswerYes, Open: true} }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			e, src, gate, _ := vpnEnv(t)
			var done Handled
			e.svc.cfg.Handled = func(context.Context, string) (Handled, error) { return done, nil }
			e.tunnel(gate, "bob", outsider, vpnPool)
			e.notice(finding("run-1", "takeover", "high", e.sent(src, fortiSignin("bob", vpnPool, true))))
			e.storyStep()
			done = tt.done(e)
			e.advance(48 * time.Hour) // the session and its address are forgotten
			e.tunnel(gate, "bob", outsider, vpnPool2)
			if got := e.notice(finding("run-2", "takeover", "high", e.sent(src, fortiSignin("bob", vpnPool2, true)))); got.Outcome != tt.want {
				t.Errorf("%+v, want %s", got, tt.want)
			}
		})
	}
}

// Somebody with a stolen password comes back through the VPN from another address and is given the same one inside: the lines of the
// servers look alike, and it is news.
func TestSomebodyWhoComesBackThroughTheVPNFromElsewhereIsNews(t *testing.T) {
	e, src, gate, _ := vpnEnv(t)
	var done Handled
	e.svc.cfg.Handled = func(context.Context, string) (Handled, error) { return done, nil }
	look := func(run, outside string) Told {
		e.tunnel(gate, "bob", outside, vpnPool)
		way := e.sent(gate, fmt.Sprintf("<14>x: user bob logged in from %s", outside))
		return e.notice(finding(run, "takeover", "high", way, e.sent(src, fortiSignin("bob", vpnPool, true)), e.sent(src, fortiUpload(vpnPool, "1.1.1.1"))))
	}
	if got := look("run-1", outsider); got.Outcome != OutcomeTold || got.Who != "bob" {
		t.Fatalf("told %+v", got)
	}
	e.storyStep()
	done.Resolved = e.svc.ts()
	e.advance(2 * time.Hour)
	if got := look("run-2", outsider); got.Outcome != OutcomeResolved {
		t.Errorf("from the same place: %+v", got)
	}
	e.advance(2 * time.Hour)
	if got := look("run-3", "198.51.100.66"); got.Outcome != OutcomeTold {
		t.Errorf("from another place: %+v", got)
	}
}

// The lines of a break-in are read after it: the VPN address is somebody else's by then. What came from it at the time still belongs to
// the incident of the one who had it. (A finding is judged by the rules as they are saved, so this holds after a restart.)
func TestWhatCameThroughAVPNAddressIsOfWhoHadItThen(t *testing.T) {
	e, src, gate, p := vpnEnv(t)
	e.sent(src, fortiNewAdmin("bob", outsider, "helper"))
	e.tunnel(gate, "bob", outsider, vpnPool)
	e.sent(src, fortiNewAdmin("root", vpnPool, "helper2"))
	e.storyStep()
	rules := p.last(t).Story
	then := e.sent(src, fortiUpload(vpnPool, "1.1.1.1"))
	e.advance(30 * time.Minute)
	e.tunnel(gate, "carol", "198.51.100.66", vpnPool)
	e.advance(time.Minute)
	now := e.sent(src, fortiUpload(vpnPool, "8.8.8.8"))
	e.storyStep()
	if got := e.notice(finding("run-1", "data_leaving", "high", then)); got.Outcome != OutcomeTold || got.Story != rules {
		t.Errorf("of the first: %+v, the incident is %s", got, rules)
	}
	if got := e.notice(finding("run-2", "data_leaving", "high", now)); got.Outcome != OutcomeTold || got.Who != "carol" || got.Story == rules {
		t.Errorf("of the second: %+v", got)
	}
	// carol, who did nothing an incident is about, is not the first one either once somebody else has the address
	e.advance(time.Minute)
	e.tunnel(gate, "dave", "192.0.2.44", vpnPool)
	e.storyStep()
	if got := e.notice(finding("run-3", "malware", "high", now)); got.Outcome != OutcomeTold || got.Who != "carol" || got.Story == rules {
		t.Errorf("of the second, after a third: %+v", got)
	}
}

// With no VPN session known, a finding is about the address of its line.
func TestAFindingOfAnUnknownSessionIsAboutTheAddressOfItsLine(t *testing.T) {
	e, src, p := storyEnv(t)
	e.theirs(src, vpnPool)
	e.notice(finding("run-1", "takeover", "high", e.sent(src, fortiSignin("bob", vpnPool, true))))
	e.storyStep()
	if q := e.yes(p); q.Address != vpnPool {
		t.Fatalf("question %+v", q)
	}
	e.advance(time.Hour)
	if got := e.notice(finding("run-2", "takeover", "high", e.sent(src, fortiSignin("bob", vpnPool, true)))); got.Outcome != OutcomeExpected {
		t.Errorf("%+v", got)
	}
}

// What was said about a computer the VPN gave a person is part of what a check of their incident is told.
func TestACheckIsToldWhatWasSaidAboutTheComputerOfAStory(t *testing.T) {
	e, _, _ := storyEnv(t)
	if err := e.svc.remember(t.Context(), "op@acme.example", knownScan, "", "", addrOf(t, vpnPool), story.LevelNone); err != nil {
		t.Fatal(err)
	}
	e.volumeSQL(`INSERT INTO logs_story (id, kind, key, opened_at, last_at, level, rev, state) VALUES ('st-1', 'actor', 'ip:x', ?1, ?1, 3, 1, ?2)`,
		"2026-12-10T01:00:00.000Z", `{"id":"st-1","address":"`+outsider+`","inside":["`+vpnPool+`"],"level":3}`)
	got, ok, err := e.svc.ReadStory(t.Context(), "st-1")
	if err != nil || !ok || len(got.Known) != 1 || !strings.Contains(got.Known[0], vpnPool) {
		t.Fatalf("%v %v %+v", ok, err, got.Known)
	}
}
