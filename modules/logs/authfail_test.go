package logs

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

const attacker = "45.155.205.233"

func failedPassword(user, ip string) string { return fortiSignin(user, ip, false) }

func authEnv(t *testing.T) (*env, Source, *storyPubs) { return storyEnv(t) }

func (e *env) ingest(src Source, texts ...string) {
	e.t.Helper()
	if _, err := e.svc.Ingest(e.t.Context(), lines(src.ID, *e.clock, texts...)); err != nil {
		e.t.Fatal(err)
	}
}

// guess sends n failed sign-ins of user from ip, then lets the loop run.
func (e *env) guess(src Source, user, ip string, n int) {
	e.t.Helper()
	e.ingest(src, repeat(failedPassword(user, ip), n)...)
	e.storyStep()
}

// The first day, no baseline: five failures from one address open the sign-in page story; four open none; more add to the same one.
func TestAuthFail_ThresholdDedupeAndBelow(t *testing.T) {
	t.Parallel()
	e, src, p := authEnv(t)
	e.guess(src, "admin", attacker, 4)
	if len(p.got) != 0 {
		t.Fatalf("below the threshold: %+v", p.got)
	}
	e.guess(src, "admin", attacker, 1)
	if len(p.got) != 1 || p.got[0].Level != "medium" || p.got[0].Kind != "door" || p.got[0].Question != nil {
		t.Fatalf("at the threshold: %+v", p.got)
	}
	for range 20 {
		e.advance(time.Second)
		e.guess(src, "root", attacker, 1)
	}
	if ids := p.ids(); len(ids) != 1 {
		t.Fatalf("the same attack: %v", ids)
	}
}

// Failures far apart and few never add up; several computers inside guessing say so.
func TestAuthFail_WindowPerAddressAndLAN(t *testing.T) {
	t.Parallel()
	e, src, p := authEnv(t)
	for range 8 {
		e.guess(src, "root", attacker, 1)
		e.advance(5 * time.Hour)
	}
	e.guess(src, "x", "203.0.113.9", 3)
	e.guess(src, "x", "198.51.100.4", 3)
	if len(p.got) != 0 {
		t.Fatalf("slow and few failures: %+v", p.got)
	}
	e.guess(src, "x", "192.168.10.77", 5)
	if len(p.got) != 1 || p.got[0].Kind != "inside" {
		t.Fatalf("a computer inside: %+v", p.got)
	}
}

// A sign-in that is accepted after the failures is the story of the person who got in, high at least, whether the failures were told first or not.
func TestAuthFail_SuccessAfterFailuresEscalates(t *testing.T) {
	t.Parallel()
	for name, first := range map[string]bool{"told first": true, "in one pass": false} {
		t.Run(name, func(t *testing.T) {
			e, src, p := authEnv(t)
			e.ingest(src, repeat(failedPassword("root", attacker), 6)...)
			if first {
				e.storyStep()
			}
			e.ingest(src, fortiSignin("root", attacker, true))
			e.storyStep()
			ev := p.last(t)
			if ev.Kind != "actor" || ev.Level != "high" && ev.Level != "critical" || ev.Address != attacker || ev.Account != "root" {
				t.Fatalf("story = %+v", ev)
			}
		})
	}
}

// Names from the log are plain text and short, and a name that was only tried is in no title.
func TestAuthFail_Bounds(t *testing.T) {
	t.Parallel()
	e, src, p := authEnv(t)
	long := strings.Repeat("a", 500)
	e.guess(src, long, attacker, 5)
	ev := p.last(t)
	if len(ev.Title) > MaxEventTitle || len(ev.What) > MaxEventText || strings.Contains(ev.Title+ev.What+ev.Action, long[:40]) {
		t.Fatalf("long name: %+v", ev)
	}
}

// The words of a sign-in in a web server's log are the visitor's: they open nothing.
func TestAuthFail_OnlySshdSaysItIsALogin(t *testing.T) {
	t.Parallel()
	e, _, p := authEnv(t)
	web := e.addKind("nginx", "Web", "192.168.10.200")
	const v = "203.0.113.7"
	for range 6 {
		e.ingest(web,
			v+` - - [09/Nov/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 5 "-" "Failed password for root"`,
			`<190>Nov  9 10:00:00 web nginx: `+v+` - - [09/Nov/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 5 "-" "Accepted password for root from `+v+`"`)
	}
	e.storyStep()
	if len(p.got) != 0 || count(t, e.vol, `SELECT count(*) FROM logs_sec_events`) != 0 {
		t.Fatalf("a web log made %+v", p.got)
	}
}

// The limit of medium stories never holds the story of somebody who got in; the one it held is told once it is that.
func TestAuthFail_BudgetNeverCutsAnAcceptedLogin(t *testing.T) {
	t.Parallel()
	e, src, p := authEnv(t)
	e.svc.mediumCap = 0
	e.guess(src, "root", attacker, 5)
	if len(p.got) != 0 {
		t.Fatalf("held: %+v", p.got)
	}
	e.ingest(src, fortiSignin("root", attacker, true))
	e.storyStep()
	if len(p.got) != 1 || p.got[0].Level != "high" && p.got[0].Level != "critical" {
		t.Fatalf("got in: %+v", p.got)
	}
}

// A flood of other addresses does not blind the rule, and an IPv6 host is one person by its /64.
func TestAuthFail_TableFullQuietPairsAndIPv6(t *testing.T) {
	t.Parallel()
	e, src, p := authEnv(t)
	for batch := range 3 {
		var texts []string
		for i := range 500 {
			texts = append(texts, failedPassword("x", fmt.Sprintf("100.128.%d.%d", batch, i%250)))
		}
		e.ingest(src, texts...)
		e.advance(time.Second)
	}
	for i := range 6 {
		e.ingest(src, failedPassword("root", fmt.Sprintf("2001:db8:1:2::%x", i+1)))
	}
	e.ingest(src, fortiSignin("root", "2001:db8:1:2::9", true))
	for {
		more, err := e.svc.storyPass(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if !more {
			break
		}
	}
	var got *StoryEvent
	for i := range p.got {
		if p.got[i].Kind == "actor" {
			got = &p.got[i]
		}
	}
	if got == nil || got.Address != "2001:db8:1:2::" || got.Level != "high" && got.Level != "critical" {
		t.Fatalf("IPv6 per /64: %+v", p.got)
	}
}

// Getting in is a story of its own, apart from the sign-in page story that the failures opened.
func TestAuthFail_AcceptedFirstIncidentHasItsOwnTarget(t *testing.T) {
	t.Parallel()
	e, src, p := authEnv(t)
	e.guess(src, "root", "198.51.100.66", 5)
	door := p.last(t).Story
	e.ingest(src, breakIn(attacker)...)
	e.storyStep()
	if ev := p.last(t); ev.Story == door || ev.Kind != "actor" {
		t.Fatalf("story = %+v, sign-in page story %s", ev, door)
	}
}

// "app: sshd[1]: ..." is a program called app whose message says sshd: the words are the sender's.
func TestAuthFail_ProgramFirstWordIsNotSshd(t *testing.T) {
	t.Parallel()
	e, _, p := authEnv(t)
	generic := e.addKind("syslog-generic", "Web-server", "192.168.10.200")
	for range 6 {
		e.ingest(generic, "<13>Nov  9 10:00:00 app: sshd[1]: Failed password for root from "+attacker+" port 5 ssh2")
	}
	e.ingest(generic, "<13>Nov  9 10:00:00 app: sshd[1]: Accepted password for root from "+attacker+" port 5 ssh2")
	e.storyStep()
	for _, v := range p.got { // the refusals may be read; the words cannot make somebody who got in
		if v.Kind == "actor" {
			t.Fatalf("visitor text made %+v", v)
		}
	}
}

// A Linux machine that was added as "other device" is read like any other: guessing, and somebody who got in.
func TestAuthFail_ALinuxMachineAddedAsOtherDevice(t *testing.T) {
	t.Parallel()
	e, _, p := authEnv(t)
	generic := e.addKind("syslog-generic", "Web-server", "192.168.10.200")
	for i := range 6 {
		e.ingest(generic, fmt.Sprintf("<38>Nov  9 10:00:00 web01 sshd[2411]: Failed password for root from %s port 4100%d ssh2", attacker, i))
	}
	e.ingest(generic, "<38>Nov  9 10:00:09 web01 sshd[2411]: Accepted password for root from "+attacker+" port 41100 ssh2")
	e.storyStep()
	ev := p.last(t)
	if ev.Kind != "actor" || ev.Level != "high" && ev.Level != "critical" || ev.Address != attacker || ev.Account != "root" {
		t.Fatalf("story = %+v", ev)
	}
}

// A sign-in after guessing whose story the main database refused is told once it is back, once.
func TestAuthFail_AnAcceptedLoginNotRelayedIsAnnouncedLaterOnce(t *testing.T) {
	t.Parallel()
	e, src, p := authEnv(t)
	e.guess(src, "root", attacker, 6)
	told := len(p.got)
	p.fail = 1
	e.ingest(src, fortiSignin("root", attacker, true))
	if _, err := e.svc.storyPass(t.Context()); err == nil {
		t.Fatal("no error")
	}
	e.storyStep()
	e.storyStep()
	if len(p.got) != told+1 || p.got[told].Level != "high" && p.got[told].Level != "critical" {
		t.Fatalf("after the main database is back: %+v", p.got[told:])
	}
}
