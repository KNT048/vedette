package logs

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/events"
	"github.com/knt048/vedette/modules/logs/story"
)

// refs are the references of the stored lines of a source, the oldest first.
func (e *env) refs(src Source) []string {
	e.t.Helper()
	rows, err := e.vol.Reader().QueryContext(e.t.Context(), `SELECT id, ts FROM logs_events WHERE source_id = ? ORDER BY id`, src.ID)
	if err != nil {
		e.t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var id int64
		var ts string
		if err := rows.Scan(&id, &ts); err != nil {
			e.t.Fatal(err)
		}
		at, err := time.Parse(time.RFC3339Nano, ts)
		if err != nil {
			e.t.Fatal(err)
		}
		out = append(out, lineRef(id, src.ID, at))
	}
	return out
}

// sent ingests one line and returns its reference.
func (e *env) sent(src Source, text string) string {
	e.t.Helper()
	e.ingest(src, text)
	all := e.refs(src)
	return all[len(all)-1]
}

func (e *env) notice(f Finding) Told {
	e.t.Helper()
	got, err := e.svc.Notice(e.t.Context(), f)
	if err != nil {
		e.t.Fatal(err)
	}
	return got
}

func fortiUpload(src, dst string) string {
	return fmt.Sprintf(`<189>date=2026-12-10 time=01:01:20 devname="FG-A" devid="FG80FTK22091472" logid="0000000013" type="traffic" subtype="forward" level="notice" vd="root" srcip=%s dstip=%s sentbyte=987654321 action="accept"`, src, dst)
}

func finding(run, what, level string, refs ...string) Finding {
	return Finding{Run: run, What: what, Level: level, Refs: refs}
}

func TestAFindingBecomesAStoryOfWhomItsLinesAreAbout(t *testing.T) {
	e, src, p := storyEnv(t)
	ref := e.sent(src, fortiUpload("10.0.0.5", "1.1.1.1"))
	got := e.notice(finding("run-1", "data_leaving", "high", ref))
	if got.Outcome != OutcomeTold || got.Who != "10.0.0.5" {
		t.Fatalf("told %+v", got)
	}
	e.storyStep()
	v := p.last(t)
	if v.Story != got.Story || v.Level != "high" || v.Rose != "high" || v.Title != "10.0.0.5: files may be leaving the network (noticed by the AI)" || v.Address != "10.0.0.5" {
		t.Errorf("story %+v, told as %s", v, got.Story)
	}
	if len(v.Steps) != 1 || v.Steps[0].Line != ref || v.Steps[0].Type != story.RowNoticed || v.Question == nil || v.Question.Kind != story.AskNoticed || v.Question.What != "data_leaving" || v.Question.Level != "high" || v.Question.IfNot == "" {
		t.Errorf("steps %+v question %+v", v.Steps, v.Question)
	}
	act, err := e.svc.Activity(t.Context(), ActivityQuery{Window: "24h"})
	if err != nil || act.Total != 0 {
		t.Errorf("the diary holds it: %+v %v", act.Items, err)
	}
}

func TestAFindingJoinsTheStoryOfTheRulesWithoutTakingItsWords(t *testing.T) {
	e, src, p := storyEnv(t)
	ref := e.sent(src, fortiSignin("admin", outsider, true))
	e.storyStep()
	rules := p.last(t)
	got := e.notice(finding("run-1", "takeover", "medium", ref))
	if got.Outcome != OutcomeTold || got.Who != "admin" || got.Story != rules.Story {
		t.Fatalf("told %+v, the rules' story is %s", got, rules.Story)
	}
	e.storyStep()
	if v := p.last(t); v.Story != rules.Story || v.Title != rules.Title || len(v.Steps) != len(rules.Steps)+1 {
		t.Errorf("story %+v", v)
	}
}

func TestANameThatWasOnlyRefusedIsNeverWhomAFindingIsAbout(t *testing.T) {
	e, src, p := storyEnv(t)
	ref := e.sent(src, fortiSignin("Winter2026pw", outsider, false))
	got := e.notice(finding("run-1", "break_in", "medium", ref))
	if got.Who != outsider {
		t.Fatalf("who %q", got.Who)
	}
	e.storyStep()
	if v := p.last(t); v.Account != "" || strings.Contains(v.Title, "Winter2026pw") || v.Address != outsider {
		t.Errorf("story %+v", v)
	}
}

func TestSeveralAccountsAreAboutNobodyAndNamedBySource(t *testing.T) {
	e, src, p := storyEnv(t)
	a := e.sent(src, fortiNewAdmin("anna", "10.0.0.5", "x"))
	b := e.sent(src, fortiNewAdmin("bob", "10.0.0.6", "y"))
	got := e.notice(finding("run-1", "takeover", "high", a, b))
	if got.Who != "FW-HQ" {
		t.Fatalf("who %q", got.Who)
	}
	e.storyStep()
	found := false
	for _, v := range p.got {
		if v.Story == got.Story {
			found = v.Account == "" && v.Address == ""
		}
	}
	if !found {
		t.Errorf("stories %+v", p.got)
	}
}

// An administrator from the internet adds an account and that account goes on: the rules made one incident of it, and what the AI says about
// both belongs there.
func TestAnAdministratorAndTheAccountTheyAddedAreOneIncident(t *testing.T) {
	e, src, p := storyEnv(t)
	a := e.sent(src, fortiNewAdmin("anna", "203.0.113.7", "helper"))
	b := e.sent(src, fortiNewAdmin("helper", "203.0.113.7", "helper2"))
	e.storyStep()
	if len(p.got) != 1 {
		t.Fatalf("the rules told %d stories", len(p.got))
	}
	rules := p.got[0].Story
	if got := e.notice(finding("run-1", "takeover", "high", a, b)); got.Outcome != OutcomeTold || got.Story != rules {
		t.Errorf("%+v, the incident of the rules is %s", got, rules)
	}
	if got := e.notice(finding("run-2", "malware", "medium", a, b)); got.Outcome != OutcomeKnown || got.Story != rules {
		t.Errorf("not sure: %+v", got)
	}
}

func TestTheSameIsNotToldAgainUnlessItIsMoreSerious(t *testing.T) {
	e, src, _ := storyEnv(t)
	a := e.sent(src, fortiUpload("10.0.0.5", "1.1.1.1"))
	first := e.notice(finding("run-1", "data_leaving", "medium", a))
	e.storyStep()
	e.advance(20 * time.Hour)
	b := e.sent(src, fortiUpload("10.0.0.5", "8.8.8.8"))
	if got := e.notice(finding("run-2", "data_leaving", "medium", b)); got.Outcome != OutcomeKnown || got.Story != first.Story {
		t.Errorf("again: %+v", got)
	}
	if got := e.notice(finding("run-3", "data_leaving", "high", b)); got.Outcome != OutcomeTold || got.Story != first.Story {
		t.Errorf("higher: %+v", got)
	}
	// Something else about the same computer is new.
	if got := e.notice(finding("run-4", "malware", "medium", b)); got.Outcome != OutcomeTold {
		t.Errorf("another kind: %+v", got)
	}
	// Three days later it is said again.
	e.storyStep()
	e.advance(73 * time.Hour)
	c := e.sent(src, fortiUpload("10.0.0.5", "9.9.9.9"))
	if got := e.notice(finding("run-5", "data_leaving", "medium", c)); got.Outcome != OutcomeTold {
		t.Errorf("after three days: %+v", got)
	}
}

func TestARunTriedTwiceWritesOnce(t *testing.T) {
	e, src, _ := storyEnv(t)
	a := e.sent(src, fortiUpload("10.0.0.5", "1.1.1.1"))
	first := e.notice(finding("run-1", "data_leaving", "medium", a))
	e.storyStep()
	second := e.notice(finding("run-1", "data_leaving", "medium", a))
	if second.Outcome != OutcomeTold || second.Story != first.Story {
		t.Errorf("%+v then %+v", first, second)
	}
	if n := count(t, e.vol, `SELECT count(*) FROM logs_sec_events WHERE type = 'noticed'`); n != 1 {
		t.Errorf("%d rows", n)
	}
}

func TestWhatAPersonSaidIsExpectedIsNotToldAgain(t *testing.T) {
	e, src, p := storyEnv(t)
	a := e.sent(src, fortiUpload("10.0.0.5", "1.1.1.1"))
	e.notice(finding("run-1", "data_leaving", "medium", a))
	e.storyStep()
	asked := p.last(t)
	ans := AnswerEvent{Incident: "in-1", Story: asked.Story, Answer: story.AnswerYes, By: "anna@acme.example", Question: *asked.Question}
	if err := e.svc.answered(t.Context(), events.Event{Name: EventIncidentAnswered, Data: ans}); err != nil {
		t.Fatal(err)
	}
	e.storyStep()
	items, err := e.svc.Known(t.Context())
	if err != nil || len(items) != 1 || items[0].Kind != "ai_data_leaving" || items[0].Address == nil || *items[0].Address != "10.0.0.5" {
		t.Fatalf("known %+v %v", items, err)
	}
	e.advance(10 * 24 * time.Hour)
	b := e.sent(src, fortiUpload("10.0.0.5", "8.8.8.8"))
	if got := e.notice(finding("run-2", "data_leaving", "medium", b)); got.Outcome != OutcomeExpected {
		t.Errorf("after yes: %+v", got)
	}
	if got := e.notice(finding("run-3", "malware", "medium", b)); got.Outcome != OutcomeTold {
		t.Errorf("another kind: %+v", got)
	}
	// A yes to a medium one does not cover a high one.
	if got := e.notice(finding("run-4", "data_leaving", "high", b)); got.Outcome != OutcomeTold {
		t.Errorf("higher after yes: %+v", got)
	}
}

// A yes covers the same kind about the same, at its level or lower, from the address it was said about when both have one.
func TestAYesCoversItsLevelAndItsAddress(t *testing.T) {
	const office, abroad = "198.51.100.7", "203.0.113.9"
	for _, tt := range []struct {
		name, said, level, from, want string
	}{
		{"the same", "high", "high", office, OutcomeExpected},
		{"lower", "high", "medium", office, OutcomeExpected},
		{"higher", "medium", "high", office, OutcomeTold},
		{"another address", "high", "high", abroad, OutcomeTold},
		{"another address, lower", "high", "medium", abroad, OutcomeTold},
		{"another address, and then the same", "high", "high", abroad + " " + office, OutcomeTold},
	} {
		t.Run(tt.name, func(t *testing.T) {
			e, src, _ := storyEnv(t)
			var answered bool
			e.svc.cfg.Handled = func(context.Context, string) (Handled, error) {
				if !answered {
					return Handled{Open: true}, nil
				}
				return Handled{Answer: story.AnswerYes, Resolved: e.svc.ts()}, nil // a yes closes the incident
			}
			first := e.notice(finding("run-1", "takeover", tt.said, e.sent(src, fortiSignin("anna", office, true))))
			e.storyStep()
			q := StoryQuestion{Kind: story.AskNoticed, Account: "anna", Address: office, What: "takeover", Level: tt.said}
			ans := AnswerEvent{Incident: "in-1", Story: first.Story, Answer: story.AnswerYes, By: "op@acme.example", Question: q}
			if err := e.svc.answered(t.Context(), events.Event{Name: EventIncidentAnswered, Data: ans}); err != nil {
				t.Fatal(err)
			}
			answered = true
			e.storyStep()
			e.advance(time.Hour)
			var refs []string
			for _, from := range strings.Fields(tt.from) {
				refs = append(refs, e.sent(src, fortiSignin("anna", from, true)))
				e.advance(time.Minute)
			}
			if got := e.notice(finding("run-2", "takeover", tt.level, refs...)); got.Outcome != tt.want {
				t.Errorf("after a yes on %s: %+v, want %s", tt.said, got, tt.want)
			}
		})
	}
}

// Taking back an "expected" of the AI only forgets it: it taught the rules nothing, so nothing is put in doubt.
func TestForgettingAnExpectedOfTheAITeachesTheRulesNothing(t *testing.T) {
	e, _, _ := storyEnv(t)
	q := StoryQuestion{Kind: story.AskNoticed, Account: "anna", Address: "198.51.100.7", What: "takeover", Level: "medium"}
	if err := e.svc.rememberNoticed(t.Context(), "op@acme.example", "", q, netip.MustParseAddr(q.Address)); err != nil {
		t.Fatal(err)
	}
	items, err := e.svc.Known(t.Context())
	if err != nil || len(items) != 1 {
		t.Fatalf("known %+v %v", items, err)
	}
	if err := e.svc.ForgetKnown(t.Context(), "op@acme.example", items[0].ID); err != nil {
		t.Fatal(err)
	}
	if n := count(t, e.vol, `SELECT count(*) FROM logs_sec_events WHERE type = 'answer'`); n != 0 {
		t.Errorf("%d rows that tell the rules to doubt", n)
	}
	if items, err = e.svc.Known(t.Context()); err != nil || len(items) != 0 {
		t.Errorf("known %+v %v", items, err)
	}
}

func TestWhatAPersonResolvedIsNotToldForAWeek(t *testing.T) {
	e, src, _ := storyEnv(t)
	var resolved time.Time
	var about string
	e.svc.cfg.Handled = func(_ context.Context, id string) (Handled, error) {
		if id == about {
			return Handled{Resolved: resolved}, nil
		}
		return Handled{}, nil
	}
	a := e.sent(src, fortiUpload("10.0.0.5", "1.1.1.1"))
	about = e.notice(finding("run-1", "data_leaving", "medium", a)).Story
	e.storyStep()
	resolved = e.svc.ts()
	e.advance(6 * 24 * time.Hour)
	b := e.sent(src, fortiUpload("10.0.0.5", "8.8.8.8"))
	if got := e.notice(finding("run-2", "data_leaving", "medium", b)); got.Outcome != OutcomeResolved {
		t.Errorf("within the week: %+v", got)
	}
	e.advance(2 * 24 * time.Hour)
	c := e.sent(src, fortiUpload("10.0.0.5", "9.9.9.9"))
	if got := e.notice(finding("run-3", "data_leaving", "medium", c)); got.Outcome != OutcomeTold {
		t.Errorf("after the week: %+v", got)
	}
}

// Whoever dealt with somebody using an account from one address of the internet has not seen the same account used from another one.
func TestTheSameAccountFromAnotherAddressOfTheInternetIsNews(t *testing.T) {
	const elsewhere = "198.51.100.66"
	for _, tt := range []struct {
		name, first, then, want string
		resolved                bool
	}{
		{"resolved, the same address", outsider, outsider, OutcomeResolved, true},
		{"resolved, another address", outsider, elsewhere, OutcomeTold, true},
		{"open, the same address", outsider, outsider, OutcomeKnown, false},
		{"open, another address", outsider, elsewhere, OutcomeTold, false},
		{"resolved inside, now from the internet", "10.0.0.5", elsewhere, OutcomeTold, true},
		{"resolved, another computer inside", "10.0.0.5", "10.0.0.6", OutcomeResolved, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			e, src, _ := storyEnv(t)
			var done Handled
			e.svc.cfg.Handled = func(context.Context, string) (Handled, error) { return done, nil }
			e.notice(finding("run-1", "takeover", "high", e.sent(src, fortiSignin("bob", tt.first, true))))
			e.storyStep()
			done.Open = !tt.resolved
			if tt.resolved {
				done.Resolved = e.svc.ts()
			}
			e.advance(time.Hour)
			if got := e.notice(finding("run-2", "takeover", "high", e.sent(src, fortiSignin("bob", tt.then, true)))); got.Outcome != tt.want {
				t.Errorf("%+v, want %s", got, tt.want)
			}
		})
	}
}

// The address a finding is about: of an account, the newest it came from on the internet, else the only one inside; without an account,
// the one more than half of the lines say.
func TestTheAddressAFindingIsAbout(t *testing.T) {
	const elsewhere = "198.51.100.66"
	in := func(from string) string { return fortiSignin("bob", from, true) }
	for _, tt := range []struct {
		name  string
		lines []string // the oldest first
		who   string
		from  string
	}{
		{"at a desk, then from the internet", []string{in("10.0.0.5"), in(outsider)}, "bob", outsider},
		{"from the internet, then at a desk", []string{in(outsider), in("10.0.0.5")}, "bob", outsider},
		{"from two places on the internet", []string{in(outsider), in(outsider), in(elsewhere)}, "bob", elsewhere},
		{"at two desks", []string{in("10.0.0.5"), in("10.0.0.6")}, "bob", ""},
		{"an account, and what another computer sent", []string{in("10.0.0.5"), fortiUpload("10.0.0.9", "1.1.1.1"), fortiUpload("10.0.0.9", "1.1.1.1")}, "bob", "10.0.0.5"},
		{"mostly one computer", []string{fortiUpload("10.0.0.5", "1.1.1.1"), fortiUpload("10.0.0.6", "1.1.1.1"), fortiUpload("10.0.0.5", "1.1.1.1")}, "10.0.0.5", "10.0.0.5"},
		{"two computers alike", []string{fortiUpload("10.0.0.5", "1.1.1.1"), fortiUpload("10.0.0.6", "1.1.1.1")}, "FW-HQ", ""},
		{"one that was refused, mostly", []string{fortiSignin("x", outsider, false), fortiSignin("y", outsider, false), fortiSignin("z", elsewhere, false)}, outsider, outsider},
	} {
		t.Run(tt.name, func(t *testing.T) {
			e, src, p := storyEnv(t)
			var refs []string
			for _, l := range tt.lines {
				refs = append(refs, e.sent(src, l))
				e.advance(time.Minute)
			}
			got := e.notice(finding("run-1", "takeover", "high", refs...))
			if got.Outcome != OutcomeTold || got.Who != tt.who {
				t.Fatalf("told %+v, want %q", got, tt.who)
			}
			e.storyStep()
			for _, v := range p.got {
				if last := v.Steps[len(v.Steps)-1]; v.Story == got.Story && last.Type == story.RowNoticed && last.Address != tt.from {
					t.Errorf("the step is from %q, want %q", last.Address, tt.from)
				}
			}
		})
	}
}

// On a firewall of a maker the box does not know, what two computers do is two matters, each named after its computer.
func TestTwoComputersBehindAnUnknownFirewallAreTwoMatters(t *testing.T) {
	e, _, p := storyEnv(t)
	gate := e.addKind("syslog-generic", "GATE", "192.168.10.9")
	flow := func(from, to string) string {
		return fmt.Sprintf(`<134>Dec 15 15:12:00 gate edgewall: node=gate cat=flow act=carried way=lan>wan proto=tcp from=%s:50211 to=%s:443 policy="lan-out" octets_out=1330000000`, from, to)
	}
	got := e.notice(finding("run-1", "data_leaving", "medium", e.sent(gate, flow("10.0.0.5", "34.249.201.17")), e.sent(gate, flow("10.0.0.5", "34.249.201.17"))))
	if got.Outcome != OutcomeTold || got.Who != "10.0.0.5" {
		t.Fatalf("told %+v", got)
	}
	e.storyStep()
	if v := p.last(t); v.Title != "10.0.0.5: files may be leaving the network (noticed by the AI)" || !strings.Contains(v.What, "GATE") {
		t.Errorf("story %q, %q", v.Title, v.What)
	}
	if got := e.notice(finding("run-2", "data_leaving", "medium", e.sent(gate, flow("10.0.0.5", "1.1.1.1")))); got.Outcome != OutcomeKnown {
		t.Errorf("the same computer: %+v", got)
	}
	if got := e.notice(finding("run-3", "data_leaving", "medium", e.sent(gate, flow("10.0.0.6", "34.249.201.17")))); got.Outcome != OutcomeTold || got.Who != "10.0.0.6" {
		t.Errorf("another computer: %+v", got)
	}
}

// A server that sends its log is the same device when the log of another one names its address: one incident, headed by it.
func TestAFindingAboutTheAddressOfASourceIsAboutThatSource(t *testing.T) {
	e, _, p := storyEnv(t)
	web := e.addKind("linux-rsyslog", "web01", "192.168.10.20")
	nas := e.addKind("synology", "NAS", "192.168.10.30")
	signin := func(from string) string {
		return `<14>Dec 25 08:00:00 NAS sshd[1]: Accepted password for svc from ` + from + ` port 51000 ssh2`
	}
	first := e.notice(finding("run-1", "break_in", "high", e.sent(web, "<14>x: a strange thing happened"), e.sent(web, "<14>x: and another")))
	if first.Outcome != OutcomeTold || first.Who != "web01" {
		t.Fatalf("told %+v", first)
	}
	e.storyStep()
	refused := strings.Replace(signin("192.168.10.20"), "Accepted", "Failed", 1)
	got := e.notice(finding("run-2", "data_leaving", "high", e.sent(nas, refused), e.sent(nas, refused)))
	if got.Outcome != OutcomeTold || got.Who != "web01" || got.Story != first.Story {
		t.Fatalf("told %+v, the first is %s", got, first.Story)
	}
	e.storyStep()
	v := p.last(t)
	if v.Title != "web01: files may be leaving the network (noticed by the AI)" || !strings.Contains(v.What, "2 lines of NAS") || v.Question == nil || v.Question.SourceID != web.ID {
		t.Errorf("story %q, %q, question %+v", v.Title, v.What, v.Question)
	}
	if got := e.notice(finding("run-3", "data_leaving", "high", e.sent(nas, refused))); got.Outcome != OutcomeKnown {
		t.Errorf("again: %+v", got)
	}
}

// Somebody broke into a server, and then the server signs in to another device: one incident, which names the account.
func TestWhatComesFromADeviceThatWasBrokenIntoIsThatIncident(t *testing.T) {
	e, _, p := storyEnv(t)
	web := e.addKind("linux-rsyslog", "web01", "192.168.10.20")
	nas := e.addKind("synology", "NAS", "192.168.10.30")
	signin := func(account, from string) string {
		return e.sent(nas, `<14>Dec 25 08:00:00 NAS sshd[1]: Accepted password for `+account+` from `+from+` port 51000 ssh2`)
	}
	first := e.notice(finding("run-1", "break_in", "high", e.sent(web, "<14>x: a strange thing happened")))
	e.storyStep()
	got := e.notice(finding("run-2", "data_leaving", "high", signin("svc", "192.168.10.20")))
	if got.Outcome != OutcomeTold || got.Who != "svc" || got.Story != first.Story {
		t.Fatalf("told %+v, the first is %s", got, first.Story)
	}
	e.storyStep()
	if v := p.last(t); v.Story != first.Story || len(v.Steps) != 2 {
		t.Errorf("story %+v", v)
	}
	if got := e.notice(finding("run-3", "malware", "high", signin("carol", "192.168.10.77"))); got.Story == first.Story {
		t.Errorf("from another computer: %+v", got)
	}
}

// Somebody who uses several accounts from one address is one matter: that address, or whose VPN session it was. The rules' incident of
// the sign-in takes it.
func TestSeveralAccountsFromOneAddressAreThatAddress(t *testing.T) {
	t.Run("a computer inside", func(t *testing.T) {
		e, src, p := storyEnv(t)
		got := e.notice(finding("run-1", "takeover", "high", e.sent(src, fortiSignin("anna", "10.0.0.5", true)), e.sent(src, fortiSignin("bob", "10.0.0.5", true))))
		if got.Outcome != OutcomeTold || got.Who != "10.0.0.5" {
			t.Fatalf("told %+v", got)
		}
		e.storyStep()
		if v := p.last(t); v.Account != "" || v.Address != "10.0.0.5" {
			t.Errorf("story of %q at %q", v.Account, v.Address)
		}
	})
	t.Run("a VPN session", func(t *testing.T) {
		e, src, gate, p := vpnEnv(t)
		e.sent(src, fortiNewAdmin("bob", outsider, "helper"))
		e.tunnel(gate, "bob", outsider, vpnPool)
		e.storyStep()
		rules := p.last(t).Story
		got := e.notice(finding("run-1", "data_leaving", "high", e.sent(src, fortiSignin("administrator", vpnPool, true)), e.sent(src, fortiSignin("svc", vpnPool, true))))
		if got.Outcome != OutcomeTold || got.Who != "bob" || got.Story != rules {
			t.Errorf("told %+v, the incident of the sign-in is %s", got, rules)
		}
	})
}

// Two people who came from new places are two incidents of the rules. A finding that is not sure and only sees them together is no third
// one; one that is sure, or shows somebody else as well, is.
func TestPeopleWhoAreInIncidentsAlreadyAreNoNewOne(t *testing.T) {
	from := map[string]string{"anna": "198.51.100.7", "bob": "203.0.113.9", "carol": "10.0.0.7"}
	for _, tt := range []struct {
		level, names, want string
	}{
		{"medium", "anna bob", OutcomeKnown},
		{"high", "anna bob", OutcomeTold},
		{"medium", "anna bob carol", OutcomeTold},
	} {
		t.Run(tt.level+" "+tt.names, func(t *testing.T) {
			e, src, p := storyEnv(t)
			var refs []string
			for _, n := range strings.Fields(tt.names) {
				refs = append(refs, e.sent(src, fortiSignin(n, from[n], true)))
			}
			e.storyStep()
			rules := map[string]bool{}
			for _, v := range p.got {
				rules[v.Story] = true
			}
			if len(rules) != 2 {
				t.Fatalf("%d incidents of the rules: %+v", len(rules), p.got)
			}
			got := e.notice(finding("run-1", "takeover", tt.level, refs...))
			if got.Outcome != tt.want || rules[got.Story] != (tt.want == OutcomeKnown) {
				t.Errorf("told %+v, the rules' are %v", got, rules)
			}
		})
	}
}

// Two people with an incident each both sign in from a third place: that is told, in one incident that shows both.
func TestPeopleWhoAreInIncidentsAlreadyAreNewsFromAnotherPlace(t *testing.T) {
	e, src, p := storyEnv(t)
	e.sent(src, fortiSignin("anna", "203.0.113.7", true))
	e.sent(src, fortiSignin("bob", "203.0.113.8", true))
	e.storyStep()
	n := len(p.got)
	got := e.notice(finding("run-1", "takeover", "medium", e.sent(src, fortiSignin("anna", outsider, true)), e.sent(src, fortiSignin("bob", outsider, true))))
	e.storyStep()
	for _, v := range p.got[n:] {
		if v.Address != outsider || v.Story != got.Story {
			t.Errorf("a story of %q at %s", v.Account, v.Address)
		}
	}
	if got.Outcome != OutcomeTold || len(p.got) == n || len(p.last(t).Steps) != 3 {
		t.Errorf("%+v, %d stories told", got, len(p.got)-n)
	}
}

// Computers that have an open incident each, for a connection to a listed address say: that a doubtful finding sees them too is not news.
func TestComputersThatHaveAnIncidentAlreadyAreNoNewOne(t *testing.T) {
	e, src, _ := storyEnv(t)
	alarmed := map[string]bool{"10.0.0.61": true, "10.0.0.62": true}
	e.svc.cfg.Alarmed = func(_ context.Context, _, address, _ string, _ time.Time) (bool, error) { return alarmed[address], nil }
	both := []string{e.sent(src, fortiUpload("10.0.0.61", "47.91.77.12")), e.sent(src, fortiUpload("10.0.0.62", "47.91.77.45"))}
	if got := e.notice(finding("run-1", "malware", "medium", both...)); got.Outcome != OutcomeKnown {
		t.Errorf("both have one: %+v", got)
	}
	if got := e.notice(finding("run-2", "malware", "medium", both[0])); got.Outcome != OutcomeKnown {
		t.Errorf("one of them: %+v", got)
	}
	if got := e.notice(finding("run-3", "malware", "medium", append(both, e.sent(src, fortiUpload("10.0.0.63", "47.91.77.88")))...)); got.Outcome != OutcomeTold {
		t.Errorf("a third that has none: %+v", got)
	}
	if got := e.notice(finding("run-4", "malware", "high", both...)); got.Outcome != OutcomeTold {
		t.Errorf("a finding that is sure: %+v", got)
	}
}

// Several people at one device are nobody, but the box still tells them apart: what was done about one finding covers no later one that
// shows somebody else, and a yes is about that incident alone.
func TestWhatWasDoneAboutSeveralPeopleCoversNobodyElse(t *testing.T) {
	people := func(e *env, src Source, names ...string) []string {
		var refs []string
		for _, n := range names {
			refs = append(refs, e.sent(src, fortiSignin(n, "10.0.0.5", true)))
		}
		return refs
	}
	t.Run("resolved", func(t *testing.T) {
		e, src, _ := storyEnv(t)
		var done Handled
		e.svc.cfg.Handled = func(context.Context, string) (Handled, error) { return done, nil }
		if got := e.notice(finding("run-1", "takeover", "high", people(e, src, "anna", "bob")...)); got.Who != "10.0.0.5" {
			t.Fatalf("told %+v", got)
		}
		e.storyStep()
		done.Resolved = e.svc.ts()
		e.advance(time.Hour)
		if got := e.notice(finding("run-2", "takeover", "high", people(e, src, "bob", "anna")...)); got.Outcome != OutcomeResolved {
			t.Errorf("the same people: %+v", got)
		}
		if got := e.notice(finding("run-3", "takeover", "high", people(e, src, "bob", "carol")...)); got.Outcome != OutcomeTold {
			t.Errorf("somebody else among them: %+v", got)
		}
	})
	t.Run("a yes", func(t *testing.T) {
		e, src, p := storyEnv(t)
		e.notice(finding("run-1", "takeover", "high", people(e, src, "anna", "bob")...))
		e.storyStep()
		e.yes(p)
		if items, err := e.svc.Known(t.Context()); err != nil || len(items) != 0 {
			t.Errorf("remembered %+v %v", items, err)
		}
	})
	t.Run("a yes about the computer", func(t *testing.T) {
		e, src, p := storyEnv(t)
		e.notice(finding("run-1", "takeover", "high", e.sent(src, fortiUpload("10.0.0.5", "1.1.1.1"))))
		e.storyStep()
		e.yes(p)
		e.advance(10 * 24 * time.Hour)
		if got := e.notice(finding("run-2", "takeover", "high", e.sent(src, fortiUpload("10.0.0.5", "8.8.8.8")))); got.Outcome != OutcomeExpected {
			t.Errorf("the computer: %+v", got)
		}
		if got := e.notice(finding("run-3", "takeover", "high", people(e, src, "anna", "bob")...)); got.Outcome != OutcomeTold {
			t.Errorf("several people at it: %+v", got)
		}
	})
	t.Run("a yes about the device", func(t *testing.T) {
		e, src, p := storyEnv(t)
		e.notice(finding("run-1", "takeover", "high", e.sent(src, "<14>x: something happened")))
		e.storyStep()
		e.yes(p)
		e.advance(10 * 24 * time.Hour)
		if got := e.notice(finding("run-2", "takeover", "high", e.sent(src, "<14>x: something happened again"))); got.Outcome != OutcomeExpected {
			t.Errorf("the device: %+v", got)
		}
		if got := e.notice(finding("run-3", "takeover", "high", people(e, src, "anna", "bob")...)); got.Outcome != OutcomeTold {
			t.Errorf("people on it: %+v", got)
		}
	})
}

// A finding with no person is about the device most of its lines are of, not the one that spoke last.
func TestAFindingIsAboutTheDeviceMostOfItsLinesAreOf(t *testing.T) {
	for _, tt := range []struct {
		name  string
		lines string // f: the firewall, z: the other device; the oldest first
		want  string
	}{
		{"most of the other device, the firewall last", "zzf", "VPN-GW"},
		{"as many of each: the one that spoke last", "zf", "FW-HQ"},
		{"as many of each, the other way round", "fz", "VPN-GW"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			e, src, gate, p := vpnEnv(t)
			var refs []string
			for i, c := range tt.lines {
				of := src
				if c == 'z' {
					of = gate
				}
				refs = append(refs, e.sent(of, fmt.Sprintf("<14>x: something happened %d", i)))
				e.advance(time.Minute)
			}
			got := e.notice(finding("run-1", "break_in", "high", refs...))
			if got.Outcome != OutcomeTold || got.Who != tt.want {
				t.Fatalf("told %+v", got)
			}
			e.storyStep()
			if v := p.last(t); v.Story != got.Story || !strings.HasPrefix(v.Title, tt.want+": ") {
				t.Errorf("story %q", v.Title)
			}
		})
	}
}

// Three medium and, apart from them, five high stories a day: what nobody was sent never takes the room of what is.
func TestTheAIOpensOnlySoManyStoriesADayAtEachLevel(t *testing.T) {
	e, src, _ := storyEnv(t)
	n := 0
	raise := func(level string) Told {
		n++
		got := e.notice(finding(fmt.Sprint("run-", n), "data_leaving", level, e.sent(src, fortiUpload(fmt.Sprintf("10.0.0.%d", n+10), "1.1.1.1"))))
		e.storyStep()
		return got
	}
	for i := range MaxNoticedMedium {
		if got := raise("medium"); got.Outcome != OutcomeTold {
			t.Fatalf("medium %d: %+v", i, got)
		}
	}
	if got := raise("medium"); got.Outcome != OutcomeLimit || got.Story != "" {
		t.Errorf("a fourth medium: %+v", got)
	}
	for i := range MaxNoticedHigh {
		if got := raise("high"); got.Outcome != OutcomeTold {
			t.Fatalf("high %d after three medium: %+v", i, got)
		}
	}
	if got := raise("high"); got.Outcome != OutcomeLimit {
		t.Errorf("a sixth high: %+v", got)
	}
	// A step of a story that is there is no new one.
	ref := e.sent(src, fortiUpload("10.0.0.11", "8.8.8.8"))
	if got := e.notice(finding("run-again", "malware", "high", ref)); got.Outcome != OutcomeTold {
		t.Errorf("a step of the first: %+v", got)
	}
	e.advance(24 * time.Hour)
	if got := raise("medium"); got.Outcome != OutcomeTold {
		t.Errorf("the next day: %+v", got)
	}
}

func TestAFindingWithNoLineKeptIsNotWritten(t *testing.T) {
	e, src, _ := storyEnv(t)
	a := e.sent(src, fortiUpload("10.0.0.5", "1.1.1.1"))
	for _, refs := range [][]string{nil, {"junk"}, {"99." + src.ID + ".1"}} {
		if got := e.notice(finding("run-1", "data_leaving", "high", refs...)); got.Outcome != OutcomeNoLine {
			t.Errorf("%v: %+v", refs, got)
		}
	}
	e.advance(31 * 24 * time.Hour)
	if got := e.notice(finding("run-2", "data_leaving", "high", a)); got.Outcome != OutcomeNoLine {
		t.Errorf("past its time: %+v", got)
	}
	if n := count(t, e.vol, `SELECT count(*) FROM logs_sec_events WHERE type = 'noticed'`); n != 0 {
		t.Errorf("%d rows", n)
	}
	if _, err := e.svc.Notice(t.Context(), finding("run-3", "policy", "medium", a)); err == nil {
		t.Error("a note cannot become a story")
	}
}

func TestLinesOfACheckGoToItsStoryOrNowhere(t *testing.T) {
	e, src, p := storyEnv(t)
	signin := e.sent(src, fortiSignin("admin", outsider, true))
	e.storyStep()
	id := p.last(t).Story
	up := e.sent(src, fortiUpload("10.0.0.5", "1.1.1.1"))
	got := e.notice(Finding{Run: "run-2", Story: id, Refs: []string{up}})
	if got.Outcome != OutcomeTold || got.Story != id {
		t.Fatalf("%+v", got)
	}
	e.storyStep()
	v := p.last(t)
	if v.Story != id || len(v.Steps) != 2 || v.Steps[1].Line != up || v.Steps[1].Level != "" {
		t.Errorf("steps %+v", v.Steps)
	}
	if got := e.notice(Finding{Run: "run-3", Story: "st-gone-a9", Refs: []string{signin}}); got.Outcome != OutcomeNoLine {
		t.Errorf("a story that is gone: %+v", got)
	}
}

func TestAFindingBecomesOneStepForEachOfAtMostThreeSources(t *testing.T) {
	e, src, p := storyEnv(t)
	var refs []string
	for i, s := range []Source{src, e.addKind("linux-rsyslog", "SRV-1", "192.168.10.2"), e.addKind("linux-rsyslog", "SRV-2", "192.168.10.3"),
		e.addKind("linux-rsyslog", "SRV-3", "192.168.10.4")} {
		e.advance(time.Minute)
		refs = append(refs, e.sent(s, fmt.Sprintf("<134>Dec 10 01:00:00 host app[%d]: something odd happened", i)))
	}
	got := e.notice(finding("run-1", "malware", "medium", refs...))
	if got.Who != "SRV-3" {
		t.Fatalf("who %q", got.Who)
	}
	e.storyStep()
	v := p.last(t)
	if v.Story != got.Story || len(v.Steps) != 3 || !strings.HasPrefix(v.Title, "SRV-3: ") || !strings.Contains(v.What, "4 lines of SRV-3") {
		t.Errorf("story %+v", v)
	}
}

// A browser's name, a message and a comment are written by whoever talks to the device: an account or an address among their words is
// never whom a finding is about.
func TestWhomAFindingIsAboutIsNeverTakenFromTheWordsOfALine(t *testing.T) {
	e, src, p := storyEnv(t)
	ref := e.sent(src, fortiSignin("jonas", outsider, true)+` agent="Mozilla/5.0 (admin from 10.0.0.5) user=admin srcip=10.0.0.5"`)
	got := e.notice(finding("run-1", "takeover", "high", ref))
	e.storyStep()
	if v := p.last(t); got.Who != "jonas" || v.Account != "jonas" || v.Address != outsider {
		t.Fatalf("told %+v; the story is of %q at %q", got, v.Account, v.Address)
	}
}
