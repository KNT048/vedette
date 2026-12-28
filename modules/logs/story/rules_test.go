package story

import (
	"strings"
	"testing"

	"github.com/knt048/vedette/modules/logs/signature"
)

type ruleCase struct {
	name  string
	world func(b *box)
	rows  []Row
	level Level  // the worst story; LevelNone: nothing but the diary
	title string // a part of its title
	ask   string // the kind of the open question, "" for none
}

func runRules(t *testing.T, cases []ruleCase) {
	t.Helper()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := newSite(t)
			if c.world != nil {
				c.world(s.w)
			}
			s.feed(c.rows...)
			if got := s.worst(); got != c.level {
				t.Fatalf("level = %q, want %q; stories: %v", got, c.level, titles(s.all()))
			}
			var top *Story
			for _, st := range s.all() {
				if top == nil || st.Level > top.Level {
					top = st
				}
			}
			ask := ""
			for _, st := range s.all() {
				if st.Question != nil {
					ask = st.Question.Kind
				}
			}
			if ask != c.ask {
				t.Errorf("question = %q, want %q; stories: %v", ask, c.ask, titles(s.all()))
			}
			if c.title != "" && !strings.Contains(top.Title, c.title) {
				t.Errorf("title = %q, want it to say %q", top.Title, c.title)
			}
		})
	}
}

const (
	outside  = "203.0.113.7"
	outside2 = "198.51.100.9"
	inside   = "192.168.1.20"
	inside2  = "192.168.1.30"
)

func TestGuessingThatGotIn(t *testing.T) {
	runRules(t, []ruleCase{
		{name: "from the internet to the administrator", level: LevelCritical, title: "Someone got into fw from the internet", ask: AskSignin,
			rows: []Row{refused(0, "fw", "admin", "admin", outside, 5), accepted(mins(2), "fw", "admin", "admin", outside, 5)}},
		{name: "four wrong passwords and then the right one from a known address is a typing mistake", level: LevelMedium, ask: AskSignin,
			world: func(b *box) {
				b.seen(HabitUse{Kind: HabitPair, Who: "admin@fw", Value: outside, At: t0.Add(-days(9))})
			},
			rows: []Row{refused(0, "fw", "admin", "admin", outside, 4), accepted(mins(2), "fw", "admin", "admin", outside, 4)}},
		{name: "a user who mistypes from inside", level: LevelMedium, title: "keep trying wrong passwords",
			rows: []Row{refused(0, "srv", "server", "anna", inside, 6), accepted(mins(2), "srv", "server", "anna", inside, 6)},
			world: func(b *box) {
				b.seen(HabitUse{Kind: HabitPair, Who: "anna@srv", Value: inside, At: t0.Add(-days(20))})
			}},
		{name: "from inside at an address new for the account", level: LevelHigh, title: "Someone got into srv by guessing",
			rows: []Row{refused(0, "srv", "server", "anna", inside, 6), accepted(mins(2), "srv", "server", "anna", inside, 6)}},
		{name: "from inside in the first week of a source an address is not new", level: LevelMedium, title: "keep trying",
			world: func(b *box) { b.sources["srv"] = SourceInfo{Name: "srv", Since: t0.Add(-days(2))} },
			rows:  []Row{refused(0, "srv", "server", "anna", inside, 6), accepted(mins(2), "srv", "server", "anna", inside, 6)}},
		{name: "behind an address that hides many people the account counts", level: LevelHigh, title: "Someone got into fw",
			world: func(b *box) { b.shared[ip("192.168.1.1")] = true },
			rows:  []Row{refused(0, "fw", "admin", "admin", "192.168.1.1", 40), accepted(mins(2), "fw", "admin", "admin", "192.168.1.1", 40)}},
		{name: "an ordinary pair that mistyped is told to nobody", level: LevelMedium,
			world: func(b *box) {
				b.seen(HabitUse{Kind: HabitAdmin, Who: "admin@fw", Value: outside, At: t0.Add(-days(9)), Flags: HabitYes})
			},
			rows: []Row{refused(0, "fw", "admin", "admin", outside, 5), accepted(mins(2), "fw", "admin", "admin", outside, 5)}},
		{name: "one guess every thirteen minutes then in", level: LevelHigh, ask: AskSignin,
			rows: []Row{func() Row {
				r := accepted(hour(9), "srv", "server", "anna", outside, 0)
				r.RefusedAddrDay = 41
				return r
			}()}},
		{name: "forty addresses then one gets in", level: LevelHigh, ask: AskSignin,
			rows: []Row{func() Row {
				r := accepted(hour(1), "srv", "server", "anna", outside, 0)
				r.RefusedWhoDay = 40
				return r
			}()}},
		{name: "three refusals from the address of a known sign-in are nothing", level: LevelNone,
			world: func(b *box) {
				b.seen(HabitUse{Kind: HabitPair, Who: "anna@srv", Value: outside, At: t0.Add(-days(9))})
				b.cameFrom("anna", outside, t0.Add(-days(9)))
			},
			rows: []Row{func() Row {
				r := accepted(hour(1), "srv", "server", "anna", outside, 0)
				r.RefusedAddrDay = 3
				return r
			}()}},
		{name: "one address of an IPv6 /64 after another is one guesser", level: LevelCritical, ask: AskSignin,
			rows: []Row{
				refused(0, "fw", "admin", "root", "2001:db8:1:2::a", 3), refused(mins(1), "fw", "admin", "root", "2001:db8:1:2::b", 2),
				accepted(mins(2), "fw", "admin", "root", "2001:db8:1:2::c", 5),
			}},
	})
}

func TestAdministratorFromTheInternet(t *testing.T) {
	yes := func(b *box) {
		b.seen(HabitUse{Kind: HabitAdmin, Who: "admin@fw", Value: outside, At: t0.Add(-days(1)), Flags: HabitYes})
	}
	seen := func(flags int, ago ...int) func(*box) {
		return func(b *box) {
			for _, d := range ago {
				b.seen(HabitUse{Kind: HabitAdmin, Who: "admin@fw", Value: outside, At: t0.Add(-days(d)), Flags: flags})
			}
		}
	}
	rows := []Row{accepted(0, "fw", "admin", "admin", outside, 0)}
	runRules(t, []ruleCase{
		{name: "asks", rows: rows, level: LevelMedium, ask: AskSignin, title: "Administrator admin signed in to fw from the internet"},
		{name: "on a device with a flaw under attack it is high", rows: rows, level: LevelHigh, ask: AskSignin,
			world: func(b *box) { s := b.sources["fw"]; s.AtRisk = true; b.sources["fw"] = s }},
		{name: "after a yes it is ordinary", rows: rows, world: yes},
		{name: "seen on three days a week apart it is ordinary", rows: rows, world: seen(0, 10, 5, 1)},
		{name: "seen on three days in a row it still asks", rows: rows, world: seen(0, 3, 2, 1), level: LevelMedium, ask: AskSignin},
		{name: "seen in a high story it still asks", rows: rows, world: seen(HabitInHigh, 10, 5, 1), level: LevelMedium, ask: AskSignin},
		{name: "after a no it still asks", rows: rows, world: seen(HabitNo, 10, 5, 1), level: LevelMedium, ask: AskSignin},
		{name: "a source that is still learning does not ask", rows: rows, level: LevelMedium,
			world: func(b *box) { b.sources["fw"] = SourceInfo{Name: "fw", Since: t0.Add(-days(2))} }},
		{name: "from inside it is only the diary", rows: []Row{accepted(0, "fw", "admin", "admin", inside, 0)}},
	})
}

func TestAStrangeSignIn(t *testing.T) {
	const elsewhere, sameProvider = "95.1.2.3", "203.10.9.8" // the provider of outside
	was := func(who, from string, daysAgo int) func(*box) {
		return func(b *box) { b.cameFrom(who, from, t0.Add(-days(daysAgo))) }
	}
	both := func(fs ...func(*box)) func(*box) {
		return func(b *box) {
			for _, f := range fs {
				f(b)
			}
		}
	}
	vpn := []Row{accepted(0, "fw", "vpn", "anna", outside, 0)}
	learning := func(b *box) { b.sources["fw"] = SourceInfo{Name: "fw", Since: t0.Add(-days(2))} }
	runRules(t, []ruleCase{
		{name: "from where nobody here ever came from", rows: vpn, world: was("anna", elsewhere, 9), level: LevelMedium, ask: AskSignin, title: "from a new place"},
		{name: "from where the account came before", rows: vpn, world: was("anna", outside, 9)},
		{name: "from another block of a provider that is in use here", rows: vpn, world: both(was("anna", elsewhere, 9), was("ben", sameProvider, 3))},
		{name: "the first sign-in of an account from outside", rows: vpn, world: was("ben", sameProvider, 3), level: LevelMedium, ask: AskSignin, title: "for the first time"},
		{name: "an account not used from outside for a month", rows: vpn, world: both(was("anna", sameProvider, 40), was("ben", sameProvider, 3)), level: LevelMedium,
			ask: AskSignin, title: "after a long time"},
		{name: "the same for two weeks", rows: vpn, world: both(was("anna", sameProvider, 14), was("ben", sameProvider, 3))},
		{name: "a shared address is nobody's place", rows: vpn, world: func(b *box) { b.shared[ip(outside)] = true }},
		{name: "an account people use with their own keys comes from anywhere", rows: []Row{accepted(0, "srv", "server", "git", outside, 0)}},
		{name: "a source still learning", rows: vpn, world: both(was("anna", elsewhere, 9), learning)},
		{name: "another account of the same visitor", level: LevelCritical, world: was("anna", elsewhere, 9), ask: AskSignin, title: "and then with another account",
			rows: []Row{accepted(0, "fw", "vpn", "anna", outside, 0), accepted(mins(5), "srv", "server", "root", outside, 0)}},
	})
	t.Run("another account from the address of a serious incident", func(t *testing.T) {
		s := newSite(t)
		was("anna", sameProvider, 9)(s.w)
		was("ben", sameProvider, 9)(s.w)
		s.feed(accepted(0, "fw", "vpn", "anna", outside, 0), change(mins(1), "fw", signature.EventAccountAdded, "anna", outside, "ops"))
		s.feed(accepted(days(5), "fw", "vpn", "ben", outside, 0))
		all := s.all()
		if last := all[len(all)-1]; len(all) != 2 || last.Level != LevelMedium || last.Question == nil || !strings.Contains(last.Title, "ben signed in to fw from the address of an earlier incident") {
			t.Fatalf("%v", titles(all))
		}
	})
	t.Run("where people with their own keys come from says nothing about the site", func(t *testing.T) {
		s := newSite(t)
		was("anna", elsewhere, 2)(s.w)
		s.feed(accepted(0, "srv", "server", "git", outside, 0), accepted(hour(1), "fw", "vpn", "anna", sameProvider, 0))
		if got := s.only(); !strings.Contains(got.Title, "from a new place") {
			t.Fatalf("%q", got.Title)
		}
	})
}

func TestSensitiveChanges(t *testing.T) {
	admin := accepted(0, "fw", "admin", "admin", inside, 0)
	in := func(typ, object string) Row { return change(mins(3), "fw", typ, "admin", inside, object) }
	added := in(signature.EventAccountAdded, "backupadmin")
	added.Admin = true
	plain := in(signature.EventAccountAdded, "newstaff")
	cleared := in(signature.EventLoggingOff, "")
	cleared.Action = signature.ActionCleared
	runRules(t, []ruleCase{
		{name: "a new administrator from inside", rows: []Row{admin, added}, level: LevelHigh, title: "admin added an administrator on fw"},
		{name: "a plain account from inside is the diary", rows: []Row{admin, plain}},
		{name: "a plain account from the internet", level: LevelCritical,
			rows: []Row{change(0, "fw", signature.EventAccountAdded, "admin", outside, "newstaff")}},
		{name: "logs cleared from inside", rows: []Row{admin, cleared}, level: LevelHigh, title: "admin deleted the logs on fw"},
		{name: "a setting changed from inside is the diary", rows: []Row{admin, in(signature.EventSettings, "ntp")}},
		{name: "access opened from inside", rows: []Row{admin, in(signature.EventAccessOpened, "port 3389")}, level: LevelMedium},
		{name: "two kinds of sensitive change", level: LevelHigh,
			rows: []Row{admin, in(signature.EventScriptAdded, "nightly"), in(signature.EventMgmtChanged, "dns")}},
		{name: "one scheduled script is the diary", rows: []Row{admin, in(signature.EventScriptAdded, "nightly")}},
		{name: "settings downloaded the first time", rows: []Row{admin, in(signature.EventConfigExported, "")}, level: LevelMedium},
		{name: "settings downloaded by the nightly job", rows: []Row{admin, in(signature.EventConfigExported, "")},
			world: func(b *box) {
				b.seen(HabitUse{Kind: HabitExport, Who: "admin@fw", Value: inside, At: t0.Add(-days(1))})
			}},
		{name: "a change from a computer under an open alarm", level: LevelCritical,
			world: func(b *box) { b.alarmed[ip(inside)] = true }, rows: []Row{admin, added}},
		{name: "a second change of a story that became high is not critical for that", level: LevelHigh,
			rows: []Row{admin, added, change(mins(5), "fw", signature.EventAccessOpened, "admin", inside, "x")}},
		{name: "a change after a guessed password", level: LevelCritical, ask: AskSignin,
			rows: []Row{
				refused(0, "fw", "admin", "admin", outside, 6), accepted(mins(1), "fw", "admin", "admin", outside, 6),
				change(mins(3), "fw", signature.EventSettings, "admin", outside, "ntp"),
			}},
	})
}
