package story

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/modules/logs/signature"
)

// noticed is what the AI noticed in a line of a source, about an account and an address ("" none).
func noticed(at time.Duration, source, what string, lv Level, who, from string) Row {
	r := account(row(at, source, RowNoticed), who)
	r.From = ip(from)
	r.Noticed = &Noticed{What: what, Level: lv, Run: "run-1", Lines: 3, About: source}
	return r
}

// belongs is a line that a check of the AI says belongs to a story.
func belongs(at time.Duration, source, story string) Row {
	r := row(at, source, RowNoticed)
	r.Noticed = &Noticed{Story: story, Run: "run-2", Lines: 1, About: source}
	return r
}

func noticedAnswer(at time.Duration, story, value string) Row {
	r := row(at, "fw", RowAnswer)
	r.Answer = &Answer{Story: story, Value: value, By: "admin@acme.example", Asked: AskNoticed}
	return r
}

const adminAway = "203.0.113.50"

func TestWhatIsNoticedOpensAStoryInTheWordsOfTheBox(t *testing.T) {
	for what, title := range map[string]string{
		"break_in":     "anna: somebody may have broken in (noticed by the AI)",
		"takeover":     "anna: an account may have been taken over (noticed by the AI)",
		"data_leaving": "anna: files may be leaving the network (noticed by the AI)",
		"malware":      "anna: a harmful program may be running (noticed by the AI)",
		"logging_off":  "anna: logging may have been switched off (noticed by the AI)",
	} {
		t.Run(what, func(t *testing.T) {
			s := newSite(t).feed(noticed(0, "srv", what, LevelHigh, "anna", "10.0.0.5")).only()
			if s.Title != title || s.Level != LevelHigh || s.Kind != KindActor || s.Account != "anna" || s.Address != ip("10.0.0.5") {
				t.Errorf("story %q level %v %v %v", s.Title, s.Level, s.Account, s.Address)
			}
			if s.What != "The AI read 3 lines of srv and thinks so. No rule confirms it, and it can be wrong." {
				t.Errorf("what %q", s.What)
			}
			if n := len(strings.Split(s.Action, "\n")); n < 1 || n > 3 {
				t.Errorf("%d lines to do: %q", n, s.Action)
			}
			if len(s.Steps) != 1 || !strings.HasPrefix(s.Steps[0].Text, "Noticed by the AI") || !strings.Contains(s.Steps[0].Text, "srv") {
				t.Errorf("steps %+v", s.Steps)
			}
			if s.State.GotIn || s.State.Public || s.State.NewPlace != "" {
				t.Errorf("state %+v", s.State)
			}
			if q := s.Question; q == nil || q.Kind != AskNoticed || q.What != what || q.Account != "anna" {
				t.Errorf("question %+v", s.Question)
			}
		})
	}
}

func TestNoticedWithoutAPersonIsAboutTheSource(t *testing.T) {
	s := newSite(t)
	a := noticed(0, "nas", "data_leaving", LevelMedium, "", "")
	b := noticed(mins(5), "fw", "data_leaving", LevelMedium, "", "")
	b.Noticed.About = "nas"
	got := s.feed(a, b).only()
	if got.Title != "nas: files may be leaving the network (noticed by the AI)" {
		t.Errorf("title %q", got.Title)
	}
	if len(got.Steps) != 2 || got.Account != "" || got.Address.IsValid() {
		t.Errorf("steps %+v account %q", got.Steps, got.Account)
	}
}

func TestNoticedJoinsTheStoryOfThePersonForThreeDays(t *testing.T) {
	s := newSite(t).feed(noticed(0, "srv", "data_leaving", LevelMedium, "anna", ""))
	s.feed(noticed(days(2), "srv", "data_leaving", LevelMedium, "anna", ""))
	if got := s.only(); len(got.Steps) != 1 || got.Steps[0].N != 2 {
		t.Fatalf("steps %+v", got.Steps)
	}
	s.feed(noticed(days(6), "srv", "data_leaving", LevelMedium, "anna", ""))
	if all := s.all(); len(all) != 2 {
		t.Errorf("after four quiet days a new story: %v", titles(all))
	}
}

// The rules told that somebody came from a new place; what is noticed about them on other devices is part of it, not a second incident.
func TestAFindingAboutAnAccountJoinsTheStoryOfItsSignIn(t *testing.T) {
	for _, tt := range []struct {
		name, who, source string
		from              string // of the finding
		joins             bool
	}{
		{"on another device, from nowhere it says", "anna", "srv", "", true},
		{"from a computer inside", "anna", "srv", "10.0.0.5", true},
		{"from the same address", "anna", "srv", adminAway, true},
		{"from another address of the internet", "anna", "srv", "198.51.100.66", false},
		{"somebody else", "bob", "srv", "", false},
		{"a name that every device has, on another device", "admin", "srv", "", false},
		{"a name that every device has, on the same device", "admin", "fw", "", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			signedIn := "anna"
			if tt.who == "admin" {
				signedIn = "admin"
			}
			s := newSite(t).feed(accepted(0, "fw", signature.ClassAdmin, signedIn, adminAway, 0))
			rules := s.only()
			// The rows of one finding stay together, also those of a device the story has not seen.
			finding := noticed(mins(20), tt.source, "takeover", LevelHigh, tt.who, tt.from)
			other := noticed(mins(10), "nas", "takeover", LevelHigh, tt.who, tt.from)
			other.Noticed.About = tt.source
			s.feed(finding, other)
			want := 2
			if tt.joins {
				want = 1
			}
			all := s.all()
			if len(all) != want {
				t.Fatalf("%d stories, want %d: %v", len(all), want, titles(all))
			}
			got := s.stories[rules.ID]
			if got.Title != rules.Title || tt.joins != (got.Level == LevelHigh) || tt.joins != (len(got.Steps) == len(rules.Steps)+2) {
				t.Errorf("story %q, level %v, %d steps", got.Title, got.Level, len(got.Steps))
			}
		})
	}
}

// An administrator and the account they added are one incident, whoever of them the lines of a finding name. Somebody who is in no
// incident or in another one, or an address the incident does not know, makes it a matter of its own.
func TestAFindingAboutSeveralPeopleJoinsTheOneStoryTheyAreAllIn(t *testing.T) {
	const elsewhere, later = "from 198.51.100.66", "198.51.100.44"
	for name, c := range map[string]struct {
		what  string
		shows []string
		joins bool
		tell  bool
	}{
		"both of them":               {"takeover", []string{"account admin", "account ops", "from " + adminAway}, true, false},
		"both, and files leave":      {"data_leaving", []string{"account admin", "account ops", "from " + adminAway}, true, true},
		"both, no address":           {"takeover", []string{"account admin", "account ops"}, true, false},
		"both, where one came later": {"takeover", []string{"account admin", "account ops", "from " + later}, true, false},
		"both, from another address": {"takeover", []string{"account admin", "account ops", elsewhere}, false, false},
		"somebody who is in none":    {"takeover", []string{"account admin", "account carol"}, false, false},
		"somebody in another one":    {"takeover", []string{"account admin", "account bob"}, false, false},
		"nobody":                     {"takeover", nil, false, false},
	} {
		t.Run(name, func(t *testing.T) {
			s := newSite(t).feed(accepted(0, "fw", signature.ClassAdmin, "admin", adminAway, 0),
				change(mins(2), "fw", signature.EventAccountAdded, "admin", adminAway, "ops"),
				accepted(mins(4), "fw", signature.ClassAdmin, "ops", later, 0),
				accepted(mins(3), "srv", signature.ClassAdmin, "bob", "203.0.113.77", 0))
			before := s.all()
			row := noticed(mins(10), "fw", c.what, LevelHigh, "", "")
			row.Noticed.Shows = c.shows
			s.feed(row)
			all := s.all()
			if got := len(all) == len(before); got != c.joins {
				t.Fatalf("joins %v, want %v: %v", got, c.joins, titles(all))
			}
			if !c.joins {
				return
			}
			for _, x := range all {
				if x.Account != "admin" {
					continue
				}
				if last := x.Steps[len(x.Steps)-1]; x.Level != LevelCritical || last.Type != RowNoticed || last.Tell != c.tell {
					t.Errorf("level %v, step %+v", x.Level, last)
				}
			}
		})
	}
}

// A story of the rules that the AI makes more serious keeps the rules' words and says who raised it and why; once the rules see it as
// that serious themselves, or a person does, it says so no more.
func TestAStoryOfTheRulesSaysWhenTheAIRaisedIt(t *testing.T) {
	s := newSite(t).feed(accepted(0, "fw", signature.ClassAdmin, "anna", adminAway, 0))
	rules := s.only()
	s.feed(noticed(mins(10), "srv", "malware", LevelMedium, "anna", ""))
	if got := s.only(); got.What != rules.What || got.Level != rules.Level {
		t.Errorf("a finding of the same level says %q", got.What)
	}
	s.feed(noticed(mins(20), "srv", "takeover", LevelHigh, "anna", ""), noticed(mins(25), "srv", "data_leaving", LevelMedium, "anna", ""))
	want := rules.What + " The AI raised this to high: it thinks that an account may have been taken over. No rule confirms it, and it can be wrong."
	raised := s.only()
	if raised.Title != rules.Title || raised.Level != LevelHigh || raised.What != want {
		t.Errorf("story %q at %v says %q", raised.Title, raised.Level, raised.What)
	}
	s.feed(change(mins(30), "fw", signature.EventLoggingOff, "anna", adminAway, ""))
	if got := s.only(); got.Level < LevelHigh || strings.Contains(got.What, "The AI") {
		t.Errorf("the rules at %v say %q", got.Level, got.What)
	}
}

// Of several live stories about the account a finding joins the latest, whatever order they are kept in.
// The lines of a break-in are read after it: what came from the address a VPN had given somebody is theirs, also when they are gone and when
// the address is somebody else's by then.
func TestWhatCameThroughAVPNIsOfItsPersonAfterTheSession(t *testing.T) {
	const pool = "10.8.0.5"
	vpn := func(at time.Duration, who, from string) Row {
		r := accepted(at, "fw", "vpn", who, from, 6)
		r.Assigned = ip(pool)
		return r
	}
	out := account(row(mins(8), "fw", signature.EventSignout), "anna")
	out.From = ip(outside)
	for name, c := range map[string]struct {
		later []Row
		at    time.Duration
		joins string // the address of the story it joins, "" none
	}{
		"they are gone":                     {[]Row{out}, mins(6), outside},
		"after they left":                   {[]Row{out}, mins(20), ""},
		"they signed in again":              {[]Row{vpn(mins(30), "anna", outside)}, mins(6), outside},
		"before they came":                  {[]Row{out}, -hour(2), ""},
		"somebody else has it now":          {[]Row{out, vpn(mins(30), "ben", outside2)}, mins(6), outside},
		"a line of somebody else's session": {[]Row{out, vpn(mins(30), "ben", outside2)}, mins(35), outside2},
		"of the second of three":            {[]Row{out, vpn(mins(30), "ben", outside2), vpn(mins(60), "carol", "192.0.2.44")}, mins(35), outside2},
		"given on without a sign-out":       {[]Row{vpn(mins(30), "ben", outside2)}, mins(20), outside},
	} {
		t.Run(name, func(t *testing.T) {
			s := newSite(t).feed(refused(-mins(1), "fw", "vpn", "anna", outside, 6), vpn(0, "anna", outside),
				change(mins(5), "srv", signature.EventScriptAdded, "root", pool, "x"))
			s.feed(c.later...)
			before := len(s.all())
			s.feed(noticed(c.at, "nas", "data_leaving", LevelHigh, "", pool))
			all := s.all()
			if (len(all) == before) != (c.joins != "") {
				t.Fatalf("%d stories, then %d: %v", before, len(all), titles(all))
			}
			for _, st := range all {
				has := slices.ContainsFunc(st.Steps, func(x Step) bool { return x.Type == RowNoticed })
				if c.joins != "" && has != (st.Address.String() == c.joins) {
					t.Errorf("the finding is in the story of %v: %v", st.Address, has)
				}
			}
		})
	}
}

// A story takes its name from the last account that mattered. A finding about another one of its accounts belongs to it all the same.
func TestAFindingAboutAnyAccountOfAStoryJoinsIt(t *testing.T) {
	s := newSite(t).feed(refused(0, "fw", signature.ClassAdmin, "anna", adminAway, 6), accepted(mins(1), "fw", signature.ClassAdmin, "anna", adminAway, 6),
		change(mins(2), "fw", signature.EventAccountAdded, "anna", adminAway, "svc"), change(mins(4), "fw", signature.EventLoggingOff, "svc", adminAway, ""))
	st := s.person()
	if signature.NormAccount(st.Account) == "anna" {
		t.Fatalf("the story is still of %q: this tests nothing", st.Account)
	}
	before := len(s.all())
	s.feed(noticed(mins(9), "srv", "data_leaving", LevelHigh, "anna", ""))
	if all := s.all(); len(all) != before {
		t.Errorf("a story of its own: %v", titles(all))
	}
	s.feed(noticed(mins(10), "srv", "data_leaving", LevelHigh, "carol", ""))
	if all := s.all(); len(all) != before+1 {
		t.Errorf("somebody else joined: %v", titles(all))
	}
}

// What raised a story stays its reason: a later finding that is less sure does not take its place.
func TestTheReasonAStoryWasRaisedIsTheFindingThatRaisedIt(t *testing.T) {
	s := newSite(t).feed(accepted(0, "fw", signature.ClassAdmin, "anna", adminAway, 0),
		noticed(mins(5), "fw", "takeover", LevelHigh, "anna", adminAway),
		noticed(mins(9), "srv", "data_leaving", LevelMedium, "anna", adminAway))
	got := s.only()
	if got.State.Raised != "takeover" || got.Level != LevelHigh {
		t.Errorf("raised by %q to %v", got.State.Raised, got.Level)
	}
}

// People who are in incidents already are so only at the places those incidents know.
func TestPeopleAreInTheirStoriesAtTheAddressesThoseKnow(t *testing.T) {
	const second = "198.51.100.44"
	s := newSite(t).feed(accepted(0, "fw", signature.ClassAdmin, "anna", adminAway, 0), accepted(mins(1), "fw", signature.ClassAdmin, "bob", second, 0))
	for from, want := range map[string]bool{adminAway: true, second: true, "198.51.100.66": false} {
		r := noticed(mins(5), "fw", "takeover", LevelMedium, "", "")
		r.Noticed.Shows = []string{ShowsAccount + "anna", ShowsAccount + "bob", ShowsFrom + from}
		if _, all := s.e.AllInStories(s.w, []string{"anna", "bob"}, r); all != want {
			t.Errorf("from %s: %v", from, all)
		}
	}
}

func TestAFindingJoinsTheLatestStoryOfItsAccount(t *testing.T) {
	for range 20 {
		s := newSite(t)
		for i, from := range []string{adminAway, "198.51.100.66", "192.0.2.77"} {
			s.feed(accepted(hour(i), "fw", signature.ClassAdmin, "anna", from, 0))
		}
		if all := s.all(); len(all) != 3 {
			t.Fatalf("stories %v", titles(all))
		}
		s.feed(noticed(hour(3), "srv", "takeover", LevelHigh, "anna", ""))
		all := s.all()
		if len(all) != 3 || all[2].Level != LevelHigh || all[0].Level == LevelHigh || all[1].Level == LevelHigh {
			t.Fatalf("stories %v", titles(all))
		}
	}
}

func TestTheStepKeyHoldsWhatAndWho(t *testing.T) {
	s := newSite(t).feed(noticed(0, "srv", "data_leaving", LevelMedium, "anna", ""), noticed(mins(1), "srv", "malware", LevelMedium, "anna", ""))
	if got := s.only(); len(got.Steps) != 2 {
		t.Errorf("two kinds are two steps: %+v", got.Steps)
	}
}

func TestNoticedIsToldWhateverTheAgeOfItsLine(t *testing.T) {
	s := newSite(t)
	r := noticed(0, "srv", "takeover", LevelHigh, "anna", "")
	r.ID, r.Seq = 1, 1
	if err := s.e.Step(s.w, r, t0.Add(days(3))); err != nil {
		t.Fatal(err)
	}
	c := s.take()
	if len(c.Stories) != 1 || c.Stories[0].Quiet || c.Stories[0].Rose != LevelHigh {
		t.Errorf("stories %+v", c.Stories)
	}
}

func TestAStepNoticedOnAStoryThatWasToldIsTold(t *testing.T) {
	s := newSite(t).feed(accepted(0, "fw", signature.ClassAdmin, "admin", adminAway, 0),
		change(mins(2), "fw", signature.EventLoggingOff, "admin", adminAway, ""))
	story := s.person()
	if story.Level != LevelCritical {
		t.Fatalf("level %v", story.Level)
	}
	s.feed(noticed(mins(5), "srv", "data_leaving", LevelMedium, "admin", adminAway))
	got := s.person()
	if got.ID != story.ID || got.Level != story.Level || got.Title != story.Title {
		t.Errorf("story %q %v, was %q %v", got.Title, got.Level, story.Title, story.Level)
	}
	last := got.Steps[len(got.Steps)-1]
	if last.Type != RowNoticed || !last.Tell {
		t.Errorf("step %+v", last)
	}
}

// A finding that is not sure sends nobody a message, whatever incident it joins; only a critical one says everything new.
func TestADoubtfulFindingIsToldByItselfOnlyInACriticalStory(t *testing.T) {
	for level, tell := range map[Level]bool{LevelMedium: false, LevelHigh: true} {
		s := newSite(t).feed(accepted(0, "fw", signature.ClassAdmin, "admin", adminAway, 0))
		if s.person().Level != LevelMedium {
			t.Fatalf("level %v", s.person().Level)
		}
		s.feed(noticed(mins(5), "srv", "data_leaving", level, "admin", adminAway))
		if got := s.person(); got.Steps[len(got.Steps)-1].Tell != tell {
			t.Errorf("a finding at %v: %+v", level, got.Steps[len(got.Steps)-1])
		}
	}
}

func TestAnAILevelNeverMakesASignInSuspicious(t *testing.T) {
	s := newSite(t).feed(accepted(0, "fw", signature.ClassAdmin, "admin", adminAway, 0),
		noticed(mins(5), "fw", "takeover", LevelHigh, "admin", adminAway))
	if got := s.person(); got.Level != LevelHigh {
		t.Fatalf("level %v", got.Level)
	}
	if h, _ := s.w.Habit(HabitAdmin, "admin@fw", adminAway); h.Flags&HabitInHigh != 0 {
		t.Errorf("the pair is marked by a finding: %+v", h)
	}
	// The rules reach high by themselves: then it is.
	s.feed(change(mins(6), "fw", signature.EventLoggingOff, "admin", adminAway, ""))
	if h, _ := s.w.Habit(HabitAdmin, "admin@fw", adminAway); h.Flags&HabitInHigh == 0 {
		t.Errorf("the pair is not marked by the rules: %+v", h)
	}
}

// What the AI noticed puts no address and nobody in doubt, not even when the rules make the same story serious later.
func TestWhatIsNoticedPutsNobodyInDoubt(t *testing.T) {
	s := newSite(t).feed(noticed(0, "fw", "takeover", LevelHigh, "bob", outside))
	blamed := func(addr string) bool {
		h, _ := s.w.Habit(HabitBlamed, addr, "")
		return h.Flags&HabitInHigh != 0
	}
	if blamed(outside) {
		t.Error("a finding alone puts its address in doubt")
	}
	s = newSite(t).feed(noticed(0, "fw", "takeover", LevelMedium, "bob", adminAway))
	also := belongs(mins(1), "fw", s.only().ID)
	also.From = ip(outside)
	s.feed(also, change(mins(2), "fw", signature.EventLoggingOff, "bob", adminAway, ""))
	if st := s.only(); st.Level < LevelHigh || !blamed(adminAway) || blamed(outside) {
		t.Errorf("level %v, the address of the rules' step in doubt %t, that of the finding %t", st.Level, blamed(adminAway), blamed(outside))
	}
}

func TestAnAILevelIsNoAlarmForAnotherStory(t *testing.T) {
	// A story of the rules at medium that a finding raises to high holds a computer: a change from that computer by somebody else is
	// not critical for it, as it would be if the rules had raised the story.
	run := func(raise Row) Level {
		s := newSite(t)
		first := change(0, "fw", signature.EventAccessOpened, "bob", "10.0.0.9", "vpn")
		first.ID, first.Seq = 1, 1
		other := change(mins(2), "nas", signature.EventAccessOpened, "dave", "10.0.0.5", "share")
		other.ID, other.Seq = 3, 3
		raise.ID, raise.Seq = 2, 2
		if raise.Noticed != nil {
			raise.Noticed.Story = "st-e1-a1"
		}
		for _, r := range []Row{first, raise, other} { // one pass: nothing is told in between
			if err := s.e.Step(s.w, r, r.At); err != nil {
				t.Fatal(err)
			}
		}
		s.take()
		for _, st := range s.all() {
			if st.Account == "dave" {
				return st.Level
			}
		}
		t.Fatalf("no story of dave: %v", titles(s.all()))
		return 0
	}
	if got := run(noticed(mins(1), "srv", "malware", LevelHigh, "", "10.0.0.5")); got != LevelMedium {
		t.Errorf("after a finding: %v", got)
	}
	// The same raise by the rules is an alarm: the check above tests something.
	rules := change(mins(1), "fw", signature.EventLoggingOff, "bob", "10.0.0.9", "")
	rules.Assigned = ip("10.0.0.5")
	if got := run(rules); got != LevelCritical {
		t.Errorf("after a step of the rules: %v", got)
	}
}

func TestTheFirstRuleStepTakesOverFromWhatWasNoticed(t *testing.T) {
	s := newSite(t).feed(noticed(0, "fw", "takeover", LevelHigh, "bob", adminAway))
	id := s.only().ID
	// A change hours later is medium by itself: it takes the title and the person, and the level stays.
	s.feed(change(hour(5), "fw", signature.EventAccessOpened, "bob", adminAway, "vpn"))
	got := s.only()
	if got.ID != id {
		t.Fatalf("another story: %v", titles(s.all()))
	}
	if strings.Contains(got.Title, "noticed") || !strings.Contains(got.Title, "opened or changed access") {
		t.Errorf("title %q", got.Title)
	}
	if got.Level < LevelHigh {
		t.Errorf("level fell to %v", got.Level)
	}
	if got.Question != nil && got.Question.Kind == AskNoticed {
		t.Errorf("the question of the finding stays: %+v", got.Question)
	}
	if got.State.GotIn || got.State.NewPlace != "" {
		t.Errorf("state %+v", got.State)
	}
}

func TestTheFirstRuleStepGivesTheStoryItsAccountAndAddress(t *testing.T) {
	s := newSite(t).feed(noticed(0, "srv", "takeover", LevelHigh, "", adminAway),
		change(mins(30), "fw", signature.EventAccessOpened, "carol", adminAway, "vpn"))
	got := s.only()
	if got.Account != "carol" || got.Address != ip(adminAway) || got.Source != "fw" || got.Level < LevelHigh {
		t.Errorf("%q %v %q %v: %q", got.Account, got.Address, got.Source, got.Level, got.Title)
	}
}

func TestAFindingThatNamesAStoryGoesThereOnly(t *testing.T) {
	s := newSite(t).feed(accepted(0, "fw", signature.ClassAdmin, "admin", adminAway, 0))
	story := s.person()
	s.feed(belongs(mins(1), "srv", story.ID))
	got := s.person()
	if len(got.Steps) != len(story.Steps)+1 || got.Level != story.Level {
		t.Errorf("steps %+v level %v", got.Steps, got.Level)
	}
	if last := got.Steps[len(got.Steps)-1]; last.Type != RowNoticed || last.Level != LevelNone || last.Tell {
		t.Errorf("step %+v", last)
	}
	before := len(s.all())
	s.feed(belongs(mins(2), "srv", "st-e1-a999"))
	if len(s.all()) != before {
		t.Errorf("a story that is gone takes nothing: %v", titles(s.all()))
	}
}

func TestAnswersAboutWhatWasNoticed(t *testing.T) {
	t.Run("yes ends the question and teaches nothing", func(t *testing.T) {
		s := newSite(t).feed(noticed(0, "fw", "data_leaving", LevelHigh, "bob", adminAway))
		story := s.only()
		a := noticedAnswer(mins(1), story.ID, AnswerYes)
		a.Account, a.Who, a.From = "bob", "bob", ip(adminAway)
		got := s.feed(a).only()
		if got.Question != nil || got.Level != LevelHigh {
			t.Errorf("question %+v level %v", got.Question, got.Level)
		}
		for k := range s.w.habits {
			t.Errorf("learned from an answer about a finding: %v", k)
		}
	})
	t.Run("an answer for a story that is gone teaches nothing", func(t *testing.T) {
		s := newSite(t)
		a := noticedAnswer(0, "st-e1-a999", AnswerYes)
		a.Account, a.Who, a.From = "bob", "bob", ip(adminAway)
		s.feed(a)
		for k := range s.w.habits {
			t.Errorf("learned: %v", k)
		}
	})
	t.Run("no makes it critical with what to do", func(t *testing.T) {
		s := newSite(t).feed(noticed(0, "fw", "data_leaving", LevelMedium, "bob", adminAway))
		story := s.only()
		got := s.feed(noticedAnswer(mins(1), story.ID, AnswerNo)).only()
		if got.Level != LevelCritical || !strings.HasPrefix(got.Title, "You said this is not expected") || got.Action == "" || got.Question != nil {
			t.Errorf("%v %q %q %+v", got.Level, got.Title, got.Action, got.Question)
		}
	})
}

func TestWhatWasNoticedAsksNothingBelowMediumAndDoesNotStopTheQuestionsOfTheRules(t *testing.T) {
	s := newSite(t).feed(noticed(0, "srv", "malware", LevelMedium, "bob", "10.0.0.7"))
	if q := s.only().Question; q == nil || q.Kind != AskNoticed {
		t.Fatalf("question %+v", q)
	}
	// A sign-in of the same account from the internet, elsewhere, still asks its own.
	s.feed(accepted(days(5), "fw", signature.ClassAdmin, "bob", adminAway, 0))
	var asked []string
	for _, st := range s.all() {
		if st.Question != nil {
			asked = append(asked, st.Question.Kind)
		}
	}
	if !slices.Contains(asked, AskSignin) {
		t.Errorf("questions %v", asked)
	}
}

// noticedHistory is a history with what the AI noticed among what the rules read.
func noticedHistory() []Row {
	rows := history()
	out := []Row{}
	for i, r := range rows {
		out = append(out, r)
		if i%7 == 3 {
			n := noticed(r.At.Sub(t0), "srv", "data_leaving", LevelHigh, r.Account, "")
			n.From = r.From
			out = append(out, n)
		}
		if i%11 == 5 {
			out = append(out, noticed(r.At.Sub(t0), "nas", "malware", LevelMedium, "", ""))
		}
	}
	return out
}

func TestTheSameRowsWithWhatWasNoticedGiveTheSameStoriesAfterAReload(t *testing.T) {
	whole := runRows(t, noticedHistory(), false, func(int) (bool, bool) { return false, false })
	for _, every := range []int{1, 2, 5, 13} {
		got := runRows(t, noticedHistory(), false, func(i int) (bool, bool) { return i%every == 0, i%every == 0 })
		if got != whole {
			t.Errorf("reload every %d rows:\n%s", every, firstDifference(whole, got))
		}
	}
}

// firstDifference shows where two snapshots part.
func firstDifference(want, got string) string {
	a, b := strings.Split(want, "\n"), strings.Split(got, "\n")
	for i := range min(len(a), len(b)) {
		if a[i] != b[i] {
			return "want " + a[i] + "\n got " + b[i]
		}
	}
	return "one is longer"
}

// told is what the box was told at a time about a line received at another.
func toldAt(line, told time.Duration, source, what string, lv Level, who, from string) Row {
	r := noticed(line, source, what, lv, who, from)
	r.Noticed.Told = t0.Add(told)
	return r
}

// A finding is news when it is told: on an older line than the close of the incident it is still a new step, and what counts as last.
func TestAFindingToldAfterACloseIsNewsWhateverItsLine(t *testing.T) {
	s := newSite(t).feed(noticed(0, "fw", "takeover", LevelHigh, "bob", adminAway))
	closed := noticedAnswer(mins(10), s.only().ID, AnswerClosed)
	closed.Answer.Asked = ""
	s.feed(closed, toldAt(mins(1), mins(30), "fw", "takeover", LevelHigh, "bob", adminAway))
	got := s.only()
	if len(got.Steps) < 2 || !got.Weighty.Equal(t0.Add(mins(30))) {
		t.Fatalf("weighty %v, steps %+v", got.Weighty, got.Steps)
	}
	i := slices.IndexFunc(got.Steps, func(x Step) bool { return x.At.Equal(t0.Add(mins(1))) })
	if i < 0 || !got.Steps[i].News.Equal(t0.Add(mins(30))) {
		t.Errorf("the line keeps its time and the step says when it was told: %+v", got.Steps)
	}
}

func TestAnAddressOfTheInternetIsNeverAComputerToDisconnect(t *testing.T) {
	for what := range noticedKinds {
		t.Run(what, func(t *testing.T) {
			s := newSite(t).feed(noticed(0, "fw", what, LevelHigh, "", outside))
			got := s.only()
			if !strings.HasPrefix(got.Title, "fw: ") || !strings.Contains(got.Title, ", from "+outside) {
				t.Errorf("title %q", got.Title)
			}
			after := s.feed(noticedAnswer(mins(1), got.ID, AnswerNo)).only()
			for _, text := range []string{got.Action, after.Action} {
				if strings.Contains(text, "that computer") || strings.Contains(text, "the computer "+outside) || !strings.Contains(text, "fw") {
					t.Errorf("action %q", text)
				}
			}
		})
	}
}

// What a person said keeps the head: a rule of the same level that follows does not ask whether it was them.
func TestAfterANoNoLaterRuleAsksWhetherItWasThem(t *testing.T) {
	s := newSite(t).feed(noticed(0, "fw", "takeover", LevelHigh, "bob", adminAway))
	s.feed(noticedAnswer(mins(1), s.only().ID, AnswerNo))
	s.feed(change(mins(2), "fw", signature.EventLoggingOff, "bob", adminAway, ""),
		change(mins(3), "fw", signature.EventBackupDeleted, "bob", adminAway, "a"),
		change(mins(4), "fw", signature.EventBackupDeleted, "bob", adminAway, "b"))
	got := s.only()
	if strings.Contains(got.Action, "If this was not") || !strings.HasPrefix(got.Title, "You said this is not expected") && !strings.HasPrefix(got.Title, "Someone got into") {
		t.Errorf("%q: %q", got.Title, got.Action)
	}
}

// An event that waited is told when its wait is over: after a person closed the incident meanwhile, it is news to them.
func TestAnEventThatWaitedPastACloseIsNews(t *testing.T) {
	s := newSite(t).feed(change(0, "fw", signature.EventAccessOpened, "bob", "10.0.0.9", "vpn"))
	removed := change(mins(1), "fw", signature.EventLoggingOff, "bob", "10.0.0.9", "")
	removed.Action = signature.ActionRemoved
	closed := noticedAnswer(mins(2), s.only().ID, AnswerClosed)
	closed.Answer.Asked = ""
	s.feed(removed, closed)
	if err := s.e.Tick(s.w, t0.Add(mins(30))); err != nil {
		t.Fatal(err)
	}
	s.take()
	got := s.only()
	if !got.Weighty.After(t0.Add(mins(2))) {
		t.Errorf("weighty %v, the close was at %v: %+v", got.Weighty, t0.Add(mins(2)), got.Steps)
	}
}

// Somebody on the internet has no computer here to stop.
func TestBackupsRemovedFromTheInternetDoNotSayToStopAComputer(t *testing.T) {
	rows := []Row{}
	for i := range 3 {
		rows = append(rows, change(mins(i), "esx", signature.EventBackupDeleted, "root", outside, fmt.Sprint("b", i)))
	}
	got := newSite(t).feed(rows...).person()
	if strings.Contains(got.Action, "Stop the computer") {
		t.Errorf("%q", got.Action)
	}
}
