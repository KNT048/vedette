package story

import (
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/knt048/vedette/modules/logs/signature"
)

// What the AI noticed in stored lines is a row of type noticed. It is the weakest of all rows: it makes a story of its own or a step of
// one, at most high, and it teaches the rules nothing: no habit, no session, no window, no "somebody got in", and its level is no alarm
// for another story. The words are fixed by what it is, never the AI's.

// noticedKinds are what may become a story: the words for it, and at most three things to do.
var noticedKinds = map[string]struct {
	phrase string
	do     []string
}{
	"break_in": {"somebody may have broken in", []string{"Ask whoever uses it whether this was them.",
		"If not: change its passwords and end its sessions now.", "Check what was changed since."}},
	"takeover": {"an account may have been taken over", []string{"Change the password of this account now and end its sessions.",
		"Switch on two-step sign-in.", "Check what the account did since."}},
	"data_leaving": {"files may be leaving the network", []string{"Find out what sends the files and where to.",
		"If nobody can explain it, disconnect that computer from the network.", "Tell your IT provider."}},
	"malware": {"a harmful program may be running", []string{"Disconnect that computer from the network.",
		"Have it checked for harmful programs before it goes back.", "Change the passwords used on it."}},
	"logging_off": {"logging may have been switched off", []string{"Check that logging on the device is still on.",
		"If you did not switch it off, change the administrator passwords.", "Look at what happened after it stopped."}},
}

// NoticedPhrase says what a finding is about ("files may be leaving the network"); "" for a kind that makes no story.
func NoticedPhrase(what string) string { return noticedKinds[what].phrase }

// noticedOnly is a story that only findings made serious.
func (s *Story) noticedOnly() bool { return s.State.AI && s.State.Ruled < LevelMedium }

// alarms says whether the rules or a person made the story high or worse: what counts against a computer.
func (s *Story) alarms() bool {
	if s.State.AI {
		return s.State.Ruled >= LevelHigh
	}
	return s.Level >= LevelHigh
}

// near says whether a time is within the three days that a story of a finding lives, before its first step or after its last.
func near(s *Story, at time.Time) bool {
	return at.Sub(s.Last) < longLife && s.First.Sub(at) < longLife
}

// noticedActor is whom a finding is about. It reads the VPN sessions and changes nothing.
func (e *Engine) noticedActor(r *Row) actor {
	r.From = r.From.Unmap().WithZone("")
	a := actor{who: r.Who, account: r.Account}
	if r.From.IsValid() {
		a.addr = signature.ActorAddr(r.From)
		if v := e.link(LinkVPN, linkAddr(r.From), r.At, signedLife); v != nil {
			a.computer, a.addr = r.From, v.Value
			if a.who == "" {
				a.who, a.account = v.Who, v.Who
			}
		}
	}
	about := r.SourceID
	if r.Noticed != nil && r.Noticed.About != "" {
		about = r.Noticed.About
	}
	switch {
	case a.addr.IsValid() && e.w.Shared(a.addr):
		a.hidden = true
		a.key = accountKey(a.who, r.SourceID)
	case a.addr.IsValid():
		a.key = "ip:" + a.addr.String()
	default:
		a.key = accountKey(a.who, about)
	}
	return a
}

// noticedStory is the live story of a person that a finding joins, or nil.
func (e *Engine) noticedStory(a actor, at time.Time) *Story {
	if a.who != "" {
		if s := e.stories[e.created[a.who]]; s != nil && near(s, at) {
			return s
		}
	}
	if s := e.story(KindActor, a.key); s != nil && near(s, at) {
		return s
	}
	return nil
}

func (e *Engine) noticed(r *Row) {
	n := r.Noticed
	if n == nil {
		e.mark(r.ID, "", nil)
		return
	}
	a := e.noticedActor(r)
	var s *Story
	if n.Story != "" {
		s = e.stories[n.Story]
		if s == nil { // the story it belongs to is gone
			e.mark(r.ID, a.key, nil)
			return
		}
	} else {
		s = e.noticedStory(a, r.At)
	}
	lv := min(n.Level, LevelHigh)
	isNew := s == nil
	if isNew {
		if lv < LevelMedium {
			e.mark(r.ID, a.key, nil)
			return
		}
		s = e.open(KindActor, a.key, r)
		s.State.AI = true
	} else if !s.State.AI {
		s.State.AI, s.State.Ruled = true, s.Level
	}
	key := stepKey(a, r)
	known := false
	for _, x := range s.Steps {
		known = known || x.Key == key
	}
	step := e.addStep(s, a, r, lv)
	// A story that was told already says a new finding by itself.
	step.Tell = step.Tell || !isNew && !known && lv >= LevelMedium
	if lv >= LevelMedium {
		s.Level = max(s.Level, lv)
		// A higher one takes the head; an equal one only from the source the finding is about, so that its other sources do not.
		if h := s.State.Head; h.Why == "" || h.Why == whyNoticed && (lv > h.Level || lv == h.Level && (n.About == "" || n.About == r.SourceID)) {
			s.State.Head = Head{Why: whyNoticed, Level: lv, Account: a.account, Address: a.addr, Source: r.SourceID, Object: n.What, N: n.Lines}
		}
	}
	if s.noticedOnly() && s.Level >= LevelMedium && s.Question == nil && !s.State.AskedAI {
		s.State.AskedAI = true
		e.asking[s.ID] = true
		s.Question = &Question{Kind: AskNoticed, Account: a.account, Address: a.addr, SourceID: r.SourceID, What: n.What, At: r.At}
	}
	e.done(s, a, r)
}

// answerNoticed takes the answer to "is this expected?". Nothing is learned from it: the box remembers it by what was noticed.
func (e *Engine) answerNoticed(s *Story, a actor, r *Row) {
	if s == nil {
		e.mark(r.ID, a.key, nil)
		return
	}
	what := s.State.Head.Object
	if q := s.Question; q != nil && q.Kind == AskNoticed {
		what, s.Question = q.What, nil
		delete(e.asking, s.ID)
	}
	s.State.Closed = r.At
	row := *r
	if row.Account == "" {
		row.Account, row.From = s.Account, s.Address
	}
	switch r.Answer.Value {
	case AnswerYes:
		e.addStep(s, a, &row, LevelNone)
	case AnswerNo:
		e.addStep(s, a, &row, LevelCritical)
		e.raise(s, LevelCritical, Head{Why: whyUnexpected, Account: s.Account, Address: s.Address, Source: s.Source, Object: what}, r)
	}
	e.describe(s)
	e.touch(s)
	e.mark(r.ID, a.key, s)
}

// noticedWho is whom the words of a finding name: the account, the computer at the address, else the source.
func noticedWho(n Names, account string, address netip.Addr, source string) string {
	if q := quoted(account); q != "" {
		return q
	}
	if address.IsValid() {
		return addrName(n, address)
	}
	return sourceName(n, source)
}

// noticedHead are the title, the why and what to do of a story that a finding heads.
func noticedHead(n Names, h Head) (title, what string, action []string) {
	k := noticedKinds[h.Object]
	if k.phrase == "" {
		k.phrase, k.do = "something may be wrong", []string{"Look at the lines of the steps."}
	}
	lines := "1 line"
	if h.N > 1 {
		lines = strconv.Itoa(h.N) + " lines"
	}
	title = noticedWho(n, h.Account, h.Address, h.Source) + ": " + k.phrase + " (noticed by the AI)"
	what = "The AI read " + lines + " of " + sourceName(n, h.Source) + " and thinks so. No rule confirms it, and it can be wrong."
	return title, what, k.do
}

// noticedText is the sentence of a finding's row.
func noticedText(r Row, n Names) string {
	on := sourceName(n, r.SourceID)
	if r.Noticed == nil || r.Noticed.Level == LevelNone {
		return cut("Noticed by the AI on "+on+": a line that belongs to this", 300)
	}
	phrase := NoticedPhrase(r.Noticed.What)
	if phrase == "" {
		phrase = "something may be wrong"
	}
	var who []string
	if q := quoted(r.Account); q != "" {
		who = append(who, q)
	}
	if r.From.IsValid() {
		who = append(who, "from "+addrName(n, r.From))
	}
	about := ""
	if len(who) > 0 {
		about = " (" + strings.Join(who, " ") + ")"
	}
	return cut("Noticed by the AI: "+phrase+about+", in the lines of "+on, 300)
}
