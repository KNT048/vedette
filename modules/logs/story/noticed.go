package story

import (
	"cmp"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/knt048/vedette/modules/logs/signature"
)

// What the AI noticed in stored lines is a row of type noticed. It is the weakest of all rows: it makes a story of its own or a step of
// one, at most high, and it teaches the rules nothing: no habit, no session, no window, no "somebody got in", and its level is no alarm
// for another story. The words are fixed by what it is, never the AI's.

// noticedKinds are what may become a story, in words.
var noticedKinds = map[string]string{
	"break_in":     "somebody may have broken in",
	"takeover":     "an account may have been taken over",
	"data_leaving": "files may be leaving the network",
	"malware":      "a harmful program may be running",
	"logging_off":  "logging may have been switched off",
}

// NoticedPhrase says what a finding is about ("files may be leaving the network"); "" for a kind that makes no story.
func NoticedPhrase(what string) string { return noticedKinds[what] }

// noticedSteps are at most three things to do about a finding: before the person answered, and, with refused, after they said that it is
// not expected, when nothing is asked of them again. account is the account the lines name, computer the one computer inside that they
// come from ("" when there is none: an address of the internet is where something came from, never a computer of ours), device the
// device that logged them.
func noticedSteps(what string, refused bool, account, computer, device string) []string {
	passwords := "Change the administrator passwords of " + device + " now and end the open sessions."
	if account != "" {
		passwords = "Change the password of " + account + " now and end its sessions."
	}
	const tell = "Tell your IT provider."
	switch what {
	case "break_in":
		switch {
		case refused:
			return []string{passwords, "Check what was changed since.", tell}
		case account == "" && computer == "":
			return []string{"Ask your IT provider whether they know what happened on " + device + ".",
				"If not: change the administrator passwords of " + device + " and end the open sessions now.", "Check what was changed since."}
		}
		return []string{"Ask whoever uses it whether this was them.", "If not: change its passwords and end its sessions now.",
			"Check what was changed since."}
	case "takeover":
		done := "Check what was done on " + device + " since."
		if account != "" {
			done = "Check what the account did since."
		}
		return []string{passwords, "Switch on two-step sign-in.", done}
	case "data_leaving":
		switch {
		case refused && computer != "":
			return []string{"Disconnect the computer " + computer + " from the network now.", "Find out what was sent and where to.", tell}
		case refused:
			return []string{"Stop the transfer on " + device + " now.", "Find out what was sent and where to.", tell}
		case computer != "":
			return []string{"Find out what sends the files and where to.", "If nobody can explain it, disconnect that computer from the network.", tell}
		}
		return []string{"Find out on " + device + " what sends the files and where to.", "If nobody can explain it, stop that transfer on " + device + ".", tell}
	case "malware":
		switch {
		case computer == "":
			return []string{"Have " + device + " checked for harmful programs now.", passwords, tell}
		case refused:
			return []string{"Disconnect the computer " + computer + " from the network now.", "Have it checked for harmful programs before it goes back.",
				"Change the passwords used on it."}
		}
		return []string{"Disconnect that computer from the network.", "Have it checked for harmful programs before it goes back.",
			"Change the passwords used on it."}
	case "logging_off":
		if refused {
			return []string{"Switch logging on " + device + " on again.", passwords, "Look at what happened after it stopped."}
		}
		return []string{"Check that logging on " + device + " is still on.", "If you did not switch it off, change the administrator passwords.",
			"Look at what happened after it stopped."}
	}
	return []string{"Look at the lines of the steps."}
}

// ofInternet says whether an address is of the internet.
func ofInternet(w World, a netip.Addr) bool { return a.IsValid() && w.Public(a) }

// wholeNetwork says whether an address stands for the /64 it is in, as the rules follow an IPv6 one: no single computer.
func wholeNetwork(a netip.Addr) bool { return a.Is6() && !a.Is4In6() && a == signature.ActorAddr(a) }

// fromName names an address in a sentence.
func fromName(n Names, a netip.Addr) string {
	if a.IsValid() && wholeNetwork(a) {
		return "the network " + a.String() + "/64"
	}
	return addrName(n, a)
}

// computerAt names the one computer inside at an address; "" when the address is none: of the internet, of many, or a whole network.
func computerAt(w World, a netip.Addr) string {
	if !a.IsValid() || w.Public(a) || w.Shared(a) || wholeNetwork(a) {
		return ""
	}
	return addrName(w, a)
}

// DeniedActions are what to do once a person said that what a question asks about was not them, or is not expected. The logs say them
// in the story and give them with the question, so that whoever takes the answer says the same.
func DeniedActions(w World, q Question) []string {
	src := sourceName(w, q.SourceID)
	switch q.Kind {
	case AskNoticed:
		return noticedSteps(q.What, true, quoted(q.Account), computerAt(w, q.Address), src)
	case AskScan:
		return []string{"Disconnect the computer " + addrName(w, q.Address) + " from the network now.", "Have it checked for harmful programs.",
			"Tell your IT provider."}
	case AskLearned:
		return []string{"Change the passwords of the accounts you do not know now and end their sessions.", "Check what they changed on " + src + ".",
			"Tell your IT provider."}
	}
	account := quoted(q.Account)
	if account == "" {
		account = "the account that signed in"
	}
	return []string{"Change the password of " + account + " now and end its sessions.", "Check what was changed on " + src + ".", "Tell your IT provider."}
}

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
	switch n := r.Noticed; {
	case n != nil && n.Addr.IsValid(): // said when the box took the finding
		a.addr = signature.ActorAddr(n.Addr)
		if r.From.IsValid() && a.addr != signature.ActorAddr(r.From) {
			a.computer = r.From
		}
		if a.who == "" && n.Account != "" {
			a.who, a.account = signature.NormAccount(n.Account), n.Account
		}
	case r.From.IsValid():
		a.addr = signature.ActorAddr(r.From)
		if v := e.link(LinkVPN, linkAddr(r.From), r.At, signedLife); v != nil && !r.At.Before(v.Since) {
			a.computer, a.addr = r.From, v.Value
			if a.who == "" {
				a.who, a.account = v.Who, v.Who
			}
		} else if s := e.gaveTo(r.From, r.At); s != nil {
			a.computer, a.addr = r.From, signature.ActorAddr(s.Address)
		}
	}
	switch {
	case a.addr.IsValid() && e.w.Shared(a.addr):
		a.hidden = true
		a.key = accountKey(a.who, r.SourceID)
	case a.addr.IsValid():
		a.key = "ip:" + a.addr.String()
	default:
		a.key = accountKey(a.who, aboutSource(r))
	}
	return a
}

// gaveTo is the live story of the person a VPN had given an office address at that time, the latest begun of several, or nil. The session
// itself can be over by the time the lines are read, and the address somebody else's.
func (e *Engine) gaveTo(in netip.Addr, at time.Time) *Story {
	var found *Story
	for _, s := range e.stories {
		if s.Kind != KindActor || !s.Address.IsValid() || !slices.Contains(s.State.Pool, in) || at.Before(s.First) || at.Sub(s.Last) > adminLife {
			continue
		}
		if found == nil || s.First.After(found.First) || s.First.Equal(found.First) && s.ID < found.ID {
			found = s
		}
	}
	return found
}

// Whom is whom the finding of a row is about, as its story names them: through a VPN, the address they came from and, for a line that
// names nobody, the account the session is of. It changes nothing.
func (e *Engine) Whom(w World, r Row) (account string, address netip.Addr) {
	e.w = w
	a := e.noticedActor(&r)
	return a.account, a.addr
}

// noticedStory is the live story of a person that a finding joins, or nil.
func (e *Engine) noticedStory(a actor, r *Row) *Story {
	if a.who == "" {
		if s := e.sharedStory(r); s != nil {
			return s
		}
	} else if s := e.madeIn(a.who, r); s != nil {
		return s
	}
	if s := e.story(KindActor, a.key); s != nil && near(s, r.At) {
		return s
	}
	if s := e.accountStory(a, r); s != nil {
		return s
	}
	// Somebody broke into a device, and then the device signs in to another one: one incident.
	if r.Noticed != nil && r.Noticed.Via != "" {
		if s := e.story(KindActor, accountKey("", r.Noticed.Via)); s != nil && near(s, r.At) {
			return s
		}
	}
	return nil
}

// accountStory is the latest live story that the account of a finding is in: its lines often show the person on another device or at
// another address inside than the sign-in the rules told of. From an address of the internet the story does not know it may be somebody
// else with their password, and a name that every device has is the same person only on the device the finding is about: these are not
// one story.
func (e *Engine) accountStory(a actor, r *Row) *Story {
	if a.who == "" {
		return nil
	}
	common := signature.CommonName(a.who)
	var found *Story
	for _, s := range e.stories {
		switch {
		case s.Kind != KindActor || !near(s, r.At) || !s.has(a.who):
		case e.public(a.addr) && s.Address.IsValid() && !s.knows(a.addr.String()):
		case common && !slices.Contains(s.Sources, aboutSource(r)):
		case found == nil || s.Last.After(found.Last) || s.Last.Equal(found.Last) && s.ID < found.ID:
			found = s
		}
	}
	return found
}

// madeIn is the live story in which an account was made, or nil.
func (e *Engine) madeIn(who string, r *Row) *Story {
	if s := e.stories[e.created[who]]; s != nil && near(s, r.At) {
		return s
	}
	return nil
}

// storyOf is the live story an account is in: the one it was made in, else the latest about it.
func (e *Engine) storyOf(who string, r *Row) *Story {
	if s := e.madeIn(who, r); s != nil {
		return s
	}
	return e.accountStory(actor{who: who}, r)
}

// sharedStory is the one live story that everybody a finding shows is in: an administrator and the account they added are one incident.
// nil when somebody is in none or in another one, or came from an address of the internet that the story does not know.
func (e *Engine) sharedStory(r *Row) (found *Story) {
	if r.Noticed == nil {
		return nil
	}
	for _, x := range r.Noticed.Shows {
		who, ok := strings.CutPrefix(x, ShowsAccount)
		if !ok {
			continue
		}
		s := e.storyOf(who, r)
		if s == nil || found != nil && s != found {
			return nil
		}
		found = s
	}
	if found == nil {
		return nil
	}
	for _, x := range r.Noticed.Shows {
		if from, ok := strings.CutPrefix(x, ShowsFrom); ok && !found.knows(from) {
			return nil
		}
	}
	return found
}

// has says whether an account is in a story: the one it is about, or one that got in or changed something in a step the rules made. The
// person of a story can use several, and the story is then named after the last that mattered.
func (s *Story) has(who string) bool {
	return signature.NormAccount(s.Account) == who || slices.ContainsFunc(s.Steps, func(x Step) bool {
		return x.Type != RowNoticed && signature.NormAccount(x.Account) == who
	})
}

// knows says whether the person of a story or one of its steps came from an address.
func (s *Story) knows(from string) bool {
	is := func(a netip.Addr) bool { return a.IsValid() && signature.ActorAddr(a).String() == from }
	return is(s.Address) || slices.ContainsFunc(s.Steps, func(x Step) bool { return is(x.Address) })
}

// AllInStories says whether each of these accounts has a live story of medium or more already, one of which knows each address of the
// internet the finding of r shows, and gives the latest of them. It changes nothing.
func (e *Engine) AllInStories(w World, accounts []string, r Row) (id string, all bool) {
	e.w = w
	var latest *Story
	var theirs []*Story
	for _, who := range accounts {
		s := e.storyOf(who, &r)
		if s == nil || s.Level < LevelMedium {
			return "", false
		}
		theirs = append(theirs, s)
		if latest == nil || s.Last.After(latest.Last) {
			latest = s
		}
	}
	if latest == nil {
		return "", false
	}
	if r.Noticed != nil {
		for _, x := range r.Noticed.Shows {
			from, ok := strings.CutPrefix(x, ShowsFrom)
			if ok && !slices.ContainsFunc(theirs, func(s *Story) bool { return s.knows(from) }) {
				return "", false
			}
		}
	}
	return latest.ID, true
}

// aboutSource is the source a finding is about: the same for its rows of every source.
func aboutSource(r *Row) string {
	if r.Noticed != nil && r.Noticed.About != "" {
		return r.Noticed.About
	}
	return r.SourceID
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
		s = e.noticedStory(a, r)
	}
	// The device a finding with no person is about: the lines that say so can be another one's.
	device := r.SourceID
	if a.account == "" && !a.addr.IsValid() {
		device = aboutSource(r)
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
	// A story that was told already says a new finding by itself: one that is sure, and in a critical one also one that is not. That
	// somebody got in is nothing new where the rules or a person made it critical.
	says := lv >= LevelHigh || lv >= LevelMedium && s.Level >= LevelCritical
	if s.State.Ruled >= LevelCritical && (n.What == "break_in" || n.What == "takeover") {
		says = false
	}
	step.Tell = step.Tell || !isNew && !known && says
	if lv >= LevelMedium {
		if lv > s.State.Ruled && lv > s.Level {
			s.State.Raised = n.What
		}
		s.Level = max(s.Level, lv)
		// A higher one takes the head, and a later one of the same level; of one finding its first source keeps it.
		if h := s.State.Head; h.Why == "" || h.Why == whyNoticed && (lv > h.Level || lv == h.Level && (n.Run == "" || n.Run != h.Run)) {
			s.State.Head = Head{Why: whyNoticed, Level: lv, Account: a.account, Address: a.addr, Source: device, Object: n.What, N: n.Lines, Run: n.Run}
			if device != r.SourceID {
				s.State.Head.Read = r.SourceID
			}
		}
	}
	if s.noticedOnly() && s.Level >= LevelMedium && s.Question == nil && !s.State.AskedAI {
		s.State.AskedAI = true
		e.asking[s.ID] = true
		s.Question = &Question{Kind: AskNoticed, Account: a.account, Address: a.addr, SourceID: device, What: n.What, At: r.At}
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
	// What was asked about is in the row of the answer; a row that names nobody is about whom the story is.
	account, address, source := r.Account, r.From, r.SourceID
	if account == "" && !address.IsValid() {
		account, address, source = s.Account, s.Address, s.Source
	}
	row := *r
	if row.Account == "" {
		row.Account, row.From = s.Account, s.Address
	}
	switch r.Answer.Value {
	case AnswerYes:
		e.addStep(s, a, &row, LevelNone)
	case AnswerNo:
		e.addStep(s, a, &row, LevelCritical)
		e.raise(s, LevelCritical, Head{Why: whyUnexpected, Account: account, Address: address, Source: source, Object: what}, r)
	}
	e.describe(s)
	e.touch(s)
	e.mark(r.ID, a.key, s)
}

// noticedOpinion says what the AI thinks, as what it is: an opinion that no rule confirms.
func noticedOpinion(what string) string {
	phrase := NoticedPhrase(what)
	if phrase == "" {
		phrase = "something may be wrong"
	}
	return "it thinks that " + phrase + ". No rule confirms it, and it can be wrong."
}

// noticedHead are the title, the why and what to do of a story that a finding heads. It is headed by the account, else the computer
// inside, else the device that logged it, and then an address of the internet stands as where it came from.
func noticedHead(w World, h Head) (title, what string, action []string) {
	phrase := NoticedPhrase(h.Object)
	if phrase == "" {
		phrase = "something may be wrong"
	}
	lines := "1 line"
	if h.N > 1 {
		lines = strconv.Itoa(h.N) + " lines"
	}
	who, from := quoted(h.Account), ""
	switch {
	case who != "":
	case ofInternet(w, h.Address):
		who, from = sourceName(w, h.Source), ", from "+fromName(w, h.Address)
	case h.Address.IsValid():
		who = fromName(w, h.Address)
	default:
		who = sourceName(w, h.Source)
	}
	title = who + ": " + phrase + from + " (noticed by the AI)"
	what = "The AI read " + lines + " of " + sourceName(w, cmp.Or(h.Read, h.Source)) + " and thinks so. No rule confirms it, and it can be wrong."
	return title, what, noticedSteps(h.Object, false, quoted(h.Account), computerAt(w, h.Address), sourceName(w, h.Source))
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
