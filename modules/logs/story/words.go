package story

import (
	"fmt"
	"hash/fnv"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/knt048/vedette/modules/logs/signature"
)

// stepKey is the same for the rows that are one step: the same act of the same person, however many lines and rows it took.
func stepKey(a actor, r *Row) string {
	parts := []string{r.Type, fmt.Sprint(r.OK), r.Class, r.Action, a.who, linkAddr(r.From), r.Object, r.SourceID}
	switch {
	case r.Type == RowNoticed && r.Noticed != nil:
		parts = append(parts, r.Noticed.What, a.key)
	case r.Type == signature.EventSignin && !r.OK:
		parts[4] = "" // the names tried are one step
	case r.Type == RowListed && r.Listed != nil:
		parts = append(parts, r.Listed.Dest)
	case r.Type == RowAnswer && r.Answer != nil:
		parts = append(parts, r.Answer.Value, r.Answer.By)
	}
	h := fnv.New64a()
	for _, p := range parts {
		_, _ = h.Write([]byte(p))
		_, _ = h.Write([]byte{0})
	}
	return fmt.Sprintf("s%016x", h.Sum64())
}

// addStep puts a row into the steps of a story, joined to the step it repeats, and returns the step.
func (e *Engine) addStep(s *Story, a actor, r *Row, lv Level) *Step {
	key := stepKey(a, r)
	told := e.toldAt(r)
	if (isChange(r.Type) && r.At.After(s.State.Closed) || r.Type == RowNoticed && told.After(s.State.Closed)) && !s.State.Closed.IsZero() {
		key += "-" + strconv.FormatInt(s.State.Closed.Unix(), 36) // done again after a person dealt with it: told as what it is
	}
	if k, ok := routineKey(a, r); ok && len(s.State.Routines) < maxRoutine && !slices.Contains(s.State.Routines, k) {
		s.State.Routines = append(s.State.Routines, k)
	}
	if s.State.Seen == nil {
		s.State.Seen = map[string]*StepRows{}
	}
	rows := s.State.Seen[key]
	if rows == nil {
		rows = &StepRows{}
		s.State.Seen[key] = rows
	}
	joined := *r
	joined.Count = rows.add(r.ID, max(r.Count, 1))
	if r.Type == signature.EventSignin && !r.OK {
		for _, t := range append(slices.Clone(r.Tried), r.Account) {
			switch {
			case t == "" || slices.ContainsFunc(rows.Names, func(n string) bool { return signature.NormAccount(n) == signature.NormAccount(t) }):
			case len(rows.Names) < MaxTried:
				rows.Names = append(rows.Names, t)
			default:
				rows.More = true
			}
		}
		rows.More = rows.More || r.MoreTried
		joined.Tried, joined.MoreTried = rows.Names, rows.More
	}

	if r.SourceID != "" && len(s.Sources) < MaxSources && !slices.Contains(s.Sources, r.SourceID) {
		s.Sources = append(s.Sources, r.SourceID)
	}
	for _, in := range []netip.Addr{a.computer, r.From, r.Assigned} {
		if in.IsValid() && !e.public(in) && !e.w.Shared(in) && len(s.Inside) < MaxSources && !slices.Contains(s.Inside, in) {
			s.Inside = append(s.Inside, in)
		}
	}

	for _, in := range []netip.Addr{a.computer, r.Assigned} {
		if in.IsValid() && !e.public(in) && len(s.State.Pool) < MaxSources && !slices.Contains(s.State.Pool, in) {
			s.State.Pool = append(s.State.Pool, in)
		}
	}

	text := StepText(joined, e.w)
	switch {
	case a.two:
		text = cut(text+" (two sessions of this account: which one is not in the line)", 300)
	case a.hidden:
		text = cut(text+" (the address is hidden behind a shared one)", 300)
	case a.computer.IsValid() && r.Type != signature.EventSession:
		text = cut(text+" (VPN session from "+addrName(e.w, a.addr)+")", 300)
	}

	i := slices.IndexFunc(s.Steps, func(x Step) bool { return x.Key == key })
	var st Step
	if i < 0 {
		st = Step{Key: key, At: r.At, Type: r.Type, SourceID: r.SourceID, Account: clean(r.Account, 64), Address: a.addr}
		if !r.FirstAt.IsZero() && r.FirstAt.Before(st.At) {
			st.At = r.FirstAt
		}
		if r.Type == signature.EventSignin && !r.OK {
			st.Account = ""
		}
	} else {
		st = s.Steps[i]
		s.Steps = slices.Delete(s.Steps, i, i+1)
	}
	if !r.FirstAt.IsZero() && r.FirstAt.Before(st.At) {
		st.At = r.FirstAt
	}
	// The same sign-in seen again is one more line of a step, not something new, unless it is worse than before.
	news := i < 0 || lv > st.Level || r.Type != signature.EventSignin
	st.N, st.Text, st.Detail, st.Level = joined.Count, text, StepDetail(joined), max(st.Level, lv)
	if st.N > 1 && r.At.After(st.At) {
		st.Until = r.At
	}
	if r.LineLast != 0 && !r.LineAt.Before(st.LineAt) {
		st.Line, st.LineAt = r.LineLast, r.LineAt
	}

	if news {
		weigh(s, lv, told)
		if told.After(st.At) {
			st.News = told
		}
	}

	at, _ := slices.BinarySearchFunc(s.Steps, st.At, func(x Step, t time.Time) int {
		if x.At.After(t) {
			return 1
		}
		return -1
	})
	s.Steps = slices.Insert(s.Steps, at, st)
	if st.At.Before(s.First) {
		s.First = st.At
	}
	if len(s.Steps) > MaxSteps {
		// The least serious and oldest goes; the step at hand stays.
		out := -1
		for j, x := range s.Steps {
			if j != at && (out < 0 || x.Level < s.Steps[out].Level && x.Level < LevelMedium) {
				out = j
			}
		}
		delete(s.State.Seen, s.Steps[out].Key)
		s.Steps = slices.Delete(s.Steps, out, out+1)
		s.MoreSteps++
		if out < at {
			at--
		}
	}
	return &s.Steps[at]
}

// toldAt is when what a row says is news: a finding when the box was told, however old its line is, an event that waited when its wait
// was over, anything else when it was received.
func (e *Engine) toldAt(r *Row) time.Time {
	at := r.At
	if r.Noticed != nil && r.Noticed.Told.After(at) {
		at = r.Noticed.Told
	}
	if e.released.After(at) {
		at = e.released
	}
	return at
}

// weigh notes when something of LevelMedium or higher last happened. It goes by what is new: the sign-in a person said is theirs, seen
// again, is one more line of a step that was serious once, and opens nothing after its incident was closed.
func weigh(s *Story, lv Level, at time.Time) {
	if lv >= LevelMedium && at.After(s.Weighty) {
		s.Weighty = at
	}
}

// pairText is the step of the story that asks about who signed in while a source was learned.
func pairText(p Pair, n Names) string {
	who := quoted(p.Who)
	days := "1 day"
	if p.Days > 1 {
		days = fmt.Sprintf("%d days", p.Days)
	}
	return cut(who+" signed in from "+addrName(n, p.From)+" on "+days, 300)
}

// maxDeeds is how many different things of one kind a title names.
const maxDeeds = 3

// deed says in words what a row did, for a title: only what its line says.
func deed(r *Row) string {
	switch r.Type {
	case signature.EventVMOff:
		return "stopped virtual machines"
	case signature.EventSnapshotRemoved:
		return "removed snapshots"
	case signature.EventBackupDeleted:
		if r.Action == signature.ActionMachine {
			return "deleted virtual machines"
		}
		return "deleted backups"
	case signature.EventAccountAdded:
		if !r.Admin && !adminName.MatchString(r.Object) {
			return "added an account"
		}
		return "added an administrator"
	case signature.EventAccountRights:
		switch r.Action {
		case signature.ActionGranted:
			return "gave administrator rights"
		case signature.ActionReset:
			return "set a new administrator password"
		case signature.ActionRemoved:
			return "removed an administrator"
		case signature.ActionRoot:
			return "took administrator rights"
		}
		return "changed administrator rights"
	case RowScan:
		return "tried the other devices on your network"
	}
	return deedOnce(r)
}

// deedOnce is a change that reads the same in a title and in a step.
func deedOnce(r *Row) string {
	switch r.Type {
	case signature.EventAccessOpened:
		switch r.Action {
		case signature.ActionAdded:
			return "opened new access"
		case signature.ActionChanged:
			return "changed what can be reached from outside"
		}
		return "opened or changed access from outside"
	case signature.EventConfigExported:
		return "downloaded the settings"
	case signature.EventLoggingOff:
		switch r.Action {
		case signature.ActionCleared:
			return "deleted the logs"
		case signature.ActionRemoved:
			return "removed a log server"
		case signature.ActionAdded:
			return "added a log server"
		case signature.ActionChanged:
			return "changed where logs go"
		}
		return "switched off logging"
	case signature.EventMgmtChanged:
		switch r.Action {
		case signature.ActionDNS:
			return "changed the DNS servers"
		case signature.ActionManage:
			return "changed remote management"
		}
		return "changed DNS or remote management"
	case signature.EventScriptAdded:
		return "added a scheduled job"
	case signature.EventSettings:
		return "changed settings"
	}
	return ""
}

// phrase is what was done of a kind, for a title.
func phrase(k Kind) string {
	if n := len(k.Did); n > 1 {
		return strings.Join(k.Did[:n-1], ", ") + " and " + k.Did[n-1]
	} else if n == 1 {
		return k.Did[0]
	}
	return "changed something"
}

// meaning is why a kind of step matters.
var meaning = map[string]string{
	kindStops:   "Without backups and snapshots you cannot get your files back after ransomware.",
	kindLogs:    "Without logs nobody can see what happens next.",
	kindAccount: "A new account is a way back in, also after a password is changed.",
	kindRights:  "Whoever has these rights controls the device.",
	kindExport:  "The settings hold passwords and keys.",
	kindAccess:  "It lets somebody reach your network from outside.",
	kindMgmt:    "It can send your computers to false addresses, or let somebody manage the device from afar.",
	kindScript:  "A scheduled job runs again and again by itself.",
	kindScan:    "This is how an intruder or a harmful program looks for the next computer.",
	kindMoved:   "The old place no longer receives what this device does.",
}

var undo = map[string]string{
	kindStops:   "Stop the computer it came from and check that your backups are still there.",
	kindLogs:    "Switch logging on again.",
	kindAccount: "Delete the account that was added.",
	kindRights:  "Take the rights back and check who the administrators are.",
	kindExport:  "Change the passwords and keys kept in the settings.",
	kindAccess:  "Remove the new access.",
	kindMgmt:    "Put the DNS and remote management settings back.",
	kindScript:  "Delete the scheduled job.",
	kindScan:    "Disconnect that computer from the network and check it for harmful programs.",
	kindMoved:   "Point the logs back to where they went before.",
}

// describe writes the title, what and action of a story from the step that set its level, and whom it is about.
func (e *Engine) describe(s *Story) {
	h := s.State.Head
	s.Account, s.Address, s.Source = clean(h.Account, 64), h.Address, h.Source
	if h.Why == "" {
		return
	}
	src := sourceName(e.w, h.Source)
	name := quoted(h.Account)
	person := name
	switch {
	case person != "":
	case h.Address.IsValid():
		person = addrName(e.w, h.Address)
	default:
		person = "Someone"
	}
	// The line may not name the account: then it is "someone" who signed in, and "the account that signed in" to act on.
	account, who, signIn, admin := "the account that signed in", "Someone", "A sign-in", "An administrator"
	if name != "" {
		account, who, signIn, admin = name, name, "A sign-in as "+name, "Administrator "+name
	}

	var worst Kind
	var all []string
	for _, k := range s.State.Kinds {
		if worst.Kind == "" || kindRank(k.Kind) > kindRank(worst.Kind) {
			worst = k
		}
		all = append(all, meaning[k.Kind])
	}
	entry := s.State.Entry
	if entry == "" {
		entry = h.Source
	}
	and := ""
	if worst.Kind != "" {
		and = " and " + phrase(worst)
		if len(worst.Did) > 1 {
			and = ", " + phrase(worst)
		}
		if worst.Source != entry {
			and += " on " + sourceName(e.w, worst.Source)
		}
	}
	gotTitle := "Someone got into " + sourceName(e.w, entry) + " by guessing a password" + and
	if s.State.Public {
		gotTitle = "Someone got into " + sourceName(e.w, entry) + " from the internet" + and
	}
	password := "the password of " + account
	if in := s.State.EntryWho; in != "" && h.Account != "" && in != signature.NormAccount(h.Account) {
		password = "the passwords of " + quoted(in) + " and " + account // the person came in with one and went on with the other
	}
	fix := []string{"If this was not you: change " + password + " now.",
		"Switch on two-step sign-in, or close this sign-in to the internet.", "Check what was changed on " + src + "."}
	// An address of the internet is no computer that could be stopped.
	undone := func(kind string) string {
		if kind == kindStops && ofInternet(e.w, h.Address) {
			return "Close the access it came through and check that your backups are still there."
		}
		return undo[kind]
	}
	if u := undone(worst.Kind); u != "" {
		fix[1] = u
	}

	var title, what string
	var action []string
	switch h.Why {
	case whyNoticed:
		title, what, action = noticedHead(e.w, h)
	case whyUnexpected:
		title, _, _ = noticedHead(e.w, h)
		title = "You said this is not expected: " + strings.TrimSuffix(title, " (noticed by the AI)")
		what = "Treat it as an intruder."
		action = DeniedActions(e.w, Question{Kind: AskNoticed, What: h.Object, Account: h.Account, Address: h.Address, SourceID: h.Source})
	case whyGuessed:
		what = fmt.Sprintf("%s was accepted after %s wrong passwords. That is what a guessed password looks like.", signIn, atLeast(h.N))
		action = fix
	case whySlow:
		title = gotTitle
		what = fmt.Sprintf("%s signed in from a new address after %d wrong passwords over the last day. Somebody who guesses slowly looks like this.",
			who, h.N)
		action = fix
	case whyMistyped:
		title = who + " signed in to " + src + " after wrong passwords" + and
		what = fmt.Sprintf("A sign-in was accepted after %s wrong passwords, from where this account usually signs in. Most likely a typing mistake.", atLeast(h.N))
		action = []string{"If this was not you, change the password of " + account + "."}
	case whyAdmin:
		title = admin + " signed in to " + src + " from the internet" + and
		what = "Only you or your IT provider should be able to do that."
		if e.w.Source(h.Source).AtRisk {
			what = "This device has a flaw that attackers are using now. " + what
		}
		action = fix
	case whyPlace:
		title = who + " signed in to " + src + " from a new place" + and
		what = "Nobody here has signed in from this part of the internet before. A stolen password is used like this."
		action = fix
	case whyFirst:
		title = who + " signed in to " + src + " from the internet for the first time" + and
		what = "This account was not used from outside before. An account that nobody watches is a good one to steal."
		action = fix
	case whyAway:
		title = who + " signed in to " + src + " from the internet after a long time" + and
		what = "This account was not used from outside for a month or more. An account that nobody watches is a good one to steal."
		action = fix
	case whyAgain:
		title = who + " signed in to " + src + " from the address of an earlier incident" + and
		what = "This address was part of a serious incident in the last three months."
		action = fix
	case whyPlaceOther:
		title = "Someone signed in to " + src + " and then with another account" + and
		what = "After a sign-in that is unusual for the first account, the same visitor used a second one."
		action = fix
	case whyPlaceGuess:
		title = "Someone who signed in from the internet is guessing passwords on " + src
		what = "After a sign-in that is unusual for its account, the same visitor started trying passwords."
		action = []string{"Change the passwords of the accounts on " + src + ".", "Close this sign-in to the internet until you know who it was."}
	case whyStops:
		title = person + " " + phrase(worst) + " on " + src
		what = meaning[kindStops] + " Several were removed or stopped within ten minutes."
		action = []string{undone(kindStops), "If this was not planned work, change the password of " + account + "."}
	case whyScan:
		from := addrName(e.w, h.Address)
		title = from + " is trying the other devices on your network"
		what = fmt.Sprintf("It tried %d devices within ten minutes. %s", h.N, meaning[kindScan])
		action = []string{undo[kindScan], "If it is meant to do this, such as a scanner or a backup server, say so."}
	case whyService:
		k := worst
		title = "The program account " + account + " took administrator rights on " + src
		if k.Kind == kindScript {
			title = "The program account " + account + " added a scheduled job on " + src
		}
		what = "No person signs in with this account: a program runs under it. When it acts like an administrator, the program may have been taken over."
		action = []string{"Ask your IT provider to check the programs on " + src + " now.", "Update them, and disconnect " + src + " if nobody can explain it."}
	case whyDoor:
		title = "Your sign-in page on " + src + " is being tried from the internet"
		what = "The sign-in page is open to anybody on the internet, who can keep trying passwords until one works."
		action = []string{"Close the sign-in to the internet if you do not need it.", "Otherwise use strong passwords and two-step sign-in."}
	case whyInside:
		title = "Computers inside keep trying wrong passwords on " + src
		what = "Usually a device or a program still holds an old password."
		action = []string{"Find the computer in the steps and update the saved password on it."}
	case whyInsideNames:
		title = addrName(e.w, h.Address) + " is trying many account names on " + src
		what = "One computer inside tried several accounts within ten minutes. A harmful program does that."
		action = []string{"Check that computer for harmful programs.", "If it was a person, ask them what they were doing."}
	case whyDenied:
		title = "You said this was not you: " + person + " on " + src
		what = "Treat it as an intruder."
		action = DeniedActions(e.w, Question{Kind: h.Object, Account: h.Account, Address: h.Address, SourceID: h.Source})
	case whyLearned:
		title = "Do you know all of these sign-ins on " + src + "?"
		what = "These signed in from the internet while the box was learning what is usual. Somebody who was there first would look usual too."
		if s.MoreSteps > 0 {
			what += fmt.Sprintf(" %d more are not in this list: the most unusual are shown.", s.MoreSteps)
		}
		action = []string{"Say yes if all of them are you or your IT provider.", "Otherwise mark the one that is not yours."}
	default: // a sensitive change
		title = person + " " + phrase(worst) + " on " + sourceName(e.w, worst.Source)
		switch {
		// Somebody who came in somewhere else, or as someone else, is told from where they came in: the account of the change alone
		// would not say that an outsider is behind it.
		case s.State.Public && s.State.Entry != "" && (s.State.Entry != worst.Source || s.State.EntryWho != signature.NormAccount(h.Account)):
			title = gotTitle
		case s.State.Public:
			title += " from the internet"
		}
		switch h.Why {
		case whyOutside:
			what = "This was done by somebody on the internet."
		case whyAfterGuess:
			what = "This was done after a password was guessed."
		case whySick:
			what = "It came from a computer that already has an open alarm."
		case whyTwo:
			what = "Two different sensitive changes came one after the other."
		}
		what = strings.TrimSpace(what + " " + strings.Join(all[:min(len(all), 3)], " "))
		first := "If this was not you or your IT provider: change " + password + "."
		action = []string{first}
		for _, k := range s.State.Kinds {
			if u := undone(k.Kind); len(action) < 3 && u != "" {
				action = append(action, u)
			}
		}
	}
	// That somebody got in comes before whatever was done next.
	if s.State.GotIn && h.Why != whyDenied {
		title = gotTitle
	}
	// The words are the rules'; the level is more than they gave it.
	if s.State.Raised != "" && s.Level > s.State.Ruled && h.Why != whyNoticed {
		what = strings.TrimSpace(what + " The AI raised this to " + s.Level.String() + ": " + noticedOpinion(s.State.Raised))
	}
	s.Title, s.What, s.Action = cut(capital(title), 200), cut(what, 600), strings.Join(action[:min(len(action), 3)], "\n")
}

// atLeast says a number of wrong passwords: the counters of an hour stop at gotInAfter.
func atLeast(n int) string {
	if n <= gotInAfter {
		return strconv.Itoa(gotInAfter) + " or more"
	}
	return strconv.Itoa(n)
}

// capital starts a sentence, unless it starts with a name from a log or an address.
func capital(s string) string {
	for _, p := range []string{"the ", "someone ", "somebody "} {
		if strings.HasPrefix(s, p) {
			return strings.ToUpper(s[:1]) + s[1:]
		}
	}
	return s
}
