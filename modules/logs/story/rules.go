package story

import (
	"cmp"
	"math/bits"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/knt048/vedette/modules/logs/signature"
)

// Why a step raised its story: the head of a story says it, and the words are chosen by it.
const (
	whyGuessed     = "guessed"    // wrong passwords, then in
	whySlow        = "slow"       // guessing spread over a day, then in from a new address
	whyMistyped    = "mistyped"   // the same from an ordinary address: likely the person
	whyAdmin       = "admin"      // an administrator from the internet
	whyPlace       = "place"      // a sign-in from a new place
	whyFirst       = "first"      // the first sign-in of an account from outside
	whyAway        = "away"       // the first in a month
	whyAgain       = "again"      // from an address that was part of something serious
	whyPlaceOther  = "placeother" // another account after it
	whyPlaceGuess  = "placeguess"
	whyChange      = "change"  // a sensitive change
	whyTwo         = "two"     // two kinds of sensitive change
	whyOutside     = "outside" // a sensitive change by somebody from the internet
	whyAfterGuess  = "after"   // a change after a guessed password
	whySick        = "sick"    // from a computer under an open alarm
	whyService     = "service" // a program account acted like a person
	whyStops       = "stops"
	whyScan        = "scan"
	whyDoor        = "door"
	whyInside      = "inside"      // computers inside keep trying wrong passwords
	whyInsideNames = "insidenames" // many names from one computer
	whyDenied      = "denied"      // a person said it was not them
	whyNoticed     = "noticed"     // the AI noticed it and no rule did
	whyUnexpected  = "unexpected"  // a person said that what was noticed is not expected
	whyLearned     = "learned"
)

// Kinds of sensitive step.
const (
	kindStops   = "destroy"
	kindLogs    = "logging"
	kindAccount = "account"
	kindRights  = "rights"
	kindExport  = "export"
	kindAccess  = "access"
	kindMgmt    = "mgmt"
	kindScript  = "script"
	kindScan    = "scan"
	kindMoved   = "logchange"
)

// kindOrder is what a title names first.
var kindOrder = []string{kindStops, kindLogs, kindAccount, kindRights, kindExport, kindAccess, kindMgmt, kindScript, kindScan, kindMoved}

func kindRank(k string) int {
	if i := slices.Index(kindOrder, k); i >= 0 {
		return len(kindOrder) - i
	}
	return 0
}

// The accounts a program lends to people who sign in with their own keys: a first sign-in of one of them says nothing.
var keyDoor = regexp.MustCompile(`^(?:git|gitea|gitlab|forgejo|gogs|gitolite\d*)$`)

// The accounts programs run as: no person signs in with them.
var serviceAccount = regexp.MustCompile(`^(?:www-data|apache2?|nginx|httpd?|nobody|mysql|mariadb|postgres|mongodb|redis|tomcat\d*|jenkins|git|php-fpm|daemon|bin|www|wwwrun)$`)

var adminName = regexp.MustCompile(`(?i)admin|^root$`)

func isChange(t string) bool {
	switch t {
	case signature.EventAccountAdded, signature.EventAccountRights, signature.EventSettings, signature.EventAccessOpened,
		signature.EventConfigExported, signature.EventLoggingOff, signature.EventMgmtChanged, signature.EventScriptAdded,
		signature.EventServiceAdded, signature.EventVMOff, signature.EventSnapshotRemoved, signature.EventBackupDeleted:
		return true
	}
	return false
}

func isStop(t string) bool {
	return t == signature.EventVMOff || t == signature.EventSnapshotRemoved || t == signature.EventBackupDeleted
}

// plainKind is the kind of sensitive step a change is by its own fields, before anything about who did it.
func plainKind(r *Row) string {
	switch r.Type {
	case signature.EventAccountAdded:
		if r.Admin || adminName.MatchString(r.Object) {
			return kindAccount
		}
	case signature.EventAccountRights:
		if isAdminRights(r) {
			return kindRights
		}
	case signature.EventLoggingOff:
		if r.Action == signature.ActionChanged {
			return kindMoved
		}
		return kindLogs
	case signature.EventAccessOpened:
		return kindAccess
	case signature.EventConfigExported:
		return kindExport
	case signature.EventMgmtChanged:
		return kindMgmt
	case signature.EventScriptAdded:
		return kindScript
	}
	return ""
}

func isAdminRights(r *Row) bool {
	adm := r.Admin || r.Action == signature.ActionGranted || adminName.MatchString(r.Object)
	return adm && (r.Action != signature.ActionChanged || r.Admin)
}

func copyKey(r *Row) string {
	return r.Type + "|" + r.Who + "|" + strings.ToLower(r.Object) + "|" + r.Action
}

// feed holds back what the next lines may explain, then applies the rest.
func (e *Engine) feed(r Row) {
	if isChange(r.Type) {
		// Rows come about in the order of their time: the old ones are at the front.
		old := 0
		for old < len(e.originals) && (r.At.Sub(e.originals[old].at) > copySpan || len(e.originals)-old >= maxPairing) {
			old++
		}
		e.originals = e.originals[old:]
		key := copyKey(&r)
		if r.Copy {
			said := func(o original) bool { return o.key == key && r.At.Sub(o.at) <= copySpan }
			if slices.ContainsFunc(e.originals, said) || e.hold(r, r.At.Add(copyWait), "copy") {
				e.mark(r.ID, "", nil)
				return
			}
		} else {
			for _, h := range e.waiting(func(h *Hold) bool { return h.Why == "copy" && h.Key == key }) {
				e.unhold(h)
			}
			e.originals = append(e.originals, original{key, r.At})
		}
	}
	if r.Type == signature.EventLoggingOff && r.Action == signature.ActionAdded {
		removed := e.waiting(func(h *Hold) bool { return h.Why == "logserver" && h.Row.SourceID == r.SourceID })
		if len(removed) == 0 {
			r.Type, r.Action = signature.EventSettings, ""
		} else {
			for _, h := range removed {
				e.unhold(h)
				h.Row.Action = signature.ActionChanged
				e.released = r.At // told now, with what ended its wait
				e.apply(h.Row)
				e.released = time.Time{}
			}
			r.Action = signature.ActionChanged
		}
	}
	if r.Type == signature.EventLoggingOff && r.Action == signature.ActionRemoved && !e.cannotWait(r) &&
		e.hold(r, r.At.Add(serverWait), "logserver") {
		e.mark(r.ID, "", nil)
		return
	}
	e.apply(r)
}

// cannotWait says whether a log server taken away is told at once: by somebody from the internet, or who got in.
func (e *Engine) cannotWait(r Row) bool {
	a := e.attribute(&r)
	s := e.story(KindActor, a.key)
	return e.public(a.addr) || s != nil && s.State.GotIn && r.At.Sub(s.Last) <= gap
}

// apply is what a row means, once nothing is waited for.
func (e *Engine) apply(r Row) {
	if r.Type == RowNoticed {
		e.noticed(&r)
		return
	}
	a := e.attribute(&r)
	switch {
	case r.Type == signature.EventSignin && r.OK:
		e.accepted(a, &r)
	case r.Type == signature.EventSignin:
		e.refused(a, &r)
	case isChange(r.Type):
		e.change(a, &r)
	case r.Type == RowScan:
		e.scan(a, &r)
	case r.Type == RowListed:
		e.listed(a, &r)
	case r.Type == RowReport:
		e.report(a, &r)
	case r.Type == RowAnswer:
		e.answer(a, &r)
	case r.Type == RowLearned:
		e.learned(&r)
	default:
		e.mark(r.ID, a.key, nil)
	}
}

// find is the story a new event of a person belongs to: the live one, or a high one of the last three days that the person comes back to
// (live false). An account made in a story belongs to that story.
func (e *Engine) find(a actor, at time.Time) (s *Story, live bool) {
	if a.who != "" {
		if s := e.stories[e.created[a.who]]; s != nil && at.Sub(s.First) <= longLife {
			return s, true
		}
	}
	s = e.story(KindActor, a.key)
	if s == nil {
		return nil, false
	}
	if s.noticedOnly() && near(s, at) {
		return s, true
	}
	life := dayLife
	if s.Level >= LevelHigh {
		life = longLife
	}
	if at.Sub(s.Last) <= gap && at.Sub(s.First) <= life {
		return s, true
	}
	if s.Level >= LevelHigh && at.Sub(s.First) <= longLife {
		return s, false
	}
	return nil, false
}

// askedAbout is the story whose open question is about this very sign-in: later ones of the pair join it.
func (e *Engine) askedAbout(a actor, r *Row) *Story {
	var found *Story
	for s := range e.openQuestions {
		q := s.Question
		if q.Kind == AskSignin && signature.NormAccount(q.Account) == a.who && q.Address == a.addr && q.SourceID == r.SourceID &&
			r.At.Sub(q.At) <= askSpan && (found == nil || s.ID < found.ID) {
			found = s
		}
	}
	return found
}

// ask puts the question of a story, when there is room for one: no open one about the same account (without account: address) in the last
// three days, and three new ones a day.
func (e *Engine) ask(s *Story, kind string, a actor, r *Row) {
	if s.Question != nil || s.State.Answered != "" || !s.State.Asked.IsZero() || e.askDay[utcDay(r.At)] >= maxAskDay {
		return
	}
	for o := range e.openQuestions {
		q := o.Question
		if q.Kind == AskNoticed || r.At.Sub(q.At) > askSpan {
			continue
		}
		if a.who != "" && signature.NormAccount(q.Account) == a.who || a.who == "" && q.Account == "" && q.Address == a.addr {
			return
		}
	}
	e.askDay[utcDay(r.At)]++
	s.State.Asked = r.At
	e.asking[s.ID] = true
	s.Question = &Question{Kind: kind, Account: a.account, Address: a.addr, SourceID: r.SourceID, Class: r.Class, At: r.At}
}

// keepQuiet remembers what is in no story: it becomes the start of one that follows within the hour.
func (e *Engine) keepQuiet(a actor, r *Row, kind string, lv Level) {
	w := e.window(a.key)
	w.quiet = slices.DeleteFunc(w.quiet, func(x seen) bool { return x.row.ID == r.ID || r.At.Sub(x.row.At) > gap })
	if len(w.quiet) >= maxWindow {
		w.quiet = slices.Delete(w.quiet, 0, 1)
	}
	c := *r
	w.quiet = append(w.quiet, seen{&c, kind, lv})
}

// absorb makes what the person did in the hour before the story part of it.
func (e *Engine) absorb(s *Story, a actor, r *Row) {
	w := e.window(a.key)
	for _, q := range w.quiet {
		if q.row.ID == r.ID || r.At.Sub(q.row.At) > gap {
			continue
		}
		e.addStep(s, a, q.row, LevelNone)
		// Where the person came in from the internet, when that was before anything worth telling.
		if q.row.Type == signature.EventSignin && e.public(a.addr) && s.State.Entry == "" {
			s.State.Entry, s.State.EntryWho, s.State.Public = q.row.SourceID, q.row.Who, true
		}
		if q.kind != "" {
			addKind(s, q.kind, q.row)
		}
		e.mark(q.row.ID, a.key, s)
	}
	w.quiet = nil
	for _, f := range w.refused { // also the few wrong passwords that were typing until now
		if r.At.Sub(f.At) <= gap {
			e.addStep(s, a, f, LevelNone)
			e.mark(f.ID, a.key, s)
		}
	}
}

// addKind notes that a sensitive step of a kind was done, and what exactly it was.
func addKind(s *Story, kind string, rows ...*Row) (isNew bool) {
	i := slices.IndexFunc(s.State.Kinds, func(o Kind) bool { return o.Kind == kind })
	if isNew = i < 0; isNew {
		i = len(s.State.Kinds)
		s.State.Kinds = append(s.State.Kinds, Kind{Kind: kind, Source: rows[len(rows)-1].SourceID})
	}
	k := &s.State.Kinds[i]
	for _, r := range rows {
		if did := deed(r); did != "" && len(k.Did) < maxDeeds && !slices.Contains(k.Did, did) {
			k.Did = append(k.Did, did)
		}
	}
	return isNew
}

// SinceFor is since when it is learned what is usual of a source, for a row of it: what learned rules read is news to the box though others
// read the source before.
func (i SourceInfo) SinceFor(r *Row) time.Time {
	if r.Taught && i.Taught.After(i.Since) {
		return i.Taught
	}
	return i.Since
}

// atMost is the highest level a row may give by itself. A line read by rules that the box learned from a few labelled lines of the
// device is never critical by itself: at most high. What a person says about it (a report, an answer) counts as it always does.
func atMost(r *Row, lv Level) Level {
	if r.Taught && r.Type != RowReport && r.Type != RowAnswer {
		return min(lv, LevelHigh)
	}
	return lv
}

// raise sets the level of a story and remembers the step that set it: a higher level, or at the same one a worse act. In a story the
// AI noticed something in, the rules compare with what they made of it themselves, and their first step of medium or higher takes the
// head from a finding whatever level that gave. The level never falls.
func (e *Engine) raise(s *Story, lv Level, h Head, r *Row) {
	lv = atMost(r, lv)
	h.Level = lv
	had := s.Level
	if s.State.AI {
		had = s.State.Ruled
	}
	takes := s.State.AI && s.State.Head.Why == whyNoticed && lv >= LevelMedium
	// What a person said takes the head at its level and keeps it: a later rule of the same level does not ask whether it was them.
	said := func(why string) bool { return why == whyDenied || why == whyUnexpected }
	switch {
	case lv == LevelNone || lv < had && !takes:
		return
	case lv == had && !takes && !said(h.Why) && (kindRank(h.Kind) <= kindRank(s.State.Head.Kind) || said(s.State.Head.Why)):
		return
	}
	rose := lv > had
	s.Level, s.State.Head = max(s.Level, lv), h
	if s.State.AI {
		s.State.Ruled = max(s.State.Ruled, lv)
	}
	if takes && s.Question != nil && s.Question.Kind == AskNoticed { // the rules ask their own
		s.Question = nil
		delete(e.asking, s.ID)
	}
	if rose && lv >= LevelHigh {
		e.sightHigh(s, r.At)
	}
}

// sightHigh marks what was part of a story that became high.
func (e *Engine) sightHigh(s *Story, at time.Time) {
	for _, st := range s.Steps {
		if st.Type == RowNoticed { // what the AI thinks teaches nothing
			continue
		}
		who := signature.NormAccount(st.Account)
		if st.Type != signature.EventSignin || st.Level == LevelNone && !e.public(st.Address) {
			who = ""
		}
		e.blame(s, who, st.SourceID, st.Address, at)
	}
}

// blame marks an address, and the sign-in of this account from it when there is one, as part of a high or critical story: the pair is
// never ordinary by habit, a place where the account (a part of the internet where anybody) was first seen in this story is not theirs,
// and an address of the internet is in doubt whoever signs in from it.
func (e *Engine) blame(s *Story, who, source string, addr netip.Addr, at time.Time) {
	if !addr.IsValid() || e.w.Shared(addr) || s.State.Answered == AnswerYes {
		return
	}
	if e.public(addr) {
		if h, _ := e.habit(HabitBlamed, addr.String(), ""); h.Flags&HabitInHigh == 0 {
			e.sight(HabitBlamed, addr.String(), "", at, HabitInHigh)
		}
	}
	if who == "" {
		return
	}
	e.doubt(HabitPair, who+"@"+source, addr.String(), at)
	e.doubt(HabitAdmin, who+"@"+source, addr.String(), at)
	for _, k := range [...]HabitRef{{HabitPlace, who, signature.Place(addr).String()}, {HabitRegion, Everybody, region(addr).String()}} {
		if h, ok := e.habit(k.Kind, k.Who, k.Value); ok && (!h.First.Before(s.First) || s.State.NewPlace == who) {
			e.doubt(k.Kind, k.Who, k.Value, at)
		}
	}
}

// doubt puts a habit that is there in doubt.
func (e *Engine) doubt(kind, who, value string, at time.Time) {
	if h, ok := e.habit(kind, who, value); ok && h.Flags&HabitInHigh == 0 {
		e.sight(kind, who, value, at, HabitInHigh)
	}
}

// theirs ends the doubt about a sign-in: a person said that it was them. It is not remembered as usual by that (what is, is Known, with
// its own end), only judged again like anybody's.
func (e *Engine) theirs(p PairRef, at time.Time) {
	if p.Who == "" || !p.Address.IsValid() {
		return
	}
	pair, addr := p.Who+"@"+p.SourceID, signature.ActorAddr(p.Address)
	for _, k := range append(whereabouts(p.Who, addr), HabitRef{HabitPair, pair, addr.String()}, HabitRef{HabitAdmin, pair, addr.String()}) {
		e.lift(k.Kind, k.Who, k.Value, at, HabitInHigh|HabitNo)
	}
}

// whereabouts are the habits that say something about where somebody signs in from.
func whereabouts(who string, addr netip.Addr) []HabitRef {
	return []HabitRef{{HabitBlamed, addr.String(), ""}, {HabitPlace, who, signature.Place(addr).String()}, {HabitRegion, Everybody, region(addr).String()}}
}

// region is the part of the internet an address is in, about what one provider holds: the /11 of an IPv4 address, the /32 of an IPv6 one.
func region(a netip.Addr) netip.Prefix {
	a = a.Unmap().WithZone("")
	bits := 11
	if a.Is6() {
		bits = 32
	}
	return netip.PrefixFrom(a, bits).Masked()
}

// forgotten makes news of what a person had remembered and now took back: for one address, or for all an account signed in from.
// Nobody said that it was an intruder, so it is only in doubt.
func (e *Engine) forgotten(r *Row) {
	from := signature.ActorAddr(r.From)
	if r.Who == "" {
		e.doubt(HabitScan, from.String(), "", r.At)
		return
	}
	pair := r.Who + "@" + r.SourceID
	addrs, places := []string{from.String()}, []string{}
	if r.From.IsValid() {
		places = append(places, signature.Place(from).String())
	} else {
		addrs, places = append(e.values(HabitPair, pair), e.values(HabitAdmin, pair)...), e.values(HabitPlace, r.Who)
	}
	for _, v := range addrs {
		e.doubt(HabitPair, pair, v, r.At)
		e.doubt(HabitAdmin, pair, v, r.At)
	}
	for _, v := range places {
		e.doubt(HabitPlace, r.Who, v, r.At)
	}
}

// inDoubt says whether this sign-in, or its address, was part of something serious or was refused by a person.
func (e *Engine) inDoubt(who, source string, addr netip.Addr) bool {
	for _, k := range [...]HabitRef{{HabitBlamed, addr.String(), ""}, {HabitPair, who + "@" + source, addr.String()}} {
		if h, ok := e.habit(k.Kind, k.Who, k.Value); ok && h.Flags&(HabitNo|HabitInHigh) != 0 {
			return true
		}
	}
	return false
}

// done dresses a story that a row changed and tells the loop.
func (e *Engine) done(s *Story, a actor, r *Row) {
	if r.At.After(s.Last) {
		s.Last = r.At
	}
	if s.alarms() && r.Type != RowNoticed && e.public(a.addr) {
		who := ""
		if r.Type == signature.EventSignin && r.OK {
			who = a.who
		}
		e.blame(s, who, r.SourceID, a.addr, r.At)
	}
	e.describe(s)
	e.touch(s)
	e.mark(r.ID, a.key, s)
}

// comesBack marks the step by which a critical story starts again after an hour of quiet.
func comesBack(s *Story, at time.Time) bool { return s.Level == LevelCritical && at.Sub(s.Last) > gap }

// ordinaryPair says whether this very address is how things are for the account: a person remembered it, or it has long been used.
func (e *Engine) ordinaryPair(a actor, r *Row) bool {
	if a.who == "" || !a.addr.IsValid() || a.hidden {
		return false
	}
	if e.w.Known(AskSignin, r.SourceID, a.who, a.addr) {
		return true
	}
	kind := HabitPair
	if r.Class == signature.ClassAdmin { // that they use the VPN from there does not make administering from there usual
		kind = HabitAdmin
	}
	h, ok := e.habit(kind, a.who+"@"+r.SourceID, a.addr.String())
	if !ok || h.Flags&HabitNo != 0 {
		return false
	}
	return h.Flags&HabitYes != 0 || h.Flags&HabitInHigh == 0 && longUsed(h)
}

// ordinaryPlace says whether the account has long been used from this place. Few people keep the same address, and somebody who guesses
// from the internet does not come from the provider of the one whose password it is.
func (e *Engine) ordinaryPlace(a actor, r *Row) bool {
	if a.who == "" || !a.addr.IsValid() || a.hidden || r.Class == signature.ClassAdmin {
		return false
	}
	h, ok := e.habit(HabitPlace, a.who, signature.Place(a.addr).String())
	return ok && h.Flags&(HabitNo|HabitInHigh) == 0 && longUsed(h)
}

// longUsed is seen on three days, the last at least a week after the first.
func longUsed(h Habit) bool { return h.Days >= 3 && h.Last.Sub(h.First) >= 7*24*time.Hour }

// remembered says whether a person said not to ask about this sign-in: for this address, also one that hides many people, or for any
// address. It ends the questions of who and where, never what wrong passwords say.
func (e *Engine) remembered(a actor, r *Row) bool {
	return a.who != "" && (a.addr.IsValid() && e.w.Known(AskSignin, r.SourceID, a.who, a.addr) || e.w.Known(AskSignin, r.SourceID, a.who, netip.Addr{}))
}

// strange says why a sign-in of this account from the internet is news, "" when it is not. The address of one person changes all the
// time, and with it the place; the providers that the people of a site use do not, so what counts is whether anybody here ever came from
// that part of the internet. Then whether the account is used from outside at all.
func (e *Engine) strange(who string, from netip.Addr, at time.Time) string {
	for _, k := range whereabouts(who, from) {
		h, ok := e.habit(k.Kind, k.Who, k.Value)
		switch {
		case ok && h.Flags&HabitYes == 0 && h.Flags&(HabitNo|HabitInHigh) != 0: // it was part of something serious, or refused
			if k.Kind == HabitBlamed {
				return whyAgain
			}
			return whyPlace
		case !ok && k.Kind == HabitRegion && !keyDoor.MatchString(who):
			return whyPlace
		}
	}
	h, ok := e.habit(HabitOutside, who, "")
	switch {
	case ok && at.Sub(h.Last) < awaySpan, keyDoor.MatchString(who):
		return ""
	case ok:
		return whyAway
	}
	return whyFirst
}

func (e *Engine) accepted(a actor, r *Row) {
	public := e.public(a.addr)
	source := e.w.Source(r.SourceID)
	since := source.SinceFor(r)
	learned := !since.IsZero() && r.At.Sub(since) >= e.set.Learn
	pair := a.who + "@" + r.SourceID

	from := a.addr // of the person, also through a VPN
	before := r.RefusedAddr
	if a.hidden || !r.From.IsValid() {
		before = r.RefusedWho
	}
	many := len(r.Tried) >= 3 || r.MoreTried && len(r.Tried) >= 2
	known, newAddress := false, false
	if a.who != "" && from.IsValid() && !a.hidden {
		h, ok := e.habit(HabitPair, pair, from.String())
		newAddress = !ok || h.Flags&HabitNo != 0
		known = e.ordinaryPair(a, r) || e.ordinaryPlace(a, r)
	}

	var lv Level
	var why, odd string // odd: why the sign-in is strange by where it comes from
	gotIn, ask := false, false
	switch {
	case before >= gotInAfter && public:
		if known && !many {
			lv, why = LevelMedium, whyMistyped
			break
		}
		lv, why, gotIn, ask = LevelHigh, whyGuessed, true, true
		if (r.Class == signature.ClassAdmin || r.Class == signature.ClassVPN) && !r.General && !a.hidden {
			lv = LevelCritical
		}
	case before >= gotInAfter && a.hidden:
		lv, why, gotIn = LevelHigh, whyGuessed, true
	case before >= gotInAfter:
		old := !since.IsZero() && r.At.Sub(since) >= 7*24*time.Hour
		if many || newAddress && old {
			lv, why, gotIn = LevelHigh, whyGuessed, true
		}
	case public && newAddress && !known && (r.RefusedAddrDay-before >= 3 || r.RefusedWhoDay >= 10): // three in the last minutes are typing
		lv, why, ask, before = LevelHigh, whySlow, true, max(r.RefusedAddrDay, r.RefusedWhoDay)
	}
	if public && !known && !e.remembered(a, r) {
		if r.Class == signature.ClassAdmin {
			admin := LevelMedium
			if source.AtRisk {
				admin = LevelHigh
			}
			if admin > lv {
				lv, why = admin, whyAdmin
			}
			ask = ask || why != whyMistyped
		} else if lv == LevelNone && learned && a.who != "" && !a.hidden { // a shared address is nobody's place
			if odd = e.strange(a.who, from, r.At); odd != "" {
				lv, why, ask = LevelMedium, odd, true
			}
		}
	}

	s, live := e.find(a, r.At)
	if asked := e.askedAbout(a, r); s == nil && asked != nil {
		s = asked
	}
	if s != nil && s.State.NewPlace != "" && a.who != "" && a.who != s.State.NewPlace {
		lv, why = LevelCritical, whyPlaceOther
	}

	// What was seen is recorded after it was judged.
	if a.who != "" && from.IsValid() && !a.hidden {
		flags := 0
		if lv >= LevelHigh {
			flags = HabitInHigh
		}
		e.sight(HabitPair, pair, from.String(), r.At, flags)
		if public {
			if r.Class == signature.ClassAdmin {
				e.sight(HabitAdmin, pair, from.String(), r.At, flags)
			}
			// Whether they were first seen in something serious is noted with the story (blame).
			e.sight(HabitPlace, a.who, signature.Place(from).String(), r.At, 0)
			if !keyDoor.MatchString(a.who) { // an account that many people use says nothing about where the people of the site come from
				e.sight(HabitRegion, Everybody, region(from).String(), r.At, 0)
			}
			e.sight(HabitOutside, a.who, "", r.At, 0)
			if odd != "" { // what is in doubt is told once more, then it is like any other
				for _, k := range whereabouts(a.who, from) {
					e.lift(k.Kind, k.Who, k.Value, r.At, HabitInHigh)
				}
			}
		}
	}

	switch {
	case s == nil && lv == LevelNone:
		if r.Class == signature.ClassAdmin || public {
			e.keepQuiet(a, r, "", LevelNone)
		}
		e.mark(r.ID, a.key, nil)
		return
	case s != nil && !live && lv == LevelNone && !public && r.Class != signature.ClassAdmin:
		e.mark(r.ID, a.key, nil)
		return
	}
	isNew := s == nil
	if isNew {
		s = e.open(KindActor, a.key, r)
		e.absorb(s, a, r)
	}
	back := !isNew && (public || gotIn) && comesBack(s, r.At)
	if gotIn || why == whySlow {
		if w, ok := e.actors.get(a.key); ok {
			for _, f := range w.refused {
				if r.At.Sub(f.At) <= gap {
					e.addStep(s, a, f, LevelNone)
					e.mark(f.ID, a.key, s)
				}
			}
		}
	}
	step := e.addStep(s, a, r, lv)
	step.Tell = step.Tell || back
	s.State.GotIn = s.State.GotIn || gotIn
	s.State.Public = s.State.Public || public
	if s.State.Entry == "" && (public || gotIn) {
		s.State.Entry, s.State.EntryWho = r.SourceID, a.who
	}
	if odd != "" {
		s.State.NewPlace = a.who
	}
	if !a.hidden && r.From.IsValid() {
		before = max(before, r.RefusedAddrDay) // the counter of the hour stops at gotInAfter
	}
	e.raise(s, lv, Head{Why: why, Account: a.account, Address: a.addr, Source: r.SourceID, Class: r.Class, N: before, Outside: public}, r)
	if ask && learned && public && lv >= LevelMedium {
		e.ask(s, AskSignin, a, r)
	}
	e.done(s, a, r)
}

// countRefused puts a refusal into the windows: the actor's of the last hour, and the source's of the last day when it is from the
// internet.
func (e *Engine) countRefused(a actor, r *Row) *actorWindow {
	w := e.window(a.key)
	w.refused = into(w.refused, r, gap, maxWindow)
	if e.public(a.addr) {
		e.door[r.SourceID] = into(e.door[r.SourceID], r, dayLife, maxDoorDay)
	}
	return w
}

func lines(rows []*Row, since time.Time) (n int) {
	for _, r := range rows {
		if !r.At.Before(since) {
			n += r.Count
		}
	}
	return n
}

func namesTried(rows []*Row) int {
	var names []string
	more := false
	for _, r := range rows {
		more = more || r.MoreTried
		for _, t := range r.Tried {
			if t = signature.NormAccount(t); !slices.Contains(names, t) {
				names = append(names, t)
			}
		}
		if r.Who != "" && !slices.Contains(names, r.Who) {
			names = append(names, r.Who)
		}
	}
	if more && len(names) >= 2 {
		return max(len(names), 3)
	}
	return len(names)
}

func (e *Engine) refused(a actor, r *Row) {
	w := e.countRefused(a, r)
	burst := lines(w.refused, r.At.Add(-burstSpan)) >= doorBurst
	s, _ := e.find(a, r.At)
	if s == nil {
		if o := e.story(KindActor, a.key); o != nil && o.State.Guessing && r.At.Sub(o.First) < dayLife {
			s = o
		}
	}
	if s != nil && s.Kind == KindActor {
		back := burst && comesBack(s, r.At)
		step := e.addStep(s, a, r, LevelNone)
		step.Tell = step.Tell || back
		if s.State.NewPlace != "" && burst {
			if lv := atMost(r, LevelCritical); step.Level < lv {
				step.Level = lv
				weigh(s, lv, r.At)
			}
			e.raise(s, LevelCritical, Head{Why: whyPlaceGuess, Address: a.addr, Source: r.SourceID, Outside: true}, r)
		}
		e.done(s, a, r)
		return
	}
	if e.public(a.addr) {
		e.tried(a, r, w, burst)
		return
	}
	if !burst {
		e.mark(r.ID, a.key, nil)
		return
	}
	n := lines(w.refused, r.At.Add(-gap))
	if namesTried(w.refused) >= 3 {
		s = e.open(KindActor, a.key, r)
		s.State.Guessing = true
		for _, f := range w.refused {
			e.addStep(s, a, f, LevelMedium)
			e.mark(f.ID, a.key, s)
		}
		e.raise(s, LevelMedium, Head{Why: whyInsideNames, Address: a.addr, Source: r.SourceID, N: n}, r)
		e.done(s, a, r)
		return
	}
	// One per source and day: usually a device with an old saved password. The day runs from the story's first step, not from midnight,
	// which would cut a job of the night in two.
	s = e.story(KindInside, r.SourceID)
	var counted time.Time // what the story of the day before already holds
	if s != nil && r.At.Sub(s.First) >= dayLife {
		s, counted = nil, s.Last
	}
	if s == nil {
		s = e.open(KindInside, r.SourceID, r)
	}
	for _, f := range w.refused {
		if !f.At.After(counted) {
			continue
		}
		e.addStep(s, a, f, LevelMedium)
		e.mark(f.ID, a.key, s)
	}
	e.raise(s, LevelMedium, Head{Why: whyInside, Source: r.SourceID}, r)
	e.done(s, a, r)
}

// tried is a refusal from the internet that belongs to no person's story: the sign-in page of the source is being tried.
func (e *Engine) tried(a actor, r *Row, w *actorWindow, burst bool) {
	day := e.door[r.SourceID]
	head := Head{Why: whyDoor, Source: r.SourceID, Outside: true}
	s := e.story(KindDoor, r.SourceID)
	if s != nil && r.At.Sub(s.Last) <= longLife {
		e.addStep(s, a, r, LevelMedium)
		e.sight(HabitDoor, r.SourceID, "", r.At, 0)
		e.done(s, a, r)
		return
	}
	if !burst && lines(day, r.At.Add(-dayLife)) < doorDay {
		e.mark(r.ID, a.key, nil)
		return
	}
	h, ok := e.habit(HabitDoor, r.SourceID, "")
	e.sight(HabitDoor, r.SourceID, "", r.At, 0)
	if ok && r.At.Sub(h.Last) <= doorQuiet {
		e.mark(r.ID, a.key, nil)
		return
	}
	s = e.open(KindDoor, r.SourceID, r)
	first := day
	if burst {
		first = w.refused
	}
	for _, f := range first {
		e.addStep(s, a, f, LevelMedium)
		e.mark(f.ID, a.key, s)
	}
	e.raise(s, LevelMedium, head, r)
	e.done(s, a, r)
}

// countStop keeps the stops and deletions of one account on a source, and says whether they are many, how many, and when the run they
// belong to began.
func (e *Engine) countStop(a actor, r *Row) (many bool, size int, earlier []*Row, run time.Time) {
	who := a.who
	if who == "" {
		who = linkAddr(a.addr)
	}
	w := e.window("stops:" + r.SourceID + "|" + who)
	if !slices.ContainsFunc(w.stops, func(x *Row) bool { return r.At.Sub(x.At) <= stopSpan }) {
		w.run = r.At
	}
	w.stops = into(w.stops, r, stopSpan, maxStops)
	// The same stop is written by some devices in more than one way: each way is counted by itself.
	forms := map[string]map[string]bool{}
	total, weight := 0, 1
	for i, x := range w.stops {
		thing := x.Type + "|" + x.Object
		if x.Object == "" {
			thing += "#" + strconv.Itoa(i)
		}
		if forms[x.Form] == nil {
			forms[x.Form] = map[string]bool{}
		}
		forms[x.Form][thing] = true
		total = max(total, len(forms[x.Form]))
		weight = max(weight, x.Weight)
	}
	size = total + weight - 1
	return size >= stopTotal, size, w.stops, w.run
}

// usualRun says whether a mass of this size (or half of it) was removed on earlier days by this account about this time of day. A run
// belongs to the hour it began in, and the hours beside it count too: a job that starts at two o'clock starts at one minute to two on
// some nights, and an hour earlier in winter.
func (e *Engine) usualRun(k HabitRef, began time.Time, step int, at time.Time) bool {
	days := 0
	for _, near := range [...]int{23, 0, 1} {
		hour := strconv.Itoa((began.UTC().Hour() + near) % 24)
		if h, _ := e.habit(k.Kind, k.Who, hour); h.Flags&HabitNo != 0 {
			return false
		}
		h, _ := e.habit(k.Kind, k.Who, hour+"/"+strconv.Itoa(max(step-1, sizeStep(stopTotal))))
		days += daysBefore(h, at)
	}
	return days >= scanDays
}

// routineKey is the habit that could make a change ordinary the next time.
func routineKey(a actor, r *Row) (HabitRef, bool) {
	pair := cmp.Or(r.Who, a.who) + "@" + r.SourceID // a row of the hour before may be of another account than the one at hand
	switch {
	case isStop(r.Type):
		return HabitRef{HabitDestroy, pair, strconv.Itoa(r.At.UTC().Hour())}, true
	case r.Type == signature.EventAccountRights && r.Action == signature.ActionRoot:
		return HabitRef{HabitService, pair, cut(r.Object, 120)}, true
	case r.Type == signature.EventConfigExported:
		return HabitRef{HabitExport, pair, linkAddr(a.addr)}, true
	}
	return HabitRef{}, false
}

// sizeStep groups how much was removed at once by doubling: a routine covers its own group and the next one up.
func sizeStep(n int) int { return max(bits.Len(uint(n)), bits.Len(uint(stopTotal))) }

func (e *Engine) change(a actor, r *Row) {
	public := e.public(a.addr)
	s, _ := e.find(a, r.At)
	got := s != nil && s.State.GotIn
	outside := public || got
	pair := a.who + "@" + r.SourceID

	var lv Level
	var why, kind string
	var before []*Row // stops that came before this one
	ordinary := false
	switch r.Type {
	case signature.EventAccountAdded:
		adm := r.Admin || adminName.MatchString(r.Object)
		if adm || outside {
			kind = kindAccount
		}
		if adm {
			lv, why = LevelHigh, whyChange
		}
	case signature.EventAccountRights:
		switch {
		case r.Action == signature.ActionRoot:
			k, _ := routineKey(a, r)
			h, _ := e.habit(k.Kind, k.Who, k.Value)
			ordinary = daysBefore(h, r.At) >= scanDays && h.Flags&HabitNo == 0 && !public
			e.sight(k.Kind, k.Who, k.Value, r.At, 0)
			if !ordinary {
				kind, lv, why = kindRights, LevelCritical, whyService
			}
		case isAdminRights(r):
			kind, lv, why = kindRights, LevelHigh, whyChange
		}
	case signature.EventLoggingOff:
		if kind = plainKind(r); kind == kindMoved {
			lv, why = LevelMedium, whyChange
		} else {
			lv, why = LevelHigh, whyChange
		}
	case signature.EventAccessOpened:
		kind, lv, why = kindAccess, LevelMedium, whyChange
	case signature.EventConfigExported:
		kind = kindExport
		to := linkAddr(a.addr)
		if h, ok := e.habit(HabitExport, pair, to); !ok || h.Flags&HabitNo != 0 {
			lv, why = LevelMedium, whyChange
		}
		e.sight(HabitExport, pair, to, r.At, 0)
	case signature.EventMgmtChanged:
		kind = kindMgmt
	case signature.EventScriptAdded:
		kind = kindScript
	case signature.EventVMOff, signature.EventSnapshotRemoved, signature.EventBackupDeleted:
		if r.Type == signature.EventSnapshotRemoved && !outside {
			break
		}
		many, size, rows, began := e.countStop(a, r)
		if !many {
			break // one or two are nobody's routine either
		}
		// Routine is what was as large on earlier days about this time: far more than that is told.
		k, _ := routineKey(a, r)
		step := sizeStep(size)
		ordinary = !public && e.usualRun(k, began, step, r.At)
		if !outside {
			e.sight(k.Kind, k.Who, strconv.Itoa(began.UTC().Hour())+"/"+strconv.Itoa(step), r.At, 0)
		}
		if !ordinary {
			kind, lv, why, before = kindStops, LevelHigh, whyStops, rows
			if outside || a.computer.IsValid() {
				lv = LevelCritical
			}
		}
	}

	if kind != "" {
		kinds := []string{kind}
		if w, ok := e.actors.get(a.key); ok {
			for _, q := range w.quiet {
				if q.kind != "" && r.At.Sub(q.row.At) <= gap {
					kinds = append(kinds, q.kind)
				}
			}
		}
		if s != nil {
			for _, k := range s.State.Kinds {
				kinds = append(kinds, k.Kind)
			}
		}
		var different []string
		for _, k := range kinds {
			if k == kindMoved {
				k = kindLogs
			}
			if k != kindScan && !slices.Contains(different, k) {
				different = append(different, k)
			}
		}
		switch {
		case kind != kindMoved && e.underAlarm(a, r, s):
			lv, why = LevelCritical, whySick
		case outside && kind == kindMoved:
			if got {
				lv = max(lv, LevelHigh)
			}
		case outside:
			lv, why = LevelCritical, whyOutside
			if !public {
				why = whyAfterGuess
			}
		case kind != kindStops && len(different) >= 2 && lv < LevelHigh:
			lv, why = LevelHigh, whyTwo
		}
		if s != nil && s.State.NewPlace != "" && (kind == kindAccount || kind == kindLogs) {
			lv = LevelCritical
		}
		if serviceAccount.MatchString(a.who) && kind == kindScript && lv < LevelHigh {
			lv, why = LevelHigh, whyService
		}
	}
	if got && lv < LevelCritical && s.State.Public && r.Type != signature.EventServiceAdded && !ordinary {
		lv, why = LevelCritical, whyAfterGuess
	}

	if s == nil && lv == LevelNone {
		e.keepQuiet(a, r, kind, lv)
		e.mark(r.ID, a.key, nil)
		return
	}
	isNew := s == nil
	if isNew {
		s = e.open(KindActor, a.key, r)
		e.absorb(s, a, r)
	}
	for _, x := range before {
		if x.ID != r.ID {
			e.addStep(s, a, x, LevelNone)
			e.mark(x.ID, a.key, s)
		}
	}
	back := !isNew && (kind != "" || public || got) && comesBack(s, r.At)
	high := s.Level >= LevelHigh
	step := e.addStep(s, a, r, lv)
	newKind := kind != "" && addKind(s, kind, slices.Concat(before, []*Row{r})...)
	// The message about a story that was already serious does not say what it does next by itself.
	step.Tell = step.Tell || back || high && newKind && kind != kindMoved
	if r.Type == signature.EventAccountAdded {
		if made := signature.NormAccount(r.Object); made != "" && len(s.State.Created) < 10 && !slices.Contains(s.State.Created, made) {
			s.State.Created = append(s.State.Created, made)
			e.created[made] = s.ID
		}
	}
	s.State.Public = s.State.Public || public
	e.raise(s, lv, Head{Why: why, Kind: kind, Account: a.account, Address: a.addr, Source: r.SourceID,
		Object: r.Object, Outside: outside}, r)
	e.done(s, a, r)
}

// underAlarm says whether the computer a change came from is itself under an open alarm.
func (e *Engine) underAlarm(a actor, r *Row, except *Story) bool {
	from := r.From
	if !from.IsValid() || a.hidden || e.public(from) {
		return false
	}
	id := ""
	if except != nil {
		id = except.ID
	}
	if e.w.Alarmed(from, id) {
		return true
	}
	// Stories of this pass are not incidents yet.
	for other := range e.dirty {
		s := e.stories[other]
		if s != nil && other != id && s.alarms() && r.At.Sub(s.Last) <= longLife && (s.Address == from || slices.Contains(s.Inside, from)) {
			return true
		}
	}
	return false
}

func (e *Engine) scan(a actor, r *Row) {
	from := r.From
	if !from.IsValid() || e.w.Own(from) || e.w.Shared(from) || e.w.Server(from) {
		e.mark(r.ID, a.key, nil)
		return
	}
	s, _ := e.find(a, r.At)
	outside := e.public(a.addr) || a.computer.IsValid() || s != nil && s.State.Public
	computer := signature.ActorAddr(from).String()
	h, ok := e.habit(HabitScan, computer, "")
	ordinary := e.w.Known(AskScan, r.SourceID, "", from) || ok && h.Flags&HabitNo == 0 && (h.Flags&HabitYes != 0 || h.Flags&HabitInHigh == 0 && daysBefore(h, r.At) >= scanDays)
	e.sight(HabitScan, computer, "", r.At, 0)
	if ordinary && !outside {
		e.mark(r.ID, a.key, nil)
		return
	}
	lv, why := LevelCritical, whyScan
	if !outside {
		lv = LevelHigh
		if since := e.w.Source(r.SourceID).Since; since.IsZero() || r.At.Sub(since) < e.set.LearnScan {
			lv = LevelMedium
		}
		if s != nil && s.State.NewPlace != "" {
			lv = LevelCritical
		}
	}
	isNew := s == nil
	if isNew {
		s = e.open(KindActor, a.key, r)
		e.absorb(s, a, r)
	}
	back := !isNew && comesBack(s, r.At)
	high := s.Level >= LevelHigh
	step := e.addStep(s, a, r, lv)
	newKind := addKind(s, kindScan, r)
	step.Tell = step.Tell || back || high && newKind
	e.raise(s, lv, Head{Why: why, Kind: kindScan, Account: a.account, Address: a.addr, Source: r.SourceID,
		N: r.Targets, Outside: outside}, r)
	if h := &s.State.Head; h.Why == whyScan && h.Address == a.addr { // a scan that goes on: the sentence counts what its step counts
		h.N = max(h.N, r.Targets)
	}
	if !outside {
		q := a
		q.addr = from
		e.ask(s, AskScan, q, r)
	}
	e.done(s, a, r)
}

// listed puts a connection to a listed address into the story of who made it, for context only: it never raises the story, never keeps it
// alive and never names it (the incident of the address does that).
func (e *Engine) listed(a actor, r *Row) {
	s, live := e.find(a, r.At)
	if s == nil || !live || r.Listed == nil {
		e.mark(r.ID, a.key, nil)
		return
	}
	e.addStep(s, a, r, LevelNone)
	e.touch(s)
	e.mark(r.ID, a.key, s)
}

// pairHabits records what a person said about an account and an address.
func (e *Engine) pairHabits(who, source string, addr netip.Addr, at time.Time, flag int) {
	if who == "" || !addr.IsValid() {
		return
	}
	pair := who + "@" + source
	e.sight(HabitPair, pair, addr.String(), at, flag)
	e.sight(HabitAdmin, pair, addr.String(), at, flag)
	if e.public(addr) {
		e.sight(HabitPlace, who, signature.Place(addr).String(), at, flag)
	}
}

// refuse marks what could be ordinary later as not theirs: a person said so.
func (e *Engine) refuse(at time.Time, refs ...HabitRef) {
	for _, k := range refs {
		e.sight(k.Kind, k.Who, k.Value, at, HabitNo)
	}
}

func (e *Engine) report(a actor, r *Row) {
	s, _ := e.find(a, r.At)
	if s == nil {
		s = e.open(KindActor, a.key, r)
	}
	e.pairHabits(a.who, r.SourceID, a.addr, r.At, HabitNo)
	// The act that was pointed at, and everything done in its story.
	said := *r
	said.Type, said.At = r.ReportedType, r.ReportedAt
	if k, ok := routineKey(a, &said); ok {
		e.refuse(r.At, k)
	}
	e.refuse(r.At, s.State.Routines...)
	if from := r.From; from.IsValid() {
		computer := signature.ActorAddr(from).String()
		if _, ok := e.habit(HabitScan, computer, ""); ok {
			e.sight(HabitScan, computer, "", r.At, HabitNo)
		}
	}
	e.addStep(s, a, r, LevelCritical)
	s.Question = nil
	account := a.account
	if !r.OK && r.Class != "" {
		account = "" // a refused sign-in: the name was only tried
	}
	e.raise(s, LevelCritical, Head{Why: whyDenied, Account: account, Address: a.addr, Source: r.SourceID}, r)
	e.done(s, a, r)
	if r.Report != 0 {
		e.mark(r.Report, "", s) // the row the person pointed at leads to the incident
	}
}

func (e *Engine) answer(a actor, r *Row) {
	if r.Answer == nil {
		e.mark(r.ID, a.key, nil)
		return
	}
	value := r.Answer.Value
	if value == AnswerForget {
		e.forgotten(r)
		e.mark(r.ID, a.key, nil)
		return
	}
	s := e.stories[r.Answer.Story]
	if r.Answer.Asked == AskNoticed || s != nil && s.Question != nil && s.Question.Kind == AskNoticed {
		e.answerNoticed(s, a, r)
		return
	}
	if s != nil && s.Question == nil && value == AnswerClosed { // it asked nothing, or was answered before: only what follows is news
		s.State.Closed = r.At
		e.touch(s)
		e.mark(r.ID, a.key, s)
		return
	}
	// What was asked: the open question of the story, or, once it was closed, what the incident showed when it was opened again.
	asked := &Question{Kind: r.Answer.Asked, Account: r.Account, Address: r.From, SourceID: r.SourceID}
	if s != nil && s.Question != nil {
		asked = s.Question
	}
	var pairs []PairRef
	scanned, listed := netip.Addr{}, false
	switch {
	case asked.Kind == AskScan:
		scanned = asked.Address
	case asked.Kind == AskLearned && s != nil:
		pairs, listed = s.State.Pairs, true
	case asked.Kind == AskSignin:
		pairs = []PairRef{{Who: signature.NormAccount(asked.Account), Address: asked.Address, SourceID: asked.SourceID}}
	}
	// A "yes" lasts only as far as the person chose: what is to be remembered is in what is known, with its own end. The list of a
	// learned source has no such choice, and its "yes" makes the listed sign-ins usual. A "no" is kept whatever was asked.
	flag := 0
	switch {
	case value == AnswerNo:
		flag = HabitNo
	case value == AnswerYes && listed:
		flag = HabitYes
	}
	if flag != 0 {
		for _, p := range pairs {
			if flag == HabitYes && (e.inDoubt(p.Who, p.SourceID, p.Address) || e.w.Alarmed(p.Address, "")) {
				continue // it became part of something serious after the list was made
			}
			e.pairHabits(p.Who, p.SourceID, p.Address, r.At, flag)
		}
		if scanned.IsValid() {
			e.sight(HabitScan, signature.ActorAddr(scanned).String(), "", r.At, flag)
		}
	} else if value == AnswerYes {
		for _, p := range pairs {
			e.theirs(p, r.At)
		}
		if scanned.IsValid() {
			e.lift(HabitScan, signature.ActorAddr(scanned).String(), "", r.At, HabitInHigh|HabitNo)
		}
	}
	if s == nil {
		e.mark(r.ID, a.key, nil)
		return
	}
	s.Question, s.State.Answered, s.State.Closed = nil, value, r.At
	if value == AnswerYes {
		s.State.NewPlace = "" // the visit is theirs: what follows it is not a stranger's
	}
	if value == AnswerNo {
		e.refuse(r.At, s.State.Routines...)
	}
	if value == AnswerYes || value == AnswerNo {
		row := *r
		if row.Account == "" {
			row.Account, row.From = s.Account, s.Address
		}
		lv := LevelNone
		if value == AnswerNo {
			lv = LevelCritical
		}
		e.addStep(s, a, &row, lv)
		if value == AnswerNo {
			account, address, source := asked.Account, asked.Address, asked.SourceID
			if account == "" && !address.IsValid() {
				account, address = s.Account, s.Address
			}
			if source == "" {
				source = s.Source
			}
			e.raise(s, lv, Head{Why: whyDenied, Account: account, Address: address, Source: source, Object: asked.Kind}, r)
		}
	}
	e.describe(s)
	e.touch(s)
	e.mark(r.ID, a.key, s)
}

// learned asks once about everybody who signed in from the internet while a source was being learned. Who was part of something serious
// is left out: the box told of it already, and a "yes" to a list must not make an intruder ordinary.
func (e *Engine) learned(r *Row) {
	e.sight(HabitLearned, r.SourceID, "", r.At, 0)
	all := e.w.Pairs(r.SourceID)
	people := map[netip.Prefix][]string{}
	for _, p := range all {
		if k := region(p.From); !slices.Contains(people[k], p.Who) {
			people[k] = append(people[k], p.Who)
		}
	}
	// Several people come from the providers of the place; a stranger stands out by where he comes from.
	slices.SortStableFunc(all, func(a, b Pair) int {
		return cmp.Compare(min(len(people[region(a.From)]), 3), min(len(people[region(b.From)]), 3))
	})
	var pairs []Pair
	more := 0
	for _, p := range all {
		switch {
		case e.inDoubt(p.Who, r.SourceID, p.From):
		case len(pairs) == MaxSteps:
			more++
		case !e.w.Alarmed(p.From, ""):
			pairs = append(pairs, p)
		}
	}
	if len(pairs) == 0 || e.story(KindLearned, r.SourceID) != nil {
		e.mark(r.ID, "", nil)
		return
	}
	s := e.open(KindLearned, r.SourceID, r)
	for i, p := range pairs {
		s.State.Pairs = append(s.State.Pairs, PairRef{Who: p.Who, Address: p.From, SourceID: r.SourceID})
		s.Steps = append(s.Steps, Step{Key: "p" + strconv.Itoa(i), At: p.First, Until: p.Last, N: max(p.Days, 1), Type: signature.EventSignin,
			Level: LevelMedium, Text: pairText(p, e.w), Account: clean(p.Who, 64), Address: p.From, SourceID: r.SourceID})
	}
	s.Sources = []string{r.SourceID}
	s.MoreSteps = more
	e.raise(s, LevelMedium, Head{Why: whyLearned, Source: r.SourceID, N: len(s.Steps)}, r)
	weigh(s, LevelMedium, r.At)
	s.State.Asked = r.At
	e.askDay[utcDay(r.At)]++
	e.asking[s.ID] = true
	s.Question = &Question{Kind: AskLearned, SourceID: r.SourceID, At: r.At}
	e.done(s, actor{}, r)
}
