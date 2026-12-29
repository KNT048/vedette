// Package story turns the events read from the logs into stories: what one person did, in order, how serious it is, the sentence that says
// it and at most one question. It is pure: no database, no clock and no network. One loop (modules/logs) hands it the stored events in
// order, answers what it asks about the box (World), stores what changed (Take) and tells it.
//
// The same rows in the same order give the same stories, whatever they are split into and however often the state was saved and loaded in
// between. Every text of a row was written by strangers.
package story

import (
	"net/netip"
	"time"

	"github.com/knt048/vedette/modules/logs/signature"
)

// Row types the box makes itself, next to the event types of the signature package.
const (
	RowScan    = "scan"    // one address of the office network tried many others (Targets)
	RowListed  = "listed"  // an address or name that a threat list has was reached, tried or looked up (Listed)
	RowReport  = "report"  // a person said "this was not us" about an activity row (Report)
	RowAnswer  = "answer"  // a person answered the question of a story, or closed its incident (Answer)
	RowLearned = "learned" // a source has been read for as long as it takes to know what is usual
	RowNoticed = "noticed" // the AI noticed something in stored lines (Noticed): the fields of the row are those of the line, never the AI's
)

// Row is one stored event: a line read as an event, many alike folded into one, or something the box noted itself.
type Row struct {
	ID       int64 // the row: the same while more lines join it
	Seq      int64 // the change counter: a row that takes more lines gets a new one, higher than every other
	FirstAt  time.Time
	At       time.Time // receive time of its latest line
	SourceID string    // the log source; "" for a row of no source
	Count    int       // the lines it stands for
	signature.Event
	Who string // Account as the rules compare it (signature.NormAccount)

	// Tried are the names of refused sign-ins, at most MaxTried; on an accepted one, those tried from its address before it.
	Tried     []string
	TriedN    []int // how often each of Tried was refused, on a refused row
	MoreTried bool
	// What came before an accepted sign-in: refused ones from its address, and for its account on its source, in the hour before; how
	// many of its address in 24 hours, and of its account from the internet in 24 hours. Counted from every line, whatever was stored.
	RefusedAddr, RefusedWho, RefusedAddrDay, RefusedWhoDay int

	LineFirst, LineLast int64     // ids of its stored lines; 0: not saved
	LineAt              time.Time // receive time of LineLast

	Targets int     // RowScan: how many addresses it tried
	Listed  *Listed // RowListed
	Report  int64   // RowReport: the ID of the row it is about; the event fields are copied from it
	// ReportedType and ReportedAt are the type and time of that row, when it is still stored.
	ReportedType string
	ReportedAt   time.Time
	Answer       *Answer  // RowAnswer
	Noticed      *Noticed // RowNoticed
}

// MaxTried is how many of the names tried a row keeps.
const MaxTried = 5

// Noticed is what the AI says about a stored line. Who it is about and from where are the fields of the row, taken by the box from that
// line. It is the weakest of all rows: it raises a story to high at most, teaches the rules nothing about what is usual, and the first
// step of medium or higher that a rule reads takes over the title and the person.
type Noticed struct {
	Story string `json:"story,omitempty"` // the story it belongs to (a check of an incident); "": the rules decide
	What  string `json:"what"`            // break_in, takeover, data_leaving, malware, logging_off; "" for a line that belongs
	Level Level  `json:"level,omitempty"` // LevelMedium or LevelHigh; LevelNone, only with Story: a line that belongs to it
	Run   string `json:"run"`             // the run of the AI that says so (ai_log_run)
	Lines int    `json:"lines,omitempty"` // how many lines it rests on, in all sources
	About string `json:"about,omitempty"` // the source a finding with no person is about: its rows of other sources join there
	Via   string `json:"via,omitempty"`   // the source at the address its person came from: a device that sends its log
	// Account and Addr are whom it is about (Engine.Whom), kept with the row: its line can say another address than its story, the one a
	// VPN handed out for the session.
	Account string     `json:"account,omitempty"`
	Addr    netip.Addr `json:"addr,omitzero"`
	// Shows are the accounts that got in or changed something in its lines, and the addresses of the internet they did it from: a later
	// finding of the same that shows more is not the same.
	Shows []string `json:"shows,omitempty"`
	// Told is when the box took the finding and Opens that no story of the person was live then: what bounds how many it opens a day.
	Told  time.Time `json:"told,omitzero"`
	Opens bool      `json:"opens,omitempty"`
}

// What a finding shows (Noticed.Shows) starts with one of these.
const (
	ShowsAccount = "account " // an account, as the rules compare them
	ShowsFrom    = "from "    // an address of the internet
)

// Listed is the destination of a RowListed. From is the inside address that asked for it. Blocked and LookedUp say that no connection was
// seen: the device that logged it stopped it, or only the name was asked for.
type Listed struct {
	Dest     string `json:"dest"`
	Lists    string `json:"lists"`
	Blocked  bool   `json:"blocked,omitempty"`
	LookedUp bool   `json:"looked_up,omitempty"`
}

// Answer is what a person said about the question of a story.
type Answer struct {
	Story    string `json:"story"`
	Value    string `json:"value"`              // AnswerYes, AnswerNo, AnswerClosed, AnswerForget
	Remember string `json:"remember,omitempty"` // with yes: "address", "account", or ""
	By       string `json:"by,omitempty"`
	// Asked is the kind of the question the incident showed, "" when it asked none; who, from where and on which source are in the row.
	Asked string `json:"asked,omitempty"`
}

// Values of an answer.
const (
	AnswerYes    = "yes"
	AnswerNo     = "no"
	AnswerClosed = "closed" // the incident was resolved without answering
	AnswerForget = "forget" // a "yes" of before is taken back: no story, the next sign-in or look around is asked about again
)

// Level is how serious something is.
type Level int

// Levels. LevelNone: only the diary.
const (
	LevelNone Level = iota
	LevelLow
	LevelMedium
	LevelHigh
	LevelCritical
)

// String is the severity word the other modules use; "" for LevelNone.
func (l Level) String() string { return [...]string{"", "low", "medium", "high", "critical"}[l] }

// Kinds of story.
const (
	KindActor   = "actor"   // what one person did
	KindDoor    = "door"    // a sign-in page that is open to the internet and being tried; nobody got in
	KindInside  = "inside"  // computers inside keep trying wrong passwords
	KindLearned = "learned" // the outside addresses that signed in while the box learned a source: a question
)

// Story is the whole state of a story. It is stored as JSON and told as a state, never as a change.
type Story struct {
	ID   string `json:"id"` // "st-<epoch>-<letter of the kind><id of its first row>"
	Kind string `json:"kind"`
	Key  string `json:"key"` // the actor, or the source: one live story per key and kind
	Rev  int64  `json:"rev"` // the highest Seq the engine had read when it last changed

	Level Level `json:"level"`
	// Rose is the level this state reached for the first time; LevelNone when it did not rise. It is told once and not stored.
	Rose Level `json:"-"`
	// Quiet: every change since the last Take came from events older than a day (the module was off): the state is stored, not told.
	Quiet bool `json:"-"`

	Title  string `json:"title"`  // at most 200 characters, from the step that set the level
	What   string `json:"what"`   // why it matters, at most 600
	Action string `json:"action"` // what to do, at most three lines
	// Account and Address are of the person: of the step that set the level. A name that was only refused is never here.
	Account string     `json:"account"`
	Address netip.Addr `json:"address,omitzero"`
	Source  string     `json:"source"` // the log source of the step that set the level

	First   time.Time `json:"first"`
	Last    time.Time `json:"last"`
	Weighty time.Time `json:"weighty,omitzero"` // when the latest step of LevelMedium or higher was told (Step.News)

	// Once: a story that is told once and, when a person closed it, not again.
	Once bool `json:"once,omitempty"`
	// Told: the story was handed out to be told at least once, so there is an incident a row can link to. The loop sets it.
	Told bool `json:"told,omitempty"`

	Sources []string     `json:"sources"`          // log sources, in the order they joined (at most MaxSources)
	Inside  []netip.Addr `json:"inside,omitempty"` // inside computers the person used (at most MaxSources)

	Steps     []Step    `json:"steps"` // at most MaxSteps: those of LevelMedium or higher stay, then the latest
	MoreSteps int       `json:"more_steps,omitempty"`
	Question  *Question `json:"question,omitempty"` // the open one

	// State is what the rules remember about the story; nobody else reads it.
	State State `json:"state"`
}

// Latest is when something last happened to the story: its last line, or a finding told later than its lines. A story lives from then.
func (s *Story) Latest() time.Time {
	if s.Weighty.After(s.Last) {
		return s.Weighty
	}
	return s.Last
}

// Limits of a story.
const (
	MaxSteps   = 40
	MaxSources = 20
)

// Step is one thing that happened in a story, in the words of the diary.
type Step struct {
	Key      string     `json:"key"` // the same while more lines join it, at most 64 characters
	At       time.Time  `json:"at"`
	Until    time.Time  `json:"until,omitzero"` // the latest line, when it stands for several
	N        int        `json:"n"`
	Type     string     `json:"type"`
	Level    Level      `json:"level"` // how serious it is by itself; below LevelMedium it only says how the rest came about
	Text     string     `json:"text"`
	Detail   string     `json:"detail,omitempty"` // StepDetail: what exactly, in the device's words
	Account  string     `json:"account,omitempty"`
	Address  netip.Addr `json:"address,omitzero"`
	SourceID string     `json:"source_id,omitempty"`
	// News is when what is new in the step was told, when that is later than At (toldAt): what counts after a person resolved.
	News   time.Time `json:"news,omitzero"`
	Line   int64     `json:"line,omitempty"` // a stored line that shows it; 0: not saved
	LineAt time.Time `json:"line_at,omitzero"`
	// Tell: worth a message by itself, although the story was told before.
	Tell bool `json:"tell,omitempty"`
}

// Kinds of question.
const (
	AskSignin  = "signin"  // was this sign-in you, or your IT provider?
	AskScan    = "scan"    // is this computer meant to look at the others?
	AskLearned = "learned" // do you know all of these?
	AskNoticed = "noticed" // is this expected? (a story that only the AI's findings opened)
)

// Question is the one thing a story asks.
type Question struct {
	Kind     string     `json:"kind"`
	Account  string     `json:"account,omitempty"`
	Address  netip.Addr `json:"address,omitzero"`
	SourceID string     `json:"source_id,omitempty"`
	Class    string     `json:"class,omitempty"`
	What     string     `json:"what,omitempty"` // AskNoticed: Noticed.What
	At       time.Time  `json:"at"`
}

// Names gives the names a sentence uses.
type Names interface {
	Name(a netip.Addr) string // the device at an inside address, else the address as text
	Source(id string) SourceInfo
}

// World is what the rules ask about the box: facts, never events.
type World interface {
	Names
	Public(a netip.Addr) bool // an address of the internet
	Shared(a netip.Addr) bool // many people come from it: a gateway, an address that hides others
	Own(a netip.Addr) bool    // the box itself, its scanner, its decoys
	Server(a netip.Addr) bool // its work is to talk to every computer: a domain controller, DNS, monitoring, a scanner
	// Alarmed says whether an open high or critical incident of the last 72 hours is about this inside address, the story except aside.
	Alarmed(a netip.Addr, except string) bool
	Habit(kind, who, value string) (Habit, bool)
	// Values are what is still remembered of one kind of habit of somebody (the places an account signed in from, …).
	Values(kind, who string) []string
	// Known says whether a person said that this is theirs: kind "signin" (who, address) or "scan" (address). It is about exactly this
	// address: no address asks whether the account was remembered from anywhere.
	Known(kind, source, who string, address netip.Addr) bool
	// Pairs lists who signed in to a source from the internet, the rarest first: what RowLearned asks about.
	Pairs(source string) []Pair
}

// Pair is an account and an address of the internet it signed in from.
type Pair struct {
	Who  string
	From netip.Addr
	Habit
}

// SourceInfo is what the rules know about a log source.
type SourceInfo struct {
	Name string
	// Since is when the first event was read from it; zero: none yet. Taught is since when its accepted sign-ins are read by learned rules.
	Since, Taught time.Time
	// Network: a firewall, router, switch, wireless controller or hypervisor: every account it has administers it.
	Network bool
	// AtRisk: the device has a flaw that is being used in attacks.
	AtRisk bool
}

// Kinds of habit: what has been seen before and is therefore ordinary.
const (
	HabitPlace   = "place"      // who: the account; value: the place it signed in from
	HabitRegion  = "region"     // who: Everybody; value: the part of the internet somebody of the site signed in from (region)
	HabitOutside = "outside"    // who: the account; value: "": it signed in from the internet
	HabitAdmin   = "adminpair"  // who: account@source; value: the outside address an administrator used
	HabitPair    = "okpair"     // who: account@source; value: any address it signed in from
	HabitExport  = "export"     // who: account@source; value: the address the settings were downloaded from
	HabitScan    = "scanday"    // who: the address; value: ""
	HabitDestroy = "destroyday" // who: account@source; value: the hour of the day, and "hour/size" for how much was removed in a run that began then
	HabitService = "service"    // who: account@source; value: the command
	HabitDoor    = "door"       // who: the source; value: ""
	HabitLearned = "learned"    // who: the source; value: "": its RowLearned was written
	HabitBlamed  = "blamed"     // who: an address of the internet; value: "": it was part of a high or critical story, or a person refused it
)

// Everybody is who a habit of the whole site is about.
const Everybody = "everybody"

// HabitRef names a habit.
type HabitRef struct {
	Kind  string `json:"kind"`
	Who   string `json:"who"`
	Value string `json:"value"`
}

// Habit is how often something was seen.
type Habit struct {
	First, Last time.Time
	Days        int // different days (UTC)
	Flags       int
}

// Flags of a habit. A later one of HabitNo and HabitYes takes the place of the earlier.
const (
	HabitInHigh = 1 << iota // in doubt: it was part of a high or critical story, or a person took their "yes" back
	HabitNo                 // a person said it was not them
	HabitYes                // a person said it was them
)

// Seen is the habit after one more sighting of it: how a HabitUse is added to what is stored.
func (h Habit) Seen(at time.Time, flags int) Habit {
	switch {
	case h.Days == 0:
		h.First, h.Last, h.Days = at, at, 1
	case utcDay(at) > utcDay(h.Last):
		h.Days++
	}
	if at.After(h.Last) {
		h.Last = at
	}
	if at.Before(h.First) {
		h.First = at
	}
	if flags&HabitNo != 0 {
		h.Flags &^= HabitYes
	}
	h.Flags |= flags
	return h
}

// After is the habit after one use of it.
func (u HabitUse) After(h Habit) Habit {
	if u.Lift != 0 {
		h.Flags &^= u.Lift
		return h
	}
	return h.Seen(u.At, u.Flags)
}

// utcDay numbers the days of the calendar.
func utcDay(t time.Time) int64 { return t.Unix() / 86400 }

// HabitUse is one sighting to add to a habit, or with Lift the flags to take from one that is there: no sighting.
type HabitUse struct {
	Kind, Who, Value string
	At               time.Time
	Flags            int
	Lift             int
}

// Link ties what is seen now to who is behind it.
type Link struct {
	Kind     string     `json:"kind"`
	Key      string     `json:"key"`   // LinkVPN: the office address; LinkSigned: source and account; LinkWas: the office address and Since
	Value    netip.Addr `json:"value"` // the address the person came from
	Who      string     `json:"who"`
	SourceID string     `json:"source_id"`
	At       time.Time  `json:"at"` // the latest line that showed it
	// Since is when the person got the address (LinkVPN; zero: not known): a line from before is not theirs.
	Since time.Time `json:"since,omitzero"`
	Gone  bool      `json:"-"` // to forget
}

// Kinds of link.
const (
	LinkVPN    = "vpn"
	LinkSigned = "signed"
	LinkWas    = "vpnwas" // who had an office address before, from Since to At: what the AI finds is read after it happened
)

// Hold is an event that waits, because what follows can explain it.
type Hold struct {
	Row  Row       `json:"row"`
	Due  time.Time `json:"due"`
	Why  string    `json:"why"`
	Key  string    `json:"key,omitempty"`
	Gone bool      `json:"-"`
}

// RowMark says to whom a row belongs: the actor, and the story it is a step of ("" for none).
type RowMark struct {
	ID           int64
	Actor, Story string
}

// Changes is everything that changed since the last Take, to be stored in one transaction with the cursor.
type Changes struct {
	Stories []*Story
	Links   []Link
	Habits  []HabitUse
	Holds   []Hold
	Rows    []RowMark
}

// Settings are the numbers that need days to be useful: a test lowers them.
type Settings struct {
	Epoch     string        // of the database: part of every story id
	Learn     time.Duration // how long a source is read before something can be new for it
	LearnScan time.Duration // the same for connections between inside computers
}

// DefaultSettings returns the numbers of a real box.
func DefaultSettings(epoch string) Settings {
	return Settings{Epoch: epoch, Learn: 14 * 24 * time.Hour, LearnScan: 3 * 24 * time.Hour}
}
