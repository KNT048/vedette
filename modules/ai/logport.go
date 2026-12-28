package ai

import (
	"context"
	"net/netip"
	"time"
)

// LogBox is what the AI reads of the logs, and how it hands a finding back to them. The adapter is in cmd/vedette; ai never imports logs.
// Every line comes masked (passwords, keys, tokens, names tried that are no account here) and was written by a stranger: it goes to a
// model only as the source kind of log lines (Untrusted), it is never an instruction. nil = no log tools, no watch, no check.
type LogBox interface {
	// Ready says why the logs cannot be read now: "" when they can, else a sentence for a person (the module is off, no source yet).
	Ready(ctx context.Context) (why string, err error)

	Sources(ctx context.Context) ([]LogSourceInfo, error)
	Lines(ctx context.Context, q LogQuery) (LogLines, error)
	Count(ctx context.Context, q LogQuery, by string) (LogCounts, error)
	// Table is every line that matches q, oldest first, masked like every other line, or none of them: when more than most match, they
	// are larger than bytes (LogTableSize) or the time is up, it says how many match by source. A name that was only tried has a
	// stand-in (name1, name2) that is the same within one table. q.Limit and q.Oldest do not count.
	Table(ctx context.Context, q LogQuery, most, bytes int) (LogTable, error)
	// Around reads the lines from 8 minutes before to 2 after each moment, of its source or about its addresses and accounts, one per
	// shape; limit is shared between the moments. About reads what was stored about addresses and accounts over a time.
	// Each line says which pick of its moment it was (LogLine.Pick, Near). Stored are the lines these references name that are still
	// kept, in the order asked.
	Around(ctx context.Context, moments []LogMoment, limit int) (LogLines, error)
	Stored(ctx context.Context, refs []string) (LogLines, error)
	About(ctx context.Context, who LogWho, from, to time.Time, limit int) (LogLines, error)
	// Activity is the diary: what people and devices did, as sentences, newest first.
	Activity(ctx context.Context, who LogWho, from, to time.Time, limit int) ([]LogDeed, error)
	// Story is one story with its steps; Stories are those of medium or higher since a time, with what a person did about them.
	Story(ctx context.Context, id string) (LogStory, bool, error)
	Stories(ctx context.Context, since time.Time, limit int) ([]LogStory, error)
	// Others are the incidents of the box since a time that are no stories: a listed address, an intrusion, an unknown device.
	Others(ctx context.Context, since time.Time, limit int) ([]LogOther, error)

	// News is what waits for a look, oldest first; NewsRead marks what a finished look had in its pack.
	News(ctx context.Context, limit int) (items []LogNews, waiting int, err error)
	NewsRead(ctx context.Context, ids []int64, run string) error
	// Notice hands a finding to the rules of the logs. Who it is about comes from the stored lines it names, never from the model.
	Notice(ctx context.Context, f LogFinding) (LogNoticed, error)

	// LearnDue are the sources of devices the box has no reader for whose lines should be looked at now, the one that waited longest
	// first. LabelPack are the lines of one to label, a few of each kind; those since a moment (zero: none) stand first. Learn makes
	// rules of what a model said about them, proves them on the source's own lines and keeps them until a person has looked: the model
	// only points, no pattern of its own reaches the box. Its texts are taken as they stood in the line it was given.
	// Learnable refuses a source nothing can be learned of: 404 not_found, 409 not_learnable (it has a reader, or keeps no line).
	LearnDue(ctx context.Context) ([]string, error)
	Learnable(ctx context.Context, source string) error
	LabelPack(ctx context.Context, source string, since time.Time) (LogPack, error)
	Learn(ctx context.Context, source string, labels []LogLabel) (LogLearnt, error)
}

// LogPack are the lines of a source a model is to label.
type LogPack struct {
	Source string // its name
	Kind   string
	Lines  []LogLine
	Since  int // how many of the first lines came since the moment asked
}

// LogLabel is what a model says about one line: who signed in, was refused or signed out, or which account was added, and where the line
// says so.
type LogLabel struct {
	Ref                            string
	Type                           string // signin | signout | account_added
	OK                             bool   // of a sign-in: accepted
	Account, Address, Object, Says string
}

// Outcomes of Learn.
const (
	LearnReady    = "ready"    // rules wait for a person
	LearnSame     = "same"     // only lines that are read already
	LearnNothing  = "nothing"  // no line about a sign-in
	LearnUnproven = "unproven" // there are some, but no rule was safe enough
	LearnNoLines  = "no_lines" // too few lines are stored
)

// LogLearnt is what came of labels.
type LogLearnt struct {
	Outcome string
	Rules   int // how many wait for a person
}

// LogSourceInfo is a log source as the AI sees it.
type LogSourceInfo struct {
	ID, Name, Kind string
	Lines24h       int
	First, Last    time.Time // zero: none
	Saved          bool      // false: its lines are read and not kept, so none can be shown
}

// LogQuery asks for lines. From and To are required. A word is matched as the page's search matches it, an address or an account as a
// whole word. Regex is RE2, at most 200 bytes. Person: somebody waits for the answer (5 seconds at most, before the watch).
type LogQuery struct {
	From, To       time.Time
	Sources        []string // ids; empty: all
	All, Any, None []string // at most 8 each
	Regex          string
	Limit          int  // at most 200
	Oldest         bool // the oldest first; false: the newest
	Person         bool
}

// LogLine is one stored line. Ref names it (GET /logs/lines); it means nothing to a model, which gets a short alias of the run.
type LogLine struct {
	Ref              string
	At               time.Time
	SourceID, Source string
	Text             string
	ToAI             bool // it holds words addressed to an AI
	// Pick and Near are set by Around: the line was the Pick-th (from 1) taken for the moment at Near.
	Pick int
	Near time.Time
}

// LogLines is an answer with lines, and what was searched to give it.
type LogLines struct {
	Lines    []LogLine
	Matched  int       // how many matched in the range that was searched
	From, To time.Time // the range really searched
	Cut      bool      // the time was up before the range was searched
	NotSaved []string  // names of sources asked that keep no lines
}

// LogCount is one row of a count.
type LogCount struct {
	Key string
	N   int
}

// LogCounts is a count by source, minute, hour, day or the group of the regex: the largest first, at most 50 rows.
type LogCounts struct {
	Rows     []LogCount
	Others   int // lines of the rows left out
	Total    int
	From, To time.Time
	Cut      bool
	NotSaved []string
}

// LogTable is the answer of Table: Lines holds every line that matches, or is empty and Over says why.
type LogTable struct {
	Lines    []LogLine
	Matched  int        // how many matched in the range that was searched
	From, To time.Time  // the range asked
	Over     string     // "" or a LogOver word
	BySource []LogCount // set with Over: what was counted, the largest first
	NotSaved []string
}

// Why a table holds no line.
const (
	LogOverLines = "lines"
	LogOverBytes = "bytes"
	LogOverTime  = "time"
)

// LogTableSize is what one line takes of the bytes of a table: its text, its source and what stands beside them.
func LogTableSize(l LogLine) int { return len(l.Text) + len(l.Source) + 32 }

// LogMoment is a time worth looking around.
type LogMoment struct {
	SourceID string
	Who      LogWho
	At       time.Time
}

// LogWho names whom something is about.
type LogWho struct {
	Addresses []netip.Addr
	Accounts  []string
}

// LogDeed is one row of the diary.
type LogDeed struct {
	At       time.Time
	Text     string // a sentence of the box
	Source   string
	Ref      string // a stored line that shows it; "" when none is kept
	Weighty  bool   // it matters by itself
	Incident bool   // a step of a story of medium or higher
}

// LogStory is what one person did, as the rules tell it.
type LogStory struct {
	ID, Level, Title, What string
	First, Last            time.Time
	Rev                    int64
	Steps                  []LogStep
	MoreSteps              int
	Question               string   // what it asks and nobody answered; "" none
	Handled                string   // what a person did about it, in words of the box ("resolved by a person on 24 Dec"); "" nothing yet
	Noticed                bool     // only the AI's findings made it serious
	Known                  []string // what people said is theirs about the same accounts and addresses, as sentences of the box
	Lost                   bool     // some events of its sources in its time were only counted, not kept
}

// LogOther is an incident of the box that is no story of the logs.
type LogOther struct {
	Title, Level string
	First, Last  time.Time
	Open         bool
}

// LogStep is one step of a story.
type LogStep struct {
	Key    string
	At     time.Time
	Level  string // "" when it only says how the rest came about
	Text   string // a sentence of the box
	Source string
	Ref    string
	Who    LogWho
}

// Kinds of news: what makes a look due.
const (
	NewsKind   = "kind"   // a kind of message never seen before
	NewsSpike  = "spike"  // a kind that comes far more often than usual
	NewsSignin = "signin" // a sign-in from outside or to administration by a pair of account and address never seen
	NewsBack   = "back"   // an account that comes back after a long time, or was never seen
	NewsChange = "change" // a change, export, stop or deletion by somebody who never did one
	NewsMore   = "more"   // how much of one source is not listed, of one day
)

// LogNews is one thing worth a look.
type LogNews struct {
	ID       int64
	Kind     string
	SourceID string
	Source   string
	At       time.Time
	Text     string // a sentence of the box
	Count    int
	Line     LogLine // a stored line that shows it, or a sample of it (Ref "") when none is kept
	Who      LogWho
}

// What the AI may say it noticed. The first five may become an incident; the others are notes.
const (
	NoticedBreakIn     = "break_in"
	NoticedTakeover    = "takeover"
	NoticedDataLeaving = "data_leaving"
	NoticedMalware     = "malware"
	NoticedLoggingOff  = "logging_off"
	NoticedChange      = "unconfirmed_change"
	NoticedPolicy      = "policy"
	NoticedFault       = "fault"
	NoticedNothing     = "nothing"
)

// LogFinding is what the AI noticed.
type LogFinding struct {
	Run   string // the run that says so (ai_log_run)
	Story string // the story it belongs to (a check); "": the rules decide
	What  string
	Level string   // medium | high; "" only with Story: a line that belongs to it
	Refs  []string // the stored lines it rests on, at most 10
}

// Outcomes of a notice.
const (
	NoticeTold     = "told"     // a step of a story, or a new one
	NoticeKnown    = "known"    // the same was said about the same person within three days
	NoticeResolved = "resolved" // a person resolved the same within a week
	NoticeExpected = "expected" // a person said it is expected
	NoticeLimit    = "limit"    // enough incidents were opened by the AI today
	NoticeNoLine   = "no_line"  // none of its lines is kept
)

// LogNoticed is what came of a finding.
type LogNoticed struct {
	Outcome string
	Story   string // the story it is a step of; "" for a note
	Who     string // whom it is about, in words of the box ("anna", "PC-07", "FW-HQ")
}
