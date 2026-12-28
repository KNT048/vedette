package logs

// What the box learned about reading a device nobody wrote rules for (learn, logs_learned): which source is due, the lines a model labels,
// the rules derived from its labels, and what a person decided about them. Lines are read by them in learnedread.go.

import (
	"context"
	"time"
)

// What waits for a person about a source, or is in use (Coverage.Learned, LearnedWaits.State).
const (
	LearnedNone  = "none"
	LearnedUsed  = "used"
	LearnedReady = "ready"
	LearnedLike  = "like"
)

// What a try to learn ended with (logs_learned.outcome).
const (
	LearnReady    = "ready"    // rules wait for a person
	LearnSame     = "same"     // only lines that are read already
	LearnNothing  = "nothing"  // no line about a sign-in
	LearnUnproven = "unproven" // there are some, but no rule was safe enough
	LearnNoLines  = "no_lines" // too few lines are stored
)

// What a person can decide (Service.DecideLearned).
const (
	LearnedDoUse     = "use"
	LearnedDoNotNow  = "not_now"
	LearnedDoStop    = "stop"
	LearnedDoNotLike = "not_like"
)

// LearnedRule is one kind of line the box learned to read, as a person sees it.
type LearnedRule struct {
	ID      string          `json:"id"`
	Type    string          `json:"type"`
	OK      bool            `json:"ok"`
	Lines   int             `json:"lines"`
	Example *LearnedExample `json:"example"`
	Others  []string        `json:"others"`
}

// LearnedExample is a stored line a rule reads, and what is read from it.
type LearnedExample struct {
	At      string `json:"at"`
	Text    string `json:"text"`
	Account string `json:"account"`
	From    string `json:"from"`
	Object  string `json:"object"`
}

// LearnedRules are rules that wait for a person.
type LearnedRules struct {
	At    string        `json:"at"`
	Rules []LearnedRule `json:"rules"`
}

// UsedRules are rules a person said to use.
type UsedRules struct {
	At    string        `json:"at"`
	By    string        `json:"by"`
	Rules []LearnedRule `json:"rules"`
}

// LearnTried is the last try.
type LearnTried struct {
	At      string `json:"at"`
	Outcome string `json:"outcome"`
	Lines   int    `json:"lines"`
}

// LearnedView is GET /logs/sources/{id}/learned.
type LearnedView struct {
	Learnable bool          `json:"learnable"`
	Like      *string       `json:"like"`
	Ready     *LearnedRules `json:"ready"`
	Used      *UsedRules    `json:"used"`
	Tried     *LearnTried   `json:"tried"`
}

// LearnedWaits is a source of which something waits for a person (GET /logs/learned).
type LearnedWaits struct {
	SourceID string  `json:"source_id"`
	Name     string  `json:"name"`
	State    string  `json:"state"`
	Kind     *string `json:"kind"`
}

// LabelPack are the lines of a source a model is to label.
type LabelPack struct {
	Source string // its name
	Kind   string
	Lines  []ReadLine
	Since  int // how many of the first lines came since the moment asked
}

// LineLabel is what a model says about one line of a pack: the texts as they stood in the line it was given.
type LineLabel struct {
	Ref                            string
	Type                           string // signin | signout | account_added
	OK                             bool
	Account, Address, Object, Says string
}

// Learnt is what came of labels.
type Learnt struct {
	Outcome string // Learn…
	Rules   int    // how many wait for a person
}

// LearnedWaiting are the sources of which something waits for a person.
func (s *Service) LearnedWaiting(context.Context) ([]LearnedWaits, error) { panic("not written") }

// Learned is what the box learned about a source.
func (s *Service) Learned(context.Context, string) (LearnedView, error) { panic("not written") }

// DecideLearned is what a person decides about it; rules are the ids of the rules to use.
func (s *Service) DecideLearned(ctx context.Context, by, source, do string, rules []string) (LearnedView, error) {
	panic("not written")
}

// LearnDue are the sources whose lines the AI should look at now, the one that waited longest first.
func (s *Service) LearnDue(context.Context) ([]string, error) { panic("not written") }

// Learnable refuses a source nothing can be learned of: 404 not_found, 409 not_learnable (its kind has a reader, or it keeps no line).
func (s *Service) Learnable(ctx context.Context, source string) error { panic("not written") }

// LabelPack are the lines of a source to label, a few of each kind; those since a moment (zero: none) stand first.
func (s *Service) LabelPack(ctx context.Context, source string, since time.Time) (LabelPack, error) {
	panic("not written")
}

// Learn derives rules from labels, proves them on the source's own lines and keeps them until a person looks.
func (s *Service) Learn(ctx context.Context, source string, labels []LineLabel) (Learnt, error) {
	panic("not written")
}
