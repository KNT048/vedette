package story

import (
	"maps"
	"net/netip"
	"slices"
	"time"
)

// State is what the rules remember about a story.
type State struct {
	GotIn  bool `json:"got_in,omitempty"` // somebody guessed a password
	Public bool `json:"public,omitempty"` // the person came from the internet
	// Entry is the source the person came in through, and EntryWho the account.
	Entry    string `json:"entry,omitempty"`
	EntryWho string `json:"entry_who,omitempty"`
	// NewPlace is the account that signed in from a place it had not used.
	NewPlace string `json:"new_place,omitempty"`
	Guessing bool   `json:"guessing,omitempty"` // many names tried from inside: kept for a day
	// Peak is the highest level that was handed out: a level above it has risen.
	Peak Level `json:"peak,omitempty"`
	// Head is the step that set the level: the title and the account of the story are of it.
	Head Head `json:"head,omitzero"`
	// Kinds are the sensitive steps of each kind, the first of each, in the order they came.
	Kinds []Kind `json:"kinds,omitempty"`
	// Created are the accounts made in the story: what they do belongs to it.
	Created []string `json:"created,omitempty"`
	// Pool are the office addresses a VPN gave the person (at most MaxSources): what came from one of them then is theirs, also once the
	// session is over and the address is somebody else's.
	Pool []netip.Addr `json:"pool,omitempty"`
	// Asked is when the story asked its question, and Answered the answer.
	Asked    time.Time `json:"asked,omitzero"`
	Answered string    `json:"answered,omitempty"`
	// Pairs are the accounts and addresses the story of a RowLearned asks about.
	Pairs []PairRef `json:"pairs,omitempty"`
	// AI says that the AI noticed something in this story. Ruled is then the level the rules and people gave it by themselves: the level
	// of the story can be higher, and that difference teaches nothing and alarms nothing.
	AI    bool  `json:"ai,omitempty"`
	Ruled Level `json:"ruled,omitempty"`
	// Raised is what the AI noticed when that made the story more serious than the rules had.
	Raised string `json:"raised,omitempty"`
	// AskedAI: the story asked whether what the AI noticed is expected.
	AskedAI bool `json:"asked_ai,omitempty"`
	// Closed is when a person last answered or closed the incident: a change done again after it is a step of its own.
	Closed time.Time `json:"closed,omitzero"`
	// Routines are the habits that could make what was done in the story ordinary later.
	Routines []HabitRef `json:"routines,omitempty"`
	// Seen holds, per step, the rows it is made of.
	Seen map[string]*StepRows `json:"seen,omitempty"`
}

// Kind is a kind of sensitive step and where it was first taken.
type Kind struct {
	Kind   string `json:"kind"`
	Source string `json:"source"`
	// Did says in words what was done of this kind, each once: a title names what happened, not what could have.
	Did []string `json:"did,omitempty"`
}

// Head is the step that set the level of a story.
type Head struct {
	Why     string     `json:"why"`  // which rule
	Kind    string     `json:"kind"` // the kind of sensitive step, "" none
	Level   Level      `json:"level"`
	Account string     `json:"account,omitempty"`
	Address netip.Addr `json:"address,omitzero"`
	Source  string     `json:"source,omitempty"` // where the person got in, or where it happened
	Read    string     `json:"read,omitempty"`   // whyNoticed: the source whose lines say so, when it is another one
	Run     string     `json:"run,omitempty"`    // whyNoticed: the run that says so
	Object  string     `json:"object,omitempty"`
	Class   string     `json:"class,omitempty"`
	N       int        `json:"n,omitempty"` // wrong passwords, or devices tried
	Outside bool       `json:"outside,omitempty"`
}

// PairRef is an account and an address a person can say yes to.
type PairRef struct {
	Who      string     `json:"who"`
	Address  netip.Addr `json:"address"`
	SourceID string     `json:"source_id"`
}

// StepRows counts the lines of the rows of a step: a row seen again counts only what is new in it.
type StepRows struct {
	Before int      `json:"before,omitempty"` // lines of rows that are no longer followed
	Rows   []RowN   `json:"rows"`
	Names  []string `json:"names,omitempty"` // names of refused sign-ins, at most MaxTried
	More   bool     `json:"more,omitempty"`
}

// RowN is a row and the lines it stood for when it was last seen.
type RowN struct {
	ID int64 `json:"id"`
	N  int   `json:"n"`
}

// followed is how many rows of a step can still take lines.
const followed = 16

// add takes a row as it is now and returns the lines of the step.
func (s *StepRows) add(row int64, n int) int {
	i := slices.IndexFunc(s.Rows, func(r RowN) bool { return r.ID == row })
	if i < 0 {
		if len(s.Rows) >= followed {
			s.Before += s.Rows[0].N
			s.Rows = slices.Delete(s.Rows, 0, 1)
		}
		s.Rows = append(s.Rows, RowN{ID: row})
		i = len(s.Rows) - 1
	}
	s.Rows[i].N = n
	total := s.Before
	for _, r := range s.Rows {
		total += r.N
	}
	return total
}

func (s *Story) clone() *Story {
	c := *s
	c.Sources = slices.Clone(s.Sources)
	c.Inside = slices.Clone(s.Inside)
	c.Steps = slices.Clone(s.Steps)
	if s.Question != nil {
		q := *s.Question
		c.Question = &q
	}
	c.State.Kinds = slices.Clone(s.State.Kinds)
	c.State.Created = slices.Clone(s.State.Created)
	c.State.Pool = slices.Clone(s.State.Pool)
	c.State.Pairs = slices.Clone(s.State.Pairs)
	c.State.Routines = slices.Clone(s.State.Routines)
	c.State.Seen = maps.Clone(s.State.Seen)
	for k, v := range c.State.Seen {
		x := *v
		x.Rows, x.Names = slices.Clone(v.Rows), slices.Clone(v.Names)
		c.State.Seen[k] = &x
	}
	return &c
}
