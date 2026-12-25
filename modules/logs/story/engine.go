package story

import "time"

// State is what the rules remember about a story.
type State struct{}

// Engine holds the live stories and the short windows of the rules. It is used by one goroutine.
type Engine struct{ set Settings }

// New returns an engine with nothing in it.
func New(set Settings) *Engine { return &Engine{set: set} }

// Load gives a new engine the stored state: the live stories, the links, the events that wait, and the rows of the last 24 hours up to
// the cursor in order of Seq, which only fill its windows.
func (e *Engine) Load(stories []*Story, links []Link, holds []Hold, rows []Row) {}

// Step applies one row. Rows come in order of Seq; a row that was seen before counts only for what is new in it. now is the time of the box:
// a story changed by rows older than a day is not told.
func (e *Engine) Step(w World, r Row, now time.Time) error { return nil }

// Tick lets time pass: events that waited long enough are applied, stories that are over are forgotten.
func (e *Engine) Tick(w World, now time.Time) error { return nil }

// Take returns what changed since the last Take.
func (e *Engine) Take() Changes { return Changes{} }
