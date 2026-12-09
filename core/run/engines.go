package run

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/knt048/vedette/core/store"
)

// Engine is what one engine lane (a lane registered with RegisterLane) is doing now: its places, the work waiting for them and when
// its background work will be done. Every number is the box's own; a time the box cannot tell is null, never a guess.
type Engine struct {
	ID string `json:"id"` // the lane's name: "nmap", "nuclei"
	// Places are the slots of the lane in slot order: two for a lane registered with a person slot (slot 1, KeptFor "people", takes only
	// a person's run), else one. Run is nil while the place is free.
	Places  []Place `json:"places"`
	Waiting Backlog `json:"waiting"`
	// BackgroundETAAt is when the background work queued or waiting in the lane will be done: now plus the sum of its kinds' Hold; nil
	// when there is none or a kind cannot tell.
	BackgroundETAAt *string `json:"background_eta_at"`
}

// Place is one slot of an engine lane.
type Place struct {
	KeptFor *string   `json:"kept_for"` // "people" for the person slot, else nil
	Run     *PlaceRun `json:"run"`      // the live run in it, nil while it is free
}

// PlaceRun is the run in a place.
type PlaceRun struct {
	ID          string  `json:"id"`
	Title       string  `json:"title"`
	Kind        string  `json:"kind"`
	Priority    string  `json:"priority"`     // person, scheduled or background
	RequestedBy *string `json:"requested_by"` // nil for a run the box started itself
	StartedAt   string  `json:"started_at"`   // when its current turn began (its first start, else its queue time)
	Progress    *Counts `json:"progress"`     // nil while the run does not count its work
	// ETAAt is when the run is expected to end, from its kind's EndsIn; nil when the box cannot tell.
	ETAAt *string `json:"eta_at"`
}

// Counts is a run's counted work.
type Counts struct {
	Done  int `json:"done"`
	Total int `json:"total"`
}

// Backlog is the work queued in a lane, counted by priority. A run in the waiting state (paused for the scan window or a person)
// holds no place in line: it is not counted and is never Next.
type Backlog struct {
	People     int `json:"people"`
	Scheduled  int `json:"scheduled"`
	Background int `json:"background"`
	// Next is the first run the lane will start (by priority, then the oldest, as the dispatcher orders them); nil when none waits. A run whose module is off is still next:
	// its Why says it starts when the module is turned on again.
	Next *Next `json:"next"`
}

// Next is the run a lane starts next, with the box's words on why it has not started yet.
type Next struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	Why   string `json:"why"` // its summary: "Queued behind “Check of printer”; it starts in about 4 minutes"
}

// priorityWord is a priority in the engines' words.
func priorityWord(p Priority) string {
	switch p {
	case Person:
		return "person"
	case Scheduled:
		return "scheduled"
	}
	return "background"
}

// Engines returns what every engine lane is doing, by lane name.
func (m *Manager) Engines(ctx context.Context) ([]Engine, error) {
	m.mu.Lock()
	names := make([]string, 0, len(m.lanes))
	specs := make(map[string]LaneSpec, len(m.lanes))
	for name, l := range m.lanes {
		names = append(names, name)
		specs[name] = l
	}
	m.mu.Unlock()
	slices.Sort(names)
	out := make([]Engine, 0, len(names))
	if len(names) == 0 {
		return out, nil
	}
	args := make([]any, 0, len(names)+4)
	args = append(args, string(Running), string(Stopping), string(Queued), string(Waiting))
	for _, n := range names {
		args = append(args, n)
	}
	in := strings.TrimSuffix(strings.Repeat("?, ", len(names)), ", ")
	runs, err := m.readBare(ctx, m.cfg.DB.Reader(), `SELECT `+runCols+` FROM core_run r WHERE r.status IN (?, ?, ?, ?) AND r.lane IN (`+in+`)
		ORDER BY r.lane, COALESCE(r.slot, 0), r.priority, r.queued_at, r.rowid`, args...)
	if err != nil {
		return nil, fmt.Errorf("run: engines: %w", err)
	}
	now := m.cfg.Clock()
	for _, name := range names {
		e := Engine{ID: name, Places: make([]Place, 1, 2)}
		if specs[name].PersonSlot {
			people := "people"
			e.Places = append(e.Places, Place{KeptFor: &people})
		}
		var left time.Duration
		known, some := true, false
		for i := range runs {
			r := runs[i]
			if r.Lane != name {
				continue
			}
			switch r.Status {
			case Running, Stopping:
				slot := 0
				if r.Slot != nil {
					slot = *r.Slot
				}
				if slot < len(e.Places) && e.Places[slot].Run == nil {
					e.Places[slot].Run = m.placeRun(ctx, r, now)
				}
				continue
			case Queued:
				switch r.Priority {
				case Person:
					e.Waiting.People++
				case Scheduled:
					e.Waiting.Scheduled++
				default:
					e.Waiting.Background++
				}
				if e.Waiting.Next == nil {
					e.Waiting.Next = &Next{ID: r.ID, Title: r.Title, Why: m.summary(ctx, r)}
				}
			}
			if r.Priority != Background {
				continue
			}
			some = true
			if d, ok := m.holdOf(ctx, "", &r); ok {
				left += d
			} else {
				known = false
			}
		}
		if some && known {
			at := store.FormatTS(now.Add(left))
			e.BackgroundETAAt = &at
		}
		out = append(out, e)
	}
	return out, nil
}

// placeRun is the read of live run r for its place: its progress and, when its kind can tell (Kind.EndsIn), when it ends.
func (m *Manager) placeRun(ctx context.Context, r Run, now time.Time) *PlaceRun {
	p := &PlaceRun{ID: r.ID, Title: r.Title, Kind: r.Kind, Priority: priorityWord(r.Priority), StartedAt: r.QueuedAt}
	switch {
	case r.RunningSince != nil:
		p.StartedAt = *r.RunningSince
	case r.StartedAt != nil:
		p.StartedAt = *r.StartedAt
	}
	if r.RequestedBy != "" && r.RequestedBy != System {
		by := r.RequestedBy
		p.RequestedBy = &by
	}
	if r.Total > 0 {
		p.Progress = &Counts{Done: r.Done, Total: r.Total}
	}
	if k, ok := m.kind(r.Module, r.Kind); ok && k.EndsIn != nil {
		if d, ok := k.EndsIn(ctx, r); ok {
			at := store.FormatTS(now.Add(d))
			p.ETAAt = &at
		}
	}
	return p
}
