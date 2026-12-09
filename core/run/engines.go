package run

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Engine is what one engine lane (a lane registered with RegisterLane) is doing: the runs it runs now and the work queued in it.
type Engine struct {
	Lane    string `json:"lane"`
	Running []Ref  `json:"running"` // its live runs, in the order of their slots
	// Queued counts the runs queued in the lane by priority (a waiting run holds no place in the queue and is not counted).
	Queued struct {
		Person     int `json:"person"`
		Scheduled  int `json:"scheduled"`
		Background int `json:"background"`
	} `json:"queued"`
	// BackgroundLeft is how long the background work queued or waiting in the lane will keep it, in words ("about 25 minutes"), from
	// its kinds' Hold; "" when there is none or a kind cannot tell.
	BackgroundLeft string `json:"background_left"`
}

// Engines returns what every engine lane is doing, by lane name.
func (m *Manager) Engines(ctx context.Context) ([]Engine, error) {
	m.mu.Lock()
	names := make([]string, 0, len(m.lanes))
	for name := range m.lanes {
		names = append(names, name)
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
	for _, name := range names {
		e := Engine{Lane: name, Running: []Ref{}}
		var left time.Duration
		known, some := true, false
		for _, r := range runs {
			if r.Lane != name {
				continue
			}
			switch r.Status {
			case Running, Stopping:
				e.Running = append(e.Running, Ref{ID: r.ID, Title: r.Title})
				continue
			case Queued:
				switch r.Priority {
				case Person:
					e.Queued.Person++
				case Scheduled:
					e.Queued.Scheduled++
				default:
					e.Queued.Background++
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
			e.BackgroundLeft = about(left)
		}
		out = append(out, e)
	}
	return out, nil
}
