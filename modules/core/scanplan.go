package core

import (
	"context"
	"slices"
	"time"

	"github.com/knt048/vedette/core/schedule"
	"github.com/knt048/vedette/core/store"
)

// What the box will do, for a person to read before it does it (GET /scanning plan, GET /scanning/history?asset= now, next_check_at,
// next_full_ports_at). Core only puts the answers of the modules that own the rules together: every time is the box's own estimate or
// nil when it cannot tell, and no page estimates one (INV-46).

// The steps of a scan window's plan, in the order the box runs them (the Overview's "Order in the window").
const (
	PlanFirst      = "first"
	PlanSNMP       = "snmp"
	PlanSweep      = "sweep"
	PlanChecks     = "checks"
	PlanWeeklyFull = "weekly_full"
	PlanVuln       = "vuln"
	PlanExternal   = "external"
)

var planOrder = []string{PlanFirst, PlanSNMP, PlanSweep, PlanChecks, PlanWeeklyFull, PlanVuln, PlanExternal}

// PlanWindow is the scan window being planned: the next one, or the one that is open now, as absolute times.
type PlanWindow struct{ From, To time.Time }

// PlanItem is one step of a window's plan.
type PlanItem struct {
	Step       string // one of the Plan* steps
	Devices    int    // devices (the sweep: addresses; public scans: targets) the step covers in the window
	EstStartAt *time.Time
	EstMinutes *int
	GivesWay   bool // a person's scan started during it takes the scanner first
}

// PlanSource is a module's steps of a window's plan: the module that owns the work says what it will do in the window. It returns the
// steps it owns, or none; an error leaves its steps out of the plan, which is logged (the page still answers).
type PlanSource interface {
	PlanItems(ctx context.Context, w PlanWindow) ([]PlanItem, error)
}

// CheckNow is the live check of a device (the device page's Last checks).
type CheckNow struct {
	RunID   string
	Running bool // false: queued for the scanner, or waiting for its turn in the window
	Ahead   int
	EndsAt  *time.Time // nil when the box cannot tell
}

// DeviceOutlook is what the box does with a device now and next. A nil time is one the box cannot tell: never a guess.
type DeviceOutlook struct {
	Now             *CheckNow
	NextCheckAt     *time.Time
	NextFullPortsAt *time.Time
}

type planItemView struct {
	Step       string  `json:"step"`
	Devices    int     `json:"devices"`
	EstStartAt *string `json:"est_start_at"`
	EstMinutes *int    `json:"est_minutes"`
	GivesWay   bool    `json:"gives_way"`
}

type planView struct {
	WindowFromAt string         `json:"window_from_at"`
	WindowToAt   string         `json:"window_to_at"`
	Items        []planItemView `json:"items"`
	Overruns     bool           `json:"overruns"`
}

func tsOrNil(t *time.Time) *string {
	if t == nil {
		return nil
	}
	s := store.FormatTS(*t)
	return &s
}

func (h *ScanningHandlers) clock() time.Time {
	if h.cfg.Clock != nil {
		return h.cfg.Clock()
	}
	return time.Now()
}

// plan is the plan of the next scan window (the one open now, else the next), nil when no window is set. A source that fails leaves its
// steps out.
func (h *ScanningHandlers) plan(ctx context.Context, st Safety, zone string) *planView {
	if len(st.Days) == 0 || st.From == st.To {
		return nil
	}
	loc, err := time.LoadLocation(zone)
	if err != nil {
		loc = time.UTC
	}
	w := schedule.Window{Days: st.Days, From: st.From, To: st.To}
	from, to, ok := w.Span(w.OpenAt(h.clock(), loc), loc)
	if !ok {
		return nil
	}
	v := &planView{WindowFromAt: store.FormatTS(from), WindowToAt: store.FormatTS(to), Items: []planItemView{}}
	items := h.planItems(ctx, PlanWindow{From: from, To: to})
	slices.SortStableFunc(items, func(a, b PlanItem) int { return slices.Index(planOrder, a.Step) - slices.Index(planOrder, b.Step) })
	for _, it := range items {
		if !slices.Contains(planOrder, it.Step) || it.Devices < 1 {
			continue
		}
		v.Items = append(v.Items, planItemView{Step: it.Step, Devices: it.Devices, EstStartAt: tsOrNil(it.EstStartAt), EstMinutes: it.EstMinutes, GivesWay: it.GivesWay})
		if it.EstStartAt != nil && it.EstMinutes != nil && it.EstStartAt.Add(time.Duration(*it.EstMinutes)*time.Minute).After(to) {
			v.Overruns = true
		}
	}
	return v
}

// planFor is how long the steps of a plan are kept: the sources read every device, and the page asks every few seconds.
const planFor = 30 * time.Second

type planMemo struct {
	w     PlanWindow
	at    time.Time
	items []PlanItem
}

// planItems are the steps of every source for window w, kept planFor for the same window. A source that fails leaves its steps out
// (and is asked again at the next read: a failed read is not kept).
func (h *ScanningHandlers) planItems(ctx context.Context, w PlanWindow) []PlanItem {
	now := h.clock()
	h.planMu.Lock()
	if m := h.planMemo; m != nil && m.w.From.Equal(w.From) && m.w.To.Equal(w.To) && now.Sub(m.at) < planFor && now.Sub(m.at) >= 0 {
		out := slices.Clone(m.items)
		h.planMu.Unlock()
		return out
	}
	h.planMu.Unlock()
	var items []PlanItem
	failed := false
	for _, src := range h.cfg.Plan {
		got, err := src.PlanItems(ctx, w)
		if err != nil {
			h.cfg.Log.WarnContext(ctx, "scanning: reading the plan of the scan window failed; its steps are left out", "error", err)
			failed = true
			continue
		}
		items = append(items, got...)
	}
	if !failed {
		h.planMu.Lock()
		h.planMemo = &planMemo{w: w, at: now, items: slices.Clone(items)}
		h.planMu.Unlock()
	}
	return items
}
