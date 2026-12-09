package core_test

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/knt048/vedette/core/api/oas"
	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/modreg"
	"github.com/knt048/vedette/modules"
	"github.com/knt048/vedette/modules/core"
)

type planSource func(context.Context, core.PlanWindow) ([]core.PlanItem, error)

func (f planSource) PlanItems(ctx context.Context, w core.PlanWindow) ([]core.PlanItem, error) {
	return f(ctx, w)
}

func planHandlers(t *testing.T, st core.Safety, now time.Time, cfg func(*core.ScanningConfig)) *core.ScanningHandlers {
	t.Helper()
	db := migrated(t)
	reg, err := modreg.New(t.Context(), modreg.Config{DB: db, Audit: audit.New(nil), Manifests: modules.Manifests, Version: "test", Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	c := core.ScanningConfig{DB: db, Reg: reg, Audit: audit.New(nil), Safety: &fakeSafety{st: st}, Clock: func() time.Time { return now },
		TimeZone: func(context.Context) string { return "Asia/Ho_Chi_Minh" }}
	if cfg != nil {
		cfg(&c)
	}
	h, err := core.NewScanningHandlers(c)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func at(h, m int, day int) time.Time {
	return time.Date(2026, 12, day, h, m, 0, 0, time.FixedZone("ICT", 7*3600))
}

// The plan is the next scan window in absolute times with the steps the modules give, in the order the box runs them. On a day with
// no window it is the next one; with no window set there is no plan.
func TestContract_INV46_PlanWindowDaysAndNoWindow(t *testing.T) {
	// 2026-12-09 is a Wednesday. The window is Mondays and Fridays, 23:00 to 05:00 across midnight.
	st := core.Safety{Days: []int{1, 5}, From: "23:00", To: "05:00", Version: "v1"}
	h := planHandlers(t, st, at(12, 0, 9), nil)
	got, err := h.ScanningGetScanning(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	p, ok := got.Plan.Get()
	if !ok {
		t.Fatal("no plan with a window set")
	}
	if !p.WindowFromAt.Equal(at(23, 0, 11)) || !p.WindowToAt.Equal(at(5, 0, 12)) || len(p.Items) != 0 || p.Overruns { // Friday 11 Dec
		t.Errorf("a day without a window gives the next one: %+v", p)
	}
	// inside a window that crossed midnight (Saturday 12 Dec 02:00): the window that is open now
	got, err = planHandlers(t, st, at(2, 0, 12), nil).ScanningGetScanning(t.Context())
	if p, _ := got.Plan.Get(); err != nil || !p.WindowFromAt.Equal(at(23, 0, 11)) || !p.WindowToAt.Equal(at(5, 0, 12)) {
		t.Errorf("an open window: %+v, %v", p, err)
	}
	for name, s := range map[string]core.Safety{"no days": {From: "23:00", To: "05:00"}, "no length": {Days: []int{1}, From: "01:00", To: "01:00"}} {
		got, err := planHandlers(t, s, at(12, 0, 9), nil).ScanningGetScanning(t.Context())
		if _, ok := got.Plan.Get(); err != nil || ok {
			t.Errorf("%s: plan %v, %v; want none", name, ok, err)
		}
	}
}

// Steps from every source are listed in the order of the Overview, with their counts, times and whether they give way; a time the
// module could not tell stays null, a step with no device is left out, a source that fails leaves its steps out (the page answers), and
// the plan overruns when a step's start and length end after the window.
func TestContract_INV46_PlanItemsOrderNullsAndOverruns(t *testing.T) {
	st := core.Safety{Days: []int{1, 2, 3, 4, 5, 6, 7}, From: "23:00", To: "05:00", Version: "v1"}
	now := at(12, 0, 9)
	from := at(23, 0, 9)
	lan := planSource(func(_ context.Context, w core.PlanWindow) ([]core.PlanItem, error) {
		if !w.From.Equal(from) || !w.To.Equal(at(5, 0, 10)) {
			t.Errorf("the source is given the window: %+v", w)
		}
		return []core.PlanItem{
			{Step: core.PlanWeeklyFull, Devices: 2, EstStartAt: ptr(from.Add(5*time.Hour + 30*time.Minute)), GivesWay: true}, // no minutes: the box has none
			{Step: core.PlanFirst, Devices: 3, EstStartAt: ptr(from), EstMinutes: ptr(9), GivesWay: true},
			{Step: core.PlanSweep, Devices: 0}, // nothing to cover: left out
			{Step: core.PlanSNMP, Devices: 4},
		}, nil
	})
	vuln := planSource(func(context.Context, core.PlanWindow) ([]core.PlanItem, error) {
		return []core.PlanItem{{Step: core.PlanVuln, Devices: 12, EstStartAt: ptr(from.Add(5 * time.Hour)), EstMinutes: ptr(90)}}, nil // 04:00 + 90 minutes: past 05:00
	})
	broken := planSource(func(context.Context, core.PlanWindow) ([]core.PlanItem, error) { return nil, errors.New("unreadable") })
	h := planHandlers(t, st, now, func(c *core.ScanningConfig) { c.Plan = []core.PlanSource{vuln, broken, lan} })
	got, err := h.ScanningGetScanning(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	p, _ := got.Plan.Get()
	var steps []string
	for _, it := range p.Items {
		steps = append(steps, string(it.Step))
	}
	if len(steps) != 4 || steps[0] != "first" || steps[1] != "snmp" || steps[2] != "weekly_full" || steps[3] != "vuln" {
		t.Fatalf("steps %v", steps)
	}
	if it := p.Items[0]; it.Devices != 3 || !it.GivesWay || it.EstMinutes.Null || it.EstMinutes.Value != 9 || it.EstStartAt.Null || !it.EstStartAt.Value.Equal(from) {
		t.Errorf("first: %+v", it)
	}
	if it := p.Items[1]; it.GivesWay || !it.EstMinutes.Null || !it.EstStartAt.Null {
		t.Errorf("snmp has no time and no give way: %+v", it)
	}
	if it := p.Items[2]; !it.EstMinutes.Null || it.EstStartAt.Null || !it.GivesWay {
		t.Errorf("weekly: a start and no length: %+v", it)
	}
	if !p.Overruns {
		t.Error("the vulnerability checks end at 05:30: the plan overruns")
	}
	// the same plan without the long step does not overrun: a step with no length cannot, however late it starts
	h = planHandlers(t, st, now, func(c *core.ScanningConfig) { c.Plan = []core.PlanSource{lan} })
	if got, err = h.ScanningGetScanning(t.Context()); err != nil {
		t.Fatal(err)
	}
	if p, _ := got.Plan.Get(); p.Overruns {
		t.Error("no step has both a start and a length past the window's end")
	}
}

// GET /scanning/history?asset= adds the device's check state and next checks; without asset they are null, and the source is not asked.
func TestContract_INV46_HistoryOutlook(t *testing.T) {
	st := core.Safety{Days: []int{1}, From: "01:00", To: "05:00", Version: "v1"}
	eta := at(13, 5, 9)
	next := at(1, 0, 14)
	var asked []string
	h := planHandlers(t, st, at(12, 0, 9), func(c *core.ScanningConfig) {
		c.History = func(context.Context, string) ([]core.HistoryRun, error) { return nil, nil }
		c.Outlook = func(_ context.Context, asset string) (core.DeviceOutlook, error) {
			asked = append(asked, asset)
			switch asset {
			case "a-running":
				return core.DeviceOutlook{Now: &core.CheckNow{RunID: "run-1", Running: true, EndsAt: &eta}, NextFullPortsAt: &next}, nil
			case "a-waiting":
				return core.DeviceOutlook{Now: &core.CheckNow{RunID: "run-2", Ahead: 3}, NextCheckAt: &next}, nil
			}
			return core.DeviceOutlook{}, nil
		}
	})
	read := func(asset string) *oas.ScanningGetScanningHistoryOK {
		t.Helper()
		p := oas.ScanningGetScanningHistoryParams{}
		if asset != "" {
			p.Asset = oas.NewOptString(asset)
		}
		got, err := h.ScanningGetScanningHistory(t.Context(), p)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	run := read("a-running")
	n, ok := run.Now.Get()
	if !ok || n.RunID != "run-1" || n.State != "running" || n.Ahead != 0 || n.EtaAt.Null || !n.EtaAt.Value.Equal(eta) || !run.NextCheckAt.Null || run.NextFullPortsAt.Null || !run.NextFullPortsAt.Value.Equal(next) {
		t.Errorf("running: %+v", run)
	}
	wait := read("a-waiting")
	if n, ok := wait.Now.Get(); !ok || n.State != "waiting" || n.Ahead != 3 || !n.EtaAt.Null || wait.NextCheckAt.Null || !wait.NextFullPortsAt.Null {
		t.Errorf("waiting: %+v", wait)
	}
	none := read("a-idle")
	if _, ok := none.Now.Get(); ok || !none.NextCheckAt.Null || !none.NextFullPortsAt.Null {
		t.Errorf("none: %+v", none)
	}
	all := read("")
	if _, ok := all.Now.Get(); ok || !all.NextCheckAt.Null || len(asked) != 3 {
		t.Errorf("without asset: %+v, source asked %v", all, asked)
	}
}

// A device's outlook that cannot be read does not fail the list of its runs: the state and next checks are null.
func TestContract_INV46_HistoryAnswersWhenTheOutlookFails(t *testing.T) {
	st := core.Safety{Days: []int{1}, From: "01:00", To: "05:00", Version: "v1"}
	h := planHandlers(t, st, at(12, 0, 9), func(c *core.ScanningConfig) {
		c.History = func(context.Context, string) ([]core.HistoryRun, error) {
			return []core.HistoryRun{{ID: "r1", Kind: "device", Engine: "nmap-versions", Trigger: "person", Label: "10.0.0.1", StartedAt: at(1, 0, 8), Outcome: "ok"}}, nil
		}
		c.Outlook = func(context.Context, string) (core.DeviceOutlook, error) {
			return core.DeviceOutlook{}, errors.New("unreadable")
		}
	})
	got, err := h.ScanningGetScanningHistory(t.Context(), oas.ScanningGetScanningHistoryParams{Asset: oas.NewOptString("a-1")})
	if err != nil || len(got.Items) != 1 || got.Items[0].ID != "r1" {
		t.Fatalf("the runs still load: %+v, %v", got, err)
	}
	if _, ok := got.Now.Get(); ok || !got.NextCheckAt.Null || !got.NextFullPortsAt.Null {
		t.Errorf("an unreadable outlook is null: %+v", got)
	}
}
