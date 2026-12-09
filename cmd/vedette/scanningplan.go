package main

import (
	"context"
	"time"

	"github.com/knt048/vedette/modules/core"
	"github.com/knt048/vedette/modules/exposure"
	"github.com/knt048/vedette/modules/scan"
	sensoractive "github.com/knt048/vedette/modules/sensor-active"
)

// What the box will do, as Settings › Scanning and the device page read it (core INV-46): the modules that own the rules say it; core
// puts it together. Every time is the box's own estimate, or nil when it cannot tell.

// outlook is what the box does with device asset now and next (the device page's Last checks): nothing without active discovery.
func (e scanningEngines) outlook(ctx context.Context, asset string) (core.DeviceOutlook, error) {
	if e.d.DB == nil || e.d.SensorDispatcher == nil || !e.on("sensor-active") {
		return core.DeviceOutlook{}, nil
	}
	svc, err := sensorActiveService(ctx, e.d)
	if err != nil {
		return core.DeviceOutlook{}, nil //nolint:nilerr // no scan container link in this build: nothing is known
	}
	o, err := svc.DeviceOutlook(ctx, asset, nextStart(ctx, e.d, sensoractive.ScheduleKey))
	if err != nil {
		return core.DeviceOutlook{}, err
	}
	out := core.DeviceOutlook{NextCheckAt: o.NextCheckAt, NextFullPortsAt: o.NextFullPortsAt}
	if n := o.Now; n != nil {
		out.Now = &core.CheckNow{RunID: n.RunID, Running: n.Running, Ahead: n.Ahead, EndsAt: n.EndsAt}
	}
	return out, nil
}

// planSources are the modules' steps of the next scan window, as core reads them.
func (e scanningEngines) planSources() []core.PlanSource {
	return []core.PlanSource{lanPlan{e}, vulnPlan{e}, externalPlan{e}}
}

// within is at when it falls in w, else nil: the steps that follow their own schedules are in the plan only when they start in the window.
func within(at *time.Time, w core.PlanWindow) *time.Time {
	if at == nil || at.Before(w.From) || !at.Before(w.To) {
		return nil
	}
	return at
}

// lanPlan is the LAN steps (active discovery): first checks, SNMP reads, the sweep, the rest of the checks and the weekly scans of every
// port.
type lanPlan struct{ e scanningEngines }

func (p lanPlan) PlanItems(ctx context.Context, w core.PlanWindow) ([]core.PlanItem, error) {
	e := p.e
	if e.d.DB == nil || e.d.SensorDispatcher == nil || !e.on("sensor-active") {
		return nil, nil
	}
	svc, err := sensorActiveService(ctx, e.d)
	if err != nil {
		return nil, nil //nolint:nilerr // no scan container link in this build: no LAN steps
	}
	steps, err := svc.WindowPlan(ctx, sensoractive.PlanInput{From: w.From, To: w.To, SweepAt: nextStart(ctx, e.d, sensoractive.ScheduleKey)})
	if err != nil {
		return nil, err
	}
	out := make([]core.PlanItem, 0, len(steps))
	for _, s := range steps {
		out = append(out, core.PlanItem{Step: s.Step, Devices: s.Devices, EstStartAt: s.Start, EstMinutes: s.Minutes, GivesWay: s.GivesWay})
	}
	return out, nil
}

// vulnPlan is the safe vulnerability checks of the LAN devices: they start when the scan schedule comes due, inside the window. The box
// has no estimate of how long a check of many devices takes, so the step has no time.
type vulnPlan struct{ e scanningEngines }

func (p vulnPlan) PlanItems(ctx context.Context, w core.PlanWindow) ([]core.PlanItem, error) {
	e := p.e
	if e.d.DB == nil || e.d.Audit == nil || e.d.Log == nil || !e.on("scan") {
		return nil, nil
	}
	at := within(nextStart(ctx, e.d, scan.ScheduleKey), w)
	if at == nil {
		return nil, nil
	}
	n, err := scanService(e.d).ScheduledDevices(ctx)
	if err != nil || n == 0 {
		return nil, err
	}
	return []core.PlanItem{{Step: core.PlanVuln, Devices: n, EstStartAt: at}}, nil
}

// externalPlan is the public targets the box scans by itself and whose schedule comes due inside the window: one scan each, with no
// estimate of its time.
type externalPlan struct{ e scanningEngines }

func (p externalPlan) PlanItems(ctx context.Context, w core.PlanWindow) ([]core.PlanItem, error) {
	e := p.e
	if e.d.DB == nil || !e.on(exposure.ModuleID) {
		return nil, nil
	}
	ts, err := exposureService(e.d).ScheduledTargets(ctx)
	if err != nil {
		return nil, err
	}
	var first *time.Time
	n := 0
	for _, t := range ts {
		at := within(nextStart(ctx, e.d, exposure.ScheduleKey(t.ID)), w)
		if at == nil {
			continue
		}
		n++
		if first == nil || at.Before(*first) {
			first = at
		}
	}
	if n == 0 {
		return nil, nil
	}
	return []core.PlanItem{{Step: core.PlanExternal, Devices: n, EstStartAt: first}}, nil
}
