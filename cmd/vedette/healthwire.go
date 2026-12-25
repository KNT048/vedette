package main

import (
	"context"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/health"
	"github.com/knt048/vedette/core/health/capture"
	"github.com/knt048/vedette/core/jobs"
	"github.com/knt048/vedette/modules/core"
)

// The system log (core/health): the checks of every service, the engine that keeps the episodes, and notify as its Sink.

// healthParts are the pieces serve has that deps does not.
type healthParts struct {
	sched       *jobs.Scheduler
	warner      *ownerCertWarner // nil without an owner's certificate
	renew       *selfSignedRenewer
	audit       *audit.Watch
	appliance   bool // vedette-host is there
	sensorLink  bool // the sensors can reach core
	lines       *capture.Capture
	linesLogger *slog.Logger // does not capture: the capture's own lines never feed it
}

// healthChecks gathers the checks of the services that exist.
func healthChecks(ctx context.Context, d deps, p healthParts) (*health.Registry, error) {
	var checks []health.Check
	if p.sched != nil {
		checks = append(checks, p.sched.HealthChecks()...)
	}
	if d.Bus != nil {
		checks = append(checks, d.Bus.HealthChecks()...)
	}
	if d.LogsDB != nil {
		checks = append(checks, logsService(d).HealthChecks()...)
	}
	checks = append(checks, d.AgentIntake.HealthChecks()...)
	checks = append(checks, d.SensorPassive.HealthChecks()...)
	if d.Honeypot != nil {
		checks = append(checks, d.Honeypot.HealthChecks()...)
	}
	checks = append(checks, d.Response.HealthChecks()...)
	checks = append(checks, d.AI.HealthChecks()...)
	checks = append(checks, d.OIDC.HealthChecks()...)
	checks = append(checks, scanService(d).HealthChecks()...)
	if d.SensorDispatcher != nil {
		s, err := sensorActiveService(ctx, d)
		if err != nil {
			d.Log.WarnContext(ctx, "health: active discovery is not checked: it cannot start", "error", err)
		} else {
			checks = append(checks, s.HealthChecks()...)
		}
	}
	checks = append(checks, exposureService(d).HealthChecks()...)
	checks = append(checks, reportsService(d).HealthChecks()...)
	fs, err := feedsService(d)
	if err != nil {
		return nil, err
	}
	checks = append(checks, fs.HealthChecks()...)
	checks = append(checks, d.Findings.HealthChecks()...)
	mcp, err := mcpService(d)
	if err != nil {
		return nil, err
	}
	checks = append(checks, mcp.HealthChecks()...)
	checks = append(checks, newNotify(&d).HealthChecks()...)
	cfg := core.HealthConfig{DB: d.DB, Secrets: d.Secrets, DataDir: d.DataDir, OS: d.OS, Network: d.Network}
	if d.Schedules != nil { // a nil *schedule.Service inside the field would not compare equal to nil
		cfg.Schedules = d.Schedules
	}
	checks = append(checks, core.HealthChecks(cfg)...)
	checks = append(checks, certChecks(p.warner, p.renew, time.Now, orgTimeZone(&d))...)
	checks = append(checks, containerCheck(map[string]*startWatch{"sensor-passive": d.SensorStart, "sensor-active": d.ScanStart}, d.Reg.Enabled))
	if p.audit != nil {
		checks = append(checks, p.audit.HealthChecks()...)
	}
	reg := health.NewRegistry()
	for _, c := range checks {
		if err := reg.Add(c); err != nil {
			return nil, err
		}
	}
	return reg, nil
}

// healthBox says which parts this install has.
type healthBox struct {
	d *deps
	p healthParts
	// scannerSeen is that a scan worker has ever reported (nil: not remembered): read from the database at the start.
	scannerSeen *atomic.Bool
}

const scannerMark = "scan_worker"

// scannerHeard says whether a scan worker has ever reported, and records the first report.
func (b healthBox) scannerHeard() bool {
	if b.scannerSeen != nil && b.scannerSeen.Load() {
		return true
	}
	if b.d.SensorDispatcher == nil || !b.d.SensorDispatcher.Heard() {
		return false
	}
	if b.scannerSeen != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := health.Mark(ctx, b.d.DB, scannerMark, "1", b.d.Clock()); err != nil {
			b.d.Log.WarnContext(ctx, "health: could not record that a scan worker reported", "error", err)
		} else {
			b.scannerSeen.Store(true)
		}
	}
	return true
}

func (b healthBox) Enabled(module string) bool { return b.d.Reg.Enabled(module) }

func (b healthBox) Installed(n health.Need) bool {
	switch n {
	case health.NeedHost:
		return b.p.appliance
	case health.NeedSensor:
		return b.p.sensorLink
	case health.NeedScanner:
		// On an appliance the scan container runs with Active discovery. Without a host the scan containers are started by
		// hand: they count as installed once one has reported.
		if b.p.appliance {
			return b.d.Reg.Enabled("sensor-active")
		}
		return b.scannerHeard()
	}
	return false
}

// newHealth builds the engine over the checks, with notify as its Sink.
func newHealth(ctx context.Context, d *deps, p healthParts) (*health.Engine, error) {
	reg, err := healthChecks(ctx, *d, p)
	if err != nil {
		return nil, err
	}
	notifier := newNotify(d)
	box := healthBox{d: d, p: p, scannerSeen: &atomic.Bool{}}
	seen, err := health.Marked(ctx, d.DB, scannerMark)
	if err != nil {
		return nil, err
	}
	box.scannerSeen.Store(seen != "")
	e, err := health.New(health.Config{DB: d.DB, Registry: reg, Box: box, Sink: notifier.HealthSink(), Version: version,
		Busy: func(ctx context.Context) bool { return d.OS != nil && d.OS.Busy(ctx) }, Log: d.Log, Clock: d.Clock})
	if err != nil {
		return nil, err
	}
	// A channel or an alert setting that lets more through: what no channel has goes now, not at the end of its backoff.
	notifier.OnAlertSettings(e.Retry)
	d.Reg.OnChange(func(id string, on bool) {
		if id == "notify" && on {
			e.Retry()
		}
	})
	return e, nil
}

// startHealth adds the system log's jobs to the scheduler and runs the engine until stop, which waits for it: call it before
// the services and the database close.
func startHealth(ctx context.Context, d *deps, p healthParts) (stop func(), err error) {
	p.audit = audit.NewWatch(d.DB, nil)
	if d.Auth != nil {
		p.audit.Refused = d.Auth.RefusedSignIns
	}
	e, err := newHealth(ctx, d, p)
	if err != nil {
		return nil, err
	}
	js := []jobs.Job{p.audit.Job()}
	if p.lines != nil {
		js = append(js, p.lines.Job(d.DB, p.linesLogger))
	}
	for _, j := range js {
		if err := p.sched.Add(j); err != nil {
			return nil, err
		}
	}
	run, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Go(func() { e.Run(run) })
	return func() { cancel(); wg.Wait() }, nil
}
