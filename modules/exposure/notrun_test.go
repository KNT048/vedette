package exposure

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	corerun "github.com/knt048/vedette/core/run"
)

// causeOf is the cause of a step, "" when it has none.
func causeOf(s corerun.Step) corerun.Cause {
	if s.Cause == nil {
		return ""
	}
	return *s.Cause
}

// A service step whose scanner could not run (the scan worker away) is never an intentional skip: the port and service steps are
// skipped with the cause engine_unavailable, the templates that need the services with upstream_not_run, and the run ends partly
// done with them, never done.
func TestAnExternalScanWhoseServicesCouldNotRunEndsPartlyDone(t *testing.T) {
	t.Parallel()
	e := stepsEnv(t)
	if _, err := e.svc.SetGreenbone(e.ctx(), "admin@acme.example", false); err != nil {
		t.Fatal(err)
	}
	e.svc.cfg.Services = &fakeServices{err: &NotRun{Reason: "the scan worker is not connected."}}
	s := e.scanIP(gbOpen())
	d := e.runDetail(e.ctx(), s.RunID)
	for name, want := range map[string]corerun.Cause{stepNamePortsDeep: corerun.CauseEngineUnavailable, stepNameServiceDeep: corerun.CauseEngineUnavailable,
		stepNameNuclei: corerun.CauseUpstreamNotRun} {
		if st := stepOf(t, d, name); st.Status != corerun.Skipped || causeOf(st) != want {
			t.Errorf("%s: %s %q %q, want skipped %q", name, st.Status, causeOf(st), noteOf(st), want)
		}
	}
	if d.Status != corerun.Partial || d.StepsNotRun < 3 || !strings.Contains(d.Summary+" "+errText(d), "the scan worker is not connected") {
		t.Fatalf("run %s, %d steps not run, %q %q", d.Status, d.StepsNotRun, d.Summary, errText(d))
	}
}

// Steps that had nothing to do (the module off, OpenVAS off, the settings) are skipped as not needed and the scan still ends done.
func TestNotNeededStepsKeepTheScanDone(t *testing.T) {
	t.Parallel()
	e := stepsEnv(t)
	if _, err := e.svc.SetGreenbone(e.ctx(), "admin@acme.example", false); err != nil {
		t.Fatal(err)
	}
	e.svc.cfg.Services = &fakeServices{err: &NotNeeded{Reason: "the Active discovery module is off."}}
	s := e.scanIP(gbOpen())
	d := e.runDetail(e.ctx(), s.RunID)
	for _, st := range d.Steps {
		if st.Status == corerun.Skipped && causeOf(st) != corerun.CauseNotNeeded {
			t.Errorf("%s: skipped %q", st.Name, causeOf(st))
		}
	}
	if d.Status != corerun.Done || d.StepsNotRun != 0 {
		t.Fatalf("run %s, %d steps not run, %q", d.Status, d.StepsNotRun, errText(d))
	}
}

func errText(d corerun.Detail) string {
	if d.Error == nil {
		return ""
	}
	return *d.Error
}

// queuedServices is a ServiceScanner whose call waits wait in nmap's queue before it is granted, like sensor-active's lane: it
// records the bound exposure gave and whether ctx carried a deadline of its own.
type queuedServices struct {
	fakeServices
	wait     time.Duration
	bound    time.Duration
	deadline bool
}

func (q *queuedServices) ScanServices(ctx context.Context, t ScanTarget, ip netip.Addr) (ServiceScan, error) {
	_, q.deadline = ctx.Deadline()
	q.bound, _ = StepBound(ctx)
	select {
	case <-time.After(q.wait): // granted
	case <-ctx.Done():
		return ServiceScan{}, ctx.Err()
	}
	return q.fakeServices.ScanServices(ctx, t, ip)
}

// queuedTemplates is the same for nuclei.
type queuedTemplates struct {
	*fakeTemplates
	wait     time.Duration
	bound    time.Duration
	deadline bool
}

func (q *queuedTemplates) ScanTemplates(ctx context.Context, t ScanTarget, ip netip.Addr, jobs []TemplateJob) (TemplateScan, error) {
	_, q.deadline = ctx.Deadline()
	q.bound, _ = StepBound(ctx)
	select {
	case <-time.After(q.wait):
	case <-ctx.Done():
		return TemplateScan{}, ctx.Err()
	}
	return q.fakeTemplates.ScanTemplates(ctx, t, ip, jobs)
}

// Exposure's own step bounds never count the wait in an engine's queue: the bound goes with the call (StepBound) and the scanner
// counts it from when its engine is granted, so a service step and a template step that waited longer than their bound behind other
// scans still run to the end (testing/synctest: the waits are the real ones on the bubble's clock).
func TestExposureDeadlinesStartWhenTheScannerIsGranted(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		e := stepsEnv(t)
		if _, err := e.svc.SetGreenbone(e.ctx(), "admin@acme.example", false); err != nil {
			t.Fatal(err)
		}
		sv := &queuedServices{fakeServices: *e.svc.cfg.Services.(*fakeServices), wait: FullServicesTimeout + 10*time.Minute}
		tp := &queuedTemplates{fakeTemplates: e.svc.cfg.Templates.(*fakeTemplates), wait: fullTemplatesCap + 10*time.Minute}
		e.svc.cfg.Services, e.svc.cfg.Templates = sv, tp
		s := e.scanIP(gbOpen())
		if sv.deadline || sv.bound != FullServicesTimeout || tp.deadline || tp.bound <= 0 {
			t.Fatalf("services: deadline %v bound %s; templates: deadline %v bound %s", sv.deadline, sv.bound, tp.deadline, tp.bound)
		}
		d := e.runDetail(e.ctx(), s.RunID)
		for _, name := range []string{stepNameServiceDeep, stepNameNuclei} {
			if st := stepOf(t, d, name); st.Status != corerun.Done {
				t.Errorf("%s: %s %q", name, st.Status, noteOf(st))
			}
		}
		if len(s.Services) != 1 || len(s.Templates) != 1 {
			t.Fatalf("services %+v, templates %+v", s.Services, s.Templates)
		}
	})
}

// A scan asked while OpenVAS's weekly feed update runs is queued at once, never refused: its run waits for the update to end, then
// scans (testing/synctest: the bubble shows the run waiting, not scanning, while the update holds the scanner).
func TestFeedSyncMakesTheScanWaitNotRefuse(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		e, _ := gbEnv(t)
		e.enable()
		ips := e.detect(ipA)
		if _, err := e.commit(ips[0].ID); err != nil {
			t.Fatal(err)
		}
		r := &waitRunner{fakeRunner: fakeRunner{content: gbOpen()}, in: make(chan struct{}), hold: make(chan struct{})}
		close(r.hold)
		e.svc.SetRunner(r)
		held := make(chan struct{})
		e.svc.runMu.Lock()
		e.svc.feedSync, e.svc.feedSyncAt, e.svc.syncDone = true, e.svc.clock(), held
		e.svc.runMu.Unlock()
		v, err := e.svc.StartScan(e.ctx(), Actor{Email: "admin@acme.example"}, ips[0].ID, "")
		if err != nil {
			t.Fatalf("a scan asked during the feed update was refused: %v", err)
		}
		synctest.Wait()
		select {
		case <-r.in:
			t.Fatal("the scan ran during the feed update")
		default:
		}
		e.svc.runMu.Lock()
		e.svc.feedSync, e.svc.syncDone = false, nil
		e.svc.runMu.Unlock()
		close(held)
		e.waitScan(v.ID)
		select {
		case <-r.in:
		default:
			t.Fatal("the scan never ran after the feed update")
		}
		if d := e.runDetail(e.ctx(), v.ID); d.Status != corerun.Done && d.Status != corerun.Partial {
			t.Fatalf("run %s %q", d.Status, errText(d))
		}
	})
}

// linedServices is a ServiceScanner whose call waits in nmap's queue as sensor-active's lane does: it shows the line of its queued job
// (EngineWait), then is granted; read is the note of the port step at each of the two moments.
type linedServices struct {
	fakeServices
	e            *env
	line         string
	queued, gone string
}

func (q *linedServices) ScanServices(ctx context.Context, t ScanTarget, ip netip.Addr) (ServiceScan, error) {
	note := func() string { return noteOf(stepOf(q.e.t, q.e.runDetail(q.e.ctx(), RunIDOf(ctx)), stepNamePortsDeep)) }
	queued, granted := EngineWait(ctx)
	queued(q.line)
	time.Sleep(2 * liveEvery)
	q.queued = note()
	granted()
	time.Sleep(2 * liveEvery)
	q.gone = note()
	return q.fakeServices.ScanServices(ctx, t, ip)
}

// While an engine call waits in its engine's queue, the step that makes it shows the queued job's line (its place in line), and the
// line goes once the engine is granted (testing/synctest).
func TestAWaitingEngineCallShowsItsPlaceInLineOnItsStep(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		e := stepsEnv(t)
		if _, err := e.svc.SetGreenbone(e.ctx(), "admin@acme.example", false); err != nil {
			t.Fatal(err)
		}
		line := "Queued behind “LAN sweep of 10.20.0.0/24” and 1 run queued before it (2nd in line); it starts in about 4 minutes"
		sv := &linedServices{fakeServices: *e.svc.cfg.Services.(*fakeServices), e: e, line: line}
		e.svc.cfg.Services = sv
		e.scanIP(gbOpen())
		if sv.queued != line || sv.gone == line {
			t.Fatalf("the port step's note while queued %q, once granted %q", sv.queued, sv.gone)
		}
	})
}
