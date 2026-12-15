package sensoractive_test

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/knt048/vedette/core/run"
	"github.com/knt048/vedette/core/sensorlink"
	"github.com/knt048/vedette/modules/scan/nucleiargv"
	"github.com/knt048/vedette/modules/scan/nucleiout"
	sa "github.com/knt048/vedette/modules/sensor-active"
	"github.com/knt048/vedette/modules/sensor-active/nmapargv"
)

// laneProber is a Prober for the queue tests: a job on the box's public address answers at once (the discovery fixture, then an
// -sV batch naming ssh on 22); a LAN job waits until its context ends or the test releases it. It counts the LAN jobs that run at
// once and the most that ever did.
type laneProber struct {
	discovery, sv []byte
	mu            sync.Mutex
	lan, most     int
	lanArgv       [][]string
	release       chan struct{}
}

func newLaneProber(t *testing.T) *laneProber {
	t.Helper()
	disc, err := os.ReadFile(discoveryFixture(t, boxIP))
	if err != nil {
		t.Fatal(err)
	}
	sv, err := os.ReadFile(svXML(t, false, svPort(22, "ssh", "OpenSSH")))
	if err != nil {
		t.Fatal(err)
	}
	return &laneProber{discovery: disc, sv: sv, release: make(chan struct{})}
}

func (p *laneProber) Probe(ctx context.Context, argv []string) (sa.Output, error) {
	if slices.Contains(argv, boxIP.String()) {
		if slices.Contains(argv, "-sV") {
			return sa.Output{XML: p.sv}, nil
		}
		return sa.Output{XML: p.discovery}, nil
	}
	p.mu.Lock()
	p.lan++
	p.most = max(p.most, p.lan)
	p.lanArgv = append(p.lanArgv, slices.Clone(argv))
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		p.lan--
		p.mu.Unlock()
	}()
	select {
	case <-ctx.Done():
		return sa.Output{}, ctx.Err()
	case <-p.release:
		return sa.Output{XML: emptyScan}, nil
	}
}

// personsModule is a module of the test's own whose runs a person starts: the scans its work asks sensor-active for are steps of a
// person's run.
const personsModule = "exposure"

// queueEnv is an env in a synctest bubble whose service runs on a run manager the test made, with a kind of another module ("a
// person's exposure scan") whose work is work, and p as the Prober. Devices d-01..d-n sit at 192.168.10.1..n.
func queueEnv(t *testing.T, p sa.Prober, devices int, work func(ctx context.Context, svc *sa.Service) error) (*env, *run.Manager) {
	t.Helper()
	e := bareEnv(t, fakeOpts{})
	for i := 1; i <= devices; i++ {
		e.inv.assets[fmt.Sprintf("d-%02d", i)] = netip.AddrFrom4([4]byte{192, 168, 10, byte(i)})
	}
	m, err := run.New(run.Config{DB: e.db, Clock: e.clock})
	if err != nil {
		t.Fatal(err)
	}
	var svc *sa.Service              // set before the manager starts
	for _, k := range personsKinds { // each in a lane of its own: a person's runs of different kinds run at once
		if err := m.Register(run.Kind{Module: personsModule, Name: k, Lane: k, Run: func(ctx context.Context, _ *run.Exec) (run.Result, error) {
			return run.Result{}, work(ctx, svc)
		}}); err != nil {
			t.Fatal(err)
		}
	}
	svc, err = e.newService(sa.Config{DB: e.db, Inventory: e.inv, Observe: e.sink, Software: e.sink, Services: e.sink, Events: e.ev, NmapPath: e.nm.path,
		Prober: p, Clock: e.clock, Runs: m})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.Close)
	return e, m
}

// personsKinds are the kinds of run of the test's module.
var personsKinds = []string{"exposure_scan", "exposure_scan_b", "exposure_scan_c"}

// personsScan starts a run of the test's first kind as a person.
func personsScan(t *testing.T, m *run.Manager) string {
	t.Helper()
	return personsScanOf(t, m, personsKinds[0])
}

// personsScanOf starts a run of kind as a person.
func personsScanOf(t *testing.T, m *run.Manager, kind string) string {
	t.Helper()
	id, err := m.Create(t.Context(), run.Spec{Module: personsModule, Kind: kind, Title: "External exposure scan", Trigger: run.Manual, RequestedBy: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// A fresh box checks its forty-odd new devices one after another, and a person's external scan asks for service
// identification meanwhile. It starts at once beside the background checks (the person slot of the nmap lane), and never gives up
// because the scanner is busy: before, it waited at most a fixed time for the one nmap slot, then reported the step as busy while the
// run still ended green.
func TestAPersonsExternalScanIdentifiesServicesBehindFortyFirstChecks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newLaneProber(t)
		type result struct {
			ext sa.External
			err error
			at  time.Duration
		}
		got := make(chan result, 1)
		start := time.Now()
		e, m := queueEnv(t, p, 41, func(ctx context.Context, svc *sa.Service) error {
			ext, err := svc.ScanExternal(ctx, boxIP, nmapargv.External)
			got <- result{ext, err, time.Since(start)}
			return err
		})
		ctx, cancel := context.WithCancel(t.Context())
		var checks sync.WaitGroup
		for i := 1; i <= 41; i++ {
			checks.Go(func() { _ = e.svc.ScanDevice(ctx, fmt.Sprintf("d-%02d", i), "discovered") })
		}
		synctest.Wait() // the first check runs, the others wait in the queue
		personsScan(t, m)
		var r result
		select {
		case r = <-got:
		case <-time.After(4 * time.Hour):
			t.Fatal("the person's service identification never ended")
		}
		if r.err != nil || len(r.ext.Services) == 0 || r.ext.Services[0].Port != 22 || r.ext.Services[0].Product != "OpenSSH" {
			t.Errorf("the person's service identification: %+v, %v", r.ext.Services, r.err)
		}
		if r.at > time.Minute {
			t.Errorf("the person's service identification ended %s after it was asked for, behind the background checks", r.at)
		}
		if n := e.count(`SELECT count(*) FROM core_run WHERE kind = 'device_check' AND status IN ('queued', 'running')`); n < 40 {
			t.Errorf("%d background checks left, want them still waiting their turn", n)
		}
		cancel()
		checks.Wait()
	})
}

// oneSlot is a Prober whose scan worker runs one job of each engine at a time (a worker older than the two slots).
type oneSlot struct{ sa.Prober }

func (oneSlot) Slots() (nmap, nuclei int) { return 1, 1 }

// laneEnv is an env (in the window) whose service runs nmap through p, with devices d-01..d-n at 192.168.10.1..n.
func laneEnv(t *testing.T, p sa.Prober, devices int) *env {
	t.Helper()
	e := newEnv(t, fakeOpts{})
	e.sweptBefore()
	e.inv.mu.Lock()
	for i := 1; i <= devices; i++ {
		e.inv.assets[fmt.Sprintf("d-%02d", i)] = netip.AddrFrom4([4]byte{192, 168, 10, byte(i)})
	}
	e.inv.mu.Unlock()
	e.withProber(p)
	return e
}

// running is how many LAN jobs run now.
func (p *laneProber) running() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.lan
}

// A person's identification of a device that a background check is checking waits for it, with the reason, instead of running a
// second job on the device or answering busy; it runs once the background check is done.
func TestASecondCheckOfTheSameDeviceWaits(t *testing.T) {
	t.Parallel()
	p := newLaneProber(t)
	e := laneEnv(t, p, 1)
	bg := make(chan error, 1)
	go func() { bg <- e.svc.ScanDevice(e.ctx(), "d-01", "discovered") }()
	waitFor(t, "the background check in nmap", func() bool { return p.running() == 1 })
	type identified struct {
		got sa.Identification
		err error
	}
	ident := make(chan identified, 1)
	go func() { got, err := e.svc.IdentifyDevice(e.ctx(), "d-01"); ident <- identified{got, err} }()
	var person run.Run
	waitFor(t, "the person's check to say why it waits", func() bool {
		for _, r := range runsOfKind(e, sa.RunCheck) {
			if r.Trigger == run.Manual {
				person = r
			}
		}
		return person.Summary == "Waiting for “Check of d-01”: it is checking the same device"
	})
	if person.Status != run.Queued || p.running() != 1 {
		t.Fatalf("the person's check: %s (%s); %d LAN jobs", person.Status, person.Summary, p.running())
	}
	close(p.release)
	if err := <-bg; err != nil {
		t.Fatalf("the background check: %v", err)
	}
	if r := <-ident; r.err != nil || r.got.Why == "busy" {
		t.Fatalf("the person's identification: %+v, %v", r.got, r.err)
	}
	if r := waitRun(t, e, person.ID, run.Done, run.Partial, run.Failed, run.Stopped); r.Status != run.Done {
		t.Fatalf("the person's check ended %s: %s", r.Status, r.Summary)
	}
}

// The LAN carries at most two nmap jobs at once (the two slots of the lane), each at most at the customer's rate: five checks a
// person asks for run two at a time, every one of them at --max-rate 100 or less.
func TestAtMostTwoLANJobsEachAtTheRate(t *testing.T) {
	t.Parallel()
	p := newLaneProber(t)
	e := laneEnv(t, p, 5)
	m, err := e.svc.StartManual(e.ctx(), "ann@example.com", []string{"d-01", "d-02", "d-03", "d-04", "d-05"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, "two checks in nmap", func() bool { return p.running() == 2 })
	if n := e.count(`SELECT count(*) FROM core_run WHERE kind = 'device_check' AND status = 'queued'`); n != 3 {
		t.Fatalf("%d checks queued behind the two, want 3", n)
	}
	close(p.release)
	waitManual(t, e)
	if r, _ := e.svc.Runs().Read(e.ctx(), m.ID); r.Status != run.Done {
		t.Fatalf("the person's checks: %s (%s)", r.Status, r.Summary)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.most != 2 || len(p.lanArgv) < 5 {
		t.Fatalf("at most %d LAN jobs at once over %d jobs, want 2", p.most, len(p.lanArgv))
	}
	for _, argv := range p.lanArgv {
		i := slices.Index(argv, "--max-rate")
		if i < 0 || i+1 >= len(argv) {
			t.Fatalf("a LAN job without a rate: %q", argv)
		}
		if r, err := strconv.Atoi(argv[i+1]); err != nil || r > 100 {
			t.Fatalf("a LAN job above the rate: %q", argv)
		}
	}
}

// A person's check while the window's pass runs starts at once in the person slot of the lane; the pass does not give way to it and
// goes on to its end without waiting. The check's nmap job waits only for the batch that covers its device's address (never two
// nmap jobs on one address), then runs while the pass goes on.
func TestBackgroundWorkDoesNotYieldToAPersonsRunThatAlreadyRuns(t *testing.T) {
	t.Parallel()
	e := newEnv(t, fakeOpts{}, func(e *env) {
		e.inv.set(func(s *sa.Settings) { s.LANRanges = []string{"192.168.10.0/25"} })
	})
	e.sweptBefore()
	held := newHeld(1)
	e.withProber(held)
	errc := make(chan error, 1)
	go func() { _, err := e.svc.DiscoverRanges(e.ctx()); errc <- err }()
	held.wait(t, 1) // the pass's first batch is in nmap
	m, err := e.svc.StartManual(e.ctx(), "ann@example.com", []string{"a-web"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the person's check to run", func() bool {
		r, err := e.svc.Runs().Read(e.ctx(), m.ID)
		return err == nil && r.Status == run.Running
	})
	if c := held.calls(); len(c) != 1 { // the batch in nmap covers the device's address: the check's job waits for it
		t.Fatalf("an nmap job started beside the batch that covers the device: %q", c)
	}
	close(held.release)
	waitManual(t, e)
	if r, _ := e.svc.Runs().Read(e.ctx(), m.ID); r.Status != run.Done {
		t.Fatalf("the person's check: %s (%s)", r.Status, r.Summary)
	}
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
	sweep := sweepRuns(e)[0]
	if sweep.Status != run.Done || sweep.Done != 126 || strings.Contains(logOf(t, e, sweep.ID), "Waiting") {
		t.Fatalf("the pass: %s, %d done | %s", sweep.Status, sweep.Done, logOf(t, e, sweep.ID))
	}
	if c := held.calls(); !slices.ContainsFunc(c[1:], func(a []string) bool { return slices.Contains(a, "192.168.10.20") && !slices.Contains(a, "-sn") }) {
		t.Fatalf("the person's check never ran: %q", c)
	}
}

// An identification for Scan now never answers busy: on a worker that runs one job at a time it waits behind a background check of
// another device for as long as that runs (here ten minutes, five times the wait after which it used to say busy), then runs.
func TestIdentifyDeviceNeverAnswersBusy(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newLaneProber(t)
		e, _ := queueEnv(t, oneSlot{p}, 2, func(context.Context, *sa.Service) error { return nil })
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		bg := make(chan error, 1)
		go func() { bg <- e.svc.ScanDevice(ctx, "d-01", "discovered") }()
		synctest.Wait()
		start := time.Now()
		type identified struct {
			got sa.Identification
			err error
		}
		ident := make(chan identified, 1)
		go func() { got, err := e.svc.IdentifyDevice(ctx, "d-02"); ident <- identified{got, err} }()
		<-time.After(10 * time.Minute)
		synctest.Wait()
		select {
		case r := <-ident:
			t.Fatalf("the identification ended while the scanner was busy: %+v, %v", r.got, r.err)
		default:
		}
		close(p.release)
		r := <-ident
		if r.err != nil || r.got.Why == "busy" || time.Since(start) < 10*time.Minute {
			t.Fatalf("the identification: %+v, %v after %s", r.got, r.err, time.Since(start))
		}
		if err := <-bg; err != nil {
			t.Fatal(err)
		}
	})
}

// A person's external scan bounded to 8 minutes that waits half an hour for the nmap lane (a worker of one slot, a background check
// in it) still gets its whole 8 minutes: the bound starts when the scanner is granted, never at the ask.
func TestBudgetStartsWhenTheScannerIsGranted(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newLaneProber(t)
		type result struct {
			ext sa.External
			err error
			at  time.Duration
		}
		got := make(chan result, 1)
		start := time.Now()
		e, m := queueEnv(t, oneSlot{p}, 1, func(ctx context.Context, svc *sa.Service) error {
			ext, err := svc.ScanExternalWithin(ctx, boxIP, nmapargv.External, sa.WideSettings(), 8*time.Minute)
			got <- result{ext, err, time.Since(start)}
			return err
		})
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		bg := make(chan error, 1)
		go func() { bg <- e.svc.ScanDevice(ctx, "d-01", "discovered") }()
		synctest.Wait()
		personsScan(t, m)
		<-time.After(30 * time.Minute)
		close(p.release)
		r := <-got
		if r.err != nil || len(r.ext.Services) == 0 || r.at < 30*time.Minute {
			t.Fatalf("the person's service scan after 30 minutes in the queue: %+v, %v at %s", r.ext.Services, r.err, r.at)
		}
		if err := <-bg; err != nil { // the background check's own end is not what this test is about
			t.Logf("the background check ended: %v", err)
		}
	})
}

// Settings that lower the rate while two LAN jobs run stop both of them (INV-4): each was sent at the old rate.
func TestLoweringTheRateStopsBothLANJobs(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	stopped := map[string]bool{}
	started := make(chan string, 16)
	e := laneEnv(t, probeFunc(func(ctx context.Context, argv []string) (sa.Output, error) {
		ip := targetsOf(argv)[0]
		started <- ip
		<-ctx.Done()
		mu.Lock()
		stopped[ip] = true
		mu.Unlock()
		return sa.Output{}, ctx.Err()
	}), 2)
	errs := make(chan error, 2)
	for _, id := range []string{"d-01", "d-02"} {
		go func() { _, err := e.svc.IdentifyDevice(e.ctx(), id); errs <- err }()
	}
	seen := map[string]bool{}
	for len(seen) < 2 {
		select {
		case ip := <-started:
			seen[ip] = true
		case <-time.After(30 * time.Second):
			t.Fatalf("both jobs never ran at once: %v", seen)
		}
	}
	e.inv.set(func(s *sa.Settings) { s.Rate = 50 })
	if err := e.svc.SettingsChanged(e.ctx()); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "both jobs to stop", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return stopped["192.168.10.1"] && stopped["192.168.10.2"]
	})
	e.inv.set(func(s *sa.Settings) { s.Enabled = false }) // the checks that would go on at the new rate stop instead
	_ = e.svc.SettingsChanged(e.ctx())
	for range 2 {
		if err := <-errs; err != nil { // both checks end stopped; only that they end matters here
			t.Logf("a check ended: %v", err)
		}
	}
}

// The weekly scan of every port and the window's SNMP round end their own steps with them: a weekly run that failed ends its step
// failed, a round where one device did not answer ends its step partly done; neither leaves its step for the end of the run to close as
// not reached.
func TestWeeklyAndSNMPRunsEndTheirSteps(t *testing.T) {
	t.Parallel()
	t.Run("weekly", func(t *testing.T) {
		t.Parallel()
		e := allPortsEnv(t)
		xml := fixtureXML(t, "device.xml")
		e.withProber(probeFunc(func(_ context.Context, argv []string) (sa.Output, error) {
			if slices.Contains(argv, "-p-") {
				return sa.Output{XML: emptyScan}, nil // the device never answered on any port
			}
			return sa.Output{XML: xml}, nil
		}))
		if err := e.svc.Tick(e.ctx()); err != nil {
			t.Fatal(err)
		}
		w := runsOfKind(e, sa.RunAllPorts)
		if len(w) != 1 || w[0].Status != run.Failed {
			t.Fatalf("the weekly run: %+v", w)
		}
		if s := e.str(`SELECT status || '|' || COALESCE(cause, '') FROM core_run_step WHERE run_id = '` + w[0].ID + `'`); s != "failed|" {
			t.Fatalf("its step: %s", s)
		}
	})
	t.Run("snmp", func(t *testing.T) {
		t.Parallel()
		r := &fakeReader{answer: func(_ context.Context, j sensorlink.SNMPJob) ([]sensorlink.SNMPAnswer, error) {
			out := juniperAnswers(j)
			for i := range out {
				if out[i].Target != "192.168.10.20" {
					out[i] = sensorlink.SNMPAnswer{Target: out[i].Target, Status: sensorlink.SNMPStatusNoAnswer}
				}
			}
			return out, nil
		}}
		w := newSNMPWorld(t, r)
		w.inv.mu.Lock()
		w.inv.assets["a-rt"] = netip.MustParseAddr("192.168.10.22")
		w.inv.addrs[netip.MustParseAddr("192.168.10.22")] = "a-rt"
		w.inv.approved["a-rt"] = true
		w.inv.mu.Unlock()
		w.set("a-sw", v2c("community-1"))
		w.set("a-rt", v2c("community-1"))
		if err := w.svc.Tick(t.Context()); err != nil {
			t.Fatal(err)
		}
		var s string
		if err := w.db.Reader().QueryRowContext(t.Context(), `SELECT s.status || '|' || COALESCE(s.note, '') FROM core_run_step s JOIN core_run r ON r.id = s.run_id
			WHERE r.kind = 'snmp_read'`).Scan(&s); err != nil {
			t.Fatal(err)
		}
		if s != "partial|No answer over SNMP from device a-rt (192.168.10.22)" {
			t.Fatalf("the round's step: %s", s)
		}
	})
}

// A Check now of a device's SNMP while the window's round reads waits for the round, then reads: never "busy".
func TestSNMPCheckNowWaitsForTheRound(t *testing.T) {
	t.Parallel()
	inRound, goOn := make(chan struct{}), make(chan struct{})
	var once sync.Once
	r := &fakeReader{answer: func(ctx context.Context, j sensorlink.SNMPJob) ([]sensorlink.SNMPAnswer, error) {
		if len(j.Targets) > 1 { // the round's batch
			once.Do(func() { close(inRound) })
			select {
			case <-goOn:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		return juniperAnswers(j), nil
	}}
	w := newSNMPWorld(t, r)
	w.inv.mu.Lock()
	w.inv.assets["a-rt"] = netip.MustParseAddr("192.168.10.22")
	w.inv.addrs[netip.MustParseAddr("192.168.10.22")] = "a-rt"
	w.inv.approved["a-rt"] = true
	w.inv.mu.Unlock()
	w.set("a-sw", v2c("community-1"))
	w.set("a-rt", v2c("community-1"))
	tick := make(chan error, 1)
	go func() { tick <- w.svc.Tick(t.Context()) }()
	waitClosed(t, inRound, "the round's batch")
	type checked struct {
		res sa.SNMPCheckResult
		err error
	}
	check := make(chan checked, 1)
	go func() { res, err := w.svc.CheckSNMP(t.Context(), "a", "a-sw"); check <- checked{res, err} }()
	waitFor(t, "the Check now to queue behind the round", func() bool {
		runs, _, err := w.svc.Runs().List(t.Context(), run.Filter{Module: sa.ModuleID, Kind: sa.RunSNMP})
		return err == nil && slices.ContainsFunc(runs, func(r run.Run) bool { return r.Trigger == run.Manual && r.Status == run.Queued })
	})
	close(goOn)
	c := <-check
	if c.err != nil || !c.res.OK || c.res.Reason == "busy" {
		t.Fatalf("the Check now: %+v, %v", c.res, c.err)
	}
	if err := <-tick; err != nil {
		t.Fatal(err)
	}
}

// No run in an engine lane has a run under it: an engine job is a leaf, so a step waiting in a queue never holds a slot that its own
// step would need. After a person's check, an identification, a pass and an external scan, no run of the lanes nmap, nuclei and snmp is
// a parent.
func TestNoRunInAnEngineLaneHasChildren(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newLaneProber(t)
		close(p.release)
		e, m := queueEnv(t, p, 2, func(ctx context.Context, svc *sa.Service) error {
			if _, err := svc.IdentifyDevice(ctx, "d-01"); err != nil {
				return err
			}
			_, err := svc.ScanExternal(ctx, boxIP, nmapargv.External)
			return err
		})
		id := personsScan(t, m)
		if _, err := e.svc.StartManual(t.Context(), "ann@example.com", []string{"d-02"}, nil, nil); err != nil {
			t.Fatal(err)
		}
		if _, err := e.svc.DiscoverRanges(t.Context()); err != nil {
			t.Fatal(err)
		}
		if r := settled(t, m, id); r.Status != run.Done {
			t.Fatalf("the person's scan: %s (%s)", r.Status, r.Summary)
		}
		if n := e.count(`SELECT count(*) FROM core_run c JOIN core_run p ON p.id = c.parent_id WHERE p.lane IN ('nmap', 'nuclei', 'snmp')`); n != 0 {
			t.Fatalf("%d runs under a run of an engine lane", n)
		}
		if n := e.count(`SELECT count(*) FROM core_run WHERE parent_id = '` + id + `' AND lane = 'nmap'`); n != 2 {
			t.Fatalf("%d engine steps under the person's scan, want the identification and the service scan", n)
		}
	})
}

// A step of a person's run that waits for its engine says its place in line while it waits (WithQueueNote): the line of the queued
// run, what keeps it, each time it changes.
func TestAWaitingStepShowsItsPlaceInLine(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newLaneProber(t)
		var mu sync.Mutex
		var notes []string
		e, m := queueEnv(t, oneSlot{p}, 2, func(ctx context.Context, svc *sa.Service) error {
			ctx = sa.WithQueueNote(ctx, func(line string) {
				mu.Lock()
				defer mu.Unlock()
				notes = append(notes, line)
			})
			_, err := svc.IdentifyDevice(ctx, "d-02")
			return err
		})
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		bg := make(chan error, 1)
		go func() { bg <- e.svc.ScanDevice(ctx, "d-01", "discovered") }()
		synctest.Wait()
		id := personsScan(t, m)
		<-time.After(time.Minute)
		synctest.Wait()
		mu.Lock()
		got := slices.Clone(notes)
		mu.Unlock()
		if !slices.Contains(got, "The scan worker runs one job at a time; update Vedette's scan container to run a second") {
			t.Fatalf("the notes of the waiting step: %q", got)
		}
		close(p.release)
		if err := <-bg; err != nil { // the background check's own end is not what this test is about
			t.Logf("the background check ended: %v", err)
		}
		if r := settled(t, m, id); r.Status != run.Done {
			t.Fatalf("the person's run: %s (%s)", r.Status, r.Summary)
		}
	})
}

// nucleiScanner is a Prober that also runs nuclei jobs (as the Dispatcher does): each job records its slot and how long its context
// has left when it starts, then waits until release.
type nucleiScanner struct {
	sa.Prober
	mu      sync.Mutex
	slots   []int
	left    []time.Duration
	release chan struct{}
}

func (*nucleiScanner) Ready(context.Context) error { return nil }

func (*nucleiScanner) Slots() (nmap, nuclei int) { return 2, 2 }

func (n *nucleiScanner) RunNuclei(ctx context.Context, r sa.NucleiRequest) (nucleiout.Outcome, error) {
	d, _ := ctx.Deadline()
	n.mu.Lock()
	n.slots, n.left = append(n.slots, r.Slot), append(n.left, time.Until(d))
	n.mu.Unlock()
	select {
	case <-n.release:
		return nucleiout.Outcome{}, nil
	case <-ctx.Done():
		return nucleiout.Outcome{}, ctx.Err()
	}
}

// Every nuclei job is a template_scan run of the lane nuclei: two of a person's jobs run at once, one in each slot of the scan worker,
// and a third waits its turn as long as it takes; the job's timeout counts from when it starts, never the time it waited.
func TestNucleiJobsAreRunsOfTheNucleiLane(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := &nucleiScanner{Prober: newLaneProber(t), release: make(chan struct{})}
		var mu sync.Mutex
		host := 20
		e, m := queueEnv(t, n, 0, func(ctx context.Context, svc *sa.Service) error {
			mu.Lock()
			host++
			h := host
			mu.Unlock()
			_, err := svc.RunNuclei(ctx, sa.NucleiRequest{PackVersion: "2026.11.10", PackSHA256: packSHA, Templates: []string{"CVE-2024-1"},
				Targets: []nucleiargv.Target{{Host: fmt.Sprintf("192.168.10.%d", h), Port: 80, Scheme: "http"}}, Rate: 5, MaxHostErrors: 3,
				Timeout: 20 * time.Minute})
			return err
		})
		var ids []string
		for _, k := range personsKinds {
			ids = append(ids, personsScanOf(t, m, k))
		}
		synctest.Wait()
		n.mu.Lock()
		slots := slices.Clone(n.slots)
		n.mu.Unlock()
		slices.Sort(slots)
		if !slices.Equal(slots, []int{0, 1}) {
			t.Fatalf("the slots of the jobs that started: %v, want 0 and 1", slots)
		}
		if q := e.count(`SELECT count(*) FROM core_run WHERE kind = 'template_scan' AND lane = 'nuclei' AND status = 'queued'`); q != 1 {
			t.Fatalf("%d nuclei jobs queued, want the third", q)
		}
		<-time.After(15 * time.Minute) // the first two hold the lane for most of the third's timeout: none of it is spent in the queue
		synctest.Wait()
		n.mu.Lock()
		if len(n.left) != 2 || n.left[0] != 20*time.Minute {
			t.Fatalf("time left at the start of the jobs: %v", n.left)
		}
		n.mu.Unlock()
		close(n.release)
		for _, id := range ids {
			if r := settled(t, m, id); r.Status != run.Done {
				t.Fatalf("a person's run: %s (%s)", r.Status, r.Summary)
			}
		}
		n.mu.Lock()
		defer n.mu.Unlock()
		if len(n.left) != 3 || n.left[2] != 20*time.Minute {
			t.Fatalf("the third job's time left at its start: %v, want 20 minutes", n.left)
		}
	})
}

// settled waits, on the bubble's clock, until run id of m has ended (at most an hour).
func settled(t *testing.T, m *run.Manager, id string) run.Run {
	t.Helper()
	for range 3600 {
		synctest.Wait()
		if r, err := m.Read(t.Context(), id); err == nil && r.Status.Ended() {
			return r
		}
		<-time.After(time.Second)
	}
	r, _ := m.Read(t.Context(), id)
	return r
}

// The bound a caller gives an engine job counts from when the engine is granted to it (its grant note says when), and a job the
// bound ends says so as a deadline (ErrBoundEnded, a context.DeadlineExceeded), never as a stop of the module, so the caller can
// say "did not finish within ..." (testing/synctest).
func TestABoundThatEndsAJobIsADeadlineFromTheGrant(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := probeFunc(func(ctx context.Context, _ []string) (sa.Output, error) {
			<-ctx.Done() // a run that never finishes by itself
			return sa.Output{}, ctx.Err()
		})
		bound := nmapargv.FullHostTimeout + 5*time.Minute
		type result struct {
			err     error
			granted int
			ran     time.Duration
		}
		got := make(chan result, 1)
		_, m := queueEnv(t, p, 0, func(ctx context.Context, svc *sa.Service) error {
			var at time.Time
			n := 0
			ctx = sa.WithGrantNote(ctx, func() { at, n = time.Now(), n+1 })
			_, err := svc.ScanExternalWithin(ctx, boxIP, nmapargv.ExternalFull, sa.WideSettings(), bound)
			got <- result{err, n, time.Since(at)}
			return nil
		})
		personsScan(t, m)
		r := <-got
		if !errors.Is(r.err, sa.ErrBoundEnded) || !errors.Is(r.err, context.DeadlineExceeded) || r.granted != 1 || r.ran > bound+time.Second { // the second: the hand-over of its end
			t.Fatalf("err %v, granted %d times, ran %s of its %s", r.err, r.granted, r.ran, bound)
		}
	})
}
