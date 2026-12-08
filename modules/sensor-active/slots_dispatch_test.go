package sensoractive_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/knt048/vedette/core/exec/exectest"
	"github.com/knt048/vedette/core/sensorlink"
	"github.com/knt048/vedette/core/sensorlink/linktest"
	sa "github.com/knt048/vedette/modules/sensor-active"
	"github.com/knt048/vedette/modules/sensor-active/nmapargv"
	"github.com/knt048/vedette/modules/sensor-active/worker"
	"github.com/knt048/vedette/modules/sensor-active/worker/workertest"
)

// Two jobs per engine (protocol 6): the Dispatcher has two nmap and two nuclei slots, the slots of core's engine lanes, and hands a
// worker as many jobs of a kind at once as its heartbeat's slots say (one for a worker of protocol 5). Most tests drive the
// Dispatcher directly inside a synctest bubble, so its clock and its waits take no real time.

// beatSlots is the heartbeat of a worker that runs nmap and nuclei with a pack; slots nil is a worker of protocol 5.
func beatSlots(t *testing.T, d *sa.Dispatcher, slots *sensorlink.HeartbeatSlots) {
	t.Helper()
	hb := &sensorlink.ActiveHeartbeat{Version: "1.0.0", Nmap: sensorlink.HeartbeatNmap{Present: true, Version: "7.94SVN"}, SNMP: true, Slots: slots,
		Nuclei: sensorlink.HeartbeatNuclei{Present: true, Version: "v3.3.7", Pack: sensorlink.HeartbeatPack{Version: "2026.11.10", SHA256: packSHA}}}
	if _, err := d.ActiveHeartbeat(t.Context(), hb); err != nil {
		t.Fatal(err)
	}
}

var twoEach = &sensorlink.HeartbeatSlots{Nmap: 2, Nuclei: 2}

// probeIn runs ProbeSlot in the background.
func probeIn(ctx context.Context, d *sa.Dispatcher, argv []string, slot int) <-chan probeResult {
	ch := make(chan probeResult, 1)
	go func() {
		out, err := d.ProbeSlot(ctx, argv, slot)
		ch <- probeResult{out, err}
	}()
	return ch
}

func ids(jobs []sensorlink.Job) []string {
	var out []string
	for _, j := range jobs {
		out = append(out, j.ID)
	}
	return out
}

func xmlDone() *sensorlink.JobResult { return okResult("<nmaprun/>") }

// A worker that says two nmap slots gets a second nmap job while it runs the first, and both results reach their probes.
func TestDispatcherHandsTwoNmapJobsToTheWorker(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		d := sa.NewDispatcher(sa.DispatcherOptions{Tick: time.Second})
		beatSlots(t, d, twoEach)
		if n, u := d.Slots(); n != 2 || u != 2 {
			t.Fatalf("Slots() = %d, %d; want 2, 2", n, u)
		}
		a := probeIn(t.Context(), d, argvOf(t, nmapargv.Sweep, 10, "10.0.0.1"), 0)
		synctest.Wait()
		rep, _ := d.Jobs(t.Context(), time.Second, nil)
		if len(rep.Jobs) != 1 || rep.Jobs[0].Targets[0] != "10.0.0.1" {
			t.Fatalf("first reply = %+v", rep)
		}
		first := rep.Jobs[0]
		b := probeIn(t.Context(), d, argvOf(t, nmapargv.Sweep, 10, "10.0.0.2"), 1)
		synctest.Wait()
		rep, _ = d.Jobs(t.Context(), time.Second, []string{first.ID})
		if len(rep.Jobs) != 1 || rep.Jobs[0].Kind != sensorlink.KindNmap || rep.Jobs[0].Targets[0] != "10.0.0.2" || len(rep.Cancel) != 0 {
			t.Fatalf("the second nmap job did not go to a worker that runs the first: %+v", rep)
		}
		second := rep.Jobs[0]
		if rep, _ = d.Jobs(t.Context(), 0, []string{first.ID, second.ID}); len(rep.Jobs) != 0 || len(rep.Cancel) != 0 {
			t.Fatalf("reply = %+v", rep)
		}
		for _, id := range []string{second.ID, first.ID} {
			if err := d.JobResult(t.Context(), id, xmlDone()); err != nil {
				t.Fatal(err)
			}
		}
		for _, ch := range []<-chan probeResult{a, b} {
			if got := <-ch; got.err != nil { // the XML is decoded by the wire, which these direct calls skip
				t.Fatalf("probe = %+v", got)
			}
		}
		c := probeIn(t.Context(), d, argvOf(t, nmapargv.Sweep, 10, "10.0.0.3"), 0)
		e := probeIn(t.Context(), d, argvOf(t, nmapargv.Sweep, 10, "10.0.0.4"), 1)
		synctest.Wait()
		if rep, _ = d.Jobs(t.Context(), time.Second, nil); len(rep.Jobs) != 2 {
			t.Fatalf("reply = %+v", rep)
		}
		for _, id := range ids(rep.Jobs) {
			_ = d.JobResult(t.Context(), id, xmlDone())
		}
		<-c
		<-e
	})
}

// Before its first heartbeat, and for a worker of protocol 5 (no slots in its heartbeat), the Dispatcher counts one slot per engine:
// a job of the second slot waits until the worker runs nothing of its kind, and a reply never carries a second job of a kind. A
// worker that says more slots than core has gets core's two.
func TestAnOldWorkerGetsOneSlot(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		d := sa.NewDispatcher(sa.DispatcherOptions{Tick: time.Second})
		if n, u := d.Slots(); n != 1 || u != 1 {
			t.Fatalf("Slots() before a heartbeat = %d, %d; want 1, 1", n, u)
		}
		beatSlots(t, d, nil)
		if n, u := d.Slots(); n != 1 || u != 1 {
			t.Fatalf("Slots() of a worker of protocol 5 = %d, %d; want 1, 1", n, u)
		}
		a := probeIn(t.Context(), d, argvOf(t, nmapargv.Sweep, 10, "10.0.0.1"), 0)
		b := probeIn(t.Context(), d, argvOf(t, nmapargv.Sweep, 10, "10.0.0.2"), 1)
		nu := runNuclei(t.Context(), d, func() sa.NucleiRequest { q := nreq(); q.Slot = 1; return q }())
		synctest.Wait()
		rep, _ := d.Jobs(t.Context(), time.Second, nil)
		kinds := map[string]int{}
		for _, j := range rep.Jobs {
			kinds[j.Kind]++
		}
		if kinds[sensorlink.KindNmap] != 1 || kinds[sensorlink.KindNuclei] != 1 || len(rep.Jobs) != 2 {
			t.Fatalf("reply to a worker of protocol 5 = %+v", rep)
		}
		running := ids(rep.Jobs)
		for range 3 {
			if rep, _ = d.Jobs(t.Context(), 0, running); len(rep.Jobs) != 0 {
				t.Fatalf("a second job of a kind went to a worker of protocol 5: %+v", rep)
			}
		}
		for _, id := range running {
			if err := d.JobResult(t.Context(), id, &sensorlink.JobResult{Status: "done"}); err != nil {
				t.Fatal(err)
			}
		}
		if rep, _ = d.Jobs(t.Context(), time.Minute, running); len(rep.Jobs) != 0 {
			t.Fatalf("a job went to a worker that still names its finished ones: %+v", rep)
		}
		rep, _ = d.Jobs(t.Context(), time.Second, nil)
		if len(rep.Jobs) != 1 || rep.Jobs[0].Kind != sensorlink.KindNmap {
			t.Fatalf("reply = %+v", rep)
		}
		_ = d.JobResult(t.Context(), rep.Jobs[0].ID, xmlDone())
		<-a
		<-b
		<-nu
		beatSlots(t, d, &sensorlink.HeartbeatSlots{Nmap: 5, Nuclei: 1})
		if n, u := d.Slots(); n != 2 || u != 1 {
			t.Fatalf("Slots() = %d, %d; want 2, 1", n, u)
		}
	})
}

// A job behind a busy slot waits as long as the slot is busy, however long that is: the 60 seconds of the pickup count only from
// when its slot is free. Then a worker that does not fetch it still fails it as before.
func TestPickupTimeoutDoesNotRunWhileTheSlotIsBusy(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name  string
		slots *sensorlink.HeartbeatSlots
		slot  int
	}{
		{"behind a job of its own slot", twoEach, 0},
		{"behind the only slot of a worker of protocol 5", nil, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				d := sa.NewDispatcher(sa.DispatcherOptions{Tick: time.Second})
				beatSlots(t, d, c.slots)
				first := probeIn(t.Context(), d, argvOf(t, nmapargv.Sweep, 10, "10.0.0.1"), 0)
				synctest.Wait()
				rep, _ := d.Jobs(t.Context(), time.Second, nil)
				if len(rep.Jobs) != 1 {
					t.Fatalf("reply = %+v", rep)
				}
				a := rep.Jobs[0].ID
				second := probeIn(t.Context(), d, argvOf(t, nmapargv.Sweep, 10, "10.0.0.2"), c.slot)
				for range 20 {
					<-time.After(30 * time.Second)
					beatSlots(t, d, c.slots)
					if rep, _ = d.Jobs(t.Context(), 0, []string{a}); len(rep.Jobs) != 0 || len(rep.Cancel) != 0 {
						t.Fatalf("reply while the slot is busy = %+v", rep)
					}
				}
				synctest.Wait()
				select {
				case got := <-second:
					t.Fatalf("the job behind a busy slot ended: %+v", got)
				default:
				}
				if err := d.JobResult(t.Context(), a, xmlDone()); err != nil {
					t.Fatal(err)
				}
				<-first
				<-time.After(30 * time.Second)
				beatSlots(t, d, c.slots)
				<-time.After(28 * time.Second)
				beatSlots(t, d, c.slots)
				synctest.Wait()
				select {
				case got := <-second:
					t.Fatalf("the pickup wait ran out 58 s after the slot was free: %+v", got)
				default:
				}
				<-time.After(4 * time.Second)
				if got := <-second; !errors.Is(got.err, sa.ErrWorkerUnavailable) {
					t.Fatalf("err = %v", got.err)
				}
			})
		})
	}
}

// A job core gave up whose kind it knows (past its limit) holds only one slot of that kind while the worker still names it:
// the other slot gets its job in the reply that carries the cancel. An id core does not know at all still holds every slot.
func TestAGivenUpJobHoldsOnlyItsOwnSlot(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		d := sa.NewDispatcher(sa.DispatcherOptions{Tick: time.Second})
		beatSlots(t, d, twoEach)
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()
		lost := probeIn(ctx, d, argvOf(t, nmapargv.Sweep, 10, "10.0.0.1"), 0)
		synctest.Wait()
		rep, _ := d.Jobs(t.Context(), time.Second, nil)
		a := rep.Jobs[0]
		for range 6 {
			<-time.After(10 * time.Second)
			beatSlots(t, d, twoEach)
			_, _ = d.Jobs(t.Context(), 0, []string{a.ID})
		}
		if got := <-lost; !errors.Is(got.err, sa.ErrWorkerLost) && !errors.Is(got.err, context.DeadlineExceeded) {
			t.Fatalf("err = %v", got.err)
		}
		next := probeIn(t.Context(), d, argvOf(t, nmapargv.Sweep, 10, "10.0.0.2"), 1)
		synctest.Wait()
		rep, _ = d.Jobs(t.Context(), time.Second, []string{a.ID})
		if !slices.Contains(rep.Cancel, a.ID) || len(rep.Jobs) != 1 || rep.Jobs[0].Targets[0] != "10.0.0.2" {
			t.Fatalf("reply = %+v", rep)
		}
		_ = d.JobResult(t.Context(), rep.Jobs[0].ID, xmlDone())
		<-next
		unknown := strings.Repeat("e", 32)
		third := probeIn(t.Context(), d, argvOf(t, nmapargv.Sweep, 10, "10.0.0.3"), 0)
		synctest.Wait()
		if rep, _ = d.Jobs(t.Context(), time.Second, []string{unknown}); len(rep.Jobs) != 0 || !slices.Contains(rep.Cancel, unknown) {
			t.Fatalf("reply = %+v", rep)
		}
		if msg := d.NmapHealth(); !strings.Contains(msg, "does not know") {
			t.Fatalf("health = %q", msg)
		}
		rep, _ = d.Jobs(t.Context(), time.Second, nil)
		if len(rep.Jobs) != 1 {
			t.Fatalf("reply = %+v", rep)
		}
		_ = d.JobResult(t.Context(), rep.Jobs[0].ID, xmlDone())
		<-third
	})
}

// A slot outside the engine's two is refused before anything is sent.
func TestASlotOutsideTheEngineIsRefused(t *testing.T) {
	t.Parallel()
	d := sa.NewDispatcher(sa.DispatcherOptions{Tick: 10 * time.Millisecond})
	beatSlots(t, d, twoEach)
	for _, slot := range []int{-1, 2} {
		if _, err := d.ProbeSlot(t.Context(), argvOf(t, nmapargv.Sweep, 10, "10.0.0.1"), slot); err == nil {
			t.Errorf("nmap slot %d accepted", slot)
		}
		q := nreq()
		q.Slot = slot
		if _, err := d.RunNuclei(t.Context(), q); err == nil {
			t.Errorf("nuclei slot %d accepted", slot)
		}
	}
	if rep, _ := d.Jobs(t.Context(), 0, nil); len(rep.Jobs) != 0 {
		t.Fatalf("a job went out: %+v", rep)
	}
}

// The module turns off while two nmap jobs of one engine run in the real worker: the worker ends both process groups (their
// SIGTERM-ignoring children too) and posts nothing, and both probes end once they are stopped.
func TestModuleOffEndsBothJobs(t *testing.T) {
	t.Parallel()
	clk := &fclock{t: time.Date(2026, 11, 10, 8, 0, 0, 0, time.UTC)}
	d := sa.NewDispatcher(sa.DispatcherOptions{Now: clk.Now, Tick: 20 * time.Millisecond})
	var on atomic.Bool
	on.Store(true)
	link := linktest.New(t, activeBackend{d}, func(o *sensorlink.Options) {
		o.ModuleOn = func(r sensorlink.Role) bool { return r != sensorlink.Active || on.Load() }
	})
	dir := t.TempDir()
	nmapPath := filepath.Join(dir, "nmap")
	exectest.WriteScript(t, nmapPath, `#!/bin/sh
DIR=`+strconv.Quote(dir)+`
if [ "$1" = "--version" ]; then echo "Nmap version 7.94SVN ( https://nmap.org )"; exit 0; fi
trap '' TERM
echo $$ >> "$DIR/pids"
sleep 300 &
echo $! >> "$DIR/pids"
wait
`)
	w, err := worker.New(worker.Config{Link: link.Client(t, sensorlink.Active), NmapPath: nmapPath, Version: "1.0.0", Wait: time.Second, Heartbeat: 200 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	wctx, stop := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); _ = w.Run(wctx) }()
	t.Cleanup(func() { stop(); <-done })
	waitFor(t, "the worker's two nmap slots", func() bool { n, _ := d.Slots(); return n == 2 && d.NmapHealth() == "" })

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	a := probeIn(ctx, d, argvOf(t, nmapargv.Sweep, 10, "10.0.0.1"), 0)
	b := probeIn(ctx, d, argvOf(t, nmapargv.Sweep, 10, "10.0.0.2"), 1)
	pids := func() []int {
		raw, _ := os.ReadFile(filepath.Join(dir, "pids")) //nolint:gosec // a file of the test's own temp directory
		var out []int
		for _, f := range strings.Fields(string(raw)) {
			if n, err := strconv.Atoi(f); err == nil {
				out = append(out, n)
			}
		}
		return out
	}
	waitFor(t, "both nmap and their children to run", func() bool { return len(pids()) == 4 })
	alive := &workertest.Nuclei{Dir: dir} // its Alive knows a process of this directory or "sleep 300"
	on.Store(false)
	waitFor(t, "every process of both jobs to end", func() bool {
		return !slices.ContainsFunc(pids(), alive.Alive)
	})
	cancel() // what the module's Stop does to its runs
	var mu sync.Mutex
	ended := map[int]error{}
	waitFor(t, "both probes to end", func() bool {
		clk.Advance(31 * time.Second)
		for i, ch := range []<-chan probeResult{a, b} {
			select {
			case got := <-ch:
				mu.Lock()
				ended[i] = got.err
				mu.Unlock()
			default:
			}
		}
		return len(ended) == 2
	})
	for i, err := range ended {
		if !errors.Is(err, context.Canceled) && !errors.Is(err, sa.ErrWorkerLost) {
			t.Errorf("probe %d: %v", i, err)
		}
	}
}
