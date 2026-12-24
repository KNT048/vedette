package sensoractive

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"slices"
	"sync"
	"time"

	"github.com/knt048/vedette/core/exec"
	"github.com/knt048/vedette/core/progress"
	"github.com/knt048/vedette/core/sensorlink"
	"github.com/knt048/vedette/modules/sensor-active/nmapargv"
)

// The remote Prober (sensor-protocol.md section 6.4 and 6.5). The Dispatcher keeps the jobs of its slots in memory: the
// service has already checked the scope, the window and the settings and written the probe row (INV-1..3, INV-9);
// the worker in the scan container fetches the job by long poll, re-checks it, runs nmap and posts the result. Core
// never trusts what the worker says about itself beyond "it ran": the exit code, the size and the XML are checked
// here and by parseNmapXML.
const (
	// heartbeatTimeout is how long without a heartbeat before the worker counts as gone (sensor-protocol.md 6.3).
	heartbeatTimeout = 90 * time.Second
	// pickupTimeout is how long a job may wait for the worker to fetch it.
	pickupTimeout = 60 * time.Second
	// cancelGrace is how long after its context ended a probe waits for the worker to confirm the stop; then it counts
	// as stopped (the next job still waits until the worker says it runs nothing).
	cancelGrace = 30 * time.Second
	// maxJobSeconds is the longest job the protocol carries (2 hours).
	maxJobSeconds = 7200
	// maxNucleiSeconds is the longest nuclei job.
	maxNucleiSeconds = 3600
	dispatchTick     = time.Second
)

// Errors of the remote Prober. ErrWorkerUnavailable and ErrNmapMissing wrap ErrUnavailable (INV-6): the queue keeps
// the device and tries again later. ErrWorkerLost, ErrWorkerRefused and ErrResultRejected fail the probe.
var (
	ErrWorkerUnavailable = fmt.Errorf("%w: worker_unavailable", ErrUnavailable)
	ErrNmapMissing       = fmt.Errorf("%w: nmap_missing", ErrUnavailable)
	ErrWorkerLost        = errors.New("sensoractive: worker_lost")
	ErrWorkerRefused     = errors.New("sensoractive: the worker refused the job")
	ErrResultRejected    = errors.New("sensoractive: the worker's result was rejected")
)

// DispatcherOptions configures a Dispatcher. Both fields are for tests.
type DispatcherOptions struct {
	// Now is the clock of the heartbeat, pickup and grace timeouts. nil means time.Now.
	Now func() time.Time
	// Tick is how often a waiting probe looks at those timeouts. 0 means one second.
	Tick time.Duration
	Log  *slog.Logger
	// ContainerOnly is the install kind (modreg.Registry.ContainerOnly): the health texts then give the advice that fits a
	// customer who runs the compose files, not the appliance's "rebuilt".
	ContainerOnly bool
}

// Dispatcher is the Prober that hands a job to the worker, and the sensorlink.Backend of the active role: the
// listener of core serves Jobs, JobRunning, JobResult and ActiveHeartbeat to it. Create it with NewDispatcher. It has seven
// slots: two nmap and two nuclei (the slots 0 and 1 of core's engine lanes: ProbeSlot, NucleiRequest.Slot), one snmp, one upnp and one ipp. A slot
// holds one job; the worker gets as many jobs of a kind at once as its heartbeat's slots say (Slots: one for a worker of
// protocol 5), so a person's scan runs beside a background one. The rules of a slot (lease, pickup, grace, cancel) are those of
// SP-3 for all.
type Dispatcher struct {
	now       func() time.Time
	tick      time.Duration
	log       *slog.Logger
	instance  string
	container bool // DispatcherOptions.ContainerOnly

	mu        sync.Mutex
	wake      chan struct{} // closed and replaced whenever something a long poll looks at changes
	nmapSlots [engineSlots]*slot
	nucSlots  [engineSlots]*slot
	snmpSlot  *slot // The SNMP reads, beside nmap and nuclei
	upnpSlot  *slot // The UPnP description reads (upnp_dispatch.go)
	ippSlot   *slot // The printer reads (ask_dispatch.go)
	// orphans are ids the worker reported that core does not hold, already answered with a cancel, with their kind when core
	// handed them out ("" for an id core never handed out: one of a core that restarted).
	orphans map[string]string
	// handed is the kind of every job handed to the worker that a poll may still name: what lets a job core gave up hold only
	// one slot of its kind while the worker still runs it.
	handed   map[string]string
	beatAt   time.Time
	haveBeat bool
	nmap     sensorlink.HeartbeatNmap
	nuclei   sensorlink.HeartbeatNuclei
	snmp     bool                       // the worker's heartbeat says it runs snmp jobs (protocol 5)
	snmpVend bool                       // ... and sends the second GET of vendor objects (snmp_vendor): only then does a job allow it
	upnp     bool                       // the worker's heartbeat says it runs upnp jobs
	ipp      bool                       // the worker's heartbeat says it runs ipp jobs
	wslots   *sensorlink.HeartbeatSlots // the worker's heartbeat's slots (protocol 6); nil: one job of each kind

	packInvalid    bool   // the worker found the image's pack damaged (pack_invalid): not trusted until the image holds another pack
	packInvalidSHA string // the pack hash the heartbeat reported when it happened
	nucleiTried    bool   // a nuclei job came back since the start

	onReport func() // told after every heartbeat (OnReport), outside mu
}

// slot is the state of one slot of a kind of job: at most one job of the slot is handed to the worker at a time.
type slot struct {
	kind       string
	maxSeconds int
	pending    *djob  // waiting for the worker to fetch it
	running    *djob  // fetched and not finished (it may be abandoned: its probe stopped, the worker not yet)
	lastDone   string // the job that finished last
	doneSent   bool   // a poll that still named it has been answered at once
	byResult   bool   // lastDone ended with a result from the worker (not lost, not rejected)
	overrun    string // the id of a job that ran past its limit and was given up; until a poll no longer names it
}

func (d *Dispatcher) slots() []*slot {
	return []*slot{d.nmapSlots[0], d.nmapSlots[1], d.nucSlots[0], d.nucSlots[1], d.snmpSlot, d.upnpSlot, d.ippSlot}
}

// engineSlots is the slots of the nmap and of the nuclei engine: core's run lanes have slot 0 (any run) and slot 1 (a person's).
const engineSlots = 2

// capLocked is how many jobs of kind the worker runs at once: what its latest heartbeat says, at most core's slots of the kind;
// one before a heartbeat and for a worker of protocol 5. The caller holds mu.
func (d *Dispatcher) capLocked(kind string) int {
	if d.wslots == nil {
		return 1
	}
	switch kind {
	case sensorlink.KindNmap:
		return min(d.wslots.Nmap, engineSlots)
	case sensorlink.KindNuclei:
		return min(d.wslots.Nuclei, engineSlots)
	}
	return 1
}

// Slots says how many nmap and nuclei jobs the scan worker runs at once (at most two each): one each before its first heartbeat
// and for a worker of protocol 5, whose heartbeat has no slots. A run lane uses its slot 1 only when the engine has two.
func (d *Dispatcher) Slots() (nmap, nuclei int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.capLocked(sensorlink.KindNmap), d.capLocked(sensorlink.KindNuclei)
}

// liveLocked counts the slots of kind whose job the worker has. The caller holds mu.
func (d *Dispatcher) liveLocked(kind string) int {
	n := 0
	for _, s := range d.slots() {
		if s.kind == kind && s.running != nil {
			n++
		}
	}
	return n
}

// freeLocked says a job waiting in s could be handed out now as far as core's own jobs go: s holds no running job and the worker
// runs fewer jobs of the kind than its slots. Only then does the pickup wait count. The caller holds mu.
func (d *Dispatcher) freeLocked(s *slot) bool {
	return s.running == nil && d.liveLocked(s.kind) < d.capLocked(s.kind)
}

// stuckLocked says the jobs of kind the worker still runs and core gave up fill all its slots of the kind: overrun when one of them
// ran past its limit, orphan when an id core does not know at all holds every slot. The caller holds mu.
func (d *Dispatcher) stuckLocked(kind string) (overrun, orphan bool) {
	over, gone := 0, 0
	for _, s := range d.slots() {
		if s.kind == kind && s.overrun != "" {
			over++
		}
	}
	for id, k := range d.orphans {
		switch {
		case k == "":
			orphan = true
		case k == kind && !d.overrunID(id):
			gone++
		}
	}
	full := over+gone >= d.capLocked(kind)
	return over > 0 && full, orphan || gone > 0 && full
}

// overrunID says id is the job of a slot that ran past its limit. The caller holds mu.
func (d *Dispatcher) overrunID(id string) bool {
	for _, s := range d.slots() {
		if s.overrun == id {
			return true
		}
	}
	return false
}

type djob struct {
	spec      sensorlink.Job
	deadline  time.Time // of the probe's context, zero when it has none
	done      chan struct{}
	finished  bool
	res       *sensorlink.JobResult
	err       error
	readyAt   time.Time // since when its slot is free: the pickup wait counts from it
	cancelled bool      // the probe stopped after the worker had the job: cancel it
	cancelOut bool      // a poll reply has carried the cancel

	sink        progress.Sink   // of the probe's context (#830): where the worker's progress reports of this job go; nil: nowhere
	progressAt  time.Time       // the latest report that reached sink: one per progressEvery at most
	ctxDone     <-chan struct{} // of the probe's context: a pending job whose probe is over is dropped
	ctxErr      func() error
	deliveredAt time.Time // when the worker fetched it
	lastPoll    time.Time // the latest poll that named it as running: the proof the worker is alive and has it
}

// NewDispatcher returns a Dispatcher with a fresh instance nonce, the one the worker's lease is tied to.
func NewDispatcher(o DispatcherOptions) *Dispatcher {
	d := &Dispatcher{now: o.Now, tick: o.Tick, log: o.Log, container: o.ContainerOnly, wake: make(chan struct{}), orphans: map[string]string{}, handed: map[string]string{},
		snmpSlot: &slot{kind: sensorlink.KindSNMP, maxSeconds: sensorlink.MaxSNMPSeconds}, upnpSlot: &slot{kind: sensorlink.KindUPnP, maxSeconds: sensorlink.MaxUPnPSeconds},
		ippSlot: &slot{kind: sensorlink.KindIPP, maxSeconds: sensorlink.MaxIPPSeconds}}
	for i := range engineSlots {
		d.nmapSlots[i] = &slot{kind: sensorlink.KindNmap, maxSeconds: maxJobSeconds}
		d.nucSlots[i] = &slot{kind: sensorlink.KindNuclei, maxSeconds: maxNucleiSeconds}
	}
	if d.now == nil {
		d.now = time.Now
	}
	if d.tick <= 0 {
		d.tick = dispatchTick
	}
	if d.log == nil {
		d.log = slog.New(slog.DiscardHandler)
	}
	d.instance = randomHex()
	return d
}

func randomHex() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b) // crypto/rand.Read never fails (Go 1.24)
	return hex.EncodeToString(b)
}

// signal wakes every long poll. The caller holds mu.
func (d *Dispatcher) signal() {
	close(d.wake)
	d.wake = make(chan struct{})
}

// Heard reports whether a scan worker has reported since the start: an install without a host has one only when somebody
// started it.
func (d *Dispatcher) Heard() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.haveBeat
}

// fresh reports whether the worker's last heartbeat is recent. The caller holds mu.
func (d *Dispatcher) fresh(now time.Time) bool {
	return d.haveBeat && now.Sub(d.beatAt) <= heartbeatTimeout
}

// expireLocked gives up the running job of a slot whose worker has stopped answering for it: no poll naming it for 90 seconds,
// or no result within its timeout plus the 30 seconds of grace (a stuck nmap is not left to block the box for ever). The job is
// lost; the next poll that still names it gets a cancel (pollLocked). The caller holds mu.
func (d *Dispatcher) expireLocked(now time.Time) {
	for _, s := range d.slots() {
		j := s.running
		if j == nil || j.finished {
			continue
		}
		switch {
		case now.Sub(j.lastPoll) > heartbeatTimeout:
		case now.Sub(j.deliveredAt) > time.Duration(j.spec.TimeoutS)*time.Second+cancelGrace:
			s.overrun = j.spec.ID
		default:
			continue
		}
		s.running = nil
		d.finishLocked(s, j, nil, ErrWorkerLost)
	}
}

// NmapHealth is "" when the worker can run nmap, otherwise what the status page says (INV-6): no heartbeat for 90 s,
// or the heartbeat says nmap is missing.
func (d *Dispatcher) NmapHealth() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := d.now()
	d.expireLocked(now)
	overrun, orphan := d.stuckLocked(sensorlink.KindNmap)
	switch {
	case !d.haveBeat:
		return "the scan worker has not reported since core started; active discovery runs once it does (the scan container, on a container-only install from compose.sensors.yaml)"
	case !d.fresh(now):
		return "the scan worker has not reported for 90 seconds; active discovery cannot run until it does"
	case overrun:
		return "the scan worker ran a job past its time limit; core has told it to stop, and active discovery waits until it has"
	case orphan:
		return orphanMessage("active discovery")
	case !d.nmap.Present:
		return d.nmapMissing()
	}
	return ""
}

// WorkerAbsent says the scan worker has not reported since core started, or not for 90 seconds (a restart of the scan container):
// a person's check waits for it instead of being refused.
func (d *Dispatcher) WorkerAbsent() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return !d.fresh(d.now())
}

// nmapMissing is the health text for a scan worker without nmap. The appliance builds its scan image from the OS packages;
// the project's image for a container-only install has no nmap by design (it is not shipped), so "rebuild" would
// be wrong advice there.
func (d *Dispatcher) nmapMissing() string {
	if d.container {
		return "nmap is not installed in the scan container; the Vedette scan image does not include nmap, so active discovery is off on a container-only install"
	}
	return "nmap is not installed in the scan container; active discovery cannot run until the scan image is rebuilt"
}

// imageFix is the end of a "cannot run until ..." text for a damaged or incomplete scan image.
func (d *Dispatcher) imageFix() string {
	if d.container {
		return "you pull the scan image of this release again (docker compose --env-file vedette.env pull, then up -d; podman compose on Podman)"
	}
	return "the scan image is rebuilt"
}

// orphanMessage is what both health messages say while the worker names a job core does not know (one of a core that restarted,
// or jobs it gave up that fill every slot of the kind): it has been told to stop it, and no job of the kind goes out until it has.
func orphanMessage(what string) string {
	return "the scan worker is still running a job that core does not know; core has told it to stop, and " + what + " waits until it has"
}

// NucleiHealth is "" when the worker can run nuclei with a template pack, otherwise what the status page says:
// no heartbeat for 90 s, nuclei missing, or no pack in the image.
func (d *Dispatcher) NucleiHealth() string {
	msg, _ := d.nucleiProblem(true)
	return msg
}

// nucleiProblem is NucleiHealth with the error that goes with the message (nil base when there is no problem).
func (d *Dispatcher) nucleiProblem(forHealth bool) (msg string, base error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := d.now()
	d.expireLocked(now)
	overrun, orphan := d.stuckLocked(sensorlink.KindNuclei)
	switch {
	case !d.haveBeat:
		return "the scan worker has not reported since core started; vulnerability scanning runs once it does (the scan container, on a container-only install from compose.sensors.yaml)", ErrScanWorkerUnavailable
	case !d.fresh(now):
		return "the scan worker has not reported for 90 seconds; vulnerability scanning cannot run until it does", ErrScanWorkerUnavailable
	case overrun:
		return "the scan worker ran a nuclei job past its time limit; core has told it to stop, and vulnerability scanning waits until it has", ErrScannerUnavailable
	case forHealth && orphan: // a status message only: a request still queues and waits for the worker to be free
		return orphanMessage("vulnerability scanning"), ErrScannerUnavailable
	case d.packInvalid && d.nuclei.Pack.SHA256 == d.packInvalidSHA:
		return "ERROR: the template pack in the scan image failed its integrity check (a changed file, or a link or special file in it); vulnerability scanning is off until the scan image is replaced", ErrPackInvalid
	case !d.nuclei.Present:
		return "nuclei is not installed in the scan container; vulnerability scanning cannot run until " + d.imageFix(), ErrNucleiMissing
	case d.nuclei.Pack.SHA256 == "":
		return "the scan image has no usable template pack; vulnerability scanning cannot run until " + d.imageFix(), ErrScannerUnavailable
	}
	return "", nil
}

func (d *Dispatcher) usable() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	switch {
	case !d.fresh(d.now()):
		return ErrWorkerUnavailable
	case !d.nmap.Present:
		return ErrNmapMissing
	}
	return nil
}

// Probe implements Prober: ProbeSlot in slot 0.
func (d *Dispatcher) Probe(ctx context.Context, argv []string) (Output, error) {
	return d.probe(ctx, argv, 0)
}

// SlotProber is a Prober that runs a job in a slot of the nmap engine: slot 0 or 1, the slot of the run lane the work holds.
// *Dispatcher implements it.
type SlotProber interface {
	Prober
	ProbeSlot(ctx context.Context, argv []string, slot int) (Output, error)
}

var _ SlotProber = (*Dispatcher)(nil)

// ProbeSlot implements SlotProber. argv is what nmapargv.Build made; the job on the wire carries its shape, rate and targets
// and no argv. The job waits in slot (0 or 1) until the worker can take it: slot 1 only goes out to a worker that runs two nmap
// jobs, or while slot 0 holds none. It returns when the result is in, when the worker is gone, or when ctx ended and the worker
// had 30 seconds to confirm the stop.
func (d *Dispatcher) ProbeSlot(ctx context.Context, argv []string, slot int) (Output, error) {
	return d.probe(ctx, argv, slot)
}

// errNoSlot is a slot outside an engine's two.
var errNoSlot = errors.New("sensoractive: an engine has slots 0 and 1 only")

// RunsFullPorts implements FullPortsProber: the worker's latest heartbeat says it runs a deep scan in two runs (nmap.full_ports).
func (d *Dispatcher) RunsFullPorts() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.nmap.FullPorts
}

// splitFull says a line is one of a deep scan's two split runs: the port scan of every port, or the full line on open ports.
func splitFull(kind nmapargv.Kind, ports []int) bool {
	return kind == nmapargv.ExternalFullPorts || kind == nmapargv.ExternalFull && len(ports) > 0
}

func (d *Dispatcher) probe(ctx context.Context, argv []string, slot int) (Output, error) {
	if slot < 0 || slot >= engineSlots {
		return Output{}, errNoSlot
	}
	kind, rate, ports, narrow, targets, err := nmapargv.ParseNarrow(argv)
	if err != nil {
		return Output{}, fmt.Errorf("sensoractive: %w", err)
	}
	narrowed := narrow.Groups != nmapargv.AllGroups || len(narrow.SkipPorts) > 0 || kind.IsFull() && rate == nmapargv.GentleRate
	if err := d.usable(); err != nil {
		return Output{}, err
	}
	if kind.IsFull() { // Only a worker whose heartbeat says it runs the full shapes gets one (pollLocked again at hand-over)
		d.mu.Lock()
		ok := d.nmap.Full
		d.mu.Unlock()
		if !ok {
			return Output{}, ErrFullUnsupported
		}
	}
	if narrowed { // Only a worker whose heartbeat says it runs a target's deep-scan settings gets them (pollLocked again at hand-over)
		d.mu.Lock()
		ok := d.nmap.Narrow
		d.mu.Unlock()
		if !ok {
			return Output{}, ErrNarrowUnsupported
		}
	}
	if splitFull(kind, ports) && !d.RunsFullPorts() { // Only a worker whose heartbeat says full_ports gets a deep scan's split runs
		return Output{}, ErrFullPortsUnsupported
	}
	if kind == nmapargv.PortVersions { // Only a worker whose heartbeat says it takes a job's ports gets one
		d.mu.Lock()
		ok := d.nmap.Ports
		d.mu.Unlock()
		if !ok {
			return Output{}, ErrPortsUnsupported
		}
	}
	if err := ctx.Err(); err != nil {
		return Output{}, err
	}
	j := &djob{spec: sensorlink.Job{ID: randomHex(), Kind: sensorlink.KindNmap, Shape: kind.Name(), Rate: rate, Targets: make([]string, len(targets)), Ports: ports,
		HostTimeoutS: int(nmapargv.HostTimeoutOf(argv) / time.Second)}}
	if narrow.Groups != nmapargv.AllGroups || len(narrow.SkipPorts) > 0 {
		j.spec.Narrow = &sensorlink.NmapNarrow{Groups: narrow.Groups.Names(), SkipPorts: narrow.SkipPorts}
	}
	for i, t := range targets {
		j.spec.Targets[i] = t.String()
	}
	if err := d.await(ctx, d.nmapSlots[slot], j); err != nil {
		return Output{}, err
	}
	return d.outcome(j)
}

// await hands j to the worker through slot s and waits until it is finished (nil: look at j with outcome), the worker is gone,
// or ctx ended and the worker had 30 seconds to confirm the stop.
func (d *Dispatcher) await(ctx context.Context, s *slot, j *djob) error {
	j.done = make(chan struct{})
	j.deadline, _ = ctx.Deadline()
	j.ctxDone, j.ctxErr = ctx.Done(), ctx.Err
	j.sink = progress.SinkFrom(ctx)

	d.mu.Lock()
	if s.pending != nil {
		d.mu.Unlock()
		return errors.New("sensoractive: a probe is already waiting for the worker in this slot") // a run lane's slot holds one run
	}
	s.pending = j
	j.readyAt = d.now()
	d.signal()
	d.mu.Unlock()

	tk := time.NewTicker(d.tick)
	defer tk.Stop()
	ctxDone := ctx.Done()
	var abandonAt time.Time
	for {
		select {
		case <-j.done:
			if abandonAt.IsZero() {
				return nil
			}
			return ctx.Err()
		case <-ctxDone:
			ctxDone = nil
			d.mu.Lock()
			switch {
			case s.pending == j: // the worker never had it: drop it
				s.pending = nil
				d.mu.Unlock()
				return ctx.Err()
			case j.finished:
				d.mu.Unlock()
				return ctx.Err()
			}
			j.cancelled = true // the worker has it (or is just fetching it): the next poll reply carries the cancel
			d.signal()         // and the long poll that is open now is woken to carry it: Stop lands within seconds
			d.mu.Unlock()
			abandonAt = d.now().Add(cancelGrace)
		case <-tk.C:
			now := d.now()
			d.mu.Lock()
			err := d.lookLocked(s, j, now, abandonAt)
			d.mu.Unlock()
			if err != nil {
				if !abandonAt.IsZero() {
					return ctx.Err()
				}
				return err
			}
		}
	}
}

// lookLocked checks the timeouts of a waiting probe and returns the reason it must end now, or nil. The pickup wait counts only
// while the job could be handed out: behind a busy slot it waits as long as the slot is busy (the run that holds the slot has its
// own limits).
func (d *Dispatcher) lookLocked(s *slot, j *djob, now, abandonAt time.Time) error {
	d.expireLocked(now) // a job given up here finishes with ErrWorkerLost, which the probe loop returns next
	if s.pending == j && !d.freeLocked(s) {
		j.readyAt = now
	}
	switch {
	case j.finished:
		return nil
	case s.pending == j && (now.Sub(j.readyAt) >= pickupTimeout || !d.fresh(now)):
		s.pending = nil
		return ErrWorkerUnavailable
	case s.running == j && !abandonAt.IsZero() && !now.Before(abandonAt):
		return ErrStopped // the stop was not confirmed in time; the job stays in running until the worker says it is gone
	}
	return nil
}

// finishLocked records the end of j once and wakes its probe and the long poll.
func (d *Dispatcher) finishLocked(s *slot, j *djob, res *sensorlink.JobResult, err error) {
	if j.finished {
		return
	}
	j.finished, j.res, j.err = true, res, err
	s.lastDone, s.doneSent, s.byResult = j.spec.ID, false, res != nil
	close(j.done)
	d.signal()
}

// outcome turns a finished nmap job into what Prober returns. Only the exit code, the truncation and the XML count; the
// status and the reason of the worker are used to explain a failure, never to excuse one.
func (d *Dispatcher) outcome(j *djob) (Output, error) {
	if j.err != nil {
		return Output{}, j.err
	}
	res := j.res
	switch {
	case res.Status == "refused":
		d.log.Error("sensor_active_worker_refused_job", "reason", res.Reason) // core and worker disagree on the grammar, or the worker is not what it should be
		return Output{}, fmt.Errorf("%w (%s)", ErrWorkerRefused, res.Reason)
	case res.JSONL() != nil || res.JSONLB64 != "" || len(res.HostErrors) > 0 || len(res.SNMP) > 0 || len(res.UPnP) > 0 || len(res.IPP) > 0:
		return Output{}, fmt.Errorf("%w: nuclei or snmp output on an nmap job", ErrResultRejected)
	case res.Reason == "nmap_missing":
		d.mu.Lock()
		d.nmap.Present = false // until the next heartbeat says otherwise
		d.mu.Unlock()
		return Output{}, ErrNmapMissing
	case res.ExitCode > 0:
		return Output{}, &exec.ExitError{Name: "nmap", ExitCode: res.ExitCode}
	case res.ExitCode < 0 || res.Status != "done":
		return Output{}, fmt.Errorf("sensoractive: the worker reported %s (%s), exit %d", res.Status, res.Reason, res.ExitCode)
	}
	return Output{XML: res.XML(), Truncated: res.Truncated}, nil
}

// ---- sensorlink.Backend, active role ----

// Jobs implements sensorlink.Backend: one long poll of the worker. running holds the jobs the worker says it runs.
func (d *Dispatcher) Jobs(ctx context.Context, wait time.Duration, running []string) (sensorlink.JobsReply, error) {
	timer := time.NewTimer(wait)
	defer timer.Stop()
	for {
		d.mu.Lock()
		rep, ready := d.pollLocked(running)
		wake := d.wake
		d.mu.Unlock()
		if ready {
			return rep, nil
		}
		select {
		case <-wake:
		case <-timer.C:
			return rep, nil
		case <-ctx.Done():
			return rep, nil
		}
	}
}

// pollLocked decides what a poll gets. ready says to answer now rather than keep holding it.
func (d *Dispatcher) pollLocked(running []string) (rep sensorlink.JobsReply, ready bool) {
	now := d.now()
	rep = sensorlink.JobsReply{Instance: d.instance, Jobs: []sensorlink.Job{}, Cancel: []string{}}
	d.expireLocked(now)
	slots := d.slots()
	for _, s := range slots {
		if j := s.running; j != nil && !j.finished && !slices.Contains(running, j.spec.ID) {
			// The worker runs nothing of this kind, or something else, and has not answered: it restarted, or its reply was
			// lost.
			s.running = nil
			d.finishLocked(s, j, nil, ErrWorkerLost)
		}
	}
	answerNow := false
	// busy counts the worker's process slots of each kind this poll names (a running job, one that has just finished, one core gave
	// up): a job of a kind goes out only while the count is below the worker's slots. An id core never handed out cannot be placed
	// in a kind, so it holds every slot.
	busy := map[string]int{}
	holdAll := false
	for _, id := range running {
		var owner *slot
		justDone := false
		for _, s := range slots {
			switch {
			case s.running != nil && s.running.spec.ID == id:
				owner = s
			case s.lastDone == id && s.byResult:
				owner, justDone = s, true
			}
		}
		switch {
		case owner == nil:
			// The worker runs a job core does not hold: one it gave up (lost, over its limit), or one of a core that restarted.
			// Nothing is listening for its result and the scope, the window and the settings were checked for a job that is
			// gone: tell the worker to stop it, at once the first time (INV-3).
			rep.Cancel = append(rep.Cancel, id)
			kind, known := d.handed[id]
			if _, seen := d.orphans[id]; !seen {
				d.orphans[id], ready = kind, true
			}
			if known {
				busy[kind]++
			} else {
				holdAll = true
			}
		case justDone:
			// The poll still names the job that has just finished: answer now, once, so the worker polls again with a free
			// hand and the next job does not wait for a long poll to run out.
			busy[owner.kind]++
			if !owner.doneSent {
				owner.doneSent, answerNow = true, true // the rest of the ids of this poll are still handled below
			}
		default:
			busy[owner.kind]++
			j := owner.running
			j.lastPoll = now // this poll names it: the worker is alive and has it
			if j.cancelled {
				rep.Cancel = append(rep.Cancel, id)
				if !j.cancelOut {
					j.cancelOut, ready = true, true
				}
			}
		}
	}
	for id := range d.orphans {
		if !slices.Contains(running, id) {
			delete(d.orphans, id)
		}
	}
	for id := range d.handed {
		if !slices.Contains(running, id) {
			delete(d.handed, id) // the worker is free of it: a later poll cannot name it again
		}
	}
	for _, s := range slots {
		if s.overrun != "" && !slices.Contains(running, s.overrun) {
			s.overrun = "" // the worker is free of it
		}
	}
	if answerNow {
		return rep, true
	}
	for _, s := range slots {
		if j := s.pending; j != nil {
			select {
			case <-j.ctxDone: // its probe is over: nobody wants the job
				s.pending = nil
				d.finishLocked(s, j, nil, j.ctxErr())
			default:
			}
		}
		if s.pending == nil || s.running != nil || holdAll || busy[s.kind] >= d.capLocked(s.kind) {
			continue
		}
		if s == d.snmpSlot && !d.snmp {
			continue // the latest heartbeat says this worker runs no snmp job (protocol 4, or a downgrade since RunSNMP checked): wait
		}
		if s == d.upnpSlot && !d.upnp {
			continue // the same for a upnp job: never to a worker that did not say upnp
		}
		if s == d.ippSlot && !d.ipp {
			continue // the same for an ipp job
		}
		if n := s.pending.spec.Nuclei; n != nil && n.Scope != "" && !d.nuclei.OwnIP {
			continue // the latest heartbeat says this worker runs no own_ip job (an older worker, or a downgrade since RunNuclei checked): wait
		}
		if n := s.pending.spec.Nuclei; n != nil && n.Depth != "" && !d.nuclei.Full {
			continue // The same for a job of depth full and nuclei.full
		}
		nmapJob := s.kind == sensorlink.KindNmap
		if k, _ := nmapargv.KindOf(s.pending.spec.Shape); nmapJob && k == nmapargv.PortVersions && !d.nmap.Ports {
			continue // the latest heartbeat says this worker takes no port list (an older worker, or a downgrade since Probe checked): wait
		}
		if k, _ := nmapargv.KindOf(s.pending.spec.Shape); nmapJob && k.IsFull() && !d.nmap.Full {
			continue // the latest heartbeat says this worker runs no full shape (an older worker, or a downgrade since Probe checked): wait
		}
		if k, _ := nmapargv.KindOf(s.pending.spec.Shape); nmapJob && !d.nmap.Narrow && (s.pending.spec.Narrow != nil || k.IsFull() && s.pending.spec.Rate == nmapargv.GentleRate) {
			continue // the same for a target's deep-scan settings (nmap.narrow): wait, never the wider line
		}
		if k, _ := nmapargv.KindOf(s.pending.spec.Shape); nmapJob && !d.nmap.FullPorts && splitFull(k, s.pending.spec.Ports) {
			continue // the same for a deep scan's split runs (nmap.full_ports): wait, never the one run on every port instead
		}
		j := s.pending
		secs := s.maxSeconds
		if !j.deadline.IsZero() {
			secs = min(secs, int(math.Ceil(time.Until(j.deadline).Seconds())))
		}
		if secs < 1 {
			continue // its probe is about to stop; await drops it
		}
		j.spec.TimeoutS = secs
		j.deliveredAt, j.lastPoll = now, now
		s.pending, s.running = nil, j
		busy[s.kind]++
		d.handed[j.spec.ID] = s.kind
		rep.Jobs = append(rep.Jobs, j.spec)
		ready = true
	}
	return rep, ready
}

// runningSlot returns the slot whose running job is id, or nil.
func (d *Dispatcher) runningSlot(id string) *slot {
	for _, s := range d.slots() {
		if s.running != nil && s.running.spec.ID == id && !s.running.finished {
			return s
		}
	}
	return nil
}

// JobRunning implements sensorlink.Backend: id is a job handed to the worker and not finished.
func (d *Dispatcher) JobRunning(id string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.runningSlot(id) != nil
}

// JobResult implements sensorlink.Backend. A result of any job but a running one is unknown, which is also what a
// second copy of a result gets.
func (d *Dispatcher) JobResult(_ context.Context, id string, res *sensorlink.JobResult) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	s := d.runningSlot(id)
	if s == nil {
		return sensorlink.NewError(sensorlink.CodeUnknownJob)
	}
	j := s.running
	s.running = nil
	d.finishLocked(s, j, res, nil)
	return nil
}

// JobProgress implements sensorlink.ProgressReceiver (#830): the worker's report of how far a running job is goes to the Sink the
// probe's context carried (the scan run or the exposure scan that waits for it). Nothing is stored here; a report of a job that is
// being cancelled, or whose probe has no Sink, is accepted and dropped, and so is one that comes sooner than progressMin after the
// last one of the job (the worker sends one every sensorlink.ProgressEvery; review r1 #2). The Sink is called under mu, so a report
// can never land after the job's result (JobResult takes mu too and the job is then no longer running; review r1 #1). A Sink is a
// progress.Tracker or the job's part of a progress.Series: a short lock of its own, never a call back into the Dispatcher. The
// Tracker checks every field again. The first report of a job opens a new pass of its phase (a second nmap run of a device starts
// from 0 again, whatever the previous run's last word was); the jobs of a Series are one pass, which the Series keeps.
func (d *Dispatcher) JobProgress(_ context.Context, id string, p *sensorlink.JobProgress) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	s := d.runningSlot(id)
	if s == nil {
		return sensorlink.NewError(sensorlink.CodeUnknownJob)
	}
	j := s.running
	now := d.now()
	if j.sink == nil || j.cancelled || (!j.progressAt.IsZero() && now.Sub(j.progressAt) < progressMin) {
		return nil
	}
	first := j.progressAt.IsZero()
	j.progressAt = now
	u := progress.Update{Phase: p.Phase, Percent: p.Percent, Done: p.Done, Total: p.Total, Remaining: time.Duration(p.RemainingS) * time.Second, Message: passNote[j.spec.Shape], NewPass: first}
	if s.kind == sensorlink.KindNuclei {
		u.Unit = progress.UnitChecks
	}
	j.sink.Report(u)
	return nil
}

// progressMin is the shortest gap between two reports of one job that reach its Sink: the worker's period less a second of slack
// for the network.
const progressMin = sensorlink.ProgressEvery - time.Second

// passNote says which nmap run of a device a report is about, when a device gets more than one or a slower one.
var passNote = map[string]string{
	nmapargv.Extra.Name():        "Second pass: administration and alternative ports",
	nmapargv.PortVersions.Name(): "Reading the services on the extra open ports",
	nmapargv.AllPorts.Name():     "Every TCP port (weekly)",
	nmapargv.Gentle.Name():       "Gentle scan of a fragile device",
	nmapargv.GentleTitles.Name(): "Gentle scan",
}

// JobResultRejected implements sensorlink.ResultRejector: the server refused the body of the result (413 or 400). The
// worker does not send it again, so the probe fails now.
func (d *Dispatcher) JobResultRejected(id string, e *sensorlink.Error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	s := d.runningSlot(id)
	if s == nil {
		return
	}
	j := s.running
	s.running = nil
	err := fmt.Errorf("%w: %s", ErrResultRejected, e.Code)
	if e.Code == sensorlink.CodePayloadTooLarge {
		big := errXMLTooBig
		if s.kind == sensorlink.KindNuclei {
			big = errJSONLTooBig
		}
		err = fmt.Errorf("%w: %w", big, err)
	}
	d.finishLocked(s, j, nil, err)
}

// ActiveHeartbeat implements sensorlink.Backend and feeds Health. The OnReport hook hears of it after mu is released.
func (d *Dispatcher) ActiveHeartbeat(_ context.Context, hb *sensorlink.ActiveHeartbeat) (string, error) {
	d.mu.Lock()
	d.beatAt, d.haveBeat, d.nmap, d.nuclei, d.snmp, d.wslots = d.now(), true, hb.Nmap, hb.Nuclei, hb.SNMP, hb.Slots
	d.snmpVend = hb.SNMP && hb.SNMPVendor
	d.upnp = hb.UPnP
	d.ipp = hb.IPP
	instance, hook := d.instance, d.onReport
	d.mu.Unlock()
	if hook != nil {
		hook()
	}
	return instance, nil
}

// OnReport sets the hook told after every heartbeat of the scan worker: work that waits for the worker starts when it reports, not at
// the next tick. The hook must not block (the worker's request waits for it). Set it before the worker can report.
func (d *Dispatcher) OnReport(fn func()) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.onReport = fn
}

// NmapMissing says the scan worker reports, and says it has no nmap: work that waits for nmap will not get it by waiting.
func (d *Dispatcher) NmapMissing() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.fresh(d.now()) && !d.nmap.Present
}
