// Package worker is the worker of the scan container (`vedette-sensor active`, sensor-protocol.md section 6.4). It
// long-polls core for jobs, at most two nmap jobs, two nuclei jobs, one snmp job, one upnp job and one ipp job at a time (process slots by kind;
// the snmp job is read-only GETs through gosnmp in this process, snmp.go; the upnp job one web request per device, upnp.go), builds the command line
// itself from the job's fields (nmapargv for nmap; nucleiargv, the pack index and the pinned nuclei for nuclei: the same code
// core used before it handed the job over), runs the program through core/exec in its own process group and posts the
// result. It holds no scope and no consent: core decided before it dispatched; the worker only refuses what the grammar forbids,
// and it kills the program whenever core can no longer be listening for the answer.
//
// The package is linked into the sensor binary: standard library, core/exec, core/sensorlink, the nmapargv leaf and the
// nucleiargv and pack leaves and github.com/gosnmp/gosnmp only, never the database or the generated API
// (TestBinaryDependencies).
package worker

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/knt048/vedette/core/exec"
	"github.com/knt048/vedette/core/sensorlink"
	"github.com/knt048/vedette/modules/sensor-active/nmapargv"
)

const (
	// Lease is how long the worker keeps nmap running without one successful poll of core (sensor-protocol.md 6.4).
	Lease = 60 * time.Second
	// MaxTimeout is the longest job it accepts.
	MaxTimeout = 7200
	// MaxNucleiTimeout is the longest nuclei job it accepts.
	MaxNucleiTimeout = 3600
	// HeartbeatEvery is the heartbeat period.
	HeartbeatEvery = 30 * time.Second
	moduleOffEvery = 60 * time.Second

	versionBin = "nmap-version"
	nucleiBin  = "nuclei"
	nucleiVer  = "nuclei-version"
)

// Why nmap was killed; context.Cause of the job's context says which.
// jobIDRE is the form of every job id core makes (spec section 5).
var jobIDRE = regexp.MustCompile(`^[0-9a-f]{32}$`)

var (
	errCancelled = errors.New("cancelled by core")
	errLease     = errors.New("lease lost")
	errInstance  = errors.New("core restarted")
	errModuleOff = errors.New("module off")
	errShutdown  = errors.New("worker stopping")
)

// Link is the sensor side of the protocol; *sensorlink.Client implements it.
type Link interface {
	Jobs(ctx context.Context, running []string, wait time.Duration) (sensorlink.JobsReply, error)
	ActiveHeartbeat(ctx context.Context, hb *sensorlink.ActiveHeartbeat) (string, error)
	PostResult(ctx context.Context, id string, res *sensorlink.JobResult) error
	// PostProgress reports how far a running job is (#830); one attempt, never retried.
	PostProgress(ctx context.Context, id string, p *sensorlink.JobProgress) error
}

// Config configures a Worker. The time fields are for tests; zero means the protocol's value.
type Config struct {
	Link     Link
	NmapPath string // absolute path of the OS package's nmap
	Version  string // SemVer of this binary, for the heartbeat
	Log      *slog.Logger

	// Nuclei (all four empty: this worker does not run nuclei, and its heartbeat says so). NucleiPath is the absolute path of
	// the pinned binary, NucleiIndex the index of the pack baked into the image, NucleiHome a directory on a tmpfs that
	// becomes nuclei's HOME (it is emptied before every run). TemplatesDir is where the pack's files are read; it is
	// nucleiargv.TemplatesDir except in tests (the argv always names nucleiargv.TemplatesDir).
	NucleiPath   string
	NucleiIndex  string
	NucleiHome   string
	TemplatesDir string

	// SNMPDial points the SNMP requests elsewhere than the target on the credential's port (tests: a fake agent on loopback). nil in
	// production.
	SNMPDial SNMPDialer
	// SNMPTimeout is how long one SNMP request waits for its answer (default SNMPTimeout; tests make it short).
	SNMPTimeout time.Duration
	// UPnPNet is how the upnp job sees the machine's network (upnp.go); the zero value is the system's.
	UPnPNet UPnPNet
	// IPPNet is the same for the ipp job (ipp.go); its Timeout replaces IPPAttemptTimeout.
	IPPNet UPnPNet

	Now       func() time.Time // the clock of the lease
	Sleep     func(ctx context.Context, d time.Duration) error
	Wait      time.Duration // long-poll wait (default 25 s)
	Heartbeat time.Duration // default 30 s
	Tick      time.Duration // how often the lease is looked at (default 1 s)
	// ProgressEvery is the shortest time between two progress reports of a job (default sensorlink.ProgressEvery; tests make it short).
	ProgressEvery time.Duration
}

// Worker runs jobs. Create it with New and call Run.
type Worker struct {
	link      Link
	runner    *exec.Runner
	nmapPath  string
	nucleiCfg nucleiConfig
	snmpDial  SNMPDialer
	snmpWait  time.Duration
	upnpNet   UPnPNet
	ippNet    UPnPNet
	version   string
	log       *slog.Logger
	now       func() time.Time
	sleep     func(ctx context.Context, d time.Duration) error
	wait      time.Duration
	heartbeat time.Duration
	tick      time.Duration

	progressEvery time.Duration

	mu     sync.Mutex
	lastOK time.Time // the latest successful poll
	// cur holds the jobs in hand of each kind, one per process slot of the kind, from the poll that delivered a job until its
	// result is posted or dropped.
	cur [numKinds][]*activeJob
	wg  sync.WaitGroup
}

// The kinds of job the worker runs.
const (
	kindNmap = iota
	kindNuclei
	kindSNMP
	kindUPnP
	kindIPP
	numKinds
)

// slotsOf is how many jobs of each kind run at once: what the heartbeat says (sensorlink.HeartbeatSlots). A job takes any free
// process slot of its kind; one that finds them all taken is refused as busy.
var slotsOf = [numKinds]int{kindNmap: sensorlink.MaxNmapJobs, kindNuclei: sensorlink.MaxNucleiJobs, kindSNMP: sensorlink.MaxSNMPJobs, kindUPnP: sensorlink.MaxUPnPJobs, kindIPP: sensorlink.MaxIPPJobs}

type activeJob struct {
	kind     int
	slot     int // the process slot of its kind: a nuclei job's HOME and allowlist entry
	job      sensorlink.Job
	instance string
	kill     context.CancelCauseFunc // ends the job's context with a cause; the context itself is passed around
	posting  atomic.Bool             // the result is being sent: the poll loop waits for it before it polls again
	postDone chan struct{}           // closed when the job is over and the worker is free
}

// New builds a Worker.
func New(c Config) (*Worker, error) {
	if c.Link == nil {
		return nil, errors.New("worker: a Link is required")
	}
	w := &Worker{link: c.Link, nmapPath: c.NmapPath, snmpDial: c.SNMPDial, snmpWait: cmp.Or(c.SNMPTimeout, SNMPTimeout), upnpNet: c.UPnPNet, ippNet: c.IPPNet, version: c.Version, log: c.Log, now: c.Now, sleep: c.Sleep, wait: c.Wait, heartbeat: c.Heartbeat, tick: c.Tick}
	for k, n := range slotsOf {
		w.cur[k] = make([]*activeJob, n)
	}
	if w.log == nil {
		w.log = slog.New(slog.DiscardHandler)
	}
	if w.now == nil {
		w.now = time.Now
	}
	if w.sleep == nil {
		w.sleep = sleepCtx
	}
	if w.wait <= 0 {
		w.wait = sensorlink.DefaultWait
	}
	w.wait = max(w.wait, time.Second) // the wire carries whole seconds: less would be wait=0, a poll that returns at once and loops
	if w.heartbeat <= 0 {
		w.heartbeat = HeartbeatEvery
	}
	if w.tick <= 0 {
		w.tick = time.Second
	}
	w.progressEvery = cmp.Or(max(c.ProgressEvery, 0), sensorlink.ProgressEvery)
	bins := []exec.Binary{
		// TTY (#830): nmap 7.95 prints its --stats-every progress only on a controlling terminal; core/exec gives it a new one
		{Name: "nmap", Path: c.NmapPath, Validate: nmapargv.Validate, MaxOutput: nmapargv.MaxOutput, TTY: true},
		{Name: versionBin, Path: c.NmapPath, Validate: validVersionArgs, MaxOutput: 64 << 10},
	}
	nb, nc, err := newNuclei(c)
	if err != nil {
		return nil, fmt.Errorf("worker: %w", err)
	}
	w.nucleiCfg = nc
	r, err := exec.NewRunner(w.log, append(bins, nb...)...)
	if err != nil {
		return nil, fmt.Errorf("worker: %w", err)
	}
	w.runner = r
	return w, nil
}

func validVersionArgs(args []string) error {
	if len(args) != 1 || args[0] != "--version" {
		return errors.New("only --version")
	}
	return nil
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// Run serves core until ctx ends. When it ends, a running nmap is killed and Run returns after it is gone.
func (w *Worker) Run(ctx context.Context) error {
	var hb sync.WaitGroup
	hb.Add(1)
	go func() { defer hb.Done(); w.heartbeats(ctx) }()
	defer func() {
		w.killCurrent(errShutdown)
		w.wg.Wait()
		hb.Wait()
	}()

	bo := sensorlink.NewBackoff(nil)
	for ctx.Err() == nil {
		w.waitPost(ctx)
		rep, err := w.link.Jobs(ctx, w.runningIDs(), w.wait)
		if err != nil {
			if ctx.Err() != nil {
				break
			}
			var e *sensorlink.Error
			if errors.As(err, &e) && e.Code == sensorlink.CodeModuleOff {
				// Stop at once, no last result, ask again later (SYS-5).
				w.killCurrent(errModuleOff)
				w.log.InfoContext(ctx, "sensor_active_module_off")
				_ = w.sleep(ctx, moduleOffEvery)
				continue
			}
			if errors.As(err, &e) && e.Code == sensorlink.CodeForbiddenRoute {
				w.log.ErrorContext(ctx, "sensor_active_forbidden_route") // a programming error, not worth retrying quickly
			} else {
				w.log.WarnContext(ctx, "sensor_active_poll_failed", "error", err)
			}
			_ = w.sleep(ctx, bo.Next())
			continue
		}
		bo.Reset()
		w.apply(ctx, rep)
	}
	return ctx.Err()
}

// waitPost holds the poll loop while the result of the job in hand is being sent: a poll that names a job whose result is on
// its way is a poll core may answer before the result is in (L1). The wait ends with the post, which is bounded by the lease.
func (w *Worker) waitPost(ctx context.Context) {
	for _, cur := range w.current() {
		if !cur.posting.Load() {
			continue
		}
		select {
		case <-cur.postDone:
		case <-ctx.Done():
			return
		}
	}
}

// current returns the jobs in hand.
func (w *Worker) current() []*activeJob {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []*activeJob
	for _, kind := range w.cur {
		for _, c := range kind {
			if c != nil {
				out = append(out, c)
			}
		}
	}
	return out
}

// runningIDs are the ids of the jobs in hand: what the next poll names.
func (w *Worker) runningIDs() []string {
	var ids []string
	for _, c := range w.current() {
		ids = append(ids, c.job.ID)
	}
	return ids
}

// killCurrent kills the programs of the jobs in hand, if any, for cause.
func (w *Worker) killCurrent(cause error) {
	for _, cur := range w.current() {
		cur.kill(cause)
	}
}

// noteInstance records the nonce of core. A change while a job is in hand means core restarted: whoever was waiting for the
// result is gone, so the program stops now and its result is dropped.
func (w *Worker) noteInstance(inst string) {
	for _, cur := range w.current() {
		if cur.instance != inst {
			cur.kill(errInstance)
		}
	}
}

// apply handles one successful poll reply: the lease, the instance, the cancels, then the job.
func (w *Worker) apply(ctx context.Context, rep sensorlink.JobsReply) {
	w.mu.Lock()
	w.lastOK = w.now()
	w.mu.Unlock()
	w.noteInstance(rep.Instance)

	cancelled := map[string]bool{}
	for _, id := range rep.Cancel {
		cancelled[id] = true
		for _, cur := range w.current() {
			if cur.job.ID == id {
				cur.kill(errCancelled)
			}
		}
	}
	for i, job := range rep.Jobs {
		if !jobIDRE.MatchString(job.ID) {
			// Nothing about it is used: not in a URL, not in a log, not in a result. Core's own ids are 32 hex digits.
			w.log.ErrorContext(ctx, "sensor_active_job_with_a_bad_id_ignored")
			continue
		}
		if i >= sensorlink.MaxRunning {
			w.log.ErrorContext(ctx, "sensor_active_extra_job_ignored", "id", job.ID) // the protocol carries at most the slots of every kind
			continue
		}
		kind, ok := kindOf(job.Kind)
		if !ok {
			w.log.ErrorContext(ctx, "sensor_active_job_refused", "id", job.ID, "error", "unknown kind") // a core newer than this worker, or not what it should be
			w.post(ctx, job.ID, &sensorlink.JobResult{Status: "refused", Reason: "invalid_job", ExitCode: -1})
			continue
		}
		w.mu.Lock()
		slot := slices.Index(w.cur[kind], nil)
		if slot < 0 {
			w.mu.Unlock()
			w.post(ctx, job.ID, &sensorlink.JobResult{Status: "refused", Reason: "busy", ExitCode: -1})
			continue
		}
		jctx, kill := context.WithCancelCause(ctx)
		cur := &activeJob{kind: kind, slot: slot, job: job, instance: rep.Instance, kill: kill, postDone: make(chan struct{})}
		w.cur[kind][slot] = cur
		w.mu.Unlock()
		if cancelled[job.ID] {
			kill(errCancelled) // cancel racing start: the cancel came in the same reply
		}
		w.wg.Add(2)
		go func() { defer w.wg.Done(); w.watchLease(jctx, cur) }()
		go func() { defer w.wg.Done(); w.run(ctx, jctx, cur) }()
	}
}

// watchLease kills the job when no poll has succeeded for the lease.
func (w *Worker) watchLease(jctx context.Context, cur *activeJob) {
	t := time.NewTicker(w.tick)
	defer t.Stop()
	for {
		select {
		case <-jctx.Done():
			return
		case <-t.C:
			w.mu.Lock()
			lost := w.now().Sub(w.lastOK) > Lease
			w.mu.Unlock()
			if lost {
				cur.kill(errLease)
				return
			}
		}
	}
}

// run is one job from the delivery to the result. A kill for the lease, a new core instance, the module being off or our own
// shutdown drops the result: nobody is listening for it.
func (w *Worker) run(ctx, jctx context.Context, cur *activeJob) {
	defer cur.kill(nil) // frees the watcher and the context
	defer close(cur.postDone)
	res := w.execute(ctx, jctx, cur)
	cur.posting.Store(true)
	if cause := context.Cause(jctx); errors.Is(cause, errLease) || errors.Is(cause, errInstance) || errors.Is(cause, errModuleOff) || errors.Is(cause, errShutdown) || errors.Is(cause, context.Canceled) {
		w.log.WarnContext(ctx, "sensor_active_job_dropped", "id", cur.job.ID, "cause", cause)
	} else {
		w.post(ctx, cur.job.ID, res)
	}
	w.mu.Lock()
	w.cur[cur.kind][cur.slot] = nil
	w.mu.Unlock()
}

// kindOf says which kind of job the wire's kind is: a job without a kind is nmap's (a core of protocol 1 sent none).
func kindOf(kind string) (int, bool) {
	switch kind {
	case "", sensorlink.KindNmap:
		return kindNmap, true
	case sensorlink.KindNuclei:
		return kindNuclei, true
	case sensorlink.KindSNMP:
		return kindSNMP, true
	case sensorlink.KindUPnP:
		return kindUPnP, true
	case sensorlink.KindIPP:
		return kindIPP, true
	}
	return 0, false
}

// execute re-checks the job and runs it and returns the result to post.
func (w *Worker) execute(ctx, jctx context.Context, cur *activeJob) *sensorlink.JobResult {
	switch cur.kind {
	case kindNuclei:
		return w.executeNuclei(ctx, jctx, cur)
	case kindSNMP:
		return w.executeSNMP(ctx, jctx, cur)
	case kindUPnP:
		return w.executeUPnP(ctx, jctx, cur)
	case kindIPP:
		return w.executeIPP(ctx, jctx, cur)
	}
	argv, err := argvOf(cur.job)
	if err != nil {
		w.log.ErrorContext(ctx, "sensor_active_job_refused", "id", cur.job.ID, "error", err) // core and worker disagree on the grammar
		return &sensorlink.JobResult{Status: "refused", Reason: "invalid_job", ExitCode: -1}
	}
	if context.Cause(jctx) != nil { // cancelled (or core gone) before nmap started
		return stopped()
	}
	rctx, cancel := context.WithTimeout(jctx, time.Duration(cur.job.TimeoutS)*time.Second)
	defer cancel()
	kind, _ := nmapargv.KindOf(cur.job.Shape)
	if kind.IsFull() { // review r2 LOW-3: the script lists were reviewed against one nmap version; another one runs no full job
		if _, ver := w.nmapVersion(rctx); ver != nmapargv.ReviewedNmapVersion {
			w.log.ErrorContext(ctx, "sensor_active_job_refused", "id", cur.job.ID, "error", "nmap "+ver+" is not the reviewed version "+nmapargv.ReviewedNmapVersion)
			return &sensorlink.JobResult{Status: "refused", Reason: "invalid_job", ExitCode: -1}
		}
	}
	out, err := w.runNmap(rctx, cur.job.ID, argv)
	return w.finish(ctx, jctx, rctx, cur, out, err, "nmap_missing", (*sensorlink.JobResult).SetXML)
}

// runNmap runs nmap with its progress reported (#830): the first phase of its command line as it starts, then what its XML says.
func (w *Worker) runNmap(ctx context.Context, id string, argv []string) (exec.Result, error) {
	rep := &reporter{}
	return w.runReporting(ctx, id, "nmap", argv, nmapWatch(argv, rep), rep)
}

// finish turns the end of a run into the result to post. setOut puts the program's stdout where the kind of job keeps it (xml_b64,
// jsonl_b64); missing is the reason when the binary is not there.
func (w *Worker) finish(ctx, jctx, rctx context.Context, cur *activeJob, out exec.Result, err error, missing string, setOut func(*sensorlink.JobResult, []byte)) *sensorlink.JobResult {
	cause := context.Cause(jctx)
	switch {
	case cause != nil:
		return stopped()
	case rctx.Err() != nil: // the job's own deadline
		return &sensorlink.JobResult{Status: "stopped", Reason: "deadline", ExitCode: -1}
	case err == nil:
		r := &sensorlink.JobResult{Status: "done", ExitCode: 0, Truncated: out.Truncated}
		setOut(r, out.Stdout)
		return r
	}
	var ee *exec.ExitError
	switch {
	case errors.As(err, &ee):
		return &sensorlink.JobResult{Status: "failed", ExitCode: min(ee.ExitCode, 255), Truncated: out.Truncated}
	case errors.Is(err, fs.ErrNotExist):
		return &sensorlink.JobResult{Status: "failed", Reason: missing, ExitCode: -1}
	}
	w.log.WarnContext(ctx, "sensor_active_exec_failed", "id", cur.job.ID, "error", err)
	return &sensorlink.JobResult{Status: "failed", Reason: "exec_failed", ExitCode: -1}
}

// stopped is the result of a job core cancelled. Every other kill (lease, new instance, module off, shutdown) posts nothing.
func stopped() *sensorlink.JobResult {
	return &sensorlink.JobResult{Status: "stopped", Reason: "cancelled", ExitCode: -1}
}

func parseTargets(ss []string) ([]netip.Addr, error) {
	out := make([]netip.Addr, 0, len(ss))
	for _, s := range ss {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return nil, fmt.Errorf("target %q: %w", s, err)
		}
		out = append(out, a)
	}
	return out, nil
}

// post sends a result. 429, 503 and a transport error are tried again after Retry-After or the backoff, for as long as the
// lease: past that core has long given the job up. Any other refusal (400, 404, 413, 403, 409) is final: the job is over and
// the server never wants the result twice (spec section 7).
func (w *Worker) post(ctx context.Context, id string, res *sensorlink.JobResult) {
	start, bo := w.now(), sensorlink.NewBackoff(nil)
	for {
		err := w.link.PostResult(ctx, id, res)
		if err == nil || ctx.Err() != nil {
			return
		}
		wait := bo.Next()
		var e *sensorlink.Error
		if errors.As(err, &e) {
			if e.Status != http.StatusTooManyRequests && e.Status != http.StatusServiceUnavailable {
				w.log.WarnContext(ctx, "sensor_active_result_not_accepted", "id", id, "status", res.Status, "error", err)
				return
			}
			wait = max(wait, e.RetryAfter)
		}
		if w.now().Sub(start)+wait > Lease {
			w.log.WarnContext(ctx, "sensor_active_result_given_up", "id", id, "status", res.Status, "error", err)
			return
		}
		if w.sleep(ctx, wait) != nil {
			return
		}
	}
}

// argvOf is the job grammar of the table in sensor-protocol.md 6.4, checked here again and not trusted from core: a known
// shape, a rate of 1..1000 (a gentle job carries 1, an external one nmapargv.ExternalRate, a full one nmapargv.FullRate or GentleRate), 1..64
// canonical unique private IPv4 targets (the three external shapes: exactly one public one; nmapargv.Build and Validate refuse
// anything else), a timeout of 1..7200
// seconds. The argv is built here from
// those fields; no argv comes over the wire.
func argvOf(j sensorlink.Job) ([]string, error) {
	kind, ok := nmapargv.KindOf(j.Shape)
	if !ok {
		return nil, fmt.Errorf("unknown shape %q", j.Shape)
	}
	if j.TimeoutS < 1 || j.TimeoutS > MaxTimeout {
		return nil, fmt.Errorf("timeout %d s is outside 1..%d", j.TimeoutS, MaxTimeout)
	}
	if kind.IsGentle() && j.Rate != 1 {
		return nil, fmt.Errorf("a gentle job carries rate 1, got %d", j.Rate)
	}
	if j.Scope != "" {
		return nil, fmt.Errorf("scope %.20q is not a scope of shape %s", j.Scope, kind.Name())
	}
	targets, err := parseTargets(j.Targets)
	if err != nil {
		return nil, err
	}
	if len(j.Ports) > 0 && kind != nmapargv.PortVersions && kind != nmapargv.External && kind != nmapargv.ExternalDisruptive && kind != nmapargv.ExternalFull {
		return nil, fmt.Errorf("a %s job carries no ports", j.Shape)
	}
	batch := kind == nmapargv.External && len(j.Ports) > 0 // an external -sV batch: its ports and its host timeout
	if j.HostTimeoutS != 0 && !batch {
		return nil, fmt.Errorf("a %s job carries no host timeout", j.Shape)
	}
	if batch && (j.HostTimeoutS < int(nmapargv.BatchMinTimeout/time.Second) || j.HostTimeoutS > int(nmapargv.BatchMaxTimeout/time.Second)) {
		return nil, fmt.Errorf("host timeout %d s is outside the batch range", j.HostTimeoutS) // checked before it becomes a duration
	}
	n := nmapargv.Wide()
	if j.Narrow != nil { // a target's deep-scan settings: the full shapes' groups, the ports skipped (the grammar checks both again)
		if !kind.IsExternal() || batch {
			return nil, fmt.Errorf("a %s job carries no deep-scan settings", j.Shape)
		}
		g, err := nmapargv.GroupsOf(j.Narrow.Groups)
		if err != nil {
			return nil, err
		}
		n = nmapargv.Narrow{Groups: g, SkipPorts: j.Narrow.SkipPorts}
	}
	var argv []string
	if batch {
		argv, err = nmapargv.BuildBatch(j.Rate, j.Ports, time.Duration(j.HostTimeoutS)*time.Second, targets)
	} else {
		argv, err = nmapargv.BuildNarrow(kind, j.Rate, j.Ports, n, targets) // port_versions: its 1..20 ports; external_disruptive and external_full on open ports: 1..40
	}
	if err != nil {
		return nil, err
	}
	if err := nmapargv.Validate(argv); err != nil {
		return nil, err
	}
	return argv, nil
}

// ---- heartbeat ----

func (w *Worker) heartbeats(ctx context.Context) {
	for {
		w.beat(ctx)
		if w.sleep(ctx, w.heartbeat) != nil {
			return
		}
	}
}

func (w *Worker) beat(ctx context.Context) {
	present, ver := w.nmapVersion(ctx)
	// SNMP is in this binary (gosnmp): a worker of protocol 5 always runs snmp jobs. So are the full nmap shapes: their grammar is
	// nmapargv's; they are advertised only with the nmap version their script lists were reviewed against (review r2 LOW-3). Which
	// public address may be scanned is core's decision, made once when the scan starts: the worker checks no ownership itself.
	full := present && ver == nmapargv.ReviewedNmapVersion
	hb := &sensorlink.ActiveHeartbeat{Version: w.version, Nmap: sensorlink.HeartbeatNmap{Present: present, Version: ver, Full: full, Ports: true, Narrow: full, FullPorts: full}, Nuclei: w.nucleiStatus(ctx), SNMP: true, SNMPVendor: true, UPnP: true, IPP: true,
		Slots: &sensorlink.HeartbeatSlots{Nmap: slotsOf[kindNmap], Nuclei: slotsOf[kindNuclei]}}
	inst, err := w.link.ActiveHeartbeat(ctx, hb)
	if err != nil {
		if ctx.Err() == nil {
			w.log.WarnContext(ctx, "sensor_active_heartbeat_failed", "error", err)
		}
		return
	}
	w.noteInstance(inst)
}

// nmapVersion runs `nmap --version` (a second allowlist entry that accepts exactly that argv) and reads the version from the
// first line, "Nmap version 7.94SVN ( https://nmap.org )". present is true when it ran; the version is "" when it cannot be read.
func (w *Worker) nmapVersion(ctx context.Context) (present bool, version string) {
	rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	res, err := w.runner.Run(rctx, versionBin, []string{"--version"}, nil)
	if err != nil {
		return false, ""
	}
	return true, versionOf(res.Stdout)
}

// versionOf reads the version from the first non-empty line of the output of `nmap --version`; "" when that line is not nmap's.
func versionOf(out []byte) string {
	line := ""
	for l := range strings.SplitSeq(string(out), "\n") {
		if strings.TrimSpace(l) != "" {
			line = l
			break
		}
	}
	if f := strings.Fields(line); len(f) >= 3 && f[0] == "Nmap" && f[1] == "version" && validVersion(f[2]) {
		return f[2]
	}
	return ""
}

func validVersion(s string) bool {
	if s == "" || len(s) > 32 {
		return false
	}
	for _, c := range []byte(s) {
		switch {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', strings.IndexByte("._+-", c) >= 0:
		default:
			return false
		}
	}
	return true
}
