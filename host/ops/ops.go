// Package ops implements the system commands of vedette-host (docs/specs/host-api.md section 6)
// that the host delivers: os.check, os.install, os.auto_security.set, os.reboot,
// os.reboot.cancel, backup.create, backup.restore and logs.export, plus the read-only state
// endpoints that belong to them, and (part 3) net.apply, net.confirm, net.revert and the NTP
// sources, (slice 3-5) decoy_ip.add and decoy_ip.remove with the honeypot namespace, and (slice 3-6)
// the Quadlet units with container.start (the current image) and container.stop, and (slice 3-7)
// container.pull, which verifies a signed release itself before it pulls an image by digest, and (slice
// 3-8a) container.start with a version, container.rollback and the retention of images, and (slice 3-8b)
// the bootstrap that writes the first units (Bootstrap, run by vedette-host -bootstrap, never from the
// socket) and the way out of core_data_unrecoverable through backup.restore.
//
// Every child process goes through one core/exec Runner: absolute binary paths, argv validated by a
// per-binary validator, PATH, LANG=C and DEBIAN_FRONTEND=noninteractive only, no shell. Nothing in
// a request names a binary, an argv or a path: files live under the state directory, in
// core's data directory (from host.conf) or at fixed system paths, and are chosen here.
//
// OS assumption: Debian or Ubuntu with apt, dpkg and systemd; it needs root for real. Everything
// that touches the system takes its root directory and binary paths from Deps so tests run on a
// temporary directory with fake binaries.
package ops

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	vexec "github.com/knt048/vedette/core/exec"
	"github.com/knt048/vedette/core/linkclass"
	"github.com/knt048/vedette/host/api"
	"github.com/knt048/vedette/host/server"
	"github.com/knt048/vedette/internal/release"
)

type logger = *slog.Logger

var newCommandRunner = server.NewCommandRunner

// Config is what the real host gives Ops: the state directory, core's data directory and unit
// (host.conf), and the uid that must own the state files (0 in production).
type Config struct {
	StateDir string
	CoreData string // "" when host.conf has no core_data: backups then refuse with db_unreadable
	CoreUnit string
	Version  string
	CoreUID  int // host.conf core_uid: the owner every file read from core's tree must have
	CoreGID  int // host.conf core_gid: the group restored files get (with core_uid, mode 0600)
	// SensorUID and SensorGID are host.conf's sensor_uid and sensor_gid: the user of the sensor and
	// scan units and the group core's unit adds. 0 means host.conf did not give them: the
	// container commands then refuse the units that need them (host_conf_incomplete).
	SensorUID int
	SensorGID int
	OwnerUID  int
	// AuditDir is the directory of the audit log ("" in tests): core_data must not be, hold or sit under it.
	AuditDir string
	Logger   *slog.Logger
}

// Deps are the seams of tests. The binary calls New, which fills the production values; a request
// can never reach any of this.
type Deps struct {
	Root       string            // prefix of every fixed system path ("/" in production)
	BinPaths   map[string]string // replaces the constant path of a binary by name; the validators stay
	Now        func() time.Time
	LockHeld   func(path string) (bool, error)                    // is a dpkg/apt lock file held by another process
	NetPending func() bool                                        // a network change waits for confirmation (default: the server has a run in awaiting_confirm)
	AfterFunc  func(d time.Duration, f func()) (stop func() bool) // arms the scheduled-reboot and export-sweep timers
	// FwdAfter arms the look at the Docker forward rules; its own seam so that the tests that count
	// the timers of AfterFunc do not see it. Default: a real timer.
	FwdAfter     func(d time.Duration, f func()) (stop func() bool)
	Installing   *atomic.Bool                      // set while os.install runs; a test may pass its own to raise it
	FreeBytes    func(path string) (uint64, error) // free space of the filesystem holding path
	ExportLimit  int64                             // bytes of journal text one export may hold (default 256 MiB)
	CoreWait     time.Duration                     // how long core may take to stop or start (default 2 min)
	CorePoll     time.Duration                     // how often to look (default 1 s)
	HealthSettle time.Duration                     // core must stay active this long after a start (default 5 s)
	// ChainTop ends the walk over the parents of core_data after this directory (tests: the test's temp dir,
	// whose own parent may be a sticky, world-writable /tmp on Linux). Unset in production: the walk goes up
	// to "/" and every parent must be root-owned and closed to group and others.
	ChainTop string
	// Interfaces lists the network interfaces and their addresses (default: the net package). Probe is
	// the ARP side of the network commands (default: the real packet socket, Linux only).
	Interfaces func() ([]HostIface, error)
	// Hostname and LookupHost name this machine for box_agent.check (default: os.Hostname and the system resolver's IPv4 answer).
	Hostname   func() (string, error)
	LookupHost func(ctx context.Context, name string) ([]netip.Addr, error)
	// LinkKinds is the kernel's link list (core/linkclass.SystemNetlink: netlink kinds and masters); the default on a real root, none
	// under a test root. Without it Open vSwitch and team links and container ends are not recognised as cards.
	LinkKinds func() ([]linkclass.NetlinkLink, error)
	// NeighDump is the kernel's neighbour table as the reply of a netlink RTM_GETNEIGH dump (default: syscall.NetlinkRIB on Linux, an
	// error elsewhere); state/net reads the default gateways' MACs from it.
	NeighDump func() ([]byte, error)
	Probe     Prober
	// NetPoll and NetWait are how often and how long the effect checks of the network commands look
	// (address on the card, chrony sources): default 1 s and 15 s.
	NetPoll time.Duration
	NetWait time.Duration
	// NetRetryGap is the pause between the three tries of a revert's netplan apply (default 30 s, so
	// about 60 s in all).
	NetRetryGap time.Duration
	// IsNetNS says whether an open file is a bind-mounted network namespace other than the host's own
	// (default: nsfs, NS_GET_NSTYPE and the identity of /proc/self/ns/net; Linux only). Tests, which
	// have no namespaces, answer for it.
	IsNetNS func(*os.File) (bool, error)
	// HealthWait and HealthPoll are how long and how often the container commands look for a healthy
	// container after a restart: 120 s and 2 s (spec 6.8). Sleep waits between two looks
	// and reports whether it did (default: a timer that the context cuts short); tests give a Sleep that
	// does not wait, so the 120 s run in no time. The wait counts the sleeps, not the clock.
	HealthWait time.Duration
	HealthPoll time.Duration
	// CoreWatch is how often the host looks at core's container for a new run, to clear the stale syslog UDP flows (default 30 s).
	CoreWatch time.Duration
	Sleep     func(ctx context.Context, d time.Duration) bool
	// SpanWait is the wait between two looks of the SPAN upkeep (default 30 s); it is called after every look, so a test counts
	// the looks by it and releases the next. It returns false when ctx ended.
	SpanWait func(ctx context.Context) bool
	// Keys is the root of trust of container.pull: default release.Embedded, the keys
	// compiled into the binary. A build without real keys refuses every pull. Only tests replace it.
	Keys func() (release.Trust, error)
	// JournalFault, when set, is asked before every write of a transition journal with the service and the
	// phase about to be written, and a non-nil answer makes that write fail (a test seam for the durability of
	// the verified phase). Nil in production.
	JournalFault func(service, phase string) error
	// Step, when set, is called at every step boundary of backup.restore and of a core switch that copies core's
	// database, with the name of the step just done (a test seam: a crash test stops the host there). Nil in production.
	Step func(name string)
	// Arch is the architecture container.pull asks the manifest for, as in "linux/<Arch>" (default
	// runtime.GOARCH).
	Arch string
	// SelfExe is the running binary host.self_update copies for its applier (default /proc/self/exe).
	SelfExe string
	// StartUnit, when set (tests only), is called instead of running systemd-run, after the same argv validator:
	// the fake world starts the applier in a goroutine. PID is this process's pid for started.json (default os.Getpid).
	StartUnit func(argv []string) error
	PID       func() int
	// ZapUID is the owner of the scan's work directory (default 1000, the image's zap user). Tests give their own.
	ZapUID int
	// GreenboneUID owns gvmd's socket directory (default 1001, the user gvmd of Greenbone's image); tests give their own uid.
	GreenboneUID int
}

// Ops holds the state of the system commands.
type Ops struct {
	cfg    Config
	d      Deps
	log    *slog.Logger
	runner *vexec.Runner

	// bigCore: this host has the RAM for core's larger memory cap (coreMemory.go), read once at start.
	bigCore bool

	links      *linkclass.Classifier // which links are cards (netstate.go), by the kernel's facts
	installing *atomic.Bool          // true while os.install runs (shared with Deps.Installing so a test can raise it)
	proxyMu    sync.Mutex            // one proxy.set at a time (it takes no shared write lock)
	tzMu       sync.Mutex            // one os.timezone.set at a time (it takes no shared write lock)
	boxAgentMu sync.Mutex            // one box_agent.check at a time (it takes no shared write lock)

	mu       sync.Mutex // guards the notifier and the export sweep timer
	notifier Notifier
	noteOnly interface { // the audit file of the bootstrap, which runs no server (AuditTo)
		Note(command, code string, detail map[string]any) error
	}
	sweepOff func() bool

	// ctMu guards the run of core's container last seen and the one-time "conntrack is missing" line (conntrack.go);
	// watchOff ends the look-at-core loop (guarded by mu).
	ctMu            sync.Mutex
	ctSeen          string
	ctMissingLogged bool
	watchOff        context.CancelFunc

	rbMu     sync.Mutex // guards reboot.json and the scheduled-reboot timer
	stopTick func() bool
	gate     atomic.Pointer[rebootGate] // set while a reboot the host started has not completed (WriteGate); never taken under rbMu

	// stopRetry stops the next try of a started reboot that a shutdown lock refused; rbWaitNoted says
	// the scheduled reboot's wait for a shutdown lock is already audited. Both guarded by rbMu.
	stopRetry   func() bool
	rbWaitNoted bool
	inhUnknown  atomic.Bool // the last read of logind's locks was unknown and that is logged (logged once per run of unknowns)

	netMu   sync.Mutex // guards the confirm-window timer and the run Resume kept
	netStop func() bool
	resumed string // the net.apply run Resume kept; Start reads and clears it

	hpMu         sync.Mutex  // guards hp/decoys.json and the contents of the honeypot namespace
	hpConfigured atomic.Bool // the sysctls, lo and ruleset were set and read back since this host started
	hpOK         atomic.Bool // the last ensureHP proved the namespace (state/net lists decoys only then)
	touchOff     atomic.Bool // the ruleset is loaded without the set touched: nft printed it in a form the check does not know (loadProven)
	hpDirErr     error       // hp/ is not a usable directory: decoys are off

	// restorePending lists the services whose unit bytes Start put back and whose state AfterReady still
	// restores; Start sets it before the server listens, AfterReady reads it afterwards.
	restorePending []string

	// restorePack and restoreStart are what recoverRestore (at Start) leaves to AfterReady for a restore the host
	// died in (guarded by mu): the pre_restore backup to pack, core to start.
	restorePack  *restoreMarker
	restoreStart bool
	// restoreRunning is true while backup.restore runs (it holds the write lock; the gate then leaves busy to the server).
	restoreRunning atomic.Bool

	// afterCtx and afterL are what AfterReady was given (guarded by mu): a run that fails to put core's data
	// back restarts the retry loop with them once it has released the write lock. kicking keeps it
	// to one loop; recNote is when each service last audited a recovery failure (guarded by mu), so a loop
	// that fails again and again writes one line, then at most one an hour (N5).
	afterCtx context.Context //nolint:containedctx // the process's own context, kept to restart a retry loop
	afterL   Locker
	kicking  atomic.Bool
	recNote  map[string]time.Time

	// Container commands run one at a time under the server's write lock; Start runs before the
	// server listens. Nothing else touches containers/ (no mutex of its own).

	// The Docker forward rules (dockerfwd.go); all three are guarded by mu.
	fwdLast string      // the state of the last look: a log line is written only when it changes
	fwdOff  func() bool // stops the timer of the next look
	closed  bool        // Close ran: no more looks are armed

	// host.self_update (selfupdatesettle.go): suResumed is the run Resume kept (guarded by suMu), suFollow what
	// Start decided AfterReady follows (Start and AfterReady run one after the other), suGate the write gate of a
	// self-update that did not end cleanly, loopCtx the process's context the settle loop runs on (guarded by mu).
	suMu      sync.Mutex
	suResumed string
	suFollow  *suFollow
	suGate    atomic.Bool
	loopCtx   context.Context //nolint:containedctx // the process's own context, for the settle loop
	loopStop  context.CancelFunc

	// The SPAN file (netspan.go, netspanheal.go): spanMu serialises every writer of it (net.span, net.apply's removal, the
	// reconcile); spanHealing is set while the reconcile writes, and WriteGate refuses write commands then; spanOS is the
	// last state it reported; spanBadLogged keeps the "intent file not usable" line to one.
	spanMu        sync.Mutex
	spanHealing   atomic.Bool
	spanOS        atomic.Pointer[api.NetSpanOS]
	netDirty      atomic.Bool // what GET net serves from nmcli must be read again
	spanBadLogged atomic.Bool
	networkKept   atomic.Bool // ReleaseNetwork found the keep-network marker and kept the host's own files
	spanContested atomic.Bool // the flap guard stopped the upkeep in this process (the intent file could not keep it)
	// The owners of the SPAN card (netown.go, netowner.go, netroles.go): spanOwner is the tool the last look named; mgmtSeeded (under
	// spanMu) says the list of management cards was refreshed once in this process; startedAt is when Start ran; nmMemo and
	// roleMemo are the short memories of the state reader; netOwnBad keeps the "net-own.json not usable" line to one.
	spanOwner  atomic.Value // string
	mgmtSeeded bool
	startedAt  time.Time
	nmMemo     nmCache
	roleMemo   roleCache
	netOwnBad  atomic.Bool
	// recMu guards net/baseline.json and its copies (the record of the box's network files); hashes is the reader's memory of the
	// files' hashes.
	recMu  sync.Mutex
	hashes hashMemo
	// ifupFault is a test hook: it fails the named step of an ifupdown take-over (netifupdown.go). Production leaves it nil.
	ifupFault func(step string) error

	bkMu sync.Mutex // guards backups/index.json
	exMu sync.Mutex // guards exports/index.json

	// zap.baseline and zap.active (zap.go): zapMu guards one run at a time (zapBusy), the stop of the run that runs (zapStop ends
	// it, zapDone is closed once its cleanup is over, zapReq names it), the stops of runs not started yet and the background pull of the image (zapPulling, and the reason the last pull
	// failed). zapExec replaces the runner in internal tests.
	zapMu      sync.Mutex
	zapBusy    bool
	zapStop    context.CancelFunc
	zapDone    chan struct{}
	zapReq     string               // the request id of the run that runs now
	zapStopped map[string]time.Time // zap.stop of a run that had not started: its request id, until when it is kept
	zapPulling bool
	zapPullErr string
	zapExec    zapExecFn

	// The OpenVAS commands (greenbone.go): gbSem holds the one operation that runs, gbCancel (guarded by gbMu) ends it for
	// greenbone.down. gbExec replaces the runner in internal tests.
	gbSem    chan struct{}
	gbMu     sync.Mutex
	gbCancel func()
	gbGen    uint64 // bumped by every greenbone.down: an up or feed update that waited from before it gives up (guarded by gbMu)
	// gbResyncStop ends the background re-sync of the GMP login an up started (gbResync; guarded by gbMu): greenbone.down and the next
	// up call it.
	gbResyncStop context.CancelFunc
	// gbLogStop ends the looks at the scanner's log (gbLogLoop; guarded by gbMu): greenbone.down, the next up and Close call it.
	gbLogStop context.CancelFunc
	gbExec    zapExecFn
	// orphanUnmount replaces the unmount of an orphaned container's mounts in internal tests (orphans.go).
	orphanUnmount func(string) error
	// gbOnQueue, internal tests only, is called by an up or feed update once it has its generation, before it waits for the slot.
	gbOnQueue func()
}

// Notifier is what Ops needs from the server once it runs: an audit line for things the host does
// on its own, whether some write command is running, and whether a run waits for confirmation.
type Notifier interface {
	Note(command, code string, detail map[string]any) error
	WriteActive() bool
	AwaitingConfirm() bool
	// Claim takes the right to end the awaiting run (server.Claim): confirm, revert and the timer
	// race through it before any effect.
	Claim(runID string) (*server.Claimed, error)
}

// New builds Ops for the real system.
func New(cfg Config) (*Ops, error) {
	return NewWithDeps(cfg, Deps{})
}

// NewWithDeps is New with test seams. Production code must call New: a contract test checks that
// cmd/vedette-host and the server never reference NewWithDeps.
func NewWithDeps(cfg Config, d Deps) (*Ops, error) {
	if cfg.StateDir == "" || !filepath.IsAbs(cfg.StateDir) {
		return nil, errors.New("ops: StateDir must be an absolute path")
	}
	if cfg.CoreData != "" && !filepath.IsAbs(cfg.CoreData) {
		return nil, errors.New("ops: CoreData must be an absolute path")
	}
	if cfg.CoreData != "" && cfg.CoreUID <= 0 {
		return nil, errors.New("ops: CoreUID (core_uid) must be set when CoreData is")
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	if d.Root == "" {
		d.Root = "/"
	}
	if d.Now == nil {
		d.Now = time.Now
	}
	if d.LockHeld == nil {
		d.LockHeld = fcntlLockHeld
	}
	if d.AfterFunc == nil {
		d.AfterFunc = func(dur time.Duration, f func()) func() bool { return time.AfterFunc(dur, f).Stop }
	}
	if d.FwdAfter == nil {
		d.FwdAfter = func(dur time.Duration, f func()) func() bool { return time.AfterFunc(dur, f).Stop }
	}
	if d.Installing == nil {
		d.Installing = new(atomic.Bool)
	}
	if d.FreeBytes == nil {
		d.FreeBytes = freeBytes
	}
	if d.ExportLimit <= 0 {
		d.ExportLimit = maxExportBytes
	}
	if d.CoreWait <= 0 {
		d.CoreWait = 2 * time.Minute
	}
	if d.CorePoll <= 0 {
		d.CorePoll = time.Second
	}
	if d.HealthSettle <= 0 {
		d.HealthSettle = 5 * time.Second
	}
	if d.Interfaces == nil {
		d.Interfaces = systemInterfaces
	}
	if d.Hostname == nil {
		d.Hostname = os.Hostname
	}
	if d.LookupHost == nil {
		d.LookupHost = lookupIPv4
	}
	if d.NeighDump == nil {
		d.NeighDump = systemNeighDump
	}
	if d.LinkKinds == nil && d.Root == "/" {
		d.LinkKinds = linkclass.SystemNetlink
	}
	if d.Probe == nil {
		d.Probe = newARPProber()
	}
	if d.NetPoll <= 0 {
		d.NetPoll = time.Second
	}
	if d.NetWait <= 0 {
		d.NetWait = 15 * time.Second
	}
	if d.NetRetryGap <= 0 {
		d.NetRetryGap = 30 * time.Second
	}
	if d.IsNetNS == nil {
		d.IsNetNS = isNetNS
	}
	if d.HealthWait <= 0 {
		d.HealthWait = 2 * time.Minute
	}
	if d.HealthPoll <= 0 {
		d.HealthPoll = 2 * time.Second
	}
	if d.CoreWatch <= 0 {
		d.CoreWatch = coreWatchEvery
	}
	if d.Sleep == nil {
		d.Sleep = sleepCtx
	}
	if d.SelfExe == "" {
		d.SelfExe = "/proc/self/exe"
	}
	if d.PID == nil {
		d.PID = os.Getpid
	}
	runner, err := newRunner(cfg.Logger, cfg.StateDir, cfg.CoreUnit, d.BinPaths, min(d.ExportLimit, maxJournalStream))
	if err != nil {
		return nil, fmt.Errorf("ops: %w", err)
	}
	o := &Ops{cfg: cfg, d: d, log: cfg.Logger, runner: runner, installing: d.Installing, gbSem: make(chan struct{}, 1)}
	o.links = linkclass.New(linkclass.Config{Root: d.Root, Netlink: func() ([]linkclass.NetlinkLink, error) {
		if o.d.LinkKinds == nil {
			return nil, errors.New("no link list")
		}
		return o.d.LinkKinds()
	}})
	o.bigCore = bigCoreHost(filepath.Join(d.Root, "proc/meminfo"))
	for _, dir := range []string{"os", "backups", "exports", "tmp", "net", "containers", "containers/units", "releases",
		suDirName, filepath.Join(suDirName, suStagedName), filepath.Join(suDirName, suPackagesName)} {
		if err := privDir(filepath.Join(cfg.StateDir, dir), cfg.OwnerUID); err != nil {
			return nil, err
		}
	}
	// A bad hp directory (a link, another owner, open to others) turns the decoys off and nothing else:
	// the host must still serve the network commands.
	if err := privDir(filepath.Join(cfg.StateDir, "hp"), cfg.OwnerUID); err != nil {
		o.hpDirErr = err
		cfg.Logger.Error("the hp state directory is not usable; decoys are off", "error", err.Error())
	}
	return o, nil
}

// Commands are the registry entries of this part, for server.NewRegistry.
func (o *Ops) Commands() []server.Command {
	return []server.Command{
		o.cmdOSCheck(), o.cmdOSInstall(), o.cmdAutoSecurity(), o.cmdTimezoneSet(), o.cmdReboot(), o.cmdRebootCancel(),
		o.cmdBackupCreate(), o.cmdBackupRestore(), o.cmdBackupPurge(), o.cmdLogsExport(),
		o.cmdNetApply(), o.cmdNetConfirm(), o.cmdNetRevert(), o.cmdNetNTP(), o.cmdNetSpan(), o.cmdNetRelease(), o.cmdNetRestore(),
		o.cmdNetRecordedRestore(), o.cmdNetRecordedKeep(),
		o.cmdDecoyAdd(), o.cmdDecoyRemove(), o.cmdDecoySetPorts(),
		o.cmdContainerStart(), o.cmdContainerStop(), o.cmdContainerPull(), o.cmdContainerRollback(),
		o.cmdHostSelfUpdate(), o.cmdZapBaseline(), o.cmdZapActive(), o.cmdZapStop(), o.cmdZapPrepare(),
		o.cmdBoxAgentCheck(), o.cmdProxySet(),
		o.cmdGreenboneUp(), o.cmdGreenboneDown(), o.cmdGreenboneSyncFeed(),
	}
}

// Readers are the state endpoints of this part, for server.Options.Readers.
func (o *Ops) Readers() server.Readers {
	return server.Readers{
		OS: o.readOS, Time: o.readTime, Proxy: o.readProxy, Backups: o.readBackups, Net: o.readNet, Containers: o.readContainers, Host: o.readHost, Packages: o.readPackages, Ports: o.readPorts, HPTouches: o.readHPTouches,
		BackupContent: o.backupContent, ExportContent: o.exportContent, ZapReport: o.zapReport,
	}
}

func (o *Ops) path(rel string) string { return filepath.Join(o.d.Root, rel) }

func (o *Ops) stateFile(rel ...string) string {
	return filepath.Join(append([]string{o.cfg.StateDir}, rel...)...)
}

// exec runs one allowlisted binary and reports a non-zero exit as its code (>= 0) with a nil error;
// anything else that went wrong is an error.
func (o *Ops) exec(ctx context.Context, name string, args ...string) (vexec.Result, int, error) {
	res, err := o.runner.Run(ctx, name, args, nil)
	var ee *vexec.ExitError
	if errors.As(err, &ee) {
		return res, ee.ExitCode, nil
	}
	return res, res.ExitCode, err
}

// execIn is exec with a standard input (the nft ruleset).
func (o *Ops) execIn(ctx context.Context, name string, stdin io.Reader, args ...string) (vexec.Result, int, error) {
	res, err := o.runner.Run(ctx, name, args, stdin)
	var ee *vexec.ExitError
	if errors.As(err, &ee) {
		return res, ee.ExitCode, nil
	}
	return res, res.ExitCode, err
}

// logOutput sends the head and tail of a program's output to the run's event stream.
func logOutput(rc *server.RunContext, out []byte) {
	const head, tail = 150, 50
	lines := strings.Split(strings.TrimRight(string(out), "\n"), "\n")
	if len(lines) <= head+tail {
		for _, l := range lines {
			if l != "" {
				rc.Log(l)
			}
		}
		return
	}
	for _, l := range lines[:head] {
		rc.Log(l)
	}
	rc.Log(fmt.Sprintf("... %d lines omitted ...", len(lines)-head-tail))
	for _, l := range lines[len(lines)-tail:] {
		rc.Log(l)
	}
}

// sleepCtx waits for d or the context, whichever comes first, and reports whether d elapsed.
func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}

// lookupIPv4 asks the system resolver for the IPv4 addresses of name .
func lookupIPv4(ctx context.Context, name string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip4", name)
}

func fail(code, msg string) *server.Failure { return &server.Failure{Code: code, Message: msg} }

func refuse412(code, msg string) *server.Refusal {
	return server.Refuse(412, code, msg)
}

func refuse409(code, msg string) *server.Refusal {
	return server.Refuse(409, code, msg)
}

// Start arms what must survive a host restart: it notices a reboot the host started, re-arms the
// scheduled reboot, recovers a restore that was cut short, and sweeps expired exports. It runs once,
// before the server listens. n receives the audit lines of things the host does on its own.
func (o *Ops) Start(ctx context.Context, n Notifier) {
	lctx, stop := context.WithCancel(ctx)
	o.mu.Lock()
	o.notifier = n
	o.loopCtx, o.loopStop = lctx, stop
	o.mu.Unlock()
	o.sweepTmp("releases", "containers")        // temp files of a write cut short (container.pull state)
	o.zapAtStart(ctx)                           // a passive web scan this process's predecessor did not finish: container, rule, files
	o.gbAtStart()                               // /run/vedette-greenbone, which core's unit mounts for OpenVAS's socket
	go o.gbResume(lctx)                         // the re-sync of OpenVAS's login a restart cut short; never blocks the start
	go o.orphansAtStart(lctx)                   // containers that run but podman lost: every install, upgrade and reboot starts the host
	_ = os.RemoveAll(o.stateFile(layoutParent)) // a bundle image staged by a pull that was cut short: GiBs
	// the containers' AppArmor profile, loaded when the kernel lacks it: beside startHP, joined before READY, never blocks
	aaDone := make(chan struct{})
	go func() { defer close(aaDone); o.ensureAppArmor(ctx) }()
	o.proxyAtStart(ctx)
	hpReady := o.startHP(ctx) // before recoverNet: a revert at start re-applies the decoys into it
	<-aaDone                  // within startHP's share of the start budget: 20 s < 120 s (vedette-host.service)
	o.recoverNet(ctx)
	o.recordAtStart(ctx) // the record of the confirmed network file: adopted, dropped or reported; never while a change waits
	o.startedAt = o.d.Now()
	o.decideNetOwn(ctx)          // the consent step: before the SPAN upkeep and before adoptHostPackage writes versions.json
	o.recordBaselineAtStart(ctx) // the record of the box's network files, once the box agreed: reads only, never delays READY
	o.recoverTaken(ctx)          // a take-over of an ifupdown stanza the last run died in the middle of: put back before any look
	go o.spanLoop(lctx)          // keeps the SPAN file in step with the chosen card; never delays READY
	o.reconcileAtStart(ctx, hpReady)
	o.sweepBackups()
	o.checkCoreAtStart()
	o.recoverRestore(ctx)
	o.recoverTransitions(ctx, true) // unit changes the host died in the middle of: bytes only, the state after READY; units of an earlier release
	o.adoptHostPackage(ctx)         // the .deb install.sh kept for the running version becomes current
	o.startSelfUpdate()             // a self-update under way: follow it after READY, or clean or gate an orphan journal
	o.startReboot()
	o.sweepExports()
	o.armSweep()
	o.armDockerFwd(ctx)
	wctx, cancel := context.WithCancel(ctx)
	o.mu.Lock()
	o.watchOff = cancel
	o.mu.Unlock()
	go o.watchCore(wctx) // the first look is one CoreWatch from now: a host start runs no program of its own for this
}

// step reports a step boundary to Deps.Step (tests only).
func (o *Ops) step(name string) {
	if o.d.Step != nil {
		o.d.Step(name)
	}
}

// Close stops the timers (the host is shutting down).
func (o *Ops) Close() {
	o.stopNetTimer() // an awaiting run stays awaiting on disk; the next start asks Resume
	o.gbMu.Lock()
	o.gbLogStopLocked() // the looks at OpenVAS's scanner log
	o.gbMu.Unlock()
	o.rbMu.Lock()
	if o.stopTick != nil {
		o.stopTick()
		o.stopTick = nil
	}
	if o.stopRetry != nil {
		o.stopRetry()
		o.stopRetry = nil
	}
	o.rbMu.Unlock()
	o.mu.Lock()
	defer o.mu.Unlock()
	o.closed = true
	if o.fwdOff != nil {
		o.fwdOff()
		o.fwdOff = nil
	}
	if o.watchOff != nil {
		o.watchOff()
		o.watchOff = nil
	}
	if o.loopStop != nil {
		o.loopStop() // the settle loop stops; a parked run stays parked on disk for the next host
		o.loopStop = nil
	}
	if o.sweepOff != nil {
		o.sweepOff()
		o.sweepOff = nil
	}
}

func (o *Ops) note(command, code string, detail map[string]any) {
	o.mu.Lock()
	n := o.notifier
	nw := o.noteOnly
	o.mu.Unlock()
	var err error
	switch {
	case n != nil:
		err = n.Note(command, code, detail)
	case nw != nil:
		err = nw.Note(command, code, detail)
	default:
		return
	}
	if err != nil {
		o.log.Error("could not write an audit note", "command", command, "code", code)
	}
}

// noteDownload audits one download of a backup or export. It fails closed: a download the audit
// chain cannot record is not served. Before Start there is no notifier and nothing is recorded.
func (o *Ops) noteDownload(command, code string, detail map[string]any) error {
	o.mu.Lock()
	n := o.notifier
	o.mu.Unlock()
	if n == nil {
		return nil
	}
	if err := n.Note(command, code, detail); err != nil {
		o.log.Error("could not write an audit note; the download is refused", "command", command, "code", code)
		return errors.New("ops: the audit log is unavailable")
	}
	return nil
}

// netPending reports whether a network change waits for confirmation (os.reboot refuses then,
// spec 16). Deps.NetPending replaces the server's answer in tests; before Start there is none.
func (o *Ops) netPending() bool {
	if o.d.NetPending != nil {
		return o.d.NetPending()
	}
	o.mu.Lock()
	n := o.notifier
	o.mu.Unlock()
	return n != nil && n.AwaitingConfirm()
}

func (o *Ops) writeActive() bool {
	o.mu.Lock()
	n := o.notifier
	o.mu.Unlock()
	return n != nil && n.WriteActive()
}

// unitName strips the .service suffix for display ("vedette-core").
func unitName(u string) string { return strings.TrimSuffix(u, ".service") }

func refuseRetry(status int, code, msg string, retry int) *server.Refusal {
	return server.RefuseRetry(status, code, msg, retry)
}
