package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"net/netip"
	"time"

	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/auth"
	"github.com/knt048/vedette/core/conn"
	"github.com/knt048/vedette/core/conn/read"
	"github.com/knt048/vedette/core/events"
	"github.com/knt048/vedette/core/jobs"
	"github.com/knt048/vedette/core/lifecycle"
	"github.com/knt048/vedette/core/logexport"
	"github.com/knt048/vedette/core/modreg"
	"github.com/knt048/vedette/core/outproxy"
	"github.com/knt048/vedette/core/pki"
	corerun "github.com/knt048/vedette/core/run"
	"github.com/knt048/vedette/core/schedule"
	"github.com/knt048/vedette/core/secrets"
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/internal/release"
	agentintake "github.com/knt048/vedette/modules/agent-intake"
	"github.com/knt048/vedette/modules/ai"
	"github.com/knt048/vedette/modules/ai/provider"
	authoidc "github.com/knt048/vedette/modules/auth-oidc"
	"github.com/knt048/vedette/modules/core"
	"github.com/knt048/vedette/modules/exposure"
	"github.com/knt048/vedette/modules/feeds"
	"github.com/knt048/vedette/modules/findings"
	"github.com/knt048/vedette/modules/honeypot"
	idsmodule "github.com/knt048/vedette/modules/ids"
	"github.com/knt048/vedette/modules/inventory"
	"github.com/knt048/vedette/modules/logs"
	mcpserver "github.com/knt048/vedette/modules/mcp-server"
	"github.com/knt048/vedette/modules/mitigation"
	"github.com/knt048/vedette/modules/notify"
	"github.com/knt048/vedette/modules/reports"
	"github.com/knt048/vedette/modules/response"
	"github.com/knt048/vedette/modules/scan"
	sensoractive "github.com/knt048/vedette/modules/sensor-active"
	sensorpassive "github.com/knt048/vedette/modules/sensor-passive"
)

// deps is what module constructors may take. serve builds one value and hands it to every module's
// handler constructor and Jobs func, so a module asks for what it needs without editing main.go.
type deps struct {
	Log     *slog.Logger
	DB      *store.DB
	LogsDB  *store.DB // logs.db: the received lines and their counters, a database of its own (modules/logs)
	Reg     *modreg.Registry
	Proxy   *outproxy.Router // the box's own way to the Internet when the network has only a proxy (core/outproxy); nil in tests: direct
	Secrets *secrets.Store
	Audit   *audit.Log
	Clock   func() time.Time
	Bus     *events.Bus       // in-process event bus (core/events); modules publish after commit and subscribe here
	Auth    *auth.Service     // sessions, sign-in and two-step (core/auth)
	OIDC    *authoidc.Service // SSO sign-in (auth-oidc); its accounts and sessions are core/auth's
	// Argon2 is the password hashing of core/auth (auth.Config.Argon2): zero, the production parameters, in serve. The wiring tests set
	// authtest.Cheap, a real argon2id that is fast: at 64 MiB and three passes under -race, the build of each stack alone hashed for a while.
	Argon2 auth.Params
	// AIModel, when set, answers for every AI profile in place of its provider: the tests and the replay of recorded lines put a model
	// of their own there. nil in serve.
	AIModel func(ai.Profile) (provider.Provider, error)
	// Lifecycle are the modules' parts of a device merge or delete, run inside the inventory's write (core/lifecycle). newInventory
	// creates it when nil; registerLifecycle and sensorActiveService add the participants.
	Lifecycle *lifecycle.Hooks
	// BaseURL is the address people open Vedette at, https://<Box address>[:port] (links in notify messages, the block list URL,
	// URL honey tokens, the agent install commands), read at every use so a save in Settings → Box network applies at once; it answers ""
	// on loopback and while the box knows no address (see baseURL). nil: no address (tests). BoxAddr is what it reads; nil in tests.
	BaseURL func() string
	BoxAddr *boxAddr
	// SelfSigned: the box serves its own certificate (no -tls-cert), so it adds the Box address itself; the Box network page says so.
	SelfSigned bool
	Conn       *conn.Service // connections to devices (core/conn): core's handlers, response and the Privacy page share it
	// ConnReader lists and calls the read tools of the connections (core/conn/read). The ai module is given this and nothing
	// else of core/conn: not the *conn.Service and not the writer, which only response gets. nil when there is no Conn.
	ConnReader *read.Reader
	Logs       *logexport.Registry    // the sources of /core/logs/export (INV-13): core adds "audit", registerLogSources the rest
	Core       *core.APIHandlers      // core's own operations (sign-in, account, users, setup, audit, general settings)
	Runs       *corerun.Manager       // every engine's runs (core/run): the queue per lane, restart recovery, the Runs tab
	Schedules  *schedule.Service      // every schedule a person can set (core/schedule): owners register on it, its ticker starts what comes due
	OS         *core.OSHandlers       // operating system updates and the backup download, on top of vedette-host
	Internet   *core.InternetHandlers // Settings > Internet access: the box's proxy, kept by vedette-host
	Network    *core.NetworkHandlers  // Box network (S-CORE-8, routes of the host module) on top of vedette-host
	// HostSocket is the unix socket of vedette-host ("" = this install has none: every OS endpoint answers 409 not_appliance).
	// DataDir is core_data, the directory of the database file; KeyPath the master key file: both feed the snapshots of host-api 6.11.
	HostSocket, DataDir, KeyPath string
	// PurgeGate is shut while a factory reset runs; the core, OS and network handlers share it (N4). Set by buildServices.
	PurgeGate *core.PurgeGate
	// Restart ends the process after a data purge (POST /core/data/purge) so that the supervisor starts it on a fresh box; nil in tests.
	Restart func()
	// Hosts are the names and addresses the box answers to (-hosts or the certificate): the IP literals among them are the box itself
	// for core/conn. HostNet is the one cached provider of every address vedette-host reports for the appliance's interfaces and its decoys
	// (host-api state/net, as single-address prefixes); nil when this install has no host. conn, sensor-active and the honeypot's box
	// address share it, so they agree and a host that blinks does not make the box vanish from one of them.
	Hosts   []string
	HostNet *hostNetCache
	// BoxName is the box's own name (#471): the OS host name vedette-host reports, "vedette" without one. The inventory's box row, the
	// Logs sources page and the SIEM records share it. nil in tests: "vedette".
	BoxName *boxHostName
	// TrustAnchor, HostAllowed and OsqueryDir feed agent-intake's install scripts, ca.pem and package mirror; all may be
	// nil or empty in tests, and the module then answers 404 for what it lacks.
	TrustAnchor func() ([]byte, error)
	HostAllowed func(host string) bool
	OsqueryDir  string
	// BoxCASince is when the box CA agents pin began (its NotBefore); zero when the box serves an owner's certificate, no TLS, or the CA
	// cannot be read just now. nil in tests.
	BoxCASince func(ctx context.Context) time.Time
	// Handshakes is the 8443 server's handshake error log (tlsnoise.go): it also keeps, per address, the handshakes that ended because
	// the client pins another certificate authority. nil in tests.
	Handshakes *handshakeNoise
	// CertKick asks the TLS certificate watcher to look at the box's addresses now; never nil in serve.
	CertKick func()
	// SyslogPort is -syslog-port: the port of the logs module's syslog listener; 0 = 514, then 5514.
	SyslogPort int
	// SyslogTLS is the certificate side of the syslog-over-TLS listener (6514), built from the HTTPS listener's configuration (syslogTLS);
	// nil when the box serves no TLS. Set by serve; modules/logs does not read it yet (#266 item 2).
	SyslogTLS *tls.Config
	// MCPListen is -mcp-listen: the loopback address of the MCP server (zero = mcpserver.DefaultListen); in a container also 0.0.0.0.
	MCPListen netip.AddrPort
	// MCPInContainer says the process runs in a container (inContainer).
	MCPInContainer bool
	// Wake runs a module's job now instead of at its next tick (core/jobs Scheduler.Wake); a no-op while the
	// module is off or the job runs. Never nil in serve.
	Wake func(module, job string)

	// Module services other modules use through their own ports (issue #38, #39). Built once in serve,
	// after the fields above, so every handler, job and subscriber shares one instance.
	Inventory          *inventory.Service
	CatalogueGate      *catalogueGate       // holds the first matches after a start until the catalogue job identified the lines (startgate.go)
	AgentIntake        *agentintake.Service // osquery intake (S-INV-4): needs the inventory as the sink of devices and software
	Findings           *findings.Service
	FindingsFeeds      *findingsFeeds            // the catalogue port findings reads, with its kept lists: the warm-reads job fills them (warmreads.go)
	FindingsChecker    *possibleChecker          // the checker findings reads possible CVEs' records through: the warm-reads job renews them
	FindingHandlers    *findings.FindingHandlers // also carries mitigation's guidance (SetGuidance) and is mitigation's Details
	MitigationHandlers *mitigation.ActionHandlers
	Honeypot           *honeypot.Service // the run job, the HTTP handler and the inventory subscription share it
	HoneypotDir        string            // shared volume with the honeypot container (-honeypot-dir); empty = no container wired
	// PackDir is the directory of the signed confirmed mitigation packs shipped in the core image; "" = defaultPackDir.
	// PackTrust gives the release keys that sign them; nil = release.Embedded (tests pass throwaway keys).
	PackDir   string
	PackTrust func() (release.Trust, error)
	// PackLoader loads them into mitigation (the job load-packs). Set by buildServices.
	PackLoader    *mitigation.Loader
	SensorPassive *sensorpassive.Service // the sensor link and the HTTP handler share it: the SPAN measurement lives in its memory
	// SensorStart is the start of the sensor container as its guard sees it: the guard (addContainerGuards) writes it and
	// GET /inventory/sensors reads it to say "starting". Set by buildServices when there is a host; nil otherwise.
	SensorStart *startWatch
	// ScanStart is the same for the scan container (sensor-active), busy host only: Settings › Scanning says "starting", not
	// "unavailable", while the host refuses its start as busy, for at most 5 minutes (#889, after an update). Set by buildServices
	// when there is a host.
	ScanStart *startWatch
	// SensorDispatcher is the Prober of sensor-active and the active half of the sensor link's Backend: one instance, so the
	// job the service queues is the job the worker polls. Authority and SensorCreds exist only when -sensor-listen is set.
	SensorDispatcher *sensoractive.Dispatcher
	Authority        *pki.Authority
	SensorCreds      string
	Response         *response.Service // the only module that may change another device: handler, jobs and bus subscriptions share it
	AIFacts          ai.Facts          // the data ai explains from (feeds, findings, inventory); response's plan job reads the same
	AI               *ai.Service       // profiles, keys, assignments and token settings (S-AI-1); one instance holds the router and the meter
}

// moduleWiring is one module the binary carries. Adding a module = one entry in wiredModules and
// its handler struct in handler.go (issue #33).
type moduleWiring struct {
	ID         string
	Migrations fs.FS                   // nil when the module owns no tables
	Jobs       func(d deps) []jobs.Job // nil when it has none; a job runs only while its module is on
	BodyLimits map[string]int64        // operationId → request body cap in bytes, for operations over 1 MiB
	// EnsureOff is the module's idempotent teardown, run by core's OffGuard at start and after every switch-off, retried with
	// backoff until it succeeds (SYS-5). nil when nothing of the module can outlive its jobs.
	EnsureOff func(d deps) modreg.Teardown
}

// wiredModules lists the modules in migration order: a module comes after every module it depends on
// (core first). TestWiredModulesFollowDependencies checks the order against the manifests.
func wiredModules() []moduleWiring {
	return []moduleWiring{
		{ID: "core", Migrations: core.Migrations, Jobs: coreJobs, BodyLimits: core.BodyLimits},
		{ID: "auth-oidc", Migrations: authoidc.Migrations}, // depends on core only (MANIFEST); no job: a pending flow is pruned at the next start
		{ID: "feeds", Migrations: feeds.Migrations, Jobs: feedsJobs, BodyLimits: feeds.BodyLimits},
		{ID: "inventory", Migrations: inventory.Migrations, Jobs: inventoryJobs},
		{ID: "agent-intake", Migrations: agentintake.Migrations, Jobs: agentIntakeJobs, BodyLimits: agentintake.BodyLimits}, // depends on core and inventory (MANIFEST); node-prune is a normal job
		{ID: "sensor-active", Migrations: sensoractive.Migrations, Jobs: sensorActiveJobs},
		{ID: "honeypot", Migrations: honeypot.Migrations, Jobs: honeypotJobs, EnsureOff: honeypotEnsureOff},
		{ID: "findings", Migrations: findings.Migrations, Jobs: findingsJobs},
		{ID: "mitigation", Migrations: mitigation.Migrations, Jobs: mitigationJobs},
		{ID: "notify", Migrations: notify.Migrations, Jobs: notifyJobs},
		{ID: "sensor-passive", Migrations: sensorpassive.Migrations},                   // no capture job: packets are read in the sensor container only
		{ID: "response", Migrations: response.Migrations, Jobs: responseJobs},          // after notify and inventory (manifest depends)
		{ID: "exposure", Migrations: exposure.Migrations, Jobs: exposureJobs},          // depends on core and inventory (MANIFEST)
		{ID: "scan", Migrations: scan.Migrations, Jobs: scanJobs},                      // depends on core, inventory and feeds (MANIFEST)
		{ID: "logs", Migrations: logs.ConfigMigrations, Jobs: logsJobs},                // depends on core, feeds and inventory (MANIFEST); its volume is logs.db, migrated in main
		{ID: "ids", Migrations: idsmodule.Migrations, Jobs: idsJobs},                   // depends on core, inventory and logs (MANIFEST); notify and findings are soft
		{ID: "ai", Migrations: ai.Migrations, Jobs: aiJobs, BodyLimits: ai.BodyLimits}, // depends on core only (MANIFEST); the job prunes the activity log
		{ID: "reports", Migrations: reports.Migrations, Jobs: reportsJobs},             // depends on core, inventory and feeds (MANIFEST); notify, ai and the rest are soft
		{ID: "mcp-server", Migrations: mcpserver.Migrations},                           // depends on core only (MANIFEST); no job: its listener follows the switch (startMCP)
	}
}

// moduleDataFiles are the data files modules keep in core_data besides vedette.db: plain names, which POST /core/data/purge removes
// with their -wal, -shm and -journal files. Add a name here when a module opens a file of its own; the logs module's
// logs.db is listed before it exists so that no purge can leave log lines behind once it does. feeds-cve-pack is the feeds module's folder
// of the downloaded CVE pack: which part it holds says what the box loaded.
var moduleDataFiles = []string{"logs.db", "feeds-cve-pack"}

// schemaSets is the migrations of the wired modules in order, for the purge's picture of a fresh install.
func schemaSets(wired []moduleWiring) []core.SchemaSet {
	var out []core.SchemaSet
	for _, w := range wired {
		if w.Migrations != nil {
			out = append(out, core.SchemaSet{Module: w.ID, FS: w.Migrations})
		}
	}
	return out
}

// migrateAll applies every wired module's migrations, in order, whether the module is on or off
// (DATA_MODEL §5.6: the schema always matches the code; a module that is off keeps its data). A database made by a
// pre-release build is refused first (store.ErrPreRelease), before anything is written to it.
func migrateAll(ctx context.Context, db *store.DB, wired []moduleWiring) error {
	if err := store.MigrateAll(ctx, db, migrationSets(wired)); err != nil {
		return fmt.Errorf("migrate: %w", err)
	}
	return nil
}

// migrationSets is the migrations of the wired modules in the order they run.
func migrationSets(wired []moduleWiring) []store.MigrationSet {
	var out []store.MigrationSet
	for _, w := range wired {
		if w.Migrations != nil {
			out = append(out, store.MigrationSet{Module: w.ID, FS: w.Migrations})
		}
	}
	return out
}

// addJobs registers every wired module's jobs with the scheduler.
func addJobs(sched *jobs.Scheduler, d deps, wired []moduleWiring) error {
	for _, w := range wired {
		if w.Jobs == nil {
			continue
		}
		for _, j := range w.Jobs(d) {
			if j.Module != w.ID {
				return fmt.Errorf("module %s registers job %q for module %q", w.ID, j.Name, j.Module)
			}
			if err := sched.Add(j); err != nil {
				return fmt.Errorf("jobs of %s: %w", w.ID, err)
			}
		}
	}
	return nil
}

// addOffGuards hands every module's teardown to the guard; a module that is off right now starts converging at once.
func addOffGuards(g *modreg.OffGuard, d deps, wired []moduleWiring) {
	for _, w := range wired {
		if w.EnsureOff == nil {
			continue
		}
		if fn := w.EnsureOff(d); fn != nil {
			g.Add(w.ID, fn)
		}
	}
}

// startGuards is how serve makes "off means off" and "on means running" for what lives outside the process: the OffGuard
// (the modules' EnsureOff: honeypot, and the stop of the sensor and scan containers) and the OnGuard (the start of
// those two containers), both subscribed to the registry and handed their funcs, which converge at once for a module
// that is already in the state they act on. stop cancels the retries and waits for them; the containers are left as they are.
func startGuards(ctx context.Context, reg *modreg.Registry, log *slog.Logger, d deps, wired []moduleWiring) (stop func()) {
	gctx, cancel := context.WithCancel(ctx)
	off := modreg.NewOffGuard(gctx, reg, log, nil)
	on := modreg.NewOnGuard(gctx, reg, log, nil)
	reg.OnChange(off.ModuleChanged)
	reg.OnChange(on.ModuleChanged)
	addOffGuards(off, d, wired) //nolint:contextcheck // the guards run on gctx, the child of ctx made just above
	var setupDone func(context.Context) (bool, error)
	if d.Core != nil {
		setupDone = d.Core.SetupDone
	}
	addContainerGuards(on, off, d, setupDone) //nolint:contextcheck // as above
	return func() { cancel(); off.Wait(); on.Wait() }
}

// bodyLimits merges the modules' per-operation body caps for server.Config. server.New refuses an
// operationId that does not exist, so a typo fails at start-up.
func bodyLimits(wired []moduleWiring) map[string]int64 {
	out := map[string]int64{}
	for _, w := range wired {
		maps.Copy(out, w.BodyLimits)
	}
	return out
}
