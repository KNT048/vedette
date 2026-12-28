package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/knt048/vedette/content/nucleipack"
	"github.com/knt048/vedette/core/jobs"
	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/modules/exposure"
	"github.com/knt048/vedette/modules/feeds"
	"github.com/knt048/vedette/modules/findings"
	"github.com/knt048/vedette/modules/inventory"
	"github.com/knt048/vedette/modules/scan"
	"github.com/knt048/vedette/modules/scan/nucleiout"
	"github.com/knt048/vedette/modules/scan/pack"
	"github.com/knt048/vedette/modules/scan/surface"
	sensoractive "github.com/knt048/vedette/modules/sensor-active"
)

var (
	scanMu       sync.Mutex
	scanServices = map[*store.DB]*scan.Service{}
)

// safePack is the index of the safe template pack baked into the scan image (content/nucleipack), parsed once.
var safePack = sync.OnceValue(func() *pack.Index {
	ix, err := nucleipack.Index()
	if err != nil { // a test holds the committed index to pack.Parse: a programming error
		panic("vedette: the embedded nuclei pack index: " + err.Error())
	}
	return ix
})

// safeCheckFor says whether a safe vulnerability check exists for the CVE: the pack the scan plans with has a template for it
// (scan Service.plan, Pack.ForCVE). It is the one answer findings gives (KevInfo.HasTemplate, To fix's Checkable): never the
// nuclei-templates feed flag, which is off on an offline box and lists templates the pack does not ship.
func safeCheckFor(cve string) bool { return len(safePack().ForCVE(cve)) > 0 }

// scanService builds the scan service once per database, so the handlers and (later) the jobs share it.
// ponytail: no Engine and no template pack yet: the remote nuclei engine over the sensor protocol is slice S5 and the
// pack ships with the scan image (SP-5), so the scanner is "not available" (can_scan=false, 503
// scanner_unavailable) and nothing is ever sent until then.
func scanService(d deps) *scan.Service {
	scanMu.Lock()
	defer scanMu.Unlock()
	if s := scanServices[d.DB]; s != nil {
		return s
	}
	var inv scanInv // a nil *inventory.Service inside the interface would not compare equal to nil
	if d.Inventory != nil {
		inv = d.Inventory
	}
	cfg := scan.Config{DB: d.DB, Audit: d.Audit, Inventory: scanInventory{inv: inv}, External: scanExternal{svc: exposureService(d)}, Log: d.Log, Clock: d.Clock,
		Location: orgLocationAt(d)} // the window and the schedule are in the organization's zone (review H1); nil (no core, a failed read, an unknown name) starts nothing automated
	if d.Runs != nil { // a nil *run.Manager inside the field would not compare equal to nil; the kind is registered before the manager starts
		cfg.Runs = d.Runs
	}
	if d.Findings != nil {
		cfg.Findings = scanFindings{svc: d.Findings}
	}
	if d.Inventory != nil { // the identification rows name an OS only when it is the one the device page shows
		cfg.OSPages = scanOSPages{inv: d.Inventory}
	}
	if d.Bus != nil { // a nil *events.Bus inside the interface would not compare equal to nil
		cfg.Publisher = d.Bus
	}
	cfg.KEV = scanKEV{feedsKEV{&d}} // the catch-up of new_kev the bus did not bring (S4b)
	if d.SensorDispatcher != nil {  // S5: the worker in the scan container, over the sensor link, against the pack of its image
		off := func() bool { return d.Reg != nil && !d.Reg.Enabled("sensor-active") }
		cfg.Engine, cfg.Pack = scanEngine{ready: d.SensorDispatcher, run: queuedNuclei(d), off: off}, safePack()
		cfg.Identify = scanIdentify{d} // Scan now identifies each device with sensor-active's nmap scan first
	}
	svc, err := scan.NewService(cfg)
	if err != nil { // only a missing dependency: a programming error in serve
		panic("vedette: " + err.Error())
	}
	if d.Schedules != nil { // the regular check is a core/schedule owner; the service is built once, so it registers once
		if err := d.Schedules.Register(svc.ScheduleOwner()); err != nil {
			panic("vedette: " + err.Error())
		}
	}
	scanServices[d.DB] = svc
	return svc
}

// scanInventory is the inventory as the scan module sees it (scan.Inventory): read only (scan INV-11).
type scanInventory struct{ inv scanInv }

// scanInv is the part of *inventory.Service the adapter reads (a test counts the reads).
// scanOSPages is scan.OSPages: the OS the inventory's ranking chose for each device (its device page), from DeviceRefs.
type scanOSPages struct{ inv *inventory.Service }

func (p scanOSPages) OSShown(ctx context.Context, ids []string) (map[string]string, error) {
	refs, err := p.inv.DeviceRefs(ctx, ids)
	if err != nil {
		return nil, err
	}
	out := make(map[string]string, len(refs))
	for id, r := range refs {
		out[id] = r.OS
	}
	return out, nil
}

type scanInv interface {
	Settings(ctx context.Context) (inventory.Settings, error)
	Devices(ctx context.Context) (inventory.DeviceList, error)
	VulnScanPolicy(ctx context.Context, assetID string, explicit, consented bool) (inventory.ScanDecision, error)
	VulnScanPolicies(ctx context.Context, assetIDs []string, explicit, consented bool) (map[string]inventory.ScanDecision, error)
}

func (s scanInventory) Scope(ctx context.Context) (scan.Scope, error) {
	if s.inv == nil {
		return scan.Scope{}, fmt.Errorf("vedette: scan: the inventory is not wired")
	}
	st, err := s.inv.Settings(ctx)
	if err != nil {
		return scan.Scope{}, err
	}
	sc := scan.Scope{Networks: st.LANRanges}
	if st.ScopeConfirmedAt != nil {
		sc.ConfirmedAt = *st.ScopeConfirmedAt
	}
	if st.ScopeConfirmedBy != nil {
		sc.ConfirmedBy = *st.ScopeConfirmedBy
	}
	return sc, nil
}

// deviceLabel names a device as the Devices page does (inventory.DisplayName): hostname, else a hand-added
// device's product ("Microsoft Office (no device)" without an IP), else vendor and model, else the IP. A hand-added or
// LLDP-only device has no IP and must still show its name in the scan list and the reports.
func deviceLabel(d inventory.Device) string {
	if n := d.Name(); n != "" {
		return n
	}
	return d.IP
}

// scanPorts are the TCP ports a scan found open on a device, once each, for nuclei's targets (scan INV-14). Ports an agent or the box
// listed (source agent, named by their program: "nginx", "sshd") are not targets: their name says nothing of how to speak to the port
// (nuclei runs with -nh, so 443 named "nginx" would get plain HTTP), and a device known only by its agent keeps the "no known port:
// 80 http, 443 https" fallback instead of using its 16 target slots on every listener.
func scanPorts(rows []inventory.ServiceRow) []scan.OpenPort {
	var out []scan.OpenPort
	seen := map[int]bool{}
	for _, sv := range rows {
		if sv.Source == string(observe.Agent) || (sv.Proto != "" && sv.Proto != "tcp") || seen[sv.Port] {
			continue
		}
		seen[sv.Port] = true
		out = append(out, scan.OpenPort{Port: sv.Port, Name: sv.Name})
	}
	return out
}

func (s scanInventory) Devices(ctx context.Context) ([]scan.Device, error) {
	if s.inv == nil {
		return nil, fmt.Errorf("vedette: scan: the inventory is not wired")
	}
	list, err := s.inv.Devices(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]scan.Device, 0, len(list.Items))
	for _, d := range list.Items {
		if d.IgnoredAt != nil {
			continue // An ignored device is not scanned (VulnScanPolicy refuses it too: its network scan is off)
		}
		sd := scan.Device{ID: d.ID, Label: deviceLabel(d), IP: d.IP, Kind: d.Kind, Approved: d.Approved, Fragile: d.Fragile, LastSeen: d.LastSeen, Box: d.IsBox}
		if d.MAC != nil {
			sd.MAC = *d.MAC
		}
		if d.Vendor != nil {
			sd.Vendor = d.Vendor.Value
		}
		sd.Services = scanPorts(d.Services)
		out = append(out, sd)
	}
	return out, nil
}

// VulnScanPolicy is inventory's policy; Careful (fragile or unclassified, slowed even when regular scans are
// allowed: the safe side) and the IP come from the same read as the decision. Used for the re-check of one device
// right before its job leaves core (scan INV-1); lists use VulnScanPolicies.
func (s scanInventory) VulnScanPolicy(ctx context.Context, assetID string, explicit, consented bool) (scan.Decision, error) {
	if s.inv == nil {
		return scan.Decision{}, fmt.Errorf("vedette: scan: the inventory is not wired")
	}
	dec, err := s.inv.VulnScanPolicy(ctx, assetID, explicit, consented)
	if errors.Is(err, inventory.ErrNotFound) { // deleted since the device list was read: it leaves the list (scan review L6)
		return scan.Decision{Reason: scan.ReasonGone}, nil
	}
	if err != nil {
		return scan.Decision{}, err
	}
	return scanDecision(dec), nil
}

// VulnScanPolicies is inventory.VulnScanPolicies in chunks of inventory.MaxPolicyBatch: one settings read and
// one query per chunk instead of one read per device. A device deleted since the list was read is absent.
func (s scanInventory) VulnScanPolicies(ctx context.Context, assetIDs []string, explicit, consented bool) (map[string]scan.Decision, error) {
	if s.inv == nil {
		return nil, fmt.Errorf("vedette: scan: the inventory is not wired")
	}
	out := make(map[string]scan.Decision, len(assetIDs))
	for c := range slices.Chunk(assetIDs, inventory.MaxPolicyBatch) {
		m, err := s.inv.VulnScanPolicies(ctx, c, explicit, consented)
		if err != nil {
			return nil, err
		}
		for id, dec := range m {
			out[id] = scanDecision(dec)
		}
	}
	return out, nil
}

func scanDecision(dec inventory.ScanDecision) scan.Decision {
	out := scan.Decision{Allowed: dec.Allowed, Reason: dec.Reason, Scope: dec.Scope, Consentable: dec.Consentable}
	if dec.Allowed {
		out.Careful, out.IP = dec.Careful, dec.IP.String()
	}
	return out
}

// scanFindings is the findings module as scan needs it (scan.Findings).
type scanFindings struct{ svc *findings.Service }

func (f scanFindings) List(ctx context.Context, assetID string) ([]scan.FindingRef, error) {
	rs, err := f.svc.List(ctx, assetID)
	if err != nil {
		return nil, err
	}
	out := make([]scan.FindingRef, 0, len(rs))
	for _, r := range rs {
		out = append(out, scan.FindingRef{ID: r.ID, AssetID: r.AssetID, CVE: r.CVE, Status: string(r.Status), Basis: string(r.Basis)})
	}
	return out, nil
}

func (f scanFindings) OpenFindingsOfCVE(ctx context.Context, cve string) ([]scan.FindingRef, error) {
	rs, err := f.svc.OpenFindingsOfCVE(ctx, cve)
	if err != nil {
		return nil, err
	}
	out := make([]scan.FindingRef, 0, len(rs))
	for _, r := range rs {
		out = append(out, scan.FindingRef{ID: r.ID, AssetID: r.AssetID, CVE: r.CVE, Status: string(r.Status), Basis: string(r.Basis)})
	}
	return out, nil
}

func (f scanFindings) AwaitsMatch(ctx context.Context, cve string) (bool, error) {
	return f.svc.AwaitsMatch(ctx, cve)
}

func (f scanFindings) FindingIDsOfCVE(ctx context.Context, cve string) ([]string, error) {
	return f.svc.FindingIDsOfCVE(ctx, cve)
}

func (f scanFindings) CheckCounts(ctx context.Context) ([]scan.CheckRow, map[string]int, error) {
	rs, open, err := f.svc.CheckCounts(ctx)
	if err != nil {
		return nil, nil, err
	}
	out := make([]scan.CheckRow, len(rs))
	for i, r := range rs {
		out[i] = scan.CheckRow(r)
	}
	return out, open, nil
}

func (f scanFindings) ConfirmFromScan(ctx context.Context, assetID, cve string, ev scan.Evidence) (string, error) {
	r, err := f.svc.ConfirmFromScan(ctx, assetID, cve, findings.Evidence{Summary: ev.Summary, Template: ev.Template, Request: ev.Request, Response: ev.Response, CheckedAt: ev.CheckedAt})
	return r.ID, err
}

// scanIdentify is sensor-active's identification as scan sees it (scan.Identifier): an nmap device scan of a device a person
// picked in Scan now, recorded in the inventory. It runs only while sensor-active is on (SYS-5); off, every device says unavailable.
// The service is looked up at each call: scanService and sensorActiveService are built in either order.
type scanIdentify struct{ d deps }

func (i scanIdentify) Identify(ctx context.Context, assetID string) (scan.Identification, error) {
	if i.d.Reg != nil && !i.d.Reg.Enabled("sensor-active") {
		return scan.Identification{Why: sensoractive.WhyUnavailable}, nil
	}
	svc, err := sensorActiveService(ctx, i.d) // built once per database; it keeps ctx's values, never its end
	if err != nil {
		return scan.Identification{}, err
	}
	queued, granted := scan.EngineWait(ctx) // the device step shows the identification's place in nmap's queue
	ictx := sensoractive.WithGrantNote(sensoractive.WithQueueNote(ctx, queued), granted)
	if asset, ip, ok := scan.ConsentOf(ctx); ok && asset == assetID { // the person consented to this device outside the automatic scope
		if a, err := netip.ParseAddr(ip); err == nil {
			ictx = sensoractive.WithConsent(ictx, asset, a)
		}
	}
	got, err := svc.IdentifyDevice(ictx, assetID)
	switch {
	case errors.Is(err, sensoractive.ErrStopped) && ctx.Err() != nil: // the run's context: the person's Stop now, or the run's end
		return scan.Identification{}, scan.ErrIdentifyStopped
	case errors.Is(err, sensoractive.ErrStopped): // sensor-active stopped it by itself: the device, the settings or the module changed
		return scan.Identification{}, scan.ErrIdentifyInterrupted
	case errors.Is(err, sensoractive.ErrNotFound):
		return scan.Identification{Why: scan.ReasonGone}, nil
	case errors.Is(err, sensoractive.ErrWaitedTooLong):
		return scan.Identification{}, fmt.Errorf("%w: %w", scan.ErrWaitedTooLong, err)
	case err != nil:
		return scan.Identification{}, err
	}
	// INV-13: findings matched what the identification recorded (the findings.match reader of the event log passed its events) before
	// scan reads the device's findings; at most matchWait, so a failing or busy reader cannot hold the run
	if i.d.Bus != nil {
		wctx, cancel := context.WithTimeout(ctx, matchWait)
		werr := i.d.Bus.WaitFor(wctx, subFindingsMatch)
		cancel()
		if werr != nil && ctx.Err() == nil {
			i.d.Log.WarnContext(ctx, "scan: the device's findings were not matched before its check", "asset", assetID, "error", werr)
		}
	}
	return scan.Identification{Found: got.Found, Why: got.Why}, nil
}

// scanExternal lists the exposure targets for the scan list (listed, not scanned yet).
type scanExternal struct{ svc *exposure.Service }

func (e scanExternal) Targets(ctx context.Context) ([]scan.ExternalTarget, error) {
	ts, err := e.svc.Targets(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]scan.ExternalTarget, 0, len(ts))
	for _, t := range ts {
		ip := "—"
		if t.Kind == exposure.KindIP {
			ip = t.Value
		}
		out = append(out, scan.ExternalTarget{ID: t.ID, Value: t.Value, IP: ip, Verified: t.VerifiedAt != nil, Expired: t.Validity != nil && *t.Validity == "expired"})
	}
	return out, nil
}

// scanJobs is the Jobs func of the scan entry in wiredModules: KEV rescans, the schedule, retention, recovery (S-SCAN-2, S-SCAN-4).
func scanJobs(d deps) []jobs.Job { return scan.Jobs(scanService(d)) }

// onNewKEVForScan queues the rescan of a new KEV entry that has a scan template (scan INV-9); the job does the scan.
func onNewKEVForScan(d deps) func(ctx context.Context, data any) error {
	return func(ctx context.Context, data any) error {
		var ev feeds.NewKEVEvent
		if err := eventInto(data, &ev); err != nil {
			return err
		}
		return scanService(d).OnNewKEV(ctx, scan.NewKEV{CVE: ev.CVE, Vendor: ev.Vendor, Product: ev.Product, HasTemplate: ev.HasTemplate})
	}
}

// scanKEV is feeds' record of the KEV entries it announced, as scan reads it (scan.KEVFeed): nothing while feeds is
// off, since then nothing is announced.
type scanKEV struct{ src feedsKEV }

func (k scanKEV) NewKEVSince(ctx context.Context, at time.Time, cve string, limit int) ([]scan.AnnouncedKEV, error) {
	st, ok := k.src.store()
	if !ok {
		return nil, nil
	}
	list, err := st.NewKEVSince(ctx, at, cve, limit)
	if err != nil {
		return nil, err
	}
	out := make([]scan.AnnouncedKEV, len(list))
	for i, e := range list {
		out[i] = scan.AnnouncedKEV{NewKEV: scan.NewKEV{CVE: e.CVE, Vendor: e.Vendor, Product: e.Product, HasTemplate: e.HasTemplate}, At: e.At}
	}
	return out, nil
}

// scanEngine is the scan container's worker as scan sees it (scan.Engine, S5): sensor-active's Service.RunNuclei, whose job is a
// template_scan run of the nuclei lane that waits its turn there (behind a person's scans, never refused) before the Dispatcher
// hands it to the worker over the sensor protocol; the job's Timeout (scan's device timeout) counts from then, and the device step's
// note shows the job's place in line while it waits (scan.EngineWait). A run goes out as template ids of the pack core planned with;
// the Dispatcher checks the grammar again, refuses a job planned for another pack before anything is sent, and parses nuclei's lines
// fail closed. "Cannot run any job now" (the worker gone or not ready, another pack, a pack that failed its integrity check, Active
// discovery turned off) is handed to scan as scan.ErrEngineDown, so the run stops with that message; a job that waited 4 hours is
// scan.ErrWaitedTooLong; a job stopped on its own while the run goes on is scan.ErrJobStopped (that device only).
type scanEngine struct {
	ready interface {
		Ready(ctx context.Context) error
	}
	run func(ctx context.Context, r sensoractive.NucleiRequest) (nucleiout.Outcome, error)
	off func() bool // sensor-active is switched off now; nil: never
}

func (e scanEngine) Ready(ctx context.Context) error { return e.ready.Ready(ctx) }

func (e scanEngine) Run(ctx context.Context, j scan.Job) (nucleiout.Outcome, error) {
	queued, granted := scan.EngineWait(ctx)
	ctx = sensoractive.WithGrantNote(sensoractive.WithQueueNote(ctx, queued), granted)
	res, err := e.run(ctx, sensoractive.NucleiRequest{PackVersion: j.PackVersion, PackSHA256: j.PackSHA256, Templates: j.IDs,
		Targets: j.Targets, Rate: j.Rate, MaxHostErrors: j.MaxHostErrors, Timeout: j.Timeout})
	switch {
	case err == nil, ctx.Err() != nil:
	case errors.Is(err, sensoractive.ErrWaitedTooLong):
		return nucleiout.Outcome{}, fmt.Errorf("%w: %w", scan.ErrWaitedTooLong, err)
	case errors.Is(err, sensoractive.ErrStopped) && e.off != nil && e.off(): // the module was turned off: no job runs now
		return nucleiout.Outcome{}, fmt.Errorf("%w: %w", scan.ErrEngineDown, err)
	case errors.Is(err, sensoractive.ErrStopped): // the job alone was stopped (the runs page, a change of the device or the settings)
		return nucleiout.Outcome{}, fmt.Errorf("%w: %w", scan.ErrJobStopped, err)
	case errors.Is(err, sensoractive.ErrScannerUnavailable), errors.Is(err, sensoractive.ErrPackMismatch), errors.Is(err, sensoractive.ErrPackInvalid):
		return nucleiout.Outcome{}, fmt.Errorf("%w: %w", scan.ErrEngineDown, err)
	}
	return res, err
}

// queuedNuclei is sensor-active's Service.RunNuclei, looked up at each call: scanService and sensorActiveService are built in either
// order.
func queuedNuclei(d deps) func(ctx context.Context, r sensoractive.NucleiRequest) (nucleiout.Outcome, error) {
	return func(ctx context.Context, r sensoractive.NucleiRequest) (nucleiout.Outcome, error) {
		svc, err := sensorActiveService(ctx, d) // built once per database; it keeps ctx's values, never its end
		if err != nil {
			return nucleiout.Outcome{}, err
		}
		return svc.RunNuclei(ctx, r)
	}
}

// scanRunner is the scan module's exposure.Runner (exposure INV-12, scan INV-12): the surface scan of modules/scan/surface,
// within LEGAL §3. A domain's names (certificate transparency) are resolved and listed and get HTTP checks by name on
// 80 and 443; an address is port-scanned only when exposure says it is a verified IP target that may be scanned now
// (ScannableIP). Every probe goes to the scan module's probe log first. The code is the scan module's, the switch is exposure's
// (#841): it runs while the External exposure module is on, whatever the Vulnerability scans module (LAN nuclei scans, Preview, off
// in v1's bundles) is. Exposure off, a scan answers 409 module_off and nothing is probed, and switching it off stops a scan that
// runs (SYS-5).
func scanRunner(d deps) exposure.Runner {
	r := &exposureRunner{
		on:      func() bool { return d.Reg == nil || d.Reg.Enabled(exposure.ModuleID) }, // a nil Reg: tests that build by hand
		running: map[*int]context.CancelCauseFunc{},
		log:     d.Log,
		// Both services are asked when a scan runs, not here: exposureService builds this runner, and scanService builds exposure's.
		scope: func(ctx context.Context, actor string, ip netip.Addr) (bool, error) {
			return exposureService(d).ScannableIP(ctx, actor, ip)
		},
		ipSettings: func(ctx context.Context, ip netip.Addr) ([]int, []string, bool, error) {
			return exposureService(d).IPTargetWebSettings(ctx, ip)
		},
	}
	// The WordPress components to ask about come from the same exploited list exposure's matcher compares with (exposureFeeds) and
	// the references of its WordPress CVEs (feeds RefURLs), read when a scan starts.
	vulns, _ := exposureFeeds(d)
	r.wordpress = func(ctx context.Context) (wpPlan, error) {
		return buildWordPressPlan(ctx, vulns, func(ctx context.Context, cves []string) (map[string][]string, error) {
			svc, err := feedsService(d)
			if err != nil {
				return nil, err
			}
			return svc.Store().RefURLs(ctx, cves)
		})
	}
	s, err := surface.New(surface.Config{Proxy: d.Proxy, Public: exposure.IsPublicIPv4, Probes: scanProbeLog{d: d}, Log: d.Log})
	if err != nil { // only a missing dependency: a programming error in serve
		panic("vedette: " + err.Error())
	}
	r.scan = s
	if d.Reg != nil {
		d.Reg.OnChange(func(id string, enabled bool) {
			if id == exposure.ModuleID && !enabled {
				r.stopAll()
			}
		})
	}
	return r
}

// scanProbeLog is the scan module's probe log as the surface scan writes it (scan INV-7, INV-12).
type scanProbeLog struct{ d deps }

func (l scanProbeLog) Record(ctx context.Context, ps []surface.Probe) error {
	rows := make([]scan.ExternalProbe, len(ps))
	for i, p := range ps {
		ip := p.Label // the DNS row of a domain scan goes to the box's resolver, not one address: its target is the domain (never empty, scan_probe CHECK)
		if p.Addr.IsValid() {
			ip = p.Addr.String()
		}
		rows[i] = scan.ExternalProbe{ID: p.ID, IP: ip, Label: p.Label, Template: "exposure: " + p.Kind, Request: p.Request, Answered: p.Answered, RunID: exposure.RunIDOf(ctx)}
	}
	return scanService(l.d).RecordExternalProbes(ctx, rows)
}

// surfaceScan is the part of *surface.Scanner the runner calls (a test hands it a fake that probes nothing).
type surfaceScan interface {
	DomainWith(ctx context.Context, domain string, names surface.Names, mayScanPorts func(context.Context, netip.Addr) bool, o surface.Options) (surface.Result, error)
	IPWith(ctx context.Context, ip netip.Addr, o surface.Options) (surface.Result, error)
}

// errScanSwitchedOff is the cause of a scan's context when the External exposure module is switched off while it runs.
var errScanSwitchedOff = errors.New("vedette: the External exposure module was switched off")

type exposureRunner struct {
	on    func() bool
	scan  surfaceScan
	scope func(ctx context.Context, actor string, ip netip.Addr) (bool, error)
	log   *slog.Logger
	// wordpress builds the WordPress components a scan asks about (wpcomponents.go); nil: none, only WordPress itself is read.
	wordpress func(ctx context.Context) (wpPlan, error)
	// ipSettings are the ports and web paths to skip and the speed of the box's IP target at an address (exposure
	// IPTargetWebSettings): on a domain's scan they add to the domain's for the WordPress reads of a site there. nil: none.
	ipSettings func(ctx context.Context, ip netip.Addr) (skipPorts []int, skipPaths []string, gentle bool, err error)

	mu      sync.Mutex
	running map[*int]context.CancelCauseFunc // the scans that run now, stopped when the module is switched off
}

// stopAll cancels every scan that runs (the module was switched off). It does not block: it runs on the registry's goroutine.
func (r *exposureRunner) stopAll() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, cancel := range r.running {
		cancel(errScanSwitchedOff)
	}
}

func (r *exposureRunner) Scan(ctx context.Context, t exposure.ScanTarget) (exposure.Content, error) {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	key := new(int)
	r.mu.Lock()
	r.running[key] = cancel
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		delete(r.running, key)
		r.mu.Unlock()
	}()
	if !r.on() { // checked after the scan is registered, so a switch-off cannot fall between the check and the stop
		return exposure.Content{}, exposure.ErrScanOff
	}
	var res surface.Result
	var err error
	// a port the target's settings skip is never dialled, a web path they skip never requested
	opts := surface.Options{SkipPorts: t.SkipPorts, Gentle: t.Gentle, SkipPaths: slices.Clone(t.SkipPaths)}
	plan, planErr := r.wordPressPlan(ctx)
	opts.WordPress = plan.Asks
	switch t.Kind {
	case exposure.KindDomain:
		// t.Names: the names this target scans; its enabled children's names and the ones its scope leaves out are listed, not probed
		names := surface.Names{Scans: t.Names.Scans, Find: t.Names.Find(), Choose: t.Names.Choose(), Chosen: t.Names.Chosen()}
		for _, h := range t.Known { // the names earlier scans listed: looked up in place of crt.sh's when it gives no answer
			names.Known = append(names.Known, surface.KnownName{Name: h.Name, Source: h.Source})
		}
		if r.ipSettings != nil { // a name on the box's own IP target: that target's ports, web paths and speed bind its WordPress reads too
			opts.AtAddress = func(ctx context.Context, ip netip.Addr) (surface.AddrSettings, error) {
				ports, paths, gentle, err := r.ipSettings(ctx, ip)
				if err != nil {
					r.log.ErrorContext(ctx, "exposure_scan_ip_settings_failed", "ip", ip.String(), "error", err)
				}
				return surface.AddrSettings{SkipPorts: ports, SkipPaths: paths, Gentle: gentle}, err
			}
		}
		res, err = r.scan.DomainWith(ctx, t.Value, names, func(ctx context.Context, ip netip.Addr) bool {
			ok, err := r.scope(ctx, t.User, ip)
			if err != nil { // fail closed: no port scan of an address exposure could not vouch for
				r.log.ErrorContext(ctx, "exposure_scan_scope_failed", "ip", ip.String(), "error", err)
			}
			return ok && err == nil
		}, opts)
	case exposure.KindIP:
		ip, perr := netip.ParseAddr(t.Value)
		if perr != nil {
			return exposure.Content{}, fmt.Errorf("vedette: scanning %q: %w", t.Value, perr)
		}
		res, err = r.scan.IPWith(ctx, ip, opts)
	default:
		return exposure.Content{}, fmt.Errorf("vedette: scanning %q: unknown kind %q", t.Value, t.Kind)
	}
	switch {
	case errors.Is(context.Cause(ctx), errScanSwitchedOff): // even a scan that finished: the module is off now, nothing is kept
		return exposure.Content{}, exposure.ErrScanOff
	case err == nil:
	case ctx.Err() != nil: // the person hung up: not a fault of the targets
		return exposure.Content{}, err
	case errors.Is(err, surface.ErrDNS):
		return exposure.Content{}, fmt.Errorf("%w (%w)", exposure.ErrDNSDown, err)
	case errors.Is(err, surface.ErrTooManyNames):
		return exposure.Content{}, exposure.TooManyNames(t.Value)
	case errors.Is(err, surface.ErrTooLong):
		return exposure.Content{}, exposure.ErrScanTooLong
	default:
		return exposure.Content{}, err
	}
	c := contentOf(res)
	wpContent(&c, res, plan, planErr)
	return c, nil
}

// wordPressPlan is the plan of this scan's WordPress reads; a plan that cannot be built leaves the components out (the scan runs, and
// says so when it finds a WordPress site), and the products it cannot ask about are logged with their count.
func (r *exposureRunner) wordPressPlan(ctx context.Context) (wpPlan, error) {
	plan := wpPlan{CPEs: map[string][]string{wpCoreKey: {wpCoreCPE}}}
	if r.wordpress == nil {
		return plan, nil
	}
	got, err := r.wordpress(ctx)
	if err != nil {
		r.log.WarnContext(ctx, "exposure_wp_plan_failed", "error", err)
		return plan, err
	}
	if len(got.Missing) > 0 {
		names := make([]string, 0, len(got.Missing))
		for _, m := range got.Missing {
			names = append(names, m.Vendor+":"+m.Product)
		}
		r.log.WarnContext(ctx, "exposure_wp_missing", "count", len(got.Missing), "products", strings.Join(names, " "))
	}
	return got, nil
}

// contentOf is a surface result in exposure's shape; exposure limits it again before storing it (INV-10).
func contentOf(r surface.Result) exposure.Content {
	c := exposure.Content{Hosts: []exposure.HostRow{}, Ports: []exposure.PortRow{}, AdminPanels: []exposure.AdminRow{}, Certs: []exposure.CertRow{}}
	for _, h := range r.Hosts {
		row := exposure.HostRow{Name: h.Name, Source: h.Source, CNAME: h.CNAME}
		if h.IP.IsValid() {
			row.IP = h.IP.String()
		}
		for _, a := range h.Addrs {
			fam := "ipv4"
			if a.IP.Is6() {
				fam = "ipv6"
			}
			row.IPs = append(row.IPs, exposure.HostIP{IP: a.IP.String(), Family: fam, Class: a.Class, Contacted: a.Contacted})
		}
		c.Hosts = append(c.Hosts, row)
	}
	if text := map[string]string{surface.WordlistWildcard: exposure.NotWordlistWildcard, surface.WordlistNoAnswer: exposure.NotWordlistNoAnswer,
		surface.WordlistCut: exposure.NotWordlistCut, surface.WordlistChosen: exposure.NotWordlistChosen}[r.Wordlist]; text != "" {
		c.NotChecked = append(c.NotChecked, exposure.NotCheckedRow{Kind: "wordlist", Text: text})
	}
	c.Unresolved = r.Unresolved   // exposure carries their previous rows forward and says so (INV-27)
	for _, a := range r.Refused { // a closed port answered there: reachable even with nothing open (exposure coverage, INV-22)
		if c.Answered == nil {
			c.Answered = map[string]bool{}
		}
		c.Answered[a.Unmap().String()] = true
	}
	for _, h := range r.Skipped { // found and not probed: another target scans them, or the scope leaves them out
		c.Listed = append(c.Listed, exposure.HostRow{Name: h.Name, Source: h.Source, CNAME: h.CNAME})
	}
	if r.NamesCut {
		c.NotChecked = append(c.NotChecked, exposure.NotCheckedRow{Kind: "names", Text: exposure.NotNamesCut})
	}
	for _, p := range r.Read { // the pages read, at the address asked: an admin page goes only where its own URL was read (exposure INV-53)
		c.PagesRead = append(c.PagesRead, exposure.PageRead{URL: p.URL, IP: p.IP.Unmap().String()})
	}
	for _, b := range r.Blocked { // a firewall answered the box with its block or challenge page there (exposure INV-48)
		c.Blocked = append(c.Blocked, exposure.BlockedPage{URL: b.URL, Host: b.Host, IP: b.IP.Unmap().String(), Port: b.Port, Status: b.Status, WAF: b.WAF})
	}
	if r.CTDown { // crt.sh gave no answer: the names earlier scans listed were scanned in place of its names (INV-27)
		c.NotChecked = append(c.NotChecked, exposure.NotCheckedRow{Kind: "ct", Text: exposure.NotCTDown(r.KnownNames)})
	}
	for _, p := range r.Ports {
		// M2-7 (review r1 M1): the surface scan names a port from its number (surface's port list); only a product its GET read
		// identifies it. nmap -sV, when it runs on the address, overrides this (exposure identifyPorts).
		ident := exposure.IdentPort
		if p.Product != "" {
			ident = exposure.IdentProbed
		}
		c.Ports = append(c.Ports, exposure.PortRow{IP: p.IP.String(), Port: p.Port, Service: p.Service, Product: p.Product, Ident: ident,
			CertNames: p.CertNames, Title: p.Title, Server: p.Server, Location: p.Location, HTTP: p.HTTP})
	}
	for _, a := range r.Admin {
		risk := "warn"
		if a.Danger {
			risk = "danger"
		}
		c.AdminPanels = append(c.AdminPanels, exposure.AdminRow{URL: a.URL, Product: a.Product, IP: a.IP.String(), Port: a.Port, Risk: risk})
	}
	for _, x := range r.Certs {
		c.Certs = append(c.Certs, exposure.CertRow{Host: x.Host, Issuer: x.Issuer, ExpiresAt: x.NotAfter.UTC().Format(time.RFC3339)})
	}
	return c
}
