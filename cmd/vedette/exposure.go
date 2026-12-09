package main

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/knt048/vedette/core/auth"
	"github.com/knt048/vedette/core/domainfence"
	"github.com/knt048/vedette/core/jobs"
	"github.com/knt048/vedette/core/store"
	hostclient "github.com/knt048/vedette/host/client"
	"github.com/knt048/vedette/modules/exposure"
	"github.com/knt048/vedette/modules/findings"
	"github.com/knt048/vedette/modules/notify"
)

// exposureTestConfig is a seam for the end-to-end box (cmd/vedette/e2eexposure_test.go, #263): a test binary sets it to swap the
// prober, the resolver and the scan runner for loopback fakes. It is nil in the production binary, which keeps the real ones.
var exposureTestConfig func(*exposure.Config)

var (
	exposureMu       sync.Mutex
	exposureServices = map[*store.DB]*exposure.Service{}
)

// exposureService builds the exposure service once per database, so the handlers and the auto-detect job share it
// (and its one-detection-at-a-time lock). The box finds its public IP through three public services fixed in code;
// events go to deps.Bus. The scan itself is the scan module's runner (scanRunner) behind exposure's own switch:
// it needs only this module on, not the Vulnerability scans module.
func exposureService(d deps) *exposure.Service {
	exposureMu.Lock()
	defer exposureMu.Unlock()
	if s := exposureServices[d.DB]; s != nil {
		return s
	}
	prober, err := exposure.NewPublicServiceProber(nil, nil, 0)
	if err != nil { // the addresses are constants of the package: a programming error, caught at start-up
		panic("vedette: " + err.Error())
	}
	// The system resolver; a domain's ownership check also asks the zone's own name servers when its cached answer proves nothing
	cfg := exposure.Config{DB: d.DB, Audit: d.Audit, Resolver: domainfence.NewSystemResolver(), Prober: prober, Runner: scanRunner(d), Log: d.Log, Clock: d.Clock}
	// A snapshot's day and the times in the API's messages are those of the organization's time zone (Settings › General)
	cfg.Zone = orgLocationAt(d)
	if d.Auth != nil { // The first scan of a target records the commitment only for an administrator with two-step sign-in
		cfg.TwoStep = exposureTwoStep(d.Auth)
	}
	if d.Inventory != nil && d.Findings != nil { // a nil service would only fail at the first read
		g := exposureGateway{inv: d.Inventory, fnd: d.Findings}
		if d.HostSocket != "" {
			g.state = &cachedNetState{r: hostclient.New(d.HostSocket), ttl: exposureNetTTL, now: d.Clock}
		}
		cfg.Gateway, cfg.Appliances = g, g
	}
	if d.Bus != nil { // a nil *events.Bus inside the interface would not compare equal to nil
		cfg.Publisher = d.Bus
	}
	cfg.Runs = d.Runs // a scan is a run of the box's run manager: queued in the database, one at a time in its lane
	// Each target's scan schedule is a shared schedule (core/schedule, exposure.target:<id>): its ticker queues the scan as a run, inside
	// the scan window unless the schedule says otherwise. What a scan finds new (a newly open port, a new issue) goes to the admins' alert
	// channels through notify's system notice path, with a link to the target when the box knows its own address; newNotify is read at
	// send time.
	cfg.Schedules = d.Schedules
	cfg.Alert = exposureAlert(d)
	// A target whose deep-scan settings ask for it gets each scan's report by email, to the recipients of the email alert channel,
	// through notify's report mail (the same path as the weekly report; PRIVACY flow 5). newNotify is read at send time.
	cfg.ReportMail = func(ctx context.Context, m exposure.ReportMail) (int, error) {
		n, err := newNotify(&d).SendReportToChannel(ctx, notify.ReportMail{Title: m.Title, What: m.What, Action: m.Action, Items: m.Items, Path: m.Path})
		switch {
		case err == nil:
			return n, nil
		case errors.Is(err, notify.ErrEmailNotReady), errors.Is(err, notify.ErrModuleOff):
			return 0, errors.New("the email alert channel is not set up or is turned off (Settings, Alert channels)")
		}
		return 0, errors.New(strings.TrimPrefix(err.Error(), "notify: report: ")) // a fixed text, at most an SMTP status
	}
	cfg.Exploited = exploitedCVEs(d) // only an issue that carries a CVE exploited in the wild alerts at once; the rest is in the daily summary
	// S-EXP-2 (INV-19, INV-20): identified services are compared with exploited CVEs when a snapshot is read. cfg.Services is
	// the scan container's nmap -sV on a proven IP target, or an address of a proven domain (sensor-active ScanExternal). The
	// commitment sentence of NoticeVersion 2026-11-14 (K-4) already names service identification; PRIVACY flow 9, Settings ->
	// Privacy and the nmap row of THIRD_PARTY_NOTICES say what is sent. Ownership is exposure's gate when the scan starts.
	cfg.Services = exposureServicesFor(d)
	// INV-23: the exploited CVEs matched on a port are checked with their safe nuclei templates by the scan container,
	// scope own_ip (one public target), each template in the scan module's probe log first. Named by the same commitment sentence (K-4).
	cfg.Templates, cfg.Probes = exposureTemplatesFor(d), exposureProbeLog{d: d}
	clock := d.Clock
	if clock == nil {
		clock = time.Now
	}
	m := exposureMatcher{now: clock}
	m.vulns, m.catalogue = exposureFeeds(d)
	if d.Inventory != nil {
		m.catalog = d.Inventory.KevKeysByCPE
	}
	cfg.Matcher = m
	cfg.Web = exposureWebFor(d)          // INV-24: ZAP's passive baseline through vedette-host's zap.baseline
	cfg.Liveness = exposureLivenessFor() // a TCP connect to the ports seen open, before each engine step of a scan
	// INV-25: OpenVAS (Greenbone CE) through vedette-host's greenbone.* commands, off until an administrator enables it.
	// DataDir is the disk preflight's filesystem. privacyFacts.GreenboneEnabled (flow 16) reads this same service (review r2).
	cfg.Greenbone, cfg.DataDir = exposureGreenboneFor(d), d.DataDir
	// INV-44: before a port a scan found open counts as the target's, plain TCP connects to never-routed addresses (RFC 5737) say
	// whether the box's own network answers it for any destination. PRIVACY flow 9 says what they are.
	cfg.Path = newExposurePath()
	if exposureTestConfig != nil {
		exposureTestConfig(&cfg)
	}
	svc, err := exposure.NewService(cfg)
	if err != nil { // only a missing dependency: a programming error in serve
		panic("vedette: " + err.Error())
	}
	exposureServices[d.DB] = svc
	if d.Reg != nil { // INV-18: switching the module off stops the scan that runs (SYS-5); the registry's goroutine must not wait for it
		d.Reg.OnChange(func(id string, enabled bool) {
			if id == exposure.ModuleID {
				svc.ModuleSwitched(enabled)
			}
		})
	}
	return svc
}

// exposureAtStart gives every target its scan schedule (before the schedules' ticker starts), and starts OpenVAS again when an
// administrator had it enabled and the module is on: without it the first scan after a restart or an update of the box finds it "still
// starting" and skips it. The module switch does the same (exposure's ModuleSwitched).
func exposureAtStart(ctx context.Context, d deps) {
	svc := exposureService(d)
	// every target has its scan schedule before the schedules' ticker starts (targets stored before schedules were shared get the default)
	if err := svc.EnsureSchedules(ctx); err != nil {
		d.Log.ErrorContext(ctx, "exposure: the targets' scan schedules", "error", err)
	}
	if d.Reg == nil || d.Reg.Enabled(exposure.ModuleID) {
		svc.GreenboneAtStart(ctx)
		go svc.PrepareEngines(ctx) // ZAP's image after an install or an update, so the first scan does not find it missing
	}
}

// exposureJobs is the Jobs func of the exposure entry in wiredModules.
func exposureJobs(d deps) []jobs.Job { return exposure.Jobs(exposureService(d)) }

// exposureTwoStep says how a user meets two-step sign-in for the first Scan now of a target: Vedette's own method, or "sso"
// for an account made by an SSO sign-in, whose MFA the identity provider owns (Vedette two-step cannot be turned on for it).
func exposureTwoStep(a *auth.Service) exposure.TwoStep {
	return func(ctx context.Context, userID string) (string, error) {
		u, err := a.GetUser(ctx, userID)
		if err != nil {
			return "", err
		}
		if u.TwofaMethod == "" && u.SSO {
			return "sso", nil
		}
		return u.TwofaMethod, nil
	}
}

// exposureAlert sends what a scan found new on a target through notify (an incident-kind notice). Without the notify module there is no
// channel to send to: the rows are on the target's page.
func exposureAlert(d deps) func(ctx context.Context, a exposure.Alert) error {
	return func(ctx context.Context, a exposure.Alert) error {
		sev := notify.Medium
		switch a.Severity {
		case exposure.AlertCritical:
			sev = notify.Critical
		case exposure.AlertHigh:
			sev = notify.High
		}
		clock := d.Clock
		if clock == nil {
			clock = time.Now
		}
		n := notify.Notice{ID: a.ID, Kind: notify.KindIncident, Severity: sev, Title: a.Title, What: a.Text, At: clock()}
		if d.BaseURL != nil {
			if base := strings.TrimRight(d.BaseURL(), "/"); base != "" {
				n.Link = base + "/exposure/" + url.PathEscape(a.TargetID)
			}
		}
		err := newNotify(&d).Publish(ctx, n)
		if errors.Is(err, notify.ErrModuleOff) {
			return nil
		}
		return err
	}
}

// publicExploited is findings' HomeSources.Public: exposure's open issues that name an exploited CVE, read at every call of Home's
// overview, as findings states them (findings imports no exposure). nil while the exposure module is off: Home says so.
func publicExploited(d deps) func(ctx context.Context) (*findings.PublicExploited, error) {
	return func(ctx context.Context) (*findings.PublicExploited, error) {
		if d.Reg != nil && !d.Reg.Enabled(exposure.ModuleID) {
			return nil, nil
		}
		v, err := exposureService(d).ExploitedIssues(ctx)
		if err != nil {
			return nil, err
		}
		out := &findings.PublicExploited{Exploited: v.Total, Strong: v.Strong, Items: []findings.PublicIssue{}}
		for _, x := range v.Items[:min(len(v.Items), findings.PublicTop)] {
			out.Items = append(out.Items, findings.PublicIssue{IssueID: x.IssueID, Target: findings.PublicTarget(x.Target), Host: x.Host, Port: x.Port,
				CVEs: x.CVEs, Title: x.Title, Severity: x.Severity, Basis: x.Basis, Backport: x.Backport, QoD: x.QoD, Strong: x.Strong,
				Ransomware: x.Ransomware, Product: x.Product, Version: x.Version, FixedIn: x.FixedIn, FirstSeen: x.FirstSeen, LastSeen: x.LastSeen})
		}
		return out, nil
	}
}
