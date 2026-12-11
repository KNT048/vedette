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
	corerun "github.com/knt048/vedette/core/run"
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/modules/exposure"
	"github.com/knt048/vedette/modules/scan"
	"github.com/knt048/vedette/modules/scan/nucleiargv"
	"github.com/knt048/vedette/modules/scan/nucleiout"
	"github.com/knt048/vedette/modules/scan/pack"
	sensoractive "github.com/knt048/vedette/modules/sensor-active"
)

// exposureTemplateScan is exposure's TemplateScanner (S-EXP-2, exposure INV-23): the safe nuclei templates of the
// exploited CVEs matched on a port of the public address of the target, run by the scan container's worker through sensor-active
// (Service.RunNuclei: each job a template_scan run of the nuclei lane, which waits its turn there) with scope own_ip.
// exposureService sets it as cfg.Templates; the commitment sentence of NoticeVersion 2026-11-14 (K-4) names "safe checks for known
// exploited vulnerabilities", and PRIVACY flow 9 says what is sent.
//
// The worker's grammar is the fence: nucleiargv's own_ip grammar (one public IPv4, the job's port, 5 requests a second) and the
// own_ip mark of each template in its own index and its own read of each template file (pack.OwnIPText). Ownership is checked once,
// when the scan starts. No argv goes over the wire.
//
// Templates come only from the verified pack core plans with (content/nucleipack, the index of the image; the worker refuses a job
// planned for another pack): the template of each CVE of a job (pack.ForCVE; in the KEV pack its id is the CVE id), none chosen by
// tag, and only one the pack marks own_ip (pack.Template.OwnIP: http GET or HEAD only, no body, no credential, no command).
// A CVE whose template is not marked gets a "not run on a public IP" line. Each template is a row of the probe log, with its real
// id, before its run is handed out (LEGAL §3), and is completed with its outcome after.
type exposureTemplateScan struct {
	on     func() bool                 // sensor-active is on: it runs the scan container
	pack   func() (*pack.Index, error) // the pack core plans with
	run    func(ctx context.Context, r sensoractive.NucleiRequest) (nucleiout.Outcome, error)
	probes func(ctx context.Context, ps []scan.ExternalProbe) error // the scan module's probe log
	log    *slog.Logger
	budget *stepBudget // the step's bound, shared by its jobs (set by ScanTemplates)
}

// stepBudget is the bound of a template step shared by its nuclei jobs: each job gets what the jobs before it left, as its
// NucleiRequest.Timeout, and uses it up from when nuclei is granted to it (never its wait in the queue).
type stepBudget struct {
	mu   sync.Mutex
	left time.Duration
}

// share is the bound of the next job (0 or less: none is left) and ctx for it; done, once the job returned, takes the time it ran
// from the budget.
func (b *stepBudget) share(ctx context.Context) (jctx context.Context, left time.Duration, done func()) {
	b.mu.Lock()
	left = b.left
	b.mu.Unlock()
	var mu sync.Mutex
	var at time.Time
	jctx = withEngineWait(ctx, func() {
		mu.Lock()
		at = time.Now()
		mu.Unlock()
	})
	return jctx, left, func() {
		mu.Lock()
		defer mu.Unlock()
		if !at.IsZero() {
			b.mu.Lock()
			b.left -= time.Since(at)
			b.mu.Unlock()
		}
	}
}

// The reasons exposure shows after "Safe templates for exploited vulnerabilities did not run: ".
const (
	templatesOff     = "the Active discovery module is off, so the scan container does not run them. An admin can turn it on in Settings, Modules."
	templatesNoWork  = "the scan container is not available (it has not reported, or it has no nuclei or template pack). Settings, Sensors says why."
	templatesWaited  = "the scan container's nuclei did not get to them in 4 hours of other scans. Scan again later."
	templatesStopped = "the scan was stopped: the Active discovery module was turned off."
	// templatesJobStopped: the nuclei job alone was stopped (on the runs page, or the device or the scan settings changed).
	templatesJobStopped = "the scanner's job was stopped before it finished. Scan again."
	templatesOld        = "the scan container is older than the rest of Vedette and cannot run them on a public IP. Update the box, then scan again."
	templatesRefused    = "the scan container refused the job; it may be older than the rest of Vedette. Update the box, then scan again."
	templatesPack       = "the scan container holds another template pack than this version of Vedette. Update the box, then scan again."
	templatesBadPack    = "the scan container's template pack failed its integrity check, so nothing was sent. Settings, Sensors says why."
	templatesNoLog      = "the probe log could not be written, and nothing is sent without it."
	templatesFailed     = "they failed. The box log has the error."

	// notRunKEV and notRunFull are the lines of templates a finished run printed nothing for (review r1 M1): nuclei did not run them;
	// their probe-log rows have the result not_run (kf-scan item 5).
	notRunKEV  = "Safe templates for exploited vulnerabilities on port %d: nuclei printed no result for %d of %d, so they did not run (%s)."
	notRunFull = "Deep templates on port %d: nuclei printed no result for %d of %d templates sent to it, so they did not run."
)

// templateRun is one nuclei job: at most nucleiargv.MaxTemplates templates on one port, or nucleiargv.MaxFullTemplates for a full
// run (depth full, the disruptive set too when disruptive).
type templateRun struct {
	port       int
	target     nucleiargv.Target
	tmpls      []pack.Template
	disruptive bool
	gentle     bool // a full run at the gentle speed of the target's settings (nucleiargv.GentleFullRate)
}

// ScanTemplates runs the jobs within the step's bound (exposure.StepBound, else exposure.TemplatesTimeout), shared by its nuclei jobs
// and counted only while nuclei runs them (stepBudget): the wait in nuclei's queue never counts, and the step's note shows the job's
// place in line while it waits. The bound ending the run is context.DeadlineExceeded (sensoractive.ErrBoundEnded).
func (a exposureTemplateScan) ScanTemplates(ctx context.Context, t exposure.ScanTarget, ip netip.Addr, jobs []exposure.TemplateJob) (exposure.TemplateScan, error) {
	if a.on != nil && !a.on() {
		return exposure.TemplateScan{}, &exposure.NotNeeded{Reason: templatesOff}
	}
	if a.run == nil {
		return exposure.TemplateScan{}, &exposure.NotRun{Reason: templatesNoWork}
	}
	bound := exposure.TemplatesTimeout
	if b, ok := exposure.StepBound(ctx); ok {
		bound = b
	}
	a.budget = &stepBudget{left: bound}
	ix, err := a.pack()
	if err != nil {
		return exposure.TemplateScan{}, err
	}
	return a.scanFull(ctx, t, ip, ix, jobs)
}

func namesOf(ids []string) string {
	if len(ids) > 6 {
		return strings.Join(ids[:6], ", ") + fmt.Sprintf(" and %d more", len(ids)-6)
	}
	return strings.Join(ids, ", ")
}

// send is one run, in this order: the probe rows with the real template ids (obligation 2, LEGAL §3), the job, the results with their
// CVE (obligation 3), the probe rows completed, with the parsed lines of the run too (the matcher names of the technologies templates).
// silent are the templates nuclei printed nothing for (not run, review r1 M1).
func (a exposureTemplateScan) send(ctx context.Context, ip netip.Addr, ix *pack.Index, r templateRun) (res []exposure.TemplateResult, got nucleiout.Outcome, silent []string, err error) {
	if ctx.Err() != nil {
		return nil, nucleiout.Outcome{}, nil, ctx.Err()
	}
	jctx, left, done := ctx, time.Duration(0), func() {}
	if a.budget != nil {
		if jctx, left, done = a.budget.share(ctx); left <= 0 { // the jobs before it used the step's bound: nothing is logged or sent
			return nil, nucleiout.Outcome{}, nil, sensoractive.ErrBoundEnded
		}
	}
	rate, depth, what := nucleiargv.FullRate, nucleiargv.DepthFull, "own IP, deep scan, testing terms accepted"
	if r.gentle {
		rate = nucleiargv.GentleFullRate
	}
	if r.disruptive {
		what += ", disruptive checks"
	}
	request := func(tp pack.Template) string {
		return fmt.Sprintf("nuclei %s to %s (%s, at most %d requests a second): %s", tp.ID, r.target.Input(), what, rate, tp.Request)
	}
	rows := make([]scan.ExternalProbe, len(r.tmpls))
	ids := make([]string, len(r.tmpls))
	for i, tp := range r.tmpls {
		ids[i] = tp.ID
		rows[i] = scan.ExternalProbe{ID: store.NewID("tp"), IP: ip.String(), Label: fmt.Sprintf("%s:%d", ip, r.port), Template: tp.ID,
			Request: request(tp), RunID: exposure.RunIDOf(ctx)}
	}
	if err := a.probes(ctx, rows); err != nil {
		if ctx.Err() != nil {
			return nil, nucleiout.Outcome{}, nil, ctx.Err()
		}
		a.log.ErrorContext(ctx, "exposure: writing the probe log of the safe templates failed", "ip", ip.String(), "error", err)
		return nil, nucleiout.Outcome{}, nil, &exposure.NotRun{Reason: templatesNoLog}
	}
	got, err = a.run(jctx, sensoractive.NucleiRequest{PackVersion: ix.Version, PackSHA256: ix.SHA256, Templates: ids,
		Targets: []nucleiargv.Target{r.target}, Rate: rate, MaxHostErrors: nucleiargv.HostErrors(depth, rate), Scope: nucleiargv.ScopeOwnIP,
		Depth: depth, Disruptive: r.disruptive, Timeout: left})
	done()
	if err != nil && ctx.Err() == nil && refusedBeforeSending(err) { // kf-scan item 5: nothing was sent; the rows say refused
		for i := range rows {
			rows[i].Result = scan.ProbeRefused
		}
		if perr := a.probes(store.Detach(ctx), rows); perr != nil {
			a.log.WarnContext(ctx, "exposure: completing the probe log of the safe templates failed", "ip", ip.String(), "error", perr)
		}
	}
	if err != nil {
		return nil, nucleiout.Outcome{}, nil, templatesErr(ctx, err, a.on != nil && !a.on())
	}
	res = outcomes(r, got)
	if sk := got.Skipped; sk.Lines > 0 { // lines that cannot be a result of the job were skipped, the run is kept
		a.log.WarnContext(ctx, "exposure: nuclei printed lines that cannot be a result of the job; skipped, the run is kept", "ip", ip.String(), "port", r.port,
			"lines", sk.Lines, "matched", sk.Matched, "template", sk.Template, "host", sk.Host, "skipped_port", sk.Port)
		for i := range rows {
			if slices.Contains(sk.MatchedTemplates, rows[i].Template) { // review r2 M3: first, so the cut never drops it
				rows[i].Request = nucleiout.AppendNote(rows[i].Request, " ["+nucleiout.InconclusiveNote+"]", probeRequestMax)
			}
			if slices.Contains(sk.Templates, rows[i].Template) { // after the request, cut to the row (review r1 L7)
				rows[i].Request = nucleiout.AppendNote(rows[i].Request, sk.Note(), probeRequestMax)
			}
		}
	}
	// With -ms nuclei prints a line for every template it executes (a failure line when nothing matched), so a
	// template of a finished run with no line and no unreachable target (outcomes gives it no result) was not run: dropped at load or
	// not parsed. Its probe row has the result not_run (scan migration 0007, kf-scan item 5), and the caller adds a "Not checked"
	// line (it stays in Sent: it was logged and handed to nuclei). "No match reported" is only a template nuclei says it ran.
	for i := range rows {
		rows[i].Result = ""
		ran := false
		for _, x := range res {
			if x.Template == rows[i].Template {
				ran = true
				rows[i].Result = map[string]string{exposure.OutcomeMatched: "matched", exposure.OutcomeNoMatch: "not_matched"}[x.Outcome]
			}
		}
		if !ran {
			silent = append(silent, rows[i].Template)
			rows[i].Result = scan.ProbeNotRun
			if got.Skipped.MoreTemplates > 0 { // review r2 L5: it may be one of the templates past the cap Skipped names
				rows[i].Request = nucleiout.AppendNote(rows[i].Request, nucleiout.OverCapNote, probeRequestMax)
			}
		}
	}
	if len(silent) > 0 {
		a.log.WarnContext(ctx, "exposure: nuclei printed nothing for templates of a finished run, so they did not run", "ip", ip.String(), "port", r.port, "not_run", len(silent), "of", len(rows))
	}
	if err := a.probes(store.Detach(ctx), rows); err != nil { // the rows stay "sent, no answer": the results still count
		a.log.WarnContext(ctx, "exposure: completing the probe log of the safe templates failed", "ip", ip.String(), "error", err)
	}
	return res, got, silent, nil
}

// refusedBeforeSending says the job never reached the target: the scan worker refused it (an invalid job).
func refusedBeforeSending(err error) bool {
	return errors.Is(err, sensoractive.ErrWorkerRefused)
}

// outcomes reads a run's parsed lines (nucleiout already kept only the job's templates and target, fail closed) into one result per
// template: matched when a line matched, error when a line carries an error or the address stopped answering before the template
// printed a line, no_match when it printed lines and none matched. A template without a line and an address that kept answering
// has no result (nuclei did not run it): exposure says "no result" for its CVE. Every result of a run whose address nuclei gave up
// carries GaveUp: a device that answered some templates and then died leaves no-match lines that look like answers.
func outcomes(r templateRun, o nucleiout.Outcome) []exposure.TemplateResult {
	unreachable := slices.ContainsFunc(o.HostErrors, func(h nucleiout.HostError) bool { return h.Unreachable }) ||
		len(nucleiout.GaveUp(o.Results, o.Skipped)) > 0 // nuclei gave the address up itself (a refused or reset connection counts there)
	var out []exposure.TemplateResult
	for _, tp := range r.tmpls {
		seen, matched, failed, elsewhere := false, false, false, false
		for _, l := range o.Results {
			if l.Template == tp.ID {
				seen, matched, failed = true, matched || l.Matched, failed || l.Error != ""
			}
		}
		outcome := exposure.OutcomeNoMatch
		switch {
		case matched:
			outcome = exposure.OutcomeMatched
		case failed || !seen && unreachable:
			outcome = exposure.OutcomeError
		case slices.Contains(o.Skipped.MatchedTemplates, tp.ID):
			// review r2 M3: a line said matched but could not be tied to this address: inconclusive, never "no match reported",
			// never a finding; the probe row says to check by hand
			outcome = exposure.OutcomeError
		case !seen && slices.Contains(o.Skipped.Templates, tp.ID):
			// review r1 M7: nuclei ran it (it printed lines), but every line named another address or none readable: "no match
			// reported", with the note on its probe row, never "not run"; those lines may carry an error (a host found unresponsive),
			// so it does not say the template found nothing on this port
			elsewhere = true
		case !seen:
			continue
		}
		// A run in which nuclei gave the port up: its lines do not say which templates were answered before that, so none of them
		// shows the port is clear (exposure's TemplatesCovered), whatever line it printed.
		res := exposure.TemplateResult{Port: r.port, Template: tp.ID, CVE: tp.CVE, Outcome: outcome, Elsewhere: elsewhere, GaveUp: unreachable}
		res.Name, res.Severity = tp.Name, tp.Severity // a result shows the template's name and severity, from the pack index
		out = append(out, res)
	}
	return out
}

// templatesErr maps what sensor-active said to what exposure shows: each listed reason is work that should have run (*NotRun), the
// module turned off under the job (off) is not needed any more; a job stopped on its own is work that should have run. A stop by ctx stays a context error and the step's bound
// (sensoractive.ErrBoundEnded) a context.DeadlineExceeded; everything not listed is a failure exposure logs and shows without its text.
func templatesErr(ctx context.Context, err error, off bool) error {
	reason, cause := "", corerun.CauseEngineUnavailable
	switch {
	case ctx.Err() != nil:
		return ctx.Err()
	case errors.Is(err, sensoractive.ErrBoundEnded):
		return err
	case errors.Is(err, sensoractive.ErrStopped) && off:
		return &exposure.NotNeeded{Reason: templatesStopped}
	case errors.Is(err, sensoractive.ErrStopped): // the job alone was stopped: it should have run
		reason = templatesJobStopped
	case errors.Is(err, sensoractive.ErrWaitedTooLong):
		reason, cause = templatesWaited, corerun.CauseWaitedTooLong
	case errors.Is(err, sensoractive.ErrOwnIPUnsupported), errors.Is(err, sensoractive.ErrNucleiFullUnsupported): // A worker without full gets no full job
		reason = templatesOld
	case errors.Is(err, sensoractive.ErrPackMismatch):
		reason = templatesPack
	case errors.Is(err, sensoractive.ErrPackInvalid):
		reason = templatesBadPack
	case errors.Is(err, sensoractive.ErrScannerUnavailable):
		reason = templatesNoWork
	case errors.Is(err, sensoractive.ErrWorkerRefused):
		reason = templatesRefused
	default:
		return err
	}
	return &exposure.NotRun{Reason: reason, Cause: cause}
}

// probeRequestMax is what scan_probe.request keeps (modules/scan/external.go clips the request there).
const probeRequestMax = 300

// exposureTemplatesFor builds the scanner for exposureService.
func exposureTemplatesFor(d deps) exposureTemplateScan {
	a := exposureTemplateScan{
		on:   func() bool { return d.Reg == nil || d.Reg.Enabled("sensor-active") },
		pack: nucleipack.Index,
		probes: func(ctx context.Context, ps []scan.ExternalProbe) error {
			return scanService(d).RecordExternalProbes(ctx, ps)
		},
		log: d.Log,
	}
	if a.log == nil {
		a.log = slog.New(slog.DiscardHandler)
	}
	if d.SensorDispatcher != nil { // each job waits its turn in sensor-active's nuclei lane
		a.run = func(ctx context.Context, r sensoractive.NucleiRequest) (nucleiout.Outcome, error) {
			svc, err := sensorActiveService(ctx, d) // built once per database; it keeps ctx's values, never its end
			if err != nil {
				return nucleiout.Outcome{}, err
			}
			return svc.RunNuclei(ctx, r)
		}
	}
	return a
}
