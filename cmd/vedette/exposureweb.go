package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"time"

	corerun "github.com/knt048/vedette/core/run"
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/host/api"
	hostclient "github.com/knt048/vedette/host/client"
	"github.com/knt048/vedette/modules/exposure"
)

// exposureWebScan is exposure's WebScanner over vedette-host's zap.baseline (S-EXP-2, exposure INV-24): ZAP's passive
// baseline in a one-shot container whose only way out is the page's address and port. exposureService sets it as cfg.Web. The host
// pins ZAP to page.IP and refuses a non-public address; ownership is checked once, when the scan starts, not here. The report comes back by a second read, at most MaxWebReport bytes.
//
// Every reason the step did not run that holds for the other pages too is a sentence for the page: an *exposure.NotNeeded when there
// is nothing for ZAP to do (no host helper on this install, the target's settings skip every web path), an *exposure.NotRun when it
// should have run (an older host helper, ZAP busy or still cleaning up, its image still downloading, the network isolation could not
// be set up); a run that failed on this page (ZAP without a report, the host's time limit) is a plain error, which exposure logs and shows as a failure.
type exposureWebScan struct {
	host zapHost // nil: no vedette-host on this install
}

// ExcludesPaths says the host's ZAP leaves a target's web paths to skip out of both passes (exposure.PathExcluder): the host builds
// the excludes of its plan from api.ZapSettings.SkipPaths, and an older host refuses the field (the page fails, nothing is sent).
func (exposureWebScan) ExcludesPaths() bool { return true }

// zapSettingsOf is what the host is told of t's deep-scan settings for one page (nil when they narrow nothing): the web paths to
// skip; for the active pass with the disruptive rules, the class the run does not allow (no_dos, no_change), and gentle.
func zapSettingsOf(t exposure.ScanTarget, active, disruptive bool) *api.ZapSettings {
	st := api.ZapSettings{SkipPaths: slices.Clone(t.SkipPaths)}
	if active {
		st.Gentle = t.Gentle
		if disruptive {
			st.NoDoS, st.NoChange = !t.Mode.DoS, !t.Mode.Change
		}
	}
	if len(st.SkipPaths) == 0 && !st.Gentle && !st.NoDoS && !st.NoChange {
		return nil
	}
	return &st
}

// zapPathsRefused is why the host would refuse the web paths to skip of a target, "" when it takes them: "/" alone would leave out
// the page itself, and a domain's address that is also an IP target adds up both targets' paths, which can pass the host's limit.
// Each path is one exposure validated as the host does (the characters and the length are the same rule).
func zapPathsRefused(paths []string) string {
	switch {
	case slices.Contains(paths, "/"):
		return webPathsAll
	case len(paths) > api.ZapMaxSkipPaths:
		return fmt.Sprintf(webPathsMany, len(paths), api.ZapMaxSkipPaths)
	}
	return ""
}

// zapHost is what the scan needs of the host client (*hostclient.Client).
type zapHost interface {
	ZapBaseline(ctx context.Context, args api.ZapBaselineArgs, requestID, actor string) (api.Run, error)
	ZapActive(ctx context.Context, args api.ZapActiveArgs, requestID, actor string) (api.Run, error)
	ZapStop(ctx context.Context, args api.ZapStopArgs, requestID, actor string) (api.Run, error)
	DownloadZapReport(ctx context.Context, reportID string) (io.ReadCloser, int64, error)
}

// zapActor is the host's actor label of the ZAP runs of a scan user started,
// exposure:<e-mail> when the e-mail is in the host's actor alphabet, else exposure:u-<16 hex of its SHA-256>,, so a person whose
// address has a "+" tag or is long is still labelled as one person.
func zapActor(user string) string {
	if hostActorRE.MatchString(user) {
		return "exposure:" + user
	}
	if user == "" {
		return "exposure"
	}
	sum := sha256.Sum256([]byte(user))
	return "exposure:u-" + hex.EncodeToString(sum[:8])
}

// zapPreparer is the host client's zap.prepare: the ZAP image fetched ahead of the first scan.
type zapPreparer interface {
	ZapPrepare(ctx context.Context, requestID, actor string) (api.Run, error)
}

var _ exposure.ImagePreparer = exposureWebScan{}

// PrepareImage is exposure's ImagePreparer: zap.prepare, which starts the download of the ZAP image on the host when it is not on the
// box (and answers at once). Without vedette-host there is nothing to fetch.
func (w exposureWebScan) PrepareImage(ctx context.Context) error {
	p, ok := w.host.(zapPreparer)
	if w.host == nil || !ok {
		return nil
	}
	id, err := newUUID()
	if err != nil {
		return err
	}
	run, err := p.ZapPrepare(ctx, id, "exposure")
	switch {
	case err != nil:
		return fmt.Errorf("exposure: zap.prepare: %w", err)
	case run.Status != api.StatusSucceeded:
		code := "command_failed"
		if run.Error != nil {
			code = run.Error.Code
		}
		return fmt.Errorf("exposure: zap.prepare %s: %s", run.Status, code)
	}
	return nil
}

// zapStopWait bounds zap.stop after a run exposure gave up on: the host cancels it and removes its container before it answers.
const zapStopWait = 3 * time.Minute

var _ exposure.ActiveWebScanner = exposureWebScan{}

// The reasons exposure shows after "Passive web scan (ZAP) did not run: ".
const (
	webNoHost     = "this install has no host helper (vedette-host), which runs ZAP's container: the passive web scan needs the appliance install."
	webBusy       = "a passive web scan was still running on this box (possibly this scan's previous page). Scan again later."
	webCleaningUp = "the box is still cleaning up an earlier passive web scan (its container could not be removed yet; the box log has the reason). Scan again later."
	webPulling    = "the ZAP image (about 1.2 GB) is still downloading to this box; it will run in the next scan."
	webPullFailed = "the download of the ZAP image from ghcr.io failed (the box may not reach ghcr.io, or its disk is full); the box is trying again, and the web scan will run in the next scan once it is there. The box log has the reason."
	webFence      = "the box could not set up the network fence that keeps ZAP to this one address and port, so ZAP was not started. The box log has the reason."
	webOldHost    = "the box's host helper (vedette-host) is older than this version of Vedette. Update the box, then scan again."
	// The web paths to skip of the target's settings, which ZAP cannot run with.
	webPathsAll  = "this target's settings skip every web path (/), so ZAP was not sent to it."
	webPathsMany = "this target's settings, with those of the box's IP target, skip %d web paths, more than the %d one web scan takes, so ZAP was not sent to it."
)

var hostActorRE = regexp.MustCompile(`^[a-zA-Z0-9_.@-]{1,54}$`)

func (w exposureWebScan) Baseline(ctx context.Context, t exposure.ScanTarget, page exposure.WebPage) (exposure.WebScan, error) {
	out, err := w.run(ctx, t, page, false, false)
	return out.scan, err
}

// Active is exposure's ActiveWebScanner over zap.active: the same page, args and checks as Baseline, and the disruptive rules when the
// step's mode allows them (exposure sets t.Mode.Disruptive only in a scan a person started). A run exposure gives
// up on (its time, or the scan was stopped) is stopped on the host (zap.stop) before this returns, so no ZAP outlives its scan.
func (w exposureWebScan) Active(ctx context.Context, t exposure.ScanTarget, page exposure.WebPage) (exposure.WebScan, error) {
	out, err := w.run(ctx, t, page, true, false)
	return out.scan, err
}

var _ exposure.CombinedWebScanner = exposureWebScan{}

// Combined is exposure's CombinedWebScanner over zap.active with passive: one ZAP run for both scans of the page. A host older than the field refuses the args before it starts anything: that is
// exposure.ErrNoCombined, and the step runs Baseline and Active one after the other as before.
func (w exposureWebScan) Combined(ctx context.Context, t exposure.ScanTarget, page exposure.WebPage) (passive, active exposure.WebScan, activeErr, err error) {
	out, err := w.run(ctx, t, page, true, true)
	if err != nil {
		return exposure.WebScan{}, exposure.WebScan{}, nil, err
	}
	// the passive report was written after the AJAX spider: it read the pages the AJAX spider found too
	passive = exposure.WebScan{Report: out.passive, BeforeAjax: out.beforeAjax}
	setAjax(&passive, out)
	return passive, out.scan, out.activeErr, nil
}

// zapRunOut is what one run gave: the report (the active one of an active run), and of a run with its passive pass the passive
// report and why its active part ended without a report (nil: it did not).
type zapRunOut struct {
	scan      exposure.WebScan
	passive   []byte
	activeErr error
	// ajax and mem are what became of the AJAX spider of an active run (exposure.WebScan.Ajax) and the memory the host read; beforeAjax
	// is the passive report written before it (a run with its passive pass whose AJAX spider ran).
	ajax       string
	mem        [4]int64 // MemAvailableMB, MemTotalMB, AjaxMinAvailableMB, AjaxMinTotalMB
	beforeAjax []byte
	// guard and guardSkipped are what the run's link guard did (exposure.WebScan.Guard): one guard for both reports of a run
	guard        string
	guardSkipped []exposure.WebGuardSkip
}

// setAjax writes what became of the AJAX spider, and what the run's link guard did, into a scan of the run.
func setAjax(s *exposure.WebScan, out zapRunOut) {
	s.Ajax = out.ajax
	s.MemAvailableMB, s.MemTotalMB, s.AjaxMinAvailableMB, s.AjaxMinTotalMB = out.mem[0], out.mem[1], out.mem[2], out.mem[3]
	s.Guard, s.GuardSkipped = out.guard, out.guardSkipped
}

// zapGuardOf is the host's word for its link guard in exposure's, and the URLs it left out; "" for anything else (an older host).
func zapGuardOf(v string, skipped []api.ZapGuardSkip) (string, []exposure.WebGuardSkip) {
	g := map[string]string{api.ZapGuardArmed: exposure.GuardArmed, api.ZapGuardFailed: exposure.GuardFailed, api.ZapGuardError: exposure.GuardError,
		api.ZapGuardOverflow: exposure.GuardOverflow, api.ZapGuardIncomplete: exposure.GuardIncomplete}[v]
	var out []exposure.WebGuardSkip
	for _, s := range skipped {
		out = append(out, exposure.WebGuardSkip{Path: s.Path, Word: s.Word, Partial: s.Partial})
	}
	return g, out
}

// zapAjaxOf is the host's word for the AJAX spider in exposure's; "" for anything else (not asked, or a value it does not know).
func zapAjaxOf(v string) string {
	switch v {
	case api.ZapAjaxRan:
		return exposure.AjaxRan
	case api.ZapAjaxMemory:
		return exposure.AjaxMemory
	case api.ZapAjaxNoURLs:
		return exposure.AjaxNoURLs
	}
	return ""
}

// zapArgsOf is the host args of one page of target t.
func (w exposureWebScan) zapArgsOf(t exposure.ScanTarget, page exposure.WebPage) (api.ZapBaselineArgs, error) {
	args := api.ZapBaselineArgs{URL: page.URL, Host: page.Host, IP: page.IP.String(), Port: page.Port}
	switch t.Kind {
	case exposure.KindIP:
		args.Kind = api.ZapKindIP
	case exposure.KindDomain:
		args.Kind, args.Domain = api.ZapKindDomain, t.Value
	default:
		return args, fmt.Errorf("exposure web scan: target kind %q", t.Kind)
	}
	return args, nil
}

// run is one ZAP run of one page on the host: the passive baseline, the active scan, or both in one run (combined).
func (w exposureWebScan) run(ctx context.Context, t exposure.ScanTarget, page exposure.WebPage, active, combined bool) (zapRunOut, error) {
	if w.host == nil {
		return zapRunOut{}, &exposure.NotNeeded{Reason: webNoHost}
	}
	if why := zapPathsRefused(t.SkipPaths); why != "" { // the host would refuse them: nothing is sent, and the reason is the settings
		return zapRunOut{}, &exposure.NotNeeded{Reason: why}
	}
	args, err := w.zapArgsOf(t, page)
	if err != nil {
		return zapRunOut{}, err
	}
	id, err := newUUID()
	if err != nil {
		return zapRunOut{}, err
	}
	actor := zapActor(t.User)
	var run api.Run
	sentSettings := false // the page went with the target's deep-scan settings (api.ZapSettings), which an older host refuses
	if active {
		// A page that posts forms and is not gentle asks for the AJAX spider (exposure INV-24a): the host runs it when the box has the
		// memory, and says so. It ships with the host of the same release; a refusal of it is not read as an older host (that would
		// hide a refusal of the page itself).
		aa := api.ZapActiveArgs{ZapBaselineArgs: args, Disruptive: t.Mode.WebDisruptive(), Ajax: t.WebAjax()}
		aa.Settings = zapSettingsOf(t, true, aa.Disruptive)
		sentSettings = aa.Settings != nil
		if combined {
			aa.Passive = true
		}
		run, err = w.host.ZapActive(ctx, aa, id, actor)
	} else {
		args.Settings = zapSettingsOf(t, false, false)
		sentSettings = args.Settings != nil
		run, err = w.host.ZapBaseline(ctx, args, id, actor)
	}
	if err != nil {
		var he *hostclient.Error
		switch {
		case ctx.Err() != nil: // exposure's limit of the page, or the run was stopped: ZAP is stopped on the host, and exposure tells the two apart
			w.stop(ctx, id, actor)
			return zapRunOut{}, ctx.Err()
		case combined && errors.As(err, &he) && (he.Code == api.CodeUnknownCommand || he.Code == api.CodeInvalidArgs):
			// a host older than passive refuses the args: nothing started, the step runs both
			// scans one after the other, and the baseline and the active scan then say what an older host refuses of the rest
			return zapRunOut{}, exposure.ErrNoCombined
		case errors.As(err, &he) && (he.Code == api.CodeUnknownCommand ||
			he.Code == api.CodeInvalidArgs && sentSettings): // an older host refuses settings it does not know
			return zapRunOut{}, &exposure.NotRun{Reason: webOldHost}
		}
		return zapRunOut{}, err
	}
	if run.Status != api.StatusSucceeded {
		code, msg := "command_failed", ""
		if run.Error != nil {
			code, msg = run.Error.Code, run.Error.Message // the host's own fixed text (exit code and what it means), for the box log
		}
		if why := webReason(code); why != "" { // ZAP is on but could not run now (busy, cleaning up, its image still downloading): the run says so
			return zapRunOut{}, &exposure.NotRun{Reason: why, Cause: corerun.CauseEngineUnavailable}
		}
		if msg != "" {
			code += ": " + msg
		}
		return zapRunOut{}, fmt.Errorf("exposure web scan: %s %s: %s", run.Command, run.Status, code)
	}
	var reportID string
	cut := false
	var disruptiveRules, roughRules, skippedRules, rules []string
	var out zapRunOut
	if active {
		res, err := hostclient.ResultOf[api.ZapActiveResult](run)
		if err != nil {
			return zapRunOut{}, err
		}
		reportID, cut = res.ReportID, res.CutShort
		out.ajax = zapAjaxOf(res.Ajax)
		out.guard, out.guardSkipped = zapGuardOf(res.Guard, res.GuardSkipped)
		out.mem = [4]int64{max(res.MemAvailableMB, 0), max(res.MemTotalMB, 0), max(res.AjaxMinAvailableMB, 0), max(res.AjaxMinTotalMB, 0)}
		if combined {
			if res.PassiveReportID == "" { // a run asked for its passive pass without its report: nothing of the page is known
				return zapRunOut{}, errors.New("exposure web scan: the host's run came without its passive report")
			}
			if out.passive, err = w.readReport(ctx, res.PassiveReportID); err != nil {
				return zapRunOut{}, err
			}
			if out.ajax == exposure.AjaxRan && res.PassivePreReportID != "" { // unread: nil, and exposure marks every passive alert
				out.beforeAjax, _ = w.readReport(ctx, res.PassivePreReportID)
			}
			for _, r := range res.Rules {
				rules = append(rules, strconv.Itoa(r))
			}
			switch {
			case res.ActiveFailed == api.CodeZapTimedOut:
				out.activeErr = exposure.ErrActiveTimedOut
			case res.ActiveFailed != "":
				out.activeErr = fmt.Errorf("exposure web scan: %s: the active part ended without its report (%s)", run.Command, clipCode(res.ActiveFailed))
			case reportID == "":
				out.activeErr = fmt.Errorf("exposure web scan: %s: the active part came without its report", run.Command)
			}
		}
		for _, r := range res.DisruptiveRules {
			disruptiveRules = append(disruptiveRules, strconv.Itoa(r))
		}
		for _, r := range res.SkippedRules {
			skippedRules = append(skippedRules, strconv.Itoa(r))
		}
		for _, r := range res.RoughRules {
			roughRules = append(roughRules, strconv.Itoa(r))
		}
	} else {
		res, err := hostclient.ResultOf[api.ZapBaselineResult](run)
		if err != nil {
			return zapRunOut{}, err
		}
		reportID = res.ReportID
		out.guard, out.guardSkipped = zapGuardOf(res.Guard, res.GuardSkipped)
	}
	if out.activeErr != nil {
		return out, nil
	}
	b, err := w.readReport(ctx, reportID)
	if err != nil {
		if combined { // the passive report stands; the active one could not be read
			out.activeErr = err
			return out, nil
		}
		return zapRunOut{}, err
	}
	out.scan = exposure.WebScan{Report: b, CutShort: cut, DisruptiveRules: disruptiveRules, RoughRules: roughRules, SkippedRules: skippedRules, Rules: rules}
	setAjax(&out.scan, out)
	return out, nil
}

// readReport reads the report reportID the host keeps, at most one byte over exposure.MaxWebReport: ParseZAPReport then refuses a
// report that is too big instead of reading a cut one.
func (w exposureWebScan) readReport(ctx context.Context, reportID string) ([]byte, error) {
	body, _, err := w.host.DownloadZapReport(ctx, reportID)
	if err != nil {
		return nil, fmt.Errorf("exposure web scan: reading the report: %w", err)
	}
	defer func() { _ = body.Close() }()
	b, err := io.ReadAll(io.LimitReader(body, exposure.MaxWebReport+1))
	if err != nil {
		return nil, fmt.Errorf("exposure web scan: reading the report: %w", err)
	}
	return b, nil
}

// stop stops the ZAP run of request runID on the host when exposure gave up on it (the scan was stopped, or the page's time ran
// out): the host cancels that run and removes its container and fence before it answers, or, when the run has not started yet,
// keeps the stop so it never starts. A run of another scan is left alone. A failure is logged by the host and cleaned up by its next
// run; it never holds the scan.
func (w exposureWebScan) stop(ctx context.Context, runID, actor string) {
	id, err := newUUID()
	if err != nil {
		return
	}
	sctx, cancel := context.WithTimeout(store.Detach(ctx), zapStopWait)
	defer cancel()
	_, _ = w.host.ZapStop(sctx, api.ZapStopArgs{RequestID: runID}, id, actor)
}

// clipCode keeps an unknown code of the host short and printable.
func clipCode(code string) string {
	if len(code) > 40 || !hostActorRE.MatchString(code) {
		return "an unknown reason"
	}
	return code
}

// webReason is the sentence of a run that ended without a report for a reason that holds for the other pages too; "" for a failure
// of this page.
func webReason(code string) string {
	switch code {
	case api.CodeBusy:
		return webBusy
	case api.CodeZapCleaningUp:
		return webCleaningUp
	case api.CodeZapPulling:
		return webPulling
	case api.CodeZapPullFailed:
		return webPullFailed
	case api.CodeZapFenceFailed:
		return webFence
	}
	return ""
}

// exposureWebFor builds the scanner for exposureService: the host client when this install has vedette-host.
func exposureWebFor(d deps) exposureWebScan {
	var w exposureWebScan
	if d.HostSocket != "" {
		c := hostclient.New(d.HostSocket)
		w.host = c
	}
	return w
}
