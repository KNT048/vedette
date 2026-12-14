package api

import "strings"

// zap.baseline (docs/specs/host-api.md §6.15): ZAP's passive baseline scan of one page of a verified exposure target, in a
// one-shot container on the network vedette-zap whose only way out is the one address and port of the page.

// CmdZapBaseline is the name of the command.
const CmdZapBaseline = "zap.baseline"

// CmdZapActive is ZAP's active scan of one page (§6.15a): the same page, checks, fence and container as zap.baseline, with ZAP's
// Automation Framework plan the host writes itself (one context anchored to the page's scheme, host and port, a bounded spider, the
// active scan rules of the host's rule split). Disruptive turns on the rules that may crash a service or change data heavily, and
// form posting; the host takes it only for an IP target (kind ip).
const CmdZapActive = "zap.active"

// CmdZapStop stops one ZAP run (zap.baseline or zap.active), named by the request id it was sent with (ZapStopArgs): when it runs,
// its context is cancelled, the container removed and proven gone, and the fence deleted, before the command answers; when it has
// not started yet, the host remembers the stop and that run refuses to start. A run of another request id is left alone.
const CmdZapStop = "zap.stop"

// CmdZapPrepare (no args) makes sure the ZAP image is on the box: when it is not and no download runs, the host starts its download
// by digest in the background (as zap.baseline does on first need) and answers at once (ZapPrepareResult). Core sends it when the
// External exposure module is switched on and at its own start with the module on (after an install or an update), so the first
// scan does not find the image missing.
const CmdZapPrepare = "zap.prepare"

// The states of the ZAP image in ZapPrepareResult.
const (
	ZapImageReady   = "ready"   // the image is on the box
	ZapImagePulling = "pulling" // its download runs (started now, or earlier)
)

// Kinds of the target a page belongs to (exposure's target kinds).
const (
	ZapKindIP     = "ip"
	ZapKindDomain = "domain"
)

// Refusal and failure codes of zap.baseline (spec §6.15).
const (
	// CodeZapPulling: the ZAP image is not on the box; the host started its download (or one is running). Ask again later.
	CodeZapPulling = "zap_image_pulling"
	// CodeZapPullFailed: the last download of the ZAP image failed; the next call tries again.
	CodeZapPullFailed = "zap_image_pull_failed"
	// CodeZapCleaningUp: an earlier run's container could not be proven gone yet, so its fence is kept and no new run starts.
	CodeZapCleaningUp = "zap_cleaning_up"
	// CodeZapFenceFailed: the network vedette-zap or its egress rule could not be set up and proven, so ZAP was not started.
	CodeZapFenceFailed = "zap_fence_failed"
	// CodeZapFailed: ZAP ran but did not end with a report (exit 3 or another code, or no report file), or the host could not
	// prepare the run's work folder.
	CodeZapFailed = "zap_failed"
	// CodeZapTimedOut: ZAP did not finish within the host's bound; the container was removed.
	CodeZapTimedOut = "zap_timed_out"
	// CodeZapReportTooLarge: the report is bigger than MaxZapReport.
	CodeZapReportTooLarge = "zap_report_too_large"
	// CodeZapReportUnknown: GET /v1/zap/{id}/content of a report the host no longer keeps.
	CodeZapReportUnknown = "zap_report_unknown"
	// CodeZapStopped: zap.stop stopped this run; the container was removed.
	CodeZapStopped = "zap_stopped"
)

// MaxZapReport is the largest report the host keeps and serves (exposure.MaxWebReport).
const MaxZapReport = 4 << 20

// The limits of ZapSettings.SkipPaths (exposure's own limits of a target's web paths to skip).
const (
	ZapMaxSkipPaths   = 20
	ZapMaxSkipPathLen = 200
)

// What the link guard of a ZAP run did (ZapBaselineResult.Guard, ZapActiveResult.Guard): the plan's context stays locked until
// the guard passed its own test (armed); an error in the guard, the guard stopping (ZAP disables a script whose call fails), or more
// URLs to leave out than it keeps locks it or ends it (error, overflow); a guard that never armed left the run's requests to the
// page's first ones (failed); armed, but some of the URLs it left out could not be named (incomplete: core closes nothing of the
// page). Empty: a host older than the guard.
const (
	ZapGuardArmed      = "armed"
	ZapGuardFailed     = "failed"
	ZapGuardError      = "error"
	ZapGuardOverflow   = "overflow"
	ZapGuardIncomplete = "incomplete"
)

// The limits of the URLs a run's link guard left out (ZapGuardSkip).
const (
	ZapMaxGuardSkips   = 200
	ZapMaxGuardPathLen = 300
)

// ZapGuardURLWords are the words that, as a whole word anywhere in a URL's path or query, keep ZAP from requesting it (core reads
// them too: an issue seen at a path with one was not looked at again). Fewer than the labels' (the AJAX spider's words): an address
// names an article or a product ("clear", "drop" in a title), a label names an action. Measured on the URLs Common Crawl fetched
// from 63 sites of every size: 9 of 14,935 (0.06%) have one.
var ZapGuardURLWords = []string{
	"delete", "remove", "reset", "drop", "destroy", "purge", "erase", "wipe", "truncate", "uninstall", "reboot", "shutdown",
	"logout", "logoff", "signout",
}

// ZapGuardSkip is a URL of the page's own origin that the link guard kept ZAP from requesting, because its label or its address has
// Word (one of the guard's words): Path is the URL's escaped path, with "?" and its query when it has one (the characters of a path
// to skip, and ? & = +). Partial: the path is the root or the scanned page, which stays scanned; only a destructive form's
// submission to it was blocked (an attack of that form did not run).
type ZapGuardSkip struct {
	Path    string `json:"path"`
	Word    string `json:"word"`
	Partial bool   `json:"partial,omitempty"`
}

// ZapGuardPathOK says path is a URL path the link guard may name: it starts with "/", at most ZapMaxGuardPathLen characters of
// letters, digits and - . _ ~ % ! & ' , ; = : @ / ? +.
func ZapGuardPathOK(path string) bool {
	if !strings.HasPrefix(path, "/") || len(path) > ZapMaxGuardPathLen {
		return false
	}
	for _, r := range path {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("-._~%!&',;=:@/?+", r)) {
			return false
		}
	}
	return true
}

// ZapBaselineArgs are the args of zap.baseline. URL is http(s)://Host[:Port]/; IP is the public IPv4 address ZAP is pinned to and
// Port its TCP port. Kind ip: Host is the IP itself. Kind domain: Host is
// Domain or a name under it, pinned to IP.
type ZapBaselineArgs struct {
	URL    string `json:"url"`
	Host   string `json:"host"`
	IP     string `json:"ip"`
	Port   int    `json:"port"`
	Kind   string `json:"kind"`
	Domain string `json:"domain,omitempty"`
	// Settings are the target's deep-scan settings (nil: none). They only narrow what the run does. A host older than the field
	// refuses the run (an unknown field): nothing is requested.
	Settings *ZapSettings `json:"settings,omitempty"`
}

// ZapSettings are a target's deep-scan settings as zap.baseline and zap.active take them. Each one only narrows the run.
type ZapSettings struct {
	// SkipPaths are URL path prefixes ZAP never requests (at most ZapMaxSkipPaths, each starting with "/", other than "/" alone, at
	// most ZapMaxSkipPathLen characters of a URL path: letters, digits and - . _ ~ % ! & ' , ; = : @ /). The host matches each one
	// literally as a prefix of the page's own origin, in any case: it builds the excludes of ZAP's context itself from the validated
	// prefixes. Every pass is an Automation Framework plan with those excludes after its fixed one, and the active pass leaves out the
	// rules that request fixed file names (ZAP does not apply the context's excludes to them), naming them in
	// ZapActiveResult.SkippedRules.
	SkipPaths []string `json:"skip_paths,omitempty"`
	// NoDoS and NoChange turn classes of the disruptive rules of zap.active off: NoDoS the denial-of-service rules, NoChange the rules
	// that may change data or make the server fetch something elsewhere, with form posting and SQL Injection's stronger payloads.
	// They never stand in for Disruptive; without the disruptive rules (and in zap.baseline, which
	// has none) they change nothing.
	NoDoS    bool `json:"no_dos,omitempty"`
	NoChange bool `json:"no_change,omitempty"`
	// Gentle runs zap.active's scan and its spider on one thread with 500 ms between requests (fixed in the host). zap.baseline's
	// spider runs on one thread anyway.
	Gentle bool `json:"gentle,omitempty"`
}

// ZapBaselineResult is the result of a zap.baseline that produced a report: ZAP's exit code (0 the plan succeeded, 1 a job error,
// 2 a job warning; a page the spider could not fetch is a failure, never a result) and the id of the report, served by GET /v1/zap/{report_id}/content until the next run or the next start of the host.
type ZapBaselineResult struct {
	ReportID string `json:"report_id"`
	Size     int64  `json:"size"`
	ExitCode int    `json:"exit_code"`
	// Guard is what the run's link guard did (ZapGuardArmed, ...), GuardSkipped the URLs it kept ZAP from requesting.
	Guard        string         `json:"guard,omitempty"`
	GuardSkipped []ZapGuardSkip `json:"guard_skipped,omitempty"`
}

// ZapActiveArgs are the args of zap.active: the page as in zap.baseline, and whether the disruptive rules run.
type ZapActiveArgs struct {
	ZapBaselineArgs
	// Disruptive runs the disruptive rules of the rule split (denial of service, and checks that may change data heavily) and lets the
	// spider post forms. Only for kind ip.
	// The host runs them as core asks.
	Disruptive bool `json:"disruptive,omitempty"`
	// Passive runs the page's passive pass in the same run: ZAP starts once and spiders once, its passive rules (as zap.baseline's)
	// read the pages the spider found, their report is written as soon as the passive rules are done (before the active scan starts)
	// and comes back as ZapActiveResult.PassiveReportID, also when the active part then ends without its report. A host older than
	// the field refuses the run (an unknown field): nothing is started, and core runs zap.baseline and zap.active one after the other.
	Passive bool `json:"passive,omitempty"`
	// Ajax runs ZAP's AJAX spider (headless Firefox in the same container) after the spider, so the links and requests a page's
	// scripts build are attacked too: it clicks links, buttons and form fields and types random values, never an element labelled
	// with a destructive word. The host runs it only when the spider posts forms (Disruptive without settings.no_change), on a page
	// that is not gentle, and when the box has the memory for it, checked right before the run (ZapActiveResult.Ajax). A host older
	// than the field refuses the run.
	Ajax bool `json:"ajax,omitempty"`
}

// The values of ZapActiveResult.Ajax.
const (
	ZapAjaxRan      = "ran"      // the AJAX spider ran and found at least one URL (ZAP's own line)
	ZapAjaxMemory   = "memory"   // not run: the box had too little memory (ZapActiveResult.MemAvailableMB and the thresholds)
	ZapAjaxSettings = "settings" // not run: forms are not posted, or the page is gentle (the memory is not read)
	ZapAjaxNoURLs   = "no_urls"  // in the plan, but ZAP did not say it found a URL (its browser did not load the page, or the run ended first)
	ZapAjaxOff      = "off"      // not asked for
)

// ZapActiveResult is the result of a zap.active that produced a report: the Automation Framework's exit code (0 no error or
// warning, 1 a job reported an error, 2 a warning) and the report as for zap.baseline. CutShort says the active scan reached its time
// limit (or was ended by ZAP) before it finished: the report holds what it found until then.
type ZapActiveResult struct {
	ReportID string `json:"report_id"`
	Size     int64  `json:"size"`
	ExitCode int    `json:"exit_code"`
	CutShort bool   `json:"cut_short"`
	// DisruptiveRules are the ZAP plugin ids of the host's rule split that a run without Disruptive does not run as a run with it
	// does (the disruptive rules, and SQL Injection, whose stronger payloads need Disruptive): an alert of one of them found with
	// Disruptive is closed by core only after another run with Disruptive. The same list for every run of a host version.
	DisruptiveRules []int `json:"disruptive_rules"`
	// RoughRules are the rules of DisruptiveRules that run only with Disruptive (SQL Injection, whose stronger payloads alone need it, is
	// not one): an alert of one of them is closed by core only after a run with Disruptive whatever it was stored with, so an alert
	// stored before its rule joined the class (the time-based SQL injection rules) is not closed by a run that never ran the rule.
	RoughRules []int `json:"rough_rules,omitempty"`
	// SkippedRules are the ZAP plugin ids of the rule split that this page did not run, or ran with weaker payloads, because of the
	// settings of the run (ZapSettings) where the same run without them would have: core closes no issue of one of them with this
	// page.
	SkippedRules []int `json:"skipped_rules,omitempty"`
	// Guard and GuardSkipped are what the run's link guard did, as in ZapBaselineResult: one guard for both reports of a run with
	// Passive.
	Guard        string         `json:"guard,omitempty"`
	GuardSkipped []ZapGuardSkip `json:"guard_skipped,omitempty"`
	// PassiveReportID and PassiveSize are the report of the passive pass of a run with Passive (served like ReportID). Such a run that
	// kept it answers succeeded even when its active part ended without a report: ActiveFailed then names why (CodeZapTimedOut,
	// CodeZapFailed, CodeZapReportTooLarge), ReportID is empty and CutShort is set.
	PassiveReportID string `json:"passive_report_id,omitempty"`
	PassiveSize     int64  `json:"passive_size,omitempty"`
	ActiveFailed    string `json:"active_failed,omitempty"`
	// Rules (a run with Passive only) are the ZAP plugin ids of the active rules the page's plan runs: the active report of such a
	// run also holds the alerts of the passive pass (one ZAP session), and core keeps only the alerts of these rules from it.
	Rules []int `json:"rules,omitempty"`
	// Ajax says what became of the AJAX spider (ZapAjaxRan, ZapAjaxMemory, ZapAjaxNoURLs, ZapAjaxOff). Only ZapAjaxRan is a run
	// whose pages include the AJAX spider's: an alert found by such a run is closed by core only after another one. The passive
	// report of a run with Passive is written after the AJAX spider, so the value holds for both reports.
	Ajax string `json:"ajax,omitempty"`
	// MemAvailableMB and MemTotalMB are the box's MemAvailable and MemTotal (MiB) the memory guard read right before the run, and
	// AjaxMinAvailableMB and AjaxMinTotalMB the least it runs the AJAX spider with; all 0 when the guard did not read the memory (not
	// asked, not allowed by the settings, or unreadable).
	MemAvailableMB     int64 `json:"mem_available_mb,omitempty"`
	MemTotalMB         int64 `json:"mem_total_mb,omitempty"`
	AjaxMinAvailableMB int64 `json:"ajax_min_available_mb,omitempty"`
	AjaxMinTotalMB     int64 `json:"ajax_min_total_mb,omitempty"`
	// PassivePreReportID and PassivePreSize (a run with Passive whose AJAX spider was in the plan) are the passive report of the
	// regular spider's pages, written before the browser started: core marks as found with the AJAX spider only the passive alerts
	// that are not in it. Empty when that report could not be kept.
	PassivePreReportID string `json:"passive_pre_report_id,omitempty"`
	PassivePreSize     int64  `json:"passive_pre_size,omitempty"`
}

// ZapStopArgs are the args of zap.stop: the X-Request-Id (a UUID v4) of the zap.baseline or zap.active run to stop.
type ZapStopArgs struct {
	RequestID string `json:"request_id"`
}

// ZapStopResult says whether zap.stop found the run running and stopped it (false: the run had not started, and will refuse to, or
// had already ended).
type ZapStopResult struct {
	Stopped bool `json:"stopped"`
}

// ZapPrepareResult is the state of the ZAP image after zap.prepare: ZapImageReady or ZapImagePulling, and LastError the reason the
// previous download failed ("" when none; a new download has started).
type ZapPrepareResult struct {
	State     string `json:"state"`
	LastError string `json:"last_error,omitempty"`
}
