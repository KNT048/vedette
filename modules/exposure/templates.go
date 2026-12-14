package exposure

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/knt048/vedette/core/store"
)

// Safe checks for exploited vulnerabilities on the services identified on the box's own public IP (S-EXP-2, CONTRACT INV-23).
// After service identification and the comparison with the CISA list, the CVEs that matched a
// service are handed to a TemplateScanner (nuclei with the safe template set, in the scan container, owned by another module) for
// that port only. A template that matches turns the row's basis into "confirmed by template"; nothing else ever does.

// Limits and wording of the template step.
const (
	// TemplatesPerJob is the most CVE ids (so the most templates) one job carries; the scanner runs at most this many for it.
	TemplatesPerJob = 32
	// TemplateRPS is the request rate a job asks for; the scanner never goes above it (the safe set).
	TemplateRPS = 5
	// ScopeOwnIP is the only scope a job has: the box's own verified public IP, the address and port of the job and nothing else.
	ScopeOwnIP = "own_ip"
	// TemplatesTimeout bounds the step, like ServicesTimeout.
	TemplatesTimeout = 5 * time.Minute

	maxTemplateJobs  = 64
	maxTemplateRows  = 128 // per service: TemplatesPerJob x 4 jobs; matched results are kept first
	maxTemplatesLn   = 6   // template ids named in the "what was checked" line
	maxTemplateNotes = 8   // "Not checked" lines a scanner may add

	// NotSetUpTemplates is the line of every scan of an IP while no TemplateScanner is wired.
	NotSetUpTemplates = "Not checked: safe exploited-vulnerability templates are not set up on this box yet."
	notTemplatesNoSvc = "Safe templates for exploited vulnerabilities did not run: no services were identified."
	// notTemplatesNoIdent replaces notTemplatesNoSvc when identification itself did not complete: no claim about services.
	notTemplatesNoIdent = "Safe templates for exploited vulnerabilities did not run: service identification did not run or did not finish."
	notTemplatesNoCmp   = "Safe templates for exploited vulnerabilities did not run: the identified services could not be compared with the list of exploited vulnerabilities."
	notTemplatesNoLog   = "Safe templates for exploited vulnerabilities did not run: the probe log could not be written, and nothing is sent without it."
	notTemplatesFail    = "Safe templates for exploited vulnerabilities failed, so no service was confirmed by them. The box log has the error."
	notTemplatesSlow    = "Safe templates for exploited vulnerabilities did not finish within 5 minutes, so the ones that had not finished are not reported."
)

// The template step of a Full scan (testing terms accepted). Every identified port gets a job of
// DepthFull, CVE-matched or not; the scanner runs nuclei's own automatic scan there (the technologies templates, then the deep
// templates of what they found, the generic ones and the KEV templates of the port's CVEs) at FullTemplateRPS, and the step is
// bounded by FullTemplatesTimeout instead of TemplatesTimeout. A deep result may have no CVE: it keeps the template's name and
// severity (TemplateRow.Name, Severity) for the page.
const (
	DepthFull = "full"
	// FullTemplateRPS is the rate of a full job (nucleiargv.FullRate; cmd/vedette holds them equal).
	FullTemplateRPS = 20
	// FullTemplatesPerPort is the most templates a full job runs on one web port (the scanner keeps to it, cmd/vedette).
	FullTemplatesPerPort = 4000
	// fullWebPort and fullOtherPort are the time a full job may take on a web port and on any other: 4000 templates at 1.5 requests
	// each (the pack's measured average is 1.3 to 1.5) at 20 a second is 300 s, plus 20 runs of 200 templates at about 15 s each to
	// hand out and start (the own-IP check, nuclei loading its templates) is 300 s more; another port runs at most a few hundred
	// network templates in one or two runs. fullTemplatesCap bounds the whole step, like GreenboneTimeout.
	fullWebPort      = 10 * time.Minute
	fullOtherPort    = 2 * time.Minute
	fullTemplatesCap = 90 * time.Minute
)

// GentleTemplateScale is how many times longer a full job's templates take at the gentle speed (nucleiargv.TimeScale of its gentle
// rate; cmd/vedette holds them equal). The step stays within fullTemplatesCap: a gentle step reaches it sooner and says so.
const GentleTemplateScale = 5

// FullTemplatesTimeout is the bound of the template step of a Full scan: the time of each port of the jobs, at most fullTemplatesCap.
func FullTemplatesTimeout(jobs []TemplateJob) time.Duration {
	seen := map[int]bool{}
	var d time.Duration
	for _, j := range jobs {
		if seen[j.Port] {
			continue
		}
		seen[j.Port] = true
		if j.Scheme != "" {
			d += fullWebPort
		} else {
			d += fullOtherPort
		}
	}
	return min(d, fullTemplatesCap)
}

// The wording of a Full scan's template step.
const (
	fullHead = "Deep templates (nuclei, testing terms accepted, at most %d requests a second, own IP only)"
	// notFullSlow is the line of a Full step that ran out of its bound (%s: "40 minutes").
	notFullSlow = "Deep templates did not finish within %s, so the ones that had not finished are not reported."
)

// minutes says a whole number of minutes.
func minutes(d time.Duration) string { return plural(int(d/time.Minute), "minute") }

// The outcomes of one template on one service.
const (
	OutcomeMatched = "matched"
	OutcomeNoMatch = "no_match"
	OutcomeError   = "error"
)

type (
	// TemplateJob is what the scanner is asked to check on one open port of the box's own IP: the exploited CVEs the comparison
	// matched there. The scanner runs the safe template of each of those CVEs that has one (at most TemplatesPerJob) and nothing
	// else: no template is chosen by tag, severity or banner words. Scheme is "http", "https" or "" (a service that is not web: the scanner decides or skips). Host
	// is the IP itself: never a name. Scope is always ScopeOwnIP and RPS at most TemplateRPS.
	TemplateJob struct {
		Port   int      `json:"port"`
		Scheme string   `json:"scheme"`
		Host   string   `json:"host"`
		CVEs   []string `json:"cves"`
		Scope  string   `json:"scope"`
		RPS    int      `json:"rps"`
		// Depth is DepthFull in a Full scan (then CVEs may be empty and RPS is FullTemplateRPS); Service,
		// Product and CPE are what identification read on the port, from which the scanner takes the product tags.
		Depth   string `json:"depth,omitempty"`
		Service string `json:"service,omitempty"`
		Product string `json:"product,omitempty"`
		CPE     string `json:"cpe,omitempty"`
	}
	// TemplateResult is what one template did on one port. CVE is the CVE the template is for (always one the job asked about).
	// It came from the scan container, so it is untrusted: sanitizeTemplateResults limits it.
	TemplateResult struct {
		Port     int
		Template string
		CVE      string
		Outcome  string // OutcomeMatched, OutcomeNoMatch or OutcomeError
		// A deep result (job of DepthFull) may have no CVE, or a CVE the job did not ask about; Name and
		// Severity are the template's (from the pack index, never from nuclei's output).
		Name     string
		Severity string
		// Elsewhere: every line nuclei printed for the template named another address or port, or none that could be read (a line
		// that may carry an error, such as a host found unresponsive). It is shown as no match reported, but it does not say the
		// template found nothing on this port, so it never makes an earlier issue of it gone (TemplatesCovered).
		Elsewhere bool
		// GaveUp: nuclei gave the port up as unresponsive in the run that printed this result (it stopped sending there). Its lines
		// do not say which templates got an answer before that, so a no-match result of such a run is shown as it was printed but
		// never makes an earlier issue of it gone (TemplatesCovered), and the scan says so.
		GaveUp bool
	}
	// TemplateScan is the answer of one ScanTemplates: a result per template that ran. A CVE the scanner has no safe template
	// for has no result, which is not an error.
	TemplateScan struct {
		Results []TemplateResult
		// Sent are the ids of the templates the scanner logged and sent (one id per template, whatever its outcome).
		Sent []string
		// NotChecked are sentences for "Not checked" from the scanner: the CVEs whose template may not run on a public IP,
		// and a run that failed or did not finish after earlier ones were kept. At most maxTemplateNotes, each cut to maxLineText.
		NotChecked []string
	}
	// TemplateRow is a TemplateResult as a service row keeps it.
	TemplateRow struct {
		IP       string `json:"ip"`
		Port     int    `json:"port"`
		CVE      string `json:"cve"`
		Template string `json:"template"`
		Outcome  string `json:"outcome"`
		// Set on a deep row (Full scan): the template's name and severity (info, low, medium,
		// high, critical, unknown). CVE is "" when the template is not about one (an exposed .git, an admin panel).
		Name     string `json:"name,omitempty"`
		Severity string `json:"severity,omitempty"`
	}
	// TemplateProbe is one request-to-be of the template step, for the probe log (LEGAL §3: target, time, template id).
	TemplateProbe struct {
		ID       string
		IP       string
		Label    string
		Template string
		Request  string
	}
)

// TemplateScanner runs safe nuclei templates for exploited CVEs on the box's own verified public IP (S-EXP-2). The scan calls it
// after service identification, only for an IP target that passed the gate of that run (INV-1, INV-13, the commitment sentence),
// only for the ports of jobs, and only after every probe is in the probe log. ip is that target. The implementation
// keeps its own fences (scope own_ip, the worker checks again that ip is the box's own egress, at most TemplateRPS requests a
// second, no template that sends a credential or changes anything). A call that could not run for a reason
// the page may show returns *NotNeeded or *NotRun. The step's bound comes with ctx (StepBound), counted from when nuclei is granted to
// the call; a call it ended returns context.DeadlineExceeded.
//
// Obligations of the implementation (LEGAL §3): (1) it re-runs the gate exactly as the service scanner does (ScannableIP with
// the actor ScanTarget.User) right before sending; (2) it resolves each CVE of a job to its template id in the verified index and
// writes a probe-log row with that template id, the target and the time BEFORE it sends the template, and returns the ids it sent
// in TemplateScan.Sent (exposure keeps them in the "what was checked" list); exposure's own pre-call rows name the CVEs planned,
// not templates sent; (3) it fills TemplateResult.CVE.
type TemplateScanner interface {
	ScanTemplates(ctx context.Context, t ScanTarget, ip netip.Addr, jobs []TemplateJob) (TemplateScan, error)
}

// ProbeLog keeps the probe log of the scan module (scan INV-7, 90 days). RecordTemplateProbes must have written the rows when it
// returns without an error; the step sends nothing when it fails.
type ProbeLog interface {
	RecordTemplateProbes(ctx context.Context, probes []TemplateProbe) error
}

var (
	cveID      = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,7}$`)
	templateID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
)

// runTemplates is the template step of a scan of an IP, after service identification (INV-23). Only a stop of the run ends the scan
// here; every other outcome is a line of what was checked or not checked, and the rest of the result is kept.
func (s *Service) runTemplates(ctx context.Context, st ScanTarget, ip netip.Addr, c Content) (Content, error) {
	runStepsOf(ctx).start(ctx, stepKeyNuclei) // nil inside the step of one of a domain's addresses
	if s.cfg.Templates == nil {
		c.NotChecked = append(c.NotChecked, NotCheckedRow{Kind: "templates", Text: NotSetUpTemplates})
		return c, nil
	}
	if len(c.Services) == 0 {
		text := notTemplatesNoSvc
		if gap, _ := identificationIncomplete(c); gap {
			text = notTemplatesNoIdent
		}
		c.NotChecked = append(c.NotChecked, NotCheckedRow{Kind: "templates", Text: text})
		return c, nil
	}
	if s.cfg.Matcher == nil {
		c.NotChecked = append(c.NotChecked, NotCheckedRow{Kind: "templates", Text: notTemplatesNoCmp})
		return c, nil
	}
	m, err := s.cfg.Matcher.Match(ctx, c.Services)
	if err != nil {
		if ctx.Err() != nil {
			return c, err
		}
		c.NotChecked = append(c.NotChecked, NotCheckedRow{Kind: "templates", Text: notTemplatesNoCmp})
		return c, nil
	}
	jobs, skipped := buildJobs(ip, c.Services, m.Vulns, c.Ports)
	if st.Mode.Full { // every identified port, CVE-matched or not
		jobs, skipped = buildFullJobs(ip, c.Services, m.Vulns, c.Ports)
	}
	switch {
	case skipped > 0 && st.Mode.Full: // buildFullJobs counts ports
		c.NotChecked = append(c.NotChecked, NotCheckedRow{Kind: "templates", Text: fmt.Sprintf("Deep templates: %s not scanned, over the limit of %d jobs a scan.", map[bool]string{true: "1 port was", false: fmt.Sprintf("%d ports were", skipped)}[skipped == 1], maxTemplateJobs)})
	case skipped > 0:
		c.NotChecked = append(c.NotChecked, NotCheckedRow{Kind: "templates", Text: fmt.Sprintf("Safe templates for exploited vulnerabilities: %s were not run, over the limit of %d jobs a scan.", plural(skipped, "exploited CVE"), maxTemplateJobs)})
	}
	// INV-31: the shared speed only lowers each job's rate; a block that cannot be read sends nothing
	sf, err := s.safety(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return c, ctx.Err()
		}
		s.cfg.Log.ErrorContext(ctx, "exposure: reading the shared safety settings failed", "target", st.Value, "error", err)
		c.NotChecked = append(c.NotChecked, NotCheckedRow{Kind: "templates", Text: notSafetyRead})
		return c, nil
	}
	if ip.IsValid() && sf.excluded(ip) { // excluded while the scan ran: nothing more goes to it
		c.NotChecked = append(c.NotChecked, NotCheckedRow{Kind: "templates", Text: clipText(fmt.Sprintf(notDeepExcluded, ip), maxLineText)})
		return c, nil
	}
	for i := range jobs {
		jobs[i].RPS = sf.rps(jobs[i].RPS)
	}
	if len(jobs) == 0 {
		c.Checks = append(c.Checks, CheckRow{Kind: "templates", At: store.FormatTS(s.clock()),
			Text: "Safe templates for exploited vulnerabilities: none needed, no identified service matched an exploited CVE."})
		return c, nil
	}
	// The ports seen open earlier must still answer (probes.go): a port that stopped answering gets no template
	if !s.beforeEngine(ctx, st, &c, stepKeyNuclei, stepNameNuclei, "templates") {
		return c, nil
	}
	if kept := slices.DeleteFunc(slices.Clone(jobs), func(j TemplateJob) bool { return s.lostPort(ctx, ip.String(), j.Port) }); len(kept) < len(jobs) {
		jobs = kept
		if len(jobs) == 0 {
			c.NotChecked = append(c.NotChecked, NotCheckedRow{Kind: "templates", Text: clipText("Templates did not run. "+s.lostText(ctx, st, s.observerOf(ctx).lostOf()), maxLineText)})
			return c, nil
		}
	}
	if s.cfg.Probes == nil {
		c.NotChecked = append(c.NotChecked, NotCheckedRow{Kind: "templates", Text: notTemplatesNoLog})
		return c, nil
	}
	if err := s.cfg.Probes.RecordTemplateProbes(ctx, probesOf(ip, jobs)); err != nil { // LEGAL §3: logged before anything is sent
		if ctx.Err() != nil {
			return c, err
		}
		s.cfg.Log.ErrorContext(ctx, "exposure: writing the probe log of the template step failed", "target", st.Value, "error", err)
		c.NotChecked = append(c.NotChecked, NotCheckedRow{Kind: "templates", Text: notTemplatesNoLog})
		return c, nil
	}
	bound, slow := TemplatesTimeout, notTemplatesSlow
	if st.Mode.Full { // the bound of a Full step follows its ports, and its speed
		bound = FullTemplatesTimeout(jobs)
		if st.Gentle {
			bound = min(bound*GentleTemplateScale, fullTemplatesCap)
		}
		slow = fmt.Sprintf(notFullSlow, minutes(bound))
	}
	steps := stepsOf(ctx) // INV-30: each address the templates run on is a call of the nuclei step
	steps.begin(StepNuclei, st.Mode.Full)
	// The step's bound goes with the call: the scanner counts it from when nuclei is granted to it, never the wait in its queue.
	res, err := s.cfg.Templates.ScanTemplates(withStepBound(ctx, stepKeyNuclei, bound), st, ip, jobs)
	reason, cause, notRan := whyNot(err)
	switch {
	case err == nil:
		steps.end(StepNuclei, callRan, matched(res.Results), s.clock())
	case ctx.Err() != nil: // a stop of the run leaves the call open: the step reads as stopped
	case notRan: // nuclei did not run (the module off, the scan container away, the terms withdrawn): not a run
		steps.end(StepNuclei, callSkipped, 0, s.clock())
	default:
		steps.end(StepNuclei, callFailed, 0, s.clock())
	}
	switch {
	case err == nil:
		if why := unanswered(ip.String(), res.Results); why != "" { // nuclei's own sign that a port stopped answering while it ran
			incomplete(ctx, stepKeyNuclei, why)
		}
		rows, notKept := sanitizeTemplateResults(res.Results, jobs)
		c.Templates = templateRows(c.Services, ip, rows)
		covered := TemplatesCovered(ip, jobs, res)
		if c.wafWhy != "" && slices.ContainsFunc(jobs, func(j TemplateJob) bool { return blockedAt(c, ip.String(), j.Port) }) {
			// INV-48: a firewall answers the box with its block page there: what the templates found nothing of says nothing of the site
			covered = slices.DeleteFunc(covered, func(k string) bool {
				ipPort, _, _ := strings.Cut(k, "|")
				return slices.ContainsFunc(jobs, func(j TemplateJob) bool {
					return blockedAt(c, ip.String(), j.Port) && ipPort == portKey(ip.String(), j.Port)
				})
			})
			incomplete(ctx, stepKeyNuclei, c.wafWhy)
		}
		c.TemplatesRan = append(c.TemplatesRan, covered...)
		c.NotChecked = append(c.NotChecked, gaveUpLines(ip.String(), jobs, res.Results)...)
		line := templatesLine(jobs, rows, sentIDs(res.Sent), notKept)
		if st.Mode.Full {
			line = fullLine(jobs, rows, sentIDs(res.Sent))
		}
		c.Checks = append(c.Checks, CheckRow{Kind: "templates", At: store.FormatTS(s.clock()), Text: line})
		notes := res.NotChecked            // Why some CVEs have no result
		if len(notes) > maxTemplateNotes { // the last line says how many were left out
			notes = append(notes[:maxTemplateNotes-1:maxTemplateNotes-1], fmt.Sprintf("Safe templates for exploited vulnerabilities: and %d more lines like these.", len(notes)-maxTemplateNotes+1))
		}
		for _, n := range notes {
			c.NotChecked = append(c.NotChecked, NotCheckedRow{Kind: "templates", Text: clipText(n, maxLineText)})
		}
	case ctx.Err() != nil:
		return c, err
	case notRan:
		line := "Safe templates for exploited vulnerabilities did not run: " + clipText(reason, 200)
		c.NotChecked = append(c.NotChecked, NotCheckedRow{Kind: "templates", Text: line})
		notRunOn(ctx, stepKeyNuclei, cause, line) // they should have run: the step and the run say so
	case errors.Is(err, context.DeadlineExceeded): // the step's bound, counted from when nuclei was granted to it
		c.NotChecked = append(c.NotChecked, NotCheckedRow{Kind: "templates", Text: slow})
	default:
		s.cfg.Log.ErrorContext(ctx, "exposure: the safe templates failed", "target", st.Value, "error", err)
		c.NotChecked = append(c.NotChecked, NotCheckedRow{Kind: "templates", Text: notTemplatesFail})
	}
	return c, nil
}

// TemplatesCovered is where a template call's templates ran to the end and found nothing: "ip:port|template" of each result with the
// outcome no_match on a port of jobs. Only there does a template issue that is not reported again count as fixed. A matched result is
// a finding (its issue is reported again); an error, a template nuclei printed nothing for, a port whose run never went out (a later
// run that failed or ran out of time) and the templates a deep scan did not send (it fell back to the safe checks) have no such
// result, so they say nothing about what was found there before. Nor does a no-match result of a run in which nuclei gave the port up
// as unresponsive (GaveUp): it may have printed it for requests that got no answer.
func TemplatesCovered(ip netip.Addr, jobs []TemplateJob, res TemplateScan) []string {
	ports := map[int]bool{}
	for _, j := range jobs {
		ports[j.Port] = true
	}
	var out []string
	seen := map[string]bool{}
	for _, r := range res.Results {
		k := portKey(ip.String(), r.Port) + "|" + r.Template
		if r.Outcome != OutcomeNoMatch || r.Elsewhere || r.GaveUp || !ports[r.Port] || !templateID.MatchString(r.Template) || seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, k)
	}
	return out
}

// gaveUpLines are the "Not checked" lines of the ports of jobs nuclei gave up as unresponsive while their templates ran
// (TemplateResult.GaveUp): one per port with how many templates reported no match there, which TemplatesCovered does not take as
// clear. A result of a port no job named is the scanner's error, said by no line (TemplatesCovered drops it the same way).
func gaveUpLines(ip string, jobs []TemplateJob, res []TemplateResult) []NotCheckedRow {
	by := map[int]map[string]bool{}
	for _, r := range res {
		if r.GaveUp && r.Outcome == OutcomeNoMatch && !r.Elsewhere && slices.ContainsFunc(jobs, func(j TemplateJob) bool { return j.Port == r.Port }) {
			if by[r.Port] == nil {
				by[r.Port] = map[string]bool{}
			}
			by[r.Port][r.Template] = true
		}
	}
	ports := slices.Sorted(maps.Keys(by))
	out := make([]NotCheckedRow, 0, len(ports))
	for _, p := range ports {
		out = append(out, NotCheckedRow{Kind: "templates", Text: clipText(fmt.Sprintf("Templates on %s:%d: nuclei stopped sending to the port when it stopped answering, "+
			"so its no-match results (%s) do not show the port is clear; what was found there before stays open.", ip, p, plural(len(by[p]), "template")), maxLineText)})
	}
	return out
}

// buildJobs makes the jobs of a scan: one or more per port that has an exploited CVE, none for any other port, each with at most
// TemplatesPerJob CVEs. Ports come from the freshly identified services, never from a port an earlier scan saw (INV-22: kept rows are
// not probed).
func buildJobs(ip netip.Addr, services []ServiceRow, vulns []VulnRow, seen []PortRow) (jobs []TemplateJob, skipped int) {
	byPort := map[int][]string{}
	for _, v := range vulns {
		if v.IP == ip.String() && cveID.MatchString(v.CVE) {
			byPort[v.Port] = append(byPort[v.Port], v.CVE)
		}
	}
	ports := make([]int, 0, len(byPort))
	for p := range byPort {
		ports = append(ports, p)
	}
	sort.Ints(ports)
	for _, p := range ports {
		var svc ServiceRow
		for _, x := range services {
			if x.IP == ip.String() && x.Port == p {
				svc = x
			}
		}
		if svc.Port == 0 { // a match on a port that was not identified: nothing to probe
			continue
		}
		cves := dedupe(byPort[p])
		sort.Strings(cves)
		for i := 0; i < len(cves); i += TemplatesPerJob {
			chunk := cves[i:min(i+TemplatesPerJob, len(cves))]
			if len(jobs) >= maxTemplateJobs {
				skipped += len(chunk)
				continue
			}
			jobs = append(jobs, TemplateJob{Port: p, Scheme: schemeFor(svc, seen), Host: ip.String(), CVEs: chunk, Scope: ScopeOwnIP, RPS: TemplateRPS})
		}
	}
	return jobs, skipped
}

// buildFullJobs is buildJobs of a Full scan: one or more jobs of DepthFull for every port
// identified on ip in this scan, with the exploited CVEs matched there (none is fine) and what identification read, in port order.
func buildFullJobs(ip netip.Addr, services []ServiceRow, vulns []VulnRow, ports []PortRow) (jobs []TemplateJob, skipped int) {
	byPort := map[int][]string{}
	for _, v := range vulns {
		if v.IP == ip.String() && cveID.MatchString(v.CVE) {
			byPort[v.Port] = append(byPort[v.Port], v.CVE)
		}
	}
	svcs := slices.Clone(services)
	sort.SliceStable(svcs, func(i, j int) bool { return svcs[i].Port < svcs[j].Port })
	seen := map[int]bool{}
	for _, svc := range svcs {
		if svc.IP != ip.String() || svc.Port < 1 || svc.Port > 65535 || seen[svc.Port] {
			continue
		}
		seen[svc.Port] = true
		cves := dedupe(byPort[svc.Port])
		sort.Strings(cves)
		for i := 0; i == 0 || i < len(cves); i += TemplatesPerJob {
			chunk := cves[min(i, len(cves)):min(i+TemplatesPerJob, len(cves))]
			if len(jobs) >= maxTemplateJobs { // skipped counts ports here
				if i == 0 {
					skipped++
				}
				continue
			}
			jobs = append(jobs, TemplateJob{Port: svc.Port, Scheme: schemeFor(svc, ports), Host: ip.String(), CVEs: chunk, Scope: ScopeOwnIP, RPS: FullTemplateRPS,
				Depth: DepthFull, Service: svc.Name, Product: svc.Product, CPE: svc.CPE})
		}
	}
	return jobs, skipped
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// schemeFor is schemeOf, and for a port nmap did not name a web service (FortiGate's admin page on a high port reads "ssl/unknown")
// the scan's own page request on it: when that request got an HTTP answer (PortRow.HTTP, a title, a Server header or a redirect),
// the port is a web port, https when nmap saw TLS on it ("ssl/…") or it showed a certificate, http otherwise. Without this the web
// templates of such a port were never sent, while ZAP, which reads the same answer, scanned it (recorded on the test box, 2026-11-30).
func schemeFor(svc ServiceRow, ports []PortRow) string {
	if s := schemeOf(svc); s != "" {
		return s
	}
	for _, p := range ports {
		answered := p.HTTP || p.Title != "" || p.Server != "" || p.Location != ""
		if p.IP != svc.IP || p.Port != svc.Port || !answered {
			continue
		}
		if strings.HasPrefix(strings.ToLower(svc.Name), "ssl") || len(p.CertNames) > 0 {
			return "https"
		}
		return "http"
	}
	return ""
}

// schemeOf says how to speak to a web service. The sensor-active parser carries nmap's tunnel="ssl" as the "ssl/" prefix nmap's own
// text output prints, so a name with "https" ("https",
// "https-alt", "ssl/https") or "ssl/http" is https on any port (FortiGate 10443, Proxmox 8006, 4443…). Any other "http…" is https
// on the well-known TLS ports 443, 8443 and 9443 and http elsewhere: a TLS server answers nmap's plain GET with its plaintext error
// page ("The plain HTTP request was sent to HTTPS port"), which nmap can match as plain "http" with a product and no tunnel, so on
// those ports TLS is the safer guess (ZAP's isTLSService guesses the same). A name that is not web is "".
func schemeOf(r ServiceRow) string {
	n := strings.ToLower(r.Name)
	switch {
	case strings.Contains(n, "https") || strings.HasPrefix(n, "ssl/http"):
		return "https"
	case strings.HasPrefix(n, "http"):
		if r.Port == 443 || r.Port == 8443 || r.Port == 9443 {
			return "https"
		}
		return "http"
	}
	return ""
}

// jobsRPS is the rate the jobs of a step ran at (INV-31: the shared speed may have lowered it), def when there is no job.
func jobsRPS(jobs []TemplateJob, def int) int {
	if len(jobs) == 0 {
		return def
	}
	return jobs[0].RPS
}

// probesOf is the probe log of the step: one row per CVE to be checked (the CVE id names the template: nuclei names the template of a CVE
// after it), written before the scanner is called.
func probesOf(ip netip.Addr, jobs []TemplateJob) []TemplateProbe {
	var out []TemplateProbe
	add := func(port int, name string, rps int) {
		out = append(out, TemplateProbe{ID: store.NewID("tp"), IP: ip.String(), Label: fmt.Sprintf("%s:%d", ip, port), Template: "exposure: template " + name,
			Request: fmt.Sprintf("planned: asked the scanner to check %s with its safe template, if it has one, on %s:%d (own IP, at most %d requests a second)", name, ip, port, rps)})
	}
	for _, j := range jobs {
		if j.Depth == DepthFull { // one planned row per port; the scanner logs each template before it sends it
			out = append(out, TemplateProbe{ID: store.NewID("tp"), IP: ip.String(), Label: fmt.Sprintf("%s:%d", ip, j.Port), Template: "exposure: deep templates",
				Request: fmt.Sprintf("planned: asked the scanner for the deep templates (testing terms accepted) of %s:%d, %d exploited CVEs among them (own IP, at most %d requests a second)", ip, j.Port, len(j.CVEs), j.RPS)})
			continue
		}
		for _, c := range j.CVEs {
			add(j.Port, c, j.RPS)
		}
	}
	return out
}

// sanitizeTemplateResults keeps the results that belong to a job (its port, and its CVE when it names one), with ids and outcomes of
// the right shape, at most maxTemplateRows per port; others are dropped (the answer came from the scan container: untrusted).
func sanitizeTemplateResults(in []TemplateResult, jobs []TemplateJob) (out []TemplateResult, notKept int) {
	cves := map[int]map[string]bool{}
	for _, j := range jobs {
		if cves[j.Port] == nil {
			cves[j.Port] = map[string]bool{}
		}
		for _, c := range j.CVEs {
			cves[j.Port][c] = true
		}
	}
	full := map[int]bool{} // the ports of jobs of DepthFull
	for _, j := range jobs {
		full[j.Port] = full[j.Port] || j.Depth == DepthFull
	}
	n := map[int]int{}
	seen := map[string]bool{}
	// matches first: of the port's exploited CVEs, then by severity, so the cap of a port never keeps an info match (a panel, a
	// technology) over a critical one; arrival order otherwise
	in = slices.Clone(in)
	sort.SliceStable(in, func(i, j int) bool { return resultRank(in[i], cves) < resultRank(in[j], cves) })
	for _, r := range in {
		if full[r.Port] && !cves[r.Port][r.CVE] { // a deep result: any CVE or none, with a name and a severity; only a match is kept
			key := fmt.Sprintf("%d|%s", r.Port, r.Template)
			if r.Outcome != OutcomeMatched || seen[key] || !templateID.MatchString(r.Template) || r.CVE != "" && !cveID.MatchString(r.CVE) || !deepMeta(r.Name, r.Severity) {
				continue
			}
			if n[r.Port] >= maxTemplateRows {
				notKept++
				continue
			}
			seen[key] = true
			n[r.Port]++
			out = append(out, r)
			continue
		}
		ok := cves[r.Port] != nil && templateID.MatchString(r.Template) && n[r.Port] < maxTemplateRows &&
			cves[r.Port][r.CVE] && cveID.MatchString(r.CVE) &&
			(r.Outcome == OutcomeMatched || r.Outcome == OutcomeNoMatch || r.Outcome == OutcomeError)
		key := fmt.Sprintf("%d|%s", r.Port, r.Template)
		if cves[r.Port][r.CVE] && cveID.MatchString(r.CVE) && templateID.MatchString(r.Template) && n[r.Port] >= maxTemplateRows && !seen[key] {
			notKept++ // well-formed, but over the per-service limit
		}
		if !ok || seen[key] {
			continue
		}
		seen[key] = true
		n[r.Port]++
		if !deepMeta(r.Name, r.Severity) {
			r.Name, r.Severity = "", ""
		}
		out = append(out, r)
	}
	return out, notKept
}

var (
	deepName       = regexp.MustCompile(`^[ -~]{1,120}$`)
	deepSeverities = []string{"info", "low", "medium", "high", "critical", "unknown"}
)

// deepMeta says whether a name and a severity are of a deep result's shape: one printable line of at
// most 120 bytes, and one of nuclei's severities.
func deepMeta(name, severity string) bool {
	return deepName.MatchString(name) && slices.Contains(deepSeverities, severity)
}

// templateRows turns the results into the rows a snapshot keeps, for the services identified on ip.
func templateRows(services []ServiceRow, ip netip.Addr, rs []TemplateResult) []TemplateRow {
	have := map[int]bool{}
	for _, x := range services {
		have[x.Port] = x.IP == ip.String()
	}
	out := []TemplateRow{}
	for _, r := range rs {
		if have[r.Port] {
			out = append(out, TemplateRow{IP: ip.String(), Port: r.Port, CVE: r.CVE, Template: r.Template, Outcome: r.Outcome, Name: r.Name, Severity: r.Severity})
		}
	}
	return out
}

// templatesLine is the "what was checked" line: how many templates were sent on how many ports, with their outcomes and the ids the
// scanner says it sent (INV-19, INV-23).
func templatesLine(jobs []TemplateJob, rs []TemplateResult, sent []string, notKept int) string {
	ports := map[int]bool{}
	asked := 0
	for _, j := range jobs {
		ports[j.Port] = true
		asked += len(j.CVEs)
	}
	var matched, none, failed int
	names := sent
	for _, r := range rs {
		switch r.Outcome {
		case OutcomeMatched:
			matched++
		case OutcomeNoMatch:
			none++
		default:
			failed++
		}
		if len(sent) == 0 {
			names = append(names, r.Template)
		}
	}
	head := fmt.Sprintf("Safe templates for exploited vulnerabilities (nuclei, at most %d requests a second, own IP only)", jobsRPS(jobs, TemplateRPS))
	if len(rs) == 0 && len(names) == 0 {
		return fmt.Sprintf("%s: the scanner reported no result for the %s asked about on %s.", head, plural(asked, "exploited CVE"), plural(len(ports), "port"))
	}
	text := fmt.Sprintf("%s: %s sent on %s, %d matched, %d no match, %d error", head, plural(max(len(names), len(rs)), "template"), plural(len(ports), "port"), matched, none, failed)
	if missing := asked - len(rs) - notKept; missing > 0 {
		text += fmt.Sprintf("; no result for %s of %d asked about", plural(missing, "CVE"), asked)
	}
	if notKept > 0 {
		text += fmt.Sprintf("; %d not kept, over the limit of %d a service", notKept, maxTemplateRows)
	}
	if len(names) > maxTemplatesLn {
		names = append(names[:maxTemplatesLn:maxTemplatesLn], fmt.Sprintf("%d more", len(names)-maxTemplatesLn))
	}
	return clipText(text+". "+strings.Join(names, ", ")+".", maxLineText) // sanitizeChecks drops a longer line
}

// fullLine is templatesLine of a Full scan: how many templates were sent on how many ports, how many
// found something, and the names of the first findings (else of the templates sent).
func fullLine(jobs []TemplateJob, rs []TemplateResult, sent []string) string {
	ports := map[int]bool{}
	for _, j := range jobs {
		ports[j.Port] = true
	}
	var found []string
	for _, r := range rs {
		if r.Outcome == OutcomeMatched {
			found = append(found, r.Template)
		}
	}
	head := fmt.Sprintf(fullHead, jobsRPS(jobs, FullTemplateRPS))
	if len(sent) == 0 && len(rs) == 0 {
		return fmt.Sprintf("%s: the scanner reported no result for %s.", head, plural(len(ports), "port"))
	}
	text := fmt.Sprintf("%s: %s sent on %s, %d found something", head, plural(max(len(sent), len(rs)), "template"), plural(len(ports), "port"), len(found))
	names := found
	if len(names) == 0 {
		names = sent
	}
	if len(names) > maxTemplatesLn {
		names = append(names[:maxTemplatesLn:maxTemplatesLn], fmt.Sprintf("%d more", len(names)-maxTemplatesLn))
	}
	return clipText(text+". "+strings.Join(names, ", ")+".", maxLineText)
}

// sanitizeTemplates limits the template rows of a snapshot: only the services it has, ids and outcomes of the right shape, at most
// maxTemplateRows per service.
func sanitizeTemplates(in []TemplateRow, services []ServiceRow) []TemplateRow {
	have := map[netip.AddrPort]bool{}
	for _, x := range services {
		if ip, err := netip.ParseAddr(x.IP); err == nil {
			have[netip.AddrPortFrom(ip, uint16(x.Port))] = true //nolint:gosec // sanitizeServices kept ports 1..65535
		}
	}
	out := []TemplateRow{}
	n := map[netip.AddrPort]int{}
	in = matchedFirst(in, func(r TemplateRow) string { return r.Outcome })
	for _, r := range in {
		ip, err := netip.ParseAddr(r.IP)
		if err != nil || r.Port < 1 || r.Port > 65535 {
			continue
		}
		k := netip.AddrPortFrom(ip, uint16(r.Port))
		meta := deepMeta(r.Name, r.Severity) // a deep row has a name and a severity, and may have no CVE
		if have[k] && n[k] < maxTemplateRows && templateID.MatchString(r.Template) && (cveID.MatchString(r.CVE) || r.CVE == "" && meta) &&
			(r.Outcome == OutcomeMatched || r.Outcome == OutcomeNoMatch || r.Outcome == OutcomeError) {
			n[k]++
			row := TemplateRow{IP: ip.String(), Port: r.Port, CVE: r.CVE, Template: r.Template, Outcome: r.Outcome}
			if meta {
				row.Name, row.Severity = r.Name, r.Severity
			}
			out = append(out, row)
		}
	}
	return out
}

// markTemplates applies the stored template results to the CVE rows computed on read (INV-23). A match makes the basis "template":
// the strongest evidence, and the one a distribution's backport does not weaken. A template that did not match is one check, never
// "not vulnerable"; a template that failed neither confirms nor rules out.
func markTemplates(vulns []VulnRow, rows []TemplateRow) {
	by := map[string]TemplateRow{}
	for _, t := range rows {
		if t.CVE == "" {
			continue
		}
		k := fmt.Sprintf("%s:%d:%s", t.IP, t.Port, t.CVE)
		if old, ok := by[k]; !ok || old.Outcome != OutcomeMatched && t.Outcome == OutcomeMatched {
			by[k] = t
		}
	}
	for i, v := range vulns {
		t, ok := by[fmt.Sprintf("%s:%d:%s", v.IP, v.Port, v.CVE)]
		if !ok {
			continue
		}
		vulns[i].Template, vulns[i].TemplateResult = t.Template, t.Outcome
		switch t.Outcome {
		case OutcomeMatched:
			vulns[i].Basis = "template"
			vulns[i].Summary = strings.TrimSpace("Confirmed by template " + t.Template + ": the safe check got the answer of an affected service at this box's public address (whatever the router forwards that port to). " + v.Summary)
		case OutcomeNoMatch:
			vulns[i].Summary = strings.TrimSpace(v.Summary + " No match reported by the safe template " + t.Template + ": that is one check, not proof that this service is not affected.")
		default:
			vulns[i].Summary = strings.TrimSpace(v.Summary + " The safe template " + t.Template + " could not finish, so it neither confirmed nor ruled this out.")
		}
	}
}

// resultRank orders the results of a scanner's answer for the cap of a port: a match of one of the port's exploited CVEs, then the
// other matches from critical to info (a deep result's severity), then everything that did not match.
func resultRank(r TemplateResult, cves map[int]map[string]bool) int {
	switch {
	case r.Outcome != OutcomeMatched:
		return 7
	case cves[r.Port][r.CVE]:
		return 0
	}
	if i := slices.Index([]string{"critical", "high", "medium", "low", "info"}, strings.ToLower(r.Severity)); i >= 0 {
		return 1 + i
	}
	return 6
}

// matchedFirst orders results so that a cap never drops a match in favour of a no-match or an error (the rest keep their order).
func matchedFirst[T any](in []T, outcome func(T) string) []T {
	out := make([]T, len(in))
	copy(out, in)
	sort.SliceStable(out, func(i, j int) bool { return outcome(out[i]) == OutcomeMatched && outcome(out[j]) != OutcomeMatched })
	return out
}

// sentIDs keeps the template ids the scanner says it sent: well-formed, no repeats, at most 4 jobs' worth per call.
func sentIDs(in []string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, id := range in {
		if templateID.MatchString(id) && !seen[id] && len(out) < FullTemplatesPerPort*16 { // a deep step sends thousands (was 4 jobs' worth)
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}

// matched is how many of the results confirmed something (the count on the nuclei card's last run, INV-30).
func matched(rs []TemplateResult) int {
	n := 0
	for _, r := range rs {
		if r.Outcome == OutcomeMatched {
			n++
		}
	}
	return n
}
