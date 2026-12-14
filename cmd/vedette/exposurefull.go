package main

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/knt048/vedette/core/progress"
	"github.com/knt048/vedette/modules/exposure"
	"github.com/knt048/vedette/modules/scan/nucleiargv"
	"github.com/knt048/vedette/modules/scan/pack"
)

// The deep scan of a target whose testing terms were accepted (exposure ScanMode.Full). Every identified port
// of a proven target's public address gets nuclei's own automatic scan (nuclei -as, docs.projectdiscovery.io/tools/nuclei/running "-as,
// -automatic-scan: automatic web scan using wappalyzer technology detection to tags mapping"; nuclei v3.11.1
// pkg/protocols/common/automaticscan runs the detection templates first and then the templates tagged with what they found), with
// the pack's templates only:
//   - a web port (scheme http or https): the pack's technologies templates first; what they matched (their tags that their id
//     contains, and the matcher name, as -as reads them) plus the product and service words of nmap's -sV and its CPE, kept when they
//     are product tags of the pack (pack.ProductTags), are the tags; then the KEV templates of the port's exploited CVEs, the deep
//     templates with one of those tags, the checks of every web port that core chooses itself (everyWebPort: the exposure checks of
//     database web consoles, and nuclei's generic GET attack checks), and on https the TLS checks (ssl/). Once every port ran that,
//     a second pass (laterPlan) sends each web port the checks every web port gets: the generic exposure, misconfiguration, panel
//     and miscellaneous templates, and with the disruptive checks and the data-change group the checks of products' flaws that
//     nothing on the port names (undetectedCheck); a long second pass never costs a later port its exploited CVEs' templates. At
//     most exposure.FullTemplatesPerPort templates a port, in that order of priority.
//   - any other port: the KEV templates of its exploited CVEs, the network templates with a tag of the -sV service name or product,
//     and the TLS checks when nmap saw TLS.
//
// The disruptive set runs only while the mode is Disruptive. Before each run leaves core (at most nucleiargv.MaxFullTemplates
// templates, the full shape of nucleiargv at nucleiargv.FullRate): the mode the scan started with (no deep template without accepted terms; no disruptive template unless the run allows them), then a probe
// row per template (LEGAL §3), then the job. The worker checks the depth, the sets in its own index and each file
// again.

const (
	// fullCapped is the line of a web port whose selection was cut at exposure.FullTemplatesPerPort.
	fullCapped = "Deep templates on port %d: %d of the templates chosen for what runs there were not sent, over the limit of %d a port."
	// fullSlow and fullFailed are the lines of the runs that were not reported after earlier ones were kept.
	fullSlow   = "Deep templates did not finish in the time of the step, so the ports that had not finished are not reported (%s)."
	fullFailed = "Deep templates on port %d and after did not run: %s"
	// fullLaterCapped, fullLaterSlow, fullLaterFailed and fullLaterNotSent are the lines of the second pass (laterPlan): the checks
	// every web port gets.
	fullLaterCapped  = "Deep templates on port %d: %d of the checks every web port gets were not sent, over the limit of %d a port."
	fullLaterSlow    = "The checks every web port gets did not finish in the time of the step on %s: those not sent are not checked."
	fullLaterFailed  = "The checks every web port gets did not run on port %d and after: %s"
	fullLaterNotSent = "The checks every web port gets were not sent to %s: the step stopped before them."
)

// fullPort is what a full scan knows of one port: the address to send to, the exploited CVEs matched there and what nmap read.
type fullPort struct {
	port                  int
	target                nucleiargv.Target
	cves                  []string
	service, product, cpe string
}

// fullPorts merges exposure's jobs of depth full by port (a port with more than 32 CVEs has several), in their order; a port the
// target's settings skip gets none.
func fullPorts(ip netip.Addr, jobs []exposure.TemplateJob, skip []int) []fullPort {
	var out []fullPort
	for _, j := range jobs {
		if j.Scope != exposure.ScopeOwnIP || j.Host != ip.String() || j.Depth != exposure.DepthFull || slices.Contains(skip, j.Port) {
			continue
		}
		i := slices.IndexFunc(out, func(p fullPort) bool { return p.port == j.Port })
		if i < 0 {
			out = append(out, fullPort{port: j.Port, target: nucleiargv.Target{Host: ip.String(), Port: j.Port, Scheme: j.Scheme}, service: j.Service, product: j.Product, cpe: j.CPE})
			i = len(out) - 1
		}
		out[i].cves = append(out[i].cves, j.CVEs...)
	}
	return out
}

func (a exposureTemplateScan) scanFull(ctx context.Context, t exposure.ScanTarget, ip netip.Addr, ix *pack.Index, jobs []exposure.TemplateJob) (exposure.TemplateScan, error) {
	var out exposure.TemplateScan
	products := pack.ProductTags(ix.Templates)
	ports := fullPorts(ip, jobs, t.SkipPorts)
	if l := groupsOffLine(t.Set, t.Mode); l != "" && len(ports) > 0 { // where the disruptive checks could run at all
		out.NotChecked = append(out.NotChecked, l)
	}
	bounds := make([]int64, len(ports))
	meter := &fullMeter{}
	for i, p := range ports {
		bounds[i] = portBound(ix, products, p, tplFilter{m: t.Mode, paths: t.SkipPaths})
		meter.plan += bounds[i]
	}
	meter.s = progress.NewSeries(ctx, progress.PhaseVulns, meter.plan)
	runs := make([]*fullRun, 0, len(ports))
	for i, p := range ports {
		r := &fullRun{p: p, sent: map[string]bool{}, bound: bounds[i], line: -1}
		runs = append(runs, r)
		err := a.fullPortScan(ctx, t, ip, ix, products, r, &out, meter)
		if err == nil {
			continue
		}
		reason, notRan := exposureReason(err)
		switch {
		case len(out.Sent) == 0 || errors.Is(ctx.Err(), context.Canceled): // nothing sent yet, or the scan was stopped: exposure says why
			return exposure.TemplateScan{}, err
		case errors.Is(err, context.DeadlineExceeded): // the step's bound ran out: keep what earlier runs found
			var left []string
			for _, q := range ports[i:] {
				left = append(left, fmt.Sprintf("port %d", q.port))
			}
			out.NotChecked = append(out.NotChecked, fmt.Sprintf(fullSlow, namesOf(left)))
		case notRan:
			out.NotChecked = append(out.NotChecked, fmt.Sprintf(fullFailed, p.port, reason))
		default:
			a.log.ErrorContext(ctx, "exposure: a run of the deep templates failed, the ones before it are kept", "ip", ip.String(), "port", p.port, "error", err)
			out.NotChecked = append(out.NotChecked, fmt.Sprintf(fullFailed, p.port, templatesFailed))
		}
		// the ports before it ran their own plan; their second pass is not sent either
		var waiting []string
		for _, q := range runs[:i] {
			if len(q.later) > 0 {
				waiting = append(waiting, fmt.Sprintf("port %d", q.p.port))
			}
		}
		if len(waiting) > 0 {
			out.NotChecked = append(out.NotChecked, fmt.Sprintf(fullLaterNotSent, namesOf(waiting)))
		}
		return out, nil // the ports after it are not sent (the page says so)
	}
	// the second pass: the checks of products no detection found (undetectedCheck), once every port's own plan ran, so a long pass
	// never costs a later port its exploited CVEs' templates
	for i, r := range runs {
		if len(r.later) == 0 {
			continue
		}
		err := a.fullLater(ctx, t, ip, ix, r, &out, meter)
		if err == nil {
			continue
		}
		reason, notRan := exposureReason(err)
		switch {
		case errors.Is(ctx.Err(), context.Canceled): // stopped, as in the first pass: exposure says why
			return exposure.TemplateScan{}, err
		case errors.Is(err, context.DeadlineExceeded):
			var left []string
			for _, q := range runs[i:] {
				if len(q.later) > 0 {
					left = append(left, fmt.Sprintf("port %d", q.p.port))
				}
			}
			out.NotChecked = append(out.NotChecked, fmt.Sprintf(fullLaterSlow, namesOf(left)))
		case notRan:
			out.NotChecked = append(out.NotChecked, fmt.Sprintf(fullLaterFailed, r.p.port, reason))
		default:
			a.log.ErrorContext(ctx, "exposure: a run of the checks of undetected products failed, the ones before it are kept", "ip", ip.String(), "port", r.p.port, "error", err)
			out.NotChecked = append(out.NotChecked, fmt.Sprintf(fullLaterFailed, r.p.port, templatesFailed))
		}
		return out, nil
	}
	return out, nil
}

// fullMeter is the count of a deep scan's templates over all its ports (#830 FAIL 2: the page showed each 200-template run's own
// count, 85 % → 39 % → 82 %). It starts from an upper bound of each port (portBound) and is made exact as each port's templates are
// chosen and sent, so the total only shrinks and the bar of the step only moves forward.
type fullMeter struct {
	s    *progress.Series
	plan int64
}

// reckon replaces was, the checks planned for a port, with now; it returns now.
func (m *fullMeter) reckon(was, now int64) int64 {
	m.plan += now - was
	m.s.Plan(m.plan)
	return now
}

// portBound is what fullPortScan can send to a port with the mode the scan started with (a later ModeNow is never more): a web port's
// technologies templates and its plan with every tag they could find (reachableTags), up to exposure.FullTemplatesPerPort in all;
// another port's plan as it is.
func portBound(ix *pack.Index, products map[string]bool, p fullPort, f tplFilter) int64 {
	if p.target.Scheme == "" {
		return int64(len(otherPlan(ix, p, f)))
	}
	tech := 0
	for _, tp := range ix.Templates {
		if tp.Tech() && f.runs(tp) {
			tech++
		}
	}
	plan, _ := webPlan(ix, products, p, reachableTags(ix, products, p), f, exposure.FullTemplatesPerPort-tech)
	later, _ := laterPlan(ix, products, p, f, plan, exposure.FullTemplatesPerPort-tech-len(plan))
	return int64(tech + len(plan) + len(later))
}

// reachableTags are the product tags foundTags can give a web port whatever its technologies templates match (review r1 #2): every
// product tag a technologies template carries, and the words of nmap's product, service name and CPE. A matcher name whose words are
// no tag of any technologies template can still add a tag; the bound is then low, and the step's bar waits (it never goes back).
func reachableTags(ix *pack.Index, products map[string]bool, p fullPort) []string {
	found := map[string][]string{}
	for _, tp := range ix.Templates {
		if tp.Tech() {
			found[tp.ID] = nil
		}
	}
	tags := foundTags(ix, products, found, p) // tags in the id, and nmap's words
	for _, tp := range ix.Templates {
		if tp.Tech() {
			for _, tag := range tp.Tags {
				if products[tag] && !slices.Contains(tags, tag) {
					tags = append(tags, tag)
				}
			}
		}
	}
	return tags
}

// fullRun is one port of a deep scan across its two passes: what was sent there, the templates nuclei printed nothing for, the
// checks of the second pass (later) and the port's planned count (bound, #830).
type fullRun struct {
	p      fullPort
	sent   map[string]bool
	silent []string // review r1 M1: handed to nuclei, no line printed: not run
	handed int
	line   int // the index in out.NotChecked of the port's notRunFull line, -1 while it has none
	later  []pack.Template
	bound  int64
}

// sendFull sends tmpls to the port in runs of at most nucleiargv.MaxFullTemplates, each through the mode the scan started with, its
// groups and the paths to skip, appending to out what was sent and found; it returns the matcher names of each matched template.
func (a exposureTemplateScan) sendFull(ctx context.Context, t exposure.ScanTarget, ip netip.Addr, ix *pack.Index, r *fullRun, tmpls []pack.Template, out *exposure.TemplateScan, meter *fullMeter) (map[string][]string, error) {
	found := map[string][]string{}
	for c := range slices.Chunk(tmpls, nucleiargv.MaxFullTemplates) {
		m := t.Mode
		c = slices.DeleteFunc(slices.Clone(c), func(tp pack.Template) bool {
			return r.sent[tp.ID] || !tp.RunsAt(true, m.Disruptive) || !groupAllows(m, tp) || templatePathOf(tp, t.SkipPaths) != tplPathRuns
		})
		if len(c) == 0 {
			continue
		}
		jctx, end := meter.s.Job(ctx)
		res, o, quiet, err := a.send(jctx, ip, ix, templateRun{port: r.p.port, target: r.p.target, tmpls: c, disruptive: m.Disruptive, gentle: t.Gentle})
		end(int64(len(c)))
		if err != nil {
			return nil, err
		}
		out.Results = append(out.Results, res...)
		r.silent, r.handed = append(r.silent, quiet...), r.handed+len(c)
		for _, tp := range c {
			r.sent[tp.ID] = true
			out.Sent = append(out.Sent, tp.ID)
		}
		for _, l := range o.Results {
			if l.Matched {
				found[l.Template] = append(found[l.Template], l.MatcherName)
			}
		}
	}
	return found, nil
}

// fullPortScan runs the first pass of one port: its technologies templates, then its plan; it keeps the port's second pass in
// r.later. meter counts its checks, r.bound being what it planned for this port (#830).
func (a exposureTemplateScan) fullPortScan(ctx context.Context, t exposure.ScanTarget, ip netip.Addr, ix *pack.Index, products map[string]bool, r *fullRun, out *exposure.TemplateScan, meter *fullMeter) error {
	p := r.p
	// the mode the scan started with
	m := t.Mode
	var plan []pack.Template
	f := tplFilter{m: m, paths: t.SkipPaths, left: map[string]tplPathVerdict{}} // the room of the port goes only to templates that may leave
	if p.target.Scheme == "" {
		plan = otherPlan(ix, p, f)
	} else {
		tech := filterTemplates(ix, func(tp pack.Template) bool { return tp.Tech() && f.runs(tp) })
		found, err := a.sendFull(ctx, t, ip, ix, r, tech, out, meter)
		if err != nil {
			return err
		}
		tags := foundTags(ix, products, found, p)
		var capped, laterCapped int
		plan, capped = webPlan(ix, products, p, tags, f, exposure.FullTemplatesPerPort-len(tech))
		if capped > 0 {
			out.NotChecked = append(out.NotChecked, fmt.Sprintf(fullCapped, p.port, capped, exposure.FullTemplatesPerPort))
		}
		r.later, laterCapped = laterPlan(ix, products, p, f, plan, exposure.FullTemplatesPerPort-len(tech)-len(plan))
		if laterCapped > 0 {
			out.NotChecked = append(out.NotChecked, fmt.Sprintf(fullLaterCapped, p.port, laterCapped, exposure.FullTemplatesPerPort))
		}
	}
	r.bound = meter.reckon(r.bound, int64(r.handed+len(plan)+len(r.later))) // the port's templates are chosen: its count is exact from here
	_, err := a.sendFull(ctx, t, ip, ix, r, plan, out, meter)
	if err == nil {
		r.bound = meter.reckon(r.bound, int64(r.handed+len(r.later))) // what was sent, the ones the mode no longer allowed left out
	}
	r.silentLine(out)
	if l := pathsLine(f.left, p.port, t.SkipPaths); l != "" {
		out.NotChecked = append(out.NotChecked, l)
	}
	return err
}

// fullLater runs the second pass of one port (r.later), once every port's first pass ran.
func (a exposureTemplateScan) fullLater(ctx context.Context, t exposure.ScanTarget, ip netip.Addr, ix *pack.Index, r *fullRun, out *exposure.TemplateScan, meter *fullMeter) error {
	_, err := a.sendFull(ctx, t, ip, ix, r, r.later, out, meter)
	if err == nil {
		r.bound = meter.reckon(r.bound, int64(r.handed))
	}
	r.silentLine(out)
	return err
}

// silentLine writes or updates the port's one line of the templates nuclei printed nothing for, over both passes.
func (r *fullRun) silentLine(out *exposure.TemplateScan) {
	if len(r.silent) == 0 {
		return
	}
	l := fmt.Sprintf(notRunFull, r.p.port, len(r.silent), r.handed)
	if r.line >= 0 {
		out.NotChecked[r.line] = l
		return
	}
	r.line = len(out.NotChecked)
	out.NotChecked = append(out.NotChecked, l)
}

func filterTemplates(ix *pack.Index, keep func(pack.Template) bool) []pack.Template {
	var out []pack.Template
	for _, tp := range ix.Templates {
		if keep(tp) {
			out = append(out, tp)
		}
	}
	return out
}

var wordRE = regexp.MustCompile(`[a-z0-9][a-z0-9-]*`)

// words are the lower-case words of a text ("Apache httpd" -> apache, httpd; "http_server" -> http-server, http, server).
func words(s string) []string {
	s = strings.ToLower(s)
	out := wordRE.FindAllString(strings.ReplaceAll(s, "_", "-"), -1)
	return append(out, wordRE.FindAllString(strings.ReplaceAll(s, "_", " "), -1)...)
}

// foundTags are the product tags of a web port (nuclei -as): of each technologies template that matched, its tags that its id
// contains and the words of its matcher names, plus the words of nmap's product, service name and CPE vendor and product; each kept
// only when it is a product tag of the pack.
func foundTags(ix *pack.Index, products map[string]bool, found map[string][]string, p fullPort) []string {
	var cand []string
	for id, names := range found {
		if tp, ok := ix.Get(id); ok {
			for _, tag := range tp.Tags {
				if strings.Contains(tp.ID, tag) {
					cand = append(cand, tag)
				}
			}
		}
		for _, n := range names {
			n, _, _ = strings.Cut(n, ":") // -as: "name:version" is the name
			cand = append(cand, words(n)...)
			cand = append(cand, strings.Join(strings.Fields(strings.ToLower(n)), "-"))
		}
	}
	cand = append(cand, words(p.product)...)
	cand = append(cand, words(p.service)...)
	if f := strings.Split(p.cpe, ":"); len(f) >= 4 {
		cand = append(cand, words(f[2]+" "+f[3])...)
	}
	var out []string
	for _, c := range cand {
		if products[c] && !slices.Contains(out, c) {
			out = append(out, c)
		}
	}
	slices.Sort(out)
	return out
}

// webCandidate says whether webPlan may choose tp for the web port p: not a technologies template (those run first), allowed by the
// mode and the target's settings (f), not a network template, and a TLS check only on https.
func webCandidate(tp pack.Template, p fullPort, f tplFilter) bool {
	return !tp.Tech() && f.runs(tp) && !strings.HasPrefix(tp.Path, "network/") && (!strings.HasPrefix(tp.Path, "ssl/") || p.target.Scheme == "https")
}

// webPlan is the second step of a web port: the KEV templates of its CVEs, the deep templates with a found tag, the checks of every
// web port that core chooses (everyWebPort), then on https the TLS checks; no technologies template (they ran first), none twice,
// at most room. The generic templates come in the port's second pass (laterPlan). capped is how many were left out. products are the pack's product tags (pack.ProductTags).
func webPlan(ix *pack.Index, products map[string]bool, p fullPort, tags []string, f tplFilter, room int) (plan []pack.Template, capped int) {
	seen := map[string]bool{}
	add := func(tp pack.Template) {
		if seen[tp.ID] || !webCandidate(tp, p, f) {
			return
		}
		seen[tp.ID] = true
		if len(plan) >= room {
			capped++
			return
		}
		plan = append(plan, tp)
	}
	for _, c := range p.cves {
		for _, tp := range ix.FullForCVE(c, f.m.Disruptive) {
			add(tp)
		}
	}
	tagSet := make(map[string]bool, len(tags))
	for _, t := range tags {
		tagSet[t] = true
	}
	for _, tp := range ix.Templates {
		if slices.ContainsFunc(tp.Tags, func(t string) bool { return tagSet[t] }) {
			add(tp)
		}
	}
	for _, tp := range ix.Templates {
		if everyWebPort(tp, products) {
			add(tp)
		}
	}
	if p.target.Scheme == "https" {
		for _, tp := range ix.Templates {
			if strings.HasPrefix(tp.Path, "ssl/") {
				add(tp)
			}
		}
	}
	return plan, capped
}

// undetectedCheck says whether tp is a deep check of a product's flaw (not generic, not a technologies template) that no detection
// can choose (none of its tags a product tag): the pack's checks of a product nothing on a port names. They send what a flaw of
// that product needs (a path traversal, a bypass of its login, a command), so like nuclei's generic attack checks they go to every
// web port only with the disruptive checks and the data-change group on, and only when every request they can send is a GET or a
// HEAD (getOnly).
func undetectedCheck(tp pack.Template, products map[string]bool, m exposure.ScanMode) bool {
	return m.Disruptive && m.Change && strings.HasPrefix(tp.Path, "http/") && !tp.Tech() && tp.FullSet() == pack.SetDeep &&
		!tp.Generic && !slices.ContainsFunc(tp.Tags, func(t string) bool { return products[t] }) && getOnly(tp)
}

// laterPlan is the second pass of a web port, once every port's plan ran: the checks every web port gets whatever runs there, the
// generic templates and then the undetected checks (undetectedCheck), but those webPlan chose (plan), at most room. capped is how
// many were left out.
func laterPlan(ix *pack.Index, products map[string]bool, p fullPort, f tplFilter, plan []pack.Template, room int) (later []pack.Template, capped int) {
	inPlan := make(map[string]bool, len(plan))
	for _, tp := range plan {
		inPlan[tp.ID] = true
	}
	for _, generic := range []bool{true, false} {
		for _, tp := range ix.Templates {
			if tp.Generic != generic || !generic && !undetectedCheck(tp, products, f.m) || inPlan[tp.ID] || !webCandidate(tp, p, f) {
				continue
			}
			if len(later) >= room {
				capped++
				continue
			}
			later = append(later, tp)
		}
	}
	return later, capped
}

// The checks core sends to every web port beyond the pack's generic ones. pack.Template.Generic marks deep templates only (the
// builder's rule; the index ships inside the signed scan image), and a template reaches a port otherwise only through a product tag
// found there, which a check that names no product never has: without these, nuclei's own generic checks and the detection of a
// database console were never sent. Core chooses them from what the index says of each template (its folder, tags, set and the
// method of every request it can send, pack.Template.Requests); the set and group gates of tplFilter still decide what leaves.
//   - consoleCheck: the exposure checks of the database web consoles that the active web scan never enters (the host's ZAP plans
//     exclude them, host-api §6.15a): a console the scan leaves alone is still reported when it is exposed. Each runs at its own
//     set: a deep one on every deep scan, a disruptive one only with the disruptive checks and its group on (phpMyAdmin's are all
//     disruptive, so a phpMyAdmin is reported only then).
//   - genericAttack: nuclei's generic checks (http/vulnerabilities/generic/: reflected XSS, local file inclusion, CRLF, error-based
//     SQL injection, host header injection, an exposed .env) that name no product. They send attack strings in the URL, so only those of the disruptive
//     set in the data-change group: they run only with the disruptive checks and the data-change group on.
//
// Both take only a template whose every request is a known GET or HEAD (getOnly), and never one of the login or denial-of-service
// groups.
func everyWebPort(tp pack.Template, products map[string]bool) bool {
	return consoleCheck(tp) || genericAttack(tp, products)
}

// genericAttackDir is nuclei-templates' folder of checks for flaws of any web application.
const genericAttackDir = "http/vulnerabilities/generic/"

// consoleTags name the database web consoles (phpMyAdmin, Adminer, phpPgAdmin, pgAdmin, Webmin, mongo-express); consoleDirs are the
// folders of exposure checks. A template of another folder is one with a panel or misconfig tag (phpmyadmin-unauth-access).
var (
	consoleTags = []string{"phpmyadmin", "adminer", "phppgadmin", "pgadmin", "webmin", "mongo"}
	consoleDirs = []string{"http/exposed-panels/", "http/misconfiguration/"}
)

func consoleCheck(tp pack.Template) bool {
	exposureCheck := slices.ContainsFunc(consoleDirs, func(d string) bool { return strings.HasPrefix(tp.Path, d) }) ||
		slices.Contains(tp.Tags, "panel") || slices.Contains(tp.Tags, "misconfig")
	return strings.HasPrefix(tp.Path, "http/") && !strings.HasPrefix(tp.Path, "http/cves/") && !tp.Tech() && exposureCheck &&
		slices.ContainsFunc(tp.Tags, func(t string) bool { return slices.Contains(consoleTags, t) }) && noLoginNoDoS(tp) && getOnly(tp)
}

func genericAttack(tp pack.Template, products map[string]bool) bool {
	return strings.HasPrefix(tp.Path, genericAttackDir) && tp.FullSet() == pack.SetDisruptive && templateGroup(tp) == exposure.GroupChange &&
		!slices.ContainsFunc(tp.Tags, func(t string) bool { return products[t] }) && getOnly(tp)
}

func noLoginNoDoS(tp pack.Template) bool {
	g := templateGroup(tp)
	return g != exposure.GroupLogins && g != exposure.GroupDoS
}

// getOnly says whether every request tp can send is a GET or a HEAD, read from the index's list of its requests: a request that
// could not be listed (pack.RequestUnknown) or an index without the list is not known to be one.
func getOnly(tp pack.Template) bool {
	if len(tp.Requests) == 0 {
		return false
	}
	for _, r := range tp.Requests {
		if m, _, ok := strings.Cut(r, " "); !ok || m != "GET" && m != "HEAD" {
			return false
		}
	}
	return true
}

// otherPlan is the plan of a port that is not web: the KEV templates of its CVEs and the network templates with a tag of the -sV
// service name or product (a word of at least 3 letters that names something, pack.GenericTag), and the TLS checks when nmap saw
// TLS ("ssl/…"). At most exposure.FullTemplatesPerPort.
func otherPlan(ix *pack.Index, p fullPort, f tplFilter) []pack.Template {
	var keys []string
	for _, w := range append(words(p.service), words(p.product)...) {
		if len(w) >= 3 && !pack.GenericTag(w) && !slices.Contains(keys, w) {
			keys = append(keys, w)
		}
	}
	tls := strings.HasPrefix(strings.ToLower(p.service), "ssl/")
	seen := map[string]bool{}
	var plan []pack.Template
	add := func(tp pack.Template) {
		if !seen[tp.ID] && !strings.HasPrefix(tp.Path, "http/") && f.runs(tp) && len(plan) < exposure.FullTemplatesPerPort {
			seen[tp.ID] = true
			plan = append(plan, tp)
		}
	}
	for _, c := range p.cves {
		for _, tp := range ix.FullForCVE(c, f.m.Disruptive) {
			add(tp)
		}
	}
	for _, tp := range ix.Templates {
		switch {
		case strings.HasPrefix(tp.Path, "network/") && slices.ContainsFunc(tp.Tags, func(t string) bool { return slices.Contains(keys, t) }):
			add(tp)
		case tls && strings.HasPrefix(tp.Path, "ssl/"):
			add(tp)
		}
	}
	return plan
}

// exposureReason is the reason of an *exposure.NotNeeded or *exposure.NotRun, ok false for any other error.
func exposureReason(err error) (string, bool) {
	var nn *exposure.NotNeeded
	if errors.As(err, &nn) {
		return nn.Reason, true
	}
	var nr *exposure.NotRun
	if errors.As(err, &nr) {
		return nr.Reason, true
	}
	return "", false
}
