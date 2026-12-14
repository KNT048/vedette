package exposure

import (
	"context"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/modules/scan/commonports"
)

// ScanIDPrefix is how the scan module names an external target ("ext:<id>").
const ScanIDPrefix = "ext:"

// gate decides whether a target may be scanned now (INV-1): the one ownership check, asked when a scan is queued and when its run
// starts (Scan now and the schedule alike). It reads the stored state only: the target is switched on, its proof (a domain's TXT
// record, a typed IP's file or reverse DNS name, the box's own sighting of its IP, or an ancestor's record) passed within the last
// ValidDays and was not withdrawn, and the scan confirmation is recorded. Nothing is looked up here: the proof is renewed by the
// person's Verify, the box's own re-checks before it runs out (RunProofRecheck) and the public-IP detection, never by a scan.
// No step of a scan and no executor asks again. actor is who asked (a person, or the scan module on behalf of a schedule).
func (s *Service) gate(ctx context.Context, actor, id string) (Target, BlockedReason, error) {
	_ = actor
	t, err := loadTarget(ctx, s.cfg.DB.Reader(), id)
	if err != nil {
		return Target{}, "", err
	}
	if !t.Enabled { // switched off: nothing is sent
		return t, BlockedDisabled, nil
	}
	return t, t.blocked(s.clock()), nil
}

// stillValid ends the message of a check that did not find the proof of t: until when the proof that passed earlier still lets t be
// scanned (INV-4), or nothing when it never passed or has run out.
func (s *Service) stillValid(t Target, now time.Time) string {
	exp := t.expiresAt(now)
	if exp.IsZero() || !now.Before(exp) {
		return ""
	}
	return fmt.Sprintf(" The proof found on %s stays valid until %s, so scans go on until then.", s.dayText(t.provedAt(now)), s.dayText(exp))
}

// checks is what every node of one read shares about time: now, read once.
type checks struct{ now time.Time }

// CheckScannable is what the scan module calls right before it scans an external target (PRE-3, INV-1,
// INV-12). id is the target id, with or without the "ext:" prefix. An unknown target is an error
// wrapping ErrNotFound; otherwise ok says whether it may be scanned, and reason why not.
func (s *Service) CheckScannable(ctx context.Context, actor, id string) (ok bool, reason BlockedReason, err error) {
	_, reason, err = s.gate(ctx, actor, strings.TrimPrefix(id, ScanIDPrefix))
	if err != nil {
		return false, "", fmt.Errorf("exposure: checking whether %s may be scanned: %w", id, err)
	}
	return reason == "", reason, nil
}

// refusal is the API error of a blocked scan (INV-1).
func (s *Service) refusal(t Target, r BlockedReason, now time.Time) error {
	switch r {
	case BlockedUnverified:
		if _, ok := registered(t.Value); t.Kind == KindDomain && !ok { // a stored public suffix is told so, not "finish verification"
			return apiErr(409, "not_verified", "%s", publicSuffixText(t.Value))
		}
		return apiErr(409, "not_verified", "%s has no ownership proof, so it cannot be scanned. Finish verification first.", t.Value)
	case BlockedExpired:
		return apiErr(409, "expired", "The ownership proof of %s expired on %s, so it cannot be scanned: it was last found more than %d days before. Check it again first.", t.Value, s.dayText(t.expiresAt(now)), ValidDays)
	case BlockedNoCommitment:
		if t.Commitment != nil {
			return errNeedAdminReconfirm(t.Value)
		}
		return errNeedAdminFirstScan(t.Value)
	case BlockedDisabled:
		return apiErr(409, "disabled", "%s is switched off, so it is not scanned. Switch it on first.", t.Value)
	}
	return nil
}

// ScanEvery is the least time between two scans of one target: a scan asks crt.sh and probes the target, so a click
// that repeats is answered 429 rather than sent again.
const ScanEvery = 10 * time.Minute

// checkSafety reads the shared safety block before a scan (INV-31): an unreadable block refuses every scan (503, nothing is sent); an IP
// target on the exclusion list is refused (400 out_of_scope), the runner's ports included. A domain's excluded addresses are skipped by
// each step (ScannableIP, the web step, the deep step, the templates).
func (s *Service) checkSafety(ctx context.Context, t Target) error {
	sf, err := s.safety(ctx)
	if err != nil {
		s.cfg.Log.ErrorContext(ctx, "exposure: reading the shared safety settings failed", "error", err)
		return apiErr(503, "scanner_unavailable", "%s", notSafetyRead)
	}
	if t.Kind != KindIP {
		return nil
	}
	ip, err := netip.ParseAddr(t.Value)
	if err != nil {
		return fmt.Errorf("exposure: reading the address %q: %w", t.Value, err)
	}
	if sf.excluded(ip) {
		return errExcluded(ip.String())
	}
	return nil
}

// clipText cuts v to at most n characters.
func clipText(v string, n int) string {
	if r := []rune(v); len(r) > n {
		return string(r[:n])
	}
	return v
}

// ScannableIP says whether ip is a proven IP target of this box, read from the stored state (no lookup): a public IPv4, not on the
// shared exclusion list (INV-31), an IP target whose gate passes (switched on, proven within ValidDays, confirmed). The scan of a
// domain asks it to decide which of its names' addresses it port-scans and which get the disruptive checks.
func (s *Service) ScannableIP(ctx context.Context, actor string, ip netip.Addr) (bool, error) {
	ip = ip.Unmap()
	if !IsPublicIPv4(ip) {
		return false, nil
	}
	if sf, err := s.safety(ctx); err != nil || sf.excluded(ip) { // INV-31: an excluded address, or any while the list cannot be read
		if err != nil {
			s.cfg.Log.ErrorContext(ctx, "exposure: reading the shared safety settings failed", "error", err)
		}
		return false, nil
	}
	t, found, err := loadTargetByValue(ctx, s.cfg.DB.Reader(), ip.String())
	if err != nil || !found || t.Kind != KindIP {
		return false, err
	}
	_, reason, err := s.gate(ctx, actor, t.ID)
	if err != nil {
		return false, fmt.Errorf("exposure: checking whether %s may be scanned: %w", ip, err)
	}
	return reason == "", nil
}

// countsOf computes the numbers of what one scan found (INV-8); certs_expiring counts the certificates that
// expire within CertWarnDays. extraIP is the target itself when it is an IP.
func countsOf(c Content, extraIP string, now time.Time) Counts {
	ips := map[string]bool{}
	for _, h := range c.Hosts {
		if h.IP != "" {
			ips[h.IP] = true
		}
		for _, a := range h.IPs {
			ips[a.IP] = true
		}
	}
	for _, p := range c.Ports {
		ips[p.IP] = true
	}
	if extraIP != "" {
		ips[extraIP] = true
	}
	limit := now.Add(CertWarnDays * 24 * time.Hour)
	expiring := 0
	for _, x := range c.Certs {
		if t, err := parseTS(x.ExpiresAt); err == nil && !t.After(limit) {
			expiring++
		}
	}
	return Counts{Subdomains: len(c.Hosts), IPs: len(ips), Ports: len(c.Ports), AdminPanels: len(c.AdminPanels), CertsExpiring: expiring}
}

// sanitize limits what a scan hands over before it is stored (INV-10, INV-19, SYS-6): text only, bounded in
// length and in rows, ports and dates that make sense; a row that does not is dropped.
func sanitize(c Content) Content {
	txt := func(s string) string {
		s = strings.ToValidUTF8(strings.ReplaceAll(s, "\x00", ""), "")
		if utf8.RuneCountInString(s) > maxContentText {
			s = string([]rune(s)[:maxContentText])
		}
		return s
	}
	var out Content
	for _, h := range c.Hosts {
		if len(out.Hosts) < maxContentRows {
			out.Hosts = append(out.Hosts, sanitizeHost(h, txt))
		}
	}
	for _, p := range c.Ports {
		if len(out.Ports) < maxContentRows && p.Port >= 1 && p.Port <= 65535 {
			row := PortRow{IP: txt(p.IP), Port: p.Port, Service: txt(p.Service), Product: txt(p.Product)}
			// INV-22: the marks of a port kept from an earlier scan survive a re-save (the Greenbone step re-sanitizes the stored content).
			if _, err := time.Parse(time.DateOnly, p.LastSeen); err == nil {
				row.LastSeen, row.Unchecked = p.LastSeen, p.Unchecked
				row.Misses = max(p.Misses, 0)
			}
			out.Ports = append(out.Ports, sanitizePortIdent(row, p))
		}
	}
	for _, a := range c.AdminPanels {
		if len(out.AdminPanels) < maxContentRows && a.Port >= 1 && a.Port <= 65535 {
			risk := "warn"
			if a.Risk == "danger" {
				risk = "danger"
			}
			out.AdminPanels = append(out.AdminPanels, AdminRow{URL: txt(a.URL), Product: txt(a.Product), IP: txt(a.IP), Port: a.Port, Risk: risk})
		}
	}
	for _, x := range c.Certs {
		t, err := time.Parse(time.RFC3339, x.ExpiresAt)
		if err != nil || len(out.Certs) >= maxContentRows {
			continue
		}
		out.Certs = append(out.Certs, CertRow{Host: txt(x.Host), Issuer: txt(x.Issuer), ExpiresAt: store.FormatTS(t)})
	}
	for _, n := range c.Unresolved {
		if len(out.Unresolved) < maxContentRows && len(n) <= 253 && domainRE.MatchString(n) {
			out.Unresolved = append(out.Unresolved, n)
		}
	}
	for _, h := range c.Listed { // a name listed without a probe: no address
		if r := sanitizeHost(HostRow{Name: h.Name, Source: h.Source, CNAME: h.CNAME}, txt); len(out.Listed) < maxContentRows && len(r.Name) <= 253 && domainRE.MatchString(r.Name) {
			out.Listed = append(out.Listed, r)
		}
	}
	var probed map[string][]int
	for ip, ports := range c.Probed {
		a, err := netip.ParseAddr(ip)
		if err != nil || len(probed) >= maxContentRows {
			continue
		}
		if ps := sanitizeProbed(ports); len(ps) > 0 {
			if probed == nil {
				probed = map[string][]int{}
			}
			probed[a.Unmap().String()] = ps
		}
	}
	webComponents, wpSites := sanitizeWebComponents(c.WebComponents, sanitizeWPSites(c.WordPressSites))
	return Content{Hosts: nz(out.Hosts), Listed: out.Listed, Ports: nz(out.Ports), AdminPanels: nz(out.AdminPanels), Certs: nz(out.Certs), Unresolved: out.Unresolved,
		Services: sanitizeServices(c.Services), Templates: sanitizeTemplates(c.Templates, sanitizeServices(c.Services)), Checks: sanitizeChecks(c.Checks), NotChecked: sanitizeNotChecked(c.NotChecked), WebFindings: sanitizeWeb(c.WebFindings),
		Greenbone: sanitizeGreenbone(c.Greenbone), Scripts: sanitizeScripts(c.Scripts), WebPages: sanitizeWebPages(c.WebPages), WebActivePages: sanitizeWebPages(c.WebActivePages), WebDisruptivePages: sanitizeWebPages(c.WebDisruptivePages),
		WebAjaxPages: sanitizeWebPages(c.WebAjaxPages), WebActiveAjaxPages: sanitizeWebPages(c.WebActiveAjaxPages), WebNoAjaxPages: sanitizeWebPages(c.WebNoAjaxPages),
		WebSkippedRules: slices.Clone(c.WebSkippedRules), WebRoughRules: slices.Clone(c.WebRoughRules), WebSkippedPaths: slices.Clone(c.WebSkippedPaths), WebGuardSites: slices.Clone(c.WebGuardSites), WebGuardSkips: slices.Clone(c.WebGuardSkips), WebGuardFailed: slices.Clone(c.WebGuardFailed), TemplatesRan: boundedKeys(c.TemplatesRan), ScriptsRan: boundedKeys(c.ScriptsRan), Probed: probed,
		WebComponents: webComponents, WordPressSites: wpSites, Blocked: sanitizeBlocked(c.Blocked), PagesRead: sanitizePagesRead(c.PagesRead)}
}

// The ports a scan's runner and sweep probed on one address (coverage, INV-22): an input of the run's verdicts (observe.go), which say
// for each port whether the scan saw it, missed it, or could not tell.
const (
	coverAll  = "checked_all"  // every TCP port: a deep scan of the address, or the runner's port scan when it says it probed them all
	coverList = "checked_list" // the runner's fixed list of common ports (a scan that says it did not probe every port)
	coverWeb  = "checked_web"  // ports 80 and 443, by name: a domain's address that is not the box's, checked by name only
	// coverTop: the runner's fixed list, and the ports the default scan's service step said it probed there (Content.Probed). A port
	// outside the fixed list counts as checked by such a scan only when the scan probed it. A scan whose service step failed, did not
	// finish a port's batch, or ran before Probed existed is coverList and checks only the fixed list.
	coverTop = "checked_top"
)

// coverOutcomes are the address coverages that probe a port.
func coverOutcomes(port int) []string {
	out := []string{coverAll}
	if slices.Contains(commonports.Numbers(), port) {
		out = append(out, coverList, coverTop)
	}
	if port == 80 || port == 443 {
		out = append(out, coverWeb)
	}
	return out
}

// covers says a scan with coverage class on an address, whose service step probed probed there, probed port.
func covers(class string, probed []int, port int) bool {
	if class == "" {
		return false
	}
	if slices.Contains(coverOutcomes(port), class) {
		return true
	}
	_, ok := slices.BinarySearch(probed, port)
	return class == coverTop && ok
}

// ipKey is the one spelling of an address that two scans are compared by (an IPv4-mapped form is the same address).
func ipKey(s string) string {
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Unmap().String()
	}
	return s
}

// coverResult is what coverage says of a scan: checked is which ports its runner and sweep probed on each address it reached
// (coverAll, coverList, coverTop, coverWeb), gone the addresses of the services open before that left the domain, listed the addresses
// on which the runner TCP-connected the whole fixed list.
type coverResult struct {
	checked map[string]string
	gone    map[string]bool
	listed  map[string]bool
}

// coverage says, for each address this scan reached, which ports its runner and sweep probed there (coverAll, coverList, coverTop or
// coverWeb), and which addresses of the services open before left the domain (gone: no name of the domain points at them any more).
// An IP target is probed by every scan that writes its rows; a domain scan port-scans the addresses its names point at that are
// scannable IP targets (the gate the runner asked, ScannableIP) and the addresses its deep scan reached, and checks the others by name
// on 80 and 443. An address the scan did not reach, or a name whose lookup got no answer this time, has no entry: the scan says nothing
// about its ports. Whether what was probed answered is the verdicts' (observe.go).
//
// prevPorts are the services open before this scan, prevHosts the names and addresses the scans before left.
func (s *Service) coverage(ctx context.Context, user string, t Target, c Content, prevPorts []PortRow, prevHosts []HostRow) coverResult {
	partial := slices.ContainsFunc(c.NotChecked, func(n NotCheckedRow) bool { return n.Kind == "ports" })
	ob := s.observerOf(ctx)
	deep, pointed := map[string]bool{}, map[string]bool{}
	for _, h := range c.Hosts {
		pointed[ipKey(h.IP)] = true
		for _, a := range h.IPs {
			pointed[ipKey(a.IP)] = true
			if a.Deep == DeepScanned { // This run's deep scan port-scanned it
				deep[ipKey(a.IP)] = true
			}
		}
	}
	// A deep sweep that cannot be trusted to have seen every open port (sweepTrusted) checks only the fixed list for closing.
	full := func(ip string) string {
		f, swept := ob.sweeps[ip]
		switch {
		case swept && !f.trusted:
			return coverList
		case deep[ip] || !partial:
			return coverAll
		case len(c.Probed[ip]) > 0: // the default scan's service step said which ports it probed here
			return coverTop
		}
		return coverList
	}
	out := coverResult{checked: map[string]string{}, gone: map[string]bool{}, listed: map[string]bool{}}
	ob.mu.Lock()
	defer ob.mu.Unlock()
	if t.Kind == KindIP {
		k := ipKey(t.Value)
		out.listed[k] = true // the runner connects to the whole fixed list of an IP target
		out.checked[k] = full(k)
		return out
	}
	box := func(k string) bool {
		a, err := netip.ParseAddr(k)
		if err != nil {
			return false
		}
		ok, err := s.ScannableIP(ctx, user, a)
		return err == nil && ok
	}
	consider := func(k string, contacted bool) {
		if _, done := out.checked[k]; done {
			return
		}
		isBox := box(k)
		switch {
		case deep[k] || isBox:
			out.listed[k] = isBox // the runner port-scans only the domain's addresses that are scannable IP targets
			out.checked[k] = full(k)
		case contacted:
			out.checked[k] = coverWeb
		}
	}
	reported := map[string]bool{}
	for _, p := range c.Ports {
		reported[ipKey(p.IP)] = true
	}
	for _, h := range c.Hosts {
		if h.LookupFailed || slices.Contains(c.Unresolved, h.Name) { // a carried row: nothing was sent to its addresses this time
			continue
		}
		for _, a := range h.IPs {
			if a.Class != ClassPrivate {
				consider(ipKey(a.IP), a.Contacted || reported[ipKey(a.IP)])
			}
		}
	}
	for k := range reported {
		consider(k, true)
	}
	for _, p := range prevPorts {
		if k := ipKey(p.IP); !pointed[k] && moved(k, pointed, prevHosts, c.Hosts) {
			out.gone[k] = true
		}
	}
	return out
}

// moved says an address left a domain: it had names in the previous observation, and each of them is in this scan with another
// address. An address no known name pointed at (a name's second address), or a name this scan did not resolve (a failed lookup),
// is not "moved": the scan did not check it (INV-22).
func moved(ip string, pointed map[string]bool, before, now []HostRow) bool {
	if pointed[ip] {
		return false
	}
	at := map[string]string{}
	for _, h := range now {
		at[h.Name] = ipKey(h.IP)
	}
	named := false
	for _, h := range before {
		if ipKey(h.IP) != ip {
			continue
		}
		named = true
		if to, ok := at[h.Name]; !ok || to == ip {
			return false
		}
	}
	return named
}

// sanitizeWebPages keeps the scanned pages that are web addresses, bounded.
func sanitizeWebPages(in []string) []string {
	var out []string
	for _, p := range in {
		if u, err := url.Parse(p); err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Hostname() != "" && len(p) <= maxContentText && len(out) < maxContentRows {
			out = append(out, p)
		}
	}
	return out
}

// boundedKeys keeps at most maxContentRows short keys ("ip", or "ip:port|template") the engines made themselves; one over the bound
// is left out, which only keeps an issue open.
func boundedKeys(in []string) []string {
	var out []string
	for _, k := range in {
		if len(k) <= 300 && len(out) < 4*maxContentRows {
			out = append(out, k)
		}
	}
	return out
}
