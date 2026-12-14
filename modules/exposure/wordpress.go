package exposure

import (
	"context"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/knt048/vedette/core/store"
)

// WordPress components (CONTRACT INV-50). The surface scan reads, on a WordPress site, the version of WordPress itself and of the
// exploited plugins and themes core asks it about (Content.WebComponents), and what its reads covered on each site
// (Content.WordPressSites). Both are untrusted (a site's own files), limited by sanitize, and live only in memory for the scan that
// read them: withWebComponents compares each version with the exploited CVEs when the scan is saved (INV-20), and the writer keeps a
// component found as a surface issue and each CVE matched on it as a match issue, both keyed by site (wpSiteKey: http and https of
// a name are one site) and bound to no service, closed only by a later run whose reads of that site finished and asked about that
// component, and that read it as absent or (for a CVE) read its version.

// The limits of what the WordPress reads hand over (INV-10): the surface scan reads at most 3 sites and 70 components a site.
const (
	maxWPSites      = 10
	maxWPComponents = 400
	maxWPAsked      = 200
	maxWPCPEs       = 8
	maxWPURL        = 300
)

var (
	wpSlugRE    = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,99}$`)
	wpVersionRE = regexp.MustCompile(`^[0-9][0-9A-Za-z.\-]{0,39}$`)
	// wpCPERE is a component's CPE name "vendor:product:sw_edition" (sw_edition "" for any).
	wpCPERE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,99}:[a-z0-9][a-z0-9._-]{0,99}:[a-z0-9._-]{0,40}$`)
	wpWAFRE = regexp.MustCompile(`^waf:[A-Za-z0-9][A-Za-z0-9 ._-]{0,59}$`)
	// wpSubRE is a site whose WordPress is under a path, not read: "subpath:/blog/" (at most three segments), "subpath" when the
	// path is of no form a line can show
	wpSubRE  = regexp.MustCompile(`^subpath(?::(?:/[A-Za-z0-9._~%-]{1,40}){1,3}/)?$`)
	wpFroms  = []string{"readme", "style.css", "generator", "opml"}
	wpStops  = []string{"status:429", "status:503", "conn", "cap", "time", "settings", "port"}
	wpKinds  = []string{"core", "plugin", "theme"}
	wpStates = []string{"installed", "denied", "unreadable"}
)

// The key spaces of WordPress issues: a component found, "wp:<kind>:<slug>@<site key>" ("wp:core@<site key>"), engine surface; a CVE
// matched on one, "<CVE>@wp:<kind>:<slug>@<site key>", engine match (wpSiteKey).
const (
	keyWP      = "wp:"
	keyWPMatch = "@wp:"
)

// wpSite is the canonical site of a WordPress page URL: "scheme://host" with the port only when it is not the scheme's own, the host
// lower case, a name or an IPv4 address; its host and port. The path is not part of it (the reads are of the site's root).
func wpSite(raw string) (site, host string, port int, ok bool) {
	if len(raw) > maxWPURL {
		return "", "", 0, false
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.Opaque != "" || u.Fragment != "" {
		return "", "", 0, false
	}
	host = strings.ToLower(u.Hostname())
	if ip, err := netip.ParseAddr(host); err == nil {
		if !ip.Is4() {
			return "", "", 0, false
		}
		host = ip.String()
	} else if len(host) > 253 || !domainRE.MatchString(host) {
		return "", "", 0, false
	}
	port = 80
	if u.Scheme == "https" {
		port = 443
	}
	site = u.Scheme + "://" + host
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return "", "", 0, false
		}
		if n != port {
			site += ":" + strconv.Itoa(n)
		}
		port = n
	}
	return site, host, port, true
}

// wpSiteKey is how a canonical site (wpSite) is named in its issues' keys: its host for http on 80 and https on 443, so the two are
// one site whichever of them a scan read (it reads one a name: https when both are WordPress); "host:port" on another port.
func wpSiteKey(site string) string {
	_, rest, _ := strings.Cut(site, "://")
	return rest
}

// wpNotStarted says the reads of a site never started: WordPress under a path, or the settings of the box's own target at its
// address could not be read or skip its port. Such a site takes no place among the sites read and has no "Checked" line.
func wpNotStarted(stopped string) bool {
	return strings.HasPrefix(stopped, "subpath") || stopped == "settings" || stopped == "port"
}

// wpOnSite says raw is a URL of site (the same scheme, host and port) with a path, printable and short.
func wpOnSite(raw, site string) bool {
	if len(raw) > maxWPURL || strings.ContainsFunc(raw, func(r rune) bool { return r <= 0x20 || r >= 0x7f }) {
		return false
	}
	s, _, _, ok := wpSite(raw)
	u, err := url.Parse(raw)
	return ok && err == nil && s == site && (u.Path == "" || strings.HasPrefix(u.Path, "/"))
}

// sanitizeWebComponents keeps the component rows of a site the reads covered (sites, sanitized), one per site, kind and slug, each of
// a known kind and outcome, a slug and version of their forms (a version of another form is "": installed, not read), the file read
// on the row's own site, and CPE names of their form (INV-10); at most maxWPComponents. A row it drops leaves its site not Finished
// in the sites it returns (every site, when the row names none of their form), so nothing closes on a reading that was not kept.
func sanitizeWebComponents(in []WebComponentRow, sites []WPSiteRow) ([]WebComponentRow, []WPSiteRow) {
	sites = slices.Clone(sites)
	var out []WebComponentRow
	seen := map[string]bool{}
	for _, r := range in {
		site, host, port, ok := wpSite(r.Site)
		at := slices.IndexFunc(sites, func(s WPSiteRow) bool { return s.Site == site })
		if ok && at < 0 {
			continue // a site the reads did not cover: nothing of it closes either way
		}
		if !ok || len(out) >= maxWPComponents || !slices.Contains(wpKinds, r.Kind) || !slices.Contains(wpStates, r.Outcome) || r.URL != "" && !wpOnSite(r.URL, site) ||
			r.Kind == "core" && r.Slug != "" || r.Kind != "core" && !wpSlugRE.MatchString(r.Slug) {
			for i := range sites {
				if !ok || i == at {
					sites[i].Finished = false
				}
			}
			continue
		}
		k := site + " " + r.Kind + ":" + r.Slug
		if seen[k] {
			continue
		}
		seen[k] = true
		row := WebComponentRow{Site: site, Host: host, Port: port, Kind: r.Kind, Slug: r.Slug, URL: r.URL, Outcome: r.Outcome}
		if ip, err := netip.ParseAddr(r.IP); err == nil && ip.Unmap().Is4() {
			row.IP = ip.Unmap().String()
		}
		if r.Outcome == "installed" && wpVersionRE.MatchString(r.Version) {
			row.Version = r.Version
			if slices.Contains(wpFroms, r.From) {
				row.From = r.From
			}
		}
		if wpVersionRE.MatchString(r.Ver) {
			row.Ver = r.Ver
		}
		for _, c := range r.CPEs {
			if len(row.CPEs) < maxWPCPEs && wpCPERE.MatchString(c) && !slices.Contains(row.CPEs, c) {
				row.CPEs = append(row.CPEs, c)
			}
		}
		out = append(out, row)
	}
	return out, sites
}

// sanitizeWPSites keeps one row per valid site and site key (the first: the surface scan reads one site of a name on 80 and 443, and
// the rows of a second one are then dropped with it), the components asked of their form, why the reads stopped when it is one the
// surface scan gives (any other is kept as stopped, never as finished), and Finished only when they did not stop (INV-10). The rows
// of the sites read come first: a site whose reads never started (wpNotStarted) takes a place only when one is left, and never the
// place of a site read under the same key.
func sanitizeWPSites(in []WPSiteRow) []WPSiteRow {
	var out []WPSiteRow
	for _, notStarted := range []bool{false, true} {
		for _, r := range in {
			stop := r.Stopped
			if stop != "" && !slices.Contains(wpStops, stop) && !wpWAFRE.MatchString(stop) && !wpSubRE.MatchString(stop) {
				stop = "other"
			}
			site, _, _, ok := wpSite(r.Site)
			if !ok || wpNotStarted(stop) != notStarted || len(out) >= maxWPSites ||
				slices.ContainsFunc(out, func(o WPSiteRow) bool { return wpSiteKey(o.Site) == wpSiteKey(site) }) {
				continue
			}
			row := WPSiteRow{Site: site, Stopped: stop, Finished: r.Finished && stop == "", SkippedByPath: min(max(r.SkippedByPath, 0), 1000)}
			for _, a := range r.Asked {
				kind, slug, _ := strings.Cut(a, ":")
				valid := kind == "core" && slug == "" || (kind == "plugin" || kind == "theme") && wpSlugRE.MatchString(slug)
				if valid && len(row.Asked) < maxWPAsked && !slices.Contains(row.Asked, a) {
					row.Asked = append(row.Asked, a)
				}
			}
			out = append(out, row)
		}
	}
	return out
}

// The lines of the comparison of WordPress components.
const (
	notWPMatcher = "Versions of WordPress components were not compared with exploited vulnerabilities: the comparison is not set up on this box yet."
	notWPFail    = "Versions of WordPress components could not be compared with the list of exploited vulnerabilities. Try again later."
)

// withWebComponents compares the version of each WordPress component the scan read with today's exploited CVEs (INV-20, INV-50):
// one Matcher call per component and CPE name (the Matcher keys software by address and port, so two components in one call
// would share a line), with a CPE 2.3 name that targets WordPress. A CVE matched is a row of its site and component, with a
// sentence that says which file gave the version; a CVE already listed for the same address, port and CVE (nmap's, ZAP's) is not
// listed twice. A component installed without a readable version is a "Checked" line, never a CVE row; a matcher that is missing
// or fails is a "Not checked" line, and then no WordPress match issue closes (Content.wpCompared).
func (s *Service) withWebComponents(ctx context.Context, snap *vulnSet) {
	if len(snap.WordPressSites) == 0 && len(snap.WebComponents) == 0 {
		return
	}
	at := store.FormatTS(s.clock())
	have := map[string]bool{}
	for _, v := range snap.Vulns {
		have[fmt.Sprintf("%s:%d:%s", v.IP, v.Port, v.CVE)] = true
	}
	matched := map[string]int{}
	failed := ""
	for _, c := range snap.WebComponents {
		if c.Outcome != "installed" || c.Version == "" || len(c.CPEs) == 0 {
			continue
		}
		if s.cfg.Matcher == nil {
			failed = notWPMatcher
			break
		}
		for _, name := range c.CPEs {
			cpe := wpCPE(name, c.Version)
			if cpe == "" {
				continue
			}
			m, err := s.cfg.Matcher.Match(ctx, []ServiceRow{{IP: c.Host, Port: c.Port, Name: "http", Product: wpProductName(c), Version: c.Version, CPE: cpe}})
			if err != nil {
				failed = s.wpMatchFailed(ctx, snap, err)
				break
			}
			if len(m.ComparedPorts) > 0 { // the comparison looked this component up (a product the list has entries under)
				if snap.wpLooked == nil {
					snap.wpLooked = map[string]bool{}
				}
				snap.wpLooked[c.Kind+":"+c.Slug+"@"+wpSiteKey(c.Site)] = true
			}
			for _, h := range m.Held { // a CVE of the component the comparison could not decide: its open issue stays open
				if snap.wpHeld == nil {
					snap.wpHeld = map[string]string{}
				}
				snap.wpHeld[wpMatchKey(h.CVE, c.Kind+":"+c.Slug, c.Site)] = clipText(h.Reason, 400)
			}
			for _, v := range m.Vulns {
				k := fmt.Sprintf("%s:%d:%s", c.Host, c.Port, v.CVE)
				if v.CVE == "" || have[k] {
					continue
				}
				have[k] = true
				v.IP, v.Port, v.Site, v.Component = c.Host, c.Port, c.Site, c.Kind+":"+c.Slug
				v.Summary = strings.TrimSpace(v.Summary + " " + wpReadSentence(c))
				snap.Vulns = append(snap.Vulns, v)
				matched[c.Site]++
			}
		}
		if failed != "" {
			break
		}
	}
	if failed != "" {
		snap.NotChecked = append(snap.NotChecked, NotCheckedRow{Kind: "cve", Text: failed})
	} else if s.cfg.Matcher != nil {
		snap.wpCompared = map[string]bool{}
		for _, site := range snap.WordPressSites {
			snap.wpCompared[site.Site] = true
		}
	}
	for _, site := range snap.WordPressSites {
		if !wpNotStarted(site.Stopped) { // a site whose reads never started was asked nothing: only its "Not checked" line
			snap.Checks = append(snap.Checks, wpSiteLines(site, snap.WebComponents, matched[site.Site], failed == "", at)...)
		}
		snap.NotChecked = append(snap.NotChecked, wpNotRead(site)...)
	}
}

// wpMatchFailed is the "Not checked" line of a comparison of WordPress components that did not run: the reason of a *NotNeeded or
// *NotRun as is, otherwise the error is logged and the line says to try again.
func (s *Service) wpMatchFailed(ctx context.Context, snap *vulnSet, err error) string {
	if reason, _, ok := whyNot(err); ok {
		return "Versions of WordPress components were not compared with exploited vulnerabilities: " + clipText(reason, 200)
	}
	s.cfg.Log.ErrorContext(ctx, "exposure: comparing WordPress component versions with exploited vulnerabilities failed", "snapshot", snap.ID, "error", err)
	return notWPFail
}

// wpCPE is the CPE 2.3 name of a component's version under one of its names ("vendor:product:sw_edition"), targeting WordPress; ""
// when the name is not of its form.
func wpCPE(name, version string) string {
	f := strings.Split(name, ":")
	if len(f) != 3 || !wpCPERE.MatchString(name) || !wpVersionRE.MatchString(version) {
		return ""
	}
	edition := f[2]
	if edition == "" {
		edition = "*"
	}
	return "cpe:2.3:a:" + f[0] + ":" + f[1] + ":" + strings.ToLower(version) + ":*:*:*:" + edition + ":wordpress:*:*"
}

// wpProductName is how a component is named in its row's sentence: "WordPress", "WordPress plugin <slug>", "WordPress theme <slug>".
func wpProductName(c WebComponentRow) string {
	if c.Kind == "core" {
		return "WordPress"
	}
	return "WordPress " + c.Kind + " " + c.Slug
}

// wpName is a component in a line: its folder, or "WordPress itself".
func wpName(c WebComponentRow) string {
	if c.Kind == "core" {
		return "WordPress itself"
	}
	return c.Slug
}

// wpReadSentence says where a component's version was read; a plugin's readme can lag the code it ships.
func wpReadSentence(c WebComponentRow) string {
	how := map[string]string{"readme": "readme Stable tag and changelog", "style.css": "style.css", "generator": "generator tag", "opml": "OPML file"}[c.From]
	if how == "" {
		how = "the site's own files"
	}
	where := c.URL
	if where == "" {
		where = c.Site
	}
	if c.From == "readme" {
		return fmt.Sprintf("The version was read from %s (%s); a plugin's readme can lag its real version.", where, how)
	}
	return fmt.Sprintf("The version was read from %s (%s).", where, how)
}

// wpSiteLines are the "Checked" lines of one site: what was asked, found and matched; the components installed whose version could
// not be read; those the site refused to show or showed in a form that could not be read.
func wpSiteLines(site WPSiteRow, rows []WebComponentRow, matched int, compared bool, at string) []CheckRow {
	var found int
	core := ""
	var noVersion, denied, unreadable []string
	for _, c := range rows {
		if c.Site != site.Site {
			continue
		}
		switch {
		case c.Outcome == "denied":
			denied = append(denied, wpName(c))
		case c.Outcome == "unreadable":
			unreadable = append(unreadable, wpName(c))
		case c.Kind == "core":
			core = c.Version
		default:
			found++
		}
		if c.Outcome == "installed" && c.Version == "" {
			noVersion = append(noVersion, wpName(c))
		}
	}
	asked := 0
	for _, a := range site.Asked {
		if a != "core:" {
			asked++
		}
	}
	name := "WordPress"
	if core != "" {
		name += " " + core
	}
	text := fmt.Sprintf("%s at %s: %s asked, %d found, %s matched.", name, site.Site, plural(asked, "exploited component"), found, plural(matched, "exploited CVE"))
	if !compared {
		text = fmt.Sprintf("%s at %s: %s asked, %d found; their versions were not compared.", name, site.Site, plural(asked, "exploited component"), found)
	}
	out := []CheckRow{{Kind: "wordpress", At: at, Text: clipText(text, maxLineText)}}
	if n := len(noVersion); n > 0 {
		out = append(out, CheckRow{Kind: "wordpress", At: at, Text: clipText(fmt.Sprintf("%s installed on %s, but no version could be read: %s.",
			wpIsAre(n, "WordPress component"), site.Site, strings.Join(noVersion, ", ")), maxLineText)})
	}
	if n := len(denied); n > 0 {
		out = append(out, CheckRow{Kind: "wordpress", At: at, Text: clipText(fmt.Sprintf("WordPress at %s: could not read %s (the site refused): %s.",
			site.Site, plural(n, "component"), strings.Join(denied, ", ")), maxLineText)})
	}
	if n := len(unreadable); n > 0 {
		out = append(out, CheckRow{Kind: "wordpress", At: at, Text: clipText(fmt.Sprintf("WordPress at %s: could not read %s (the answer was not the file asked for): %s.",
			site.Site, plural(n, "component"), strings.Join(unreadable, ", ")), maxLineText)})
	}
	return out
}

// wpIsAre is "1 <noun> is" or "<n> <noun>s are".
func wpIsAre(n int, noun string) string {
	if n == 1 {
		return "1 " + noun + " is"
	}
	return plural(n, noun) + " are"
}

// wpNotRead are the "Not checked" lines of a site whose reads stopped early or left components out by the target's settings, or
// that was not read because its WordPress is under a path or the settings of the box's own target at its address could not be read
// or skip its port.
func wpNotRead(site WPSiteRow) []NotCheckedRow {
	switch site.Stopped {
	case "settings":
		return []NotCheckedRow{{Kind: "wordpress", Text: clipText(fmt.Sprintf(
			"WordPress at %s was not read: its address is also an IP target of this box, and that target's stored deep-scan settings cannot be read. Save that target's settings again.", site.Site), maxLineText)}}
	case "port":
		_, _, port, _ := wpSite(site.Site)
		return []NotCheckedRow{{Kind: "wordpress", Text: clipText(fmt.Sprintf(
			"WordPress at %s was not read: its address is also an IP target of this box, and that target's settings skip port %d.", site.Site, port), maxLineText)}}
	}
	if rest, ok := strings.CutPrefix(site.Stopped, "subpath"); ok {
		where := "under another path"
		if p, ok := strings.CutPrefix(rest, ":"); ok {
			where = "under " + p
		}
		return []NotCheckedRow{{Kind: "wordpress", Text: clipText(fmt.Sprintf(
			"WordPress %s on %s was not read: only a WordPress site at / is read.", where, site.Site), maxLineText)}}
	}
	var out []NotCheckedRow
	if site.Stopped != "" {
		why := map[string]string{
			"status:429": "the site answered 429 (too many requests)",
			"status:503": "the site answered 503 (unavailable)",
			"conn":       "three connections in a row failed",
			"cap":        "they reached the most requests a scan sends to one site",
			"time":       "they ran out of the time a scan gives them",
		}[site.Stopped]
		if w, ok := strings.CutPrefix(site.Stopped, "waf:"); ok {
			why = "a web application firewall (" + w + ") answered with its block page"
		}
		if why == "" {
			why = "they stopped early"
		}
		out = append(out, NotCheckedRow{Kind: "wordpress", Text: clipText(fmt.Sprintf(
			"WordPress at %s: the reads stopped because %s, so the components not read by then were not checked; what earlier scans found there is kept.", site.Site, why), maxLineText)})
	}
	if site.SkippedByPath > 0 {
		out = append(out, NotCheckedRow{Kind: "wordpress", Text: clipText(fmt.Sprintf(
			"WordPress at %s: %s left out because this target's settings skip their paths.", site.Site, wpIsAre(site.SkippedByPath, "component")), maxLineText)})
	}
	return out
}

// wpIssues are the WordPress components found installed: one surface issue per component and site (its key, wpSiteKey), severity
// info, its description and the file read as evidence (with the ?ver= of its assets on the page when there is one). Only the fields
// every issue has. An issue of a site is bound to no service: whichever port the site was read on, it is the same issue, and only a
// later read of its site closes it (wpCovered), never a port that closed.
func wpIssues(rows []WebComponentRow) []issueIn {
	var out []issueIn
	for _, c := range rows {
		if c.Outcome != "installed" {
			continue
		}
		key := keyWP + c.Kind + ":" + c.Slug + "@" + wpSiteKey(c.Site)
		what := wpProductName(c)
		if c.Kind == "core" {
			key = keyWP + "core@" + wpSiteKey(c.Site)
		}
		title, desc := what+" is installed", what+" is installed on "+c.Site+"; its version could not be read."
		if c.Version != "" {
			title = what + " " + c.Version + " is installed"
			desc = what + " " + c.Version + " is installed on " + c.Site + ". " + wpReadSentence(c)
		}
		evidence := []string{c.URL}
		if c.Ver != "" {
			evidence = append(evidence, "?ver="+c.Ver)
		}
		out = append(out, issueIn{engine: EngineSurface, key: key, severity: "info", title: clipText(title, 300),
			detail: IssueDetail{Description: desc, Evidence: evidence}})
	}
	return out
}

// wpKeyOf is the component ("plugin:<slug>", "theme:<slug>", "core:") and site key (wpSiteKey) of a WordPress issue key: after "wp:"
// of a surface key, after "@wp:" of a match key. ok is false for any other key.
func wpKeyOf(e IssueEngine, key string) (component, site string, ok bool) {
	var rest string
	switch {
	case e == EngineSurface && strings.HasPrefix(key, keyWP):
		rest = key[len(keyWP):]
	case e == EngineMatch && strings.Contains(key, keyWPMatch):
		rest = key[strings.Index(key, keyWPMatch)+len(keyWPMatch):]
	default:
		return "", "", false
	}
	component, site, ok = strings.Cut(rest, "@")
	if component == "core" {
		component = "core:"
	}
	return component, site, ok && site != ""
}

// wpCovered says this run's WordPress reads cover a WordPress issue: they ran to the end on its site (the one of its site key, over
// http or https) and asked about its component (WordPress itself too: "core:" is asked only when its version was read from the page
// or /wp-links-opml.php answered), and for a match issue, the comparison ran on that site. Otherwise the issue stays as it is: a
// site a firewall stopped, one not read this run, a component the settings left out or that got no answer.
func wpCovered(c Content, e IssueEngine, key string) bool {
	component, siteKey, ok := wpKeyOf(e, key)
	if !ok {
		return false
	}
	i := slices.IndexFunc(c.WordPressSites, func(r WPSiteRow) bool { return wpSiteKey(r.Site) == siteKey })
	if i < 0 || !c.WordPressSites[i].Finished {
		return false
	}
	site := c.WordPressSites[i].Site
	if !slices.Contains(c.WordPressSites[i].Asked, component) {
		return false
	}
	// read this run: a component the site refused to show or showed in a form that could not be read is not known to be gone (a 403 is
	// never "not installed"), and one whose version could not be read was not compared
	for _, r := range c.WebComponents {
		if r.Site == site && r.Kind+":"+r.Slug == component {
			if r.Outcome != "installed" || e == EngineMatch && r.Version == "" {
				return false
			}
			break
		}
	}
	return e != EngineMatch || c.wpCompared[site]
}
