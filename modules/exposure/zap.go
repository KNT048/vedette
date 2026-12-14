package exposure

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/knt048/vedette/core/egressip"
	"github.com/knt048/vedette/core/store"
)

// Passive web scan of the web ports of a verified target with the ZAP baseline (S-EXP-2, CONTRACT INV-24).
// ZAP runs in its own one-shot container with the spider and the passive rules only: no form is
// posted, no AJAX spider, no active scan. The container and its network are the host's (vedette-host op zap.baseline); exposure
// decides what to ask for (the web ports of a target that passed this run's gate), reads the report as untrusted data, and keeps
// the alerts apart from the exploited CVEs (a passive alert is something ZAP noticed, not a known exploited vulnerability).

// WebScanner runs ZAP's passive scan against one page and returns its JSON report (traditional JSON, at most MaxWebReport bytes).
// The scan calls it only for a web port of a target that passed the gate of that run (INV-1, INV-13), and only after the page is in the
// probe log (WebProbeLog). The page names the exact address exposure approved: an IP target's own IP, or the IP the domain's name
// pointed at when the surface scan checked it. The adapter must pin ZAP to it and never let ZAP resolve the name: --add-host
// Host:IP, a network that allows egress only to IP:Port (no DNS, so a redirect to another host or port fails at the network layer and
// is not followed), a non-public IP refused (it checks again itself), and, on every call, the host's own re-check that IP is the box's
// own egress (IP target), or that the domain's TXT token is still there and the name still points at IP (domain; the host resolves it
// only to check). ZAP runs with -silent (no unsolicited requests, no add-on
// update), the host's own passive plan (its spider and passive rules kept out of database consoles, version-control folders and the
// target's paths to skip), never an active rule. A run with a report is success; a page ZAP's spider could not fetch, or no report,
// is an error. The report is untrusted. A call that
// could not run for a reason that holds for the other pages too returns *NotNeeded (no host helper, the target's settings leave
// nothing to scan) or *NotRun (the host helper is older, ZAP's image is still downloading, an earlier ZAP run still holds the host); a
// reason that holds for this page only (its name now points elsewhere) returns *PageSkipped, and the other pages still run.
type WebScanner interface {
	Baseline(ctx context.Context, t ScanTarget, page WebPage) (WebScan, error)
}

// ImagePreparer is implemented by a WebScanner whose engine runs from an image the box downloads (ZAP's, about 1.2 GB): PrepareImage
// starts that download when the image is not on the box and returns without waiting for it. The module asks it when it is switched on
// and at the box's start with the module on (after an install or an update), so the first scan does not find the image missing.
type ImagePreparer interface {
	PrepareImage(ctx context.Context) error
}

// prepareTimeout bounds one PrepareImage: the host answers at once, the download runs on its side.
const prepareTimeout = 2 * time.Minute

// PrepareEngines fetches the images of the scan engines while the module is on (ImagePreparer). A failure is logged: a scan whose engine
// image is still missing then skips that step and says so.
func (s *Service) PrepareEngines(ctx context.Context) {
	s.runMu.Lock()
	off := s.off || s.closed
	s.runMu.Unlock()
	p, ok := s.cfg.Web.(ImagePreparer)
	if off || !ok {
		return
	}
	pctx, cancel := context.WithTimeout(ctx, prepareTimeout)
	defer cancel()
	if err := p.PrepareImage(pctx); err != nil {
		s.cfg.Log.WarnContext(ctx, "exposure: fetching the ZAP image failed; a scan skips the web step until it is on the box", "error", err)
	}
}

// PageSkipped is a page the WebScanner did not scan for a reason of this page alone (its name no longer points at the address
// exposure approved); the scan says why on that page's line and goes on with the next page.
type PageSkipped struct{ Reason string }

func (e *PageSkipped) Error() string { return e.Reason }

// WebPage is one page to scan: URL (http or https, host Host, path /), the address IP and TCP port Port ZAP is pinned to.
type WebPage struct {
	URL  string
	Host string // the name in the URL: the IP itself for an IP target, a name under the verified domain for a domain
	IP   netip.Addr
	Port int
}

// WebProbe is the probe log row of a page ZAP is about to be started on (LEGAL §3). A spider finds its URLs while it runs, so the
// probe-log unit of a ZAP run is the page with its scope, written before it starts: one address and port, the URL, the tool and its
// options, the time. The spider's own requests stay inside that scope because the host's network fence
// allows nothing else; they are not logged one by one.
type WebProbe struct {
	ID   string
	IP   string
	Port int
	URL  string
	Tool string
}

// WebProbeLog is implemented by the ProbeLog of Config.Probes next to the template probes: RecordWebProbe must have written the row
// when it returns without an error; the page is not scanned when it fails, or when Config.Probes does not implement it.
type WebProbeLog interface {
	RecordWebProbe(ctx context.Context, p WebProbe) error
}

// WebScan is what one run produced: ZAP's JSON report as it was written. CutShort (active scan only) says the active scan reached its
// time limit before it finished: the report holds what it found until then.
type WebScan struct {
	Report   []byte
	CutShort bool
	// Guard is what the run's link guard did (GuardArmed, ...; "" from an older host), GuardSkipped the URLs of the page it kept ZAP
	// from requesting: an issue seen at one of them is not "gone", and a page whose guard did not keep working closes nothing.
	Guard        string
	GuardSkipped []WebGuardSkip
	// DisruptiveRules (active scan only) are the ZAP plugin ids the host runs only with the disruptive rules, or more strongly with
	// them (its rule split): an alert of one of them in a pass with the disruptive rules is closed only by another such pass. Empty
	// (an older host): every alert of a pass with the disruptive rules counts as one of them.
	DisruptiveRules []string
	// RoughRules (active scan only) are the ZAP plugin ids of DisruptiveRules the host runs only with the disruptive rules by their
	// class (SQL Injection, whose stronger payloads alone need them, is not one): an open issue of one of them goes "gone" only after a
	// pass that ran the disruptive rules, whatever its stored detail.zap.disruptive says (a rule that joined the class after its issue
	// was stored). Empty (an older host): the stored flag decides.
	RoughRules []string
	// DisruptiveRefused (active scan only) is set when the step asked for the disruptive rules and the host ran the page without them
	// (its own checks: no grant of a person's press that holds, or the box's gateway behind carrier-grade NAT or unreadable): the
	// plain reason. The page then counts as a page of a pass without them.
	DisruptiveRefused string
	// SkippedRules (active scan only) are the ZAP plugin ids the host left out of this page, or ran with weaker payloads, because of
	// the target's deep-scan settings: an alert of one of them is not "gone" from this page.
	SkippedRules []string
	// Rules (an active scan run with its page's passive scan, CombinedWebScanner) are the ZAP plugin ids of the active rules it ran:
	// the report's alerts of other rules are the passive ones of the same run, which the passive step read.
	Rules []string
	// Ajax (an active scan, and the passive report of the same run) says what became of ZAP's AJAX spider, which the scanner asks
	// for on an active page that posts forms and is not gentle (ScanTarget.WebAjax): AjaxRan (the report's pages include the ones it
	// found), AjaxMemory (not run: the box lacked the memory; MemAvailableMB and MemTotalMB are what the host read, AjaxMinAvailableMB
	// and AjaxMinTotalMB the least it runs it with, all 0 when it could not read it), AjaxNoURLs (it found nothing: its browser did
	// not load the page), "" (not asked, not allowed by the host, or an older host).
	Ajax                                                           string
	MemAvailableMB, MemTotalMB, AjaxMinAvailableMB, AjaxMinTotalMB int64
	// BeforeAjax (the passive report of a run whose AJAX spider ran) is the passive report of the regular spider's pages, written
	// before the browser started: only the alerts that are not in it were found with the AJAX spider. nil when the host kept none.
	BeforeAjax []byte
}

// Limits of the passive web scan (INV-24).
const (
	MaxWebReport = 4 << 20 // bytes of a ZAP report that are read; a bigger one is refused
	// MaxWebScans bounds the pages one scan hands to ZAP (each run takes up to 1 GiB and minutes: ponytail: four, then "not scanned"
	// lines; upgrade: a setting once a measurement on real hardware says how many fit).
	MaxWebScans    = 4
	WebScanTimeout = 8 * time.Minute // one page: the spider runs 1 minute and the passive rules wait at most 4 (the host's plan)

	maxWebFindings = 200 // rows kept per snapshot
	maxZapAlerts   = 500 // alerts one report may hold before it is refused
	maxWebURLs     = 3   // sample URLs kept per alert
	maxWebURL      = 300 // characters of a sample URL; longer is dropped
	maxWebName     = 120
	maxWebText     = 400
	webTool        = "ZAP baseline passive: spider 1 minute, GET only, no forms, no AJAX spider, no active scan"
)

// The lines of the passive web scan under "Not checked" (INV-24).
const (
	// notSetUpWeb is the line of every scan while no WebScanner is wired (the ZAP container is not set up on this box).
	notSetUpWeb = "Passive web scan (ZAP) is not set up on this box yet." //nolint:gosec // a sentence about the passive web scan, not a credential
	notWebNoLog = "Passive web scan (ZAP) did not run: the probe log is not available, and nothing is sent without it."
	notWebNone  = "Passive web scan (ZAP): no service answered HTTP, so no page was scanned (%s)."
	// The line of an IP scan whose service identification did not complete (notWebNone would read as "no web site"),
	// and of an address that answers on every port (its "open" web ports are the router's, not sites).
	notWebNoIdent = "Passive web scan (ZAP) did not run: service identification did not run or did not finish, so the web ports are not known."
	notWebTarpit  = "Passive web scan (ZAP) did not run: this address answers on more ports than a normal box exposes, so its web ports cannot be told apart."
	notWebFail    = "Passive web scan (ZAP) failed, so the page was not checked. The box log has the error."
	notWebSlow    = "Passive web scan (ZAP) did not finish within 8 minutes, so the page was not checked."
	// notActiveNotRead is a page attacked in one run with its passive scan whose passive report gave no page or could not be read:
	// the active pass takes only pages the passive scan read, so its active results are not used (and close nothing).
	notActiveNotRead = "Active web scan (ZAP) ran in the same run as the passive scan, but that run's passive report gave no page that could be read, so its active results are not used."
	// notWebSlowAhead is notWebSlow of a page whose passive and active scans ran in one ZAP run (CombinedScanTimeout).
	notWebSlowAhead = "Web scan (ZAP, passive and active rules in one run) did not finish within 25 minutes, so the page was not checked."
	notWebUnread    = "Passive web scan (ZAP) returned a report that could not be read, so the page was not checked."
	notWebNoPage    = "ZAP reported no page at this address (no answer, a different protocol or a blocked request), so nothing was checked there."
)

// WebFindingRow is one ZAP alert on one scanned page (contract.ts WebFinding): a passive rule matched something in the responses.
// Risk is high, medium, low or info; Confidence is low, medium, high or confirmed (ZAP's own words). CWE is 0 when ZAP names none.
// URLs are at most maxWebURLs sample pages of the scanned site that showed it; Count is how many pages did.
type WebFindingRow struct {
	Site        string   `json:"site"`
	PluginID    string   `json:"plugin_id"`
	Name        string   `json:"name"`
	Risk        string   `json:"risk"`
	Confidence  string   `json:"confidence"`
	CWE         int      `json:"cwe"`
	Description string   `json:"description"`
	Solution    string   `json:"solution"`
	URLs        []string `json:"urls"`
	Count       int      `json:"count"`
	// zaprules.go: Group is "fix" or "hardening" by content/zap/vedette-baseline.conf; Software the versions ZAP read.
	Group    string        `json:"group"`
	Software []WebSoftware `json:"software"`
	// Pass is "active" for an alert of ZAP's active scan (an attack request showed it), "" for one of the passive baseline.
	Pass string `json:"pass,omitempty"`
	// Disruptive (active only) says the alert came from a rule that runs only with the disruptive rules (WebScan.DisruptiveRules) in
	// a pass that ran them: only another such pass closes its issue.
	Disruptive bool `json:"disruptive,omitempty"`
	// Ajax (either pass) says the pass that showed it read the pages ZAP's AJAX spider found too (WebScan.Ajax): only another such
	// pass closes its issue, so a run whose box lacked the memory for the AJAX spider never closes what only it can reach.
	Ajax bool `json:"ajax,omitempty"`
}

var (
	zapRisks       = []string{"info", "low", "medium", "high"}                        // ZAP riskcode 0..3
	zapConfidences = []string{"false_positive", "low", "medium", "high", "confirmed"} // ZAP confidence 0..4
)

// ErrBadReport says the report is not one this parser reads. The scan says it could not read it; it never reads as "no alerts".
var ErrBadReport = errors.New("exposure: unreadable ZAP report")

// ErrNoPage says the report has no entry for the scanned address, so ZAP saw no page there.
var ErrNoPage = errors.New("exposure: ZAP reported no page at the scanned address")

// zapNum is a number as ZAP prints it: a JSON string of digits ("2") or a JSON number. Anything else (a float, null, text) is refused.
type zapNum int

func (n *zapNum) UnmarshalJSON(b []byte) error {
	s := string(b)
	if len(b) > 0 && b[0] == '"' {
		var err error
		if s, err = strconv.Unquote(s); err != nil {
			return ErrBadReport
		}
	}
	v, err := strconv.Atoi(s)
	if err != nil || v < -1 || v > 1<<30 {
		return ErrBadReport
	}
	*n = zapNum(v)
	return nil
}

type zapReport struct {
	Site *[]struct {
		Name   string `json:"@name"`
		Alerts []struct {
			PluginID   *zapNum `json:"pluginid"`
			Alert      string  `json:"alert"`
			Name       string  `json:"name"`
			RiskCode   *zapNum `json:"riskcode"`
			Confidence *zapNum `json:"confidence"`
			CWE        zapNum  `json:"cweid"`
			Desc       string  `json:"desc"`
			Solution   string  `json:"solution"`
			Instances  []struct {
				URI string `json:"uri"`
			} `json:"instances"`
		} `json:"alerts"`
	} `json:"site"`
}

// ParseZAPReport reads a ZAP JSON report (the traditional-json template) of a scan of page. The report is untrusted:
// a bigger one than MaxWebReport, one that is not JSON of the expected shape, a risk or confidence that is not ZAP's, or more than
// maxZapAlerts alerts is refused as ErrBadReport, never read as "no alerts". Unknown fields are ignored. Only the site entry of the
// scanned address counts (ZAP lists every host it saw); a report without one is ErrNoPage. Text is stripped of markup, printable
// only and clipped; a sample URL that is not http(s) on the scanned host is dropped.
func ParseZAPReport(raw []byte, page string) ([]WebFindingRow, error) {
	if len(raw) == 0 || len(raw) > MaxWebReport {
		return nil, fmt.Errorf("%w: %d bytes", ErrBadReport, len(raw))
	}
	var rep zapReport
	if err := json.Unmarshal(raw, &rep); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBadReport, err)
	}
	if rep.Site == nil {
		return nil, fmt.Errorf("%w: no site list", ErrBadReport)
	}
	want, ok := pageKey(page)
	if !ok {
		return nil, fmt.Errorf("%w: scanned address %q", ErrBadReport, page)
	}
	rows, alerts, matched := []WebFindingRow{}, 0, false
	for _, site := range *rep.Site {
		if k, ok := pageKey(site.Name); !ok || k != want {
			continue
		}
		matched = true
		for _, a := range site.Alerts {
			if alerts++; alerts > maxZapAlerts {
				return nil, fmt.Errorf("%w: more than %d alerts", ErrBadReport, maxZapAlerts)
			}
			if a.PluginID == nil || a.RiskCode == nil || a.Confidence == nil || *a.RiskCode < 0 || int(*a.RiskCode) >= len(zapRisks) || *a.PluginID < 0 ||
				*a.Confidence < 0 || int(*a.Confidence) >= len(zapConfidences) {
				return nil, fmt.Errorf("%w: an alert without a plugin id, or with a risk or confidence that is not ZAP's", ErrBadReport)
			}
			if *a.Confidence == 0 { // ZAP's "false positive": the rule itself says it is not a finding
				continue
			}
			name := a.Name
			if name == "" {
				name = a.Alert
			}
			urls, seen := []string{}, map[string]bool{}
			for _, in := range a.Instances {
				if u, ok := sampleURL(in.URI, want); ok && !seen[u] {
					seen[u] = true
					if len(urls) < maxWebURLs {
						urls = append(urls, u)
					}
				}
			}
			cwe := int(a.CWE)
			if cwe < 0 {
				cwe = 0
			}
			row, ok := cleanWebRow(WebFindingRow{Site: page, PluginID: strconv.Itoa(int(*a.PluginID)), Name: plainText(name, maxWebName), Risk: zapRisks[*a.RiskCode],
				Confidence: zapConfidences[*a.Confidence], CWE: cwe, Description: plainText(a.Desc, maxWebText), Solution: plainText(a.Solution, maxWebText),
				URLs: urls, Count: len(a.Instances)})
			if !ok {
				return nil, fmt.Errorf("%w: an alert without a name", ErrBadReport)
			}
			rows = append(rows, row)
		}
	}
	if !matched {
		return nil, ErrNoPage
	}
	return rows, nil
}

// pageKey is scheme, lower-case host and effective port of an http(s) address: two spellings of the same page are equal.
func pageKey(raw string) (string, bool) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil {
		return "", false
	}
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
	}
	return u.Scheme + "://" + strings.ToLower(u.Hostname()) + ":" + port, true
}

// sampleURL keeps an instance address only when it is an http(s) page of the scanned site, printable and not longer than maxWebURL,
// and keeps scheme, host and path only: the query string and fragment (where ZAP's own rules find session ids and passwords) and any
// user info are dropped, so no secret is stored, exported or shown.
func sampleURL(raw, site string) (string, bool) {
	if utf8.RuneCountInString(raw) > maxWebURL || field(raw, maxWebURL) != raw {
		return "", false
	}
	if k, ok := pageKey(raw); !ok || k != site {
		return "", false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", false
	}
	// Path parameters carry session ids too ("/app;jsessionid=…"): the path ends at the first ';'.
	if i := strings.IndexByte(u.Path, ';'); i >= 0 {
		u.Path, u.RawPath = u.Path[:i], ""
	}
	if u.Path == "" {
		u.Path = "/"
	}
	out := (&url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path, RawPath: u.RawPath}).String()
	return out, utf8.RuneCountInString(out) <= maxWebURL
}

// plainText turns the HTML ZAP writes into text that cannot carry markup: tags removed (a "<" starts a tag only before a letter, "/" or
// "!"), entities decoded, anything not printable and any "<" or ">" left replaced by a space, spaces collapsed, at most n characters
// (a cut text ends in an ellipsis).
func plainText(s string, n int) string {
	var b strings.Builder
	inTag := false
	rs := []rune(strings.ToValidUTF8(s, ""))
	for i, r := range rs {
		switch {
		case inTag:
			if r == '>' {
				inTag = false
				b.WriteByte(' ')
			}
		case r == '<' && i+1 < len(rs) && (unicode.IsLetter(rs[i+1]) || rs[i+1] == '/' || rs[i+1] == '!'):
			inTag = true
			b.WriteByte(' ')
		default:
			b.WriteRune(r)
		}
	}
	clean := strings.Map(func(r rune) rune {
		if r == '<' || r == '>' || unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			return ' '
		}
		return r
	}, html.UnescapeString(b.String()))
	out := strings.Join(strings.Fields(clean), " ")
	if r := []rune(out); len(r) > n {
		out = strings.TrimSpace(string(r[:n-1])) + "…"
	}
	return out
}

// markAjax marks the passive rows of a run whose AJAX spider ran: only an alert the regular spider's pages did not show (not in the
// passive report written before the browser started, before) was found with the AJAX spider; without that report, or with one that
// cannot be read, every row is, so none is closed by a pass that never looked where it was.
func markAjax(rows []WebFindingRow, before []byte, page string) {
	pre, err := parseZAPWithRules(before, page)
	seen := map[string]bool{}
	for _, r := range pre {
		seen[r.PluginID] = true
	}
	for i := range rows {
		rows[i].Ajax = before == nil || err != nil && !errors.Is(err, ErrNoPage) || !seen[rows[i].PluginID]
	}
}

// cleanWebRow is the one check a web finding passes before it is stored (INV-10, INV-24); ok is false for a row that is not one.
// Ajax is kept on a passive row too: the passive rules of a run with the AJAX spider read its pages.
func cleanWebRow(r WebFindingRow) (WebFindingRow, bool) {
	r.Name, r.PluginID = plainText(r.Name, maxWebName), field(r.PluginID, 12)
	if r.Pass != passActive {
		r.Pass, r.Disruptive = "", false
	}
	r.Description, r.Solution = plainText(r.Description, maxWebText), plainText(r.Solution, maxWebText)
	if r.Name == "" || r.PluginID == "" || !slices.Contains(zapRisks, r.Risk) || !slices.Contains(zapConfidences[1:], r.Confidence) {
		return WebFindingRow{}, false
	}
	if _, ok := pageKey(r.Site); !ok || utf8.RuneCountInString(r.Site) > maxWebURL || field(r.Site, maxWebURL) != r.Site {
		return WebFindingRow{}, false
	}
	if r.CWE < 0 || r.CWE > 1<<20 {
		r.CWE = 0
	}
	site, _ := pageKey(r.Site)
	urls := []string{}
	for _, u := range r.URLs {
		if u, ok := sampleURL(u, site); ok && len(urls) < maxWebURLs && !slices.Contains(urls, u) {
			urls = append(urls, u)
		}
	}
	r.URLs = urls
	r.Count = max(r.Count, len(urls))
	return r, true
}

// sanitizeWeb keeps the rows that pass cleanWebRow, "Fix this" first and the highest risk first inside each group, at most maxWebFindings.
func sanitizeWeb(in []WebFindingRow) []WebFindingRow {
	out := []WebFindingRow{}
	for _, r := range in {
		if r, ok := cleanWebRow(r); ok {
			out = append(out, r)
		}
	}
	sortWebGroups(out) // "Fix this" first, so the cap never cuts them before hardening rows
	if len(out) > maxWebFindings {
		out = out[:maxWebFindings]
	}
	return out
}

// webPort is one open port that answered HTTP, with the reading webPages ranks it by.
type webPort struct {
	ip     netip.Addr
	port   int
	tls    bool
	titled bool     // the page had a title: an application, not a bare server answering
	bounce bool     // the page only redirects (a Location and no title): mostly plain HTTP sending people to the TLS port
	certs  []string // names the TLS certificate showed
}

// webPorts lists the open ports of the addresses in addrs that answered HTTP (answeredHTTP), whatever their number and whatever name
// nmap or the port list gave them, and every open port it looked at. A port the surface scan did not report but service
// identification found counts as well.
func webPorts(c Content, addrs map[netip.Addr]bool) (web []webPort, checked map[netip.Addr][]int) {
	svc := map[string]ServiceRow{}
	for _, r := range c.Services {
		svc[portKey(r.IP, r.Port)] = r
	}
	checked = map[netip.Addr][]int{}
	seen := map[string]bool{}
	visit := func(p PortRow) {
		a, err := netip.ParseAddr(p.IP)
		if err != nil || !addrs[a.Unmap()] {
			return
		}
		a = a.Unmap()
		// the reading the writer stores (limits, printable text), so a port is web here exactly when its stored is_web says so
		p = sanitizePortIdent(PortRow{IP: p.IP, Port: p.Port, Service: p.Service, Product: p.Product, Ident: p.Ident}, p)
		k := portKey(a.String(), p.Port)
		if seen[k] {
			return
		}
		seen[k] = true
		checked[a] = append(checked[a], p.Port)
		r := svc[k]
		if answeredHTTP(p, r) {
			web = append(web, webPort{ip: a, port: p.Port, tls: webTLS(p, r), titled: p.Title != "", bounce: p.Location != "" && p.Title == "", certs: p.CertNames})
		}
	}
	for _, p := range c.Ports {
		visit(p)
	}
	for _, r := range c.Services { // a port only service identification found
		visit(PortRow{IP: r.IP, Port: r.Port, Service: r.Name})
	}
	return web, checked
}

// webTLS says the web port speaks TLS: nmap's "ssl/http" or "https" names say so, a plain "http" a probe named says it does not, and
// when the name does not say (a page read by the surface scan alone) the certificate it showed, or the usual TLS web ports.
func webTLS(p PortRow, r ServiceRow) bool {
	name := strings.ToLower(firstOf(r.Name, p.Service))
	switch {
	case strings.HasPrefix(name, "ssl/") || strings.HasPrefix(name, "https"):
		return true
	case (name == "http" || name == "http-alt") && (r.Method == "probed" || p.Ident == IdentProbed):
		return false
	}
	return len(p.CertNames) > 0 || p.Port == 443 || p.Port == 8443
}

// webInterest orders the pages a scan may take: a page with its own content before one that only redirects (a page on port 80 that sends
// people to the TLS port), a titled page (an application) before a bare answer, the usual ports before the rest, TLS before plain
// HTTP, then the name and the port number so the order is the same on every run.
func webInterest(a, b WebPage, aw, bw webPort) int {
	rank := func(p WebPage, w webPort) int {
		n := 0
		if w.bounce {
			n += 8
		}
		if !w.titled {
			n += 4
		}
		if p.Port != 443 && p.Port != 80 {
			n += 2
		}
		if strings.HasPrefix(p.URL, "http://") {
			n++
		}
		return n
	}
	if d := rank(a, aw) - rank(b, bw); d != 0 {
		return d
	}
	if d := strings.Compare(a.Host, b.Host); d != 0 {
		return d
	}
	return a.Port - b.Port
}

func hostIPs(h HostRow) []string {
	out := make([]string, 0, len(h.IPs))
	for _, x := range h.IPs {
		out = append(out, x.IP)
	}
	return out
}

// targetAddrs is the addresses of a scan's target a web service may be on, and for a domain the names it has at each: an IP target's
// own IP, or the public addresses of the domain's names (the domain itself or a name under it) as the surface scan saw them.
func targetAddrs(st ScanTarget, c Content) (map[netip.Addr]bool, map[netip.Addr][]string) {
	addrs, names := map[netip.Addr]bool{}, map[netip.Addr][]string{}
	switch st.Kind {
	case KindIP:
		if ip, err := netip.ParseAddr(st.Value); err == nil {
			addrs[ip] = true
		}
	case KindDomain:
		for _, h := range c.Hosts {
			name := strings.ToLower(h.Name)
			if !domainRE.MatchString(name) || (name != st.Value && !strings.HasSuffix(name, "."+st.Value)) {
				continue
			}
			var all []netip.Addr
			for _, raw := range append([]string{h.IP}, hostIPs(h)...) { // the name's address and every public IPv4 of it: the deep step scans each
				if y, err := netip.ParseAddr(raw); err == nil && y.Unmap().Is4() && egressip.IsPublicIPv4(y.Unmap()) && !slices.Contains(all, y.Unmap()) {
					all = append(all, y.Unmap())
				}
			}
			for _, a := range all {
				addrs[a] = true
				if !slices.Contains(names[a], name) {
					names[a] = append(names[a], name)
				}
			}
		}
		for _, ns := range names {
			slices.Sort(ns)
		}
	}
	return addrs, names
}

// webPages lists the pages of this scan's target a passive web scan may ask for: at most MaxWebScans in the order of interest, and the
// ones it leaves out. A page is a service that answered HTTP, on any port, for an IP target and a domain alike. On the usual ports 80
// and 443 each name of a domain is a page (sites differ by name); on any other port the address is one page, under the name its
// certificate shows if one does. An address or name that is not one of the target's is never in the list, so a hostile report from the
// runner cannot widen it.
func webPages(st ScanTarget, c Content) (pages, skipped []WebPage) {
	addrs, names := targetAddrs(st, c)
	web, _ := webPorts(c, addrs)
	var all []WebPage
	info := map[string]webPort{}
	add := func(p WebPage, w webPort) {
		if _, dup := info[p.URL]; !dup {
			info[p.URL] = w
			all = append(all, p)
		}
	}
	for _, w := range web {
		if st.Skips(w.port) { // a port this target's settings skip gets no page
			continue
		}
		if st.Kind == KindIP {
			add(WebPage{URL: pageURL(w.tls, w.ip.String(), w.port), Host: w.ip.String(), IP: w.ip, Port: w.port}, w)
			continue
		}
		ns := names[w.ip]
		if w.port == 80 || w.port == 443 {
			for _, n := range ns {
				add(WebPage{URL: pageURL(w.tls, n, w.port), Host: n, IP: w.ip, Port: w.port}, w)
			}
			continue
		}
		n := ns[0]
		for _, cn := range w.certs { // the name the certificate shows, when it is one of the target's names at this address
			if cn = strings.ToLower(cn); slices.Contains(ns, cn) {
				n = cn
				break
			}
		}
		add(WebPage{URL: pageURL(w.tls, n, w.port), Host: n, IP: w.ip, Port: w.port}, w)
	}
	slices.SortStableFunc(all, func(a, b WebPage) int { return webInterest(a, b, info[a.URL], info[b.URL]) })
	if len(all) > MaxWebScans {
		return all[:MaxWebScans], all[MaxWebScans:]
	}
	return all, nil
}

// checkedWebPorts is the part of the "no page" line that names what was looked at: the open ports of the target's addresses.
func checkedWebPorts(st ScanTarget, c Content) string {
	addrs, _ := targetAddrs(st, c)
	_, checked := webPorts(c, addrs)
	seen := map[int]bool{}
	var ports []int
	for _, ps := range checked {
		for _, p := range ps {
			if !seen[p] {
				seen[p] = true
				ports = append(ports, p)
			}
		}
	}
	if len(ports) == 0 {
		return "no open port was found"
	}
	slices.Sort(ports)
	shown := make([]string, 0, len(ports))
	for i, p := range ports {
		if i == 20 {
			shown = append(shown, fmt.Sprintf("and %d more", len(ports)-i))
			break
		}
		shown = append(shown, strconv.Itoa(p))
	}
	return "open ports checked: " + strings.Join(shown, ", ")
}

func pageURL(tls bool, host string, port int) string {
	scheme, def := "http", 80
	if tls {
		scheme, def = "https", 443
	}
	if port == def {
		return scheme + "://" + host + "/"
	}
	return fmt.Sprintf("%s://%s:%d/", scheme, host, port)
}

// PathExcluder is implemented by a WebScanner whose ZAP runs leave out the URL path prefixes of ScanTarget.SkipPaths (its spider and
// its rules never request them). Without it, a scan with paths to skip sends ZAP nothing: its spider follows links wherever they go.
type PathExcluder interface {
	ExcludesPaths() bool
}

// notWebPaths is the line of a ZAP step left out because this box's ZAP cannot leave out the target's web paths to skip.
func notWebPaths(set ScanSet) string {
	return NotBySettings(set) + " This target has web paths to skip, and this box's web scan cannot leave them out yet, so it did not run (it follows links wherever they go)."
}

// addSkippedPaths adds the web paths to skip of a pass on page to list (Content.WebSkippedPaths), each once.
func addSkippedPaths(list []string, page string, paths []string) []string {
	for _, p := range paths {
		if k := siteOf(page) + " " + p; !slices.Contains(list, k) {
			list = append(list, k)
		}
	}
	return list
}

// underSkippedPath says one of urls (an issue's evidence) is under a path prefix of prefixes, as the host's excludes match it: the
// prefix as written, in any case, at the start of the URL's path.
func underSkippedPath(urls, prefixes []string) bool {
	for _, raw := range urls {
		u, err := url.Parse(raw)
		if err != nil {
			continue
		}
		p := strings.ToLower(u.EscapedPath())
		if slices.ContainsFunc(prefixes, func(prefix string) bool { return strings.HasPrefix(p, strings.ToLower(prefix)) }) {
			return true
		}
	}
	return false
}

// webKeepsPaths says the web scans may run on st: it has no web path to skip, or the web scanner leaves them out.
func (s *Service) webKeepsPaths(st ScanTarget) bool {
	if len(st.SkipPaths) == 0 {
		return true
	}
	pe, ok := s.cfg.Web.(PathExcluder)
	return ok && pe.ExcludesPaths()
}

// webPassive is the web step of a scan (INV-24), after service identification and before the snapshot is stored: ZAP's baseline on
// each page webPages lists, one after the other, each page in the probe log first. Without a WebScanner the scan records
// notSetUpWeb. Like identify it ends the scan only when the run is stopped: a page that failed, was unavailable or whose report could
// not be read is a "Not checked" line, and the pages already scanned and the rest are kept. A report that could not be read is never
// "no alerts".
//
// act is the target of the active pass (webActive): a page whose active scan this run takes anyway runs both scans in one ZAP run
// when the scanner can (aheadCall, CombinedWebScanner), and the active pass then takes its outcome (c.webAhead).
func (s *Service) webPassive(ctx context.Context, st ScanTarget, c Content, act ScanTarget) (Content, error) {
	if s.cfg.Web == nil {
		c.NotChecked = append(c.NotChecked, NotCheckedRow{Kind: "web", Text: notSetUpWeb})
		return c, nil
	}
	if !s.webKeepsPaths(st) { // its spider would follow links into the paths to skip
		c.NotChecked = append(c.NotChecked, NotCheckedRow{Kind: "web", Text: "Passive web scan (ZAP): " + notWebPaths(st.Set)})
		return c, nil
	}
	pages, skipped := webPages(st, c)
	if c.wafWhy != "" { // INV-48: a page a firewall answers the box with its block page is not scanned; its place goes to the next page
		all := slices.DeleteFunc(append(slices.Clone(pages), skipped...), func(p WebPage) bool { return pageBlocked(c, p) })
		dropped := len(pages) + len(skipped) - len(all)
		if dropped > 0 {
			shortOn(ctx, stepKeyZAP, c.wafWhy)
			if act.Mode.WebActive { // the active pass would have attacked them
				shortOn(ctx, stepKeyZAPActive, c.wafWhy)
			}
		}
		pages, skipped = all[:min(len(all), MaxWebScans)], all[min(len(all), MaxWebScans):]
		if len(all) == 0 && dropped > 0 {
			return c, nil // the line says why: every page is the firewall's
		}
	}
	// INV-31: no page goes to an address on the shared exclusion list; a list that cannot be read sends no page at all
	sf, err := s.safety(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return c, ctx.Err()
		}
		s.cfg.Log.ErrorContext(ctx, "exposure: reading the shared safety settings failed", "target", st.Value, "error", err)
		c.NotChecked = append(c.NotChecked, NotCheckedRow{Kind: "web", Text: notSafetyRead})
		return c, nil
	}
	kept, said := pages[:0], map[netip.Addr]bool{}
	for _, p := range pages {
		if sf.excluded(p.IP) {
			if !said[p.IP] {
				said[p.IP] = true
				c.NotChecked = append(c.NotChecked, NotCheckedRow{Kind: "web", Text: clipText(fmt.Sprintf(notDeepExcluded, p.IP), maxLineText)})
			}
			continue
		}
		kept = append(kept, p)
	}
	pages = kept
	if len(pages) > 0 { // the ports seen open earlier must still answer (probes.go): a page on a port that stopped answering is not read
		if !s.beforeEngine(ctx, st, &c, stepKeyZAP, stepNameZAP, "web") {
			return c, nil
		}
		pages = slices.DeleteFunc(pages, func(p WebPage) bool { return s.lostPort(ctx, p.IP.String(), p.Port) })
		if len(pages) == 0 {
			c.NotChecked = append(c.NotChecked, NotCheckedRow{Kind: "web", Text: clipText("Passive web scan (ZAP) did not run. "+s.lostText(ctx, st, s.observerOf(ctx).lostOf()), maxLineText)})
			return c, nil
		}
	}
	if len(pages) == 0 {
		text := fmt.Sprintf(notWebNone, checkedWebPorts(st, c))
		if gap, why := identificationIncomplete(c); gap && st.Kind == KindIP {
			text = notWebNoIdent
			if why == notAnswersEverywhere {
				text = notWebTarpit
			}
		}
		c.NotChecked = append(c.NotChecked, NotCheckedRow{Kind: "web", Text: text})
		return c, nil
	}
	plog, _ := s.cfg.Probes.(WebProbeLog)
	if plog == nil {
		c.NotChecked = append(c.NotChecked, NotCheckedRow{Kind: "web", Text: notWebNoLog})
		return c, nil
	}
	var scanned, together []string // together: the pages read in one run with their active scan
	alerts := 0
	steps := stepsOf(ctx) // INV-30: each page ZAP is asked for is a call of the ZAP step
	rs := runStepsOf(ctx)
	noAhead := false // the host cannot run both scans of a page in one run (ErrNoCombined): the pages run one scan at a time
	for i, page := range pages {
		pst := st
		if st.Kind == KindDomain { // a page on an address that is an IP target too: that target's web paths to skip apply as well
			it, found, err := loadTargetByValue(ctx, s.cfg.DB.Reader(), page.IP.Unmap().String())
			switch {
			case err != nil:
				s.cfg.Log.ErrorContext(ctx, "exposure: reading the settings of a page's address failed", "target", st.Value, "page", page.URL, "error", err)
				c.NotChecked = append(c.NotChecked, NotCheckedRow{Kind: "web", Text: clipText(page.URL+": "+notWebFail, maxLineText)})
				continue
			case found && it.Deep.Problem != nil:
				c.NotChecked = append(c.NotChecked, NotCheckedRow{Kind: "web", Text: clipText(page.URL+": "+deepSettingsUnread, maxLineText)})
				continue
			case found:
				pst.SkipPaths = intersect(DeepSettings{SkipPaths: st.SkipPaths}, it.Deep).SkipPaths
			}
			if !s.webKeepsPaths(pst) { // that target's paths, which this box's ZAP cannot leave out
				c.NotChecked = append(c.NotChecked, NotCheckedRow{Kind: "web", Text: clipText(page.URL+": "+notWebPaths(st.Set), maxLineText)})
				continue
			}
		}
		call, ahead := activeCall{}, false
		blocked := activeBlock(c, page) != ""
		if !noAhead && !blocked { // a page the active scan never attacks (an admin console, a root not read): its baseline alone (webActive says why)
			var err error
			if call, ahead, err = s.aheadCall(ctx, act, pst, page, c.webAheadAt); err != nil {
				return c, err
			}
		}
		tool, wait, say := webTool, WebScanTimeout, fmt.Sprintf("page %d of %d: %s", i+1, len(pages), page.URL)
		if ahead {
			tool, wait, say = call.tool, CombinedScanTimeout, say+" (passive and active rules in one ZAP run)"
		}
		rs.say(stepKeyZAP, say)
		if err := plog.RecordWebProbe(ctx, WebProbe{ID: store.NewID("pb"), IP: page.IP.String(), Port: page.Port, URL: page.URL, Tool: tool}); err != nil { // LEGAL §3: logged before ZAP starts
			if ctx.Err() != nil {
				return c, err
			}
			s.cfg.Log.ErrorContext(ctx, "exposure: writing the probe log of the web step failed", "target", st.Value, "page", page.URL, "error", err)
			c.NotChecked = append(c.NotChecked, NotCheckedRow{Kind: "web", Text: notWebNoLog})
			skipped = append(skipped, pages[i:]...)
			break
		}
		steps.begin(StepZAP, false)
		res, slow, err := s.webPage(ctx, pst, page, call, ahead, wait, &c, &noAhead)
		if err == nil {
			rows, perr := parseZAPWithRules(res.Report, page.URL) // The rule list applied
			c.WebSkippedPaths = addSkippedPaths(c.WebSkippedPaths, page.URL, pst.SkipPaths)
			c.addGuard(page.URL, res.Guard, res.GuardSkipped)
			ajax := res.Ajax == AjaxRan // read in one run with the active scan, whose AJAX spider ran before the passive report
			// Only a page ZAP read is a page this pass looked at: a report with no page at the address (no answer, another
			// protocol, a blocked request) read nothing there, so an alert found on it before is not taken as fixed.
			if perr == nil {
				switch {
				case ajax:
					c.WebAjaxPages = append(c.WebAjaxPages, page.URL)
				case blocked || !act.WebAjax() || !pst.WebAjax():
					// the AJAX spider never runs on this page under this run's settings: the passive pass is all that looks there
					c.WebNoAjaxPages = append(c.WebNoAjaxPages, page.URL)
				}
			}
			switch {
			case perr == nil:
				if ajax {
					markAjax(rows, res.BeforeAjax, page.URL)
				}
				c.WebFindings = mergeWebRows(c.WebFindings, rows)
				c.WebPages = append(c.WebPages, page.URL)
				c.webOK = append(c.webOK, page)
				scanned, alerts = append(scanned, page.URL), alerts+len(rows)
				if c.webAhead[page.URL] != nil {
					together = append(together, page.URL)
				}
				steps.end(StepZAP, callRan, len(rows), s.clock())
			case errors.Is(perr, ErrNoPage): // ZAP ran and found no page there: nothing was read, its line says so and nothing of it closes
				c.NotChecked = append(c.NotChecked, NotCheckedRow{Kind: "web", Text: clipText(page.URL+": "+notWebNoPage, maxLineText)})
				steps.end(StepZAP, callEmpty, 0, s.clock())
			default:
				s.cfg.Log.ErrorContext(ctx, "exposure: unreadable ZAP report", "target", st.Value, "page", page.URL, "error", perr)
				c.NotChecked = append(c.NotChecked, NotCheckedRow{Kind: "web", Text: clipText(page.URL+": "+notWebUnread, maxLineText)})
				steps.end(StepZAP, callFailed, 0, s.clock())
			}
			if perr != nil && c.webAhead[page.URL] != nil { // attacked in the same run, but the active pass takes only pages read here
				c.NotChecked = append(c.NotChecked, NotCheckedRow{Kind: "web", Text: clipText(page.URL+": "+notActiveNotRead, maxLineText)})
			}
			continue
		}
		reason, cause, notRan := whyNot(err)
		var skip *PageSkipped
		switch {
		case ctx.Err() != nil: // the run was stopped: nothing is stored, and the step reads as stopped (begin without end)
			return c, err
		case errors.As(err, &skip), notRan: // ZAP did not run there (not needed, could not run): not a run of the step
			steps.end(StepZAP, callSkipped, 0, s.clock())
		default:
			steps.end(StepZAP, callFailed, 0, s.clock())
		}
		switch {
		case notRan:
			line := clipText("Passive web scan (ZAP) did not run: "+reason, maxLineText)
			c.NotChecked = append(c.NotChecked, NotCheckedRow{Kind: "web", Text: line})
			notRunOn(ctx, stepKeyZAP, cause, line)    // it should have run (its image still downloading, the host busy): the step and the run say so
			skipped = append(skipped, pages[i+1:]...) // the same reason holds for the pages not tried: one line, and the pages already scanned stay recorded
		case errors.As(err, &skip): // this page only: the next pages still run
			c.NotChecked = append(c.NotChecked, NotCheckedRow{Kind: "web", Text: clipText(page.URL+": passive web scan (ZAP) did not run: "+skip.Reason, maxLineText)})
			continue
		case slow && ahead:
			c.NotChecked = append(c.NotChecked, NotCheckedRow{Kind: "web", Text: clipText(page.URL+": "+notWebSlowAhead, maxLineText)})
			continue
		case slow:
			c.NotChecked = append(c.NotChecked, NotCheckedRow{Kind: "web", Text: clipText(page.URL+": "+notWebSlow, maxLineText)})
			continue
		default:
			s.cfg.Log.ErrorContext(ctx, "exposure: passive web scan failed", "target", st.Value, "page", page.URL, "error", err)
			c.NotChecked = append(c.NotChecked, NotCheckedRow{Kind: "web", Text: clipText(page.URL+": "+notWebFail, maxLineText)})
			continue
		}
		break
	}
	if len(skipped) > 0 {
		urls := make([]string, len(skipped))
		for i, p := range skipped {
			urls[i] = p.URL
		}
		c.NotChecked = append(c.NotChecked, NotCheckedRow{Kind: "web", Text: clipText(fmt.Sprintf("Passive web scan (ZAP): %s not scanned (at most %d pages are scanned in one scan, and the pages after one that could not run are not tried): %s.",
			plural(len(skipped), "more web port"), MaxWebScans, strings.Join(urls, ", ")), maxLineText)})
	}
	if len(c.WebFindings) > maxWebFindings {
		c.NotChecked = append(c.NotChecked, NotCheckedRow{Kind: "web", Text: fmt.Sprintf("%s of the web scan are not shown: only %d are kept, the ones to fix first, then the highest risk.", plural(len(c.WebFindings)-maxWebFindings, "alert"), maxWebFindings)})
	}
	if len(scanned) > 0 {
		how := "ZAP baseline: spider and passive rules, no form sent"
		switch {
		case len(together) == len(scanned):
			how = "ZAP: passive rules on the pages of the active scan's spider, in the same run"
		case len(together) > 0:
			how = "ZAP: spider and passive rules, no form sent, except on " + strings.Join(together, ", ") + ", read by the active scan's spider in the same run"
		}
		c.Checks = append(c.Checks, CheckRow{Kind: "web", At: store.FormatTS(s.clock()), Text: clipText(fmt.Sprintf(
			"Passive web scan (%s) of %s: %s. %s.", how, plural(len(scanned), "page"), strings.Join(scanned, ", "), plural(alerts, "alert")), maxLineText)})
	}
	return c, nil
}

// webPage runs the passive scan of one page and returns its report, whether the run's wait for it ran out, and its error: with ahead,
// in one ZAP run with the page's active scan (call), whose outcome it keeps in c.webAhead for the active pass; else, or when the host
// cannot run both in one run (noAhead is then set for the rest of the pass), ZAP's baseline alone, with its own probe-log row.
func (s *Service) webPage(ctx context.Context, pst ScanTarget, page WebPage, call activeCall, ahead bool, wait time.Duration, c *Content, noAhead *bool) (WebScan, bool, error) {
	wctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	if ahead {
		start := s.clock()
		res, act, actErr, err := s.cfg.Web.(CombinedWebScanner).Combined(wctx, call.st, page)
		if !errors.Is(err, ErrNoCombined) {
			if err == nil {
				if actErr == nil && len(act.Rules) == 0 { // without its rules the active report cannot be told from the passive one
					actErr = errors.New("exposure: the active report of a run with its passive scan came without its rule list")
				}
				if c.webAhead == nil {
					c.webAhead = map[string]*aheadRun{}
				}
				c.webAhead[page.URL] = &aheadRun{st: call.st, narrowed: call.narrowed, res: act, err: actErr}
				if c.webAheadAt.IsZero() {
					c.webAheadAt = start
				}
			}
			return res, wctx.Err() != nil, err
		}
		*noAhead = true // nothing was started: the baseline now, the active scan in the active pass, as before
		plog, _ := s.cfg.Probes.(WebProbeLog)
		if err := plog.RecordWebProbe(ctx, WebProbe{ID: store.NewID("pb"), IP: page.IP.String(), Port: page.Port, URL: page.URL, Tool: webTool}); err != nil {
			return WebScan{}, false, err
		}
		cancel()
		wctx, cancel = context.WithTimeout(ctx, WebScanTimeout)
		defer cancel()
	}
	res, err := s.cfg.Web.Baseline(wctx, pst, page)
	return res, wctx.Err() != nil, err
}
