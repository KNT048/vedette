// Package surface is the external-surface scan of the scan module, the exposure.Runner behind "Scan now" of External
// exposure (S-EXP-1). It follows LEGAL §3: active probes only on verified assets.
//
//   - The box's own public IP (a verified IP target): a TCP connect to a fixed list of ports (commonPorts), then one GET of "/" on
//     the open web ports and a TLS handshake on the TLS ports (admin pages, the Server header, certificates).
//   - A verified domain: its names from certificate-transparency logs (crt.sh), the apex's MX and NS hosts under it and the common
//     names of content/wordlist that resolve, each resolved (A, AAAA, CNAME) through the box's resolver, classed and listed. A name that points at a
//     public address gets HTTP checks by name only: one GET of "/" on port 80 and on 443 (with the certificate of 443). The
//     addresses are never port-scanned, unless one is itself a verified IP target that may be scanned now (the caller decides,
//     through exposure).
//   - A page that is WordPress's (either kind of target): passive GETs of public files that give the version of WordPress and of the
//     plugins and themes Options.WordPress names (wordpress_phase.go), paced, bounded and stopped at the site's first sign of
//     defence; a "/" that redirects to a path of the same site is read once more, only to tell whether it is WordPress.
//
// Nothing else is sent: no exploit, no login, no other path, no other redirect followed, no UDP. Every probe is written to the
// probe log (ProbeLog) before it goes out, and again with its answer.
//
// It is the Go standard library only: a TCP connect does what a port scan needs from the box's own network without raw sockets,
// pcap or cgo, so the ProjectDiscovery libraries once planned are not needed. It runs in core (the box's outgoing HTTPS is
// there already); the scan container stays for nmap and nuclei.
//
// Everything a target sends back is untrusted (SYS-6): reads are bounded in size and time, pages are matched as text, certificates
// are parsed by crypto/x509, names by a strict rule. Every probe goes to an address that Public accepted, checked again at the dial.
package surface

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/knt048/vedette/content/wordlist"
	"github.com/knt048/vedette/core/outproxy"
	"github.com/knt048/vedette/core/store"
)

// Bounds of one scan. Nothing is cut: a domain has at most maxNames names (more is ErrTooManyNames), so at most
// 2 × maxNames HTTP checks, and the port scan covers only verified IP targets (exposure holds at most 20). The time cap is the
// sum of the phases at their worst, so it stops a scan only when something hangs: crt.sh twice at ctTimeout (90 s), the DNS phase
// (dnsBudget, 60 s, which cuts itself short and says so), the port scan (20 addresses × 99 ports at dialRate, about 8 s), the
// pages (2 × maxNames at pageTimeout, pageParallel at a time, about 113 s), the WordPress phase (wpPhaseTimeout, 360 s, which ends
// itself and says so, at least wpReserve before scanTimeout): about 631 s, under scanTimeout.
const (
	maxPageBody     = 64 << 10 // bytes read of a page
	dialTimeout     = 1500 * time.Millisecond
	dialRate        = 300 // new connections a second, at most
	dialParallel    = 100
	pageTimeout     = 6 * time.Second
	pageParallel    = 32
	resolveTimeout  = 5 * time.Second
	resolveParallel = 32
	ctTimeout       = 45 * time.Second
	scanTimeout     = 11 * time.Minute
	// The gentle speed of a target's deep-scan settings: a third of dialRate, fewer connects at once. The port scan of 20 addresses
	// then takes about 20 s instead of 7: the worst case above stays under scanTimeout. The pages are as they are (one GET of / a web
	// port).
	gentleDialRate     = 100
	gentleDialParallel = 30
)

// Options are a target's deep-scan settings as the surface scan takes them: SkipPorts are never dialled (no connect, no page, no
// handshake; the probe log says how many ports were left out), Gentle connects and reads WordPress sites more slowly. The zero value
// still reads the version of WordPress itself on a WordPress site.
type Options struct {
	SkipPorts []int
	Gentle    bool
	// SkipPaths are URL path prefixes the WordPress reads leave out (the target's deep-scan settings): never requested, counted.
	SkipPaths []string
	// WordPress are the plugin and theme folders to ask a WordPress site about (the exploited ones, from core). Empty: only the
	// version of WordPress itself is read.
	WordPress []WPComponent
	// AtAddress is, on a domain's scan, the settings of the box's own target at an address (its IP target), when it has one: its web
	// paths to skip and its speed add to these for the WordPress reads of a site at that address (the read of a redirect of "/"
	// too), and a site on a port it skips is not read (WPSite.Stopped "port"). An error says they could not be read: nothing is read
	// there (WPSite.Stopped "settings"). nil: none.
	AtAddress func(ctx context.Context, ip netip.Addr) (AddrSettings, error)
}

// AddrSettings are what the box's own target at an address adds to a scan's Options for the WordPress reads of a site there.
type AddrSettings struct {
	SkipPorts []int
	SkipPaths []string
	Gentle    bool
}

func (o Options) skips(port int) bool { return slices.Contains(o.SkipPorts, port) }

// pacing is how fast the port scan connects.
type pacing struct{ rate, parallel int }

func pace(o Options) pacing {
	if o.Gentle {
		return pacing{gentleDialRate, gentleDialParallel}
	}
	return pacing{dialRate, dialParallel}
}

// ErrDNS means the box's resolver gave no clear answer for the domain itself (time-out, server failure, or the DNS phase ran out of
// time before it): the scan stops, because without the resolver no name can be looked up again and every one would look gone.
var ErrDNS = errors.New("surface: the DNS resolver gave no answer for the domain")

// ErrTooLong means the scan did not finish within scanTimeout; nothing of it is kept.
var ErrTooLong = errors.New("surface: the scan did not finish in time")

// ErrNotPublic means the target IP is not one the scan may probe.
var ErrNotPublic = errors.New("surface: the address is not a public address the box may scan")

// Resolver looks up addresses, CNAME, MX and NS records through the box's own resolver; *net.Resolver satisfies it. Tests pass a
// fake: no test sends a DNS query.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
	LookupCNAME(ctx context.Context, host string) (string, error)
	LookupMX(ctx context.Context, name string) ([]*net.MX, error)
	LookupNS(ctx context.Context, name string) ([]*net.NS, error)
}

// Probe is one line of the probe log (LEGAL §3: target, time, what was sent), kept 90 days by the scan module (scan INV-7).
type Probe struct {
	ID       string     // unique, set by the scanner
	Addr     netip.Addr // where it went
	Label    string     // the name asked for, or the IP
	Kind     string     // "tcp", "http", "https", "tls", or "dns" (one row a domain scan for its lookups; Addr is then not set)
	Request  string     // what was sent: "TCP connect to 99 ports", "GET https://www.acme.example/"; after, the open ports too
	Answered bool       // false until something answered
}

// ProbeLog keeps the probe log. Record is called with the probes before they go out (Answered false) and again with the same
// IDs after; an error before stops the scan, so nothing is probed that is not logged.
type ProbeLog interface {
	Record(ctx context.Context, ps []Probe) error
}

// Config is what New needs. Public, Probes and Log are required.
type Config struct {
	// Public says whether an address may be probed (exposure.IsPublicIPv4: no private, loopback, link-local, CGNAT, multicast,
	// documentation or reserved address). A name that resolves to anything else is listed, never probed.
	Public func(netip.Addr) bool
	Probes ProbeLog
	// Dial opens every connection to a target (the port scan, the pages, the TLS handshakes); nil: a net.Dialer. Tests pass an
	// in-memory one.
	Dial     func(ctx context.Context, network, address string) (net.Conn, error)
	Proxy    *outproxy.Router // the box's proxy (nil: none): the search in the public certificate logs only, never a probe of a target
	Resolver Resolver         // nil: net.DefaultResolver
	CT       *http.Client     // the certificate-transparency search; nil: a client that verifies TLS and follows no redirect
	Log      *slog.Logger
}

// Scanner runs scans. It holds no state between them.
type Scanner struct {
	public  func(netip.Addr) bool
	probes  ProbeLog
	dial    func(ctx context.Context, network, address string) (net.Conn, error)
	resolve Resolver
	ct      *http.Client
	log     *slog.Logger
}

// New returns a Scanner.
func New(cfg Config) (*Scanner, error) {
	if cfg.Public == nil || cfg.Probes == nil || cfg.Log == nil {
		return nil, errors.New("surface: Public, Probes and Log are required")
	}
	s := &Scanner{public: cfg.Public, probes: cfg.Probes, dial: cfg.Dial, resolve: cfg.Resolver, ct: cfg.CT, log: cfg.Log}
	if s.dial == nil {
		s.dial = (&net.Dialer{}).DialContext
	}
	if s.resolve == nil {
		s.resolve = net.DefaultResolver
	}
	if s.ct == nil {
		s.ct = &http.Client{
			Timeout:       ctTimeout,
			Transport:     cfg.Proxy.Wrap(http.DefaultTransport.(*http.Transport).Clone(), outproxy.Always(outproxy.Written)), //nolint:forcetypeassert // the standard library's own type
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	return s, nil
}

// The result of a scan: what exposure stores as a snapshot (exposure.Content).
type (
	// Host is a name under the domain (exposure INV-27): where it was found, its final CNAME, its addresses with their kind,
	// and IP, the first of its IPv4 addresses (zero when it has none: an IPv6-only name, or a CNAME that leads nowhere).
	Host struct {
		Name   string
		IP     netip.Addr
		Source string
		CNAME  string
		Addrs  []Addr
	}
	// Port is an open TCP port. Product is what its page names (a fingerprint, else the Server header), or empty. Title, Server and
	// Location are what the page request read on it (the page's title, the Server header, where it redirects without the query), and
	// CertNames the names of the certificate it showed: all empty on a port that gave no page, so a port with any of them answered HTTP.
	Port struct {
		IP        netip.Addr
		Port      int
		Service   string
		Product   string
		Title     string
		Server    string
		Location  string
		CertNames []string
		HTTP      bool // the page request got an HTTP answer, even one with no title, header or redirect
	}
	// Admin is an admin page that answered. Danger: close it now; otherwise restrict it by IP.
	Admin struct {
		URL     string
		Product string
		IP      netip.Addr
		Port    int
		Danger  bool
	}
	// Cert is the certificate a TLS port showed. Host is the name (or IP) asked for, with ":port" unless the port is 443.
	Cert struct {
		Host     string
		Issuer   string
		NotAfter time.Time
	}
	// Result is what one scan found. Wordlist: why a domain scan did not try every common name (WordlistWildcard,
	// WordlistNoAnswer, WordlistCut), "" when it did. Unresolved: names whose address lookup gave no clear answer, sorted; they are
	// not in Hosts, and exposure carries their earlier rows forward (INV-22, INV-27). Skipped: the names found that the scan was told
	// not to reach (another target scans them, or the scope leaves them out), with their source only. NamesCut: the scope is the names
	// chosen and the domain has more names than one scan lists, so only the chosen ones were looked up.
	Result struct {
		Hosts      []Host
		Skipped    []Host
		NamesCut   bool
		Ports      []Port
		Admin      []Admin
		Certs      []Cert
		Wordlist   string
		Unresolved []string
		// Refused are the port-scanned addresses that answered a connect with a TCP reset (a closed port), sorted: they were reachable
		// in this scan even where nothing was open. An address that only dropped or timed out is not listed.
		Refused []netip.Addr
		// CTDown: the certificate-transparency search gave no answer (asked twice), so the names are the domain, its MX and NS hosts,
		// the common names and the names earlier scans listed (Names.Known; KnownNames of them). A name that got its first certificate
		// since then may be missing.
		CTDown     bool
		KnownNames int
		// Blocked are the pages whose GET / got a web application firewall's block or challenge page instead of the site (wafOf): the
		// firewall answers the box itself, so a later web check there would test that page.
		Blocked []Blocked
		// WordPress are the WordPress sites read (at most maxWPSites); WordPressCut how many more were found and not read.
		WordPress    []WPSite
		WordPressCut int
		// Read are the pages whose GET / got an HTTP answer, each with the address it was asked at (a firewall's block page too: it
		// is in Blocked as well). A page asked and not here got no answer: what it showed before was not read again.
		Read []PageRead
	}
	// PageRead is one page the scan read: its URL (scheme, name and port as asked) and the address it connected to.
	PageRead struct {
		URL string
		IP  netip.Addr
	}
	// Blocked is one page a firewall answered with its block or challenge page: its URL, the name (or IP) and address it was asked
	// at, the status and the firewall.
	Blocked struct {
		URL    string
		Host   string
		IP     netip.Addr
		Port   int
		Status int
		WAF    string
	}
)

// Names is which names under a domain one scan reaches: the scope of the target and the names its child targets scan themselves.
type Names struct {
	// Scans says the scan probes a name (nil: every name found); the domain itself always. A name it refuses is listed in Skipped,
	// never resolved nor probed, and does not count against maxNames.
	Scans func(name string) bool
	// Find: look for names under the domain (certificate logs, MX and NS, common names). Without it, only the domain and Chosen.
	Find bool
	// Choose: the scope is the names chosen. With too many names under the domain to list them, the scan falls back to Chosen
	// (Result.NamesCut) instead of refusing.
	Choose bool
	// Chosen are names under the domain looked up and probed whether or not they are found this time (the names chosen).
	Chosen []string
	// Known are the names earlier scans of the target listed, newest first, with where they were found then. They are looked up and
	// probed in place of the names of the certificate search only when that search gives no answer (Result.CTDown), so a known name
	// is still scanned and never taken as gone because the search was silent. With Find only.
	Known []KnownName
}

// KnownName is a name an earlier scan listed and where it was found then (SourceCT, SourceMX, ...).
type KnownName struct {
	Name   string
	Source string
}

// Every is the scan of every name found under a domain.
var Every = Names{Find: true}

// Domain scans a verified domain: its names from certificate transparency, the apex's MX and NS hosts under it
// and the common names that resolve (discover), each with its addresses, CNAME and class, listed; HTTP checks by name on 80 and 443
// for the names on a public IPv4 address; a port scan only of the addresses that mayScanPorts accepts (exposure: a verified IP
// target that may be scanned now), which are also the ones of kind "box". One probe-log row of kind "dns" is written before the
// lookups. names is which names it reaches (Names): the others are listed in Skipped with no lookup, no check by name and no port scan
// through them. When the search gives no answer the scan goes on with names.Known in place of its names and says so (Result.CTDown);
// ErrTooManyNames when the domain has more names to scan than one scan reads, ErrTooLong past the time cap.
func (s *Scanner) Domain(ctx context.Context, domain string, names Names, mayScanPorts func(context.Context, netip.Addr) bool) (Result, error) {
	return s.DomainWith(ctx, domain, names, mayScanPorts, Options{})
}

// DomainWith is Domain with a target's deep-scan settings: a port they skip is neither port-scanned nor checked by name.
func (s *Scanner) DomainWith(ctx context.Context, domain string, names Names, mayScanPorts func(context.Context, netip.Addr) bool, o Options) (Result, error) {
	domain = strings.ToLower(domain)
	if !nameRE.MatchString(domain) {
		return Result{}, fmt.Errorf("surface: %q is not a domain name", domain)
	}
	ctx, cancel := context.WithTimeout(ctx, scanTimeout)
	defer cancel()
	var ct, other []string
	cut, ctDown := false, false
	if names.Find {
		var err error
		ct, other, err = s.searchCT(ctx, domain, names.Scans)
		switch {
		case errors.Is(err, ErrTooManyNames) && names.Choose: // too many to list: the chosen names only, and the scan says so
			cut, ct, other = true, nil, nil
		case errors.Is(err, ErrCT) && ctx.Err() == nil:
			// The search is often down. Like a passive source that failed in subfinder or amass, it does not stop the scan: the names
			// earlier scans listed stand in for it, with the domain's MX and NS hosts and the common names, and the result says so.
			ctDown = true
			ct, other = knownNames(domain, names.Known, names.Scans)
			s.log.WarnContext(ctx, "exposure_scan_ct_down", "domain", domain, "known", len(ct)-1, "error", err)
		case err != nil:
			return Result{}, s.stopped(ctx, err)
		}
		s.log.InfoContext(ctx, "exposure_scan_ct", "domain", domain, "names", len(ct), "skipped", len(other))
	}
	// The domain is the label (and the target column); the text leads with the counts, so the 300-character clip of the probe log
	// never cuts them.
	const asked = "DNS lookups via the box's resolver: A, AAAA, CNAME of %d names from certificates; MX, NS; wildcard check; up to %d common names"
	const askedKnown = "DNS lookups via the box's resolver: A, AAAA, CNAME of %d names from earlier scans (no answer from crt.sh); MX, NS; wildcard check; up to %d common names"
	const askedChosen = "DNS lookups via the box's resolver: A, AAAA, CNAME of the domain and %d chosen names"
	req := fmt.Sprintf(asked, len(ct), len(wordlist.Labels()))
	switch {
	case !names.Find || cut:
		req = fmt.Sprintf(askedChosen, len(names.Chosen))
	case ctDown:
		req = fmt.Sprintf(askedKnown, len(ct)-1, len(wordlist.Labels())) // without the domain itself
	}
	probe := []Probe{{ID: probeID(), Label: domain, Kind: "dns", Request: req}}
	if err := s.record(ctx, probe, false); err != nil {
		return Result{}, err
	}
	d, err := s.discover(ctx, domain, ct, other, names, names.Find && !cut)
	if errors.Is(err, ErrTooManyNames) && names.Choose && names.Find && !cut {
		cut = true
		d, err = s.discover(ctx, domain, nil, nil, names, false)
	}
	if err != nil {
		return Result{}, s.stopped(ctx, err)
	}
	if ctDown { // a known name keeps where it was first found, not "certificate logs"
		for _, k := range names.Known {
			if d.source[k.Name] == SourceCT && slices.Contains([]string{SourceDNS, SourceMX, SourceNS, SourceWordlist}, k.Source) {
				d.source[k.Name] = k.Source
			}
		}
	}
	probe[0].Answered = slices.ContainsFunc(d.names, func(n string) bool { return len(d.answers[n].addrs) > 0 })
	probe[0].Request = fmt.Sprintf("%d names listed; ", len(d.names)) + probe[0].Request
	if err := s.record(ctx, probe, true); err != nil {
		return Result{}, err
	}
	if d.answers[domain].failed { // the domain itself (and so, at worst, every name) got no clear answer: nothing to compare with
		return Result{}, ErrDNS
	}
	res := Result{Wordlist: d.wordlist, NamesCut: cut, CTDown: ctDown}
	if ctDown {
		res.KnownNames = len(ct) - 1 // without the domain itself
	}
	for _, n := range d.skipped { // another target's names, or out of the scope: listed, never looked up nor probed
		res.Skipped = append(res.Skipped, Host{Name: n, Source: d.source[n]})
	}
	var jobs []fetchJob
	var public []netip.Addr
	contacted := map[string]netip.Addr{}
	for _, n := range d.names {
		a := d.answers[n]
		switch {
		case a.failed:
			res.Unresolved = append(res.Unresolved, n) // no clear answer: exposure carries its earlier row forward (INV-22, INV-27)
			continue
		case len(a.addrs) == 0 && a.cname == "":
			continue // a name from an old certificate that no longer resolves
		}
		h := Host{Name: n, Source: d.source[n], CNAME: a.cname}
		if i := slices.IndexFunc(a.addrs, netip.Addr.Is4); i >= 0 {
			h.IP = a.addrs[i]
		}
		res.Hosts = append(res.Hosts, h)
		if i := slices.IndexFunc(a.addrs, s.public); i >= 0 { // the checks by name go to its first public address, the same every day
			at := hostAddr{host: n, ip: a.addrs[i]}
			contacted[n] = a.addrs[i]
			for _, port := range []int{80, 443} {
				if !o.skips(port) {
					jobs = append(jobs, fetchJob{hostAddr: at, port: portByNumber[port]})
				}
			}
		}
		for _, ip := range a.addrs {
			if s.public(ip) && !slices.Contains(public, ip) {
				public = append(public, ip)
			}
		}
	}
	s.log.InfoContext(ctx, "exposure_scan_dns", "domain", domain, "names", len(d.names), "wordlist", d.wordlist, "unresolved", len(res.Unresolved))
	if err := ctx.Err(); err != nil {
		return Result{}, s.stopped(ctx, err)
	}
	slices.SortFunc(public, netip.Addr.Compare)
	var ips []netip.Addr
	box := map[netip.Addr]bool{}
	for _, ip := range public {
		if mayScanPorts(ctx, ip) {
			ips = append(ips, ip)
			box[ip] = true
		}
	}
	if err := ctx.Err(); err != nil {
		return Result{}, s.stopped(ctx, err)
	}
	for i := range res.Hosts {
		res.Hosts[i].Addrs = s.classify(d.answers[res.Hosts[i].Name].addrs, box, contacted[res.Hosts[i].Name])
	}
	open, refused, err := s.scanPorts(ctx, ips, o)
	if err != nil {
		return Result{}, s.stopped(ctx, err)
	}
	answers, err := s.fetchAll(ctx, jobs)
	if err != nil {
		return Result{}, s.stopped(ctx, err)
	}
	res.Refused = refused
	return s.withWordPress(ctx, assemble(res, ips, open, jobs, answers), jobs, answers, o)
}

// IP scans the box's own public address (a verified IP target): every port of commonPorts, then the pages and certificates of
// the open ones, with the IP as the host.
func (s *Scanner) IP(ctx context.Context, ip netip.Addr) (Result, error) {
	return s.IPWith(ctx, ip, Options{})
}

// IPWith is IP with a target's deep-scan settings: a port they skip is never dialled.
func (s *Scanner) IPWith(ctx context.Context, ip netip.Addr, o Options) (Result, error) {
	ip = ip.Unmap()
	if !s.public(ip) {
		return Result{}, fmt.Errorf("%w: %s", ErrNotPublic, ip)
	}
	ctx, cancel := context.WithTimeout(ctx, scanTimeout)
	defer cancel()
	open, refused, err := s.scanPorts(ctx, []netip.Addr{ip}, o)
	if err != nil {
		return Result{}, s.stopped(ctx, err)
	}
	var jobs []fetchJob
	for _, p := range open[ip] {
		if spec := portByNumber[p]; spec.kind != plain {
			jobs = append(jobs, fetchJob{hostAddr: hostAddr{host: ip.String(), ip: ip}, port: spec})
		}
	}
	answers, err := s.fetchAll(ctx, jobs)
	if err != nil {
		return Result{}, s.stopped(ctx, err)
	}
	return s.withWordPress(ctx, assemble(Result{Refused: refused}, []netip.Addr{ip}, open, jobs, answers), jobs, answers, o)
}

// withWordPress runs the WordPress phase on the pages read and adds what it found. The phase ends itself before the scan's time cap;
// a caller that hangs up during it gets its own error, and nothing is kept.
func (s *Scanner) withWordPress(ctx context.Context, res Result, jobs []fetchJob, answers []answer, o Options) (Result, error) {
	wp, err := s.wordPress(ctx, jobs, answers, o)
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		return Result{}, s.stopped(ctx, err)
	}
	res.WordPress, res.WordPressCut = wp.sites, wp.cut
	for _, b := range wp.blocked {
		if !slices.ContainsFunc(res.Blocked, func(x Blocked) bool { return x.URL == b.URL && x.IP == b.IP }) {
			res.Blocked = append(res.Blocked, b)
		}
	}
	return res, nil
}

type hostAddr struct {
	host string // the name asked for (Host header, SNI), or the IP itself
	ip   netip.Addr
}

// stopped turns the end of the scan's own time cap into ErrTooLong; a caller that hung up gets its own error.
func (s *Scanner) stopped(ctx context.Context, err error) error {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return ErrTooLong
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

// assemble builds the result from the open ports and the answers of the pages. Ports are listed only for ips (the port scan).
func assemble(res Result, ips []netip.Addr, open map[netip.Addr][]int, jobs []fetchJob, answers []answer) Result {
	type key struct {
		ip   netip.Addr
		port int
	}
	product := map[key]string{}
	read := map[key]answer{}
	admins := map[string]bool{}
	for i, a := range answers {
		j := jobs[i]
		if a.cert != nil {
			res.Certs = append(res.Certs, certRow(j, a.cert))
		}
		if !a.ok {
			continue
		}
		res.Read = append(res.Read, PageRead{URL: j.url(), IP: j.ip})
		if a.waf != "" && !slices.ContainsFunc(res.Blocked, func(b Blocked) bool { return b.URL == j.url() && b.IP == j.ip }) { // per address: a name may sit on two
			res.Blocked = append(res.Blocked, Blocked{URL: j.url(), Host: j.host, IP: j.ip, Port: j.port.port, Status: a.status, WAF: a.waf})
		}
		k := key{j.ip, j.port.port}
		if _, ok := read[k]; !ok {
			read[k] = a
		}
		fp := identify(a.page)
		switch {
		case fp != nil:
			product[k] = fp.Product
		case a.page.server != "" && product[k] == "":
			product[k] = a.serverRaw
		}
		if fp != nil && fp.Admin && !admins[j.url()] {
			admins[j.url()] = true
			res.Admin = append(res.Admin, Admin{URL: j.url(), Product: fp.Product, IP: j.ip, Port: j.port.port, Danger: fp.Danger})
		}
	}
	for _, ip := range ips {
		for _, p := range open[ip] {
			a := read[key{ip, p}]
			res.Ports = append(res.Ports, Port{IP: ip, Port: p, Service: portByNumber[p].service, Product: product[key{ip, p}], Title: a.titleRaw, Server: a.serverRaw,
				Location: redirectTarget(a.locationRaw), CertNames: a.page.certNames, HTTP: a.ok})
		}
	}
	return res
}

func probeID() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b) // crypto/rand.Read never returns an error (Go 1.24+)
	return "xp-" + hex.EncodeToString(b)
}

// record writes probes to the probe log. After the probes (done), the write must happen even if the scan was cancelled.
func (s *Scanner) record(ctx context.Context, ps []Probe, done bool) error {
	if len(ps) == 0 {
		return nil
	}
	if done {
		ctx = store.Detach(ctx)
	}
	if err := s.probes.Record(ctx, ps); err != nil {
		return fmt.Errorf("surface: writing the probe log: %w", err)
	}
	return nil
}

// scanPorts connects to every port of commonPorts that o does not skip on every address, at most dialRate new connections a second
// and dialParallel at once (pace: fewer when gentle), and returns the ports that accepted, in order. A connection is closed as soon
// as it opens: nothing is sent. One probe-log line an address, written before and completed with the open ports after. refused are
// the addresses where a connect got a TCP reset (ECONNREFUSED: a closed port answered), sorted.
func (s *Scanner) scanPorts(ctx context.Context, ips []netip.Addr, o Options) (open map[netip.Addr][]int, refused []netip.Addr, err error) {
	ports := slices.DeleteFunc(slices.Clone(commonPorts), func(p portSpec) bool { return o.skips(p.port) })
	req := "TCP connect to " + strconv.Itoa(len(ports)) + " ports"
	if n := len(commonPorts) - len(ports); n > 0 {
		req += " (" + strconv.Itoa(n) + " skipped by the target's settings)"
	}
	probes := make([]Probe, len(ips))
	for i, ip := range ips {
		probes[i] = Probe{ID: probeID(), Addr: ip, Label: ip.String(), Kind: "tcp", Request: req}
	}
	if err := s.record(ctx, probes, false); err != nil {
		return nil, nil, err
	}
	open = map[netip.Addr][]int{}
	reset := map[netip.Addr]bool{}
	var mu sync.Mutex
	pc := pace(o)
	sem := make(chan struct{}, pc.parallel)
	tick := time.NewTicker(time.Second / time.Duration(pc.rate))
	defer tick.Stop()
	var wg sync.WaitGroup
loop:
	for _, ip := range ips {
		for _, spec := range ports {
			select {
			case <-ctx.Done():
				break loop
			case <-tick.C:
			}
			sem <- struct{}{}
			wg.Go(func() {
				defer func() { <-sem }()
				dctx, cancel := context.WithTimeout(ctx, dialTimeout)
				defer cancel()
				c, err := s.dialTarget(dctx, netip.AddrPortFrom(ip, uint16(spec.port))) //nolint:gosec // the ports of commonPorts fit in 16 bits
				if err != nil {
					if errors.Is(err, syscall.ECONNREFUSED) {
						mu.Lock()
						reset[ip] = true
						mu.Unlock()
					}
					return
				}
				_ = c.Close()
				mu.Lock()
				open[ip] = append(open[ip], spec.port)
				mu.Unlock()
			})
		}
	}
	wg.Wait()
	for i, ip := range ips {
		slices.Sort(open[ip])
		list := make([]string, len(open[ip]))
		for k, p := range open[ip] {
			list[k] = strconv.Itoa(p)
		}
		probes[i].Answered = len(list) > 0
		probes[i].Request += "; open: " + cmp.Or(strings.Join(list, ", "), "none")
		s.log.InfoContext(ctx, "exposure_scan_ports", "ip", ip.String(), "tried", len(ports), "open", open[ip])
	}
	for _, ip := range ips {
		if reset[ip] {
			refused = append(refused, ip)
		}
	}
	slices.SortFunc(refused, netip.Addr.Compare)
	return open, refused, s.record(ctx, probes, true)
}

// dialTarget is the one way to a target: the address must be public (checked again here, whatever planned it).
func (s *Scanner) dialTarget(ctx context.Context, ap netip.AddrPort) (net.Conn, error) {
	if !s.public(ap.Addr()) {
		return nil, fmt.Errorf("%w: %s", ErrNotPublic, ap.Addr())
	}
	return s.dial(ctx, "tcp", ap.String())
}

type fetchJob struct {
	hostAddr
	port portSpec
}

// url is the page's address as people type it: the default port left out.
func (j fetchJob) url() string {
	scheme, def := "http", 80
	if j.port.kind == webTLS {
		scheme, def = "https", 443
	}
	host := j.host
	if j.port.port != def {
		host = net.JoinHostPort(j.host, strconv.Itoa(j.port.port))
	}
	return scheme + "://" + host
}

type answer struct {
	ok        bool // the page was read
	page      page
	serverRaw string
	titleRaw  string // the page's title as it was written
	// locationRaw is the Location header of a redirect that was not followed
	locationRaw string
	cert        *x509.Certificate
	status      int
	waf         string  // the firewall whose block or challenge page this is (wafOf), "" when it is the site's own answer
	wp          *wpPage // what the page says as a WordPress site's (isWordPress), nil when it is not one
}

// fetchAll runs the jobs a few at a time; answers[i] is the answer of jobs[i]. One probe-log line a job, written before and
// completed after.
func (s *Scanner) fetchAll(ctx context.Context, jobs []fetchJob) ([]answer, error) {
	probes := make([]Probe, len(jobs))
	for i, j := range jobs {
		kind, req := "tls", "TLS handshake with "+net.JoinHostPort(j.host, strconv.Itoa(j.port.port))
		if j.port.kind != tlsOnly {
			kind, req = strings.SplitN(j.url(), ":", 2)[0], "GET "+j.url()+"/"
		}
		probes[i] = Probe{ID: probeID(), Addr: j.ip, Label: j.host, Kind: kind, Request: req}
	}
	if err := s.record(ctx, probes, false); err != nil {
		return nil, err
	}
	answers := make([]answer, len(jobs))
	sem := make(chan struct{}, pageParallel)
	var wg sync.WaitGroup
	for i, j := range jobs {
		sem <- struct{}{}
		wg.Go(func() {
			defer func() { <-sem }()
			jctx, cancel := context.WithTimeout(ctx, pageTimeout)
			defer cancel()
			if j.port.kind == tlsOnly {
				answers[i].cert = s.handshake(jctx, j)
				return
			}
			answers[i] = s.fetch(jctx, j)
		})
	}
	wg.Wait()
	for i, a := range answers {
		probes[i].Answered = a.ok || a.cert != nil
	}
	return answers, s.record(ctx, probes, true)
}

// tlsConfig reads whatever certificate the target shows: it is reported, never trusted, so it is not verified.
func tlsConfig(host string) *tls.Config {
	c := &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10} //nolint:gosec // reads the page and the certificate only; nothing is sent that needs trust
	if _, err := netip.ParseAddr(host); err != nil {
		c.ServerName = host // SNI: the name, never an IP
	}
	return c
}

// handshake makes a TLS handshake to a TLS port and returns the leaf certificate, or nil.
func (s *Scanner) handshake(ctx context.Context, j fetchJob) *x509.Certificate {
	raw, err := s.dialTarget(ctx, netip.AddrPortFrom(j.ip, uint16(j.port.port))) //nolint:gosec // a port of commonPorts
	if err != nil {
		return nil
	}
	c := tls.Client(raw, tlsConfig(j.host))
	defer func() { _ = c.Close() }()
	if err := c.HandshakeContext(ctx); err != nil {
		return nil
	}
	if pc := c.ConnectionState().PeerCertificates; len(pc) > 0 {
		return pc[0]
	}
	return nil
}

// fetch reads "/" of a web port once, with the name in the Host header (and SNI), over a connection to the planned address only.
// A redirect is not followed here: its Location is matched as a hint (an admin page often answers "/" with a redirect to its login);
// a redirect to another path of the same site is read once more as a page, only to tell WordPress (followRedirects).
func (s *Scanner) fetch(ctx context.Context, j fetchJob) answer {
	start := j.url()
	resp, err := s.get(ctx, j, "/")
	if err != nil {
		s.log.InfoContext(ctx, "exposure_scan_page", "url", start, "ip", j.ip.String(), "error", err.Error())
		return answer{}
	}
	body := resp.body
	a := answer{ok: true, serverRaw: oneLine(resp.header.Get("Server"), 100), titleRaw: clipRunes(readTitle(string(body)), 120), locationRaw: oneLine(resp.header.Get("Location"), 300),
		status: resp.status}
	a.page = page{
		title: strings.ToLower(readTitle(string(body))), server: strings.ToLower(a.serverRaw), body: strings.ToLower(string(body)),
		location: strings.ToLower(resp.header.Get("Location")), header: map[string]bool{},
	}
	a.waf = wafOf(resp.status, resp.header, a.page.title, a.page.body)
	if o := j.origin(); isWordPress(o, resp.status, resp.header, string(body)) { // the page as it was sent, with its Link header
		a.wp = readWPPage(o, start+"/", string(body))
	}
	for _, h := range []string{"X-Jenkins", "Kbn-Name"} {
		a.page.header[strings.ToLower(h)] = resp.header.Get(h) != ""
	}
	if len(resp.certs) > 0 {
		a.cert = resp.certs[0]
		a.page.certNames = append([]string{a.cert.Subject.CommonName}, a.cert.DNSNames...)
	}
	s.log.InfoContext(ctx, "exposure_scan_page", "url", start, "ip", j.ip.String(), "status", resp.status)
	return a
}

// redirectTarget is where a redirect goes without its user info, query and fragment, which may carry a token; "" when it is not a URL.
func redirectTarget(loc string) string {
	if loc == "" {
		return ""
	}
	u, err := url.Parse(loc)
	if err != nil {
		return ""
	}
	u.User, u.RawQuery, u.Fragment, u.ForceQuery = nil, "", "", false
	return clipRunes(u.String(), 200)
}

// clipRunes cuts s to n characters, so a long value is kept short instead of being refused later.
func clipRunes(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}

// oneLine keeps the printable ASCII of a header, at most n bytes.
func oneLine(v string, n int) string {
	v = strings.Map(func(r rune) rune {
		if r < 0x20 || r > 0x7e {
			return -1
		}
		return r
	}, v)
	return strings.TrimSpace(v[:min(len(v), n)])
}

// certRow is the row of a certificate. A certificate whose issuer is its subject is "Self-signed".
func certRow(j fetchJob, c *x509.Certificate) Cert {
	host := j.host
	if j.port.port != 443 {
		host = net.JoinHostPort(j.host, strconv.Itoa(j.port.port))
	}
	issuer := cmp.Or(c.Issuer.CommonName, strings.Join(c.Issuer.Organization, ", "), c.Issuer.String())
	if string(c.RawIssuer) == string(c.RawSubject) {
		issuer = "Self-signed"
	}
	return Cert{Host: host, Issuer: oneLine(issuer, 200), NotAfter: c.NotAfter.UTC()}
}
