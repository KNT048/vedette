package exposure

// INV-27 depth: the deep scan of each address of a verified domain's names, at the domain's terms depth.

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	corerun "github.com/knt048/vedette/core/run"
)

const (
	deepToken = "0123456789abcdef"
	ipPriv    = "10.0.0.5"
	ipV6      = "2606:4700::1"
)

// deepDNS answers TXT like fakeResolver and A records from a, so the core-side re-check of a name can be steered (no real DNS).
type deepDNS struct {
	*fakeResolver
	mu       sync.Mutex
	a        map[string][]string
	err      error
	cnameErr error // LookupCNAME answers it when set; otherwise the name itself (no CNAME)
	proofAsk map[string]bool
}

func (d *deepDNS) LookupCNAME(_ context.Context, host string) (string, error) {
	host = strings.TrimSuffix(host, ".")
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.cnameErr != nil && !d.proofAsk[host] {
		return "", d.cnameErr
	}
	delete(d.proofAsk, host)
	return host + ".", nil
}

// LookupTXT marks the name: the ownership rule asks the CNAME of the name whose record it just found, and cnameErr is about
// the names a step resolves, not that check.
func (d *deepDNS) LookupTXT(ctx context.Context, name string) ([]string, error) {
	name = strings.TrimSuffix(name, ".")
	d.mu.Lock()
	if d.proofAsk == nil {
		d.proofAsk = map[string]bool{}
	}
	d.proofAsk[name] = true
	d.mu.Unlock()
	return d.fakeResolver.LookupTXT(ctx, name)
}

func (d *deepDNS) LookupNetIP(_ context.Context, _ string, host string) ([]netip.Addr, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.err != nil {
		return nil, d.err
	}
	var out []netip.Addr
	for _, v := range d.a[host] {
		out = append(out, netip.MustParseAddr(v))
	}
	return out, nil
}

func (d *deepDNS) point(name string, ips ...string) { d.mu.Lock(); d.a[name] = ips; d.mu.Unlock() }

// deepCall is one seam call of a deep step: the address and the ScanTarget it was handed.
type deepCall struct {
	ip string
	st ScanTarget
}

// deepSeams are the ServiceScanner, TemplateScanner and WebScanner of these tests: they record each call, refuse an address that is
// not a public IPv4 (it must never get there) and answer one web service on 443 for each address.
type deepSeams struct {
	mu        sync.Mutex
	services  []deepCall
	templates []deepCall
	pages     []WebPage
	webST     []ScanTarget
	bad       []string
	onService func(ctx context.Context) error // runs inside ScanServices when set
	svcErr    error                           // ScanServices answers it when set (after recording the call)
	extra     []ServiceRow                    // more services ScanServices answers, for their own address
	errFor    map[string]error                // ScanServices answers it for that address when set
	none      bool                            // ScanServices finds no open port on any address (a sweep that got no answer)
	scripts   []ScriptRow                     // the script results ScanServices answers, for their own address
}

func (f *deepSeams) ScanServices(ctx context.Context, t ScanTarget, ip netip.Addr) (ServiceScan, error) {
	f.mu.Lock()
	if !IsPublicIPv4(ip) {
		f.bad = append(f.bad, ip.String())
	}
	f.services = append(f.services, deepCall{ip.String(), t})
	hook, svcErr, extra, none, scripts := f.onService, f.svcErr, f.extra, f.none, f.scripts
	if e := f.errFor[ip.String()]; e != nil {
		svcErr = e
	}
	f.mu.Unlock()
	if hook != nil {
		if err := hook(ctx); err != nil {
			return ServiceScan{}, err
		}
	}
	if svcErr != nil {
		return ServiceScan{}, svcErr
	}
	if none {
		return ServiceScan{Ports: 65535}, nil
	}
	rows := []ServiceRow{{IP: ip.String(), Port: 443, Name: "https", Product: "nginx", Version: "1.24.0"}}
	for _, r := range extra {
		if r.IP == ip.String() {
			rows = append(rows, r)
		}
	}
	var own []ScriptRow
	for _, r := range scripts {
		if r.IP == ip.String() {
			own = append(own, r)
		}
	}
	return ServiceScan{Ports: 65535, Services: rows, Scripts: own}, nil
}

func (f *deepSeams) ScanTemplates(_ context.Context, t ScanTarget, ip netip.Addr, jobs []TemplateJob) (TemplateScan, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.templates = append(f.templates, deepCall{ip.String(), t})
	var sent []string
	for range jobs {
		sent = append(sent, "tech-detect")
	}
	return TemplateScan{Sent: sent}, nil
}

func (f *deepSeams) Baseline(_ context.Context, t ScanTarget, p WebPage) (WebScan, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pages, f.webST = append(f.pages, p), append(f.webST, t)
	return WebScan{Report: []byte(`{"site":[{"@name":"` + strings.TrimSuffix(p.URL, "/") + `","alerts":[]}]}`)}, nil
}

func (f *deepSeams) serviceIPs() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, c := range f.services {
		out = append(out, c.ip)
	}
	return out
}

func (f *deepSeams) call(ip string) (ScanTarget, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.services {
		if c.ip == ip {
			return c.st, true
		}
	}
	return ScanTarget{}, false
}

type deepLog struct {
	mu  sync.Mutex
	tpl []TemplateProbe
	web []WebProbe
}

func (l *deepLog) RecordTemplateProbes(_ context.Context, p []TemplateProbe) error {
	l.mu.Lock()
	l.tpl = append(l.tpl, p...)
	l.mu.Unlock()
	return nil
}

func (l *deepLog) RecordWebProbe(_ context.Context, p WebProbe) error {
	l.mu.Lock()
	l.web = append(l.web, p)
	l.mu.Unlock()
	return nil
}

type deepEnv struct {
	*env
	dns   *deepDNS
	seams *deepSeams
	log   *deepLog
	dom   TargetView
	run   *fakeRunner
}

// newDeepEnv: acme.example verified and committed; ipA is the box's own verified, committed IP (the prober sees it); the seams and a
// matcher are wired. The runner lists acme.example on ipA (box), www and api on ipB, cdn on ipC, intra on a private address and
// v6 on IPv6 only; DNS agrees with it.
func newDeepEnv(t *testing.T) *deepEnv {
	t.Helper()
	e := newEnv(t)
	d := &deepEnv{env: e, dns: &deepDNS{fakeResolver: e.dns, a: map[string][]string{}}, seams: &deepSeams{}, log: &deepLog{}}
	e.svc.cfg.Resolver = d.dns
	e.svc.cfg.Services, e.svc.cfg.Templates, e.svc.cfg.Web, e.svc.cfg.Probes = d.seams, d.seams, d.seams, d.log
	e.svc.cfg.Matcher = &fakeMatcher{}
	box := e.detect(ipA)
	if _, err := e.commit(box[0].ID); err != nil {
		t.Fatal(err)
	}
	d.dom = e.committedDomain()
	hosts := []HostRow{
		{Name: "acme.example", IP: ipA, Source: "dns", IPs: []HostIP{{IP: ipA, Family: "ipv4", Class: ClassBox, Contacted: true}}},
		{Name: "www.acme.example", IP: ipB, Source: "ct", IPs: []HostIP{{IP: ipB, Family: "ipv4", Class: ClassPublic, Contacted: true}}},
		{Name: "api.acme.example", IP: ipB, Source: "ct", IPs: []HostIP{{IP: ipB, Family: "ipv4", Class: ClassPublic, Contacted: true}}},
		{Name: "cdn.acme.example", IP: ipC, Source: "ct", CNAME: "acme.example.cdn.cloudflare.net", IPs: []HostIP{{IP: ipC, Family: "ipv4", Class: ClassPublic, Contacted: true, Deep: DeepScanned, LastDeep: "2099-01-01T00:00:00.000Z"}}},
		{Name: "intra.acme.example", IP: ipPriv, Source: "ct", IPs: []HostIP{{IP: ipPriv, Family: "ipv4", Class: ClassPrivate}}},
		{Name: "v6.acme.example", Source: "wordlist", IPs: []HostIP{{IP: ipV6, Family: "ipv6", Class: ClassPublic}}},
	}
	for _, h := range hosts {
		for _, a := range h.IPs {
			d.dns.point(h.Name, append(d.dns.a[h.Name], a.IP)...)
		}
	}
	d.run = &fakeRunner{content: Content{Hosts: hosts, Ports: []PortRow{{IP: ipB, Port: 443, Service: "https", HTTP: true}, {IP: ipA, Port: 443, Service: "https", HTTP: true}}}}
	e.svc.SetRunner(d.run)
	return d
}

func (d *deepEnv) scan() ScanResult {
	d.t.Helper()
	snap, err := d.svc.Scan(d.ctx(), "admin@acme.example", d.dom.ID)
	if err != nil {
		d.t.Fatal(err)
	}
	got, err := snap, error(nil)
	if err != nil {
		d.t.Fatal(err)
	}
	return got
}

func deepOf(s ScanResult, ip string) HostIP {
	for _, h := range s.Hosts {
		for _, a := range h.IPs {
			if a.IP == ip {
				return a
			}
		}
	}
	return HostIP{}
}

func hasLine(s ScanResult, sub string) bool {
	return slices.ContainsFunc(s.NotChecked, func(n NotCheckedRow) bool { return strings.Contains(n.Text, sub) })
}

// Each public address gets the deep seams once (however many names point at it), with the run's mode: the disruptive checks the run
// allows go to every one of them, the box's own IP and the others (hosting, a CDN) alike. Private and IPv6 addresses are never dialed
// and have their lines; the web scan by name goes to the names of the deep addresses.
func TestContract_INV28_Deep_EveryAddressOnce(t *testing.T) {
	t.Parallel()
	d := newDeepEnv(t)
	d.acceptTerms(d.dom.ID, true)
	s := d.scan()
	got := d.seams.serviceIPs()
	slices.Sort(got)
	if want := []string{ipB, ipA, ipC}; !slices.Equal(got, []string{ipB, ipA, ipC}) {
		t.Fatalf("services asked for %v, want each of %v once", got, want)
	}
	if len(d.seams.bad) != 0 {
		t.Fatalf("dialed %v", d.seams.bad)
	}
	for _, ip := range []string{ipA, ipB, ipC} {
		if st, _ := d.seams.call(ip); !st.Mode.Full || !st.Mode.Disruptive {
			t.Fatalf("%s step = %+v", ip, st.Mode)
		}
	}
	if len(d.seams.templates) != 3 {
		t.Fatalf("templates %+v", d.seams.templates)
	}
	for _, c := range d.seams.templates {
		if !c.st.Mode.Full || !c.st.Mode.Disruptive {
			t.Fatalf("templates %+v", c)
		}
	}
	if !hasLine(s, "Private addresses (1 address): listed, never contacted.") || !hasLine(s, "IPv6 addresses (1 listed): IPv6 is not scanned yet.") {
		t.Fatalf("not checked %q", notChecked(s))
	}
	if len(s.Services) != 3 || !slices.ContainsFunc(s.Ports, func(p PortRow) bool { return p.IP == ipC && p.Port == 443 }) {
		t.Fatalf("services %+v ports %+v", s.Services, s.Ports)
	}
	// no web scan at depth: every page is the by-name passive pass, logged as such
	for i, st := range d.seams.webST {
		if st.Mode.Full {
			t.Fatalf("page %+v sent at depth with %+v", d.seams.pages[i], st)
		}
	}
	for _, p := range d.log.web {
		if p.Tool != webTool {
			t.Fatalf("probe-log tool %q is not what the adapter runs", p.Tool)
		}
	}
	if deepOf(s, ipB).Deep != DeepScanned || deepOf(s, ipPriv).Deep != "" || deepOf(s, ipV6).Deep != "" {
		t.Fatalf("hosts %+v", s.Hosts)
	}
	// an automatic scan without confirmed risky checks never runs them, at any address
	d.seams.mu.Lock()
	d.seams.services, d.seams.templates = nil, nil
	d.seams.mu.Unlock()
	d.advance(ScanEvery)
	d.scanAutoNow(d.dom.ID)
	d.seams.mu.Lock()
	defer d.seams.mu.Unlock()
	if len(d.seams.templates) == 0 {
		t.Fatal("no templates ran")
	}
	for _, c := range d.seams.templates {
		if c.st.Mode.Disruptive {
			t.Fatalf("an automatic scan ran the disruptive checks at %s", c.ip)
		}
	}
}

// deepGate keeps the run's mode, disruptive checks included, for any public address and refuses a non-public one; an address that is
// also an IP target takes that target's settings. Nothing is looked up: the answer is the stored state.
func TestContract_INV28_DeepGate_KeepsTheRunsModeForAnyPublicAddress(t *testing.T) {
	t.Parallel()
	d := newDeepEnv(t)
	st := ScanTarget{ID: d.dom.ID, Kind: KindDomain, Value: "acme.example", User: "admin@acme.example", Mode: modeAll}
	d.allGroups(d.idOfIP(ipA)) // the box's IP target has every group on
	lookups, probes := d.dns.lookups(), d.prober.count()
	for _, ip := range []string{ipA, ipB, ipC} {
		out, why, err := d.svc.deepGate(d.ctx(), st, netip.MustParseAddr(ip))
		if err != nil || why != "" || out.Mode != modeAll {
			t.Fatalf("%s: %+v %q %v", ip, out.Mode, why, err)
		}
	}
	if _, why, _ := d.svc.deepGate(d.ctx(), st, netip.MustParseAddr(ipPriv)); why != deepNotPublic {
		t.Fatalf("a private address: %q", why)
	}
	d.deepRow(d.idOfIP(ipA), false, true, true, true, true, SpeedNormal, "[]", "[]")
	if out, why, err := d.svc.deepGate(d.ctx(), st, netip.MustParseAddr(ipA)); err != nil || why != "" || out.Mode.DoS || !out.Mode.Logins {
		t.Fatalf("an IP target's settings at its address: %+v %q %v", out.Mode, why, err)
	}
	if d.dns.lookups() != lookups || d.prober.count() != probes {
		t.Fatal("deepGate asked the network")
	}
}

// With 5 addresses and MaxDeepIPs 3, three are scanned and two get "not scanned this run … next in line" lines; the
// next run takes the two left first (never scanned), then the least recently scanned.
func TestContract_INV28_Deep_CapAndRotation(t *testing.T) {
	t.Parallel()
	d := newDeepEnv(t)
	d.acceptTerms(d.dom.ID, false)
	ips := []string{"9.9.9.1", "9.9.9.2", "9.9.9.3", "9.9.9.4", "9.9.9.5"}
	var hosts []HostRow
	for i, ip := range ips {
		name := fmt.Sprintf("h%d.acme.example", i+1)
		hosts = append(hosts, HostRow{Name: name, IP: ip, Source: "ct", IPs: []HostIP{{IP: ip, Family: "ipv4", Class: ClassPublic}}})
		d.dns.point(name, ip)
	}
	d.run.content = Content{Hosts: hosts, Ports: []PortRow{}}
	s := d.scan()
	if got := d.seams.serviceIPs(); !slices.Equal(got, ips[:3]) {
		t.Fatalf("first run scanned %v", got)
	}
	for i, ip := range ips[3:] {
		if a := deepOf(s, ip); a.Deep != DeepWaiting || a.NextInLine != i+1 {
			t.Fatalf("%s = %+v", ip, a)
		}
		if !hasLine(s, fmt.Sprintf("%s (h%d.acme.example): not scanned this run (at most 3 addresses get the deep scan in one run), never scanned at depth; next in line (%d).", ip, i+4, i+1)) {
			t.Fatalf("not checked %q", notChecked(s))
		}
	}
	first := deepOf(s, ips[0]).LastDeep
	d.advance(ScanEvery + time.Minute)
	d.seams.services = nil
	s = d.scan()
	if got := d.seams.serviceIPs(); !slices.Equal(got, []string{ips[3], ips[4], ips[0]}) {
		t.Fatalf("second run scanned %v", got)
	}
	if a := deepOf(s, ips[1]); a.Deep != DeepWaiting || a.LastDeep != first || !hasLine(s, "last scanned at depth") {
		t.Fatalf("%s = %+v; %q", ips[1], a, notChecked(s))
	}
}

// LEGAL-2, reviews r1 H1 and r2: a domain's terms say the scan reaches third-party hosting, CDN and proxies, name the IP-level
// tools, the customer's responsibility and the CNAME rule; an IP keeps its "yours alone" sentence; both say what the deep scan sends
// and, in their own paragraph, what the disruptive checks add and that automatic scans run them only when turned on and confirmed;
// the version is 2026-12-11 (accepted by default).
func TestContract_INV28_Deep_DomainTermsText(t *testing.T) {
	t.Parallel()
	if TermsVersion != "2026-12-11" {
		t.Fatalf("version %s", TermsVersion)
	}
	dom := termsFor(KindDomain, "acme.example").Text
	for _, want := range []string{
		"Every name under acme.example that resolves to a public address is scanned at this depth, whatever serves it: your own server, a hosting provider or a CDN.",
		"Cloudflare and AWS forbid denial-of-service tests",
		"Vedette's tools reach each address a name under acme.example resolves to, including a third-party hosting provider, CDN or proxy in front of your names: the scan of all ports, OpenVAS, nuclei and the web scan (ZAP).",
		// review r1 M4
		"A name that points (CNAME) to a name outside acme.example is scanned at whatever address the owner of that other name sets.",
		// TERMS.md word for word, so the two texts never disagree
		"Verifying a name proves you control its DNS, not that you own the machines behind it or may test them. With shared or cloud hosting, a CDN or a proxy, that address can also serve other people's systems: you are responsible for having the provider's permission. Vedette does not check who owns those addresses.",
	} {
		if !strings.Contains(dom, want) {
			t.Errorf("domain terms lack %q", want)
		}
	}
	if strings.Contains(dom, "yours alone") {
		t.Error("the domain terms still say yours alone")
	}
	ip := termsFor(KindIP, ipA).Text
	if !strings.Contains(ip, "Add "+ipA+" only if it is yours alone") || strings.Contains(ip, "Verifying a name") {
		t.Errorf("IP terms = %q", ip)
	}
	// review r1 H1: the texts say what the deep scan sends (OpenVAS deep config), and what only the disruptive checks send
	for _, text := range []string{dom, ip} {
		for _, want := range []string{
			"including checks that confirm a flaw by sending the exploit request itself in a harmless form (for example reading a file or running a harmless command)",
			"through a known authentication bypass",
			"Some checks, OpenVAS's in particular, may write a harmless test file or record to confirm a flaw and then try to remove it.",
			"\nDisruptive checks: denial of service, password guessing, sign-in attempts with default or well-known passwords, and exploit checks that send more than a harmless read, such as nuclei's POST exploit requests that may create or change data and nmap's SQL injection probes.",
			"They run in a scan a person starts, and in automatic scans only when an administrator turns them on for this target's automatic scans and confirms it.",
			"by itself only when an administrator sets up automatic scans on its page, with the checks chosen there, until they are turned off or removed.",
			"was added before these terms, it keeps the weekly automatic scans it was given",
			"including the public anonymous login a service may offer (for example anonymous FTP)",
		} {
			if !strings.Contains(text, want) {
				t.Errorf("terms lack %q", want)
			}
		}
		if strings.Contains(text, "exploiting it run only with") {
			t.Errorf("terms say exploit checks run only with the tick: %q", text)
		}
	}
	e := newEnv(t)
	v := e.addVerifiedDomain()
	if got := e.target(v.ID).TermsNotice; got.Version != TermsVersion || got.Text != dom {
		t.Fatalf("notice = %+v", got)
	}
}

// OpenVAS, when it is on, runs on the addresses a domain's deep scan reached: the box's own IP and every other public address of the
// domain's names, each with its own probe row.
func TestContract_INV28_Deep_OpenVASOnTheDeepAddresses(t *testing.T) {
	t.Parallel()
	e, h := gbEnv(t)
	e.terms = nil
	e.enable()
	dns := &deepDNS{fakeResolver: e.dns, a: map[string][]string{"www.acme.example": {ipB}}}
	e.svc.cfg.Resolver, e.svc.cfg.Services = dns, &deepSeams{}
	box := e.detect(ipA)
	if _, err := e.commit(box[0].ID); err != nil {
		t.Fatal(err)
	}
	dom := e.committedDomain()
	e.acceptTerms(dom.ID, false)
	e.svc.SetRunner(&fakeRunner{content: Content{Hosts: []HostRow{
		{Name: "acme.example", IP: ipA, Source: "dns", IPs: []HostIP{{IP: ipA, Family: "ipv4", Class: ClassBox}}},
		{Name: "www.acme.example", IP: ipB, Source: "ct", IPs: []HostIP{{IP: ipB, Family: "ipv4", Class: ClassPublic}}},
	}, Ports: []PortRow{}}})
	snap, err := e.svc.Scan(e.ctx(), "admin@acme.example", dom.ID)
	if err != nil {
		t.Fatal(err)
	}
	s, err := snap, error(nil)
	if err != nil {
		t.Fatal(err)
	}
	logged := map[string]bool{}
	for _, p := range h.gvm.log.rows {
		logged[p.IP] = true
	}
	if !logged[ipA] || !logged[ipB] {
		t.Fatalf("OpenVAS probe log %+v", h.gvm.log.rows)
	}
	if d := e.runDetail(e.ctx(), s.RunID); d.Status != corerun.Done { // a refusal of one address is a plain skip there, not a miss of the run
		t.Fatalf("run = %s %q, want done", d.Status, d.Summary)
	}
	if !slices.ContainsFunc(s.Checks, func(c CheckRow) bool {
		return c.Kind == "greenbone" && strings.Contains(c.Text, "OpenVAS scanned "+ipA)
	}) {
		t.Fatalf("checks %+v", s.Checks)
	}
}

// review r1 L7: only public IPv4 addresses of names under the domain are candidates; mapped, private, CGNAT, link-local, multicast and
// unspecified addresses, IPv6, and names that only look like the domain are not.
func TestContract_INV28_Deep_Candidates(t *testing.T) {
	t.Parallel()
	row := func(name, ip string) HostRow {
		return HostRow{Name: name, IPs: []HostIP{{IP: ip, Family: "ipv4", Class: ClassPublic}}}
	}
	hosts := []HostRow{
		row("a.acme.example", "::ffff:10.0.0.1"), row("b.acme.example", "100.64.1.1"), row("c.acme.example", "169.254.1.1"),
		row("d.acme.example", "224.0.0.1"), row("e.acme.example", "0.0.0.0"), row("f.acme.example", ipV6),
		row("acme.example.evil.com", ipB), row("xacme.example", ipB), row("www.acme.example", ipC),
		{Name: "cdn.acme.example", CNAME: "x.cdn.example.net", IPs: []HostIP{{IP: ipD, Family: "ipv4", Class: ClassPublic}}},
	}
	got, private := deepCandidates(hosts, "acme.example", nil, nil)
	in := map[string]bool{}
	for _, a := range got {
		in[a.ip.String()] = true
	}
	if len(got) != 2 || !in[ipC] || !in[ipD] || private == 0 {
		t.Fatalf("candidates %+v, private %d", got, private)
	}
}

// review r1 M2: an address whose service identification did not run is not "scanned": no new LastDeep, and the ports an earlier run
// found there are kept unchecked rather than closed after two such runs.
func TestContract_INV28_Deep_NmapDidNotRunKeepsPorts(t *testing.T) {
	t.Parallel()
	d := newDeepEnv(t)
	d.acceptTerms(d.dom.ID, false)
	d.seams.extra = []ServiceRow{{IP: ipB, Port: 8443, Name: "https", Product: "nginx"}}
	s := d.scan()
	first := deepOf(s, ipB).LastDeep
	if deepOf(s, ipB).Deep != DeepScanned || first == "" {
		t.Fatalf("ipB = %+v", deepOf(s, ipB))
	}
	d.seams.mu.Lock()
	d.seams.svcErr = &NotRun{Reason: "the scan container is not connected"}
	d.seams.mu.Unlock()
	for range 2 {
		d.advance(ScanEvery + time.Minute)
		s = d.scan()
	}
	if a := deepOf(s, ipB); a.Deep != DeepIncomplete || a.LastDeep != first || a.LastTried == first {
		t.Fatalf("ipB = %+v", a)
	}
	if n := d.count(`SELECT count(*) FROM exp_service WHERE ip = ? AND port = 8443 AND state = 'open'`, ipB); n != 1 {
		t.Fatalf("the port nmap found before was closed: %+v", s.Ports)
	}
	if !hasLine(s, deepNoNmap) {
		t.Fatalf("not checked %q", notChecked(s))
	}
}

// The "did not probe every port" keep-rule is per address. ipC's deep nmap does not finish (its "ports" Not checked line), so its port
// 10022, found by an earlier deep scan, stays open as it was; ipB's deep nmap finished, so its 10022 that no longer answers is missed,
// then closed by the next scan that misses it too.
func TestContract_INV28_Deep_KeepRuleIsPerAddress(t *testing.T) {
	t.Parallel()
	d := newDeepEnv(t)
	d.acceptTerms(d.dom.ID, false)
	d.seams.extra = []ServiceRow{{IP: ipB, Port: 10022, Name: "ssh", Product: "OpenSSH"}, {IP: ipC, Port: 10022, Name: "ssh", Product: "OpenSSH"}}
	d.scan()
	state := func(ip string) string {
		var st string
		_ = d.db.Reader().QueryRowContext(d.ctx(), `SELECT state FROM exp_service WHERE ip = ? AND port = 10022`, ip).Scan(&st)
		return st
	}
	if state(ipB) != ServiceOpen || state(ipC) != ServiceOpen {
		t.Fatalf("first scan: ipB %q, ipC %q", state(ipB), state(ipC))
	}
	d.seams.mu.Lock()
	d.seams.extra = nil // ipB closed 10022
	d.seams.errFor = map[string]error{ipC: ErrServicesTimedOut}
	d.seams.mu.Unlock()
	d.advance(ScanEvery + time.Minute)
	d.scan()
	if state(ipB) != ServiceOpen || state(ipC) != ServiceOpen { // one miss: kept (INV-22)
		t.Fatalf("second scan: ipB %q, ipC %q", state(ipB), state(ipC))
	}
	d.advance(ScanEvery + time.Minute)
	d.scan()
	if state(ipB) != ServiceClosed || state(ipC) != ServiceOpen { // missed by two scans in a row that probed it
		t.Fatalf("third scan: ipB %q, ipC %q", state(ipB), state(ipC))
	}
}

// OpenVAS on a domain whose deep scan found no open port on any address scans nothing: its step is skipped with why, never
// "done" with an empty note.
func TestContract_INV28_Deep_OpenVASWithNoOpenPortIsSkippedWithWhy(t *testing.T) {
	t.Parallel()
	e, h := gbEnv(t)
	e.terms = nil
	e.enable()
	dns := &deepDNS{fakeResolver: e.dns, a: map[string][]string{}}
	e.svc.cfg.Resolver, e.svc.cfg.Services = dns, &deepSeams{none: true}
	box := e.detect(ipA)
	if _, err := e.commit(box[0].ID); err != nil {
		t.Fatal(err)
	}
	dom := e.committedDomain()
	e.acceptTerms(dom.ID, false)
	e.svc.SetRunner(&fakeRunner{content: Content{Hosts: []HostRow{
		{Name: "acme.example", IP: ipA, Source: "dns", IPs: []HostIP{{IP: ipA, Family: "ipv4", Class: ClassBox}}},
	}, Ports: []PortRow{}}})
	s, err := e.svc.Scan(e.ctx(), "admin@acme.example", dom.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(h.gvm.log.rows) != 0 {
		t.Fatalf("OpenVAS was sent over no open port: %+v", h.gvm.log.rows)
	}
	st := stepOf(t, e.runDetail(e.ctx(), s.RunID), stepNameOpenVAS)
	if note := noteOf(st); st.Status != corerun.Skipped || !strings.Contains(note, "no open port") {
		t.Fatalf("OpenVAS step = %s %q, want skipped saying it found no open port to check", st.Status, note)
	}
}

// A domain's OpenVAS checks each address's own open ports; a Stop while the second address scans keeps the rows
// the first one stored, with each address's state, and the run reads as stopped (the page shows those rows under that heading).
func TestContract_INV28_Deep_OpenVASStoppedKeepsTheFinishedAddress(t *testing.T) {
	t.Parallel()
	e, h := gbEnv(t)
	e.terms = nil
	e.enable()
	dns := &deepDNS{fakeResolver: e.dns, a: map[string][]string{"www.acme.example": {ipB}}}
	e.svc.cfg.Resolver = dns
	e.svc.cfg.Services = &deepSeams{extra: []ServiceRow{{IP: ipB, Port: 8443, Name: "https", Product: "nginx"}}}
	box := e.detect(ipA)
	if _, err := e.commit(box[0].ID); err != nil {
		t.Fatal(err)
	}
	dom := e.committedDomain()
	e.acceptTerms(dom.ID, false)
	var polls atomic.Int32
	h.gvm.with(func(g *fakeGVM) {
		g.states = []string{"Done", "Running"} // the first address finishes at once, the second scans
		g.onPoll = func() {
			if polls.Add(1) == 2 {
				e.svc.StopScan(context.Background(), "admin@acme.example")
			}
		}
	})
	e.svc.gb().poll = time.Millisecond
	e.svc.SetRunner(&fakeRunner{content: Content{Hosts: []HostRow{
		{Name: "acme.example", IP: ipA, Source: "dns", IPs: []HostIP{{IP: ipA, Family: "ipv4", Class: ClassBox}}},
		{Name: "www.acme.example", IP: ipB, Source: "ct", IPs: []HostIP{{IP: ipB, Family: "ipv4", Class: ClassPublic}}},
	}, Ports: []PortRow{}}})
	s, err := e.svc.Scan(e.ctx(), "admin@acme.example", dom.ID)
	if err == nil {
		t.Fatal("a stopped run reads as done")
	}
	h.gvm.mu.Lock()
	ranges := slices.Clone(h.gvm.ranges)
	h.gvm.mu.Unlock()
	slices.Sort(ranges)
	if !slices.Equal(ranges, []string{"T:443", "T:443,8443"}) {
		t.Fatalf("port lists %q", ranges)
	}
	addrs := s.GreenboneRun.Addresses
	if s.GreenboneRun.State != GBRunStopped || len(addrs) != 2 || addrs[0].State != GBRunDone || addrs[1].State != GBRunStopped {
		t.Fatalf("run %+v", s.GreenboneRun)
	}
	if len(s.Greenbone) == 0 || slices.ContainsFunc(s.Greenbone, func(r GreenboneRow) bool { return r.IP != addrs[0].IP }) {
		t.Fatalf("rows %+v of %s", s.Greenbone, addrs[0].IP)
	}
	stop := personStop("admin@acme.example")
	if !slices.Contains(notChecked(s), gbStoppedLine(stop, true)) || slices.Contains(notChecked(s), gbStoppedLine(stop, false)) { // never "not shown" over rows it shows
		t.Fatalf("not checked %q", notChecked(s))
	}
}

// R1 of the observation model: inside a domain's deep scan, one address stops answering before its templates. The step of that
// address checks it first, as the steps of an IP target do: the templates do not run on the port that stopped answering, and the
// address's step ends partly done with why, never "done".
func TestLiveness_ADomainAddressThatStopsAnsweringMakesItsStepIncomplete(t *testing.T) {
	t.Parallel()
	d := newDeepEnv(t)
	d.acceptTerms(d.dom.ID, false)
	d.svc.cfg.Liveness = &fakeAlive{up: func(_ int, ip netip.Addr, _ int) bool { return ip.String() != ipB }}
	s := d.scan()
	run := d.runDetail(d.ctx(), s.RunID)
	var step *corerun.Step
	for i, st := range run.Steps {
		if strings.HasPrefix(st.Name, "Deep scan of "+ipB+" ") {
			step = &run.Steps[i]
		}
	}
	if step == nil {
		t.Fatalf("no step for %s: %+v", ipB, run.Steps)
	}
	if step.Status != corerun.Partial || !strings.Contains(noteOf(*step), ipB+":443 stopped answering during the scan") {
		t.Fatalf("the step of %s = %s %q, want partly done saying 443 stopped answering", ipB, step.Status, noteOf(*step))
	}
	d.seams.mu.Lock()
	defer d.seams.mu.Unlock()
	for _, c := range d.seams.templates {
		if c.ip == ipB {
			t.Fatalf("the templates ran on %s, whose port stopped answering", ipB)
		}
	}
	if run.Status != corerun.Partial {
		t.Fatalf("run = %s %q", run.Status, run.Summary)
	}
}

// The run follows its steps: inside a domain's deep scan, service identification of one address fails, so that address's step ends
// partly done ("its ports are not known this run"). The run must then end partly done with that step's reason first, never
// "done" with every step counted.
func TestRunOutcome_ADomainAddressStepPartlyDoneMakesTheRunPartlyDone(t *testing.T) {
	t.Parallel()
	d := newDeepEnv(t)
	d.acceptTerms(d.dom.ID, false)
	d.seams.errFor = map[string]error{ipB: errors.New("nmap exited 1")}
	s := d.scan()
	run := d.runDetail(d.ctx(), s.RunID)
	var step *corerun.Step
	for i, st := range run.Steps {
		if strings.HasPrefix(st.Name, "Deep scan of "+ipB+" ") {
			step = &run.Steps[i]
		}
	}
	if step == nil || step.Status != corerun.Partial || !strings.Contains(noteOf(*step), deepNoNmap) {
		t.Fatalf("the step of %s = %+v, want partly done saying %q", ipB, step, deepNoNmap)
	}
	if run.Status != corerun.Partial || run.Error == nil || !strings.HasPrefix(*run.Error, step.Name+": ") || !strings.Contains(*run.Error, deepNoNmap) {
		why := ""
		if run.Error != nil {
			why = *run.Error
		}
		t.Fatalf("run = %s %q, want partly done with %q first", run.Status, why, step.Name+": "+deepNoNmap)
	}
}

// The cap of the deep scan is by design and already said: addresses that wait for the next scans make no run partly done.
func TestRunOutcome_AddressesLeftForTheNextScansKeepTheRunDone(t *testing.T) {
	t.Parallel()
	d := newDeepEnv(t)
	d.acceptTerms(d.dom.ID, false)
	var hosts []HostRow
	for i, ip := range []string{"9.9.9.1", "9.9.9.2", "9.9.9.3", "9.9.9.4", "9.9.9.5"} {
		name := fmt.Sprintf("h%d.acme.example", i+1)
		hosts = append(hosts, HostRow{Name: name, IP: ip, Source: "ct", IPs: []HostIP{{IP: ip, Family: "ipv4", Class: ClassPublic, Contacted: true}}})
		d.dns.point(name, ip)
	}
	d.run.content = Content{Hosts: hosts}
	s := d.scan()
	run := d.runDetail(d.ctx(), s.RunID)
	if st := stepOf(t, run, stepNameWaiting); st.Status != corerun.Skipped {
		t.Fatalf("the waiting step = %s %q", st.Status, noteOf(st))
	}
	if run.Status != corerun.Done {
		why := ""
		if run.Error != nil {
			why = *run.Error
		}
		t.Fatalf("run = %s %q, want done: the cap is not a problem of the run", run.Status, why)
	}
}
