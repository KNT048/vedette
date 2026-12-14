package surface

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/knt048/vedette/modules/scan/commonports"
)

// The tests run in a synctest bubble on an in-memory network (net.Pipe): no real address is ever dialed and no real clock is waited
// on (the rate limit and the timeouts run on the bubble's clock).

// testPublic stands for exposure.IsPublicIPv4 here: the documentation ranges are "public" so that the tests use them.
func testPublic(a netip.Addr) bool {
	return a.Is4() && !a.IsPrivate() && !a.IsLoopback() && !a.IsUnspecified()
}

type handler func(c net.Conn)

// fakeNet answers the dials of the scanner: an address with a handler accepts, every other one is refused.
type fakeNet struct {
	mu     sync.Mutex
	open   map[string]handler
	reset  map[string]bool // hosts whose closed ports answer with a TCP reset (ECONNREFUSED); the others drop the connection
	dialed []string
}

func (n *fakeNet) dial(_ context.Context, network, addr string) (net.Conn, error) {
	n.mu.Lock()
	n.dialed = append(n.dialed, addr)
	h := n.open[addr]
	host, _, _ := net.SplitHostPort(addr)
	reset := n.reset[host]
	n.mu.Unlock()
	if network != "tcp" || h == nil {
		if reset {
			return nil, &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}
		}
		return nil, errors.New("connection refused")
	}
	client, server := net.Pipe()
	go func() {
		defer func() { _ = server.Close() }()
		h(server)
	}()
	return client, nil
}

func (n *fakeNet) dials(prefix string) int {
	n.mu.Lock()
	defer n.mu.Unlock()
	c := 0
	for _, d := range n.dialed {
		if strings.HasPrefix(d, prefix) {
			c++
		}
	}
	return c
}

// serve answers one HTTP request; resp picks the answer from the request (its Host and path).
func serve(resp func(r *http.Request) string) handler {
	return func(c net.Conn) {
		r, err := http.ReadRequest(bufio.NewReader(c))
		if err != nil {
			return // a port-scan connection: closed without a word
		}
		_, _ = io.WriteString(c, resp(r))
	}
}

// overTLS wraps a handler in a TLS server that shows cert.
func overTLS(cert tls.Certificate, h handler) handler {
	return func(c net.Conn) {
		tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
		if err := tc.HandshakeContext(context.Background()); err != nil {
			return
		}
		h(tc)
	}
}

func silent(c net.Conn) { _, _ = io.Copy(io.Discard, c) }

func htmlPage(title string) func(*http.Request) string {
	return func(*http.Request) string {
		body := "<html><head><title>" + title + "</title></head><body>hello</body></html>"
		return "HTTP/1.1 200 OK\r\nServer: nginx/1.22\r\nContent-Length: " + fmt.Sprint(len(body)) + "\r\nConnection: close\r\n\r\n" + body
	}
}

var notAfter = time.Date(2031, 3, 4, 5, 6, 7, 0, time.UTC)

// selfSigned makes a certificate for name whose issuer is itself, or one signed by a CA named issuer.
func selfSigned(t *testing.T, name, issuer string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: notAfter.AddDate(-1, 0, 0), NotAfter: notAfter}
	parent, signer := tpl, key
	if issuer != "" {
		caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		parent, signer = &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: issuer}, IsCA: true, BasicConstraintsValid: true,
			NotBefore: tpl.NotBefore, NotAfter: notAfter}, caKey
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, parent, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func ctAnswer(status int, body string, asked *[]string) *http.Client {
	return &http.Client{Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
		*asked = append(*asked, r.URL.String())
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}, Request: r}, nil
	})}
}

type fakeResolver map[string][]netip.Addr

// rootedName is how the scanner must ask (L2 of review r1: never through the resolver's search list): a final dot, taken off here.
func rootedName(host string) (string, error) {
	n, ok := strings.CutSuffix(host, ".")
	if !ok {
		return "", fmt.Errorf("%q is not asked fully qualified", host)
	}
	return n, nil
}

func (f fakeResolver) LookupNetIP(_ context.Context, network, host string) ([]netip.Addr, error) {
	if network != "ip" {
		return nil, errors.New("only ip (A and AAAA) is asked")
	}
	host, err := rootedName(host)
	if err != nil {
		return nil, err
	}
	if a, ok := f[host]; ok {
		return slices.Clone(a), nil
	}
	return nil, notFound(host)
}

// LookupCNAME answers like the system resolver for a name without a CNAME: the name itself.
func (f fakeResolver) LookupCNAME(_ context.Context, host string) (string, error) {
	host, err := rootedName(host)
	if err != nil {
		return "", err
	}
	if _, ok := f[host]; ok {
		return host + ".", nil
	}
	return "", notFound(host)
}

func (fakeResolver) LookupMX(_ context.Context, name string) ([]*net.MX, error) {
	return nil, notFound(name)
}
func (fakeResolver) LookupNS(_ context.Context, name string) ([]*net.NS, error) {
	return nil, notFound(name)
}

func notFound(host string) error {
	return &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

func addrs(s ...string) []netip.Addr {
	out := make([]netip.Addr, len(s))
	for i, x := range s {
		out[i] = netip.MustParseAddr(x)
	}
	return out
}

// probeLog records what the scanner writes to the probe log, and refuses to when told to.
type probeLog struct {
	mu     sync.Mutex
	rows   map[string]Probe
	writes int
	fail   error
}

func (l *probeLog) Record(_ context.Context, ps []Probe) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.fail != nil {
		return l.fail
	}
	if l.rows == nil {
		l.rows = map[string]Probe{}
	}
	l.writes++
	for _, p := range ps {
		l.rows[p.ID] = p
	}
	return nil
}

// logged says whether a probe to addr was logged.
func (l *probeLog) logged(addr string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, p := range l.rows {
		if p.Addr.String() == addr {
			return true
		}
	}
	return false
}

func (l *probeLog) requests() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []string
	for _, p := range l.rows {
		out = append(out, fmt.Sprintf("%s %s %s %v", p.Kind, p.Label, p.Request, p.Answered))
	}
	slices.Sort(out)
	return out
}

func newScanner(t *testing.T, n *fakeNet, r Resolver, ct *http.Client, log *probeLog) *Scanner {
	t.Helper()
	s, err := New(Config{Public: testPublic, Probes: log, Dial: n.dial, Resolver: r, CT: ct, Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// every dial went to an address the probe log names
func allLogged(t *testing.T, n *fakeNet, log *probeLog) {
	t.Helper()
	for _, d := range n.dialed {
		if host, _, _ := net.SplitHostPort(d); !log.logged(host) {
			t.Fatalf("dial to %s is not in the probe log", d)
		}
	}
}

// A domain: the names come from CT (only valid names under the domain, sorted), resolved and listed. A name on a public
// address gets HTTP checks by name on 80 and 443 only; a private one is never dialed; an address is port-scanned only when
// mayScanPorts accepts it (a verified IP target). Every probe is in the probe log before and after.
func TestDomainScan(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		fortigate := selfSigned(t, "acme.example", "Example CA R1")
		var hosts []string
		var mu sync.Mutex
		login := func(r *http.Request) string {
			mu.Lock()
			hosts = append(hosts, r.Host)
			mu.Unlock()
			return htmlPage("FortiGate - Login")(r)
		}
		n := &fakeNet{open: map[string]handler{
			"203.0.113.10:22":  silent,
			"203.0.113.10:80":  serve(htmlPage("Welcome to Acme")),
			"203.0.113.10:443": overTLS(fortigate, serve(login)),
			"203.0.113.11:22":  silent,
			"203.0.113.11:443": overTLS(selfSigned(t, "mail.acme.example", ""), serve(htmlPage("Mail"))),
			"203.0.113.11:993": overTLS(selfSigned(t, "mail.acme.example", ""), silent),
			"10.0.0.5:80":      serve(htmlPage("internal")),
		}}
		ct := `[{"common_name":"acme.example","name_value":"www.acme.example\nacme.example\n*.acme.example"},
			{"common_name":"mail.acme.example","name_value":"MAIL.acme.example.\nfoo@acme.example\nevil.other.example\nxacme.example"},
			{"common_name":"internal.acme.example","name_value":"internal.acme.example\ngone.acme.example"}]`
		var asked []string
		res := fakeResolver{
			"acme.example": addrs("203.0.113.10"), "www.acme.example": addrs("203.0.113.10"), "mail.acme.example": addrs("203.0.113.11"),
			"internal.acme.example": addrs("10.0.0.5"),
		}
		log := &probeLog{}
		var offered []string
		verified := func(_ context.Context, a netip.Addr) bool {
			offered = append(offered, a.String())
			return a.String() == "203.0.113.10"
		}
		got, err := newScanner(t, n, res, ctAnswer(200, ct, &asked), log).Domain(t.Context(), "acme.example", Every, verified)
		if err != nil {
			t.Fatal(err)
		}
		if len(asked) != 1 || asked[0] != "https://crt.sh/?q=%25.acme.example&output=json&exclude=expired" {
			t.Fatalf("CT asked %v", asked)
		}
		var names []string
		for _, h := range got.Hosts {
			names = append(names, h.Name+"="+h.IP.String())
		}
		if want := []string{"acme.example=203.0.113.10", "internal.acme.example=10.0.0.5", "mail.acme.example=203.0.113.11", "www.acme.example=203.0.113.10"}; !slices.Equal(names, want) {
			t.Fatalf("hosts %v, want %v", names, want)
		}
		if !slices.Equal(offered, []string{"203.0.113.10", "203.0.113.11"}) {
			t.Fatalf("addresses offered for a port scan: %v (only public ones)", offered)
		}
		if d := n.dials("10.0.0.5"); d != 0 {
			t.Fatalf("a private address was dialed %d times", d)
		}
		if d := n.dials("203.0.113.10:"); d < len(commonPorts) {
			t.Fatalf("%d dials to the verified address, want every port of the list", d)
		}
		for _, d := range n.dialed { // the address that is not a verified IP: by name, on 80 and 443 only
			if strings.HasPrefix(d, "203.0.113.11:") && d != "203.0.113.11:80" && d != "203.0.113.11:443" {
				t.Fatalf("an unverified address was port-scanned: %s", d)
			}
		}
		var ports []string
		for _, p := range got.Ports {
			ports = append(ports, fmt.Sprintf("%s:%d/%s/%s", p.IP, p.Port, p.Service, p.Product))
		}
		if want := []string{"203.0.113.10:22/ssh/", "203.0.113.10:80/http/nginx/1.22", "203.0.113.10:443/https/FortiGate"}; !slices.Equal(ports, want) {
			t.Fatalf("ports %v, want %v", ports, want)
		}
		if len(got.Admin) != 2 || got.Admin[0] != (Admin{URL: "https://acme.example", Product: "FortiGate", IP: netip.MustParseAddr("203.0.113.10"), Port: 443, Danger: true}) ||
			got.Admin[1].URL != "https://www.acme.example" {
			t.Fatalf("admin %+v", got.Admin)
		}
		slices.Sort(hosts)
		if !slices.Equal(hosts, []string{"acme.example", "www.acme.example"}) {
			t.Fatalf("Host headers %v", hosts)
		}
		var certs []string
		for _, c := range got.Certs {
			certs = append(certs, c.Host+"|"+c.Issuer+"|"+c.NotAfter.Format(time.RFC3339))
		}
		if want := []string{"acme.example|Example CA R1|2031-03-04T05:06:07Z", "mail.acme.example|Self-signed|2031-03-04T05:06:07Z", "www.acme.example|Example CA R1|2031-03-04T05:06:07Z"}; !slices.Equal(certs, want) {
			t.Fatalf("certs %v, want %v", certs, want)
		}
		allLogged(t, n, log)
		if want := []string{
			"dns acme.example 5 names listed; DNS lookups via the box's resolver: A, AAAA, CNAME of 5 names from certificates; MX, NS; wildcard check; up to 147 common names true",
			"http acme.example GET http://acme.example/ true", "http mail.acme.example GET http://mail.acme.example/ false", "http www.acme.example GET http://www.acme.example/ true",
			"https acme.example GET https://acme.example/ true", "https mail.acme.example GET https://mail.acme.example/ true", "https www.acme.example GET https://www.acme.example/ true",
			"tcp 203.0.113.10 TCP connect to 99 ports; open: 22, 80, 443 true",
		}; !slices.Equal(log.requests(), want) {
			t.Fatalf("probe log %q", log.requests())
		}
	})
}

// The box's own IP: its pages are read with the IP as the host; an address that is not public is refused before any dial.
func TestIPScan(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		cert := selfSigned(t, "pfsense.localdomain", "")
		n := &fakeNet{open: map[string]handler{
			"203.0.113.7:8443": overTLS(cert, serve(htmlPage("pfSense - Login"))),
			"203.0.113.7:993":  overTLS(cert, silent),
		}}
		log := &probeLog{}
		s := newScanner(t, n, fakeResolver{}, nil, log)
		got, err := s.IP(t.Context(), netip.MustParseAddr("203.0.113.7"))
		if err != nil {
			t.Fatal(err)
		}
		if len(got.Hosts) != 0 || len(got.Ports) != 2 || got.Ports[1].Product != "pfSense" || got.Ports[1].Service != "https" {
			t.Fatalf("result %+v", got)
		}
		if len(got.Admin) != 1 || got.Admin[0].URL != "https://203.0.113.7:8443" || !got.Admin[0].Danger {
			t.Fatalf("admin %+v", got.Admin)
		}
		if len(got.Certs) != 2 || got.Certs[0].Host != "203.0.113.7:993" || got.Certs[1].Host != "203.0.113.7:8443" || got.Certs[1].Issuer != "Self-signed" {
			t.Fatalf("certs %+v", got.Certs)
		}
		allLogged(t, n, log)
		before := len(n.dialed)
		if _, err := s.IP(t.Context(), netip.MustParseAddr("192.168.1.1")); !errors.Is(err, ErrNotPublic) {
			t.Fatalf("private IP: %v", err)
		}
		if len(n.dialed) != before {
			t.Fatal("a private IP was dialed")
		}
	})
}

// The scan lists the pages it read with the address it asked them at; a web port that took the connection and never answered the page
// is not among them, so what it showed before is not taken as read again.
func TestIPScanListsThePagesItRead(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		cert := selfSigned(t, "pfsense.localdomain", "")
		n := &fakeNet{open: map[string]handler{
			"203.0.113.7:8443": overTLS(cert, serve(htmlPage("pfSense - Login"))),
			"203.0.113.7:8080": silent,
		}}
		s := newScanner(t, n, fakeResolver{}, nil, &probeLog{})
		got, err := s.IP(t.Context(), netip.MustParseAddr("203.0.113.7"))
		if err != nil {
			t.Fatal(err)
		}
		if want := []PageRead{{URL: "https://203.0.113.7:8443", IP: netip.MustParseAddr("203.0.113.7")}}; !slices.Equal(got.Read, want) {
			t.Fatalf("read %+v, want %+v", got.Read, want)
		}
	})
}

// Nothing is probed that is not logged: a probe log that cannot be written stops the scan before the first dial.
func TestNoProbeWithoutTheLog(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		n := &fakeNet{open: map[string]handler{"203.0.113.7:22": silent}}
		_, err := newScanner(t, n, fakeResolver{}, nil, &probeLog{fail: errors.New("disk full")}).IP(t.Context(), netip.MustParseAddr("203.0.113.7"))
		if err == nil || len(n.dialed) != 0 {
			t.Fatalf("err %v, %d dials", err, len(n.dialed))
		}
	})
}

// No answer from CT does not stop the scan (the search is often down): asked twice, then the names earlier scans listed stand in for
// its names and are looked up and checked like them, keeping where they were found; a name out of the scope or not under the domain is
// never probed; the result says the search was silent. A redirect from crt.sh is not followed. Too many names stop the scan, without a
// second request.
func TestCTFailuresKeepScanningTheKnownNames(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		known := []KnownName{{Name: "shop.acme.example", Source: SourceCT}, {Name: "mail.acme.example", Source: SourceMX},
			{Name: "child.acme.example", Source: SourceCT}, {Name: "evil.example", Source: SourceCT}, {Name: "gone.acme.example", Source: SourceWordlist}}
		names := Names{Find: true, Known: known, Scans: func(n string) bool { return n != "child.acme.example" }}
		dns := fakeResolver{"acme.example": addrs("203.0.113.10"), "shop.acme.example": addrs("203.0.113.11"), "mail.acme.example": addrs("203.0.113.12"),
			"child.acme.example": addrs("203.0.113.13"), "evil.example": addrs("203.0.113.14")}
		for _, c := range []struct {
			status int
			body   string
		}{{502, "Bad Gateway"}, {200, "<html>busy</html>"}, {302, ""}} {
			n := &fakeNet{open: map[string]handler{"203.0.113.11:443": overTLS(selfSigned(t, "shop.acme.example", ""), serve(htmlPage("Shop")))}}
			var asked []string
			log := &probeLog{}
			res, err := newScanner(t, n, dns, ctAnswer(c.status, c.body, &asked), log).
				Domain(t.Context(), "acme.example", names, func(context.Context, netip.Addr) bool { return false })
			if err != nil || len(asked) != 2 {
				t.Fatalf("%d: err %v, asked %d", c.status, err, len(asked))
			}
			if !res.CTDown || res.KnownNames != 3 {
				t.Fatalf("%d: CTDown %v, known %d", c.status, res.CTDown, res.KnownNames)
			}
			var got []string
			for _, h := range res.Hosts {
				got = append(got, h.Name+" "+h.Source+" "+h.IP.String())
			}
			if !slices.Equal(got, []string{"acme.example dns 203.0.113.10", "mail.acme.example mx 203.0.113.12", "shop.acme.example ct 203.0.113.11"}) {
				t.Fatalf("%d: hosts %q", c.status, got)
			}
			if len(res.Skipped) != 1 || res.Skipped[0].Name != "child.acme.example" {
				t.Fatalf("%d: skipped %+v", c.status, res.Skipped)
			}
			if n.dials("203.0.113.11:") == 0 || n.dials("203.0.113.13:") != 0 || n.dials("203.0.113.14:") != 0 {
				t.Fatalf("%d: dialed %q", c.status, n.dialed)
			}
			if !slices.ContainsFunc(log.requests(), func(r string) bool { return strings.Contains(r, "3 names from earlier scans (no answer from crt.sh)") }) {
				t.Fatalf("%d: probe log %q", c.status, log.requests())
			}
			allLogged(t, n, log)
		}
		var many strings.Builder
		many.WriteString("[")
		for i := range maxNames {
			fmt.Fprintf(&many, `{"name_value":"h%d.acme.example"},`, i)
		}
		many.WriteString(`{"name_value":"last.acme.example"}]`)
		n := &fakeNet{open: map[string]handler{}}
		var asked []string
		_, err := newScanner(t, n, dns, ctAnswer(200, many.String(), &asked), &probeLog{}).
			Domain(t.Context(), "acme.example", Every, func(context.Context, netip.Addr) bool { return true })
		if !errors.Is(err, ErrTooManyNames) || len(asked) != 1 || len(n.dialed) != 0 {
			t.Fatalf("too many: err %v, asked %d, dialed %d", err, len(asked), len(n.dialed))
		}
		s, err := New(Config{Public: testPublic, Probes: &probeLog{}, Log: slog.New(slog.DiscardHandler)})
		if err != nil || s.ct.CheckRedirect == nil || !errors.Is(s.ct.CheckRedirect(nil, nil), http.ErrUseLastResponse) {
			t.Fatal("the crt.sh client follows redirects")
		}
	})
}

// The names that stand in for a silent search are bounded like its answer: at most maxNames-1 that the scan probes, the newest.
func TestKnownNamesAreBounded(t *testing.T) {
	t.Parallel()
	var known []KnownName
	for i := range maxNames + 50 {
		known = append(known, KnownName{Name: fmt.Sprintf("h%03d.acme.example", i), Source: SourceCT})
	}
	names, skipped := knownNames("acme.example", known, nil)
	if len(names) != maxNames || names[0] != "acme.example" || len(skipped) != 0 || slices.Contains(names, fmt.Sprintf("h%03d.acme.example", maxNames-1)) {
		t.Fatalf("%d names, %d skipped, first %q", len(names), len(skipped), names[0])
	}
}

// A redirect is not followed as a browser would: its Location is matched as a hint, a redirect to a path of the same site is read
// once more (only to tell WordPress, TestWordPressBehindARedirect) and never further, a redirect elsewhere not at all, and nothing but
// the planned address is dialed.
func TestRedirectsAreNotFollowed(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var mu sync.Mutex
		var paths []string
		n := &fakeNet{open: map[string]handler{
			"203.0.113.7:80": serve(func(r *http.Request) string {
				mu.Lock()
				paths = append(paths, r.URL.Path)
				mu.Unlock()
				return "HTTP/1.1 302 Found\r\nLocation: /webfig/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
			}),
			"203.0.113.7:10443": overTLS(selfSigned(t, "vpn", ""), serve(func(*http.Request) string {
				return "HTTP/1.1 302 Found\r\nLocation: https://elsewhere.example/remote/login?lang=en\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
			})),
		}}
		got, err := newScanner(t, n, fakeResolver{}, nil, &probeLog{}).IP(t.Context(), netip.MustParseAddr("203.0.113.7"))
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(paths, []string{"/", "/webfig/"}) {
			t.Fatalf("paths asked %v", paths)
		}
		if len(got.Admin) != 1 || got.Admin[0].Product != "MikroTik RouterOS" || got.Admin[0].URL != "http://203.0.113.7" {
			t.Fatalf("admin %+v", got.Admin)
		}
		if len(got.Ports) != 2 || got.Ports[1].Product != "Fortinet SSL VPN" {
			t.Fatalf("ports %+v", got.Ports)
		}
		for _, d := range n.dialed {
			if !strings.HasPrefix(d, "203.0.113.7:") {
				t.Fatalf("dialed %s", d)
			}
		}
	})
}

func TestIdentify(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		p    page
		want string
	}{
		{page{title: "fortigate"}, "FortiGate"},
		{page{title: "synology diskstation - nas01"}, "Synology DSM"},
		{page{title: "dashboard [jenkins]"}, "Jenkins"},
		{page{header: map[string]bool{"x-jenkins": true}}, "Jenkins"},
		{page{title: "integrated lights-out 5"}, "HPE iLO"},
		{page{title: "ilo 5 login"}, "HPE iLO"},
		{page{title: "grafana"}, "Grafana"},
		{page{title: "asus router login"}, "ASUS router"},
		{page{title: "gpon home gateway"}, "GPON home gateway"},
		{page{body: `{"name":"x","tagline":"you know, for search"}`}, "Elasticsearch"},
		// the shared table (content/adminpages): a certificate, a redirect, titles the scan did not know before
		{page{certNames: []string{"FortiGate"}}, "FortiGate"},
		{page{certNames: []string{"FG100FTK20012345"}}, "FortiGate"},
		{page{server: "xxxxxxxx-xxxxx"}, "FortiGate"},
		{page{location: "https://203.0.113.10:11443/remote/login?lang=en"}, "Fortinet SSL VPN"},
		{page{title: "log in - juniper web device manager"}, "Juniper J-Web"},
		{page{title: "ivanti connect secure"}, "Ivanti Connect Secure"},
		{page{location: "/tmui/login.jsp"}, "F5 BIG-IP"},
		// ordinary sites are not admin pages
		{page{title: "fortigate 60f price | example shop"}, ""},
		{page{certNames: []string{"www.example.com", "fortigate.example.com"}}, ""},
		{page{title: "acme store - asus laptops"}, ""},
		{page{title: "grain silo supplies"}, ""},
		{page{title: "our partners: cisco, fortinet", body: "we resell fortinet and pfsense"}, ""},
		{page{title: "welcome"}, ""},
	} {
		got := ""
		if fp := identify(c.p); fp != nil {
			got = fp.Product
		}
		if got != c.want {
			t.Errorf("identify(%+v) = %q, want %q", c.p, got, c.want)
		}
	}
}

func TestParseCT(t *testing.T) {
	t.Parallel()
	for _, bad := range []string{`{"error":"busy"}`, `[{"name_value":"a.acme.example"}, {"name_value":`, `[{"name_value":"a.acme.example"}`, `[{"name_value":5}]`} {
		if _, err := ctOf([]byte(bad), maxCTBody); err == nil {
			t.Fatalf("%s was taken", bad)
		}
	}
	// the same names in another order give the same list: the domain first, then sorted, each once
	a, err := ctOf([]byte(`[{"name_value":"b.acme.example\na.acme.example"},{"common_name":"acme.example","name_value":"a.acme.example"}]`), maxCTBody)
	if err != nil || !slices.Equal(a, []string{"acme.example", "a.acme.example", "b.acme.example"}) {
		t.Fatalf("%v %v", a, err)
	}
	// nothing is cut: over the name cap, over the size limit, or one certificate over maxCTEntry, the answer is refused
	var b strings.Builder
	b.WriteString("[")
	for i := range maxNames - 2 { // with "last" and the domain: exactly maxNames
		fmt.Fprintf(&b, `{"name_value":"h%d.acme.example"},`, i)
	}
	b.WriteString(`{"name_value":"last.acme.example"}]`)
	if names, err := ctOf([]byte(b.String()), maxCTBody); err != nil || len(names) != maxNames {
		t.Fatalf("at the cap: %d names, %v", len(names), err)
	}
	over := strings.Replace(b.String(), `"last.acme.example"`, `"last.acme.example\none-more.acme.example"`, 1)
	if _, err := ctOf([]byte(over), maxCTBody); !errors.Is(err, ErrTooManyNames) {
		t.Fatalf("over the cap: %v", err)
	}
	if _, err := ctOf([]byte(`[{"name_value":"a.acme.example"}]`), 10); !errors.Is(err, ErrTooManyNames) {
		t.Fatalf("over the size limit: %v", err)
	}
	huge := `[{"name_value":"` + strings.Repeat("a", maxCTEntry) + `"}]`
	if _, err := ctOf([]byte(huge), maxCTBody); err == nil || errors.Is(err, ErrTooManyNames) {
		t.Fatalf("an entry over maxCTEntry: %v", err)
	}
}

// FuzzParseCT: whatever crt.sh sends, the parser does not panic and keeps only valid names under the domain, sorted.
func FuzzParseCT(f *testing.F) {
	f.Add(`[{"common_name":"a.acme.example","name_value":"b.acme.example\n*.acme.example"}]`)
	f.Add(`[{"name_value":"\u0000.acme.example"}]`)
	f.Add(`[`)
	f.Fuzz(func(t *testing.T, in string) {
		names, err := ctOf([]byte(in), maxCTBody)
		if err != nil {
			return
		}
		if len(names) == 0 || len(names) > maxNames || names[0] != "acme.example" || !slices.IsSorted(names[1:]) {
			t.Fatalf("names %v", names)
		}
		for _, n := range names[1:] {
			if !nameRE.MatchString(n) || !strings.HasSuffix(n, ".acme.example") {
				t.Fatalf("kept %q", n)
			}
		}
	})
}

// The port list is fixed and documented: no port twice, about a hundred.
func TestPortList(t *testing.T) {
	t.Parallel()
	if len(portByNumber) != len(commonPorts) || len(commonPorts) < 80 || len(commonPorts) > 110 {
		t.Fatalf("%d ports, %d distinct", len(commonPorts), len(portByNumber))
	}
}

// The kinds of this package are commonports.Use value for value: the list is shared with sensor-active's external nmap shape.
func TestPortKindsFollowTheList(t *testing.T) {
	t.Parallel()
	if plain != kind(commonports.Plain) || web != kind(commonports.Web) || webTLS != kind(commonports.WebTLS) || tlsOnly != kind(commonports.TLSOnly) {
		t.Fatal("the kinds of surface and the uses of commonports differ")
	}
	if len(commonPorts) != len(commonports.List) || commonPorts[16].port != 443 || commonPorts[16].kind != webTLS {
		t.Fatalf("commonPorts = %v", commonPorts[:17])
	}
	if p := portByNumber[11443]; p.kind != webTLS { // FortiGate's SSL-VPN and admin pages are often moved here
		t.Fatalf("11443 = %+v", p)
	}
}

// A name the scan is told not to probe (another target scans it, or the scope leaves it out) is listed in Skipped with its source and
// CNAME and gets nothing: no check by name, no port scan of an address only it points at. The domain itself is always probed.
func TestDomainSkipsTheNamesItIsToldNotToProbe(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		n := &fakeNet{open: map[string]handler{
			"203.0.113.10:80": serve(htmlPage("Welcome to Acme")),
			"203.0.113.11:80": serve(htmlPage("Git")),
		}}
		ct := `[{"common_name":"acme.example","name_value":"acme.example\ngit.acme.example\nwww.acme.example"}]`
		var asked []string
		res := fakeResolver{"acme.example": addrs("203.0.113.10"), "www.acme.example": addrs("203.0.113.10"), "git.acme.example": addrs("203.0.113.11")}
		var offered []string
		may := func(_ context.Context, a netip.Addr) bool { offered = append(offered, a.String()); return true }
		scans := func(name string) bool { return name != "git.acme.example" && name != "acme.example" } // the domain is probed whatever it says
		got, err := newScanner(t, n, res, ctAnswer(200, ct, &asked), &probeLog{}).Domain(t.Context(), "acme.example", Names{Scans: scans, Find: true}, may)
		if err != nil {
			t.Fatal(err)
		}
		var names, skipped []string
		for _, h := range got.Hosts {
			names = append(names, h.Name)
		}
		for _, h := range got.Skipped {
			skipped = append(skipped, h.Name+"/"+h.Source)
			if len(h.Addrs) != 0 || h.IP.IsValid() {
				t.Fatalf("a skipped name carries addresses: %+v", h)
			}
		}
		if !slices.Equal(names, []string{"acme.example", "www.acme.example"}) || !slices.Equal(skipped, []string{"git.acme.example/ct"}) {
			t.Fatalf("hosts %v, skipped %v", names, skipped)
		}
		if !slices.Equal(offered, []string{"203.0.113.10"}) {
			t.Fatalf("addresses offered for a port scan: %v (not the skipped name's)", offered)
		}
		if d := n.dials("203.0.113.11"); d != 0 {
			t.Fatalf("the skipped name's address was dialed %d times", d)
		}
	})
}

// ctOf reads a crt.sh answer for acme.example with every name reached.
func ctOf(body []byte, limit int) ([]string, error) {
	names, _, err := parseCTScope(body, "acme.example", limit, nil)
	return names, err
}

func TestRedirectTargetDropsUserInfoQueryAndFragment(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"https://user:tok@host.example/login?next=/a#x": "https://host.example/login",
		"/remote/login?lang=en":                         "/remote/login",
		"":                                              "",
		"http://[bad":                                   "",
	} {
		if got := redirectTarget(in); got != want {
			t.Errorf("redirectTarget(%q) = %q, want %q", in, got, want)
		}
	}
}

// An address where nothing is open but whose closed ports answer with a TCP reset is reachable: the result says so, so exposure can
// tell "nothing open" from "nothing answered". An address that drops every connection is not listed.
func TestIPScanSaysTheAddressAnsweredWithResets(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		n := &fakeNet{reset: map[string]bool{"203.0.113.7": true}}
		s := newScanner(t, n, fakeResolver{}, nil, &probeLog{})
		got, err := s.IP(t.Context(), netip.MustParseAddr("203.0.113.7"))
		if err != nil {
			t.Fatal(err)
		}
		if len(got.Ports) != 0 || !slices.Equal(got.Refused, []netip.Addr{netip.MustParseAddr("203.0.113.7")}) {
			t.Fatalf("ports %+v, refused %v", got.Ports, got.Refused)
		}
		got, err = s.IP(t.Context(), netip.MustParseAddr("203.0.113.8"))
		if err != nil {
			t.Fatal(err)
		}
		if len(got.Refused) != 0 {
			t.Fatalf("an address that dropped every connection is listed as answering: %v", got.Refused)
		}
	})
}
