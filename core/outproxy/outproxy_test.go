package outproxy

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/knt048/vedette/core/secrets"
)

// proxyServer is a CONNECT proxy on loopback: every tunnel leads to site. answer, when set, replaces its answer.
type proxyServer struct {
	ln     net.Listener
	site   string
	answer func(req *http.Request) string // "" opens the tunnel
	mitm   *tls.Certificate               // answers TLS itself with this certificate and speaks HTTP to the client

	mu   sync.Mutex
	asks []string
}

func newProxy(t *testing.T, site string, answer func(*http.Request) string) *proxyServer {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &proxyServer{ln: ln, site: site, answer: answer}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go p.serve(c)
		}
	}()
	return p
}

func (p *proxyServer) serve(c net.Conn) {
	defer func() { _ = c.Close() }()
	req, err := http.ReadRequest(bufio.NewReader(c))
	if err != nil {
		return
	}
	p.mu.Lock()
	p.asks = append(p.asks, req.Method+" "+req.Host)
	p.mu.Unlock()
	if p.answer != nil {
		if a := p.answer(req); a != "" {
			_, _ = io.WriteString(c, a)
			return
		}
	}
	if p.mitm != nil {
		_, _ = io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n")
		tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{*p.mitm}, MinVersion: tls.VersionTLS12})
		if _, err := http.ReadRequest(bufio.NewReader(tc)); err == nil {
			_, _ = io.WriteString(tc, "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nseen")
		}
		return
	}
	up, err := net.Dial("tcp", p.site) //nolint:noctx // a test proxy on loopback
	if err != nil {
		return
	}
	defer func() { _ = up.Close() }()
	_, _ = io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n")
	go func() { _, _ = io.Copy(up, c) }()
	_, _ = io.Copy(c, up)
}

func (p *proxyServer) asked() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.asks...)
}

func (p *proxyServer) config() Config {
	ap := netip.MustParseAddrPort(p.ln.Addr().String())
	return Config{Host: "proxy.test", Port: ap.Port()}
}

// router is a Router whose proxy name leads to the loopback test proxy, which the product refuses.
func router(t *testing.T, c Config, names map[string][]netip.Addr) *Router {
	t.Helper()
	r := New(nil)
	r.dialProxy = func(ctx context.Context, c Config) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", strings.TrimPrefix(c.Addr(), "proxy.test:")))
	}
	r.resolve = func(_ context.Context, host string) ([]netip.Addr, error) {
		if a, ok := names[host]; ok {
			return a, nil
		}
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	if err := r.Set(c); err != nil {
		t.Fatal(err)
	}
	return r
}

func site(t *testing.T) (addr, ca string) {
	t.Helper()
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "site "+r.Proto) })) //nolint:gosec // G705: a test server
	s.EnableHTTP2 = true
	s.StartTLS()
	t.Cleanup(s.Close)
	return s.Listener.Addr().String(), string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}))
}

func get(t *testing.T, tr *Transport, u string) (string, error) {
	t.Helper()
	t.Cleanup(tr.CloseIdleConnections)
	c := &http.Client{Transport: tr, Timeout: 10 * time.Second}
	resp, err := c.Get(u) //nolint:noctx // bounded by the client's timeout
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	return string(b), err
}

func TestTunnelReachesTheSiteEndToEnd(t *testing.T) {
	addr, ca := site(t)
	p := newProxy(t, addr, nil)
	c := p.config()
	c.CAPEM = ca // the test site's certificate is its own authority
	for _, h2 := range []bool{true, false} {
		r := router(t, c, nil)
		got, err := get(t, r.Wrap(&http.Transport{ForceAttemptHTTP2: h2}, Always(Written)), "https://example.com/")
		want := "site HTTP/1.1"
		if h2 {
			want = "site HTTP/2.0"
		}
		if err != nil || got != want {
			t.Fatalf("h2 %v: got %q, %v; want %q", h2, got, err, want)
		}
	}
	if a := p.asked(); len(a) != 2 || a[0] != "CONNECT example.com:443" {
		t.Fatalf("the proxy was asked %q", a)
	}
}

func TestTheProxySignIn(t *testing.T) {
	addr, ca := site(t)
	const user, pass = "svc:box", "p@ss w%rd\"é" //nolint:gosec // G101: test data; a colon in the name is the administrator's; the password is sent byte for byte
	p := newProxy(t, addr, func(r *http.Request) string {
		if r.Header.Get("Proxy-Authorization") != "Basic "+base64.StdEncoding.EncodeToString([]byte(user+":"+pass)) {
			return "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Negotiate\r\nProxy-Authenticate: Basic realm=\"x\"\r\nContent-Length: 0\r\n\r\n"
		}
		return ""
	})
	c := p.config()
	c.CAPEM = ca
	check := func(username, password, code string) {
		t.Helper()
		c := c
		c.Username, c.Password = username, secrets.NewValue(password)
		_, err := get(t, router(t, c, nil).Wrap(&http.Transport{}, Always(Written)), "https://example.com/")
		got := ""
		if e := Reason(err); e != nil {
			got = e.Code
			if password != "" && strings.Contains(err.Error(), password) {
				t.Errorf("the error holds the password: %v", err)
			}
		} else if err != nil {
			t.Errorf("untyped error: %v", err)
		}
		if got != code {
			t.Errorf("sign-in %q: code %q, want %q", username, got, code)
		}
	}
	check("", "", CodeAuthNeeded)
	check(user, "wrong-password", CodeAuthRefused)
	check(user, pass, "")
}

func TestTheProxysAnswersInWords(t *testing.T) {
	for _, tc := range []struct{ answer, code, words string }{
		{"HTTP/1.1 407 X\r\nProxy-Authenticate: NTLM\r\nProxy-Authenticate: Negotiate\r\n\r\n", CodeAuthKind, "NTLM or Negotiate"},
		{"HTTP/1.1 407 X\r\nProxy-Authenticate: <script>\r\n\r\n", CodeAuthNeeded, "user name"},
		{"HTTP/1.1 403 Forbidden\r\n\r\n", CodeBlocked, "example.com (HTTP 403)"},
		{"HTTP/1.1 302 Found\r\nLocation: http://login\r\n\r\n", CodeBlocked, "web page"},
		{"HTTP/1.1 503 X\r\n\r\n", CodeSite, "could not reach example.com"},
		{"HTTP/1.1 404 X\r\n\r\n", CodeSite, "could not reach example.com"},
		{"SSH-2.0-OpenSSH_9.6\r\n", CodeNotProxy, "not as an HTTP proxy"},
		{"HTTP/1.1 200 OK\r\n\r\nhello", CodeNotProxy, "not as an HTTP proxy"},
	} {
		p := newProxy(t, "", func(*http.Request) string { return tc.answer })
		_, err := get(t, router(t, p.config(), nil).Wrap(&http.Transport{}, Always(Written)), "https://example.com/")
		e := Reason(err)
		if e == nil || e.Code != tc.code || !strings.Contains(e.Msg, tc.words) {
			t.Errorf("answer %.40q: %v, want %s with %q", tc.answer, err, tc.code, tc.words)
		} else if OneSite(e.Msg) == e.Everywhere() { // a stored sentence tells the same
			t.Errorf("%q: one site %v, everywhere %v", e.Msg, OneSite(e.Msg), e.Everywhere())
		}
	}
}

func authority(t *testing.T, name, host string) (tls.Certificate, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: host}, DNSNames: []string{host}, NotBefore: ca.NotBefore, NotAfter: ca.NotAfter}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
}

// A proxy that opens encrypted connections shows its own certificates: refused, naming who issued them, until the company's authority
// is added; and that authority never counts on a connection that does not go through the proxy.
func TestTheCompanyCertificateCountsOnlyThroughTheProxy(t *testing.T) {
	cert, ca := authority(t, "Acme Web Gateway", "example.com")
	p := newProxy(t, "", nil)
	p.mitm = &cert
	c := p.config()
	_, err := get(t, router(t, c, nil).Wrap(&http.Transport{ForceAttemptHTTP2: true}, Always(Written)), "https://example.com/")
	if e := Reason(err); e == nil || e.Code != CodeCertificate || !strings.Contains(e.Msg, "Acme Web Gateway") {
		t.Fatalf("without the authority: %v", err)
	}
	c.CAPEM = ca
	if got, err := get(t, router(t, c, nil).Wrap(&http.Transport{ForceAttemptHTTP2: true}, Always(Written)), "https://example.com/"); err != nil || got != "seen" {
		t.Fatalf("with the authority: %q, %v", got, err)
	}
	// the same certificate on a direct connection
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(io.Discard, conn); _ = conn.Close() }()
		}
	}()
	c.Bypass = []string{"example.com"}
	tr := &http.Transport{DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, ln.Addr().String())
	}}
	_, err = get(t, router(t, c, nil).Wrap(tr, Always(Written)), "https://example.com/")
	if ve := new(tls.CertificateVerificationError); !errors.As(err, &ve) || Reason(err) != nil {
		t.Fatalf("a direct connection took the company's authority: %v", err)
	}
}

func TestRoutes(t *testing.T) {
	pub, priv := netip.MustParseAddr("93.184.216.34"), netip.MustParseAddr("10.1.2.3")
	c := Config{Host: "proxy.test", Port: 3128, Bypass: []string{"direct.example", "198.51.100.7", "9.9.9.0/24"}}
	r := router(t, c, map[string][]netip.Addr{
		"public.example.": {pub}, "inside.example.": {priv}, "mixed.example.": {pub, priv},
		"meta.example.": {netip.MustParseAddr("169.254.169.254")}, "nat64.example.": {netip.MustParseAddr("64:ff9b::a01:203")},
	})
	const d, p, n = routeDirect, routeProxy, routeNone
	for _, tc := range []struct {
		host                  string
		written, typed, found route
	}{
		{"www.cisa.gov", p, p, n}, // this box's DNS does not know it
		{"public.example", p, p, p},
		{"inside.example", p, d, d}, {"mixed.example", p, d, d}, {"meta.example", p, d, d}, {"nat64.example", p, d, d},
		{"direct.example", d, d, d}, {"a.direct.example", d, d, d}, {"notdirect.example", p, p, n},
		{"9.9.9.9", d, d, d}, {"8.8.8.8", p, p, p},
		{"10.0.0.1", d, d, d}, {"127.0.0.1", d, d, d}, {"169.254.169.254", d, d, d}, {"::1", d, d, d}, {"::ffff:10.0.0.1", d, d, d},
		{"2130706433", p, d, d}, {"0x7f.1", p, d, d}, {"nas", p, d, d}, {"nas.local", p, d, d}, {"feed.corp", p, d, d},
		{"metadata.google.internal", p, d, d}, {"localhost", p, d, d},
	} {
		for trust, want := range map[Trust]route{Written: tc.written, Typed: tc.typed, Found: tc.found} {
			if got := r.route(t.Context(), c, tc.host, trust); got != want {
				t.Errorf("%s, trust %d: route %d, want %d", tc.host, trust, got, want)
			}
			if got := r.route(t.Context(), Config{}, tc.host, trust); got != routeDirect {
				t.Errorf("%s, trust %d, no proxy set: route %d, want direct", tc.host, trust, got)
			}
		}
	}
	// a proxy that opens encrypted connections: the certificate no longer proves the name of a page found in data
	c.CAPEM = "set"
	for _, h := range []string{"public.example", "8.8.8.8"} {
		if got := r.route(t.Context(), c, h, Found); got != routeNone {
			t.Errorf("%s behind an inspecting proxy: route %d, want none", h, got)
		}
	}
}

// A slow DNS server is asked again soon; an answer is kept.
func TestLookupsAreKept(t *testing.T) {
	r := New(nil)
	now, asked := time.Unix(1000, 0), 0
	r.now = func() time.Time { return now }
	r.resolve = func(context.Context, string) ([]netip.Addr, error) {
		asked++
		if asked == 1 {
			return nil, &net.DNSError{Err: "timeout", IsTimeout: true}
		}
		return []netip.Addr{netip.MustParseAddr("10.0.0.1")}, nil
	}
	look := func(want answer, n int) {
		t.Helper()
		if got := r.look(t.Context(), "hooks.example"); got != want || asked != n {
			t.Fatalf("answer %d after %d lookups, want %d after %d", got, asked, want, n)
		}
	}
	look(answerNone, 1)
	look(answerNone, 1)
	now = now.Add(silentTTL)
	look(answerInside, 2)
	now = now.Add(lookupTTL - time.Second)
	look(answerInside, 2)
}

// A change of the proxy counts for the next request, and a derived transport keeps the route.
func TestAChangeOfTheProxyAppliesAtOnce(t *testing.T) {
	addr, ca := site(t)
	one, two := newProxy(t, addr, nil), newProxy(t, addr, nil)
	c := one.config()
	c.CAPEM = ca
	r := router(t, c, nil)
	tr := r.Wrap(&http.Transport{}, Always(Written)).With(func(h *http.Transport) { h.ResponseHeaderTimeout = time.Minute })
	for i, want := range [][2]int{{1, 0}, {1, 1}} {
		if _, err := get(t, tr, "https://example.com/"); err != nil {
			t.Fatal(err)
		}
		if got := [2]int{len(one.asked()), len(two.asked())}; got != want {
			t.Fatalf("round %d: tunnels %v, want %v", i, got, want)
		}
		c2 := two.config()
		c2.CAPEM = ca
		if err := r.Set(c2); err != nil {
			t.Fatal(err)
		}
	}
}

func TestPlainHTTPAndTheEnvironmentNeverUseAProxy(t *testing.T) {
	p := newProxy(t, "", nil)
	t.Setenv("HTTPS_PROXY", "http://"+p.ln.Addr().String())
	t.Setenv("HTTP_PROXY", "http://"+p.ln.Addr().String())
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "plain") }))
	defer s.Close()
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, s.Listener.Addr().String())
	}
	if got, err := get(t, router(t, p.config(), nil).Wrap(tr, Always(Typed)), "http://feed.example/"); err != nil || got != "plain" {
		t.Fatalf("got %q, %v", got, err)
	}
	if a := p.asked(); len(a) != 0 {
		t.Fatalf("the proxy was asked %q", a)
	}
	var none *Router
	if tr := none.Wrap(http.DefaultTransport.(*http.Transport).Clone(), Always(Written)); tr.Direct().Proxy != nil {
		t.Error("a transport without a router still reads the environment")
	}
}

// The proxy address itself is judged at connect time: the box, link-local and metadata addresses are never a proxy.
func TestTheProxyAddressIsGuarded(t *testing.T) {
	for host, guard := range map[string]Guard{
		"127.0.0.1": nil, "169.254.169.254": nil,
		"192.0.2.9": func(netip.AddrPort) string { return "It is Vedette itself." },
	} {
		r := New(guard)
		if err := r.Set(Config{Host: host, Port: 8443}); err != nil {
			t.Fatal(err)
		}
		_, err := get(t, r.Wrap(&http.Transport{}, Always(Written)), "https://example.com/")
		if e := Reason(err); e == nil || e.Code != CodeAddress {
			t.Errorf("%s: %v, want %s", host, err, CodeAddress)
		}
	}
}

// The connection test takes the way the site's client takes: a feed inside the network is asked directly, on its own port, never at the proxy.
func TestProbeTakesTheClientsWay(t *testing.T) {
	asked := make(chan string, 4)
	p := newProxy(t, "", func(r *http.Request) string { asked <- r.Host; return "HTTP/1.1 503 X\r\n\r\n" })
	r := router(t, p.config(), map[string][]netip.Addr{"mirror.test.": {netip.MustParseAddr("127.0.0.1")}})
	inside, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = inside.Close() }()
	_, port, _ := net.SplitHostPort(inside.Addr().String())
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if _, err := r.Probe(ctx, "mirror.test:"+port, Typed); err == nil || Reason(err) != nil || len(asked) != 0 {
		t.Errorf("a feed inside the network: %v, the proxy was asked %d times", err, len(asked))
	}
	if _, err := r.Probe(ctx, "example.com:8443", Written); Reason(err) == nil || <-asked != "example.com:8443" {
		t.Errorf("a public site on its port: %v", err)
	}
}
