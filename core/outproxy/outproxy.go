// Package outproxy sends the box's own Internet traffic through the proxy an administrator set (Settings > Internet access), for a
// network that has no other way out. It is the one place that decides, connection by connection, whether the proxy is used, and the one
// place that says in plain words why a connection through it failed.
//
// Only HTTPS goes through the proxy, inside a CONNECT tunnel: TLS runs end to end between the box and the site and is checked as
// without a proxy (the system's authorities, plus the company's own certificate where the proxy opens encrypted connections; that
// certificate counts on proxied connections only). Plain http, the customer's own devices, scans and the checks of the box's public
// address never use it. The environment's proxy variables are never read.
package outproxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/knt048/vedette/core/netguard"
	"github.com/knt048/vedette/core/secrets"
)

const (
	dialTimeout   = 10 * time.Second
	tunnelTimeout = 30 * time.Second // the proxy's answer to CONNECT: it looks the name up and connects first
	lookupTimeout = 2 * time.Second
	lookupTTL     = 5 * time.Minute
	silentTTL     = 30 * time.Second
	maxLookups    = 512
	maxAnswer     = 64 << 10 // the head of the proxy's answer
)

// Config is the proxy as an administrator set it. The zero value is no proxy.
type Config struct {
	Host     string // a name or an address
	Port     uint16
	Username string
	Password secrets.Value
	Bypass   []string // Hosts reached directly: a name (its sub-names too), an address or a CIDR
	CAPEM    string   // the company's certificate authorities, for a proxy that opens encrypted connections
}

// On reports whether a proxy is set.
func (c Config) On() bool { return c.Host != "" && c.Port != 0 }

// Addr is host:port of the proxy.
func (c Config) Addr() string { return net.JoinHostPort(c.Host, strconv.Itoa(int(c.Port))) }

// Guard says why the box must not connect to the proxy at a: "" when it may. The box itself is refused there.
type Guard func(a netip.AddrPort) string

// Router routes the connections of every client it wraps. A nil *Router routes everything directly.
type Router struct {
	cur   atomic.Pointer[state]
	guard Guard

	resolve   func(ctx context.Context, host string) ([]netip.Addr, error)
	now       func() time.Time
	roots     func() (*x509.CertPool, error)
	dialProxy func(ctx context.Context, c Config) (net.Conn, error) // connectProxy; tests replace it (their proxy is on loopback)

	mu    sync.Mutex
	local map[string]lookup
}

type lookup struct {
	answer answer
	until  time.Time
}

type state struct {
	cfg   Config
	roots *x509.CertPool // the system's authorities and the company's; nil: the system's
}

// New returns a Router without a proxy. guard may be nil.
func New(guard Guard) *Router {
	r := &Router{guard: guard, now: time.Now, roots: x509.SystemCertPool, local: map[string]lookup{},
		resolve: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}}
	r.dialProxy = r.connectProxy
	r.cur.Store(&state{})
	return r
}

// NewForTest is a Router whose proxy may be on loopback, where the tests of other packages start theirs. Tests only.
func NewForTest(c Config, resolve func(ctx context.Context, host string) ([]netip.Addr, error)) (*Router, error) {
	r := New(nil)
	r.dialProxy = func(ctx context.Context, c Config) (net.Conn, error) {
		return (&net.Dialer{Timeout: dialTimeout}).DialContext(ctx, "tcp", c.Addr())
	}
	r.resolve = resolve
	return r, r.Set(c)
}

// Set replaces the proxy for every connection made from now on.
func (r *Router) Set(c Config) error {
	st, err := r.build(c)
	if err != nil {
		return err
	}
	r.mu.Lock()
	r.local = map[string]lookup{}
	r.mu.Unlock()
	r.cur.Store(st)
	return nil
}

// Try is a Router with the same guard and another proxy, to test one that is not saved.
func (r *Router) Try(c Config) (*Router, error) {
	st, err := r.build(c)
	if err != nil {
		return nil, err
	}
	t := &Router{guard: r.guard, now: r.now, roots: r.roots, resolve: r.resolve, dialProxy: r.dialProxy, local: map[string]lookup{}}
	t.cur.Store(st)
	return t, nil
}

func (r *Router) build(c Config) (*state, error) {
	st := &state{cfg: c}
	if c.On() && c.CAPEM != "" {
		pool, err := r.roots()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		pool = pool.Clone()
		if !pool.AppendCertsFromPEM([]byte(c.CAPEM)) {
			return nil, errors.New("outproxy: no certificate in the company certificate text")
		}
		st.roots = pool
	}
	return st, nil
}

// Current is the proxy in use.
func (r *Router) Current() Config {
	if r == nil {
		return Config{}
	}
	return r.cur.Load().cfg
}

// Trust says how far the box trusts the name of a host it is about to connect to.
type Trust int

const (
	// Written is a public site whose name is in the product. It goes through the proxy, with no lookup of its own.
	Written Trust = iota
	// Typed is a name an administrator entered (a custom feed, a webhook, an identity provider). An address inside the customer's network is
	// reached directly, where the client's own rules judge it as without a proxy.
	Typed
	// Found is a name that came from data (a page a CVE record links). It goes through the proxy only while the box itself can tell that it is a
	// public site: its own DNS says so and TLS runs end to end. Behind a proxy that opens encrypted connections the certificate no longer
	// proves the name, so a name that leads somewhere else at the proxy could show an inside page as an outside one.
	Found
)

// Of returns the Trust of one host (lower case, no trailing dot).
type Of func(host string) Trust

// Always is the Of of a client whose hosts are all of one kind.
func Always(t Trust) Of { return func(string) Trust { return t } }

// Transport opens the connections of one client: through the proxy, or with the transport it was made from, which stays exactly as it
// was. While no proxy is set nothing else runs. It is an http.RoundTripper.
type Transport struct {
	r      *Router
	of     Of
	direct *http.Transport

	mu  sync.Mutex
	via *http.Transport // direct's clone with the tunnel as its dialer, for the proxy of st
	st  *state
}

// Wrap returns a Transport over t, which must not be changed afterwards. The environment's proxy variables are never used.
func (r *Router) Wrap(t *http.Transport, of Of) *Transport {
	t.Proxy = nil
	return &Transport{r: r, of: of, direct: t}
}

// With is a Transport whose connections are made with a copy of t's that change altered (authorities of its own, a longer wait).
func (t *Transport) With(change func(*http.Transport)) *Transport {
	d := t.direct.Clone()
	change(d)
	return &Transport{r: t.r, of: t.of, direct: d}
}

// Direct is the transport used without the proxy (its settings are read, never changed).
func (t *Transport) Direct() *http.Transport { return t.direct }

// CloseIdleConnections closes the connections nobody uses.
func (t *Transport) CloseIdleConnections() {
	t.direct.CloseIdleConnections()
	t.mu.Lock()
	via := t.via
	t.mu.Unlock()
	if via != nil {
		via.CloseIdleConnections()
	}
}

// RoundTrip implements http.RoundTripper. The route is decided for every request, so for every hop of a redirect too.
func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	if t.r == nil || req.URL.Scheme != "https" {
		return t.direct.RoundTrip(req)
	}
	st := t.r.cur.Load()
	host := strings.ToLower(strings.TrimSuffix(req.URL.Hostname(), "."))
	switch t.r.route(req.Context(), st.cfg, host, t.of(host)) {
	case routeDirect:
		return t.direct.RoundTrip(req)
	case routeNone:
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, &Error{Code: CodeUnproven, Msg: fmt.Sprintf("Vedette does not open %s through the proxy: it cannot tell from here that it is a public site.", printable(host, 120))}
	}
	resp, err := t.through(st).RoundTrip(req)
	if err != nil {
		return nil, tlsError(host, err)
	}
	return resp, nil
}

// through is the transport of the proxy in st; the one of an earlier proxy ends with its last request.
func (t *Transport) through(st *state) *http.Transport {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.via != nil && t.st == st {
		return t.via
	}
	if t.via != nil {
		t.via.CloseIdleConnections()
	}
	v := t.direct.Clone()
	v.DialContext = func(ctx context.Context, _, addr string) (net.Conn, error) { return t.r.tunnel(ctx, st.cfg, addr) }
	if c := v.TLSClientConfig; c != nil && !v.ForceAttemptHTTP2 { // a clone may offer HTTP/2 that a transport with a dialer of its own does not speak
		c.NextProtos = slices.DeleteFunc(slices.Clone(c.NextProtos), func(p string) bool { return p == "h2" })
	}
	if st.roots != nil {
		if v.TLSClientConfig == nil {
			v.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		}
		if own := v.TLSClientConfig.RootCAs; own != nil { // a client with authorities of its own: the company's count beside them
			own = own.Clone()
			own.AppendCertsFromPEM([]byte(st.cfg.CAPEM))
			v.TLSClientConfig.RootCAs = own
		} else {
			v.TLSClientConfig.RootCAs = st.roots
		}
	}
	t.via, t.st = v, st
	return v
}

type route int

const (
	routeDirect route = iota
	routeProxy
	routeNone // neither: a Found host the box cannot tell is public
)

// route decides how host is reached.
func (r *Router) route(ctx context.Context, c Config, host string, trust Trust) route {
	if !c.On() || bypassed(c.Bypass, host) {
		return routeDirect
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if !public(ip) {
			return routeDirect
		}
		if trust == Found && c.CAPEM != "" {
			return routeNone
		}
		return routeProxy
	}
	if trust == Written {
		return routeProxy
	}
	if localName(host) || netguard.MetadataName(host) || netguard.NumericHost(host) {
		return routeDirect
	}
	switch a := r.look(ctx, host); {
	case a == answerInside:
		return routeDirect
	case trust == Found && (a != answerPublic || c.CAPEM != ""):
		return routeNone
	}
	// A name the box's own DNS does not know: a network that reaches the Internet only through its proxy often has no outside DNS, and
	// the proxy resolves the name.
	return routeProxy
}

type answer int

const (
	answerNone   answer = iota // no such name here, or no DNS answered
	answerPublic               // public addresses only
	answerInside               // at least one address that is not public
)

// look asks the box's own DNS where host leads; the answer is kept a few minutes.
func (r *Router) look(ctx context.Context, host string) answer {
	now := r.now()
	r.mu.Lock()
	l, ok := r.local[host]
	r.mu.Unlock()
	if ok && now.Before(l.until) {
		return l.answer
	}
	lctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	ips, err := r.resolve(lctx, host+".") // rooted: a search domain with a wildcard record answers for every name
	a, keep := answerNone, lookupTTL
	switch {
	case slices.ContainsFunc(ips, func(ip netip.Addr) bool { return !public(ip) }):
		a = answerInside
	case len(ips) > 0:
		a = answerPublic
	case lctx.Err() != nil || !notFound(err):
		keep = silentTTL // a DNS server that was slow once is asked again soon
	}
	if ctx.Err() != nil {
		return a
	}
	r.mu.Lock()
	if len(r.local) >= maxLookups {
		clear(r.local)
	}
	r.local[host] = lookup{answer: a, until: now.Add(keep)}
	r.mu.Unlock()
	return a
}

func notFound(err error) bool {
	var dns *net.DNSError
	return errors.As(err, &dns) && dns.IsNotFound
}

// localSuffixes are names that never exist on the public Internet.
var localSuffixes = []string{".local", ".lan", ".internal", ".intranet", ".home", ".corp", ".localdomain", ".localhost", ".home.arpa", ".private"}

func localName(host string) bool {
	return !strings.Contains(host, ".") || slices.ContainsFunc(localSuffixes, func(s string) bool { return strings.HasSuffix(host, s) })
}

// special are ranges that are not public addresses and that netip has no word for.
var special = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b:1::/48"), netip.MustParsePrefix("100::/64"), netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("fec0::/10"),
}

// public reports a global unicast address, in every form it carries (netguard.Forms).
func public(ip netip.Addr) bool {
	for _, f := range netguard.Forms(ip) {
		if !f.IsValid() || !f.IsGlobalUnicast() || f.IsPrivate() || netguard.Always(f) ||
			slices.ContainsFunc(special, func(p netip.Prefix) bool { return p.Contains(f) }) {
			return false
		}
	}
	return true
}

func bypassed(list []string, host string) bool {
	ip, ipErr := netip.ParseAddr(host)
	for _, b := range list {
		if p, err := netip.ParsePrefix(b); err == nil {
			if ipErr == nil && p.Contains(ip.Unmap()) {
				return true
			}
			continue
		}
		if a, err := netip.ParseAddr(b); err == nil {
			if ipErr == nil && a.Unmap() == ip.Unmap() {
				return true
			}
			continue
		}
		if b = strings.TrimPrefix(strings.ToLower(b), "."); host == b || strings.HasSuffix(host, "."+b) {
			return true
		}
	}
	return false
}

// connectProxy connects to the proxy itself, judging the address its name resolved to at the moment of connecting.
func (r *Router) connectProxy(ctx context.Context, c Config) (net.Conn, error) {
	var refused atomic.Pointer[string] // the dialer may try several addresses at once
	no := func(why string) error { refused.Store(&why); return errGuard }
	d := net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second, Control: func(_, address string, _ syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(address)
		if err != nil {
			return errGuard
		}
		if slices.ContainsFunc(netguard.Forms(ap.Addr()), netguard.Always) {
			return no("The proxy address is not one Vedette may use: it is this box itself, a link-local or a cloud metadata address.")
		}
		if r.guard != nil {
			if why := r.guard(netip.AddrPortFrom(ap.Addr().Unmap().WithZone(""), ap.Port())); why != "" {
				return no(why)
			}
		}
		return nil
	}}
	raw, err := d.DialContext(ctx, "tcp", c.Addr())
	if err == nil {
		return raw, nil
	}
	if errors.Is(ctx.Err(), context.Canceled) {
		return nil, ctx.Err()
	}
	if why := refused.Load(); why != nil && errors.Is(err, errGuard) {
		return nil, &Error{Code: CodeAddress, Msg: *why}
	}
	return nil, dialError(c, err)
}

// tunnel connects to the proxy and asks it for addr (CONNECT, RFC 9110 9.3.6). The connection it returns ends at the site.
func (r *Router) tunnel(ctx context.Context, c Config, addr string) (net.Conn, error) {
	host, _, _ := net.SplitHostPort(addr)
	raw, err := r.dialProxy(ctx, c)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			_ = raw.Close()
		}
	}()
	limit := time.Now().Add(tunnelTimeout)
	if t, has := ctx.Deadline(); has && t.Before(limit) {
		limit = t
	}
	_ = raw.SetDeadline(limit)
	stop := context.AfterFunc(ctx, func() { _ = raw.SetDeadline(time.Unix(1, 0)) })
	defer stop()

	req := "CONNECT " + addr + " HTTP/1.1\r\nHost: " + addr + "\r\nUser-Agent: Vedette\r\n"
	if c.Username != "" {
		req += "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(c.Username+":"+c.Password.Reveal())) + "\r\n"
	}
	if _, err := io.WriteString(raw, req+"\r\n"); err != nil {
		return nil, brokenError(ctx, c, err)
	}
	br := bufio.NewReader(io.LimitReader(raw, maxAnswer))
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return nil, brokenError(ctx, c, err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return nil, answerError(c, host, resp)
	}
	if br.Buffered() > 0 { // TLS starts with the client: a proxy that already sent something is not a tunnel
		return nil, &Error{Code: CodeNotProxy, Msg: notProxy(c)}
	}
	if !stop() {
		return nil, ctx.Err()
	}
	_ = raw.SetDeadline(time.Time{})
	ok = true
	return raw, nil
}

var errGuard = errors.New("outproxy: address refused")

// The causes of a failed connection through the proxy.
const (
	CodeResolve     = "proxy_not_found"    // the proxy's name does not resolve
	CodeUnreachable = "proxy_unreachable"  // nothing answers at the proxy's address
	CodeAddress     = "proxy_address"      // an address the box does not use as a proxy
	CodeNotProxy    = "not_a_proxy"        // something answers, but not as a proxy
	CodeAuthNeeded  = "proxy_auth_needed"  // the proxy wants a user name and password
	CodeAuthRefused = "proxy_auth_refused" // the proxy refused them
	CodeAuthKind    = "proxy_auth_kind"    // the proxy takes only a sign-in Vedette does not have (NTLM, Kerberos, Digest)
	CodeBlocked     = "site_blocked"       // the proxy does not let the box reach this site
	CodeSite        = "site_unreachable"   // the proxy could not reach the site
	CodeUnproven    = "site_unproven"      // a Found host the box cannot tell is a public site
	CodeCertificate = "certificate"        // the certificate shown is signed by an authority the box does not know
)

// Error is a connection the proxy, or the way to it, stopped. Msg is one sentence or two for the administrator; it holds no secret.
type Error struct {
	Code string
	Msg  string
	Err  error
}

func (e *Error) Error() string { return "outbound proxy: " + e.Msg }
func (e *Error) Unwrap() error { return e.Err }

// Everywhere reports a cause that stops every site alike, not one of them.
func (e *Error) Everywhere() bool {
	return e.Code != CodeBlocked && e.Code != CodeSite && e.Code != CodeUnproven
}

// The sentences about one site begin with one of these, those that stop every site never do (OneSite).
const (
	msgBlocked = "The proxy does not let this box reach "
	msgFailed  = "The proxy could not reach "
	msgSignIn  = "The proxy sent this box to a web page instead of "
	msgRefused = "The proxy refused the connection to "
)

// OneSite tells, from a stored Msg, a cause that is about one site from one that stops them all (Everywhere).
func OneSite(msg string) bool {
	return slices.ContainsFunc([]string{msgBlocked, msgFailed, msgSignIn, msgRefused}, func(p string) bool { return strings.HasPrefix(msg, p) })
}

// Reason is the *Error in err, nil when the proxy is not why it failed.
func Reason(err error) *Error {
	var e *Error
	if errors.As(err, &e) {
		return e
	}
	return nil
}

func dialError(c Config, err error) *Error {
	var dns *net.DNSError
	if errors.As(err, &dns) {
		return &Error{Code: CodeResolve, Err: err, Msg: fmt.Sprintf("The proxy's name %s could not be resolved. Check the name, or enter the proxy's IP address.", c.Host)}
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return &Error{Code: CodeUnreachable, Err: err, Msg: fmt.Sprintf("The proxy %s refused the connection. Check its port.", c.Addr())}
	}
	return &Error{Code: CodeUnreachable, Err: err, Msg: fmt.Sprintf("The proxy %s does not answer. Check its address, and that this box may connect to it.", c.Addr())}
}

func notProxy(c Config) string {
	return fmt.Sprintf("The proxy address %s answers, but not as an HTTP proxy. Check the address and the port.", c.Addr())
}

func brokenError(ctx context.Context, c Config, err error) error {
	if errors.Is(ctx.Err(), context.Canceled) {
		return ctx.Err()
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return &Error{Code: CodeUnreachable, Err: err, Msg: fmt.Sprintf("The proxy %s took the connection but did not answer in time.", c.Addr())}
	}
	return &Error{Code: CodeNotProxy, Err: err, Msg: notProxy(c)}
}

func answerError(c Config, host string, resp *http.Response) *Error {
	switch code := resp.StatusCode; {
	case code == http.StatusProxyAuthRequired:
		schemes := authSchemes(resp.Header.Values("Proxy-Authenticate"))
		if len(schemes) > 0 && !slices.ContainsFunc(schemes, func(s string) bool { return strings.EqualFold(s, "Basic") }) {
			return &Error{Code: CodeAuthKind, Msg: fmt.Sprintf("The proxy accepts only %s sign-in, and Vedette signs in with a user name and password (Basic). Ask the proxy's administrator to let this box through without signing in, or to allow Basic for it.", strings.Join(schemes, " or "))}
		}
		if c.Username == "" {
			return &Error{Code: CodeAuthNeeded, Msg: "The proxy asks for a user name and password."}
		}
		return &Error{Code: CodeAuthRefused, Msg: "The proxy did not accept the user name and password."}
	case code == http.StatusUnauthorized, code == http.StatusForbidden, code == http.StatusMethodNotAllowed, code == http.StatusProxyAuthRequired, code == 451:
		return &Error{Code: CodeBlocked, Msg: fmt.Sprintf(msgBlocked+"%s (HTTP %d). Ask the proxy's administrator to allow it.", host, code)}
	case code == http.StatusNotFound, code >= 500:
		return &Error{Code: CodeSite, Msg: fmt.Sprintf(msgFailed+"%s (HTTP %d).", host, code)}
	case code >= 300 && code < 400: // a sign-in page of the proxy
		return &Error{Code: CodeBlocked, Msg: fmt.Sprintf(msgSignIn+"%s (HTTP %d), as one that signs people in through a browser does. Ask the proxy's administrator to let this box through.", host, code)}
	default:
		return &Error{Code: CodeBlocked, Msg: fmt.Sprintf(msgRefused+"%s (HTTP %d).", host, code)}
	}
}

// knownSchemes keeps text of the proxy out of a sentence people read: only these names are repeated.
var knownSchemes = []string{"Basic", "Digest", "NTLM", "Negotiate", "Kerberos", "Bearer"}

func authSchemes(headers []string) []string {
	var out []string
	for _, h := range headers {
		name, _, _ := strings.Cut(strings.TrimSpace(h), " ")
		i := slices.IndexFunc(knownSchemes, func(k string) bool { return strings.EqualFold(k, name) })
		if i >= 0 && !slices.Contains(out, knownSchemes[i]) {
			out = append(out, knownSchemes[i])
		}
	}
	return out
}

// tlsError names an authority the box does not trust; any other failure of the handshake (a wrong name, an expired certificate) is the
// site's and stays as it is.
func tlsError(host string, err error) error {
	var ve *tls.CertificateVerificationError
	if !errors.As(err, &ve) || errors.As(err, new(x509.HostnameError)) || errors.As(err, new(x509.CertificateInvalidError)) {
		return err
	}
	by := ""
	if len(ve.UnverifiedCertificates) > 0 {
		if n := printable(ve.UnverifiedCertificates[0].Issuer.CommonName, 80); n != "" {
			by = fmt.Sprintf(" (issued by %q)", n)
		}
	}
	return &Error{Code: CodeCertificate, Err: err, Msg: fmt.Sprintf("The proxy opens encrypted connections: it showed its own certificate for %s%s, which the box does not trust yet. Add the company's certificate authority in Settings, Internet access.", host, by)}
}

func printable(s string, limit int) string {
	out := strings.Map(func(r rune) rune {
		if r < ' ' || r > '~' || r == '"' || r == '\\' {
			return -1
		}
		return r
	}, s)
	return out[:min(len(out), limit)]
}

// Probe opens one encrypted connection to host (443 unless it names a port) by the way a client that trusts it so takes, and closes it. openedBy is who issued the
// certificate when the proxy opens encrypted connections (the box trusts it through the company's authority alone), "" when TLS runs end
// to end. Nothing is sent to the site.
func (r *Router) Probe(ctx context.Context, host string, trust Trust) (openedBy string, err error) {
	st := r.cur.Load()
	port := "443"
	if h, p, err := net.SplitHostPort(host); err == nil {
		host, port = h, p
	}
	addr := net.JoinHostPort(host, port)
	cfg := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
	var raw net.Conn
	proxied := r.route(ctx, st.cfg, strings.ToLower(host), trust) == routeProxy
	if proxied {
		raw, err = r.tunnel(ctx, st.cfg, addr)
		cfg.RootCAs = st.roots
	} else {
		raw, err = (&net.Dialer{Timeout: dialTimeout}).DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return "", err
	}
	defer func() { _ = raw.Close() }()
	c := tls.Client(raw, cfg)
	if err := c.HandshakeContext(ctx); err != nil {
		if proxied {
			err = tlsError(host, err)
		}
		return "", err
	}
	if !proxied || st.roots == nil {
		return "", nil
	}
	chain := c.ConnectionState().PeerCertificates
	between := x509.NewCertPool()
	for _, x := range chain[1:] {
		between.AddCert(x)
	}
	if _, err := chain[0].Verify(x509.VerifyOptions{DNSName: host, Intermediates: between}); err == nil {
		return "", nil // a public authority vouches for it
	}
	if n := printable(chain[0].Issuer.CommonName, 80); n != "" {
		return n, nil
	}
	return "the proxy", nil
}
