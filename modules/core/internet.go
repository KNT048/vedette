package core

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/knt048/vedette/core/api/apijson"
	"github.com/knt048/vedette/core/api/oas"
	"github.com/knt048/vedette/core/apierr"
	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/outproxy"
	"github.com/knt048/vedette/core/secrets"
	"github.com/knt048/vedette/core/server"
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/host/api"
	"github.com/knt048/vedette/host/client"
)

// Settings > Internet access: the proxy of a network that has no other way out (INV-65). vedette-host keeps it (host-api 6.20), core reads
// it from there at start and keeps the router of its own connections (core/outproxy) in step. Nothing of it is in core's database, so a
// restored backup, a factory reset or an export never carries it.

const (
	internetReadEvery = 5 * time.Minute // install.sh may have changed it while core runs
	internetRetry     = 5 * time.Second
	internetRunLimit  = 90 * time.Second
	internetTestLimit = 40 * time.Second
	internetTestSite  = 25 * time.Second
	internetTestLanes = 6

	// CodePasswordRequired is the 400 of a changed proxy whose saved password was not entered again: it is never sent to another host.
	CodePasswordRequired = "password_required"
	// CodeInternetInvalid is the 400 of a field that cannot be used (field names it).
	CodeInternetInvalid = "invalid_proxy"
)

// InternetSite is a site the box needs (host, or host:port when that is not 443), what for, and how its client trusts the name.
type InternetSite struct {
	Host, Use string
	Trust     outproxy.Trust
}

// InternetConfig builds the InternetHandlers.
type InternetConfig struct {
	DB     *store.DB
	Audit  *audit.Log
	Log    *slog.Logger
	Router *outproxy.Router
	Host   InternetHost // nil: this install has no system helper
	Sites  func(ctx context.Context) ([]InternetSite, error)
	// Changed runs after the way out changed: what could not connect is tried again now.
	Changed func(ctx context.Context)
}

// InternetHost is what InternetHandlers calls of vedette-host (*client.Client).
type InternetHost interface {
	runWaiter
	StateProxy(ctx context.Context) (api.ProxySettings, error)
	ProxySet(ctx context.Context, args api.ProxySetArgs, requestID, actor string) (api.Run, error)
}

// InternetHandlers implement /core/internet.
type InternetHandlers struct {
	c InternetConfig

	testing chan struct{} // one test at a time: each signs in to the proxy, which may lock an account after a few wrong passwords
	mu      sync.Mutex    // one read or change of the host's proxy at a time
	cur     api.ProxySettings
	known   bool // the host has answered since the start
	absent  bool // it has no such command (an older helper), or there is no helper
}

// NewInternetHandlers checks the config.
func NewInternetHandlers(c InternetConfig) (*InternetHandlers, error) {
	if c.DB == nil || c.Audit == nil || c.Log == nil || c.Router == nil {
		return nil, errors.New("core: InternetConfig needs DB, Audit, Log and Router")
	}
	return &InternetHandlers{c: c, absent: c.Host == nil, testing: make(chan struct{}, 1)}, nil
}

// Load reads the proxy from the host and gives it to the router; changed says whether it differs from the one in use.
func (h *InternetHandlers) Load(ctx context.Context) (changed bool, err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.c.Host == nil {
		return false, nil
	}
	p, err := h.c.Host.StateProxy(ctx)
	if err != nil {
		var he *client.Error
		if errors.As(err, &he) && he.Code == api.CodeUnknownCommand || errors.Is(err, client.ErrUnreachable) && errors.Is(err, fs.ErrNotExist) {
			h.absent = true
			return false, nil
		}
		return false, err
	}
	h.absent = false
	return h.use(p)
}

// use gives p to the router; mu is held.
func (h *InternetHandlers) use(p api.ProxySettings) (changed bool, err error) {
	changed = !sameProxy(h.cur, p)
	if changed || !h.known {
		if err := h.c.Router.Set(routerConfig(p)); err != nil {
			return false, err
		}
	}
	h.cur, h.known = p, true
	return changed, nil
}

func sameProxy(a, b api.ProxySettings) bool {
	return a.Host == b.Host && a.Port == b.Port && a.Username == b.Username && a.Password == b.Password && a.CAPEM == b.CAPEM && slices.Equal(a.Bypass, b.Bypass)
}

func routerConfig(p api.ProxySettings) outproxy.Config {
	return outproxy.Config{Host: p.Host, Port: uint16(p.Port), Username: p.Username, Password: secrets.NewValue(p.Password), Bypass: p.Bypass, CAPEM: p.CAPEM} //nolint:gosec // Check bounds the port
}

// Follow keeps the router in step with the host until ctx ends: every few seconds until the host has answered, then every few minutes.
func (h *InternetHandlers) Follow(ctx context.Context) {
	logged := false
	for {
		h.mu.Lock()
		wait := internetReadEvery
		if !h.known && !h.absent {
			wait = internetRetry
		}
		h.mu.Unlock()
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		changed, err := h.Load(rctx)
		cancel()
		switch {
		case err != nil && ctx.Err() == nil && !logged:
			logged = true
			h.c.Log.WarnContext(ctx, "core: the box's proxy settings could not be read from the system helper; tried again", "error", err)
		case err == nil:
			logged = false
		}
		if changed {
			h.c.Log.InfoContext(ctx, "core: the way to the Internet changed", "proxy", h.c.Router.Current().On())
			if h.c.Changed != nil {
				h.c.Changed(ctx)
			}
		}
	}
}

// CoreGetCoreInternet implements GET /core/internet (admin).
func (h *InternetHandlers) CoreGetCoreInternet(ctx context.Context) (*oas.CoreGetCoreInternetOK, error) {
	if h == nil {
		return nil, apierr.NotImplemented()
	}
	if _, err := h.Load(ctx); err != nil {
		return nil, internetHostError(err)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.view(), nil
}

// view is the answer of GET and PUT; mu is held. The password never leaves the box: only whether one is saved.
func (h *InternetHandlers) view() *oas.CoreGetCoreInternetOK {
	p := h.cur
	out := &oas.CoreGetCoreInternetOK{Available: !h.absent, On: p.On(), Host: p.Host, Port: p.Port, Username: p.Username, PasswordSaved: p.Password != "",
		Bypass: append([]string{}, p.Bypass...), CaPem: p.CAPEM, CaCerts: []oas.CoreGetCoreInternetOKCaCertsItem{},
		ChangedAt: oas.NilDateTime{Null: true}, ChangedBy: oas.NilString{Null: true}}
	for rest := []byte(p.CAPEM); ; {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			break
		}
		if c, err := x509.ParseCertificate(b.Bytes); err == nil {
			name := c.Subject.CommonName
			if name == "" {
				name = c.Subject.String()
			}
			out.CaCerts = append(out.CaCerts, oas.CoreGetCoreInternetOKCaCertsItem{Subject: name, ExpiresAt: c.NotAfter.UTC()})
		}
	}
	if !p.ChangedAt.IsZero() {
		out.ChangedAt = oas.NewNilDateTime(p.ChangedAt)
	}
	if p.ChangedBy != "" {
		out.ChangedBy = oas.NewNilString(p.ChangedBy)
	}
	return out
}

type internetInput struct {
	on                 bool
	host, username, ca string
	port               int
	bypass             []string
	password           string
	passwordSet        bool
}

// settings are the settings of in, with the saved password when none was sent and the proxy is the same one; mu is held.
func (h *InternetHandlers) settings(in internetInput) (api.ProxySettings, error) {
	if !in.on {
		return api.ProxySettings{}, nil
	}
	p := api.ProxySettings{Host: strings.TrimSpace(in.host), Port: in.port, Username: strings.TrimSpace(in.username), Password: in.password}
	for _, b := range in.bypass {
		if b = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(b), "*.")); b != "" && !slices.Contains(p.Bypass, b) {
			p.Bypass = append(p.Bypass, b)
		}
	}
	if ca := strings.TrimSpace(in.ca); ca != "" {
		p.CAPEM = ca + "\n"
	}
	if !in.passwordSet && h.cur.Password != "" && p.Username != "" {
		if h.cur.Host != p.Host || h.cur.Port != p.Port || h.cur.Username != p.Username {
			return p, apierr.New(http.StatusBadRequest, CodePasswordRequired, "Enter the proxy password again: the saved one belongs to another proxy or user name.").With("field", "password")
		}
		p.Password = h.cur.Password
	}
	if p.Host == "" {
		return p, apierr.New(http.StatusBadRequest, CodeInternetInvalid, "Enter the proxy's name or IP address.").With("field", "host")
	}
	if field, why := p.Check(); field != "" {
		return p, apierr.New(http.StatusBadRequest, CodeInternetInvalid, why).With("field", field)
	}
	return p, nil
}

// CorePutCoreInternet implements PUT /core/internet (admin): the host stores the proxy and answers, then core's own connections follow.
func (h *InternetHandlers) CorePutCoreInternet(ctx context.Context, req *oas.CorePutCoreInternetReq) (*oas.CorePutCoreInternetOK, error) {
	if h == nil {
		return nil, apierr.NotImplemented()
	}
	who, ok := server.PrincipalFrom(ctx)
	if !ok {
		return nil, apierr.Unauthenticated()
	}
	if _, err := h.Load(ctx); err != nil {
		return nil, internetHostError(err)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.absent {
		return nil, apierr.New(http.StatusConflict, CodeNotAppliance, "This install has no system helper that can keep a proxy.")
	}
	p, err := h.settings(internetInput{on: req.On, host: req.Host, port: req.Port, username: req.Username, bypass: req.Bypass, ca: req.CaPem, password: req.Password.Or(""), passwordSet: req.Password.Set})
	if err != nil {
		return nil, err
	}
	p.ChangedBy = who.Email
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("core: random salt: %w", err)
	}
	rid, err := newRequestID()
	if err != nil {
		return nil, err
	}
	wctx, cancel := context.WithTimeout(store.Detach(ctx), internetRunLimit) // a browser that leaves does not cut the change in half
	defer cancel()
	run, err := h.c.Host.ProxySet(wctx, api.ProxySetArgs{ProxySettings: p, PasswordSalt: hex.EncodeToString(salt)}, rid, actorLabel(who.Email, who.ID))
	if err != nil {
		return nil, internetHostError(err)
	}
	if _, err := waitRun(wctx, h.c.Log, h.c.Host, run, internetRunLimit); err != nil {
		h.c.Log.ErrorContext(ctx, "core: the system helper did not save the proxy", "error", err)
		return nil, apierr.New(http.StatusBadGateway, "proxy_not_saved", "The box could not save the proxy. Try again; the system log has the details.")
	}
	before := h.cur
	if stored, err := h.c.Host.StateProxy(wctx); err == nil {
		p = stored // with the time the host gave it
	}
	changed, err := h.use(p)
	if err != nil {
		return nil, err
	}
	if changed {
		action, target, detail := "core.proxy_set", fmt.Sprintf("%s:%d", p.Host, p.Port), proxyDetail(p)
		if !p.On() {
			action, target, detail = "core.proxy_removed", fmt.Sprintf("%s:%d", before.Host, before.Port), ""
		}
		if err := h.c.DB.Write(wctx, func(tx *sql.Tx) error {
			return h.c.Audit.Append(wctx, tx, audit.Entry{User: who.Email, Action: action, Target: target, Detail: detail})
		}); err != nil {
			h.c.Log.ErrorContext(ctx, "core: auditing the change of the proxy failed", "error", err)
		}
		if h.c.Changed != nil {
			h.c.Changed(wctx)
		}
	}
	return apijson.Into[oas.CorePutCoreInternetOK](h.view())
}

func proxyDetail(p api.ProxySettings) string {
	parts := []string{map[bool]string{true: "with sign-in", false: "without sign-in"}[p.Username != ""]}
	if len(p.Bypass) > 0 {
		parts = append(parts, fmt.Sprintf("%d reached directly", len(p.Bypass)))
	}
	if p.CAPEM != "" {
		parts = append(parts, "with a company certificate")
	}
	return strings.Join(parts, ", ")
}

// internetHostError turns a failure to talk to the host into the API's error.
func internetHostError(err error) error {
	if errors.Is(err, context.Canceled) {
		return err
	}
	return apierr.New(http.StatusServiceUnavailable, CodeHostUnreachable, "The system helper of the box does not answer. Try again in a moment.")
}

// The causes of a direct connection that failed (outproxy names the proxy's).
const (
	causeNoName   = "no_name"
	causeNoAnswer = "no_answer"
)

type internetCause struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type internetSiteResult struct {
	Host  string         `json:"host"`
	Use   string         `json:"use"`
	OK    bool           `json:"ok"`
	Error *internetCause `json:"error"`
	by    string
	all   bool // the cause stops every site alike
}

type internetTest struct {
	OK             bool                 `json:"ok"`
	Cause          *internetCause       `json:"cause"`
	OpensEncrypted *string              `json:"opens_encrypted"`
	Sites          []internetSiteResult `json:"sites"`
}

// CorePostCoreInternetTest implements POST /core/internet/test (admin): one connection to every site the box needs, with the settings sent.
func (h *InternetHandlers) CorePostCoreInternetTest(ctx context.Context, req *oas.CorePostCoreInternetTestReq) (*oas.CorePostCoreInternetTestOK, error) {
	if h == nil {
		return nil, apierr.NotImplemented()
	}
	h.mu.Lock()
	p, err := h.settings(internetInput{on: req.On, host: req.Host, port: req.Port, username: req.Username, bypass: req.Bypass, ca: req.CaPem, password: req.Password.Or(""), passwordSet: req.Password.Set})
	h.mu.Unlock()
	if err != nil {
		return nil, err
	}
	try, err := h.c.Router.Try(routerConfig(p))
	if err != nil {
		return nil, apierr.New(http.StatusBadRequest, CodeInternetInvalid, "The certificate text cannot be read.").With("field", "ca_pem")
	}
	sites, err := h.c.Sites(ctx)
	if err != nil {
		return nil, err
	}
	select {
	case h.testing <- struct{}{}:
		defer func() { <-h.testing }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return apijson.Into[oas.CorePostCoreInternetTestOK](testInternet(ctx, try, p.On(), sites))
}

// testInternet asks the first site alone: when the proxy itself is the problem every other site would only repeat it (and, with a wrong
// password, lock the account), so they are not asked.
func testInternet(ctx context.Context, r *outproxy.Router, proxied bool, sites []InternetSite) internetTest {
	ctx, cancel := context.WithTimeout(ctx, internetTestLimit)
	defer cancel()
	out := internetTest{Sites: make([]internetSiteResult, len(sites))}
	one := func(i int) {
		sctx, cancel := context.WithTimeout(ctx, internetTestSite)
		defer cancel()
		by, err := r.Probe(sctx, sites[i].Host, sites[i].Trust)
		out.Sites[i] = internetSiteResult{Host: sites[i].Host, Use: sites[i].Use, OK: err == nil, by: by}
		if err != nil {
			c, all := causeOf(err, sites[i].Host, proxied)
			out.Sites[i].Error, out.Sites[i].all = &c, all
		}
	}
	if len(sites) == 0 {
		return out
	}
	one(0)
	if out.Sites[0].all {
		out.Cause, out.Sites = out.Sites[0].Error, out.Sites[:0]
		return out
	}
	lanes := make(chan struct{}, internetTestLanes)
	var wg sync.WaitGroup
	for i := 1; i < len(sites); i++ {
		wg.Go(func() {
			lanes <- struct{}{}
			defer func() { <-lanes }()
			one(i)
		})
	}
	wg.Wait()
	out.OK = true
	failed, codes := 0, map[string]bool{}
	for _, s := range out.Sites {
		if s.by != "" && out.OpensEncrypted == nil {
			out.OpensEncrypted = &s.by
		}
		if !s.OK {
			out.OK, codes[s.Error.Code] = false, true
			failed++
		}
	}
	if failed == len(out.Sites) && len(codes) == 1 && !proxied {
		c := *out.Sites[0].Error
		c.Message = map[string]string{
			causeNoName:   "This box cannot look up names on the Internet (DNS). If your network reaches the Internet only through a proxy, enter it here.",
			causeNoAnswer: "Nothing on the Internet answers this box. If your network reaches the Internet only through a proxy, enter it here.",
		}[c.Code]
		if c.Message != "" {
			out.Cause = &c
		}
	}
	return out
}

func causeOf(err error, host string, proxied bool) (c internetCause, all bool) {
	if e := outproxy.Reason(err); e != nil {
		return internetCause{Code: e.Code, Message: e.Msg}, e.Everywhere()
	}
	var dns *net.DNSError
	var cert *tls.CertificateVerificationError
	switch {
	case errors.As(err, &dns):
		return internetCause{Code: causeNoName, Message: "The name " + host + " could not be looked up."}, false
	case errors.As(err, &cert):
		return internetCause{Code: outproxy.CodeCertificate, Message: "The certificate of " + host + " was not accepted. Check the clock of the box, and whether a firewall opens encrypted connections."}, false
	case proxied:
		return internetCause{Code: outproxy.CodeSite, Message: "The connection to " + host + " broke off behind the proxy."}, false
	}
	return internetCause{Code: causeNoAnswer, Message: host + " does not answer."}, false
}
