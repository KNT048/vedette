package provider

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/knt048/vedette/core/outproxy"
)

const (
	defaultTimeout = 60 * time.Second
	defaultMaxBody = 4 << 20 // response cap: a model answer is far below this

)

var modelRE = regexp.MustCompile(`^[\w.:/-]{1,80}$`)

// Config describes one connection to a provider. The model and key come from the AI profile; nothing is
// defaulted here except the public base URL of the three native APIs (see DefaultBaseURL).
type Config struct {
	Style   APIStyle
	BaseURL string // no user info, no query; "http" only makes sense for servers inside the network (checked by the ai package)
	Model   string
	APIKey  Secret
	// CompatMode sends max_tokens instead of max_completion_tokens (Ollama, vLLM, gateways). OpenAI style only.
	CompatMode bool
	// InternalOnly marks a profile with location=internal: the connection may only reach private addresses
	// (RFC 1918, unique-local, CGNAT), checked on the resolved address at dial time, and
	// the environment proxy is not used. This is what makes "internal" more than a label (INV-3).
	InternalOnly bool
	// Own is where the addresses of Vedette itself come from, asked at every connection: no profile reaches Vedette itself (see
	// OwnSources.Own). The zero value knows no machine address, so Vedette's own ports are refused on every address.
	Own OwnSources
	// AnthropicVersion overrides the anthropic-version header. Empty = DefaultAnthropicVersion.
	AnthropicVersion string
	// Timeout bounds one call. Zero = 60 s. The caller's context can only make it shorter.
	Timeout time.Duration
	// MaxResponseBytes caps the body read from the provider. Zero = 4 MiB.
	MaxResponseBytes int64
}

// DefaultAnthropicVersion is the anthropic-version header value sent unless Config.AnthropicVersion says otherwise.
const DefaultAnthropicVersion = "2026-10-21"

// DefaultBaseURL returns the public endpoint of a native API, or "" for kinds that always need a base URL.
func DefaultBaseURL(kind string) string {
	switch kind {
	case "anthropic":
		return "https://api.anthropic.com"
	case "openai":
		return "https://api.openai.com/v1"
	case "gemini":
		return "https://generativelanguage.googleapis.com"
	}
	return ""
}

// StyleForKind maps a profile kind to its wire format. "custom" needs the style chosen by the user.
func StyleForKind(kind string, custom APIStyle) (APIStyle, error) {
	switch kind {
	case "anthropic":
		return StyleAnthropic, nil
	case "openai", "openai-compatible":
		return StyleOpenAI, nil
	case "gemini":
		return StyleGemini, nil
	case "custom":
		switch custom {
		case StyleAnthropic, StyleOpenAI, StyleGemini:
			return custom, nil
		}
		return "", errors.New("provider: a custom profile must say which API style the server speaks (openai, anthropic or gemini)")
	}
	return "", fmt.Errorf("provider: unknown provider kind %q", kind)
}

// New builds a Provider. It validates the configuration; it makes no network call.
func New(c Config) (Provider, error) {
	base, err := ParseBaseURL(c.BaseURL)
	if err != nil {
		return nil, err
	}
	if !modelRE.MatchString(c.Model) {
		return nil, errors.New("provider: the model name may only contain letters, digits, dots, dashes, colons and slashes (80 characters at most)")
	}
	if c.Timeout <= 0 {
		c.Timeout = defaultTimeout
	}
	if c.MaxResponseBytes <= 0 {
		c.MaxResponseBytes = defaultMaxBody
	}
	if c.AnthropicVersion == "" {
		c.AnthropicVersion = DefaultAnthropicVersion
	}
	h := &httpClient{
		base: base, key: c.APIKey, timeout: c.Timeout, maxBody: c.MaxResponseBytes,
		// Never follow redirects: a custom header such as x-api-key would travel to the new host.
		c: &http.Client{Transport: newTransport(c.InternalOnly, c.Own), CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
	}
	if c.Style == StyleGemini {
		h.base.Path = geminiRoot(h.base.Path)
	}
	switch c.Style {
	case StyleAnthropic:
		return &anthropic{h: h, model: c.Model, version: c.AnthropicVersion}, nil
	case StyleOpenAI:
		return &openAI{h: h, model: c.Model, compat: c.CompatMode}, nil
	case StyleGemini:
		m := strings.TrimPrefix(c.Model, "models/")
		if strings.Contains(m, "/") || m == "" {
			return nil, errors.New("provider: a Gemini model name must not contain a slash")
		}
		return &gemini{h: h, model: m}, nil
	}
	return nil, fmt.Errorf("provider: unknown API style %q", c.Style)
}

// ParseBaseURL checks a base URL: http or https, a host, no user info, no query, no fragment. It returns it
// without a trailing slash.
func ParseBaseURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return nil, errors.New("provider: the server address is not valid; enter it in full, for example https://api.anthropic.com")
	}
	if u.User != nil {
		return nil, errors.New("provider: the server address must not contain a user name or password; enter the API key in its own field")
	}
	if u.RawQuery != "" || u.Fragment != "" || u.ForceQuery {
		return nil, errors.New("provider: the server address must not contain a query or fragment")
	}
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawPath = ""
	return u, nil
}

type httpClient struct {
	base    *url.URL
	key     Secret
	timeout time.Duration
	maxBody int64
	c       *http.Client
}

// post sends a JSON body to base+path and returns the (size-capped) body of a 2xx answer, within the client's timeout or the request's
// own when longer (Request.Timeout). Every other outcome is an error whose message never contains the key or the URL.
func (h *httpClient) post(ctx context.Context, timeout time.Duration, path string, headers map[string]string, body any) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, max(h.timeout, timeout))
	defer cancel()
	resp, err := h.send(ctx, path, "application/json", headers, body)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	return h.readAll(ctx, resp)
}

// send posts body to base+path and returns the answer whatever its status; the caller reads and closes its body. An error never
// contains the key or the URL.
func (h *httpClient) send(ctx context.Context, path, accept string, headers map[string]string, body any) (*http.Response, error) {
	payload, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("ai provider: encode request: %w", err)
	}
	u := *h.base
	u.Path += path
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(payload))
	if err != nil {
		return nil, newErr(ErrRequest, 0, "request could not be built", h.key)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", accept)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := h.c.Do(req)
	if err != nil {
		return nil, h.transportErr(ctx, err)
	}
	return resp, nil
}

// readAll reads the (size-capped) body of an answer: the body of a 2xx answer, the classified error of any other.
func (h *httpClient) readAll(ctx context.Context, resp *http.Response) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(resp.Body, h.maxBody+1))
	if err != nil {
		err = h.transportErr(ctx, err)
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			markStarted(err) // the answer had begun when the connection broke
		}
		return nil, err
	}
	if int64(len(data)) > h.maxBody {
		return nil, newErr(ErrTooLarge, resp.StatusCode, fmt.Sprintf("more than %d bytes", h.maxBody), h.key)
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return data, nil
	}
	return nil, statusErr(resp.StatusCode, data, h.key)
}

func (h *httpClient) transportErr(ctx context.Context, err error) error {
	if errors.Is(ctx.Err(), context.Canceled) {
		return ctx.Err() // the caller gave up; not a provider failure
	}
	var ne net.Error
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()) {
		return newErr(ErrTimeout, 0, "", h.key)
	}
	if e := outproxy.Reason(err); e != nil {
		return newErr(ErrNetwork, 0, e.Msg, h.key)
	}
	if errors.Is(err, errOwnDestination) {
		return newErr(ErrOwnAddress, 0, "", h.key)
	}
	if errors.Is(err, errForbiddenDestination) {
		return newErr(ErrNetwork, 0, "the server is at an address no profile may use (a metadata service, link-local, multicast or unspecified address); check the address", h.key)
	}
	if errors.Is(err, errPrivateForCloud) {
		return newErr(ErrNetwork, 0, "this profile is marked as cloud, but the server is at a private address; use its public address, or mark the profile as running inside your network", h.key)
	}
	if errors.Is(err, errPublicDestination) {
		return newErr(ErrNetwork, 0, "this profile is marked internal, but the server is at a public address; check the address or change where the profile runs", h.key)
	}
	// The text of a dial error names the address (and a url.Error the whole URL), so none of it is kept.
	return newErr(ErrNetwork, 0, "connection failed", h.key)
}

func statusErr(status int, body []byte, key Secret) *Error {
	kind := ErrRequest
	switch {
	case (status == http.StatusBadRequest || status == http.StatusForbidden) && contentRefusal(body):
		kind = ErrContentRefused // a gateway's moderation answers 403: the input's, not the key's
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		kind = ErrAuth
	case status == http.StatusTooManyRequests:
		kind = ErrRateLimited
	case status == http.StatusRequestTimeout || status == http.StatusGatewayTimeout:
		kind = ErrTimeout
	case status >= 500:
		kind = ErrServer
	}
	if status >= 520 && status <= 530 { // a gateway's own page (HTML) says nothing useful: say what the code means
		e := newErr(kind, status, gatewayText(status), key)
		e.NotJSON = true
		return e
	}
	e := newErr(kind, status, errorText(body), key)
	e.NotJSON = !jsonError(body)
	return e
}

// jsonError says body is a JSON error ({"error": ...}): the provider's own word, not a page or a text of something in front of it.
func jsonError(body []byte) bool {
	var raw struct {
		Error json.RawMessage `json:"error"`
	}
	return json.Unmarshal(body, &raw) == nil && len(raw.Error) > 0 && string(raw.Error) != "null"
}

// gatewayText says what a gateway's 52x code means (Cloudflare's codes, also used by other gateways in front of a provider).
func gatewayText(status int) string {
	switch status {
	case 522, 524:
		return fmt.Sprintf("the gateway in front of the provider stopped waiting for its answer (HTTP %d)", status)
	case 521, 523:
		return fmt.Sprintf("the gateway in front of the provider could not reach it (HTTP %d)", status)
	case 525, 526:
		return fmt.Sprintf("the gateway in front of the provider could not make a secure connection to it (HTTP %d)", status)
	}
	return fmt.Sprintf("the gateway in front of the provider reported an error (HTTP %d)", status)
}

// contentWords are the words of a provider's own error message about a refusal of the request's content: OpenRouter's moderation ("Your
// input was flagged ...", "requires moderation"), Azure OpenAI's content filter ("... content management policy"), OpenAI's "your prompt
// was flagged as potentially violating our usage policy", a gateway's safety filter.
var contentWords = []string{"flagged", "moderation", "content policy", "content_policy", "content filter", "content_filter", "content management policy", "safety"}

// accountNamed matches the words of a message about the account or its key, whole words only ("keyword" and "tokens" are not them): a
// message that names them is never read as a content refusal from its words alone (an account "flagged" for abuse is the account's).
var accountNamed = regexp.MustCompile(`(?i)\b(?:accounts?|organi[sz]ations?|api_?keys?|keys?|token|credentials?)\b`)

// accountOrAccess matches the words of a message about the account, the key, the project or where the box may use them, whole words
// only: a 403 that names any of them is the provider's word on the account (NamesAccount).
var accountOrAccess = regexp.MustCompile(`(?i)\b(?:accounts?|organi[sz]ations?|api_?keys?|keys?|tokens?|credentials?|credits?|billing|quotas?|` +
	`payments?|permissions?|access|projects?|regions?|country|countries|territory|territories|disabled|not allowed)\b`)

// NamesAccount says a provider's error message names the account, the key, the project, a permission, the access or a place: a 403
// that says so is about the account (a key without access to the model, an API not enabled for the project, a country not served),
// never possibly a refusal of the content.
func NamesAccount(msg string) bool { return accountOrAccess.MatchString(msg) }

// contentRefusal says an error body is a provider's refusal of the request's content rather than of the key, the account or the request's
// shape: first the structured codes (OpenRouter's moderation metadata, reasons and flagged_input; Azure OpenAI's code content_filter
// and inner code ResponsibleAIPolicyViolation; OpenAI's content_policy_violation), then the words of the message of its JSON error
// ({"error": ...}, contentWords) when that message names no account, key or token. A body that is no JSON error (a web filter's page or
// plain text in front of the provider) is never one: it is not the provider's word on the request.
func contentRefusal(body []byte) bool {
	if !jsonError(body) {
		return false
	}
	var e struct {
		Error *struct {
			Code     any    `json:"code"`
			Message  string `json:"message"`
			Metadata struct {
				Reasons      []string `json:"reasons"`
				FlaggedInput *string  `json:"flagged_input"`
			} `json:"metadata"`
			Inner struct {
				Code string `json:"code"`
			} `json:"innererror"`
		} `json:"error"`
	}
	if json.Unmarshal(body, &e) == nil && e.Error != nil {
		code, _ := e.Error.Code.(string)
		if len(e.Error.Metadata.Reasons) > 0 || e.Error.Metadata.FlaggedInput != nil || code == "content_filter" || code == "content_policy_violation" ||
			e.Error.Inner.Code == "ResponsibleAIPolicyViolation" {
			return true
		}
	}
	m := strings.ToLower(errorText(body))
	return slices.ContainsFunc(contentWords, func(w string) bool { return strings.Contains(m, w) }) && !accountNamed.MatchString(m)
}

// errorText pulls a message out of the common error shapes ({"error":{"message":..}}, {"error":"..."}),
// falling back to the start of the raw body.
func errorText(body []byte) string {
	var e struct {
		Error json.RawMessage `json:"error"`
	}
	if json.Unmarshal(body, &e) == nil && len(e.Error) > 0 {
		var s string
		if json.Unmarshal(e.Error, &s) == nil {
			return s
		}
		var o struct {
			Message string `json:"message"`
		}
		if json.Unmarshal(e.Error, &o) == nil && o.Message != "" {
			return o.Message
		}
	}
	return string(body)
}

func checkRequest(r Request) error {
	for _, m := range r.Messages {
		if len(m.Raw) > 0 && (!json.Valid(m.Raw) || bytes.TrimSpace(m.Raw)[0] != '[') {
			return errors.New("provider: the raw content of a message must be a JSON array")
		}
	}
	if r.MaxTokens <= 0 {
		return errors.New("provider: max tokens must be positive")
	}
	if len(r.Messages) == 0 {
		return errors.New("provider: a request needs at least one message")
	}
	for _, t := range r.Tools {
		if t.Name == "" || (len(t.InputSchema) > 0 && !json.Valid(t.InputSchema)) {
			return errors.New("provider: a tool needs a name and a valid JSON schema")
		}
	}
	if r.Schema != nil && !json.Valid(r.Schema.JSON) {
		return errors.New("provider: the output schema is not valid JSON")
	}
	return nil
}

func schemaOrEmpty(s json.RawMessage) json.RawMessage {
	if len(s) == 0 {
		return json.RawMessage(`{"type":"object","properties":{}}`)
	}
	return s
}

// object checks that raw is a JSON object (tool arguments) and normalises empty input to {}.
func object(raw json.RawMessage) (json.RawMessage, bool) {
	t := bytes.TrimSpace(raw)
	if len(t) == 0 || string(t) == "null" {
		return json.RawMessage(`{}`), true
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(t, &m) != nil {
		return nil, false
	}
	return t, true
}

func badResponse(msg string) error { return &Error{Kind: ErrBadResponse, Message: msg} }

var (
	errPublicDestination    = errors.New("destination is not an internal address")
	errForbiddenDestination = errors.New("destination is an address no profile may use")
	errPrivateForCloud      = errors.New("destination is a private address, but the profile is cloud")
	errOwnDestination       = errors.New("destination is Vedette itself")
)

// OwnText is the sentence for Vedette itself: the same in feeds, notify, logs and ai.
const OwnText = "That address is Vedette itself: loopback, Vedette's own container, or one of its ports (8443, 8444, 8765, 514, 6514) on the machine that runs it. For another program on that machine, enter the machine's LAN address and that program's port."

// vedettePorts are the ports Vedette itself answers on at the machine's addresses: the interface 8443, the sensor link 8444,
// MCP 8765, syslog 514 and syslog over TLS 6514 (install.sh preflight, the core unit's PublishPort lines, the container-only compose).
// Same list in feeds, notify and logs.
var vedettePorts = []uint16{514, 6514, 8443, 8444, 8765}

// ownMayDialLoopback lets the tests of this package dial httptest servers on loopback. It is unexported and set only from test code.
var ownMayDialLoopback = false

// OwnSources are where the addresses of Vedette itself come from, asked at every check.
type OwnSources struct {
	// Machine is the machine's addresses (vedette-host, the container's gateway): refused on Vedette's own ports. nil, or
	// known=false, refuses those ports on every address.
	Machine func() (addrs []netip.Addr, known bool)
	// Self lists more addresses that are Vedette itself (the honeypot's decoys): refused on every port. nil: none.
	Self func() []netip.Addr
	// Via is the box's proxy (nil: none): a cloud profile goes through it, an internal one never.
	Via *outproxy.Router
}

// Own reports whether ip at port is Vedette itself: loopback (in the shipped container, core: a local Ollama is reached at
// the machine's address), an address of core's own container or of o.Self on every port, or one of o.Machine on a port of
// vedettePorts; while the machine's addresses are not known, those ports on every address (no AI server listens on them).
// IPv4-mapped IPv6 is treated as the IPv4 address; the other forms that carry an IPv4 address are Forbidden already.
func (o OwnSources) Own(ip netip.Addr, port uint16) bool {
	ip = ip.Unmap().WithZone("")
	if ip.IsLoopback() {
		return !ownMayDialLoopback
	}
	self := selfAddrs()
	if o.Self != nil {
		self = append(self, o.Self()...)
	}
	for _, s := range self {
		if s.Unmap().WithZone("") == ip {
			return true
		}
	}
	if !slices.Contains(vedettePorts, port) {
		return false
	}
	var machine []netip.Addr
	known := false
	if o.Machine != nil {
		machine, known = o.Machine()
	}
	if !known {
		return true
	}
	for _, m := range machine {
		if m.Unmap().WithZone("") == ip {
			return true
		}
	}
	return false
}

// HostAliasNames are the names Docker and Podman give the machine that runs the container. They resolve to the machine's address
// (cmd/vedette resolves them into OwnSources.Machine for the dialer), so on a port of vedettePorts they are Vedette itself.
var HostAliasNames = []string{"host.docker.internal", "host.containers.internal"}

// OwnHostAlias reports whether host is a host-alias name used on one of Vedette's own ports: the save-time answer for a name,
// which is not resolved in a request. On any other port the machine's alias is a legitimate address (a model server on the machine).
func OwnHostAlias(host string, port uint16) bool {
	return slices.Contains(HostAliasNames, strings.TrimSuffix(strings.ToLower(host), ".")) && slices.Contains(vedettePorts, port)
}

// selfAddrs are the addresses of this process's own interfaces (in the shipped container: core itself), loopback left out.
func selfAddrs() []netip.Addr {
	var out []netip.Addr
	if ifs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range ifs {
			if p, ok := a.(*net.IPNet); ok {
				if ip, ok := netip.AddrFromSlice(p.IP); ok && !ip.Unmap().IsLoopback() {
					out = append(out, ip.Unmap().WithZone(""))
				}
			}
		}
	}
	return out
}

// ownControl wraps a dialer Control with Own, on the resolved address and port (DNS rebinding included).
func ownControl(own OwnSources, next func(network, address string, c syscall.RawConn) error) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return next(network, address, c)
		}
		ip, ierr := netip.ParseAddr(host)
		n, perr := strconv.ParseUint(port, 10, 16)
		if ierr == nil && perr == nil && own.Own(ip, uint16(n)) {
			return errOwnDestination
		}
		return next(network, address, c)
	}
}

var (
	cgnat       = netip.MustParsePrefix("100.64.0.0/10")
	v4Broadcast = netip.MustParseAddr("255.255.255.255")
	// cloud metadata services that are not link-local: AWS and Google Cloud over IPv6 (inside the unique-local range), Alibaba
	// (inside carrier-grade NAT) and Oracle. Same list as feeds, logs and notify.
	metadataAddrs = []netip.Addr{netip.MustParseAddr("fd00:ec2::254"), netip.MustParseAddr("fd20:ce::254"), netip.MustParseAddr("100.100.100.200"), netip.MustParseAddr("192.0.0.192")}
)

// cloudMayDialPrivate lets the tests of this package dial httptest servers on loopback for profiles that are not internal. It is
// unexported and set only from test code, so no configuration can switch the rule off.
var cloudMayDialPrivate = false

// Forbidden reports whether ip is an address no profile may reach, whatever it is marked as: the unspecified address, multicast,
// the limited broadcast, link-local (169.254.0.0/16, fe80::/10, which holds the 169.254.169.254 metadata service) and the other
// cloud metadata addresses (metadataAddrs). IPv4-mapped IPv6 is treated as the IPv4 address.
func Forbidden(ip netip.Addr) bool {
	ip = ip.Unmap().WithZone("")
	return ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip == v4Broadcast || slices.Contains(metadataAddrs, ip) || carriesIPv4(ip)
}

// IsInternalAddr reports whether ip is a private address a profile inside the network may use: loopback (a local Ollama), RFC 1918,
// unique-local (fc00::/7) or carrier-grade NAT (100.64.0.0/10). Forbidden addresses are never internal. IPv4-mapped IPv6 is treated
// as the IPv4 address.
func IsInternalAddr(ip netip.Addr) bool {
	ip = ip.Unmap().WithZone("")
	return !Forbidden(ip) && (ip.IsLoopback() || ip.IsPrivate() || cgnat.Contains(ip))
}

func resolved(address string) (netip.Addr, bool) {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return netip.Addr{}, false
	}
	ip, err := netip.ParseAddr(host)
	return ip, err == nil
}

// internalOnlyControl is a net.Dialer.Control: it runs on the resolved address just before connect, so a public destination is
// refused whatever the name was (DNS rebinding included) and without sending a packet. Forbidden addresses are refused too.
func internalOnlyControl(_, address string, _ syscall.RawConn) error {
	ip, ok := resolved(address)
	switch {
	case !ok:
		return errPublicDestination
	case Forbidden(ip):
		return errForbiddenDestination
	case !IsInternalAddr(ip):
		return errPublicDestination
	}
	return nil
}

// cloudOnlyControl is the Control of a cloud profile that is not behind a proxy: only public addresses. A name that resolves to
// loopback or a private range is refused at connect time, as the label "cloud" says the data goes to a provider.
func cloudOnlyControl(_, address string, _ syscall.RawConn) error {
	ip, ok := resolved(address)
	switch {
	case !ok:
		return errPrivateForCloud
	case Forbidden(ip):
		return errForbiddenDestination
	case IsInternalAddr(ip):
		return errPrivateForCloud
	}
	return nil
}

func cloudControl() func(network, address string, c syscall.RawConn) error {
	if cloudMayDialPrivate {
		return forbiddenOnlyControl
	}
	return cloudOnlyControl
}

// forbiddenOnlyControl refuses only the addresses nobody may use (cloudMayDialPrivate, tests).
func forbiddenOnlyControl(_, address string, _ syscall.RawConn) error {
	if ip, ok := resolved(address); !ok || Forbidden(ip) {
		return errForbiddenDestination
	}
	return nil
}

// newTransport returns the HTTP transport of one provider. An internal profile gets no proxy and a dialer that refuses public
// addresses; a cloud profile goes through the box's proxy when one is set (own.Via; the environment's is never read) and otherwise has a
// dialer that refuses private ones. Both refuse the Forbidden addresses and Vedette itself (Own).
func newTransport(internal bool, own OwnSources) http.RoundTripper {
	if !internal {
		t := http.DefaultTransport.(*http.Transport).Clone() //nolint:forcetypeassert // the default transport is an *http.Transport
		t.DialContext = (&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second, Control: ownControl(own, cloudControl())}).DialContext
		return own.Via.Wrap(t, trustOf)
	}
	d := &net.Dialer{Timeout: 10 * time.Second, Control: ownControl(own, internalOnlyControl)}
	return &http.Transport{
		Proxy: nil, DialContext: d.DialContext, MaxIdleConns: 4, IdleConnTimeout: 30 * time.Second, TLSHandshakeTimeout: 10 * time.Second,
	}
}

// trustOf: the providers' own addresses are written in the product, any other base URL was typed.
func trustOf(host string) outproxy.Trust {
	switch host {
	case "api.anthropic.com", "api.openai.com", "generativelanguage.googleapis.com":
		return outproxy.Written
	}
	return outproxy.Typed
}

// embeddedV4 are the IPv6 forms that carry an IPv4 address: NAT64 (64:ff9b::/96 and the local-use 64:ff9b:1::/48), 6to4, the
// deprecated IPv4-compatible form, and Teredo. Writing 127.0.0.1 or 169.254.169.254 inside one of them must not get past the
// address policy, so no profile may use them (the connections' address policy says the same). IPv4-mapped addresses are unwrapped to the
// IPv4 address before any check, so they are judged as that address.
var embeddedV4 = []netip.Prefix{
	netip.MustParsePrefix("64:ff9b::/96"), netip.MustParsePrefix("64:ff9b:1::/48"), netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("::/96"), netip.MustParsePrefix("::ffff:0:0:0/96"), netip.MustParsePrefix("2001::/32"),
}

func carriesIPv4(ip netip.Addr) bool {
	if !ip.Is6() || ip.IsLoopback() || ip.IsUnspecified() {
		return false
	}
	for _, p := range embeddedV4 {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}
