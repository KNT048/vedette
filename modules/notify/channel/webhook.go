package channel

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/knt048/vedette/core/secrets"
)

// WebhookConfig configures the generic webhook channel.
type WebhookConfig struct {
	// URL is a secret: its path or query often carries a token. https; http only for internal hosts.
	URL        secrets.Value
	SigningKey secrets.Value // at least 16 bytes; signs every request
	BoxAddrs   []netip.Addr  // the machine's addresses: never a target on Vedette's own ports
	// BoxAddrsFunc is the machine's addresses (vedette-host, the container's gateway), asked again at every connection, so an
	// address the box gets later counts too. known=false means the box does not know them yet: NewWebhook returns
	// ErrBoxAddrsUnknown and every connection is refused (fail closed, #157). Loopback and the addresses of core's own
	// container are Vedette itself on every port and are read here (ownAddr).
	BoxAddrsFunc func() (addrs []netip.Addr, known bool)
	// SelfAddrsFunc lists more addresses that are Vedette itself (the honeypot's decoys), refused on every port like loopback.
	// nil: none.
	SelfAddrsFunc func() []netip.Addr

	allowLoopback bool         // tests only: the package tests talk to httptest servers on 127.0.0.1
	Client        *http.Client // nil = a client whose dialer refuses forbidden addresses (see dialControl)
	Now           func() time.Time
}

// Request headers of a signed webhook call. A receiver computes
// hex(HMAC-SHA256(key, timestamp + "." + raw request body)), compares it in
// constant time with the part after "sha256=", and rejects timestamps that are
// too old (replay).
const (
	WebhookTimestampHeader = "X-Vedette-Timestamp" // Unix seconds, decimal
	WebhookSignatureHeader = "X-Vedette-Signature" // "sha256=" + lowercase hex
	minSigningKey          = 16
)

type webhookSender struct {
	noPrint
	url    secrets.Value
	to     string // scheme://host only
	key    secrets.Value
	client *http.Client
	now    func() time.Time
}

var numericLabelRE = regexp.MustCompile(`^(0x[0-9a-f]+|[0-9]+)$`)

// forbiddenAddr reports whether a webhook may never connect to a: loopback (on http and https alike, unless
// allowLoopback, which only package tests set:
// the box's own services listen there), link-local, unspecified, multicast, a cloud metadata endpoint,
// in any transition form (NAT64, 6to4, IPv4-compatible, IPv4-mapped). Private RFC 1918 addresses are allowed on both
// schemes: an internal SIEM is a normal target. Vedette itself is ownAddr's (checked first, for its own sentence).
func forbiddenAddr(a netip.Addr, allowLoopback bool) bool {
	for _, f := range addrForms(a) {
		switch {
		case f.IsUnspecified(), f.IsMulticast(), f.IsLinkLocalUnicast(), f.IsLinkLocalMulticast(), metadataAddr(f):
			return true
		case f.IsLoopback() && !allowLoopback:
			return true
		}
	}
	return false
}

// vedettePorts are the ports Vedette itself answers on at the machine's addresses: the interface 8443, the sensor link 8444,
// MCP 8765, syslog 514 and syslog over TLS 6514 (install.sh preflight, the core unit's PublishPort lines, the container-only compose).
// Same list in feeds, logs and ai.
var vedettePorts = []uint16{514, 6514, 8443, 8444, 8765}

// ownSet is what ownAddr judges against.
type ownSet struct {
	machine []netip.Addr // the machine's addresses (vedette-host, the container's gateway): refused on vedettePorts
	known   bool         // false: the machine's addresses are not known yet, so vedettePorts are refused on every address
	self    []netip.Addr // more addresses that are Vedette itself (the honeypot's decoys): refused on every port
}

// ownOf reads the sources of an ownSet; nil functions add nothing (box nil: known, empty).
func ownOf(box func() ([]netip.Addr, bool), self func() []netip.Addr) ownSet {
	o := ownSet{known: true}
	if box != nil {
		o.machine, o.known = box()
	}
	if self != nil {
		o.self = self()
	}
	return o
}

// ownAddr reports whether a at port is Vedette itself, in any transition form: loopback (unless allowLoopback), an address
// of core's own container (selfAddrs) or of own.self on every port, or one of own.machine on a port of vedettePorts (every address
// while own.known is false). Another program on the machine, at its address and its own port, is a normal target.
func ownAddr(a netip.Addr, port uint16, allowLoopback bool, own ownSet) bool {
	self := selfAddrs()
	vport := slices.Contains(vedettePorts, port)
	if vport && !own.known {
		return true
	}
	for _, f := range addrForms(a) {
		if f.IsLoopback() {
			if !allowLoopback {
				return true
			}
			continue
		}
		if slices.Contains(self, f) {
			return true
		}
		for _, s := range own.self {
			if s.Unmap().WithZone("") == f {
				return true
			}
		}
		if vport {
			for _, m := range own.machine {
				if m.Unmap().WithZone("") == f {
					return true
				}
			}
		}
	}
	return false
}

// selfAddrs are the addresses of this process's own interfaces (in the shipped container: core itself), loopback left out (judged
// apart, so the tests' allowLoopback still works).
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

// OwnText is the sentence for Vedette itself: the same in feeds, notify, logs and ai.
const OwnText = "That address is Vedette itself: loopback, Vedette's own container, or one of its ports (8443, 8444, 8765, 514, 6514) on the machine that runs it. For another program on that machine, enter the machine's LAN address and that program's port."

// portNumber is the port of a host:port or URL port string; def when it is empty or not a number.
func portNumber(s string, def uint16) uint16 {
	n, err := strconv.ParseUint(s, 10, 16)
	if err != nil {
		return def
	}
	return uint16(n)
}

// metadataAddrs are cloud instance-metadata endpoints that are not link-local (169.254.169.254 is): AWS and Google Cloud over
// IPv6, Alibaba, Oracle. Same list as feeds and logs.
var metadataAddrs = []netip.Addr{netip.MustParseAddr("fd00:ec2::254"), netip.MustParseAddr("fd20:ce::254"), netip.MustParseAddr("100.100.100.200"), netip.MustParseAddr("192.0.0.192")}

func metadataAddr(a netip.Addr) bool {
	for _, m := range metadataAddrs {
		if a == m {
			return true
		}
	}
	return false
}

// metadataName is a name of the cloud metadata service (Google Cloud): refused at save, before any lookup. Other names that
// resolve to a metadata address are refused when connecting (dialControl).
func metadataName(host string) bool {
	return host == "metadata" || host == "metadata.google.internal" || host == "metadata.goog"
}

// addrForms is a plus the IPv4 address that a transition form carries (NAT64, 6to4, IPv4-compatible): a connection to one of
// them reaches that IPv4 address through a translator, so both are judged (as feeds and logs do).
func addrForms(a netip.Addr) []netip.Addr {
	a = a.Unmap().WithZone("")
	out := []netip.Addr{a}
	if !a.Is6() {
		return out
	}
	b := a.As16()
	var v4 [4]byte
	zeros := func(from, to int) bool {
		for _, x := range b[from:to] {
			if x != 0 {
				return false
			}
		}
		return true
	}
	switch {
	case b[0] == 0x00 && b[1] == 0x64 && b[2] == 0xff && b[3] == 0x9b && zeros(4, 12):
		copy(v4[:], b[12:16])
	case b[0] == 0x00 && b[1] == 0x64 && b[2] == 0xff && b[3] == 0x9b && b[4] == 0 && b[5] == 1:
		for _, x := range nat64Local(b) {
			out = append(out, netip.AddrFrom4(x))
		}
		return out
	case b[0] == 0x20 && b[1] == 0x02:
		copy(v4[:], b[2:6])
	case zeros(0, 12) && !a.IsUnspecified() && a != netip.IPv6Loopback():
		copy(v4[:], b[12:16])
	default:
		return out
	}
	return append(out, netip.AddrFrom4(v4))
}

// nat64Layouts are the RFC 6052 layouts a 64:ff9b:1::/48 sub-prefix can have (never /32 or /40): the prefix length and the byte
// offsets of the four IPv4 octets (byte 8 is the reserved u octet).
var nat64Layouts = []struct {
	bits int
	at   [4]int
}{{48, [4]int{6, 7, 9, 10}}, {56, [4]int{7, 9, 10, 11}}, {64, [4]int{9, 10, 11, 12}}, {96, [4]int{12, 13, 14, 15}}}

func nat64Embed(b [16]byte, at [4]int) [4]byte {
	return [4]byte{b[at[0]], b[at[1]], b[at[2]], b[at[3]]}
}

// nat64Always is what a guard never allows whatever the box's own addresses are (loopback, link-local, multicast, unspecified,
// broadcast, cloud metadata): a reading of such an address is judged in every layout, learned or not.
func nat64Always(a netip.Addr) bool {
	return a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsMulticast() || a.IsUnspecified() || a == netip.AddrFrom4([4]byte{255, 255, 255, 255}) || slices.Contains(metadataAddrs, a)
}

// nat64Local lists the IPv4 addresses a 64:ff9b:1::/48 (RFC 8215) address can carry. The operator's prefix is a sub-prefix of that /48
// and its length is not in the address. The address is read in each layout and every reading is judged, so a forbidden IPv4 address
// is never missed. When the network's own NAT64 prefix was learned (nat64Prefixes, RFC 7050) and covers the address, the learned
// layouts (all that cover it) are read for the checks that depend on the network (private ranges, the box's own addresses), and the
// other layouts only for nat64Always: DNS can narrow the first group, never switch off the second. A learned reading inside 0.0.0.0/8
// falls back to every layout. Otherwise a reading inside 0.0.0.0/8 is dropped: a translator never forwards to "this network", and it
// is what the zero suffix of a shorter prefix looks like in a longer layout. An operator prefix whose own bytes read as an
// always-refused address in a shorter layout (byte 6, or byte 7 for a /64 or /96, of 127 or 224-239, or the bytes a9fe) has every
// NAT64 destination refused (a known false positive: it fails closed).
func nat64Local(b [16]byte) [][4]byte {
	addr := netip.AddrFrom16(b)
	var out [][4]byte
	add := func(v4 [4]byte) {
		if v4[0] != 0 && !slices.Contains(out, v4) {
			out = append(out, v4)
		}
	}
	var bits []int
	for _, p := range nat64Prefixes() {
		if p.Contains(addr) {
			bits = append(bits, p.Bits())
		}
	}
	if len(bits) > 0 {
		learned := true
		for _, l := range nat64Layouts {
			if slices.Contains(bits, l.bits) {
				if v4 := nat64Embed(b, l.at); v4[0] == 0 {
					learned = false
				} else {
					add(v4)
				}
			}
		}
		if learned {
			for _, l := range nat64Layouts {
				if v4 := nat64Embed(b, l.at); nat64Always(netip.AddrFrom4(v4)) {
					add(v4)
				}
			}
			return out
		}
		out = nil
	}
	for _, l := range nat64Layouts {
		add(nat64Embed(b, l.at))
	}
	return out
}

// learnNAT64 reads the AAAA answers for ipv4only.arpa (RFC 7050, what Android, iOS and systemd-resolved do): an answer inside
// 64:ff9b:1::/48 that carries 192.0.0.170 or 192.0.0.171 in exactly one layout, with a zero u octet, gives the prefix and its length.
func learnNAT64(answers []netip.Addr) []netip.Prefix {
	local := netip.MustParsePrefix("64:ff9b:1::/48")
	var out []netip.Prefix
	for _, a := range answers {
		a = a.Unmap()
		if !a.Is6() || !local.Contains(a) {
			continue
		}
		b := a.As16()
		if b[8] != 0 {
			continue
		}
		bits := 0
		for _, l := range nat64Layouts {
			if v4 := nat64Embed(b, l.at); v4 == [4]byte{192, 0, 0, 170} || v4 == [4]byte{192, 0, 0, 171} {
				if bits != 0 {
					bits = -1
					break
				}
				bits = l.bits
			}
		}
		if bits > 0 {
			if p := netip.PrefixFrom(a, bits).Masked(); !slices.Contains(out, p) {
				out = append(out, p)
			}
		}
	}
	return out
}

// nat64Cache asks the system resolver for ipv4only.arpa only when a 64:ff9b:1::/48 address is judged, for at most 2 s, and keeps the
// answer 6 hours (10 minutes when nothing was learned or the lookup failed, so a missing DNS64 costs one lookup per 10 minutes).
// One lookup runs at a time and nobody waits for it: a caller that finds it running (or a fresh cache) gets what is known, which is
// nothing at first, and nothing means every layout. The query carries no customer data.
type nat64Cache struct {
	mu       sync.Mutex
	lookup   func(ctx context.Context) ([]netip.Addr, error)
	now      func() time.Time
	prefixes []netip.Prefix
	until    time.Time
	busy     bool
}

func (c *nat64Cache) get() []netip.Prefix {
	c.mu.Lock()
	if c.busy || c.now().Before(c.until) {
		defer c.mu.Unlock()
		return c.prefixes
	}
	c.busy = true
	c.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	answers, err := c.lookup(ctx)
	prefixes := learnNAT64(answers)
	ttl := 6 * time.Hour
	if err != nil || len(prefixes) == 0 {
		ttl = 10 * time.Minute
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.busy, c.prefixes, c.until = false, prefixes, c.now().Add(ttl)
	return prefixes
}

// nat64Prefixes is the learned NAT64 prefixes of this network. Tests replace it.
var nat64Prefixes = (&nat64Cache{
	lookup: func(ctx context.Context) ([]netip.Addr, error) {
		return net.DefaultResolver.LookupNetIP(ctx, "ip6", "ipv4only.arpa")
	},
	now: time.Now,
}).get

var errForbiddenDial = errors.New("notify: refusing to connect to a link-local, multicast, unspecified or cloud metadata address")

// errOwnDial is a connection to Vedette itself (ownAddr).
var errOwnDial = errors.New("notify: refusing to connect to Vedette itself")

// ErrBoxAddrsUnknown means the box does not know its own addresses yet (vedette-host has not answered since the start), so a
// webhook target cannot be checked against them: the webhook is not saved or built, and no connection is made (#157).
var ErrBoxAddrsUnknown = errors.New("notify: webhook: the box's own addresses are not known yet")

// dialControl runs after name resolution, on the address about to be dialled,
// so a DNS name that resolves to a forbidden address (or rebinds to one) is
// refused too. failClosed (webhooks, #157): while the machine's addresses are not known nothing is dialled; otherwise (email,
// which carries the sign-in codes) only Vedette's own ports are refused on every address meanwhile (ownAddr).
func dialControl(allowLoopback bool, box func() ([]netip.Addr, bool), self func() []netip.Addr, failClosed bool) func(network, address string, c syscall.RawConn) error {
	return func(_, address string, _ syscall.RawConn) error {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return errForbiddenDial
		}
		own := ownOf(box, self)
		if !own.known && failClosed {
			return ErrBoxAddrsUnknown
		}
		a, err := netip.ParseAddr(host)
		switch {
		case err != nil:
			return errForbiddenDial
		case ownAddr(a, portNumber(port, 0), allowLoopback, own):
			return errOwnDial
		case forbiddenAddr(a, allowLoopback):
			return errForbiddenDial
		}
		return nil
	}
}

func webhookClient(allowLoopback bool, box func() ([]netip.Addr, bool), self func() []netip.Addr) *http.Client {
	return &http.Client{
		Timeout:       defaultTimeout,
		CheckRedirect: noRedirect,
		Transport: &http.Transport{
			Proxy:                 nil, // never an environment proxy: it would see the signed body
			DialContext:           (&net.Dialer{Timeout: 10 * time.Second, Control: dialControl(allowLoopback, box, self, true)}).DialContext,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: defaultTimeout,
			DisableKeepAlives:     true,
		},
	}
}

// NewWebhook validates cfg (INV-8) and returns the adapter. Rules: https, or
// http only for hosts on the internal list; never loopback (on http or https), never
// link-local, unspecified, multicast or the box itself; no numeric host
// spellings such as 2130706433 or 0x7f.1.
func NewWebhook(cfg WebhookConfig) (Sender, error) {
	raw := strings.TrimSpace(cfg.URL.Reveal())
	u, err := url.Parse(raw)
	bad := cfgErr("bad_url", "The webhook URL must start with https:// (or http:// on an internal network). Example: https://hooks.company.com/vedette.")
	if raw == "" || err != nil || u.Hostname() == "" || u.User != nil || u.Fragment != "" || len(raw) > 2048 {
		return nil, bad
	}
	for _, r := range raw {
		if r <= ' ' || r > '~' {
			return nil, bad
		}
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	boxFn := func() ([]netip.Addr, bool) {
		out := append([]netip.Addr(nil), cfg.BoxAddrs...)
		if cfg.BoxAddrsFunc == nil {
			return out, true
		}
		more, known := cfg.BoxAddrsFunc()
		return append(out, more...), known
	}
	blocked := cfgErr("blocked_host", "The webhook cannot point at a link-local or multicast address, a cloud metadata service, or an unspecified address.")
	ownErr := cfgErr("blocked_host", OwnText)
	port := portNumber(u.Port(), 443)
	if u.Port() == "" && u.Scheme == "http" {
		port = 80
	}

	if u.Scheme != "https" && u.Scheme != "http" {
		return nil, bad
	}
	// A forbidden target is named as such before the http rule, so http://169.254.169.254 (cloud metadata) gets the precise
	// sentence, as loopback does, not "plain http:// is only for internal hosts".
	own := ownOf(boxFn, cfg.SelfAddrsFunc)
	known := own.known
	if a, err := netip.ParseAddr(host); err == nil {
		if ownAddr(a, port, cfg.allowLoopback, own) {
			return nil, ownErr
		}
		if forbiddenAddr(a, cfg.allowLoopback) {
			return nil, blocked
		}
	} else {
		labels := strings.Split(host, ".")
		if numericLabelRE.MatchString(labels[len(labels)-1]) {
			return nil, bad // a number-like host is an IP in disguise
		}
		if !cfg.allowLoopback && (host == "localhost" || strings.HasSuffix(host, ".localhost")) {
			return nil, ownErr
		}
		if metadataName(host) {
			return nil, blocked
		}
	}
	if u.Scheme == "http" && !internalHost(host) {
		return nil, cfgErr("insecure_url", "Plain http:// is only allowed for hosts on your internal network. Use https:// for this address.")
	}
	if !isSet(cfg.SigningKey) {
		return nil, cfgErr("secret_required", "Enter the webhook signing key.")
	}
	if len(cfg.SigningKey.Reveal()) < minSigningKey {
		return nil, cfgErr("bad_secret", "The signing key needs at least 16 characters. Press Generate random if you want a random one.")
	}
	if !known { // every field is fine, but the target cannot be checked against the box's own addresses yet
		return nil, ErrBoxAddrsUnknown
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	client := cfg.Client
	if client == nil {
		client = webhookClient(cfg.allowLoopback, boxFn, cfg.SelfAddrsFunc)
	}
	return &webhookSender{url: secrets.NewValue(u.String()), to: u.Scheme + "://" + u.Host, key: cfg.SigningKey, client: clientOrDefault(client), now: now}, nil
}

func (*webhookSender) Type() Type { return Webhook }

type webhookPayload struct {
	Event    string      `json:"event"`          // incident.created, incident.updated, incident.resolved, vuln.created, summary.daily, approval.requested or test
	Kind     string      `json:"kind,omitempty"` // incidents: IncidentKinds of the notify module
	ID       string      `json:"id"`
	Severity string      `json:"severity"`
	Title    string      `json:"title"`
	Devices  []DeviceRef `json:"devices"`
	What     string      `json:"what,omitempty"`
	Action   string      `json:"action,omitempty"`
	Items    []string    `json:"items,omitempty"`
	URL      string      `json:"url,omitempty"`
}

// newWebhookPayload builds the JSON body of a webhook call from a normalised Message.
func newWebhookPayload(n Message, link string) webhookPayload {
	event := n.Kind
	switch n.Kind {
	case "incident", "vuln":
		event += ".created"
	case "approval":
		event += ".requested"
	case KindSummary:
		event += ".daily"
	}
	switch {
	case n.Resolved:
		event = n.Kind + ".resolved"
	case n.Updated:
		event = n.Kind + ".updated"
	}
	id := n.ID
	if n.Incident != "" {
		id = n.Incident
	}
	devices := n.Devices
	if devices == nil {
		devices = []DeviceRef{}
	}
	items := n.Items
	if more := n.moreLine(); more != "" { // the payload keeps its shape: the count is the last item, as "…and more" was
		items = append(slices.Clone(items), more)
	}
	return webhookPayload{Event: event, Kind: n.IncidentKind, ID: id, Severity: n.Severity, Title: n.Title, Devices: devices, What: n.What, Action: n.Action, Items: items, URL: link}
}

// sign returns the signature header value for body at timestamp ts.
func sign(key secrets.Value, ts string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(key.Reveal()))
	mac.Write([]byte(ts))
	mac.Write([]byte("."))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func (w *webhookSender) Send(ctx context.Context, m Message) (Receipt, error) {
	if err := m.check(); err != nil {
		return Receipt{}, err
	}
	link, _ := safeLink(m.Link)
	n := m.norm()
	body, err := json.Marshal(newWebhookPayload(n, link))
	if err != nil {
		return Receipt{}, fmt.Errorf("notify: webhook: encode message: %w", err)
	}
	hide := []secrets.Value{w.url, w.key}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.url.Reveal(), bytes.NewReader(body))
	if err != nil {
		return Receipt{}, fmt.Errorf("notify: webhook: build request: %s", transportReason(err, hide))
	}
	ts := strconv.FormatInt(w.now().Unix(), 10)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Vedette-notify")
	req.Header.Set(WebhookTimestampHeader, ts)
	req.Header.Set(WebhookSignatureHeader, sign(w.key, ts, body))
	code, ans, err := do(w.client, Webhook, req, hide...)
	if err != nil {
		return Receipt{}, err
	}
	if code < 200 || code > 299 {
		return Receipt{}, statusErr(Webhook, code, ans, hide...)
	}
	return Receipt{To: w.to, Detail: fmt.Sprintf("The webhook returned HTTP %d.", code)}, nil
}

func (w *webhookSender) Dest() string { return w.to }
