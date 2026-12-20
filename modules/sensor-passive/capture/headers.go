package capture

import (
	"bytes"
	"net/netip"
	"time"

	"github.com/knt048/vedette/core/observe"
)

// The header reader (switch "headers", sensor-passive INV-13): three headers that name software, read from SPAN frames not addressed
// to the box, after the exclusion rules, and only from the machine they are about. The Server line of a web reply from an on-link
// server goes as says.httpserver; the User-Agent of a SIP request the sender wrote itself as says.sipua; a web request's User-Agent
// only as the kind of system it names (says.webua: a family token of uarules.go, never the text). Nothing else of a message is
// copied: no request line, URL, path, cookie, Authorization, Referer, Host (the Host reader is httphost.go's), body or account.
//
// Cost: the first bytes of a payload decide whether it can be a message at all (headerShape, no allocation); only then the
// attribution, the per-flow flag (one message per direction of a TCP conversation) and the budget of parses a second are looked at,
// and one pass over the header lines of at most hdrWindow bytes reads what is needed.

const (
	hdrWindow     = 2048             // bytes of a message read for its headers
	hdrPerSecond  = 200              // parses a second (one Engine reads one SPAN card)
	maxBindings   = 4096             // address-to-MAC bindings remembered
	bindTTL       = time.Hour        // a binding (and a conflict) lasts this long
	sipPort       = 5060             // SIP over UDP; SIP over TLS (5061) cannot be read
	hdrValueBytes = maxSaysLen + 256 // a header value longer than this is not copied (say() refuses what does not fit anyway)
)

// shape is what a payload's first line says it is.
type shape uint8

const (
	shapeNone shape = iota
	shapeHTTPRequest
	shapeHTTPReply
	shapeSIPRequest
	shapeSIPReply
)

// methods are the request methods read, HTTP and SIP; a request of another method is not read. CONNECT (a tunnel through a proxy) is
// none of them.
var methods = [][]byte{
	[]byte("GET "), []byte("POST "), []byte("PUT "), []byte("HEAD "), []byte("DELETE "), []byte("OPTIONS "), []byte("PATCH "),
	[]byte("REGISTER "), []byte("INVITE "), []byte("SUBSCRIBE "), []byte("NOTIFY "), []byte("MESSAGE "), []byte("PUBLISH "),
	[]byte("INFO "), []byte("REFER "), []byte("UPDATE "), []byte("BYE "), []byte("ACK "), []byte("CANCEL "), []byte("PRACK "),
}

var (
	httpVersion = []byte("HTTP/1.")
	sipVersion  = []byte("SIP/2.0")
)

// headerShape tells a message by its first line, reading at most its first line within the window. The first byte decides most
// payloads (TLS, bulk data) at once.
func headerShape(p []byte) shape {
	if len(p) < 12 || p[0] < 'A' || p[0] > 'Z' {
		return shapeNone
	}
	if bytes.HasPrefix(p, httpVersion) {
		return shapeHTTPReply
	}
	if bytes.HasPrefix(p, sipVersion) && p[7] == ' ' {
		return shapeSIPReply
	}
	known := false
	for _, m := range methods {
		if bytes.HasPrefix(p, m) {
			known = true
			break
		}
	}
	if !known {
		return shapeNone
	}
	line := p[:min(len(p), hdrWindow)]
	end := bytes.IndexByte(line, '\n')
	if end < 0 {
		return shapeNone
	}
	line = bytes.TrimRight(line[:end], "\r")
	sp := bytes.LastIndexByte(line, ' ')
	if sp < 0 {
		return shapeNone
	}
	switch v := line[sp+1:]; {
	case bytes.HasPrefix(v, httpVersion) && len(v) == len(httpVersion)+1:
		return shapeHTTPRequest
	case bytes.Equal(v, sipVersion):
		return shapeSIPRequest
	}
	return shapeNone
}

// headerFacts is what one pass over a message's header lines found: the values it may keep (slices of the payload, never copied
// unless kept) and the marks of a forwarded message.
type headerFacts struct {
	userAgent, server []byte
	vias              int    // Via entries (each line, and each comma-separated value in one)
	viaHost           []byte // the sent-by host of the only Via
	forwarded         bool   // X-Forwarded-For or Forwarded (a request a proxy passed on)
	cached            bool   // X-Cache or Age (a reply a cache or proxy gave)
	bad               bool   // a header line without a name and colon
}

// eqFold compares a header name with a lower-case name, without allocating.
func eqFold(b []byte, lower string) bool {
	if len(b) != len(lower) {
		return false
	}
	for i := range len(b) {
		c := b[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != lower[i] {
			return false
		}
	}
	return true
}

// readHeaderLines reads the header lines after the first line, up to the empty line or the end of the window. sip: the compact Via
// name "v" counts too.
func readHeaderLines(p []byte, sip bool) headerFacts {
	var h headerFacts
	p = p[:min(len(p), hdrWindow)]
	i := bytes.IndexByte(p, '\n')
	if i < 0 {
		return h
	}
	p = p[i+1:]
	for len(p) > 0 {
		j := bytes.IndexByte(p, '\n')
		if j < 0 {
			break // a line the window or the segment cut: its value may be cut too, so it is not read
		}
		line := p[:j]
		p = p[j+1:]
		line = bytes.TrimRight(line, "\r")
		if len(line) == 0 {
			break // the end of the headers
		}
		if line[0] == ' ' || line[0] == '\t' {
			continue // an obsolete folded continuation: not read
		}
		c := bytes.IndexByte(line, ':')
		if c <= 0 {
			h.bad = true
			continue
		}
		name, value := bytes.TrimRight(line[:c], " \t"), bytes.TrimSpace(line[c+1:])
		if hasControl(value) {
			value = nil // a bare CR (or another control) inside a value would join the next header into it: no value
		}
		switch {
		case eqFold(name, "user-agent"):
			if h.userAgent == nil && value != nil {
				h.userAgent = value
			}
		case eqFold(name, "server"):
			if h.server == nil && value != nil {
				h.server = value
			}
		case eqFold(name, "via"), sip && eqFold(name, "v"):
			n := 1 + bytes.Count(value, []byte(","))
			if h.vias == 0 && n == 1 {
				h.viaHost = sentBy(value)
			}
			h.vias += n
		case eqFold(name, "x-forwarded-for"), eqFold(name, "forwarded"):
			h.forwarded = true
		case eqFold(name, "x-cache"), eqFold(name, "age"):
			h.cached = true
		}
	}
	return h
}

// hasControl says v holds a control character other than a tab.
func hasControl(v []byte) bool {
	for _, c := range v {
		if c < 0x20 && c != '\t' || c == 0x7f {
			return true
		}
	}
	return false
}

// sentBy is the host of a SIP Via value ("SIP/2.0/UDP 192.168.10.23:5060;branch=z9hG4bK1"): the token after the protocol, up to a
// port, a parameter or a space.
func sentBy(v []byte) []byte {
	sp := bytes.IndexAny(v, " \t")
	if sp < 0 {
		return nil
	}
	host := bytes.TrimLeft(v[sp:], " \t")
	if end := bytes.IndexAny(host, ":; \t"); end >= 0 {
		host = host[:end]
	}
	return host
}

// binding is the MAC an on-link address was last heard from (an ARP sender, a DHCP ACK), and when two MACs claimed it.
type binding struct {
	m            mac
	at, conflict int64
}

// noteBinding records that on-link address a belongs to m at now. Another MAC for it within the TTL marks the address unreadable for
// the TTL (two machines, or one that forges). A full table forgets what is older than the TTL; with no room the address stays
// unbound (unreadable).
func (e *Engine) noteBinding(a netip.Addr, m mac, now time.Time) {
	if !e.span || !e.extract.Headers {
		return // the table serves the header reader only: off, nothing is kept or counted
	}
	a = a.Unmap()
	if !e.onLink(a) {
		return // a routed client is never bound to the router's MAC: only addresses of the box's own networks are bound
	}
	ns := now.UnixNano()
	b, ok := e.binds[a]
	if !ok && len(e.binds) >= maxBindings {
		if e.says.pruneDue("binds", now) {
			for k, v := range e.binds {
				if ns-v.at >= int64(bindTTL) && ns-v.conflict >= int64(bindTTL) {
					delete(e.binds, k)
				}
			}
		}
		if len(e.binds) >= maxBindings {
			return
		}
	}
	if ok && b.m != m && ns-b.at < int64(bindTTL) {
		b.conflict = ns
		e.drop("headers_conflict")
	}
	b.m, b.at = m, ns
	e.binds[a] = b
	e.noteMACAddr(m, a, now)
}

// macAddr is the on-link address a MAC was last bound to, and when it was last bound to another one (0: never).
type macAddr struct {
	a         netip.Addr
	at, multi int64
}

// noteMACAddr records that m was bound to on-link address a at now. A MAC bound to two addresses within the TTL carries more than
// one machine's traffic or answers for others (a Wi-Fi repeater in MAC-NAT mode, proxy ARP): nothing of it is read for the TTL.
func (e *Engine) noteMACAddr(m mac, a netip.Addr, now time.Time) {
	ns := now.UnixNano()
	x, ok := e.macAddrs[m]
	if !ok && len(e.macAddrs) >= maxBindings {
		if e.says.pruneDue("macaddrs", now) {
			for k, v := range e.macAddrs {
				if ns-v.at >= int64(bindTTL) && ns-v.multi >= int64(bindTTL) {
					delete(e.macAddrs, k)
				}
			}
		}
		if len(e.macAddrs) >= maxBindings {
			return // no room: not remembered, so read as one of many (multiAddr)
		}
	}
	if ok && x.a != a && ns-x.at < int64(bindTTL) {
		x.multi = ns
	}
	x.a, x.at = a, ns
	e.macAddrs[m] = x
}

// multiAddr says m was bound to two on-link addresses within the TTL, or cannot be told (not remembered).
func (e *Engine) multiAddr(m mac, now time.Time) bool {
	x, ok := e.macAddrs[m]
	return !ok || x.multi != 0 && now.UnixNano()-x.multi < int64(bindTTL)
}

// initialTTL says ttl is a common initial value (Linux and most devices 64, Windows 128, network gear 255, some stacks 32): a packet
// that a router or NAT forwarded arrives with one of them decremented.
func initialTTL(ttl uint8) bool { return ttl == 32 || ttl == 64 || ttl == 128 || ttl == 255 }

// bound says on-link address a is bound to m now, with no conflict within the TTL.
func (e *Engine) bound(a netip.Addr, m mac, now time.Time) bool {
	b, ok := e.binds[a.Unmap()]
	ns := now.UnixNano()
	return ok && b.m == m && ns-b.at < int64(bindTTL) && (b.conflict == 0 || ns-b.conflict >= int64(bindTTL))
}

// heldByOther says on-link address a was last heard, within the TTL, from a MAC other than m (an ARP sender, a DHCP ACK): a frame
// of m from a speaks for another machine. An address never bound says nothing either way.
func (e *Engine) heldByOther(a netip.Addr, m mac, now time.Time) bool {
	b, ok := e.binds[a.Unmap()]
	return ok && b.m != m && now.UnixNano()-b.at < int64(bindTTL)
}

// spendParse takes one parse of this second's budget.
func (e *Engine) spendParse(now time.Time) bool {
	if s := now.Unix(); s != e.hdrSec {
		e.hdrSec, e.hdrN = s, 0
	}
	if e.hdrN >= hdrPerSecond {
		e.drop("headers_budget")
		return false
	}
	e.hdrN++
	return true
}

// firstOfFlow says this is the first message of its direction of a TCP conversation the reader looks at, and marks it so. A
// conversation the flow table does not hold (flows off, the table full) is read every time, under the budget.
func (e *Engine) firstOfFlow(ip ipv4, sport, dport uint16) bool {
	k := flowKey{ip.src, ip.dst, sport, dport, ip.proto}
	c := e.convs[convOf(k)]
	if c == nil {
		return true
	}
	dir := 0
	if c.starter != k {
		dir = 1
	}
	if c.inspected[dir] {
		return false
	}
	c.inspected[dir] = true
	return true
}

// readHeaders reads one TCP segment's or SIP datagram's payload. The caller checked the switch, that the frame is a SPAN frame not
// addressed to the box, and the exclusion rules.
func (e *Engine) readHeaders(f frame, ip ipv4, sport, dport uint16, payload []byte, now time.Time) {
	sh := headerShape(payload)
	if sh == shapeNone || sh == shapeSIPReply { // a SIP response may be a far server's, forwarded by a proxy: never read
		return
	}
	if !f.src.usable() {
		return
	}
	// Who it is about: a reply's server only on the box's link and bound to the frame's MAC; a request's sender on the link and
	// bound, or of another network on the same wire under its own MAC (offLinkOwn: no router's).
	onLink := e.onLink(ip.src)
	if sh == shapeHTTPReply && !onLink {
		// counted, never read, and without the budget of the reads: once a conversation, so a bulk of internet replies costs one
		// pass over each first reply's headers and starves no read of the box's own network
		if (ip.proto != protoTCP || e.firstOfFlow(ip, sport, dport)) && readHeaderLines(payload, false).server != nil {
			e.drop("headers_server_offlink")
		}
		return
	}
	// a packet that a router or a NAT forwarded (a home router's SIP ALG, a second NAT router, a VM host) carries another machine's
	// text under the forwarder's MAC: its TTL is no initial value any more
	if !initialTTL(ip.ttl) {
		e.drop("headers_forwarded")
		return
	}
	switch {
	case onLink && !e.bound(ip.src, f.src, now), !onLink && !e.says.offLinkOwn(f.src, now):
		e.drop("headers_unbound")
		return
	case onLink && e.multiAddr(f.src, now):
		e.drop("headers_multi_ip")
		return
	}
	if ip.proto == protoTCP && !e.firstOfFlow(ip, sport, dport) {
		return
	}
	if !e.spendParse(now) {
		return
	}
	h := readHeaderLines(payload, sh == shapeSIPRequest)
	if h.bad {
		e.drop("malformed_http")
		return
	}
	switch sh {
	case shapeHTTPReply:
		if h.vias > 0 || h.cached {
			e.drop("headers_proxy")
			return
		}
		if h.server != nil && len(h.server) <= hdrValueBytes {
			e.say(now, f.src, observe.SaysHTTPServer, string(h.server))
		}
	case shapeHTTPRequest:
		if h.vias > 0 || h.forwarded {
			e.drop("headers_proxy")
			return
		}
		if h.userAgent != nil {
			if fam := uaFamily(h.userAgent); fam != "" {
				e.say(now, f.src, observe.SaysWebUA, fam)
			}
		}
	case shapeSIPRequest:
		// a request the sender wrote itself has exactly one Via, its own address as sent-by; a proxy adds its own Via
		if h.vias != 1 || !sameAddr(h.viaHost, ip.src) {
			e.drop("headers_proxy")
			return
		}
		if h.userAgent != nil && len(h.userAgent) <= hdrValueBytes {
			e.say(now, f.src, observe.SaysSIPUA, string(h.userAgent))
		}
	}
}

// sameAddr says host is the dotted form of a.
func sameAddr(host []byte, a netip.Addr) bool {
	var buf [16]byte
	return len(host) > 0 && bytes.Equal(host, a.Unmap().AppendTo(buf[:0]))
}
