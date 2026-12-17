package capture

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
)

// WS-Discovery (OASIS WS-DD 1.1, and the 2005/04 draft Windows, ONVIF and Samba stacks still speak) messages the sensor reads: the
// Hello a device multicasts to 239.255.255.250:3702 when it joins the network, and the ProbeMatches a device unicasts to the box's
// query socket after a Probe (asker.go). Everything in one is chosen by whoever sent the datagram (untrusted, INV-4): the parser
// is bounded, strict about the namespaces, and refuses every XML feature a datagram has no use for.
const (
	wsdPort = 3702

	maxWSD         = 8192 // a datagram longer than this is not read
	maxWSDTokens   = 400
	maxWSDDepth    = 12
	maxWSDName     = 64
	maxWSDText     = 4096 // the text of one wanted element
	maxWSDMatches  = 8
	maxWSDTypes    = 16
	maxWSDTypeLen  = 128
	maxWSDScopes   = 32
	maxWSDScopeLen = 256
	maxWSDXAddrs   = 8
	maxWSDAddrLen  = 256
	maxWSDRelates  = 256

	nsSOAP12   = "http://www.w3.org/2003/05/soap-envelope"
	nsWSD2005  = "http://schemas.xmlsoap.org/ws/2005/04/discovery"
	nsWSD2009  = "http://docs.oasis-open.org/ws-dd/ns/discovery/2009/01"
	nsWSA2004  = "http://schemas.xmlsoap.org/ws/2004/08/addressing"
	nsWSA2005  = "http://www.w3.org/2005/08/addressing"
	wsaReplyRT = "/reply" // the default relationship type of RelatesTo ends this way in both addressing versions
)

type wsdKind uint8

const (
	wsdHello wsdKind = iota + 1
	wsdProbeMatch
)

// wsdMatch is what one Hello or ProbeMatch states about the device: its types (local names, "NetworkVideoTransmitter"), scopes
// and transport addresses.
type wsdMatch struct {
	types, scopes, xaddrs []string
	hasXAddrs             bool // it states transport addresses, kept in xaddrs or not (too long, past the bound)
}

type wsdMessage struct {
	kind      wsdKind
	relatesTo string // the RelatesTo header: the MessageID of the Probe this answers ("" for a Hello)
	matches   []wsdMatch
}

var xmlEncodingAttr = regexp.MustCompile(`(?i)\bencoding\s*=\s*["']([^"']*)["']`)

func wsdNS(space string) bool { return space == nsWSD2005 || space == nsWSD2009 }
func wsaNS(space string) bool { return space == nsWSA2004 || space == nsWSA2005 }

// parseWSD reads a Hello or a ProbeMatches. Bye, Probe, Resolve and every other message give errIgnore, as does a document in
// another encoding than UTF-8; a document that breaks a limit or a rule of the parser is malformed.
//
// encoding/xml does the tokenising behind pre-checks that remove what it would otherwise accept: no "<!" anywhere (DOCTYPE,
// ENTITY, CDATA and comments all start with it), "<?" only as the leading declaration, and no charset reader. The element tree is
// read by namespace URI and local name; the prefix a sender chose means nothing.
func parseWSD(b []byte) (wsdMessage, error) {
	if len(b) > maxWSD {
		return wsdMessage{}, malformed("wsd: too long") // a fragment never gets here (the Engine does not read fragmented WS-Discovery)
	}
	b = bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))
	if len(b) > 1 && (b[0] == 0xfe && b[1] == 0xff || b[0] == 0xff && b[1] == 0xfe || bytes.IndexByte(b[:min(len(b), 4)], 0) >= 0) {
		return wsdMessage{}, errIgnore // UTF-16 or UTF-32
	}
	b = bytes.TrimLeft(b, " \t\r\n")
	if len(b) == 0 || b[0] != '<' {
		return wsdMessage{}, malformed("wsd: not XML")
	}
	if bytes.Contains(b, []byte("<!")) {
		return wsdMessage{}, malformed("wsd: DOCTYPE, CDATA or comment")
	}
	if n := bytes.Count(b, []byte("<?")); n > 1 || n == 1 && !bytes.HasPrefix(b, []byte("<?xml")) {
		return wsdMessage{}, malformed("wsd: processing instruction")
	}
	if bytes.HasPrefix(b, []byte("<?xml")) {
		end := bytes.Index(b, []byte("?>"))
		if end < 0 {
			return wsdMessage{}, malformed("wsd: unterminated declaration")
		}
		if m := xmlEncodingAttr.FindSubmatch(b[:end]); m != nil && !strings.EqualFold(string(m[1]), "utf-8") {
			return wsdMessage{}, errIgnore
		}
	}
	d := xml.NewDecoder(bytes.NewReader(b))
	d.Strict = true
	var (
		p      wsdParse
		tokens int
	)
	for {
		tok, err := d.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return wsdMessage{}, malformed("wsd: xml")
		}
		if tokens++; tokens > maxWSDTokens {
			return wsdMessage{}, malformed("wsd: too many tokens")
		}
		switch t := tok.(type) {
		case xml.StartElement:
			err = p.start(t)
		case xml.EndElement:
			p.end()
		case xml.CharData:
			err = p.chars(t)
		case xml.ProcInst:
			if t.Target != "xml" || tokens != 1 {
				err = malformed("wsd: processing instruction")
			}
		default: // a comment or a directive: "<!" was refused above
			err = malformed("wsd: markup")
		}
		if err != nil {
			return wsdMessage{}, err
		}
		if p.ignore {
			return wsdMessage{}, errIgnore
		}
	}
	return p.result()
}

// wsdParse is the state of one parseWSD run: the open elements, and the wanted element whose text is being collected.
type wsdParse struct {
	path      []xml.Name
	text      *strings.Builder // the text of the wanted element that is open
	cur       *wsdMatch        // the Hello or ProbeMatch that is open
	msg       wsdMessage
	roots     int
	ignore    bool // the message is one this module does not read
	relatesOK bool // the RelatesTo being read has the default relationship type
}

// at says the element open at depth (1 is the root) is space:local.
func (p *wsdParse) at(depth int, space, local string) bool {
	return len(p.path) >= depth && p.path[depth-1].Space == space && p.path[depth-1].Local == local
}

// atWSD says the element open at depth is local in a WS-Discovery namespace.
func (p *wsdParse) atWSD(depth int, local string) bool {
	return len(p.path) >= depth && wsdNS(p.path[depth-1].Space) && p.path[depth-1].Local == local
}

// start follows the tree Envelope > Header > RelatesTo and Envelope > Body > Hello > (Types, Scopes, XAddrs), or Body > ProbeMatches >
// ProbeMatch > (Types, Scopes, XAddrs); everything else is walked past.
func (p *wsdParse) start(t xml.StartElement) error {
	if len(p.path) >= maxWSDDepth {
		return malformed("wsd: too deep")
	}
	if len(t.Name.Local) > maxWSDName || len(t.Name.Space) > maxWSDText {
		return malformed("wsd: name too long")
	}
	if len(p.path) == 0 {
		if p.roots++; p.roots > 1 {
			return malformed("wsd: second root")
		}
	}
	p.path = append(p.path, t.Name)
	n, name := len(p.path), t.Name
	switch {
	case n == 1: // SOAP 1.2 only: ONVIF, WSDAPI and wsdd all speak it
		p.ignore = name.Space != nsSOAP12 || name.Local != "Envelope"
	case n == 3 && p.at(2, nsSOAP12, "Body"):
		if p.msg.kind != 0 {
			return malformed("wsd: second message") // one message per datagram: a second would merge into the first's match
		}
		switch {
		case wsdNS(name.Space) && name.Local == "Hello":
			p.msg.kind = wsdHello
			p.msg.matches = append(p.msg.matches, wsdMatch{})
			p.cur = &p.msg.matches[0]
		case wsdNS(name.Space) && name.Local == "ProbeMatches":
			p.msg.kind = wsdProbeMatch
		default:
			p.ignore = true // Bye, Probe, Resolve, ResolveMatches, and whatever is not WS-Discovery
		}
	case n == 3 && p.at(2, nsSOAP12, "Header") && wsaNS(name.Space) && name.Local == "RelatesTo":
		p.relatesOK = true
		for _, a := range t.Attr {
			if a.Name.Local == "RelationshipType" && !strings.HasSuffix(a.Value, wsaReplyRT) {
				p.relatesOK = false // a relationship other than "reply" does not say this answers that Probe
			}
		}
		p.text = &strings.Builder{}
	case n == 4 && p.msg.kind == wsdProbeMatch && p.atWSD(3, "ProbeMatches") && wsdNS(name.Space) && name.Local == "ProbeMatch":
		if len(p.msg.matches) >= maxWSDMatches {
			return malformed("wsd: too many matches")
		}
		p.msg.matches = append(p.msg.matches, wsdMatch{})
		p.cur = &p.msg.matches[len(p.msg.matches)-1]
	case p.cur != nil && wsdNS(name.Space) && (n == 5 && p.msg.kind == wsdProbeMatch || n == 4 && p.msg.kind == wsdHello):
		switch name.Local {
		case "Types", "Scopes", "XAddrs":
			p.text = &strings.Builder{}
		}
	}
	return nil
}

func (p *wsdParse) chars(t xml.CharData) error {
	if p.text == nil {
		return nil
	}
	if p.text.Len()+len(t) > maxWSDText {
		return malformed("wsd: text too long")
	}
	p.text.Write(t)
	return nil
}

func (p *wsdParse) end() {
	n := len(p.path)
	last := p.path[n-1]
	if p.text != nil {
		s := strings.TrimSpace(p.text.String())
		switch {
		case wsaNS(last.Space) && last.Local == "RelatesTo":
			if p.relatesOK && len(s) <= maxWSDRelates {
				p.msg.relatesTo = s
			}
		case p.cur != nil:
			p.cur.add(last.Local, s)
		}
		p.text = nil
	}
	if p.cur != nil && (n == 4 && p.msg.kind == wsdProbeMatch || n == 3 && p.msg.kind == wsdHello) {
		p.cur = nil
	}
	p.path = p.path[:n-1]
}

// add stores the text of a Types, Scopes or XAddrs element. Over a bound: the rest is not kept (the datagram is already read, and
// a device that states more than the bound says nothing more we read).
func (m *wsdMatch) add(local, s string) {
	switch local {
	case "Types":
		for _, f := range strings.Fields(s) {
			if _, name, ok := strings.Cut(f, ":"); ok {
				f = name // a QName: the prefix is whatever the sender bound (or did not bind)
			}
			if len(m.types) < maxWSDTypes && len(f) <= maxWSDTypeLen {
				m.types = append(m.types, f)
			}
		}
	case "Scopes":
		for _, f := range strings.Fields(s) {
			if len(m.scopes) < maxWSDScopes && len(f) <= maxWSDScopeLen {
				m.scopes = append(m.scopes, f)
			}
		}
	case "XAddrs":
		for _, f := range strings.Fields(s) {
			m.hasXAddrs = true
			if len(m.xaddrs) < maxWSDXAddrs && len(f) <= maxWSDAddrLen {
				m.xaddrs = append(m.xaddrs, f)
			}
		}
	}
}

func (p *wsdParse) result() (wsdMessage, error) {
	if len(p.path) != 0 || p.roots == 0 {
		return wsdMessage{}, malformed("wsd: unfinished document")
	}
	if p.msg.kind == 0 {
		return wsdMessage{}, errIgnore
	}
	return p.msg, nil
}

// xaddrHost is the IPv4 address an XAddrs transport address names ("http://192.0.2.9:80/onvif/device_service"); false for any
// other form (a host name, IPv6, another scheme).
func xaddrHost(s string) (netip.Addr, bool) {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "http" && u.Scheme != "https" {
		return netip.Addr{}, false
	}
	a, err := netip.ParseAddr(u.Hostname())
	if err != nil || !a.Is4() {
		return netip.Addr{}, false
	}
	return a, true
}

// wsdFacts is what a verified Hello or ProbeMatch says about the device: its kind, from the types it states, and its model, from
// the ONVIF hardware scope (a free string the maker or installer chose, so a placeholder gives none). "" for what it does not say.
func wsdFacts(m wsdMatch) (kind, model string) {
	for _, t := range m.types {
		switch t {
		case "NetworkVideoTransmitter":
			kind = "camera"
		case "PrintDeviceType", "ScanDeviceType":
			if kind == "" {
				kind = "printer"
			}
		}
	}
	const hardware = "onvif://www.onvif.org/hardware/"
	for _, sc := range m.scopes {
		if len(sc) <= len(hardware) || !strings.EqualFold(sc[:len(hardware)], hardware) {
			continue
		}
		v, err := url.PathUnescape(sc[len(hardware):])
		if err != nil || strings.Contains(v, "/") {
			continue
		}
		if v, ok := cleanText(v, 100); ok && !placeholderModel(v) && hasDigit(v) {
			return kind, v
		}
	}
	return kind, ""
}

// placeholderWords are values installers leave in a model field, and an unconfigured stack publishes as is: they name no model.
var placeholderWords = map[string]bool{
	"model": true, "modelname": true, "unknown": true, "none": true, "null": true, "n/a": true, "default": true, "test": true,
	"ipc": true, "camera": true, "device": true, "hardware": true, "generic": true,
}

// placeholderModel says whether s is such a value, or too short to be a model.
func placeholderModel(s string) bool {
	return len(s) < 3 || placeholderWords[strings.ToLower(strings.TrimSpace(s))]
}

func hasDigit(s string) bool { return strings.ContainsAny(s, "0123456789") }
