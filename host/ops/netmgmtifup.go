package ops

import (
	"bytes"
	"errors"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/knt048/vedette/host/api"
)

// The ifupdown stanza of the management card (Debian's own installer, /etc/network/interfaces): read strictly, rendered back with
// new settings. Read-only here; the change itself is netmgmttool.go's.
//
// The host takes a card's stanza only in this shape, in readable files of /etc/network (the scan's own rules: no ifupdown2, no
// mapping, includes that stay inside /etc/network, no CR, no backslash in a line of the card): exactly one "iface <card> inet dhcp"
// or "iface <card> inet static" stanza whose option lines are only address, netmask, gateway, dns-nameservers and dns-search; any
// number of auto/allow-* lines naming the card (left as they are); an "iface <card> inet6" stanza in the same file, copied as it is
// into the trial; nothing else naming the card (an alias, a VLAN, a bridge or bond port, a hook of another stanza). A change
// replaces the inet stanza's own lines in place and keeps every other byte.

// ifupMgmtKeys are the option keys of the card's inet stanza the host reads and renders.
var ifupMgmtKeys = []string{"address", "netmask", "gateway", "dns-nameservers", "dns-search"}

// ifupMgmt is the management card's stanza as read.
type ifupMgmt struct {
	File   string // relative to /etc/network
	Raw    []byte
	Mgmt   NetplanMgmt
	DNS    []netip.Addr // the stanza's own dns-nameservers (Mgmt.DNS may come from /etc/resolv.conf instead)
	iface  ifupLine     // the inet stanza's iface line
	opts   []ifupLine   // its option lines (not comments or blank lines)
	inet6  []ifupLine   // the card's inet6 stanzas: iface line and option lines, in order
	indent string       // the indentation of the first option line ("\t" when there is none)
}

// ifupReason is a rule of the reader that does not hold: a NetShapes reason and its detail.
type ifupReason struct{ Reason, Detail string }

func ifupNo(reason, detail string) ifupReason { return ifupReason{reason, detail} }

// readIfupMgmt reads the card's stanza. The reason is "" when the host can carry the stanza; otherwise it names the first rule that
// does not hold (ifupdown_option with the key, card_role for the card named elsewhere, ifupdown when nothing readable sets it).
func (o *Ops) readIfupMgmt(card string) (ifupMgmt, ifupReason) {
	if !validIfaceName(card) {
		return ifupMgmt{}, ifupNo(api.NetShapeCardMismatch, "")
	}
	if l, done := o.ifupPreflight(); done {
		if l.Unscannable {
			return ifupMgmt{}, ifupNo(api.NetShapeIfupdownOption, "ifupdown2")
		}
		return ifupMgmt{}, ifupNo(api.NetShapeIfupdown, card)
	}
	root, err := os.OpenRoot(o.path(ifupDir))
	if err != nil {
		return ifupMgmt{}, ifupNo(api.NetShapeIfupdown, card)
	}
	defer func() { _ = root.Close() }()
	s := &ifupScan{root: root, card: card, seen: map[string]bool{ifupMain: true}, queue: []string{ifupMain}}
	var found *ifupMgmt
	for len(s.queue) > 0 {
		name := s.queue[0]
		s.queue = s.queue[1:]
		b, st := readNoFollow(root, name, maxIfupFile)
		switch {
		case st == fileAbsent:
			continue
		case st != fileOK:
			return ifupMgmt{}, ifupNo(api.NetShapeIfupdownOption, "an unreadable file")
		}
		m, has, why := readIfupMgmtFile(name, b, card)
		if why.Reason != "" {
			return ifupMgmt{}, why
		}
		if has {
			if found != nil {
				return ifupMgmt{}, ifupNo(api.NetShapeIfupdownOption, "two files")
			}
			found = &m
		}
		if r := ifupIncludes(s, name, b); r != "" {
			return ifupMgmt{}, ifupNo(api.NetShapeIfupdownOption, r)
		}
	}
	if found == nil || !found.iface.valid() {
		return ifupMgmt{}, ifupNo(api.NetShapeIfupdown, card)
	}
	return *found, ifupReason{}
}

func (l ifupLine) valid() bool { return l.Spaced != "" }

// ifupIncludes queues the files one file includes (the scan's own rules); a non-empty answer is why the configuration cannot be read.
func ifupIncludes(s *ifupScan, name string, b []byte) string {
	lines, ok := ifupLines(string(b))
	if !ok {
		return "a line that ends in a backslash"
	}
	for _, l := range lines {
		f := strings.Fields(l.Spaced)
		if l.Comment || len(f) == 0 {
			continue
		}
		var r ifupListing
		switch f[0] {
		case "source":
			r = s.sources(name, "", f[1:])
		case "source-directory":
			r = s.sourceDirs(name, "", f[1:])
		case "mapping":
			return "a mapping stanza"
		}
		if r.Listed {
			return "an include that leaves /etc/network"
		}
	}
	return ""
}

// readIfupMgmtFile reads one file for the card: has says the file holds the card's inet stanza; a reason says why it cannot be
// carried.
func readIfupMgmtFile(name string, b []byte, card string) (m ifupMgmt, has bool, why ifupReason) {
	if !bytes.Contains(b, []byte(card)) {
		return m, false, why
	}
	if bytes.IndexByte(b, '\r') >= 0 {
		return m, false, ifupNo(api.NetShapeIfupdownOption, "CR characters")
	}
	lines, ok := ifupLines(string(b))
	if !ok {
		return m, false, ifupNo(api.NetShapeIfupdownOption, "a line that ends in a backslash")
	}
	m = ifupMgmt{File: name, Raw: b, indent: "\t"}
	const (
		outside = iota
		inInet
		inInet6
	)
	in := outside
	for _, l := range lines {
		if l.Comment || strings.TrimSpace(l.Spaced) == "" {
			continue
		}
		f := strings.Fields(l.Spaced)
		names := hasWord(l.Spaced, card) || hasWord(l.Glued, card)
		if names && l.continued() {
			return m, false, ifupNo(api.NetShapeIfupdownOption, "a continued line")
		}
		first := f[0]
		stanza := slices.Contains(ifupStanzaWords, first) || strings.HasPrefix(first, "allow-")
		if stanza {
			in = outside
		}
		switch {
		case first == "source" || first == "source-directory":
			continue // an include (followed by ifupIncludes), whatever its path is called
		case (first == "auto" || strings.HasPrefix(first, "allow-")) && names:
			if !slices.Contains(f[1:], card) {
				return m, false, ifupNo(api.NetShapeCardRole, "")
			}
			continue // the card's start-up lines stay as they are
		case first == "iface" && len(f) >= 2 && f[1] == card:
			switch {
			case len(f) == 4 && f[2] == "inet" && (f[3] == "dhcp" || f[3] == "static"):
				if m.iface.valid() {
					return m, false, ifupNo(api.NetShapeIfupdownOption, "two inet stanzas")
				}
				m.iface, in, has = l, inInet, true
				m.Mgmt.Mode = map[string]string{"dhcp": api.NetModeDHCP, "static": api.NetModeStatic}[f[3]]
			case len(f) == 4 && f[2] == "inet6":
				m.inet6, in = append(m.inet6, l), inInet6
			case len(f) == 4 && f[2] == "inet":
				return m, false, ifupNo(api.NetShapeIfupdownOption, "inet "+printableName(f[3]))
			default:
				return m, false, ifupNo(api.NetShapeIfupdownOption, "iface")
			}
			continue
		case stanza && names:
			return m, false, ifupNo(api.NetShapeCardRole, "")
		case stanza:
			continue
		}
		switch in {
		case inInet:
			if !slices.Contains(ifupMgmtKeys, first) {
				return m, false, ifupNo(api.NetShapeIfupdownOption, clipText(printableName(first), 64))
			}
			if l.continued() {
				return m, false, ifupNo(api.NetShapeIfupdownOption, "a continued line")
			}
			if len(m.opts) == 0 {
				m.indent = l.Spaced[:len(l.Spaced)-len(strings.TrimLeft(l.Spaced, " \t"))]
				if m.indent == "" {
					m.indent = "\t"
				}
			}
			m.opts = append(m.opts, l)
		case inInet6:
			if l.continued() {
				return m, false, ifupNo(api.NetShapeIfupdownOption, "a continued line")
			}
			m.inet6 = append(m.inet6, l)
		default:
			if names {
				return m, false, ifupNo(api.NetShapeCardRole, "")
			}
		}
	}
	if !has {
		if len(m.inet6) > 0 {
			return m, false, ifupNo(api.NetShapeIfupdownOption, "inet6 only")
		}
		return m, false, why
	}
	m.Mgmt.Iface = card
	if r := m.readOptions(); r.Reason != "" {
		return m, false, r
	}
	return m, true, why
}

// readOptions reads the inet stanza's option lines into Mgmt (and DNS).
func (m *ifupMgmt) readOptions() ifupReason {
	var addr, mask string
	seen := map[string]bool{}
	for _, l := range m.opts {
		f := strings.Fields(l.Spaced)
		k, vals := f[0], f[1:]
		if seen[k] || len(vals) == 0 {
			return ifupNo(api.NetShapeIfupdownOption, k)
		}
		seen[k] = true
		switch k {
		case "address":
			if len(vals) != 1 {
				return ifupNo(api.NetShapeIfupdownOption, k)
			}
			addr = vals[0]
		case "netmask":
			if len(vals) != 1 {
				return ifupNo(api.NetShapeIfupdownOption, k)
			}
			mask = vals[0]
		case "gateway":
			g, err := netip.ParseAddr(vals[0])
			if err != nil || len(vals) != 1 || !g.Is4() {
				return ifupNo(api.NetShapeIfupdownOption, k)
			}
			m.Mgmt.Gateway = g
		case "dns-nameservers":
			for _, v := range vals {
				a, err := netip.ParseAddr(v)
				if err != nil {
					return ifupNo(api.NetShapeIfupdownOption, k)
				}
				m.DNS = append(m.DNS, a)
			}
		case "dns-search":
			m.Mgmt.Search = vals
		}
	}
	if m.Mgmt.Mode == api.NetModeDHCP {
		if addr != "" || mask != "" || m.Mgmt.Gateway.IsValid() {
			return ifupNo(api.NetShapeIfupdownOption, "address")
		}
	} else {
		p, ok := ifupPrefix(addr, mask)
		if !ok {
			return ifupNo(api.NetShapeIfupdownOption, "address")
		}
		m.Mgmt.Address = p
	}
	m.Mgmt.DNS = slices.Clone(m.DNS)
	if err := (NetplanConfig{Mgmt: m.Mgmt}).validate(); err != nil {
		var fe *fieldError
		if errors.As(err, &fe) {
			switch fe.Field {
			case "mgmt.gateway":
				return ifupNo(api.NetShapeIfupdownOption, "gateway")
			case "mgmt.dns":
				return ifupNo(api.NetShapeIfupdownOption, "dns-nameservers")
			case "mgmt.search":
				return ifupNo(api.NetShapeIfupdownOption, "dns-search")
			}
		}
		return ifupNo(api.NetShapeIfupdownOption, "address")
	}
	return ifupReason{}
}

// ifupPrefix reads "address a.b.c.d/n", or "address a.b.c.d" with "netmask" as a dotted mask or a prefix length.
func ifupPrefix(addr, mask string) (netip.Prefix, bool) {
	if strings.Contains(addr, "/") {
		p, err := netip.ParsePrefix(addr)
		return p, err == nil && mask == "" && p.Addr().Is4()
	}
	a, err := netip.ParseAddr(addr)
	if err != nil || !a.Is4() || mask == "" {
		return netip.Prefix{}, false
	}
	bits := -1
	if n, err := strconv.Atoi(mask); err == nil && n >= 0 && n <= 32 && strconv.Itoa(n) == mask {
		bits = n
	} else if mk, err := netip.ParseAddr(mask); err == nil && mk.Is4() {
		v := ipv4Num(mk)
		ones := 0
		for v&(1<<31) != 0 {
			ones++
			v <<= 1
		}
		if v == 0 {
			bits = ones
		}
	}
	if bits < 0 {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(a, bits), true
}

// renderIfupInet is the card's inet stanza for m: the iface line and the option lines with indent. dns are the servers to write
// (the stanza's own when the box has no resolver hook); the search domains are m's.
func renderIfupInet(m NetplanMgmt, dns []netip.Addr, indent string) []string {
	if m.Mode == api.NetModeDHCP {
		out := []string{"iface " + m.Iface + " inet dhcp"}
		if len(m.Search) > 0 {
			out = append(out, indent+"dns-search "+strings.Join(m.Search, " "))
		}
		return out
	}
	out := []string{"iface " + m.Iface + " inet static", indent + "address " + m.Address.String()}
	if m.Gateway.IsValid() {
		out = append(out, indent+"gateway "+m.Gateway.String())
	}
	if len(dns) > 0 {
		out = append(out, indent+"dns-nameservers "+strings.Join(addrStrings(dns), " "))
	}
	if len(m.Search) > 0 {
		out = append(out, indent+"dns-search "+strings.Join(m.Search, " "))
	}
	return out
}

// withInet is the file with the card's inet stanza replaced by lines: the iface line's place takes them, the old option lines go,
// every other byte (comments, blank lines, the inet6 stanza, the other cards) stays.
func (m ifupMgmt) withInet(lines []string) []byte {
	phys := strings.Split(string(m.Raw), "\n")
	drop := map[int]bool{}
	for _, l := range m.opts {
		for k := l.Start; k <= l.End; k++ {
			drop[k] = true
		}
	}
	out := make([]string, 0, len(phys)+len(lines))
	for i, p := range phys {
		switch {
		case i == m.iface.Start:
			out = append(out, lines...)
		case drop[i]:
		default:
			out = append(out, p)
		}
	}
	return []byte(strings.Join(out, "\n"))
}

// trialText is the interfaces file of a trial: the new inet stanza and the card's inet6 stanzas as they are, so the card comes up
// in every family it had. ifup reads it with -i for this card only.
func (m ifupMgmt) trialText(lines []string) []byte {
	phys := strings.Split(string(m.Raw), "\n")
	out := append([]string{"# Written by vedette-host: a network change that waits for confirmation."}, lines...)
	for _, l := range m.inet6 {
		out = append(out, phys[l.Start:l.End+1]...)
	}
	return []byte(strings.Join(out, "\n") + "\n")
}
