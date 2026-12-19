package capture

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"time"

	"github.com/knt048/vedette/core/observe"
)

// IPv6 link messages (RFC 4861 neighbour discovery, RFC 2710 and 3810 multicast listener queries and reports). Every IPv6 host
// sends them on its own link when it brings an address up and when a router or querier asks (the querier itself every two
// minutes or so), so a device that speaks no IPv4 discovery
// protocol (or only once) is still heard. They say only that the frame's source MAC is a host on the box's link: the sensor
// reads no address from them (the inventory holds IPv4 addresses only).
const (
	etherIPv6 = 0x86dd

	protoICMPv6 = 58

	icmp6MLDQuery    = 130 // listener query, from the link's querier (a router or a switch)
	icmp6MLDReport   = 131 // MLDv1 listener report
	icmp6RouterSol   = 133
	icmp6RouterAdv   = 134
	icmp6NeighSol    = 135
	icmp6NeighAdv    = 136
	icmp6MLDv2Report = 143

	ndpOptSource = 1 // source link-layer address
	ndpOptTarget = 2 // target link-layer address

	maxIPv6ExtHeaders = 4 // extension headers walked before the ICMPv6 header; more and the packet is not read
	maxNDPOptions     = 16
)

// linkMessage is an IPv6 link message as the engine reads it: who sent it and the link-layer address it states for itself
// (none when it states none).
type linkMessage struct {
	typ    uint8
	src    netip.Addr
	lla    mac
	hasLLA bool
}

// parseIPv6Link reads an IPv6 packet carrying one of the link messages above. errIgnore: any other IPv6 packet (another
// protocol or ICMPv6 type, a fragment, a forwarded packet: a hop limit other than the one the message must carry, so a
// router's copy of another link's message is never read as a host of this one). errMalformed: the bytes are not what they say.
func parseIPv6Link(b []byte) (linkMessage, error) {
	if len(b) < 40 {
		return linkMessage{}, malformed("ipv6: short header")
	}
	if b[0]>>4 != 6 {
		return linkMessage{}, malformed("ipv6: version")
	}
	n := int(binary.BigEndian.Uint16(b[4:6]))
	if n > len(b)-40 { // a snapped or truncated capture: read what is there
		n = len(b) - 40
	}
	next, hop := b[6], b[7]
	src := netip.AddrFrom16([16]byte(b[8:24]))
	p := b[40 : 40+n]
	// hop-by-hop options (the router alert of a listener report) and destination options
	for i := 0; i < maxIPv6ExtHeaders && (next == 0 || next == 60); i++ {
		if len(p) < 8 {
			return linkMessage{}, malformed("ipv6: short extension header")
		}
		l := (int(p[1]) + 1) * 8
		if l > len(p) {
			return linkMessage{}, malformed("ipv6: extension header length")
		}
		next, p = p[0], p[l:]
	}
	if next != protoICMPv6 {
		return linkMessage{}, errIgnore // another protocol, a fragment, or more extension headers than walked
	}
	if len(p) < 4 {
		return linkMessage{}, malformed("icmpv6: short header")
	}
	m := linkMessage{typ: p[0], src: src}
	var opts []byte
	switch m.typ {
	case icmp6MLDQuery, icmp6MLDReport, icmp6MLDv2Report:
		// A query or a report is sent with hop limit 1 from a link-local address; a report also from the unspecified one while
		// the host has none yet (RFC 3590).
		if hop != 1 || (!src.IsLinkLocalUnicast() && !src.IsUnspecified()) {
			return linkMessage{}, errIgnore
		}
		return m, nil
	case icmp6RouterSol:
		if len(p) < 8 {
			return linkMessage{}, malformed("icmpv6: short router solicitation")
		}
		opts = p[8:]
	case icmp6RouterAdv:
		if !src.IsLinkLocalUnicast() { // a router advertises from its link-local address only
			return linkMessage{}, errIgnore
		}
		if len(p) < 16 {
			return linkMessage{}, malformed("icmpv6: short router advertisement")
		}
		opts = p[16:]
	case icmp6NeighSol, icmp6NeighAdv:
		if len(p) < 24 {
			return linkMessage{}, malformed("icmpv6: short neighbour message")
		}
		opts = p[24:]
	default:
		return linkMessage{}, errIgnore
	}
	// Neighbour discovery is sent with hop limit 255 and code 0; a router never forwards it with that hop limit, so the source
	// is on the link (RFC 4861 6.1, 7.1).
	if hop != 255 || p[1] != 0 || src.IsMulticast() || src.IsLoopback() {
		return linkMessage{}, errIgnore
	}
	want := uint8(ndpOptSource)
	if m.typ == icmp6NeighAdv {
		want = ndpOptTarget
	}
	for i := 0; len(opts) > 0; i++ {
		if i == maxNDPOptions || len(opts) < 2 || opts[1] == 0 || int(opts[1])*8 > len(opts) {
			return linkMessage{}, malformed("icmpv6: option")
		}
		l := int(opts[1]) * 8
		if opts[0] == want {
			if l != 8 || m.hasLLA { // Ethernet: one 8-byte option holding a 6-byte address, once
				return linkMessage{}, malformed("icmpv6: link-layer address option")
			}
			copy(m.lla[:], opts[2:8])
			m.hasLLA = true
		}
		opts = opts[l:]
	}
	return m, nil
}

// handleIPv6 reads a link message: its source MAC is a host of the box's link, reported as a device by its MAC alone (an
// IPv6-only device, or one heard only here, still reaches the inventory). The link-layer address a message states must be the
// frame's source (a proxy or a forged one is counted and dropped). No address rule can apply (the exclusion filters are IPv4),
// so a MAC an excluded IPv4 address was heard from (noteExcluded) is left out too.
func (e *Engine) handleIPv6(f frame, now time.Time) {
	m, err := parseIPv6Link(f.payload)
	if err != nil {
		if !errors.Is(err, errIgnore) {
			e.drop("malformed_ipv6")
		}
		return
	}
	if !f.src.usable() || e.own(f.src, netip.Addr{}) {
		return
	}
	if m.hasLLA && m.lla != f.src {
		e.drop("ndp_mac_mismatch")
		return
	}
	if _, ok := e.exMACs[f.src]; ok {
		e.drop("excluded")
		return
	}
	e.noteDevice(f.src, now)
	e.add(now, f.src, netip.Addr{}, observe.MAC, f.src.String(), ConfMACBinding)
}

// maxExcludedMACs bounds the MACs remembered as senders of excluded addresses; when full the memory starts again.
const maxExcludedMACs = 4096

// noteExcluded remembers that the host m sent from src, an address the exclusion filters leave out, so its IPv6 link messages
// (which carry no IPv4 address) are left out too.
func (e *Engine) noteExcluded(m mac, src netip.Addr, now time.Time) {
	if !m.usable() || !src.IsValid() || !e.filt.excludes(src, netip.Addr{}, 0, 0) {
		return
	}
	if len(e.exMACs) >= maxExcludedMACs {
		clear(e.exMACs)
	}
	e.exMACs[m] = now
}
