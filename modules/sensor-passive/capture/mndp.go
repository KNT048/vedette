package capture

import (
	"encoding/binary"
	"net/netip"
	"regexp"
)

// MNDP (MikroTik Neighbor Discovery Protocol) is a UDP broadcast to port 5678 a RouterOS device sends from each interface: a
// 4-byte header (2 unknown, 2 sequence), then TLVs of type (2), length (2, the value only) and value. Every value is what the
// sender chose (untrusted, INV-4).
const (
	mndpPort    = 5678
	maxMNDP     = 1500
	maxMNDPTLVs = 64
)

// The MNDP TLVs read.
const (
	mndpMAC      = 1
	mndpIdentity = 5
	mndpVersion  = 7
	mndpBoard    = 12
	mndpIPv4     = 17
)

type mndpFrame struct {
	mac      mac // TLV 1: the MAC of the interface it was sent from
	hasMAC   bool
	identity string     // TLV 5, printable text
	version  string     // TLV 7, printable text ("7.25.2 2026-11-20 11:11:10")
	board    string     // TLV 12, when it has the shape of a board name ("RB760iGS")
	ipv4     netip.Addr // TLV 17, when it is a unicast address
}

// boardRE is what a RouterOS board name looks like: "RB760iGS", "CRS326-24G-2S+", "L009UiGS", "CCR2004-1G-12S+2XS".
var boardRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+-]{1,39}$`)

// parseMNDP reads an MNDP announcement. A TLV that overruns the datagram makes it malformed; a value of the wrong size or shape is
// left out.
func parseMNDP(b []byte) (mndpFrame, error) {
	var f mndpFrame
	if len(b) > maxMNDP {
		return f, malformed("mndp: too long")
	}
	if len(b) < 4 {
		return f, malformed("mndp: short header")
	}
	n := 0
	for i := 4; i < len(b); n++ {
		if n >= maxMNDPTLVs {
			return mndpFrame{}, malformed("mndp: too many TLVs")
		}
		if i+4 > len(b) {
			return mndpFrame{}, malformed("mndp: TLV header cut")
		}
		typ, l := binary.BigEndian.Uint16(b[i:i+2]), int(binary.BigEndian.Uint16(b[i+2:i+4]))
		if i+4+l > len(b) {
			return mndpFrame{}, malformed("mndp: TLV overruns the datagram")
		}
		v := b[i+4 : i+4+l]
		i += 4 + l
		switch typ {
		case mndpMAC:
			if l == 6 {
				copy(f.mac[:], v)
				f.hasMAC = true
			}
		case mndpIdentity:
			f.identity, _ = cleanText(string(v), 255)
		case mndpVersion:
			f.version, _ = cleanText(string(v), 255)
		case mndpBoard:
			if boardRE.Match(v) {
				f.board = string(v)
			}
		case mndpIPv4:
			if l == 4 {
				if a := netip.AddrFrom4([4]byte(v)); UnicastIP(a) {
					f.ipv4 = a
				}
			}
		}
	}
	return f, nil
}
