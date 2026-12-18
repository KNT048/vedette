package capture

import (
	"encoding/binary"
	"net/netip"
	"strings"
)

const maxLLDPTLVs = 64

// LLDP capability bits (IEEE 802.1AB, system capabilities TLV).
const (
	lldpCapBridge    = 1 << 2
	lldpCapAP        = 1 << 3
	lldpCapRouter    = 1 << 4
	lldpCapTelephone = 1 << 5
)

type lldpFrame struct {
	chassisMAC  mac // set when the chassis ID is a MAC address (subtype 4)
	hasMAC      bool
	chassisName string // the chassis ID when it is locally assigned (subtype 7) and has the shape of a host name (Windows: the computer name)
	sysName     string
	sysDesc     string
	sysDescRaw  string     // TLV 6 as sent, its line breaks kept: the says text is cut by whole lines (observe.SaysLines)
	caps        uint16     // enabled capabilities
	mgmtIP      netip.Addr // the first management address (TLV 8) that is a unicast IPv4 address
}

// parseLLDP reads the TLVs of an LLDPDU. The first three must be chassis ID, port ID and TTL, as the
// standard demands; the frame ends at the End TLV.
func parseLLDP(b []byte) (lldpFrame, error) {
	var f lldpFrame
	for n, i := 0, 0; ; n++ {
		if n >= maxLLDPTLVs {
			return lldpFrame{}, malformed("lldp: too many TLVs")
		}
		if i+2 > len(b) {
			return lldpFrame{}, malformed("lldp: missing End TLV")
		}
		h := binary.BigEndian.Uint16(b[i : i+2])
		typ, l := int(h>>9), int(h&0x1ff)
		if i+2+l > len(b) {
			return lldpFrame{}, malformed("lldp: TLV overruns the frame")
		}
		v := b[i+2 : i+2+l]
		i += 2 + l
		if n < 3 && typ != n+1 {
			return lldpFrame{}, malformed("lldp: mandatory TLV order")
		}
		switch typ {
		case 0:
			if n < 3 {
				return lldpFrame{}, malformed("lldp: ends before the mandatory TLVs")
			}
			return f, nil
		case 1:
			switch {
			case l == 7 && v[0] == 4:
				copy(f.chassisMAC[:], v[1:7])
				f.hasMAC = true
			case l >= 2 && v[0] == 7 && hostnameOK(string(v[1:])):
				f.chassisName = string(v[1:])
			}
		case 5:
			if s, ok := cleanText(string(v), 255); ok {
				f.sysName = s
			}
		case 6:
			f.sysDescRaw = string(v) // at most 511 bytes (the TLV's length field)
			// Cisco and others write the description on several lines: the line breaks become spaces, any other
			// control character still refuses the value.
			if s, ok := cleanText(strings.NewReplacer("\r\n", " ", "\n", " ", "\r", " ").Replace(string(v)), 255); ok {
				f.sysDesc = s
			}
		case 7:
			if l == 4 {
				f.caps = binary.BigEndian.Uint16(v[2:4])
			}
		case 8:
			// address string length (1, = 1 + the address), address subtype (IANA address family: 1 IPv4), the address, then the
			// interface numbering and an OID, which are not read. Only the first unicast IPv4 address counts.
			if !f.mgmtIP.IsValid() && l >= 6 && v[0] == 5 && v[1] == 1 {
				if a := netip.AddrFrom4([4]byte(v[2:6])); UnicastIP(a) {
					f.mgmtIP = a
				}
			}
		}
	}
}
