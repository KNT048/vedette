package capture

import (
	"encoding/binary"
	"net/netip"
	"regexp"
	"strings"
)

// CDP (Cisco Discovery Protocol) is sent by Cisco gear and by other makers' devices that speak it too (MikroTik RouterOS, IP
// phones). The PDU after the LLC/SNAP header (decode.go): version (1 or 2), TTL, checksum (not checked), then TLVs of type (2),
// length (2, the 4 header bytes included) and value. Every value is free text the sender chose (untrusted, INV-4).
const (
	maxCDPTLVs  = 64
	maxCDPAddrs = 8 // addresses read from one address TLV
	maxCDPModel = 40
)

// The CDP TLVs read.
const (
	cdpDeviceID  = 0x0001
	cdpAddresses = 0x0002
	cdpVersion   = 0x0005
	cdpPlatform  = 0x0006
	cdpSysName   = 0x0014
	cdpMgmtAddrs = 0x0016
)

type cdpFrame struct {
	deviceID   string     // TLV 1: a host name, a serial or a name with a MAC in it, printable text
	sysName    string     // TLV 0x14, printable text
	version    string     // TLV 5, the line breaks made spaces
	versionRaw string     // TLV 5 as sent, its line breaks kept: the says text is cut by whole lines (observe.SaysLines)
	platform   string     // TLV 6, printable text
	addr       netip.Addr // the first unicast IPv4 address of TLV 2, else of TLV 0x16
}

// parseCDP reads a CDP PDU. A TLV that overruns the PDU or claims fewer than its own 4 header bytes makes the frame malformed;
// a value that is not printable text is left empty.
func parseCDP(b []byte) (cdpFrame, error) {
	var f cdpFrame
	if len(b) < 4 {
		return f, malformed("cdp: short header")
	}
	if b[0] != 1 && b[0] != 2 {
		return f, malformed("cdp: version")
	}
	var addrs, mgmt netip.Addr
	n := 0
	for i := 4; i < len(b); n++ {
		if n >= maxCDPTLVs {
			return cdpFrame{}, malformed("cdp: too many TLVs")
		}
		if i+4 > len(b) {
			return cdpFrame{}, malformed("cdp: TLV header cut")
		}
		typ, l := binary.BigEndian.Uint16(b[i:i+2]), int(binary.BigEndian.Uint16(b[i+2:i+4]))
		if l < 4 || i+l > len(b) {
			return cdpFrame{}, malformed("cdp: TLV length")
		}
		v := b[i+4 : i+l]
		i += l
		switch typ {
		case cdpDeviceID:
			f.deviceID, _ = cleanText(string(v), 255)
		case cdpSysName:
			f.sysName, _ = cleanText(string(v), 255)
		case cdpVersion:
			f.versionRaw = string(v)
			f.version, _ = cleanText(strings.NewReplacer("\r\n", " ", "\n", " ", "\r", " ").Replace(string(v)), 255)
		case cdpPlatform:
			f.platform, _ = cleanText(string(v), 255)
		case cdpAddresses:
			if !addrs.IsValid() {
				addrs = cdpIPv4(v)
			}
		case cdpMgmtAddrs:
			if !mgmt.IsValid() {
				mgmt = cdpIPv4(v)
			}
		}
	}
	f.addr = addrs
	if !f.addr.IsValid() {
		f.addr = mgmt
	}
	return f, nil
}

// cdpIPv4 is the first unicast IPv4 address of a CDP address list: a count (4), then per address the protocol type (1; 1 = NLPID),
// the protocol length (1), the protocol (NLPID 0xcc is IP), the address length (2) and the address. The walk stops at the first entry
// that does not fit; the zero Addr when no entry is an IPv4 address.
func cdpIPv4(v []byte) netip.Addr {
	if len(v) < 4 {
		return netip.Addr{}
	}
	count := binary.BigEndian.Uint32(v[0:4])
	i := 4
	for k := uint32(0); k < count && k < maxCDPAddrs; k++ {
		if i+2 > len(v) {
			break
		}
		ptype, plen := v[i], int(v[i+1])
		if i+2+plen+2 > len(v) {
			break
		}
		proto := v[i+2 : i+2+plen]
		alen := int(binary.BigEndian.Uint16(v[i+2+plen : i+4+plen]))
		start := i + 4 + plen
		if start+alen > len(v) {
			break
		}
		if ptype == 1 && plen == 1 && proto[0] == 0xcc && alen == 4 {
			if a := netip.AddrFrom4([4]byte(v[start : start+4])); UnicastIP(a) {
				return a
			}
		}
		i = start + alen
	}
	return netip.Addr{}
}

var (
	// cdpModelRE is what a platform must look like once "cisco " is cut: a model token or a few words of one ("WS-C3750X-48P",
	// "IP Phone 7975", "GXP1610").
	cdpModelRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+._/-]*(?: [A-Za-z0-9+._/-]+){0,3}$`)
	// A Grandstream phone writes its model and firmware: "GXP1610 1.0.4.152".
	cdpGrandstream = regexp.MustCompile(`^([A-Z]{2,5}[0-9]{2,5}[A-Z]{0,2}) ([0-9]{1,3}(?:\.[0-9]{1,4}){2,3})$`)
)

// cdpModel is the model a CDP platform names: the platform with a leading "cisco "/"Cisco " cut, when it looks like a model; "" for
// a MikroTik, whose platform is the brand the owner chose ("MikroTik", or a reseller's name), not the board.
func cdpModel(platform, vendor string) string {
	if vendor == vendorMikroTik {
		return ""
	}
	p := platform
	for _, pre := range []string{"cisco ", "Cisco "} {
		p = strings.TrimPrefix(p, pre)
	}
	if len(p) > maxCDPModel || !cdpModelRE.MatchString(p) {
		return ""
	}
	return p
}

// cdpOS is the OS a CDP software version states: a Cisco version reads as a system description (sysdesc.go, the same text as
// show version), and two other makers' layouts are read only for a MAC of that maker (the OUI table): MikroTik's "7.25.2
// 2026-11-20 11:11:10" is "RouterOS 7.25.2", and a Grandstream phone's "GXP1610 1.0.4.152" (the model it states as its platform,
// then its firmware) is "Grandstream GXP1610 firmware 1.0.4.152", the form the active scan writes for the firmware a Grandstream
// device states over SIP. model is the model a description of the Cisco layout names ("" when none).
func cdpOS(version, platform, vendor string) (model, os string) {
	switch {
	case vendor == vendorMikroTik:
		if v := routerOSVersion(version); v != "" {
			return "", "RouterOS " + v
		}
		return "", ""
	case strings.HasPrefix(vendor, vendorGrandstream):
		if m := cdpGrandstream.FindStringSubmatch(version); m != nil && m[1] == platform {
			return "", "Grandstream " + m[1] + " firmware " + m[2]
		}
		return "", ""
	}
	model, os, _ = sysDescLayout(version)
	return model, os
}
