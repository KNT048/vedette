package capture

import (
	"encoding/binary"
	"net/netip"
	"regexp"
	"strings"
)

// Ubiquiti discovery (UDP 10001): a UniFi device that no controller manages announces itself unasked about every 10 seconds, a
// version 2 packet (version 2, command 0x06, a 16-bit length, then type/16-bit length/value records) broadcast to
// 255.255.255.255:10001 from an ephemeral port. The sensor only listens: it sends no Ubiquiti question (the version 1 answer of a
// real access point described another component's firmware, and the version 2 question drew no answer). The layout is described
// from a real access point's announcement (U6-Lite, firmware 6.7.57); no code of any dissector or tool was used.

const ubntPort = 10001

// The records read; every other type is stepped over.
const (
	ubntMAC      = 0x01 // the device's MAC
	ubntMACIP    = 0x02 // a MAC and an IPv4 address of the device, one record per address
	ubntFirmware = 0x03 // the firmware image name: BZ.mt7621_6.7.57+15670.260722.0519
	ubntName     = 0x0b // the host name, which the owner or the controller may set; by default the model's name (U6-Lite)
	ubntPlatform = 0x0c // the short model code (UAL6)
	ubntModel    = 0x15 // the short model code again (UAL6)
	ubntVersion  = 0x16 // the firmware version: 6.7.57.15670
)

// Bounds of an announcement: a real one is 343 bytes and 38 records.
const (
	maxUbntLen   = 1500
	maxUbntTLVs  = 64
	maxUbntPairs = 8
	maxUbntText  = 128
)

type ubntPair struct {
	mac mac
	ip  netip.Addr
}

// ubntAnnounce is what parseUbnt keeps of an announcement: the addresses as stated, the texts as sent, not yet checked.
type ubntAnnounce struct {
	mac                                      mac
	hasMAC                                   bool
	pairs                                    []ubntPair
	firmware, name, platform, model, version string
}

// parseUbnt reads a version 2 announcement. A packet of another version or command (a version 1 question or answer, a version 2
// question) is errIgnore. The length must be the packet's; each record must fit in what is left; at most maxUbntTLVs records, of
// which at most maxUbntPairs MAC and address pairs; a MAC record of another length than 6 or a pair of another length than 10,
// a text record longer than maxUbntText, or a MAC or text record twice is malformed.
func parseUbnt(b []byte) (ubntAnnounce, error) {
	var a ubntAnnounce
	if len(b) < 4 {
		return a, malformed("ubnt: short header")
	}
	if b[0] != 2 || b[1] != 6 {
		return a, errIgnore
	}
	if len(b) > maxUbntLen || int(binary.BigEndian.Uint16(b[2:4])) != len(b)-4 {
		return a, malformed("ubnt: length")
	}
	texts := map[byte]*string{ubntFirmware: &a.firmware, ubntName: &a.name, ubntPlatform: &a.platform, ubntModel: &a.model, ubntVersion: &a.version}
	seen := map[byte]bool{}
	b = b[4:]
	for n := 0; len(b) > 0; n++ {
		if n >= maxUbntTLVs {
			return a, malformed("ubnt: too many records")
		}
		if len(b) < 3 {
			return a, malformed("ubnt: short record")
		}
		t, l := b[0], int(binary.BigEndian.Uint16(b[1:3]))
		if l > len(b)-3 {
			return a, malformed("ubnt: record length")
		}
		v := b[3 : 3+l]
		b = b[3+l:]
		switch t {
		case ubntMAC:
			if l != 6 || a.hasMAC {
				return a, malformed("ubnt: MAC record")
			}
			a.mac, a.hasMAC = mac(v), true
		case ubntMACIP:
			if l != 10 || len(a.pairs) >= maxUbntPairs {
				return a, malformed("ubnt: address record")
			}
			a.pairs = append(a.pairs, ubntPair{mac(v[:6]), netip.AddrFrom4([4]byte(v[6:10]))})
		case ubntFirmware, ubntName, ubntPlatform, ubntModel, ubntVersion:
			if l > maxUbntText || seen[t] {
				return a, malformed("ubnt: text record")
			}
			seen[t] = true
			*texts[t] = string(v)
		}
	}
	return a, nil
}

// states says whether the announcement is the sender's own: its MAC record is the frame's source and one of its address records
// names that MAC with the packet's source address.
func (a ubntAnnounce) states(src mac, ip netip.Addr) bool {
	if !a.hasMAC || a.mac != src {
		return false
	}
	for _, p := range a.pairs {
		if p.mac == src && p.ip == ip {
			return true
		}
	}
	return false
}

var (
	// ubntFirmwareRe is the UniFi access point firmware's image name: BZ.<chip>_<version>+<build>.<yymmdd>.<hhmm>. BZ is the
	// access point line (switches and gateways have other prefixes).
	ubntFirmwareRe = regexp.MustCompile(`^BZ\.[a-z0-9]{2,16}_(\d{1,2}\.\d{1,2}\.\d{1,3})\+(\d{1,6})\.\d{6}\.\d{4}$`)
	// ubntCodeRe is a short model code (UAL6).
	ubntCodeRe = regexp.MustCompile(`^[A-Z0-9][A-Za-z0-9-]{1,23}$`)
)

// ubntDefaultNames are the default names of the models whose announcement was captured, by short model code: the name a device
// announces until its owner or a controller renames it. A closed list, because owners often keep the model as a prefix of their
// own names (U6-Kitchen, UAP-Lobby-01): a name of that form is the owner's, not the model. A new row needs a capture.
var ubntDefaultNames = map[string]string{
	"UAL6": "U6-Lite",
}

// ubntFacts are the kind, model, OS and host name an announcement states. OS: the firmware, only from the access point layout,
// and only when a version record, if any, says the same version; it makes the kind an access point. Model: the short code when
// both code records agree (UAL6), or the model's name when the name record is that code's default name (ubntDefaultNames). Host
// name: the name record when it is not that default name and is a host name.
func ubntFacts(a ubntAnnounce) (kind, model, os, hostname string) {
	if v := ubntFirmwareRe.FindStringSubmatch(a.firmware); v != nil {
		if ver := v[1] + "." + v[2]; a.version == "" || a.version == ver {
			os, kind = "Ubiquiti UniFi AP firmware "+ver, "ap"
		}
	}
	if ubntCodeRe.MatchString(a.platform) && strings.ContainsAny(a.platform, "0123456789") && (a.model == "" || a.model == a.platform) {
		model = a.platform
		if d, ok := ubntDefaultNames[a.platform]; ok && a.name == d {
			return kind, d, os, ""
		}
	}
	if hostnameOK(a.name) {
		hostname = a.name
	}
	return kind, model, os, hostname
}
