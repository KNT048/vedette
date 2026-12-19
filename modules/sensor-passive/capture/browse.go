package capture

import (
	"bytes"
	"encoding/binary"
	"net/netip"
)

// A Windows computer announces itself to the network's browse list every few minutes: a NetBIOS datagram (UDP 138) carrying an
// SMB Transaction to the mailslot \MAILSLOT\BROWSE, whose body is a host announcement (MS-BRWS 2.2.1: opcode, update count,
// periodicity, the 16-byte server name, OS major and minor version, server type, browser version, signature, comment). Everything
// in it is what the sender chose (untrusted, INV-4).
const (
	browsePort   = 138
	maxBrowse    = 1024
	maxNBLabels  = 8 // labels of one NetBIOS name (the encoded name and its scope)
	browseMinLen = 32
)

// The two browse messages that announce the sender itself.
const (
	browseHostAnnouncement        = 0x01
	browseLocalMasterAnnouncement = 0x0f
)

// Server type bits (MS-RAP 5.1.1): a Windows NT machine sets svTypeNT; Samba on Unix sets svTypeServerUnix as well. A Windows
// server sets svTypeServerNT, a domain controller svTypeDomainCtrl, a backup domain controller svTypeDomainBakCtrl.
const (
	svTypeDomainCtrl    = 0x00000008
	svTypeDomainBakCtrl = 0x00000010
	svTypeServerUnix    = 0x00000800
	svTypeNT            = 0x00001000
	svTypeServerNT      = 0x00008000
)

var browseMailslot = []byte(`\MAILSLOT\BROWSE`)

type browseAnnouncement struct {
	name         string // the server name, when it has the shape of a host name
	osMajor      byte
	osMinor      byte
	serverType   uint32
	datagramFrom netip.Addr // the source address the NetBIOS datagram header names
}

// windows reports whether the announcement is from Windows: an NT machine that is not Samba, with an NT version (5.0 and later).
func (a browseAnnouncement) windows() bool {
	return a.serverType&svTypeNT != 0 && a.serverType&svTypeServerUnix == 0 && a.osMajor >= 5 && a.osMajor <= 10
}

// windowsKind is the type a Windows announcement says (windows): "server" when it sets the NT Server, domain controller or backup
// domain controller bit, else "pc"; "" when it is not Windows. A hint below every other type (ConfWindowsKind, inventory INV-69).
func (a browseAnnouncement) windowsKind() string {
	switch {
	case !a.windows():
		return ""
	case a.serverType&(svTypeServerNT|svTypeDomainCtrl|svTypeDomainBakCtrl) != 0:
		return "server"
	}
	return "pc"
}

// parseBrowse reads a host announcement or a local master announcement from a NetBIOS datagram. Any other datagram is errIgnore;
// one that is cut or whose offsets point outside it is malformed.
func parseBrowse(b []byte) (browseAnnouncement, error) {
	var a browseAnnouncement
	if len(b) > maxBrowse {
		return a, malformed("browse: too long")
	}
	// NetBIOS datagram header (RFC 1002 4.4.1): type, flags, id, source IP, source port, length, offset; then two names.
	if len(b) < 14 {
		return a, malformed("browse: short datagram header")
	}
	if b[0] != 0x10 && b[0] != 0x11 && b[0] != 0x12 { // direct unique, direct group, broadcast datagram
		return a, errIgnore
	}
	a.datagramFrom = netip.AddrFrom4([4]byte(b[4:8]))
	i := 14
	for range 2 { // the source and destination names
		var ok bool
		if i, ok = skipNBName(b, i); !ok {
			return browseAnnouncement{}, malformed("browse: NetBIOS name")
		}
	}
	smb := b[i:]
	// SMB header (32 bytes), Transaction request (command 0x25): the word count, the words, the byte count, the mailslot name.
	if len(smb) < 33 {
		return browseAnnouncement{}, malformed("browse: short SMB header")
	}
	if !bytes.Equal(smb[0:4], []byte{0xff, 'S', 'M', 'B'}) || smb[4] != 0x25 {
		return browseAnnouncement{}, errIgnore
	}
	wc := int(smb[32])
	words := 33
	if wc < 14 || words+2*wc+2 > len(smb) {
		return browseAnnouncement{}, malformed("browse: transaction words")
	}
	w := func(k int) int { return int(binary.LittleEndian.Uint16(smb[words+2*k:])) }
	dataCount, dataOff := w(11), w(12)
	name := smb[words+2*wc+2:]
	end := bytes.IndexByte(name, 0)
	if end < 0 || !bytes.EqualFold(name[:end], browseMailslot) {
		return browseAnnouncement{}, errIgnore
	}
	if dataOff < words+2*wc+2 || dataOff+dataCount > len(smb) {
		return browseAnnouncement{}, malformed("browse: data offset")
	}
	msg := smb[dataOff : dataOff+dataCount]
	if len(msg) < 1 || (msg[0] != browseHostAnnouncement && msg[0] != browseLocalMasterAnnouncement) {
		return browseAnnouncement{}, errIgnore
	}
	if len(msg) < browseMinLen {
		return browseAnnouncement{}, malformed("browse: short announcement")
	}
	server := msg[6:22]
	if k := bytes.IndexByte(server, 0); k >= 0 {
		server = server[:k]
	}
	if s := string(server); hostnameOK(s) {
		a.name = s
	}
	a.osMajor, a.osMinor = msg[22], msg[23]
	a.serverType = binary.LittleEndian.Uint32(msg[24:28])
	return a, nil
}

// skipNBName steps over a NetBIOS name in its encoded form (RFC 1002 4.1: length-prefixed labels ending in a zero length) that
// starts at b[i], returning the index after it.
func skipNBName(b []byte, i int) (int, bool) {
	for range maxNBLabels {
		if i >= len(b) {
			return 0, false
		}
		l := int(b[i])
		if l == 0 {
			return i + 1, true
		}
		if l > 63 || i+1+l > len(b) {
			return 0, false
		}
		i += 1 + l
	}
	return 0, false
}
