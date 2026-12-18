//go:build linux

package linkclass

import (
	"encoding/binary"
	"errors"
	"fmt"

	"syscall"
)

// SystemNetlink reads the kernel's link list with one RTM_GETLINK dump: name, index, type, the kind (IFLA_INFO_KIND) and the
// master. It needs no capability (an unprivileged process may read links, as net.Interfaces does), sends nothing on any network
// and changes nothing: the request goes to the kernel only.
func SystemNetlink() ([]NetlinkLink, error) {
	rib, err := syscall.NetlinkRIB(syscall.RTM_GETLINK, syscall.AF_UNSPEC)
	if err != nil {
		return nil, fmt.Errorf("linkclass: link dump: %w", err)
	}
	msgs, err := syscall.ParseNetlinkMessage(rib)
	if err != nil {
		return nil, fmt.Errorf("linkclass: link dump: %w", err)
	}
	var out []NetlinkLink
	for i := range msgs {
		m := &msgs[i]
		if m.Header.Type != syscall.RTM_NEWLINK || len(m.Data) < syscall.SizeofIfInfomsg {
			continue
		}
		// struct ifinfomsg: family u8, pad u8, type u16, index i32, flags u32, change u32
		l := NetlinkLink{Type: binary.NativeEndian.Uint16(m.Data[2:4]), Index: int(int32(binary.NativeEndian.Uint32(m.Data[4:8])))} //nolint:gosec // the kernel's interface index is a positive int32
		attrs, err := syscall.ParseNetlinkRouteAttr(m)
		if err != nil {
			continue
		}
		for _, a := range attrs {
			switch a.Attr.Type & 0x3fff { // the nested and byte-order flags are in the top bits
			case syscall.IFLA_IFNAME:
				l.Name = cstring(a.Value)
			case syscall.IFLA_MASTER:
				if len(a.Value) >= 4 {
					l.Master = int(binary.NativeEndian.Uint32(a.Value))
				}
			case syscall.IFLA_LINKINFO:
				l.Kind = infoKind(a.Value)
			case iflaPermAddress:
				l.PermMAC = macText(a.Value)
			}
		}
		if l.Name != "" && l.Index > 0 {
			out = append(out, l)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("linkclass: the link dump holds no link")
	}
	return out, nil
}

// infoKind finds IFLA_INFO_KIND in the nested attributes of IFLA_LINKINFO.
func infoKind(b []byte) string {
	for len(b) >= 4 {
		n := int(binary.NativeEndian.Uint16(b[0:2]))
		typ := binary.NativeEndian.Uint16(b[2:4])
		if n < 4 || n > len(b) {
			return ""
		}
		if typ&0x3fff == iflaInfoKind { // the nested and byte-order flags are in the top bits
			return cstring(b[4:n])
		}
		adv := (n + 3) &^ 3
		if adv > len(b) {
			return ""
		}
		b = b[adv:]
	}
	return ""
}

func cstring(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}

// macText is a 6-byte Ethernet address in the kernel's attribute, printed as net.HardwareAddr does (lower-case hex pairs with
// colons; the package net is not imported here: this file only reads the kernel's link list); "" for any other length or all
// zeros (the kernel's answer for a card without a burned-in address).
func macText(b []byte) string {
	if len(b) != 6 || (b[0]|b[1]|b[2]|b[3]|b[4]|b[5]) == 0 {
		return ""
	}
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", b[0], b[1], b[2], b[3], b[4], b[5])
}

// iflaPermAddress is IFLA_PERM_ADDRESS of linux/if_link.h (54, kernel 5.6+); package syscall predates it.
const iflaPermAddress = 54

// iflaInfoKind is IFLA_INFO_KIND of linux/if_link.h (package syscall names only the top-level IFLA_* attributes).
const iflaInfoKind = 1
