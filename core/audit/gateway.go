package audit

import (
	"bufio"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
)

// ContainerGateway reports whether a is the gateway of this container's own network. A connection forwarded into the container
// (a published port through a userland proxy, rootless networking) shows that address instead of the client's, so a line with it
// does not say which machine acted. False outside a container, and for a container that shares the host's network (it has several
// interfaces, and its gateway is the real router).
func ContainerGateway(a netip.Addr) bool { return a.IsValid() && containerGateway() == a.Unmap() }

var containerGateway = sync.OnceValue(func() netip.Addr {
	if !exists("/run/.containerenv") && !exists("/.dockerenv") {
		return netip.Addr{}
	}
	ifs, err := net.Interfaces()
	if err != nil {
		return netip.Addr{}
	}
	n := 0
	for _, i := range ifs {
		if i.Flags&net.FlagLoopback == 0 && i.Flags&net.FlagUp != 0 {
			n++
		}
	}
	if n != 1 {
		return netip.Addr{}
	}
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return netip.Addr{}
	}
	defer func() { _ = f.Close() }()
	return defaultGateway(f)
})

func exists(path string) bool { _, err := os.Stat(path); return err == nil }

// defaultGateway reads the IPv4 default gateway from the text of /proc/net/route, where addresses are little-endian hex.
func defaultGateway(r io.Reader) netip.Addr {
	for s := bufio.NewScanner(r); s.Scan(); {
		f := strings.Fields(s.Text())
		if len(f) < 3 || f[1] != "00000000" {
			continue
		}
		v, err := strconv.ParseUint(f[2], 16, 32)
		if err != nil || v == 0 {
			continue
		}
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], uint32(v))
		return netip.AddrFrom4(b)
	}
	return netip.Addr{}
}
