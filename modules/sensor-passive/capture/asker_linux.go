//go:build linux

package capture

import (
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"

	"golang.org/x/sys/unix"
)

// querySocket is the Asker of the sensor binary: a UDP socket bound to the discovery card's address and a port the kernel picks,
// sending on that card only (IP_MULTICAST_IF), one hop (TTL 1, also for the mDNS group: RFC 6762 asks 255 of responses only),
// never to itself (no loopback), with the smallest receive buffer: it is never read, the answers are read by the capture. It needs
// no capability. 224.0.0.251 is link-local: it needs no membership to be sent to.
type querySocket struct {
	fd   int
	port uint16
}

// OpenAsker opens the query socket on the named card's address.
func OpenAsker(card string, addr netip.Addr) (Asker, error) {
	ifc, err := net.InterfaceByName(card)
	if err != nil {
		return nil, fmt.Errorf("capture: interface %q: %w: %w", card, ErrNoInterface, err)
	}
	if ifc.Index < 1 || ifc.Index > math.MaxInt32 || !addr.Is4() {
		return nil, fmt.Errorf("capture: query socket on %q (%v): bad index or address", card, addr)
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("capture: open the query socket: %w", err)
	}
	fail := func(what string, err error) (Asker, error) {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("capture: query socket on %q: %s: %w", card, what, err)
	}
	if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 1); err != nil { // the kernel's minimum
		return fail("receive buffer", err)
	}
	if err := unix.Bind(fd, &unix.SockaddrInet4{Addr: addr.As4()}); err != nil { // port 0: the kernel picks one
		return fail("bind", err)
	}
	if err := unix.SetsockoptIPMreqn(fd, unix.IPPROTO_IP, unix.IP_MULTICAST_IF, &unix.IPMreqn{Address: addr.As4(), Ifindex: int32(ifc.Index)}); err != nil {
		return fail("multicast card", err)
	}
	if err := unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_MULTICAST_TTL, 1); err != nil {
		return fail("multicast hops", err)
	}
	if err := unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_MULTICAST_LOOP, 0); err != nil {
		return fail("multicast loopback", err)
	}
	sa, err := unix.Getsockname(fd)
	if err != nil {
		return fail("port", err)
	}
	in4, ok := sa.(*unix.SockaddrInet4)
	if !ok || in4.Port < 1 || in4.Port > math.MaxUint16 {
		return fail("port", errors.New("no IPv4 port"))
	}
	return &querySocket{fd: fd, port: uint16(in4.Port)}, nil
}

// Port implements Asker.
func (q *querySocket) Port() uint16 { return q.port }

// Ask implements Asker. The sends of the module: one call per question, each the question's constant (a Probe with its random
// MessageID end, the SADP inquiry with its random Uuid end: stamp) to the question's group address and port, all written in the
// call itself so that nothing can change them (INV-1; TestContract_INV1_OnlyMembershipAndQuestionsAreSent checks these calls word
// for word against its table). Nothing is sent as a broadcast: the socket has no SO_BROADCAST.
func (q *querySocket) Ask(which Question, id ProbeID) error {
	switch which {
	case QSSDP:
		return unix.Sendto(q.fd, []byte(searchMessage), 0, &unix.SockaddrInet4{Port: 1900, Addr: [4]byte{239, 255, 255, 250}})
	case QWSD:
		return unix.Sendto(q.fd, stamp(probeMessage, id), 0, &unix.SockaddrInet4{Port: 3702, Addr: [4]byte{239, 255, 255, 250}})
	case QWSDDevice:
		return unix.Sendto(q.fd, stamp(probeDeviceMessage, id), 0, &unix.SockaddrInet4{Port: 3702, Addr: [4]byte{239, 255, 255, 250}})
	case QWSDONVIF:
		return unix.Sendto(q.fd, stamp(probeONVIFMessage, id), 0, &unix.SockaddrInet4{Port: 3702, Addr: [4]byte{239, 255, 255, 250}})
	case QMDNS:
		return unix.Sendto(q.fd, []byte(mdnsMessage), 0, &unix.SockaddrInet4{Port: 5353, Addr: [4]byte{224, 0, 0, 251}})
	case QSADP:
		return unix.Sendto(q.fd, stamp(sadpMessage, id), 0, &unix.SockaddrInet4{Port: 37020, Addr: [4]byte{239, 255, 255, 250}})
	}
	return fmt.Errorf("capture: no such question %d", which)
}

// Close implements Asker.
func (q *querySocket) Close() error { return unix.Close(q.fd) }
