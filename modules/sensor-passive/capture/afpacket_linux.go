//go:build linux

package capture

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// ErrNoLiveCapture is returned by OpenLive where there is no AF_PACKET. On Linux it is never returned.
var ErrNoLiveCapture = errors.New("capture: live capture needs Linux (AF_PACKET); replay a recording instead")

// liveSource is a read-only AF_PACKET socket on one interface (INV-1, INV-2). Receiving needs only
// CAP_NET_RAW. The type has no write method and no code path in this file calls send, sendto, sendmsg or
// write on the descriptor; TestContract_INV1 checks both.
//
// Promiscuous mode is a receive filter of the card, not a transmission: a SPAN port delivers frames
// addressed to other hosts and the card drops them unless it is promiscuous.
type liveSource struct {
	fd    int
	buf   []byte
	drops dropTally // read only from the capture goroutine, like Next
}

// ignoreOutgoingOnce makes the log line about a kernel without PACKET_IGNORE_OUTGOING appear once per process, not once per
// capture session.
var ignoreOutgoingOnce sync.Once

// OpenLive opens a receive-only capture on the named interface (INV-1, INV-2). Verified by effect on the lab
// VM only (deferred): unit tests cannot open a raw socket without privileges and must not touch a real card.
func OpenLive(iface string) (Source, error) {
	ifc, err := net.InterfaceByName(iface)
	if err != nil {
		return nil, fmt.Errorf("capture: interface %q: %w: %w", iface, ErrNoInterface, err)
	}
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, 0) // protocol 0: nothing is queued before bind
	if err != nil {
		return nil, fmt.Errorf("capture: open capture socket (needs CAP_NET_RAW): %w", err)
	}
	fail := func(what string, err error) (Source, error) {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("capture: %s on %q: %w", what, iface, err)
	}
	// bind with ETH_P_ALL starts delivery from this interface only
	if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: htons(syscall.ETH_P_ALL), Ifindex: ifc.Index}); err != nil {
		return fail("bind", err)
	}
	if ifc.Index < 1 || ifc.Index > math.MaxInt32 {
		return fail("interface index", fmt.Errorf("index %d out of range", ifc.Index))
	}
	mreq := unix.PacketMreq{Ifindex: int32(ifc.Index), Type: unix.PACKET_MR_PROMISC}
	if err := unix.SetsockoptPacketMreq(fd, unix.SOL_PACKET, unix.PACKET_ADD_MEMBERSHIP, &mreq); err != nil {
		return fail("promiscuous membership", err)
	}
	// Frames the box itself sends are discarded by the engine anyway (its own address is never recorded), so the kernel need not
	// copy them to user space: on a busy download that copy was most of the CPU the sensor used. The option needs Linux 4.20; an
	// older kernel refuses and the engine's own filter still does the job.
	if err := unix.SetsockoptInt(fd, unix.SOL_PACKET, unix.PACKET_IGNORE_OUTGOING, 1); err != nil {
		ignoreOutgoingOnce.Do(func() {
			slog.Warn("sensor-passive: the kernel does not skip the box's own outgoing frames (needs Linux 4.20); they are filtered in the sensor instead", "error", err)
		})
	}
	// Wake up every second so the loop can flush and see a stop request while the line is quiet.
	tv := syscall.NsecToTimeval(int64(time.Second))
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err != nil {
		return fail("receive timeout", err)
	}
	return &liveSource{fd: fd, buf: make([]byte, 65536)}, nil
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }

// Next implements Source.
func (s *liveSource) Next(ctx context.Context) (Packet, error) {
	if err := ctx.Err(); err != nil {
		return Packet{}, err
	}
	n, _, err := syscall.Recvfrom(s.fd, s.buf, 0)
	switch {
	case err == nil:
		return Packet{At: time.Now(), Data: append([]byte(nil), s.buf[:n]...)}, nil
	case errors.Is(err, syscall.EAGAIN), errors.Is(err, syscall.EINTR):
		return Packet{}, ErrIdle
	default:
		return Packet{}, fmt.Errorf("capture: receive: %w", err)
	}
}

// Close implements Source.
func (s *liveSource) Close() error { return syscall.Close(s.fd) }

// KernelDrops implements KernelDropper. PACKET_STATISTICS counts the frames the kernel dropped because the socket buffer was
// full, and the kernel resets it on every read, so each read is added to a running total.
func (s *liveSource) KernelDrops() uint64 {
	st, err := unix.GetsockoptTpacketStats(s.fd, unix.SOL_PACKET, unix.PACKET_STATISTICS)
	if err != nil {
		return s.drops.total
	}
	return s.drops.add(st.Drops)
}
