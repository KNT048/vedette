//go:build linux

package capture

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// ErrNoLiveCapture is returned by OpenLive where there is no AF_PACKET. On Linux it is never returned.
var ErrNoLiveCapture = errors.New("capture: live capture needs Linux (AF_PACKET); replay a recording instead")

// liveSource is a read-only AF_PACKET socket on one interface (INV-1, INV-2). Receiving needs only
// CAP_NET_RAW. The type has no write method and no code path in this file calls send, sendto, sendmsg or
// write on the descriptor; TestContract_INV1_OnlyMembershipAndQuestionsAreSent checks both.
//
// Promiscuous mode is a receive filter of the card, not a transmission: a SPAN port delivers frames
// addressed to other hosts and the card drops them unless it is promiscuous. The discovery card opened beside a SPAN card
// (OpenLAN) is all-multicast instead, with a kernel filter: it is the box's own card, and only its group frames and the few
// unicast frames discovery reads are wanted.
type liveSource struct {
	fd    int
	buf   []byte
	drops dropTally // read only from the capture goroutine, like Next
	// degraded is why the kernel does not skip the box's own outgoing frames (nil when it does); the runner logs it.
	degraded error
	how      int    // modePromisc, modeLAN or modeLLDP
	askPort  uint16 // the query port the filter of a modeLAN socket keeps (lanFilterFor)
}

// OpenLive opens a receive-only capture on the named interface (INV-1, INV-2). Verified by effect on the lab
// VM only (deferred): unit tests cannot open a raw socket without privileges and must not touch a real card.
func OpenLive(iface string) (Source, error) { return openPacket(iface, modePromisc) }

// OpenLAN opens a receive-only capture of the discovery card while the listened card is a SPAN port: all-multicast, not
// promiscuous (the box's own card: no promiscuous mode, no audit event for it), and the kernel keeps only what lanFilterFor keeps,
// at first with no query port; the read loop names the port (SetAskPort). The filter is attached before the socket is bound, so
// no unfiltered frame is ever queued.
func OpenLAN(iface string) (Source, error) { return openPacket(iface, modeLAN) }

// OpenLLDP opens a bridge's uplink port to read LLDP only: all-multicast, not promiscuous, the kernel keeps only EtherType 0x88cc.
func OpenLLDP(iface string) (Source, error) { return openPacket(iface, modeLLDP) }

// The ways a card is opened: the listened card (promiscuous, no filter: a SPAN port delivers frames for other hosts), the
// discovery card beside a SPAN card, and a bridge port for LLDP.
const (
	modePromisc = iota
	modeLAN
	modeLLDP
)

func openPacket(iface string, how int) (Source, error) {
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
	if ifc.Index < 1 || ifc.Index > math.MaxInt32 {
		return fail("interface index", fmt.Errorf("index %d out of range", ifc.Index))
	}
	var mode uint16 = unix.PACKET_MR_PROMISC
	if how != modePromisc {
		filter := lanFilterFor(0)
		if how == modeLLDP {
			filter = lldpFilter
		}
		if err := attachFilter(fd, filter); err != nil {
			return fail("kernel filter", err)
		}
		mode = unix.PACKET_MR_ALLMULTI
	}
	// bind with ETH_P_ALL starts delivery from this interface only
	if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: htons(syscall.ETH_P_ALL), Ifindex: ifc.Index}); err != nil {
		return fail("bind", err)
	}
	mreq := unix.PacketMreq{Ifindex: int32(ifc.Index), Type: mode}
	if err := unix.SetsockoptPacketMreq(fd, unix.SOL_PACKET, unix.PACKET_ADD_MEMBERSHIP, &mreq); err != nil {
		return fail("card membership", err)
	}
	// Frames the box itself sends are discarded by the engine anyway (its own address is never recorded), so the kernel need not
	// copy them to user space: on a busy download that copy was most of the CPU the sensor used. The option needs Linux 4.20; an
	// older kernel refuses and the engine's own filter still does the job.
	var degraded error
	if err := unix.SetsockoptInt(fd, unix.SOL_PACKET, unix.PACKET_IGNORE_OUTGOING, 1); err != nil {
		degraded = fmt.Errorf("the kernel does not skip the box's own outgoing frames (needs Linux 4.20); they are filtered in the sensor instead: %w", err)
	}
	// Wake up every second so the loop can flush and see a stop request while the line is quiet.
	tv := syscall.NsecToTimeval(int64(time.Second))
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err != nil {
		return fail("receive timeout", err)
	}
	return &liveSource{fd: fd, buf: make([]byte, 65536), degraded: degraded, how: how}, nil
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }

// attachFilter hands a classic BPF program to the kernel. On a socket that has one, SO_ATTACH_FILTER swaps it in one step: no
// frame passes unfiltered in between.
func attachFilter(fd int, filter []bpfInsn) error {
	prog := make([]unix.SockFilter, len(filter))
	for i, in := range filter {
		prog[i] = unix.SockFilter{Code: in.Op, Jt: in.Jt, Jf: in.Jf, K: in.K}
	}
	fprog := unix.SockFprog{Len: uint16(len(prog)), Filter: &prog[0]} //nolint:gosec // lanFilterFor, lldpFilter: a few dozen instructions
	return unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &fprog)
}

// SetAskPort implements portFilter: the filter of the discovery card beside a SPAN card keeps the unicast datagrams to the new
// query port (lanFilterFor). Other sockets have no such clause: nothing to do.
func (s *liveSource) SetAskPort(port uint16) error {
	if s.how != modeLAN || port == s.askPort {
		return nil
	}
	if err := attachFilter(s.fd, lanFilterFor(port)); err != nil {
		return fmt.Errorf("capture: kernel filter for query port %d: %w", port, err)
	}
	s.askPort = port
	return nil
}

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

// Degraded says why the source works below its best (nil when it does not): see liveSource.degraded.
func (s *liveSource) Degraded() error { return s.degraded }
