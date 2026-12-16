//go:build linux

package capture

import (
	"errors"
	"fmt"
	"math"
	"net"

	"golang.org/x/sys/unix"
)

// groupSocket holds the discovery membership: a plain UDP socket that is never bound (it receives nothing and opens no port) and
// never sends; IP_ADD_MEMBERSHIP needs no capability. Beside the query socket (asker_linux.go) it is the only AF_INET socket of
// the module (INV-1, INV-2; TestContract_INV1_OnlyMembershipAndQuestionsAreSent).
type groupSocket struct {
	fd   int
	mreq unix.IPMreqn
}

// JoinDiscoveryGroup makes this process a member of 239.255.255.250 on the named card: the kernel sends the IGMP report to the
// switch and the querier. The card is named by its index, so the membership survives a change of the card's address.
func JoinDiscoveryGroup(card string) (Membership, error) {
	ifc, err := net.InterfaceByName(card)
	if err != nil {
		return nil, fmt.Errorf("capture: interface %q: %w: %w", card, ErrNoInterface, err)
	}
	if ifc.Index < 1 || ifc.Index > math.MaxInt32 {
		return nil, fmt.Errorf("capture: interface %q: index %d out of range", card, ifc.Index)
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("capture: open the membership socket: %w", err)
	}
	g := &groupSocket{fd: fd, mreq: unix.IPMreqn{Multiaddr: discoveryGroup, Ifindex: int32(ifc.Index)}}
	if err := unix.SetsockoptIPMreqn(fd, unix.IPPROTO_IP, unix.IP_ADD_MEMBERSHIP, &g.mreq); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("capture: join the discovery group on %q: %w", card, err)
	}
	return g, nil
}

// Renew implements Membership: drop then add on this socket makes the kernel send a leave and fresh reports (measured on a
// Linux box: a second socket joining, or one of two members closing, sends nothing).
func (g *groupSocket) Renew() error {
	drop := unix.SetsockoptIPMreqn(g.fd, unix.IPPROTO_IP, unix.IP_DROP_MEMBERSHIP, &g.mreq)
	if err := unix.SetsockoptIPMreqn(g.fd, unix.IPPROTO_IP, unix.IP_ADD_MEMBERSHIP, &g.mreq); err != nil {
		return errors.Join(drop, err)
	}
	return nil
}

// Close implements Membership.
func (g *groupSocket) Close() error { return unix.Close(g.fd) }
