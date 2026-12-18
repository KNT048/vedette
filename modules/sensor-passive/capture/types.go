// Package capture is the capture half of the passive discovery module: the part that runs in the sensor container
// (vedette-sensor passive). It reads frames from a receive-only Source, turns them into observations with fail-closed parsers,
// and reports them to core over the sensor link (Link). It never sends a frame to a device and never sends on a SPAN card (INV-1):
// its only effects on the LAN are the membership of the discovery group on the box's own card, whose IGMP reports the kernel sends
// to the switch, and the fixed discovery questions it sends to multicast groups about every 30 minutes (asker.go). It holds no
// database: core decides what is kept.
package capture

import (
	"context"
	"errors"
	"net/netip"
	"time"

	"github.com/knt048/vedette/core/linkclass"
)

// Packet is one captured Ethernet frame. Data is owned by the receiver of Next.
type Packet struct {
	At   time.Time
	Data []byte
	// Lan marks a frame of the discovery card read while the listened card is a SPAN port: it feeds discovery only (no SPAN
	// statistics, no metadata, no flows), see Engine.Handle.
	Lan bool
}

// ErrIdle is returned by Source.Next when nothing arrived for about a second and ctx is still alive; it
// lets the capture loop flush and notice a stop request while the line is quiet.
var ErrIdle = errors.New("capture: no packet yet")

// ErrDropped is returned by Source.Next for a record that cannot be a usable frame (too large, wrong link
// type); the loop counts it and asks for the next one.
var ErrDropped = errors.New("capture: unusable record")

// Source is where frames come from. It has no way to write to the network and must never get one (INV-1,
// FORBID-1): there is no Write, Send or Inject method on any implementation, and TestContract_INV1_OnlyMembershipAndQuestionsAreSent fails
// if one appears. Next returns io.EOF at the end of a recording; a live source never ends.
type Source interface {
	Next(ctx context.Context) (Packet, error)
	Close() error
}

// Degrader is implemented by a Source that opened with a feature missing that it can do without (for example an older kernel);
// Degraded returns why, or nil. The runner logs it once per process.
type Degrader interface {
	Degraded() error
}

// portFilter is implemented by a Source whose kernel filter keeps the unicast answers to the box's query socket (the discovery
// card beside a SPAN card, lanFilterFor): SetAskPort names the socket's port (0: none), and the read loop calls it whenever the
// port changes, from the goroutine that calls Next.
type portFilter interface {
	SetAskPort(port uint16) error
}

// KernelDropper is implemented by a Source that can say how many frames the system dropped before the sensor read them (the
// socket buffer was full). KernelDrops is the running total since the source was opened and only grows. The capture loop reads it
// from the goroutine that calls Next.
type KernelDropper interface {
	KernelDrops() uint64
}

// dropTally turns a counter that the kernel resets on every read into a running total.
type dropTally struct{ total uint64 }

// add adds one reading and returns the new total.
func (d *dropTally) add(read uint32) uint64 {
	d.total += uint64(read)
	return d.total
}

// Extract says which SPAN metadata is read. Discovery (ARP, DHCP, mDNS, SSDP, LLDP) does not depend on it.
type Extract struct {
	DNS      bool
	TLSSNI   bool
	HTTPHost bool
	Flows    bool
	Headers  bool // the header reader (headers.go): the Server of on-link web replies, the User-Agent of SIP and web requests
}

// Filter is one exclusion rule (INV-7): Type is "cidr", "host" or "port".
type Filter struct {
	Type  string
	Value string
}

// Settings is what to listen on and what to read, as core decided (the config of the sensor protocol, sensor-protocol.md 6.1).
type Settings struct {
	Interface string // "" = not configured: the capture idles
	Span      bool   // the interface is a SPAN/TAP port: metadata is extracted, the card has no IP
	Extract   Extract
	Filters   []Filter
}

// Interface is a network card of the machine the capture runs on, as that machine sees it. Its MAC and addresses are "the
// box itself" (INV-6), and the list goes to core in every heartbeat (sensor-protocol.md 6.3).
type Interface struct {
	Name      string
	MAC       string // aa:bb:cc:dd:ee:ff
	Link      bool
	Addresses []netip.Prefix // IPv4 only; the prefix is what the heartbeat reports
	// DefaultRoute says the card carries an IPv4 default route that is up and not a reject route, RouteMetric the lowest metric
	// of those. They choose the discovery card while the listened card is a SPAN port (discoveryCard); not in the heartbeat.
	DefaultRoute bool
	RouteMetric  uint32
	// Kind is what the kernel says the link is (core/linkclass). "" is a link that is not a card (a container bridge, a veth, a
	// tunnel): its MAC is still "the box itself" (INV-6) and it is never listened on, offered or joined on. Not in the heartbeat.
	Kind linkclass.Kind
	// Master is the link this one is a port or slave of ("" none), Upper says something is built on it (a port, a VLAN parent).
	// The discovery card of a listened port is the first link above it that holds the address; the heartbeat leaves out an
	// address-less card that has an upper. Neither is in the heartbeat.
	Master string
	Upper  bool
	// ContainerSide: a container's or a guest's side of the machine (a veth, a bridge without an uplink port): when the link is no card
	// its address is not the box's own on the LAN (INV-6). A link that is no card and not container-side (a macvlan shim, a dummy or
	// vrf service address) holds the box's own address. Not in the heartbeat.
	ContainerSide bool
	// Index is the kernel's index of the card (0: not known). A card unplugged and plugged again (a USB card, a driver reload)
	// comes back under its name with a new index, and a group membership made on the old one is gone; not in the heartbeat.
	Index int
}

// MetaKind names the kind of a SPAN metadata item.
type MetaKind string

// The four kinds of SPAN metadata. There is no other.
const (
	MetaDNS  MetaKind = "dns"  // a DNS query name
	MetaSNI  MetaKind = "sni"  // the server name of a TLS ClientHello
	MetaHTTP MetaKind = "http" // the Host header of an HTTP request
	MetaFlow MetaKind = "flow" // an IPv4 5-tuple with counters
)

// MetaItem is one piece of SPAN metadata. It is a closed type on purpose: these are the only fields that
// ever leave a packet (INV-3, FORBID-2), so a payload byte has nowhere to go. Which fields are set depends
// on Kind: DNS: Name, QType; SNI and HTTP: Name; Flow: Proto, SrcPort, DstPort, Packets, Bytes, First.
type MetaItem struct {
	Kind    MetaKind
	At      time.Time // when it was seen (flows: the last packet)
	SrcMAC  string
	SrcIP   netip.Addr
	DstIP   netip.Addr
	Name    string // DNS, SNI, HTTP
	QType   uint16 // DNS
	Proto   uint8  // flow: 6 TCP, 17 UDP, other IP protocols as is
	SrcPort uint16 // flow
	DstPort uint16 // flow
	Packets uint64 // flow
	Bytes   uint64 // flow
	First   time.Time
}

// MetadataSink receives SPAN metadata, everything one flush drained in one call, from the capture loop: it must not wait for the
// network. The sensor binary uses LinkMetadata, which queues it and posts it to core (POST /metadata) from its own goroutine,
// where the `logs` module matches it against the threat feeds; the default drops everything.
type MetadataSink interface {
	Metadata(ctx context.Context, seq uint64, items []MetaItem) error
}

// NoMetadata is the default MetadataSink.
type NoMetadata struct{}

// Metadata implements MetadataSink.
func (NoMetadata) Metadata(context.Context, uint64, []MetaItem) error { return nil }
