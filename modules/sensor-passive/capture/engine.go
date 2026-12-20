package capture

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/knt048/vedette/content/oui"
	"github.com/knt048/vedette/core/observe"
)

// Confidence of each kind of passive observation (INV-5). The inventory ranks values by source first and
// confidence second (DATA_MODEL 5.1); passive is a low-trust source, so none of these is above 0.9.
const (
	ConfMACBinding  = 0.9 // ARP sender, DHCP ACK: the address pair is what the frame itself says
	ConfSelfIP      = 0.9 // self_ip: the device's own IP packet to its link (MNDP, a link-local announcement), as an ARP sender
	ConfStatedIP    = 0.6 // stated_ip: a frame names the management address without being a packet from it (LLDP, CDP, MNDP)
	ConfIntendedIP  = 0.6 // intended_ip: the address the device is about to take (ARP probe target, DHCP SELECTING)
	ConfLLDPName    = 0.7 // LLDP system name: set by the device's admin
	ConfDHCPName    = 0.6 // DHCP option 12
	ConfDHCPOS      = 0.4 // DHCP option 60 of a known DHCP client (dhcpOS): names the client's OS family, not its version
	ConfMDNSName    = 0.6 // mDNS A record whose address is the sender's own
	ConfLLDPKind    = 0.6 // LLDP capability bits
	ConfSSDPModel   = 0.5 // SSDP SERVER header
	ConfLLDPDesc    = 0.5 // LLDP system description
	ConfMDNSModel   = 0.5 // mDNS TXT model / md
	ConfMDNSKind    = 0.5 // mDNS service type that only one kind of device advertises
	ConfSSDPKind    = 0.5 // SSDP device type InternetGatewayDevice
	ConfMDNSIotKind = 0.3
	ConfBrowseName  = observe.BrowseConfidence // the server name of a Windows browse announcement: a NetBIOS name, cut to 15 characters
	ConfBrowseOS    = observe.BrowseConfidence // "Microsoft Windows" from a browse announcement's server type: the family, as DHCP option 60 says it
	// ConfWindowsKind: pc or server from Windows' own DHCP vendor class or a Windows browse announcement (dhcpWindowsKind, windowsKind).
	// Below every other type the sensor reads, so any other statement wins over it (inventory INV-69): it types only a device nothing
	// else types.
	ConfWindowsKind = observe.WindowsHintConfidence
	ConfOUIVendor   = 0.4 // vendor from the IEEE OUI table: says who made the card, not what the device is
	ConfRefused     = 0.5 // the sensor dropped a new value of the device (observe.Refused): a mark, no attribute
)

// Confidence of what the answers to the box's discovery questions, and WS-Discovery Hellos, state about a device (INV-5): kind and
// model at 0.5 or below. The sender's own address from a verified answer is self_ip at ConfSelfIP (INV-11), like an announcement.
const (
	ConfMDNSPrinterModel = 0.4 // mDNS TXT ty / usb_MDL+usb_MFG / product: a CUPS server advertises each queue's ty from its own address
	ConfWSDKind          = 0.5 // WS-Discovery Types NetworkVideoTransmitter (camera), PrintDeviceType or ScanDeviceType (printer)
	ConfWSDModel         = 0.4 // WS-Discovery ONVIF hardware scope: a free string the installer or maker chose
	ConfVendorKind       = 0.5 // a maker's discovery answer or announcement: a Hikvision network camera model, a UniFi access point firmware
	ConfVendorModel      = 0.5 // a maker's discovery answer or announcement: the model it states (SADP DeviceDescription, UniFi model)
	ConfVendorOS         = 0.5 // a maker's discovery answer or announcement: its firmware, read from a known layout
	ConfVendorName       = 0.6 // a UniFi announcement's host name, as DHCP option 12
)

// Bounds on what one Engine holds between two drains (SYS-6: the network is untrusted, a flood must not
// grow memory without limit). Overflow is counted, never silent.
const (
	maxPending  = 5000
	maxMeta     = 20000
	maxFlows    = 20000
	maxSent     = 50000
	maxOthers   = 4096
	maxSeen     = 50000
	maxValue    = 200              // the inventory refuses longer values (inventory PRE-1); sensor-protocol 5.3 says free text is cut
	repeatAfter = 15 * time.Minute // the same observation is sent again at most this often
	macWindow   = 5 * time.Minute  // "other MACs" counts sources seen within this window
	seenWindow  = 24 * time.Hour   // devices_seen counts MACs seen within this window
	flowWindow  = time.Minute      // flows are summed over this window, then handed out
	convIdle    = 5 * time.Minute  // a conversation silent this long is forgotten: who started the next one is read again
)

var mdnsKinds = map[string]struct {
	kind string
	conf float64
}{
	"_ipp._tcp": {"printer", ConfMDNSKind}, "_ipps._tcp": {"printer", ConfMDNSKind}, "_printer._tcp": {"printer", ConfMDNSKind},
	"_pdl-datastream._tcp": {"printer", ConfMDNSKind}, "_scanner._tcp": {"printer", ConfMDNSKind},
	"_hap._tcp": {"iot", ConfMDNSIotKind}, "_googlecast._tcp": {"iot", ConfMDNSIotKind},
}

// engineConfig is fixed for the life of an Engine: a change of settings starts a new one.
type engineConfig struct {
	Clock   func() time.Time
	Span    bool
	Extract Extract
	Filters []Filter
	OwnMACs []string
	OwnIPs  []netip.Addr
	// OwnPrefixes are the IPv4 networks of the box's cards: a source address inside one is on the box's link (onLink). None: no
	// address is on-link, so no self_ip is sent and the mDNS and SSDP observations carry no address.
	OwnPrefixes []netip.Prefix
	Devices     *deviceBook // devices already reported; shared by the Engines of one Service (nil: a book of its own, see bookLimits)
	// Heard is told when the discovery card delivered a frame and when an IGMP general query was heard on it (the membership's
	// renewal, membership.go); shared by the Engines of one Runner. nil: nobody asks.
	Heard *heardClock
	// AskPort is the port of the query socket the discovery questions are sent from (0: none), shared by the Engines of one Runner:
	// an answer to the box at that port is a search answer whatever its source port (searchAnswer).
	AskPort *atomic.Uint32
	// Asked says which WS-Discovery MessageIDs and which mDNS ID the box sent (asked.go); nil: no unicast answer of either is read.
	Asked askedIDs
}

type flowKey struct {
	src, dst     netip.Addr
	sport, dport uint16
	proto        uint8
}

type flowVal struct {
	packets, bytes uint64
	first, last    time.Time
}

// convVal is what the Engine knows of a conversation (both directions of a flowKey): which direction started it, and when it was
// last heard. Only the starting direction is a flow (a connection a device opened); the answers to it are not, so a LAN server
// that answers a scan from a listed address never reads as "connected to" that address.
type convVal struct {
	starter flowKey
	known   bool // false: the start was not seen and the ports do not tell (no direction is a flow)
	last    time.Time
	// inspected: the header reader looked at a message of this direction (0: the starter's, 1: the answer's) of the conversation
	inspected [2]bool
}

// convOf is the key of the conversation of k: the same for both directions.
func convOf(k flowKey) flowKey {
	if c := k.src.Compare(k.dst); c > 0 || c == 0 && k.sport > k.dport {
		return flowKey{k.dst, k.src, k.dport, k.sport, k.proto}
	}
	return k
}

func reverse(k flowKey) flowKey { return flowKey{k.dst, k.src, k.dport, k.sport, k.proto} }

type obsKey struct {
	mac, ip, field, value string
}

// Engine turns frames into observations and SPAN metadata. It never does I/O: Handle takes a frame, Drain
// hands out what accumulated. Safe for concurrent use.
type Engine struct {
	clock   func() time.Time
	span    bool
	extract Extract
	filt    *matcher
	ownMAC  map[mac]bool
	ownIP   map[netip.Addr]bool
	nets    []netip.Prefix // OwnPrefixes, masked, IPv4 only

	mu          sync.Mutex
	obs         []observe.Observation
	meta        []MetaItem
	flows       map[flowKey]*flowVal
	convs       map[flowKey]*convVal // by convOf
	convsPruned time.Time
	flowsSince  time.Time
	sent        map[obsKey]time.Time
	counters    map[string]uint64
	secs        [10]struct {
		sec int64
		n   int
	}
	lastPacket time.Time
	others     map[mac]time.Time
	seen       map[mac]time.Time
	book       *deviceBook
	heard      *heardClock
	askPort    *atomic.Uint32
	asked      askedIDs
	says       saysState              // what devices stated about themselves (says.go)
	saysQueued int                    // says items in obs
	binds      map[netip.Addr]binding // on-link address to MAC, for the header reader (headers.go)
	macAddrs   map[mac]macAddr        // MAC to the on-link address it was last bound to (headers.go)
	exMACs     map[mac]time.Time      // MACs heard from an excluded address: their IPv6 link messages are left out (ndp.go)
	hdrSec     int64                  // the second the header reader's budget counts in
	hdrN       int
}

// newEngine compiles the filters and the own-address sets.
func newEngine(cfg engineConfig) (*Engine, error) {
	m, err := compileFilters(cfg.Filters)
	if err != nil {
		return nil, err
	}
	clock := cfg.Clock
	if clock == nil {
		clock = time.Now
	}
	e := &Engine{
		clock: clock, span: cfg.Span, extract: cfg.Extract, filt: m,
		ownMAC: map[mac]bool{}, ownIP: map[netip.Addr]bool{},
		flows: map[flowKey]*flowVal{}, convs: map[flowKey]*convVal{}, sent: map[obsKey]time.Time{}, counters: map[string]uint64{},
		others: map[mac]time.Time{}, seen: map[mac]time.Time{}, book: cfg.Devices, heard: cfg.Heard, askPort: cfg.AskPort, asked: cfg.Asked,
		says: newSaysState(), binds: map[netip.Addr]binding{}, macAddrs: map[mac]macAddr{}, exMACs: map[mac]time.Time{},
	}
	if e.book == nil {
		e.book = newDeviceBook(bookLimits{PerMinute: maxNewMACsPerMinute, PerHour: maxNewMACsPerHour})
	}
	for _, s := range cfg.OwnMACs {
		if b, ok := parseMAC(s); ok {
			e.ownMAC[b] = true
		}
	}
	for _, a := range cfg.OwnIPs {
		e.ownIP[a.Unmap()] = true
	}
	for _, p := range cfg.OwnPrefixes {
		if a := p.Addr(); a.Is4() && !a.IsLoopback() && p.Bits() >= 8 {
			e.nets = append(e.nets, p.Masked())
		}
	}
	e.flowsSince = clock()
	e.convsPruned = e.flowsSince
	return e, nil
}

func parseMAC(s string) (mac, bool) {
	var m mac
	if len(s) != 17 {
		return m, false
	}
	for i := range 6 {
		hi, ok1 := hexVal(s[i*3])
		lo, ok2 := hexVal(s[i*3+1])
		if !ok1 || !ok2 || (i < 5 && s[i*3+2] != ':') {
			return mac{}, false
		}
		m[i] = hi<<4 | lo
	}
	return m, true
}

func hexVal(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

func (e *Engine) drop(why string) { e.counters[why]++ }

// setCounter sets a counter whose total is kept elsewhere (the kernel's drop count), instead of counting up one by one.
func (e *Engine) setCounter(why string, total uint64) {
	e.mu.Lock()
	e.counters[why] = total
	e.mu.Unlock()
}

// NoteKernelDrops records the running total of frames the system dropped before the sensor read them on the listened card.
func (e *Engine) NoteKernelDrops(total uint64) { e.setCounter("kernel_dropped", total) }

// NoteLANKernelDrops is NoteKernelDrops for the discovery card read beside a SPAN card: a number of its own, so that the SPAN
// card's health (kernel_dropped, on the Sensors page) says only what happened on the SPAN card.
func (e *Engine) NoteLANKernelDrops(total uint64) { e.setCounter("lan_kernel_dropped", total) }

// Counters returns how many packets were dropped or ignored, by reason ("malformed_arp", "excluded", ...).
func (e *Engine) Counters() map[string]uint64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make(map[string]uint64, len(e.counters))
	for k, v := range e.counters {
		out[k] = v
	}
	return out
}

// CountDrop records a record the source could not turn into a frame.
func (e *Engine) CountDrop(why string) {
	e.mu.Lock()
	e.drop(why)
	e.mu.Unlock()
}

// Handle reads one frame. Order matters (INV-7): the exclusion filter runs on the headers before any
// field is extracted from the payload, so excluded traffic leaves nothing behind. Safe to call from the readers of two cards at
// once: a frame heard on both is one observation (the 15-minute repeat filter, the book's two-frame rule and value budget).
// A frame of the discovery card read beside a SPAN card (Packet.Lan) feeds discovery only: it is not part of the SPAN
// statistics (POST-4) and gives no flow, DNS query, TLS or HTTP metadata.
func (e *Engine) Handle(p Packet) {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := p.At
	if now.IsZero() {
		now = e.clock()
	}
	if !p.Lan {
		e.measure(now)
	}
	if e.heard != nil && e.discoveryFrame(p.Lan) {
		e.heard.noteFrame(now)
	}
	f, err := parseEthernet(p.Data)
	if err != nil {
		if !errors.Is(err, errIgnore) {
			e.drop("malformed_ethernet")
		}
		return
	}
	f.lan = p.Lan
	// "other MACs" counts unicast frames between two hosts that are not the box: broadcasts and the replies to the
	// box arrive on a mirror of the box's own port too, and would hide that nothing else is mirrored (INV-9).
	if !f.lan && f.src.usable() && !e.ownMAC[f.src] && !e.ownMAC[f.dst] && f.dst[0]&1 == 0 {
		e.noteOther(f.src, now)
	}
	switch f.ethType {
	case etherARP:
		e.handleARP(f, now)
	case etherLLDP:
		e.handleLLDP(f, now)
	case etherCDP:
		e.handleCDP(f, now)
	case etherIPv4:
		e.handleIP(f, now)
	case etherIPv6:
		e.handleIPv6(f, now)
	}
}

// discoveryFrame says whether a frame came from the discovery card: the listened card when it is not a SPAN port, else the
// card read beside it.
func (e *Engine) discoveryFrame(lan bool) bool { return !e.span || lan }

// noteQuery records an IGMP general query (type 0x11 to 224.0.0.1) heard on the discovery card, before any exclusion rule: a
// querier whose address the admin excluded still answers for the membership (membership.go renewDue). Only the type byte and
// the destination are read.
func (e *Engine) noteQuery(f frame, ip ipv4, now time.Time) {
	if e.heard != nil && ip.proto == protoIGMP && ip.firstFrg && ip.dst == allHosts && len(ip.payload) >= 8 && ip.payload[0] == igmpQuery &&
		e.discoveryFrame(f.lan) {
		e.heard.noteQuery(now)
	}
}

// measure feeds the SPAN statistics (POST-4): every frame counts, excluded or not, because it measures the
// health of the mirror, not what is kept.
func (e *Engine) measure(now time.Time) {
	sec := now.Unix()
	s := &e.secs[((sec%10)+10)%10]
	if s.sec != sec {
		s.sec, s.n = sec, 0
	}
	s.n++
	e.lastPacket = now
}

func (e *Engine) noteOther(m mac, now time.Time) {
	if _, ok := e.others[m]; !ok && len(e.others) >= maxOthers {
		e.prune(e.others, now.Add(-macWindow))
		if len(e.others) >= maxOthers {
			return // saturated: the count stops at maxOthers
		}
	}
	e.others[m] = now
}

func (e *Engine) noteDevice(m mac, now time.Time) {
	if _, ok := e.seen[m]; !ok && len(e.seen) >= maxSeen {
		e.prune(e.seen, now.Add(-seenWindow))
		if len(e.seen) >= maxSeen {
			return
		}
	}
	e.seen[m] = now
}

func (e *Engine) prune(m map[mac]time.Time, before time.Time) {
	for k, t := range m {
		if t.Before(before) {
			delete(m, k)
		}
	}
}

// Stats is what the mirror looked like in the last seconds: packets per second (rounded up, so any traffic
// shows), distinct source MACs other than the box's own seen in the last five minutes, the last frame time.
func (e *Engine) Stats(now time.Time) (pps, otherMACs int, last time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	sum := 0
	for _, s := range e.secs {
		if s.sec > now.Unix()-10 && s.sec <= now.Unix() {
			sum += s.n
		}
	}
	e.prune(e.others, now.Add(-macWindow))
	return (sum + 9) / 10, len(e.others), e.lastPacket
}

// DevicesSeen is the number of distinct devices (MACs) heard from in the last 24 hours, own box excluded.
func (e *Engine) DevicesSeen(now time.Time) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.prune(e.seen, now.Add(-seenWindow))
	return len(e.seen)
}

// excluded applies the filters to the headers; it counts what it drops.
func (e *Engine) excluded(src, dst netip.Addr, sport, dport uint16) bool {
	if e.filt.excludes(src, dst, sport, dport) {
		e.drop("excluded")
		return true
	}
	return false
}

func (e *Engine) own(m mac, ip netip.Addr) bool {
	return e.ownMAC[m] || (ip.IsValid() && e.ownIP[ip])
}

// onLink reports whether a is a host address inside one of the box's networks: a device the box shares a link with, not one
// whose packet a router forwarded (its source MAC is then the router's) or one of another subnet on the same wire.
func (e *Engine) onLink(a netip.Addr) bool {
	a = a.Unmap()
	if !a.Is4() || !UnicastIP(a) {
		return false
	}
	for _, p := range e.nets {
		if p.Contains(a) && (p.Bits() >= 31 || a != p.Addr() && a != lastAddr(p)) {
			return true
		}
	}
	return false
}

// linkHint is the address hint of an observation read from an IP packet of src: src when it is on the box's link, else none (the
// observation is then about the MAC only).
func (e *Engine) linkHint(src netip.Addr) netip.Addr {
	if e.onLink(src) {
		return src
	}
	return netip.Addr{}
}

// lastAddr is the broadcast address of an IPv4 network.
func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().As4()
	binary.BigEndian.PutUint32(b[:], binary.BigEndian.Uint32(b[:])|(uint32(1)<<(32-p.Bits())-1))
	return netip.AddrFrom4(b)
}

// selfSource reports whether the source of ip is its sender's own address, for a packet a host sends to its whole link. A packet to
// the local network control block (224.0.0.0/24: mDNS, LLMNR; RFC 5771) or to 255.255.255.255 (RFC 919, 922) is never forwarded by a
// router, so its sender is on the box's wire whatever its subnet (a second subnet that shares the wire): any host address counts. A
// packet to the SSDP and WS-Discovery group 239.255.255.250 (a multicast router such as igmpproxy forwards it) or to the broadcast
// address of one of the box's networks counts only from a source on the box's link (onLink).
func (e *Engine) selfSource(ip ipv4) bool {
	switch {
	case neverForwarded(ip.dst):
		return UnicastIP(ip.src) && !e.ownIP[ip.src.Unmap()]
	case e.toLink(ip.dst):
		return e.onLink(ip.src)
	}
	return false
}

// neverForwarded reports whether dst is a link-scoped destination no router forwards: 224.0.0.0/24 or 255.255.255.255.
func neverForwarded(dst netip.Addr) bool {
	return dst == limitedBroadcast || localControl.Contains(dst)
}

// toLink reports whether dst is an address a packet to every host of the link goes to: the local network control block
// (224.0.0.0/24: mDNS, LLMNR), the SSDP and WS-Discovery group 239.255.255.250, 255.255.255.255, or the broadcast address of one
// of the box's networks. No router forwards a packet to one of them onto another link, except a multicast router for 239.255.255.250,
// whose packets come from an address that is not on-link.
func (e *Engine) toLink(dst netip.Addr) bool {
	if dst == ssdpGroup || dst == limitedBroadcast || localControl.Contains(dst) {
		return true
	}
	for _, p := range e.nets {
		if p.Bits() < 31 && dst == lastAddr(p) {
			return true
		}
	}
	return false
}

var (
	ssdpGroup        = netip.AddrFrom4(discoveryGroup)
	allHosts         = netip.AddrFrom4([4]byte{224, 0, 0, 1})
	limitedBroadcast = netip.AddrFrom4([4]byte{255, 255, 255, 255})
	localControl     = netip.MustParsePrefix("224.0.0.0/24")
)

// selfPorts are the UDP ports of the announcements a host sends to its whole link from its own address: mDNS, SSDP, NetBIOS name
// service and browse datagrams, LLMNR and WS-Discovery (selfSource decides whether the source is the sender's own address). MNDP
// (5678) is read by handleMNDP, which also checks the MAC the announcement names.
var selfPorts = map[uint16]bool{5353: true, 1900: true, 137: true, browsePort: true, 5355: true, 3702: true}

// addAddress queues an address claim (observe.SelfIP, observe.StatedIP, observe.IntendedIP) of the device m: the address is the
// value, and the hint has no address (a claim never finds a device by its address). An address a host cannot hold as its own
// (observe.ClaimableAddr: a link-local 169.254 address, a multicast or reserved one; the inventory refuses the same) is counted and
// dropped, and one of the box's own is dropped (INV-6).
func (e *Engine) addAddress(now time.Time, m mac, field observe.Field, a netip.Addr, conf float64) {
	a = a.Unmap()
	if !observe.ClaimableAddr(a) {
		e.drop("non_unicast_ip")
		return
	}
	if e.ownIP[a] {
		return
	}
	e.add(now, m, netip.Addr{}, field, a.String(), conf)
}

// add queues an observation unless it is about the box itself (INV-6), repeats one sent recently, or would add
// a new device beyond the per-minute budget. An address that is not a unicast host address never reaches the
// sink: the observation is kept without it.
func (e *Engine) add(now time.Time, hintMAC mac, hintIP netip.Addr, field observe.Field, value string, conf float64) {
	if e.own(hintMAC, hintIP) {
		return
	}
	if hintIP.IsValid() && !UnicastIP(hintIP) {
		e.drop("non_unicast_ip")
		hintIP = netip.Addr{}
	}
	if len(value) > maxValue {
		value = fit(value)
		e.drop("value_truncated")
	}
	if value == "" { // the cut can leave nothing (a name of dots and dashes): the inventory refuses an empty value
		e.drop("value_empty")
		return
	}
	if !UsefulValue(field, value) { // a UUID for a host name, a model without a letter (n69)
		e.drop("value_meaningless")
		return
	}
	switch e.book.admit(hintMAC, now) {
	case admitKnown:
	case admitNew:
	case admitWait:
		e.drop("new_macs_unconfirmed")
		return
	default:
		e.drop("new_macs_dropped")
		return
	}
	if !e.book.allowValue(hintMAC, field, value, now) {
		e.drop("values_dropped")
		if e.book.refusal(hintMAC, field, now, true) { // once a window: the inventory learns a value of the device may have been lost
			e.queue(now, hintMAC, netip.Addr{}, observe.Refused, string(field), ConfRefused)
		}
		return
	}
	if hintIP.IsValid() && !e.book.allowIP(hintMAC, hintIP.String(), now) {
		e.drop("values_dropped") // too many addresses for one MAC in an hour
		return
	}
	// The vendor of a device goes out until the inventory has it: the book (the Service's, not this Engine's) remembers
	// that it is still owed, so a capture error or a failed final flush does not lose it.
	if e.book.vendorOwed(hintMAC) {
		e.queueVendor(now, hintMAC)
	}
	e.queue(now, hintMAC, hintIP, field, value, conf)
}

// queueVendor queues the vendor the OUI table gives for a MAC. The table is ours but the value goes through the same
// check as every other text (INV-3).
func (e *Engine) queueVendor(now time.Time, m mac) {
	v, ok := oui.Lookup(m)
	if !ok {
		e.book.vendorDone(m) // no vendor for this MAC (locally administered, group): nothing is owed
		return
	}
	if len(v) > maxValue || !printable(v) {
		e.drop("vendor_rejected")
		e.book.vendorDone(m)
		return
	}
	e.queue(now, m, netip.Addr{}, observe.Vendor, v, ConfOUIVendor)
}

func (e *Engine) queue(now time.Time, hintMAC mac, hintIP netip.Addr, field observe.Field, value string, conf float64) {
	k := obsKey{hintMAC.String(), hintIP.String(), string(field), value}
	if t, ok := e.sent[k]; ok && now.Sub(t) < repeatAfter {
		return
	}
	if len(e.obs) >= maxPending { // the memory queue is full: the oldest goes (it is the stalest news), and is counted
		e.discardOldest(1)
	}
	if len(e.sent) >= maxSent {
		clear(e.sent)
	}
	e.sent[k] = now
	e.obs = append(e.obs, observe.Observation{
		AssetHint: observe.AssetHint{IP: hintIP, MAC: hintMAC.String()},
		Field:     field, Value: value, Source: observe.Passive, Confidence: conf, SeenAt: now,
	})
}

// fit cuts a value to maxValue bytes on a character boundary and drops the separators the cut leaves at the end.
func fit(s string) string {
	s = truncate(s, maxValue)
	return strings.TrimRight(s, ". -_")
}

// UnicastIP reports whether a is an address a host can have: not unspecified, loopback, multicast, broadcast, 0.0.0.0/8 or 240.0.0.0/4.
func UnicastIP(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() || a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() {
		return false
	}
	if a.Is4() {
		if b := a.As4(); b[0] == 0 || b[0] >= 240 { // 0.0.0.0/8 "this network", 240.0.0.0/4 reserved (and the broadcast)
			return false
		}
	}
	return true
}

func (e *Engine) handleARP(f frame, now time.Time) {
	a, err := parseARP(f.payload)
	if err != nil {
		e.drop("malformed_arp")
		return
	}
	// Before the exclusion rules, like an IGMP query (noteQuery): that a MAC is the ARP sender of an on-link address is what tells a
	// router's LAN face from a device of another network (offLinkOwn); only those two fields are read and nothing is sent or kept on.
	if a.senderMAC == f.src && a.senderMAC.usable() && e.onLink(a.senderIP) {
		e.says.noteARP(a.senderMAC, now)
	}
	if e.excluded(a.senderIP, a.targetIP, 0, 0) {
		if a.senderMAC == f.src {
			e.noteExcluded(a.senderMAC, a.senderIP, now)
		}
		return
	}
	if a.senderMAC != f.src || !a.senderMAC.usable() || e.own(a.senderMAC, a.senderIP) {
		if a.senderMAC != f.src {
			e.drop("arp_mac_mismatch")
		}
		return
	}
	e.noteDevice(a.senderMAC, now)
	if a.senderIP.IsValid() {
		e.noteBinding(a.senderIP, a.senderMAC, now) // the header reader's binding (headers.go)
	}
	e.add(now, a.senderMAC, a.senderIP, observe.MAC, a.senderMAC.String(), ConfMACBinding)
	// An ARP probe (RFC 5227: sender address 0.0.0.0) asks whether the target address is free before the sender takes it: the
	// address it is about to use (intended), not yet held, and maybe held by another machine (a conflict).
	if a.op == 1 && !a.senderIP.IsValid() && UnicastIP(a.targetIP) {
		e.addAddress(now, a.senderMAC, observe.IntendedIP, a.targetIP, ConfIntendedIP)
	}
}

func (e *Engine) handleLLDP(f frame, now time.Time) {
	l, err := parseLLDP(f.payload)
	if err != nil {
		e.drop("malformed_lldp")
		return
	}
	who := f.src
	if l.hasMAC {
		who = l.chassisMAC
	}
	if !who.usable() || e.own(who, netip.Addr{}) {
		return
	}
	// The management address is the device's address as much as an IP header's: an exclusion rule applies to it (INV-7).
	if l.mgmtIP.IsValid() && e.excluded(l.mgmtIP, netip.Addr{}, 0, 0) {
		return
	}
	e.noteDevice(who, now)
	e.add(now, who, netip.Addr{}, observe.MAC, who.String(), ConfMACBinding)
	name := l.sysName
	if name == "" {
		name = l.chassisName // Windows sends its computer name as a locally assigned chassis ID, and no system name
	}
	if name != "" {
		e.add(now, who, netip.Addr{}, observe.Hostname, name, ConfLLDPName)
	}
	if l.mgmtIP.IsValid() {
		e.addAddress(now, who, observe.StatedIP, l.mgmtIP, ConfStatedIP)
	}
	// What the frame says the device is counts only when the chassis it names is the sender or a card of the same block (a port
	// of the same switch or router); a frame that names another device's chassis says nothing about what that device is.
	if !sameBlock(who, f.src) {
		return
	}
	// The description itself goes only as a says text (says.go): read for a suggestion a person confirms, never an attribute.
	e.say(now, who, observe.SaysLLDP, l.sysDescRaw)
	// Only a model and an OS read from a known layout, never the description itself (sysdesc.go).
	if model, os := parseSysDesc(l.sysDesc); model != "" || os != "" {
		if model != "" {
			e.add(now, who, netip.Addr{}, observe.Model, model, ConfLLDPDesc)
		}
		if os != "" {
			e.add(now, who, netip.Addr{}, observe.OS, os, ConfLLDPDesc)
		}
	}
	if kind := lldpKind(l.caps, l.sysDesc, l.sysName); kind != "" {
		e.add(now, who, netip.Addr{}, observe.Kind, kind, ConfLLDPKind)
	}
}

// lldpKind is the type an LLDP frame's enabled capabilities state (CONTRACT confidence scale): Telephone an IP phone, read before
// Bridge because a phone bridges its PC port; WLAN AP an access point; Bridge alone a switch; Router alone a router. Bridge and Router
// together are what a multilayer switch and a router with switch ports or a bridge both enable, so the bits do not say which: the
// role its own system description names decides, else its system name (lldpRole); none named gives no type ("").
func lldpKind(caps uint16, desc, name string) string {
	bridge, router := caps&lldpCapBridge != 0, caps&lldpCapRouter != 0
	switch {
	case caps&lldpCapTelephone != 0:
		return "ip_phone"
	case caps&lldpCapAP != 0:
		return "ap"
	case bridge && router:
		if r := lldpRole(desc); r != "" {
			return r
		}
		return lldpRole(name)
	case bridge:
		return "switch"
	case router:
		return "router"
	}
	return ""
}

// roleWords are the whole words of a device's own text that name its role, by role in the order they are read: a switch first ("ex4200-48t
// Ethernet Switch", "Catalyst L3 Switch Software", "EdgeSwitch"), then a router ("RouterOS", "RouterBOARD", "EdgeRouter"), then a
// firewall ("SRX240 Firewall"). On the public SNMP descriptions of Recog's examples, which is the text an LLDP description carries, a
// word of these agrees with the device's role in 260 of 265 network devices that have one.
var roleWords = []struct {
	role  string
	words []string
}{
	{"switch", []string{"switch", "switches", "switching", "swch", "edgeswitch"}},
	{"router", []string{"router", "routers", "routeros", "routerboard", "edgerouter"}}, //nolint:misspell // MikroTik RouterOS
	{"firewall", []string{"firewall"}},
}

// lldpRole is the role (switch, router or firewall) a whole word of text names (roleWords); "" when none does.
func lldpRole(text string) string {
	words := strings.FieldsFunc(strings.ToLower(text), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
	for _, rw := range roleWords {
		for _, w := range words {
			if slices.Contains(rw.words, w) {
				return rw.role
			}
		}
	}
	return ""
}

// handleCDP reads a CDP frame: the sender's name, the address it states, its model (the platform) and its OS (the software
// version). CDP names no chassis: everything is about the frame's source MAC.
func (e *Engine) handleCDP(f frame, now time.Time) {
	c, err := parseCDP(f.payload)
	if err != nil {
		e.drop("malformed_lldp") // the neighbour-discovery counter: CDP is LLDP's older cousin
		return
	}
	who := f.src
	if !who.usable() || e.own(who, netip.Addr{}) {
		return
	}
	if c.addr.IsValid() && e.excluded(c.addr, netip.Addr{}, 0, 0) {
		return
	}
	e.noteDevice(who, now)
	e.add(now, who, netip.Addr{}, observe.MAC, who.String(), ConfMACBinding)
	switch {
	case hostnameOK(c.sysName):
		e.add(now, who, netip.Addr{}, observe.Hostname, c.sysName, ConfLLDPName)
	case hostnameOK(c.deviceID):
		e.add(now, who, netip.Addr{}, observe.Hostname, c.deviceID, ConfLLDPName)
	}
	if c.addr.IsValid() {
		e.addAddress(now, who, observe.StatedIP, c.addr, ConfStatedIP)
	}
	e.say(now, who, observe.SaysCDP, c.versionRaw) // CDP is never forwarded: the software version is the sender's
	vendor := vendorOf(who)
	descModel, os := cdpOS(c.version, c.platform, vendor)
	model := cdpModel(c.platform, vendor)
	if model == "" {
		model = descModel
	}
	if model != "" {
		e.add(now, who, netip.Addr{}, observe.Model, model, ConfLLDPDesc)
	}
	if os != "" {
		e.add(now, who, netip.Addr{}, observe.OS, os, ConfLLDPDesc)
	}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	s = s[:n]
	for len(s) > 0 && !utf8.ValidString(s) { // do not cut a UTF-8 sequence in half
		s = s[:len(s)-1]
	}
	return s
}

func (e *Engine) handleIP(f frame, now time.Time) {
	ip, err := parseIPv4(f.payload)
	if err != nil {
		e.drop("malformed_ipv4")
		return
	}
	e.noteQuery(f, ip, now)
	var sport, dport uint16
	var udp udpDatagram
	var tcp tcpSegment
	if ip.firstFrg {
		switch ip.proto {
		case protoUDP:
			if udp, err = parseUDP(ip.payload); err != nil {
				e.drop("malformed_udp")
				return
			}
			sport, dport = udp.sport, udp.dport
		case protoTCP:
			if tcp, err = parseTCP(ip.payload); err != nil {
				e.drop("malformed_tcp")
				return
			}
			sport, dport = tcp.sport, tcp.dport
		}
	}
	if !ip.firstFrg && e.filt.hasPorts() { // no ports to compare: fail closed rather than read what may be excluded
		e.drop("fragment_skipped")
		return
	}
	if e.excluded(ip.src, ip.dst, sport, dport) {
		if e.onLink(ip.src) {
			e.noteExcluded(f.src, ip.src, now)
		}
		return
	}
	if e.own(f.src, ip.src) {
		return // the box's own traffic: no asset, no metadata (INV-6)
	}
	if f.src.usable() {
		e.noteDevice(f.src, now)
		if ip.src.Is4() && UnicastIP(ip.src) && !e.onLink(ip.src) {
			e.says.noteOffLink(f.src, ip.src.Unmap(), now) // who forwards for other networks (offLinkOwn)
		}
	}
	toBox := e.ownIP[ip.dst] || e.ownMAC[f.dst] // traffic to the box is the box's business, not a device's (INV-6)
	spanned := e.span && !f.lan                 // SPAN metadata comes from the SPAN card only
	if spanned && e.extract.Flows && !toBox {
		var flags uint8
		if ip.proto == protoTCP && ip.firstFrg {
			flags = tcp.flags
		}
		e.countFlow(ip, sport, dport, flags, now)
	}
	switch ip.proto {
	case protoUDP:
		if ip.firstFrg {
			e.handleUDP(f, ip, udp, now, toBox)
		}
	case protoTCP:
		if ip.firstFrg && spanned && !toBox {
			e.handleTCP(f, ip, tcp, now)
		}
	}
}

func (e *Engine) handleUDP(f frame, ip ipv4, u udpDatagram, now time.Time, toBox bool) {
	if selfPorts[u.dport] {
		e.selfAnnounce(f, ip, now)
	}
	shape := e.askAnswer(ip, u)
	if shape == answerNone && e.atQueryPort(ip, u) {
		return // nothing else reads a datagram to the query socket: the port handlers below would skip the on-link and ID rules
	}
	if shape != answerNone && shape != answerSADP && ip.moreFrgs {
		return // a fragmented answer is not read (INV-4): its payload is cut, and it is not malformed
	}
	switch {
	case shape == answerSADP:
		e.handleSADP(f, ip, u.payload, now, ip.moreFrgs) // the first fragment of a SADP answer is read up to its cut (INV-4)
	case shape == answerSSDP:
		e.handleSSDP(f, ip, u.payload, now)
	case shape == answerWSD:
		e.handleWSD(f, ip, u.payload, now, true)
	case shape == answerMDNS:
		e.handleMDNS(f, ip, u.payload, now, true)
	case (u.sport == 68 && u.dport == 67) || (u.sport == 67 && u.dport == 68):
		e.handleDHCP(f, u.payload, now)
	case u.sport == 5353 || u.dport == 5353:
		e.handleMDNS(f, ip, u.payload, now, false)
	case u.sport == 1900 || u.dport == 1900:
		e.handleSSDP(f, ip, u.payload, now)
	case u.dport == wsdPort && ip.dst == ssdpGroup:
		if !ip.moreFrgs { // the first fragment of a Hello holds a cut document: not read, not malformed (INV-4)
			e.handleWSD(f, ip, u.payload, now, false)
		}
	case u.sport == mndpPort && u.dport == mndpPort:
		e.handleMNDP(f, ip, u.payload, now)
	case u.sport == browsePort && u.dport == browsePort:
		e.handleBrowse(f, ip, u.payload, now)
	case u.dport == ubntPort && ip.dst == limitedBroadcast:
		e.handleUbnt(f, ip, u.payload, now)
	case (u.sport == sipPort || u.dport == sipPort) && e.span && !f.lan && e.extract.Headers && !toBox:
		e.readHeaders(f, ip, u.sport, u.dport, u.payload, now)
	case u.dport == 53 && e.span && !f.lan && e.extract.DNS && !toBox:
		e.handleDNSQuery(f, ip, u.payload, now)
	}
}

// answerShape is what an answer to one of the box's discovery questions is, told by its first bytes.
type answerShape uint8

const (
	answerNone answerShape = iota
	answerSSDP             // "HTTP/1.1 200": the answer to an M-SEARCH
	answerWSD              // an XML document: a ProbeMatches
	answerMDNS             // a DNS message with QR set: a legacy unicast answer
	answerSADP             // from port 37020, an XML document whose root is <ProbeMatch>: a Hikvision SADP answer
)

// askAnswer says whether a datagram answers one of the box's own discovery questions, and which: sent to one of the box's addresses,
// at the port of the query socket, from a host on the box's link. It is told by where it goes and what it is, not by its source
// port: many stacks answer from a new, unbound socket (an ephemeral port), not from 1900, 3702 or 5353. A SADP answer is the one
// told by its source port too: SADP answers from 37020 only, and its root element tells it from a WS-Discovery answer that an
// ephemeral port 37020 sent. A datagram that is none of the four shapes is no answer, whatever its port.
func (e *Engine) askAnswer(ip ipv4, u udpDatagram) answerShape {
	if e.askPort == nil {
		return answerNone
	}
	p := e.askPort.Load()
	if p == 0 || uint32(u.dport) != p || !e.ownIP[ip.dst] || !e.onLink(ip.src) {
		return answerNone
	}
	b := u.payload
	switch {
	case bytes.HasPrefix(b, searchAnswerStart):
		return answerSSDP
	case u.sport == sadpPort && sadpShaped(b):
		return answerSADP
	case xmlShaped(b):
		return answerWSD
	case len(b) >= 12 && b[2]&0x80 != 0 && b[2]&0x78 == 0:
		return answerMDNS // QR = 1, opcode 0
	}
	return answerNone
}

var searchAnswerStart = []byte("HTTP/1.1 200")

// atQueryPort says whether a datagram goes to the box's query socket: one of the box's addresses, at the socket's port.
func (e *Engine) atQueryPort(ip ipv4, u udpDatagram) bool {
	if e.askPort == nil {
		return false
	}
	p := e.askPort.Load()
	return p != 0 && uint32(u.dport) == p && e.ownIP[ip.dst]
}

// xmlShaped says whether b starts like an XML document: a '<' after an optional byte order mark and white space.
func xmlShaped(b []byte) bool {
	b = bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))
	b = bytes.TrimLeft(b, " \t\r\n")
	return len(b) > 0 && b[0] == '<'
}

// selfAnnounce reads the address of a host that announces itself to its whole link (selfPorts) from its own address: the source
// of such a packet (selfSource) is the sender's own address (observe.SelfIP).
func (e *Engine) selfAnnounce(f frame, ip ipv4, now time.Time) {
	if !f.src.usable() || !e.selfSource(ip) {
		return
	}
	// to a broadcast address (NetBIOS, browse): a relay's copy carries the host's address under the relay's MAC. Multicast (mDNS,
	// SSDP, LLMNR, WS-Discovery) is sent with a TTL of 1 to 4 or 255 by its own rules and keeps selfSource's test alone.
	if !ip.dst.IsMulticast() && !e.sentByItsHost(f, ip, now) {
		return
	}
	e.addAddress(now, f.src, observe.SelfIP, ip.src, ConfSelfIP)
}

func (e *Engine) handleDHCP(f frame, b []byte, now time.Time) {
	m, err := parseDHCP(b)
	if err != nil {
		e.drop("malformed_dhcp")
		return
	}
	if !m.clientMAC.usable() {
		return
	}
	// the addresses inside the message are as much "the host" as the IP header: INV-7 applies to them too
	for _, a := range []netip.Addr{m.clientIP, m.yourIP, m.requestedIP} {
		if a.IsValid() && e.excluded(a, netip.Addr{}, 0, 0) {
			return
		}
	}
	switch m.op {
	case 1: // a client asks: it exists, and it may give its name. Only the client itself may speak for its MAC.
		if m.clientMAC != f.src {
			e.drop("dhcp_mac_mismatch")
			return
		}
		e.noteDevice(m.clientMAC, now)
		e.add(now, m.clientMAC, m.clientIP, observe.MAC, m.clientMAC.String(), ConfMACBinding)
		if m.hostname != "" {
			e.add(now, m.clientMAC, m.clientIP, observe.Hostname, m.hostname, ConfDHCPName)
		}
		if os := dhcpOS(m.vendorClass); os != "" {
			e.add(now, m.clientMAC, m.clientIP, observe.OS, os, ConfDHCPOS)
		}
		if k := dhcpWindowsKind(m.vendorRaw); k != "" {
			e.add(now, m.clientMAC, m.clientIP, observe.Kind, k, ConfWindowsKind)
		}
		e.say(now, m.clientMAC, observe.SaysDHCPVendor, m.vendorRaw) // core reads it and keeps only what it says, never the text
		// A REQUEST in the SELECTING state (RFC 2131 4.3.2: option 50 and option 54, no ciaddr) takes the address the server named
		// in its offer: the address the client is about to hold (intended), not yet bound (the server's ACK binds it).
		if m.msgType == 3 && m.requestedIP.IsValid() && m.serverID.IsValid() && !m.clientIP.IsValid() {
			e.addAddress(now, m.clientMAC, observe.IntendedIP, m.requestedIP, ConfIntendedIP)
		}
	case 2: // a server answers: the ACK binds an address to a MAC, and goes to that MAC (or to everybody)
		if m.clientMAC != f.dst && f.dst != (mac{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}) {
			e.drop("dhcp_mac_mismatch")
			return
		}
		if m.msgType == 5 && m.yourIP.IsValid() {
			e.noteBinding(m.yourIP, m.clientMAC, now)
			e.add(now, m.clientMAC, m.yourIP, observe.MAC, m.clientMAC.String(), ConfMACBinding)
		}
	}
}

// handleMDNS reads an mDNS message. answer: it is a datagram to the query socket (askAnswer), a legacy unicast answer to the box's
// own question, and it counts only when it repeats the ID the box asked with (asked.go).
func (e *Engine) handleMDNS(f frame, ip ipv4, b []byte, now time.Time, answer bool) {
	m, err := parseDNS(b)
	if err != nil {
		e.drop("malformed_mdns")
		return
	}
	if !m.response || !f.src.usable() {
		return
	}
	if answer && (e.asked == nil || !e.asked.SentDNSID(m.id)) {
		return // not an answer to the box's question: somebody else's datagram to the same port
	}
	if answer && len(m.records) > 0 {
		e.addAddress(now, f.src, observe.SelfIP, ip.src.Unmap(), ConfSelfIP) // its own answer from its own address on the box's link (INV-11)
	}
	hint := e.linkHint(ip.src) // a sender of another subnet on the same wire is known by its MAC only
	// An A record of the sender's own address, in an answer to 224.0.0.251 (never forwarded): the sender is on the wire whatever its
	// subnet, so the address is its own (selfSource); an answer sent elsewhere keeps the on-link rule.
	aHint := hint
	linkWide := neverForwarded(ip.dst) && e.selfSource(ip)
	if linkWide {
		aHint = ip.src.Unmap()
	}
	// A sender whose SRV records name more than one host (a reflector, a sleep proxy) speaks for others: no service type or TXT
	// record of it is read as its own (says.go, mdnsOwnerOf).
	owner := e.mdnsOwnerOf(f.src, m, ip.src, now)
	proxied := false
	for _, r := range m.records {
		switch r.rtype {
		case dnsTypeA:
			host, ok := strings.CutSuffix(strings.ToLower(r.name), ".local")
			// only the sender's own address counts: a name pointing at someone else is not evidence about this MAC
			if ok && len(r.data) == 4 && netip.AddrFrom4([4]byte(r.data)) == ip.src && hostnameOK(host) {
				e.add(now, f.src, aHint, observe.Hostname, host, ConfMDNSName)
			}
		case dnsTypePTR:
			svc, ok := strings.CutSuffix(strings.ToLower(r.name), ".local")
			if k, found := mdnsKinds[svc]; ok && found {
				if owner.proxy {
					proxied = true
					continue
				}
				e.add(now, f.src, hint, observe.Kind, k.kind, k.conf)
			}
		case dnsTypeTXT:
			if v, conf, ok := mdnsModel(strings.ToLower(r.name), txtPairs(r.data)); ok {
				if owner.proxy {
					proxied = true
					continue
				}
				e.add(now, f.src, hint, observe.Model, v, conf)
			}
		}
	}
	if proxied {
		e.drop("mdns_proxy")
	}
	// The texts go only from a message to the link (never forwarded: the sender is on the wire) or from an answer to the box's own
	// question (askAnswer: on-link), never from one a router may have forwarded with its own MAC.
	if linkWide || answer {
		e.sayMDNS(now, f.src, m, owner)
	}
}

// handleWSD reads a WS-Discovery message: a Hello multicast to the discovery group (answer false), or a ProbeMatches unicast to the
// box's query socket (answer true; it counts only when its RelatesTo is a MessageID the box sent). What a device states about
// itself goes to its own MAC, so the sender must be on the box's link, and a transport address (XAddrs) it states must be its own.
// A ProbeMatch may state none: wsdd's, from a Samba host, names only types.
func (e *Engine) handleWSD(f frame, ip ipv4, b []byte, now time.Time, answer bool) {
	m, err := parseWSD(b)
	if err != nil {
		if !errors.Is(err, errIgnore) {
			e.drop("malformed_udp")
		}
		return
	}
	if !f.src.usable() || !e.onLink(ip.src) {
		return
	}
	if answer {
		if m.kind != wsdProbeMatch || e.asked == nil || !e.asked.SentMessageID(m.relatesTo) {
			return // not an answer to a Probe of the box
		}
	} else if m.kind != wsdHello {
		return // a ProbeMatch to the group answers somebody else's Probe: nothing ties it to a question
	}
	hint := ip.src.Unmap()
	stated := false
	for _, match := range m.matches {
		if match.hasXAddrs && !slices.ContainsFunc(match.xaddrs, func(x string) bool { a, ok := xaddrHost(x); return ok && a == hint }) {
			continue // it states addresses and none kept is this sender's: nothing in it is about this sender
		}
		if answer && !stated {
			// the sender's own answer to the box's question, from its own address on the box's link: that address is its own
			// (INV-11), and a host whose answer names no kind (a Windows or Samba host's wsdp:Device, pub:Computer) still
			// reaches inventory by it
			e.addAddress(now, f.src, observe.SelfIP, hint, ConfSelfIP)
			stated = true
		}
		kind, model := wsdFacts(match)
		if kind != "" {
			e.add(now, f.src, hint, observe.Kind, kind, ConfWSDKind)
		}
		if model != "" {
			e.add(now, f.src, hint, observe.Model, model, ConfWSDModel)
		}
	}
}

// handleSADP reads a Hikvision SADP ProbeMatch to the box's query socket (askAnswer). cut: the datagram is fragmented and b is
// its first fragment, read up to the cut (parseSADP). It counts only when its Uuid is one the box's inquiry carried, and what it
// states is about its sender only: the MAC element must be the frame's source and the IPv4Address element the packet's source,
// which must be on the box's link; else nothing is added. The serial number and the other elements are never read into a value.
func (e *Engine) handleSADP(f frame, ip ipv4, b []byte, now time.Time, cut bool) {
	m, err := parseSADP(b, cut)
	if err != nil {
		if !errors.Is(err, errIgnore) {
			e.drop("malformed_udp")
		}
		return
	}
	if !f.src.usable() || !e.onLink(ip.src) || e.asked == nil || !e.asked.SentSADPUUID(strings.TrimSpace(m.uuid)) ||
		strings.TrimSpace(m.types) != "inquiry" {
		return // not an answer to the box's inquiry
	}
	stated, ok := sadpMAC(m.mac)
	if !ok || stated != f.src {
		return
	}
	if a, err := netip.ParseAddr(strings.TrimSpace(m.ipv4)); err != nil || a != ip.src.Unmap() {
		return
	}
	hint := ip.src.Unmap()
	e.addAddress(now, f.src, observe.SelfIP, hint, ConfSelfIP) // its own answer from its own address on the box's link (INV-11)
	kind, model, os := sadpFacts(m)
	if kind != "" {
		e.add(now, f.src, hint, observe.Kind, kind, ConfVendorKind)
	}
	if model != "" {
		e.add(now, f.src, hint, observe.Model, model, ConfVendorModel)
	}
	if os != "" {
		e.add(now, f.src, hint, observe.OS, os, ConfVendorOS)
	}
}

// handleUbnt reads a UniFi device's unasked announcement, broadcast to 255.255.255.255:10001 (never forwarded: the sender is on the
// box's wire). It is the sender's own only when its MAC record is the frame's source and an address record names that MAC with
// the packet's source; else nothing is added.
func (e *Engine) handleUbnt(f frame, ip ipv4, b []byte, now time.Time) {
	a, err := parseUbnt(b)
	if err != nil {
		if !errors.Is(err, errIgnore) {
			e.drop("malformed_udp")
		}
		return
	}
	if !f.src.usable() || !a.states(f.src, ip.src.Unmap()) {
		return
	}
	if e.selfSource(ip) {
		e.addAddress(now, f.src, observe.SelfIP, ip.src, ConfSelfIP)
	}
	hint := e.linkHint(ip.src)
	kind, model, os, hostname := ubntFacts(a)
	if kind != "" {
		e.add(now, f.src, hint, observe.Kind, kind, ConfVendorKind)
	}
	if model != "" {
		e.add(now, f.src, hint, observe.Model, model, ConfVendorModel)
	}
	if os != "" {
		e.add(now, f.src, hint, observe.OS, os, ConfVendorOS)
	}
	if hostname != "" {
		e.add(now, f.src, hint, observe.Hostname, hostname, ConfVendorName)
	}
}

func (e *Engine) handleSSDP(f frame, ip ipv4, b []byte, now time.Time) {
	m, err := parseSSDP(b)
	if err != nil {
		if !errors.Is(err, errIgnore) {
			e.drop("malformed_ssdp")
		}
		return
	}
	if !f.src.usable() {
		return
	}
	// A multicast router forwards SSDP with its own MAC and the far sender's address: what it states is about nobody this frame names,
	// so nothing of it is read. A device of another network on the same wire (a VLAN of a trunk on a SPAN port) sends with its own MAC:
	// its announcement is read by its MAC only, with no address, when that MAC is no router's (offLinkOwn).
	hint := netip.Addr{}
	switch {
	case e.onLink(ip.src):
		hint = ip.src.Unmap()
	case !e.says.offLinkOwn(f.src, now):
		if m.server != "" {
			e.drop("says_off_link")
		}
		return
	}
	e.say(now, f.src, observe.SaysSSDPServer, m.server)
	if hint.IsValid() {
		e.locate(now, f.src, hint, m) // a root device's own LOCATION, for core to decide on (INV-14)
	} else if m.location != "" && strings.EqualFold(m.nt, upnpRoot) {
		e.drop("upnp_off_link") // another network's device, read by its MAC only: no address of it to ask
	}
	// Only a model (and a firmware) read from a known layout, never the header itself (ssdp.go).
	model, os := parseSSDPServer(m.server)
	if model != "" {
		e.add(now, f.src, hint, observe.Model, model, ConfSSDPModel)
	}
	if os != "" {
		e.add(now, f.src, hint, observe.OS, os, ConfSSDPModel)
	}
	if strings.Contains(m.nt, "InternetGatewayDevice") {
		e.add(now, f.src, hint, observe.Kind, "router", ConfSSDPKind)
	}
}

// handleMNDP reads a MikroTik's announcement. Its own address (the packet's source, under the same rules as selfAnnounce) is
// self_ip, and only when the MAC it names is the frame's source (a router may relay or a host may forge another card's
// announcement); an IPv4 address it names that is not its source is stated_ip. Its name and board are read; the version is
// RouterOS's only from a MAC whose OUI MikroTik registered, since the platform the frame names is the brand its owner chose.
func (e *Engine) handleMNDP(f frame, ip ipv4, b []byte, now time.Time) {
	m, err := parseMNDP(b)
	if err != nil {
		e.drop("malformed_udp") // the payload of a UDP datagram that cannot be what its port says
		return
	}
	if !f.src.usable() || (m.hasMAC && m.mac != f.src) {
		return
	}
	if m.ipv4.IsValid() && e.excluded(m.ipv4, netip.Addr{}, 0, 0) {
		return
	}
	e.noteDevice(f.src, now)
	e.add(now, f.src, netip.Addr{}, observe.MAC, f.src.String(), ConfMACBinding)
	if e.selfSource(ip) {
		e.addAddress(now, f.src, observe.SelfIP, ip.src, ConfSelfIP)
	}
	if m.ipv4.IsValid() && m.ipv4 != ip.src {
		e.addAddress(now, f.src, observe.StatedIP, m.ipv4, ConfStatedIP)
	}
	if hostnameOK(m.identity) {
		e.add(now, f.src, netip.Addr{}, observe.Hostname, m.identity, ConfLLDPName)
	}
	if m.board != "" {
		e.add(now, f.src, netip.Addr{}, observe.Model, m.board, ConfLLDPDesc)
	}
	if v := routerOSVersion(m.version); v != "" && vendorOf(f.src) == vendorMikroTik {
		e.add(now, f.src, netip.Addr{}, observe.OS, "RouterOS "+v, ConfLLDPDesc)
	}
}

// handleBrowse reads a Windows browse announcement: the computer's name, and "Microsoft Windows" when the server type says Windows NT
// and not Samba, with the type pc or server from Windows' TTL 128; all only from a frame that was not relayed. All are hints below
// what a device states about its own system (0.4, the type 0.2); the address is selfAnnounce's.
func (e *Engine) handleBrowse(f frame, ip ipv4, b []byte, now time.Time) {
	a, err := parseBrowse(b)
	if err != nil {
		if !errors.Is(err, errIgnore) {
			e.drop("malformed_udp")
		}
		return
	}
	// the datagram must name its own sender: a NetBIOS datagram server relaying another host's announcement speaks for that host
	if !f.src.usable() || a.datagramFrom != ip.src {
		return
	}
	e.noteDevice(f.src, now)
	// A switch or router that relays UDP 138 (ip helper-address, a directed broadcast) keeps the PC's addresses, in the IP header and
	// the datagram, but sends the copy from its own MAC: its name, OS and type would land on the relay (a switch named after a PC).
	if !e.sentByItsHost(f, ip, now) {
		return
	}
	if a.name != "" {
		e.add(now, f.src, netip.Addr{}, observe.Hostname, a.name, ConfBrowseName)
	}
	if a.windows() {
		e.add(now, f.src, netip.Addr{}, observe.OS, "Microsoft Windows", ConfBrowseOS)
		if ip.ttl == windowsTTL {
			e.add(now, f.src, netip.Addr{}, observe.Kind, a.windowsKind(), ConfWindowsKind)
		}
	}
}

// sentByItsHost says a broadcast datagram is as its IP source's host sent it on its own wire, not a copy a switch or router relayed
// under its own MAC (ip helper-address, a directed broadcast): an initial TTL, to the Ethernet broadcast, and from the MAC ARP binds
// the address to when the box keeps that binding.
func (e *Engine) sentByItsHost(f frame, ip ipv4, now time.Time) bool {
	return initialTTL(ip.ttl) && f.dst == broadcastMAC && !e.heldByOther(ip.src, f.src, now)
}

// windowsTTL is the initial IP TTL of Windows; broadcastMAC the Ethernet broadcast address a browse announcement is sent to.
const windowsTTL = 128

var broadcastMAC = mac{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}

// ---- SPAN metadata (only with Span on, and only the kinds the admin switched on) ----

func (e *Engine) addMeta(it MetaItem) {
	if len(e.meta) >= maxMeta {
		e.drop("metadata_dropped")
		return
	}
	e.meta = append(e.meta, it)
}

func (e *Engine) handleDNSQuery(f frame, ip ipv4, b []byte, now time.Time) {
	m, err := parseDNS(b)
	if err != nil {
		e.drop("malformed_dns")
		return
	}
	if m.response || m.opcode != 0 {
		return
	}
	for i, q := range m.questions {
		if i == 4 {
			break
		}
		name := strings.ToLower(q.name)
		if !hostnameOK(name) {
			e.drop("dns_name_rejected")
			continue
		}
		e.addMeta(MetaItem{Kind: MetaDNS, At: now, SrcMAC: f.src.String(), SrcIP: ip.src, DstIP: ip.dst, Name: name, QType: q.qtype})
	}
}

func (e *Engine) handleTCP(f frame, ip ipv4, t tcpSegment, now time.Time) {
	if e.extract.Headers && len(t.payload) > 0 {
		e.readHeaders(f, ip, t.sport, t.dport, t.payload, now)
	}
	switch {
	case e.extract.TLSSNI && (t.dport == 443 || t.dport == 8443):
		name, err := parseClientHelloSNI(t.payload)
		if err != nil {
			if !errors.Is(err, errIgnore) {
				e.drop("malformed_tls")
			}
			return
		}
		e.addMeta(MetaItem{Kind: MetaSNI, At: now, SrcMAC: f.src.String(), SrcIP: ip.src, DstIP: ip.dst, Name: name})
	case e.extract.HTTPHost && (t.dport == 80 || t.dport == 8080):
		host, err := parseHTTPHost(t.payload)
		if err != nil {
			if !errors.Is(err, errIgnore) {
				e.drop("malformed_http")
			}
			return
		}
		e.addMeta(MetaItem{Kind: MetaHTTP, At: now, SrcMAC: f.src.String(), SrcIP: ip.src, DstIP: ip.dst, Name: host})
	}
}

// countFlow counts a packet in its flow when its direction started the conversation. The start is read from the first packet
// seen: a TCP SYN without ACK starts it; a SYN-ACK or a RST answers (the other side started); a TCP packet in the middle of a
// connection (the capture began after its start) and a UDP datagram from a well-known port to a high one are taken as the
// side with the higher port being the client. Anything else (UDP, ICMP, other protocols, fragments without ports): the first
// packet seen starts it. A new SYN restarts the conversation (ports used again).
func (e *Engine) countFlow(ip ipv4, sport, dport uint16, flags uint8, now time.Time) {
	k := flowKey{ip.src, ip.dst, sport, dport, ip.proto}
	ck := convOf(k)
	syn := ip.proto == protoTCP && flags&(tcpSYN|tcpACK) == tcpSYN
	c := e.convs[ck]
	if c == nil || syn || now.Sub(c.last) >= convIdle {
		if c == nil && len(e.convs) >= maxFlows {
			e.drop("flows_dropped")
			return
		}
		c = &convVal{starter: k, known: true}
		switch {
		case syn:
		case ip.proto == protoTCP && ip.firstFrg && (flags&tcpSYN != 0 || flags&tcpRST != 0):
			c.starter = reverse(k) // a SYN-ACK or a RST answers the other side
		case ip.proto == protoTCP && ip.firstFrg:
			if sport < dport { // mid-connection: the client is the side with the higher port
				c.starter = reverse(k)
			} else if sport == dport {
				c.known = false
			}
		case ip.proto == protoUDP && ip.firstFrg && sport < 1024 && dport >= 1024:
			c.starter = reverse(k) // a service answering a client
		}
		e.convs[ck] = c
	}
	c.last = now
	if !c.known || c.starter != k {
		return
	}
	v := e.flows[k]
	if v == nil {
		if len(e.flows) >= maxFlows {
			e.drop("flows_dropped")
			return
		}
		v = &flowVal{first: now}
		e.flows[k] = v
	}
	v.packets++
	v.bytes += uint64(ip.totalLen) //nolint:gosec // totalLen comes from a 16-bit field and is never negative
	v.last = now
}

// ---- hand-out ----

// Pending is how many observations wait to be drained. Metadata is not counted: it never makes the capture flush early (a flood
// of names would otherwise turn every packet into a flush), it waits for the flush timer, bounded by maxMeta.
func (e *Engine) Pending() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.obs)
}

// Drain hands out what accumulated and clears it. Flow counters are handed out once a minute (or when final
// is true), each flow as one item with its totals.
func (e *Engine) Drain(now time.Time, final bool) ([]observe.Observation, []MetaItem) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.flows) > 0 && (final || now.Sub(e.flowsSince) >= flowWindow) {
		for k, v := range e.flows {
			if len(e.meta) >= maxMeta {
				e.drop("metadata_dropped")
				break
			}
			e.meta = append(e.meta, MetaItem{Kind: MetaFlow, At: v.last, First: v.first, SrcIP: k.src, DstIP: k.dst,
				Proto: k.proto, SrcPort: k.sport, DstPort: k.dport, Packets: v.packets, Bytes: v.bytes})
		}
		clear(e.flows)
		e.flowsSince = now
	}
	if final || now.Sub(e.convsPruned) >= flowWindow { // once a window: forget the conversations that went quiet
		e.convsPruned = now
		for k, c := range e.convs {
			if final || now.Sub(c.last) >= convIdle {
				delete(e.convs, k)
			}
		}
	}
	obs, meta := e.obs, e.meta
	e.obs, e.meta, e.saysQueued = nil, nil, 0
	return obs, meta
}

// Unmark forgets that obs were sent, so a failed delivery is not suppressed as a repeat. A vendor row stays owed in
// the book, so it goes out again with the next frame of its MAC.
func (e *Engine) Unmark(obs []observe.Observation) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, o := range obs {
		if spare(o.Field) {
			e.forgetSays(o)
			continue
		}
		delete(e.sent, obsKey{o.AssetHint.MAC, o.AssetHint.IP.String(), string(o.Field), o.Value})
	}
}

// Delivered says that obs reached the inventory or were refused by it for good: the vendor rows among them are no longer
// owed to it.
func (e *Engine) Delivered(obs []observe.Observation) {
	for _, o := range obs {
		if o.Field == observe.Vendor {
			if m, ok := parseMAC(o.AssetHint.MAC); ok {
				e.book.vendorDone(m)
			}
		}
	}
}

// Requeue puts observations whose delivery failed back at the head of the queue, to be sent as one batch later.
// They stay marked as sent, so a repeat of the same frame does not queue them twice. When the queue would exceed
// maxPending the oldest observations are dropped and counted (the memory queue is the only queue).
func (e *Engine) Requeue(obs []observe.Observation) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.obs = append(append(make([]observe.Observation, 0, len(obs)+len(e.obs)), obs...), e.obs...)
	for _, o := range obs {
		if spare(o.Field) {
			e.saysQueued++
		}
	}
	if over := len(e.obs) - maxPending; over > 0 {
		e.discardOldest(over)
	}
}

// discardOldest drops n queued items, counts them, and forgets that they were sent so that they may come again: the oldest says
// items first (a device states its text again within the hour, and a text without the device's rows reaches nothing), then the
// oldest observations. The caller holds mu.
func (e *Engine) discardOldest(n int) {
	for n > 0 && e.saysQueued > 0 {
		i := slices.IndexFunc(e.obs, func(o observe.Observation) bool { return spare(o.Field) })
		if i < 0 {
			e.saysQueued = 0
			break
		}
		e.forgetSays(e.obs[i])
		e.drop("observations_dropped")
		e.obs = slices.Delete(e.obs, i, i+1)
		e.saysQueued--
		n--
	}
	n = min(n, len(e.obs))
	for _, o := range e.obs[:n] {
		delete(e.sent, obsKey{o.AssetHint.MAC, o.AssetHint.IP.String(), string(o.Field), o.Value})
		e.drop("observations_dropped")
		if m, ok := parseMAC(o.AssetHint.MAC); ok && o.Field == observe.Refused { // a lost refusal report is made again
			e.book.refusalLost(m, observe.Field(o.Value))
		}
	}
	e.obs = e.obs[n:]
}
