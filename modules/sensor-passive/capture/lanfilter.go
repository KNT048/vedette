package capture

// bpfInsn is one classic BPF instruction (struct sock_filter). The program is plain data here so that a test can run it on any
// system; afpacket_linux.go hands it to the kernel.
type bpfInsn struct {
	Op     uint16
	Jt, Jf uint8
	K      uint32
}

// Classic BPF opcodes the program uses (linux/filter.h).
const (
	bpfLdBAbs    = 0x30 // A = byte at K
	bpfLdHAbs    = 0x28 // A = half word at K
	bpfLdWInd    = 0x40 // A = word at X+K
	bpfLdxBMsh   = 0xb1 // X = 4*(byte at K & 0xf)
	bpfJeqK      = 0x15
	bpfJsetK     = 0x45
	bpfRetK      = 0x06
	bpfAcceptAll = 0x40000 // accept the whole frame (the kernel cuts to its length)
)

// lanFilter keeps, of what reaches the discovery card while a SPAN card is the listened one, only what discovery reads, before a
// frame is copied to the sensor (the rest, the box's own web and download traffic, stays in the kernel):
//  1. a group destination MAC (the low bit of the first byte, the same with or without a VLAN tag): LLDP, CDP, MNDP, SSDP and
//     WS-Discovery of the joined group, mDNS, ARP requests, DHCP and browse broadcasts, IGMP queries;
//  2. ARP to the box (the replies to its own requests bind an address to a MAC, ConfMACBinding);
//  3. an untagged, unfragmented IPv4 UDP datagram whose payload starts "HTTP": an SSDP search answer, which goes to the box by
//     unicast from any source port.
//
// Tagged unicast is not kept: a physical card carries the box's own traffic untagged (a tagged management LAN is a VLAN link,
// which is never the discovery card).
var lanFilter = []bpfInsn{
	{Op: bpfLdBAbs, K: 0},               // 0: A = first byte of the destination MAC
	{Op: bpfJsetK, Jt: 10, K: 1},        // 1: group bit → accept
	{Op: bpfLdHAbs, K: 12},              // 2: A = EtherType
	{Op: bpfJeqK, Jt: 8, K: etherARP},   // 3: ARP → accept
	{Op: bpfJeqK, Jf: 8, K: etherIPv4},  // 4: not IPv4 → reject
	{Op: bpfLdBAbs, K: 23},              // 5: A = IP protocol
	{Op: bpfJeqK, Jf: 6, K: protoUDP},   // 6: not UDP → reject
	{Op: bpfLdHAbs, K: 20},              // 7: A = flags and fragment offset
	{Op: bpfJsetK, Jt: 4, K: 0x1fff},    // 8: a later fragment → reject
	{Op: bpfLdxBMsh, K: 14},             // 9: X = IP header length
	{Op: bpfLdWInd, K: 22},              // 10: A = first four payload bytes (14 Ethernet + IP header + 8 UDP)
	{Op: bpfJeqK, Jf: 1, K: 0x48545450}, // 11: "HTTP" → accept, else reject
	{Op: bpfRetK, K: bpfAcceptAll},      // 12: accept
	{Op: bpfRetK, K: 0},                 // 13: reject
}
