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
	bpfLdWAbs    = 0x20 // A = word at K
	bpfLdBAbs    = 0x30 // A = byte at K
	bpfLdHAbs    = 0x28 // A = half word at K
	bpfLdHInd    = 0x48 // A = half word at X+K
	bpfLdxBMsh   = 0xb1 // X = 4*(byte at K & 0xf)
	bpfAndK      = 0x54 // A &= K
	bpfJeqK      = 0x15
	bpfJsetK     = 0x45
	bpfRetK      = 0x06
	bpfAcceptAll = 0x40000 // accept the whole frame (the kernel cuts to its length)
)

// lanFilterFor keeps, of what reaches the discovery card while a SPAN card is the listened one, only what discovery reads, before
// a frame is copied to the sensor (the rest stays in the kernel: the box's own web and download traffic, and the IPv4 multicast
// streams a switch floods, cameras and IPTV, which would otherwise take the Engine's lock from the SPAN card's reader):
//  1. a group destination MAC (the low bit of the first byte, the same with or without a VLAN tag), but of the IPv4 multicast
//     MACs (01:00:5e) only 224.0.0.x (01:00:5e:00:00:xx: mDNS, IGMP queries, LLMNR) and the discovery group 239.255.255.250
//     (01:00:5e:7f:ff:fa: SSDP, WS-Discovery); broadcast (ARP requests, DHCP, browse, MNDP) and the other group MACs (LLDP, CDP,
//     IPv6) are kept;
//  2. ARP to the box (the replies to its own requests bind an address to a MAC, ConfMACBinding);
//  3. an untagged IPv4 UDP datagram to askPort, the box's query socket, that is no fragment at all (neither more fragments nor an
//     offset), whatever its payload and source port: the answers to the SSDP, WS-Discovery and mDNS questions, which come by
//     unicast from any port; and the first fragment (more fragments, offset 0: its UDP header is there) of a datagram from port
//     37020 to askPort, a Hikvision SADP answer, which is longer than a frame and which the engine reads up to the cut (INV-4).
//     No other fragment to the query port passes: a fragment with an offset has no UDP header, so nothing in it can be checked.
//     (Clause 1 has no fragment test: a fragment to a kept group or to broadcast passes it, and the engine reads no fragment of
//     those.) askPort 0 (no query socket): no unicast datagram passes. The read loop attaches the program again when the port changes (portFilter).
//
// Tagged unicast is not kept: a physical card carries the box's own traffic untagged (a tagged management LAN is a VLAN link,
// which is never the discovery card).
func lanFilterFor(askPort uint16) []bpfInsn {
	toPort := bpfInsn{Op: bpfJeqK, Jf: 5, K: uint32(askPort)} // 20: the query port → 21, else reject
	if askPort == 0 {
		toPort = bpfInsn{Op: bpfJeqK, Jt: 5, Jf: 5} // 20: never
	}
	return []bpfInsn{
		{Op: bpfLdBAbs, K: 0},                        // 0: A = first byte of the destination MAC
		{Op: bpfJsetK, Jf: 9, K: 1},                  // 1: unicast → 11
		{Op: bpfLdWAbs, K: 0},                        // 2: A = the first four bytes of the destination MAC
		{Op: bpfJeqK, Jf: 2, K: 0x01005e00},          // 3: not 01:00:5e:00 → 6
		{Op: bpfLdBAbs, K: 4},                        // 4: A = its fifth byte
		{Op: bpfJeqK, Jt: 19, Jf: 20, K: 0},          // 5: 01:00:5e:00:00:xx (224.0.0.x) → accept, else reject
		{Op: bpfJeqK, Jf: 2, K: 0x01005e7f},          // 6: not 01:00:5e:7f → 9
		{Op: bpfLdHAbs, K: 4},                        // 7: A = its last two bytes
		{Op: bpfJeqK, Jt: 16, Jf: 17, K: 0xfffa},     // 8: 01:00:5e:7f:ff:fa (239.255.255.250) → accept, else reject
		{Op: bpfAndK, K: 0xffffff00},                 // 9: the first three bytes
		{Op: bpfJeqK, Jt: 15, Jf: 14, K: 0x01005e00}, // 10: any other IPv4 multicast → reject; broadcast, LLDP, CDP, IPv6 → accept
		{Op: bpfLdHAbs, K: 12},                       // 11: A = EtherType
		{Op: bpfJeqK, Jt: 12, K: etherARP},           // 12: ARP → accept
		{Op: bpfJeqK, Jf: 12, K: etherIPv4},          // 13: not IPv4 → reject
		{Op: bpfLdBAbs, K: 23},                       // 14: A = IP protocol
		{Op: bpfJeqK, Jf: 10, K: protoUDP},           // 15: not UDP → reject
		{Op: bpfLdHAbs, K: 20},                       // 16: A = flags and fragment offset
		{Op: bpfJsetK, Jt: 8, K: 0x1fff},             // 17: a fragment offset (no UDP header) → reject
		{Op: bpfLdxBMsh, K: 14},                      // 18: X = IP header length
		{Op: bpfLdHInd, K: 16},                       // 19: A = the UDP destination port (14 Ethernet + IP header + 2)
		toPort,                                       // 20
		{Op: bpfLdHAbs, K: 20},                       // 21: A = flags and fragment offset again
		{Op: bpfJsetK, Jf: 2, K: 0x2000},             // 22: no more fragments → accept
		{Op: bpfLdHInd, K: 14},                       // 23: A = the UDP source port of the first fragment
		{Op: bpfJeqK, Jf: 1, K: sadpPort},            // 24: 37020 (a SADP answer) → accept, else reject
		{Op: bpfRetK, K: bpfAcceptAll},               // 25: accept
		{Op: bpfRetK, K: 0},                          // 26: reject
	}
}

// lldpFilter keeps LLDP and nothing else: the reader of a bridge's uplink port. A bridge never forwards LLDP
// (01:80:c2:00:00:0e) to its own link, so the box's own switch, which announces itself in LLDP, is heard only on a port.
var lldpFilter = []bpfInsn{
	{Op: bpfLdHAbs, K: 12},                    // 0: A = EtherType
	{Op: bpfJeqK, Jt: 0, Jf: 1, K: etherLLDP}, // 1: LLDP → accept, else reject
	{Op: bpfRetK, K: bpfAcceptAll},            // 2: accept
	{Op: bpfRetK, K: 0},                       // 3: reject
}
