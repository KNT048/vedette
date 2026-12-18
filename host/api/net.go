package api

import "time"

// The body of GET /v1/state/net (docs/specs/host-api.md section 5). It reports what the host can
// read without looking at traffic: interface counters from /sys/class/net, addresses, the default
// routes from /proc/net/route and /proc/net/ipv6_route with their gateways' MACs from the kernel's
// neighbour table, the resolvers of resolv.conf and what the host itself wrote to netplan. The number of foreign MACs
// and the time of the last packet on the SPAN card are not here: the sensor measures them.

// Interface roles.
const (
	NetRoleManagement = "management"
	NetRoleSPAN       = "span"
)

// Management modes.
const (
	NetModeDHCP   = "dhcp"
	NetModeStatic = "static"
)

// NetCounters are the kernel's counters of one interface (/sys/class/net/<if>/statistics).
type NetCounters struct {
	RxPackets uint64 `json:"rx_packets"`
	TxPackets uint64 `json:"tx_packets"`
	RxBytes   uint64 `json:"rx_bytes"`
	TxBytes   uint64 `json:"tx_bytes"`
	RxErrors  uint64 `json:"rx_errors"`
	TxErrors  uint64 `json:"tx_errors"`
	RxDropped uint64 `json:"rx_dropped"`
	TxDropped uint64 `json:"tx_dropped"`
}

// NetInterface is one link of the box that core must know as "the box": a network card, or another link that holds an address.
type NetInterface struct {
	Name string `json:"name"`
	MAC  string `json:"mac"`
	// State is the kernel's operstate: "up", "down", "dormant" or "unknown".
	State     string `json:"state"`
	SpeedMbps *int   `json:"speed_mbps"` // null when the link is down or the card does not say
	// Kind is what the kernel says the link is when it is a card (core/linkclass): "ethernet", "wireless", "bond", "team", "bridge",
	// "ovs", "vlan" or "endpoint". Absent: a link that is listed because the box must know its address (a container bridge, a
	// tunnel, an address on a veth) but is no card. An older host sends no kind on any link (see KindsKnown).
	Kind string `json:"kind,omitempty"`
	// ContainerSide marks a link that is no card and is a container's or a guest's side of the box (a veth, a bridge without an uplink
	// port): its addresses are not the box's own on the LAN. A link with neither a kind nor this flag (a macvlan shim, a dummy or vrf
	// service address) is the box itself, and core counts its addresses as the box's (INV-6). Absent from an older host.
	ContainerSide bool `json:"container_side,omitempty"`
	// Role is "management" for the management card, "span" for the SPAN card, "" for any other.
	Role string `json:"role"`
	// Promisc is the kernel's IFF_PROMISC flag. On the SPAN card it is on while the sensor listens
	// (the sensor sets it on its own socket); netplan has no such key.
	Promisc bool `json:"promisc"`
	// Addresses are the IPv4 and IPv6 addresses of the card as CIDR text, "10.0.0.5/24".
	Addresses []string `json:"addresses"`
	// Dynamic are the addresses of Addresses that have a lease (a DHCP lease, an IPv6 SLAAC address): the kernel's IFA_F_PERMANENT
	// flag is unset, what `ip address` prints as "dynamic". [] when none; absent from an older host.
	Dynamic  []string    `json:"dynamic"`
	Counters NetCounters `json:"counters"`
	// SpanBlock is why this card cannot be the SPAN port (one of the SpanBlock* codes); absent when it can. An older host does not
	// send it.
	SpanBlock string `json:"span_block,omitempty"`
}

// KindsKnown says the host that built the answer reports link kinds: at least one link has one. An older host reports none, and
// the cards are then the links that are cards by other facts of its answer (CardsOf in core).
func (s NetState) KindsKnown() bool {
	for _, i := range s.Interfaces {
		if i.Kind != "" {
			return true
		}
	}
	return false
}

// IsCard says whether link i of this answer is a card (or the management or SPAN link): what core offers, uses as "the box's card" and
// counts as the customer's network. The kind decides; an answer of an older host (no link has a kind) is read by what it already
// said: a link it does not mark "not_physical" is a card.
func (s NetState) IsCard(i NetInterface) bool {
	if i.Role != "" {
		return true
	}
	if s.KindsKnown() {
		return i.Kind != ""
	}
	return i.SpanBlock != SpanBlockNotPhysical
}

// Why a card cannot be the SPAN port (NetInterface.SpanBlock). The SPAN port listens only: it must carry nothing the box needs.
const (
	SpanBlockNotPhysical    = "not_physical"    // a VLAN, bridge, bond or virtual link, not a network card
	SpanBlockWireless       = "wireless"        // a Wi-Fi card: it cannot receive a switch mirror
	SpanBlockHasAddress     = "has_address"     // it holds an address that is not link-local
	SpanBlockDefaultRoute   = "default_route"   // a default route goes through it: the box reaches its network by it
	SpanBlockMember         = "member"          // a bond, bridge or VLAN is built on it
	SpanBlockConfigured     = "configured"      // its systemd-networkd file gives it an address, DHCP, a gateway, routes or VLANs
	SpanBlockNetworkManager = "network_manager" // NetworkManager runs: the host does not set cards it may manage
	SpanBlockNoNetworkd     = "no_networkd"     // systemd-networkd does not run (ifupdown): the host's file would do nothing
)

// NetMgmt is the management part of the running configuration, as the host wrote it.
type NetMgmt struct {
	Iface   string   `json:"iface"`
	Mode    string   `json:"mode"`    // "dhcp" or "static"
	Address string   `json:"address"` // CIDR; "" with dhcp
	Gateway string   `json:"gateway"` // "" with dhcp
	DNS     []string `json:"dns"`
	Search  []string `json:"search"`
}

// NetConfig is what the host wrote to its netplan file. Mgmt is null when the host has not written
// one (the box still has the network the installer gave it).
type NetConfig struct {
	Mgmt *NetMgmt `json:"mgmt"`
	SPAN *string  `json:"span"` // name of the SPAN card, or null
	NTP  []string `json:"ntp"`  // the servers of vedette.sources; empty when the file is absent or holds the default pool.ntp.org line (the distribution's own sources stay either way)
}

// NetRoute is a default route the kernel has: IPv4 from /proc/net/route, IPv6 from /proc/net/ipv6_route.
type NetRoute struct {
	Iface string `json:"iface"`
	// Gateway is the next hop as plain address text, never with a zone: an IPv6 link-local next hop ("fe80::1") is on Iface.
	Gateway string `json:"gateway"`
	// MAC is the gateway's link-layer address from the kernel's neighbour table; absent when the table has no usable entry for it
	// on Iface (no traffic yet, or a resolution that failed). Absent from an older host.
	MAC string `json:"mac,omitempty"`
}

// NetPending is a network change that waits for confirmation. Null when none waits.
type NetPending struct {
	RunID    string    `json:"run_id"`
	RevertAt time.Time `json:"revert_at"`
	// RebootAt is set when a revert could not be applied: the host has scheduled a reboot at this
	// time, because the saved configuration on disk is the old one. Not set otherwise.
	RebootAt *time.Time `json:"reboot_at,omitempty"`
}

// NetDecoy is a secondary address the honeypot answers on: what hp/decoys.json holds.
type NetDecoy struct {
	IP  string `json:"ip"`
	MAC string `json:"mac"`
	// Ports is the allow-list of the address; nil (absent) = no allow-list, the address
	// answers every port the honeypot listens on. An older host never sends it.
	Ports *[]DecoyPort `json:"ports,omitempty"`
}

// NetState is the body of GET /v1/state/net.
type NetState struct {
	Interfaces   []NetInterface `json:"interfaces"`
	Config       NetConfig      `json:"config"`
	DefaultRoute *NetRoute      `json:"default_route"`
	// DefaultRoutes6 are the IPv6 default routes of every routing table, each next hop of an equal-cost route on its own, lowest metric
	// first; [] when there is none (absent from an older host).
	DefaultRoutes6 []NetRoute  `json:"default_routes6"`
	Pending        *NetPending `json:"pending"`
	Decoys         []NetDecoy  `json:"decoys"`
	// Resolvers are the DNS servers the box's resolver uses now, whoever set them (a DHCP lease, netplan, an administrator): the
	// nameserver lines of /run/systemd/resolve/resolv.conf and /etc/resolv.conf, without loopback stubs. An older host does not
	// send the field.
	Resolvers []string `json:"resolvers"`
	// Unmanaged says why the host cannot change the box's network (net.apply would be refused with net_backend_unsupported);
	// null when it can. An older host does not send it.
	Unmanaged *NetUnmanaged `json:"unmanaged"`
	// SpanOS is how the host's own upkeep of the SPAN file stands on a box whose network the host does not manage (the file the host
	// puts back when a reinstall removes it); null on a box the host manages, and before its first look. An older host does not send it.
	SpanOS *NetSpanOS `json:"span_os"`
}

// NetSpanOS is the state of the SPAN setting the host keeps in step with the card a person chose (NetState.SpanOS).
type NetSpanOS struct {
	// Status is one of the NetSpanOS* values.
	Status string `json:"status"`
	// Reason says more for blocked ("edited", "newer_file", "not_applied", or a SpanBlock* code); empty otherwise.
	Reason string `json:"reason"`
	// Since is when Status last changed (RFC 3339).
	Since string `json:"since"`
	// Card and MAC are the card the setting is kept for and its address; empty while none.
	Card string `json:"card"`
	MAC  string `json:"mac"`
}

// NetSpanOS statuses (NetSpanOS.Status).
const (
	NetSpanOSNone        = "none"         // nothing to keep: no card was chosen
	NetSpanOSOK          = "ok"           // the file is in place
	NetSpanOSHealed      = "healed"       // the host put the file back (since this start of the host)
	NetSpanOSCardMissing = "card_missing" // the card chosen is not in the box now; the file is left as it is
	NetSpanOSBlocked     = "blocked"      // the host may not or could not put it back (Reason says why)
	NetSpanOSContested   = "contested"    // something removes the file again and again: the host stopped until the card is chosen again
	NetSpanOSHasAddress  = "has_address"  // the file is in place, but the card holds an address
)

// Why the host cannot change the box's network (NetUnmanaged.Reason).
const (
	NetUnmanagedNoNetplan      = "no_netplan"      // netplan is not installed (ifupdown, NetworkManager without netplan)
	NetUnmanagedForeignNetplan = "foreign_netplan" // netplan holds files that are not the host's: the installer did not hand it over
	NetUnmanagedUnreadable     = "unreadable"      // a netplan directory or the host's own file is not plain
)

// MaxNetUnmanagedFiles bounds NetUnmanaged.Files.
const MaxNetUnmanagedFiles = 16

// NetUnmanaged is the reason the host leaves the box's network alone, and the netplan files that are in its way.
type NetUnmanaged struct {
	Reason string `json:"reason"`
	// Files are the netplan files that are not the host's, as full paths ("/etc/netplan/00-installer-config.yaml"), in the order
	// netplan reads the directories, at most MaxNetUnmanagedFiles; [] for the other reasons.
	Files []string `json:"files"`
}

// Commands of the network part (spec 6.5).
const (
	CmdNetApply   = "net.apply"
	CmdNetConfirm = "net.confirm"
	CmdNetRevert  = "net.revert"
	// CmdNetSpan sets the SPAN card of a box whose network the installer did not hand over (state/net.unmanaged set): one
	// systemd-networkd file of the host's own that brings the card up with no address, never a change of the management card.
	CmdNetSpan = "net.span"
	// CmdNetNTP sets only the NTP servers (chrony), on any box: it needs no netplan and no management configuration.
	CmdNetNTP = "net.ntp"
)

// Refusal codes (HTTP 412) and run-ending codes of the network commands (spec 11).
const (
	CodeAddressConflict       = "address_conflict"
	CodeGatewayOutsideSubnet  = "gateway_outside_subnet"
	CodeSameIface             = "same_iface"
	CodeIfaceUnknown          = "iface_unknown"
	CodeNetBackendUnsupported = "net_backend_unsupported"
	CodeConnectivityCheckFail = "connectivity_check_failed"
	CodeSPANHasAddress        = "span_has_address"
	CodeSPANNotPhysical       = "span_not_physical"
	CodeNotConfirmed          = "not_confirmed"
	CodeCancelled             = "cancelled"
	CodeRevertedByReboot      = "reverted_by_reboot"
	CodeRevertFailed          = "revert_failed"
	CodeNetplanApplyFailed    = "netplan_apply_failed"
	CodeNTPNotApplied         = "ntp_not_applied"
	CodePendingInvalid        = "pending_invalid"
	CodeConfirmFailed         = "confirm_failed"
	CodeARPProbeFailed        = "arp_probe_failed"
	CodeBootIDUnreadable      = "boot_id_unreadable"
	DefaultConfirmTimeoutS    = 120
	MinConfirmTimeoutS        = 30
	MaxConfirmTimeoutS        = 600
	MaxNTPServers             = 4
)

// NetApplyMgmt is the management card of net.apply.
type NetApplyMgmt struct {
	Iface   string   `json:"iface"`
	Mode    string   `json:"mode"`    // "dhcp" | "static"
	Address string   `json:"address"` // CIDR; required with static
	Gateway string   `json:"gateway"` // optional with static
	DNS     []string `json:"dns"`
}

// NetApplySPAN is the SPAN card of net.apply; Iface null (or the whole object absent) means none.
type NetApplySPAN struct {
	Iface *string `json:"iface"`
}

// NetApplyArgs is the desired state of the part Vedette manages (spec 6.5): every call carries the
// whole state, so a field left out means "none", never "keep".
type NetApplyArgs struct {
	Mgmt NetApplyMgmt `json:"mgmt"`
	SPAN NetApplySPAN `json:"span"`
	// NTP holds up to four IPv4 addresses or names, added to the sources of the distribution's own chrony configuration; empty writes the default `pool pool.ntp.org` into vedette.sources.
	NTP []string `json:"ntp"`
	// ConfirmTimeoutS is the confirm window of a management change, 30 to 600; 0 means 120.
	ConfirmTimeoutS int `json:"confirm_timeout_s"`
}

// NetSpanArgs are the args of net.span: the card, or null for none.
type NetSpanArgs struct {
	Iface *string `json:"iface"`
}

// Codes of net.span besides span_not_physical and span_has_address.
const (
	CodeSpanCardInUse          = "span_card_in_use"         // 412: the card carries something the box needs (SpanBlock default_route, member, configured, wireless)
	CodeSpanBackendUnsupported = "span_backend_unsupported" // 412: NetworkManager runs, systemd-networkd does not, or the host's file is not plain
	CodeSpanNetworkManaged     = "span_network_managed"     // 412: the host manages the network: the SPAN card goes with net.apply
	CodeSpanNotApplied         = "span_not_applied"         // run failure: networkctl did not take the change, or the management card moved; undone
)

// NetNTPArgs are the args of net.ntp: up to four IPv4 addresses or names added to the distribution's own chrony sources; empty
// writes the default `pool pool.ntp.org` into vedette.sources (the same rule as NetApplyArgs.NTP).
type NetNTPArgs struct {
	NTP []string `json:"ntp"`
}

// NetRunArgs are the args of net.confirm and net.revert: the run that waits.
type NetRunArgs struct {
	RunID string `json:"run_id"`
}

// NetApplyResult is the result of net.apply. Confirm is true when the run waits for net.confirm.
type NetApplyResult struct {
	Changed bool `json:"changed"`
	Confirm bool `json:"confirm"`
}
