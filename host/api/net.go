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
	// A newer host no longer sends network_manager or no_networkd: it sets the card through whichever tool owns it (NetSpanOS.Owner).
	SpanBlockRoleVM        = "role_vm"        // a virtual machine definition uses the card (libvirt)
	SpanBlockRoleContainer = "role_container" // a container network is built on the card (macvlan or ipvlan parent)
)

// SpanBlockAnywayAllowed says whether a person may choose a card with this block anyway (NetSpanArgs.Anyway).
func SpanBlockAnywayAllowed(block string) bool {
	return block == SpanBlockRoleVM || block == SpanBlockRoleContainer
}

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
	// SpanVia is the command that sets the SPAN card: NetSpanViaSpan (net.span, through the card's owner) or NetSpanViaApply (net.apply,
	// in the netplan the host writes: its own 90-vedette.yaml or the installer's hand-over exists). It is not the same as Unmanaged: a
	// box with netplan installed and empty netplan directories has Unmanaged null and is still set by net.span. An older host does not
	// send it; the reader then takes Unmanaged == null as net.apply.
	SpanVia string `json:"span_via"`
	// SpanOS is how the host's own upkeep of the SPAN file stands on a box whose network the host does not manage (the file the host
	// puts back when a reinstall removes it); null on a box the host manages, and before its first look. An older host does not send it.
	SpanOS *NetSpanOS `json:"span_os"`
	// Consent is the box's agreement that the host sets the network cards Vedette uses, including files it did not write; null when
	// there is none (then the host writes only its own systemd-networkd SPAN file). An older host does not send it.
	Consent *NetConsent `json:"consent"`
	// NetDrift says the network file the host keeps (90-vedette.yaml) is no longer what the host last confirmed: it is gone, was edited, or
	// is not a plain file. Null when the file is what the host recorded, when the box was never handed over, and while a change waits for
	// confirmation. An older host does not send it.
	NetDrift *NetDrift `json:"net_drift"`
	// Management is what the host may do with the box's own connection (the management card) and, when it may not change it, which
	// setup holds it. Decided from files and the kernel's link and route lists only: it runs no program. An older host does not send it.
	Management *NetManagement `json:"management"`
}

// NetManagement states (NetManagement.State).
const (
	// NetManagementOwnFile: the host's own 90-vedette.yaml sets the management card (or the installer's hand-over marker says it
	// will) and nothing else configures it: net.apply changes it through the confirm window.
	NetManagementOwnFile = "own_file"
	// NetManagementRecorded: another setup holds the card (Reason says which); the host leaves it as it is and refuses every change of
	// the management card, its DNS or the host's own netplan file.
	NetManagementRecorded = "recorded"
	// NetManagementTool: the tool that holds the management card (Reason: NetShapeIfupdown or NetShapeNetworkManager; Detail the
	// card) is one the host knows how to change: net.apply changes the card's own settings in that tool (the ifupdown stanza, the
	// NetworkManager profile) through the same confirm window, keeps a copy of every file the change touches, and the uninstall
	// gives those files back. Unmanaged stays set (an older reader keeps refusing); SpanVia stays net.span.
	NetManagementTool = "tool"
	// NetManagementLeft: the box carries the leave marker (/etc/vedette-leave-network, a test machine): the host changes nothing of the
	// management card or its netplan file on any setup. Time servers (net.ntp), the SPAN card through net.span and the Box address
	// still work.
	NetManagementLeft = "left"
)

// The setup that holds the management card of a recorded box (NetManagement.Reason): the first rule that does not hold.
const (
	NetShapeNetplanFile    = "netplan_file"       // one netplan file of the person's sets one wired card (DHCP or one static IPv4): Detail is its name
	NetShapeNoNetplan      = "no_netplan"         // netplan is not installed
	NetShapeNotPlain       = "not_plain"          // a netplan folder, or the file, is a link, not plain, or has a name the host does not take
	NetShapeUnreadable     = "unreadable"         // the netplan file is not YAML this reader understands
	NetShapeNetworkManager = "networkmanager"     // NetworkManager runs or is enabled, or netplan hands the network to it
	NetShapeIfupdown       = "ifupdown"           // ifupdown's files list a card of the box
	NetShapeLibOrRun       = "lib_or_run_netplan" // a netplan file in /run/netplan, /lib/netplan or /usr/lib/netplan
	NetShapeNoConfig       = "no_netplan_config"  // no netplan file and no other configuration the host can see
	NetShapeNetworkdFiles  = "networkd_files"     // a file of the person's in /etc/systemd/network configures the card
	NetShapeSeveralFiles   = "several_files"      // more than one netplan file
	NetShapeSeveralCards   = "several_cards"      // the netplan file sets more than one card
	NetShapeRenamed        = "renamed"            // the netplan file matches the card by its address or renames it
	NetShapeRenderer       = "renderer"           // the netplan file names a renderer other than systemd-networkd
	NetShapeOtherKinds     = "other_kinds"        // the netplan file sets bonds, bridges, VLANs, Wi-Fi...: Detail names the section
	NetShapeHasOption      = "has_option"         // the netplan file sets a key the host's file cannot carry: Detail names it
	NetShapeWaiting        = "waiting"            // the box has no IPv4 default route yet (a lease is expected)
	NetShapeIPv6Only       = "ipv6_only"          // the box reaches its network by IPv6 only
	NetShapeCardMismatch   = "card_mismatch"      // the box connects by another card than the one the file sets
	NetShapeNotWired       = "not_wired"          // the card is not a physical wired card
	NetShapeCardRole       = "card_role"          // a bridge, bond, VLAN, virtual machine or container network uses the card
	NetShapeCmdline        = "cmdline"            // the kernel command line gives the network
	NetShapeCloudInit      = "cloud_init"         // cloud-init could write the network file again
	NetShapeIfupdownOption = "ifupdown_option"    // the card's ifupdown stanza sets something the host cannot carry: Detail names it
	NetShapeNMProfile      = "nm_profile"         // the card's NetworkManager profile sets something the host cannot carry: Detail names it
)

// NetShapes lists every NetManagement.Reason, so a reader (core, the screen, a test) can tell a new one from a typo.
var NetShapes = []string{NetShapeNetplanFile, NetShapeNoNetplan, NetShapeNotPlain, NetShapeUnreadable, NetShapeNetworkManager,
	NetShapeIfupdown, NetShapeLibOrRun, NetShapeNoConfig, NetShapeNetworkdFiles, NetShapeSeveralFiles, NetShapeSeveralCards,
	NetShapeRenamed, NetShapeRenderer, NetShapeOtherKinds, NetShapeHasOption, NetShapeWaiting, NetShapeIPv6Only, NetShapeCardMismatch,
	NetShapeNotWired, NetShapeCardRole, NetShapeCmdline, NetShapeCloudInit, NetShapeIfupdownOption, NetShapeNMProfile}

// NetManagement is NetState.Management.
type NetManagement struct {
	State string `json:"state"`
	// Reason is one of NetShapes while State is NetManagementRecorded or NetManagementTool, else "".
	Reason string `json:"reason"`
	// Detail names the key, section or file of the reason ("" when the reason needs none).
	Detail string `json:"detail"`
	// Files are the network files the reason is about, as full paths, at most MaxNetUnmanagedFiles; never null.
	Files []string `json:"files"`
	// Record is the host's record of the box's network files; null until the box agreed (consent version 2) and the host made it.
	Record *NetRecord `json:"record"`
	// Changed lists the network files that differ from the record; null when none does (or there is no record).
	Changed *NetChanged `json:"changed"`
	// DNSFixed (State NetManagementTool, Reason NetShapeIfupdown): /etc/resolv.conf sets the box's DNS servers, because no hook of
	// ifupdown's applies the stanza's (resolvconf not installed, systemd-resolved not running). net.apply keeps them: a static
	// setting names the servers Config shows, or none, else CodeDNSNotSettable. False elsewhere; an older host does not send it.
	DNSFixed bool `json:"dns_fixed,omitempty"`
}

// NetRecord is NetManagement.Record. No byte of any file is in it.
type NetRecord struct {
	At        string `json:"at"`
	Files     int    `json:"files"`
	Truncated bool   `json:"truncated"` // some files were too many or too large to keep a copy of: Restore is not offered
	// Connection says whether the record knows the box's connection (card, IPv4 address, gateway): Restore needs the box to run it.
	Connection bool `json:"connection"`
}

// NetChanged is NetManagement.Changed: which files differ from the record and whether Restore would pass right now.
type NetChanged struct {
	Files      []NetChangedFile `json:"files"`
	Restorable bool             `json:"restorable"`
	// Why says why Restore is not offered ("" while Restorable): truncated, runtime_differs, no_connection, keep_only (only files
	// Restore never writes changed), left, pending, state (the host's own file sets the network).
	Why string `json:"why"`
	// Expected and Found are digests of the recorded set and of the files now (paths and hashes, never bytes); a caller sends them
	// back to net.recorded_restore and net.recorded_keep.
	Expected string `json:"expected"`
	Found    string `json:"found"`
}

// NetChangedFile is one changed file and what Restore does to it.
type NetChangedFile struct {
	Path    string `json:"path"`
	Change  string `json:"change"`  // NetChangedEdited, NetChangedMissing, NetChangedNew
	Restore string `json:"restore"` // NetRestoreWriteBack, NetRestoreRemove, NetRestoreKeep
}

// NetChangedFile.Change values.
const (
	NetChangedEdited  = "edited"
	NetChangedMissing = "missing"
	NetChangedNew     = "new"
)

// NetChangedFile.Restore values: what net.recorded_restore does to the file.
const (
	NetRestoreWriteBack = "write_back" // the recorded bytes, mode and owner are written back
	NetRestoreRemove    = "remove"     // the file is new since the record: removed (a copy stays in the host's state)
	NetRestoreKeep      = "keep"       // never written by Restore: cloud-init settings, a file in /run, a link, a file without a copy
)

// NetRecordedArgs are the args of net.recorded_restore (Expected and Found) and net.recorded_keep (Found; Expected optional): the
// digests of NetChanged as the caller saw them.
type NetRecordedArgs struct {
	Expected string `json:"expected"`
	Found    string `json:"found"`
}

// NetRecordedResult is the result of both commands: Files are the changed files and what was done with each.
type NetRecordedResult struct {
	Changed bool             `json:"changed"`
	Files   []NetChangedFile `json:"files"`
}

// NetDrift states (NetDrift.State).
const (
	NetDriftMissing  = "missing"   // the file is gone
	NetDriftEdited   = "edited"    // the file holds other bytes than the host recorded
	NetDriftNotPlain = "not_plain" // a link, a directory or a FIFO sits at the file's name
)

// Why a drift cannot be restored (NetDrift.Reason); empty while Restorable. Restorable is true only when net.restore would pass its checks
// right now, including that the box runs the recorded settings; while it is false a net.apply is allowed (the person has no other way in).
const (
	NetDriftCardGone       = "card_gone"         // the management card of the record is not in the box
	NetDriftCardChanged    = "card_changed"      // a card of that name has another address than the recorded one
	NetDriftForeignFile    = "foreign_file"      // another netplan file exists: the host does not write next to it
	NetDriftBackend        = "backend"           // netplan is missing or a netplan directory is unreadable
	NetDriftUnreadableRec  = "unreadable_record" // the record's text is not a file this release renders
	NetDriftNotPlainFile   = "not_plain"         // the host removes nothing at the name: a person must
	NetDriftRuntimeDiffers = "runtime_differs"   // the box does not run the recorded settings now (address, prefix or lease), so writing them back would not be what runs
	NetDriftUnsettled      = "record_unsettled"  // a write of the file started and the record never learned how it ended: its text may be older than the file
)

// NetDrift is what GET /v1/state/net reports when the host's network file differs from the record of the last confirmed write.
type NetDrift struct {
	State      string `json:"state"`
	Restorable bool   `json:"restorable"`
	Reason     string `json:"reason"`
	// Expected is what the recorded file says; null when the record's text cannot be read back.
	Expected    *NetDriftExpected `json:"expected"`
	ExpectedSHA string            `json:"expected_sha"`
	// FoundSHA is the sha256 of what is at the file's name now; "" when it is gone or not a plain file.
	FoundSHA string `json:"found_sha"`
	// EditedCopy is the path where a Restore keeps a copy of an edited file (it does not exist before the Restore); "" for the other states.
	EditedCopy string   `json:"edited_copy"`
	Foreign    []string `json:"foreign"`
}

// NetDriftExpected is the management card and SPAN card of the recorded file.
type NetDriftExpected struct {
	Mgmt NetMgmt `json:"mgmt"`
	SPAN *string `json:"span"`
}

// NetConsent is how and when the box agreed that the host keeps its network cards set (NetState.Consent).
type NetConsent struct {
	// V is the version of what was agreed; a release that widens it asks again.
	V int `json:"v"`
	// Via is NetConsentInstall or NetConsentUpdate.
	Via string `json:"via"`
	// At is when it was recorded (RFC 3339).
	At string `json:"at"`
	// Noticed is whether core has told the box's people about it (a consent by update shows a notice once).
	Noticed bool `json:"noticed"`
}

// NetConsent sources (NetConsent.Via).
const (
	NetConsentInstall = "install" // the installer showed what the host does before it touched the network
	NetConsentUpdate  = "update"  // an earlier release ran on this box; the update brought the behaviour, with a notice in the app
)

// NetSpanOS is the state of the SPAN setting the host keeps in step with the card a person chose (NetState.SpanOS).
type NetSpanOS struct {
	// Status is one of the NetSpanOS* values.
	Status string `json:"status"`
	// Reason says more for blocked (one of the NetSpanReason* values, "edited", "newer_file", "not_applied", or a SpanBlock* code);
	// empty otherwise.
	Reason string `json:"reason"`
	// Since is when Status last changed (RFC 3339).
	Since string `json:"since"`
	// Card and MAC are the card the setting is kept for and its address; empty while none.
	Card string `json:"card"`
	MAC  string `json:"mac"`
	// Owner is the tool that configures the card, one of the NetSpanOwner* values; empty while none or from an older host.
	Owner string `json:"owner,omitempty"`
}

// Who configures the SPAN card (NetSpanOS.Owner): the host writes its setting for that tool.
const (
	NetSpanOwnerNetworkd = "networkd" // systemd-networkd (directly or through netplan): the host's .network file
	NetSpanOwnerNM       = "nm"       // NetworkManager: the host's connection profile
	NetSpanOwnerNone     = "none"     // no tool configures it: the host's udev rule keeps it up with no address
	// NetSpanOwnerIfupdown: a plain ifupdown stanza listed the card; the host commented that stanza out (marker #vedette-taken#) and
	// keeps the card up with no address by its udev rule. Stop managing puts the stanza back.
	NetSpanOwnerIfupdown = "ifupdown"
)

// Reasons of a blocked NetSpanOS besides the SpanBlock* codes.
const (
	NetSpanReasonConsent         = "consent"          // the box has not agreed that the host changes settings it did not write
	NetSpanReasonNoReference     = "no_reference"     // no default route on another card yet: the host waits for the box's own connection
	NetSpanReasonNeedsChoice     = "needs_choice"     // the card was restored from the saved setting; a person must choose it before this owner is set
	NetSpanReasonOwnerUnknown    = "owner_unknown"    // the tool that owns the card could not be read
	NetSpanReasonNoHWAddress     = "no_hw_address"    // the card has no readable burned-in address, or its address was changed
	NetSpanReasonRuleIneffective = "rule_ineffective" // the host's udev rule is in place but the card still is not up without an address
	NetSpanReasonManagement      = "management"       // the card is, or was, the box's own connection
)

// NetSpanOS statuses (NetSpanOS.Status).
const (
	NetSpanOSNone        = "none"         // nothing to keep: no card was chosen
	NetSpanOSOK          = "ok"           // the file is in place
	NetSpanOSHealed      = "healed"       // the host put the file back (since this start of the host)
	NetSpanOSCardMissing = "card_missing" // the card chosen is not in the box now; the file is left as it is
	NetSpanOSBlocked     = "blocked"      // the host may not or could not put it back (Reason says why)
	NetSpanOSContested   = "contested"    // something removes the file again and again: the host stopped until the card is chosen again
	NetSpanOSHasAddress  = "has_address"  // the file is in place, but the card holds an address
	NetSpanOSReleased    = "released"     // a person chose Stop managing: the host removed its settings and keeps nothing for the card
)

// Why the host cannot change the box's network (NetUnmanaged.Reason).
const (
	NetUnmanagedNoNetplan      = "no_netplan"      // netplan is not installed, or it holds no file and the host never took the network over
	NetUnmanagedForeignNetplan = "foreign_netplan" // netplan holds files that are not the host's: the installer did not hand it over
	NetUnmanagedUnreadable     = "unreadable"      // a netplan directory or the host's own file is not plain
	NetUnmanagedIfupdown       = "ifupdown"        // ifupdown is installed and its files configure a card of the box
	NetUnmanagedNetworkManager = "network_manager" // NetworkManager runs or is enabled
	NetUnmanagedLeft           = "left"            // the box carries the leave marker (/etc/vedette-leave-network): a test machine
)

// NetState.SpanVia values.
const (
	NetSpanViaSpan  = "net.span"
	NetSpanViaApply = "net.apply"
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
	CmdNetApply = "net.apply"
	// CmdNetRecordedRestore writes the recorded network files back (a copy of each file it replaces or removes is kept; nothing is
	// applied); CmdNetRecordedKeep records the files as they are now (host state only).
	CmdNetRecordedRestore = "net.recorded_restore"
	CmdNetRecordedKeep    = "net.recorded_keep"
	CmdNetConfirm         = "net.confirm"
	CmdNetRevert          = "net.revert"
	// CmdNetSpan sets the SPAN card of a box whose network the installer did not hand over (state/net.unmanaged set): one
	// systemd-networkd file of the host's own that brings the card up with no address, never a change of the management card.
	CmdNetSpan = "net.span"
	// CmdNetRelease (Stop managing) removes every setting the host wrote for the SPAN card, puts back what it replaced, and forgets
	// the card (NetSpanOS status released) until net.span chooses one again.
	CmdNetRelease = "net.release"
	// CmdNetNTP sets only the NTP servers (chrony), on any box: it needs no netplan and no management configuration.
	CmdNetNTP = "net.ntp"
	// CmdNetRestore writes the network file back from the record of the last confirmed write, only on a person's command, for a box
	// that already runs what the file says. It applies nothing and opens no window.
	CmdNetRestore = "net.restore"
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
	// net.restore and the net.apply refusal on a drifted file (HTTP 412).
	CodeNetRecordChanged         = "net_record_changed"
	CodeNetFileChanged           = "net_file_changed"
	CodeNetRestoreCardChanged    = "net_restore_card_changed"
	CodeNetRestoreRuntimeDiffers = "net_restore_runtime_differs"
	CodeNetFileDrifted           = "net_file_drifted"
	// CodeDNSNotSettable (412): on an ifupdown box without a resolver hook (resolvconf, systemd-resolved) /etc/resolv.conf sets the
	// DNS servers, not the stanza: the host changes the address and keeps the DNS servers as they are.
	CodeDNSNotSettable     = "dns_not_settable"
	DefaultConfirmTimeoutS = 120
	MinConfirmTimeoutS     = 30
	MaxConfirmTimeoutS     = 600
	MaxNTPServers          = 4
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
	// Proposal is set by core when it restores the card saved in its own settings, not a person's choice: the host then sets the
	// card only through its own systemd-networkd file and answers span_needs_choice for any other owner.
	Proposal bool `json:"proposal,omitempty"`
	// Anyway is a person's choice of a card whose block SpanBlockAnywayAllowed accepts.
	Anyway bool `json:"anyway,omitempty"`
}

// Codes of net.span besides span_not_physical and span_has_address.
const (
	CodeSpanCardInUse          = "span_card_in_use"         // 412: the card carries something the box needs (SpanBlock default_route, member, configured, wireless)
	CodeSpanBackendUnsupported = "span_backend_unsupported" // 412: NetworkManager runs, systemd-networkd does not, or the host's file is not plain
	CodeSpanNetworkManaged     = "span_network_managed"     // 412: the host manages the network: the SPAN card goes with net.apply
	CodeSpanNotApplied         = "span_not_applied"         // run failure: networkctl did not take the change, or the management card moved; undone
	CodeSpanNeedsChoice        = "span_needs_choice"        // 412: a proposal for a card another tool owns: a person must choose it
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

// NetRestoreArgs are the args of net.restore: the record and the file as the person saw them, so that a second tab cannot restore over a
// newer file. FoundSHA is "" when the file is gone.
type NetRestoreArgs struct {
	ExpectedSHA string `json:"expected_sha"`
	FoundSHA    string `json:"found_sha"`
}

// NetRestoreResult is the result of net.restore; Changed is false when the file was already what the record says.
type NetRestoreResult struct {
	Changed bool `json:"changed"`
}
