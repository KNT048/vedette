// Package observe is the narrow interface through which sensors and agents (sensor-passive,
// sensor-active, agent-intake, scan) report what they saw about devices to the inventory without
// importing it (modules talk through interfaces in core/). The inventory
// implements Sink, SoftwareSink and ServiceSink; everything arriving here is untrusted (SYS-6) and is validated
// by the implementation, not by the caller.
package observe

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"time"
)

// ErrRejected is what a Sink returns when it refuses one observation of a batch at its boundary (before any
// write): Index is the position in the batch, Err the reason. The caller may drop that item and send the rest;
// any other error (a busy or failing store) says nothing about the items and is retried as a whole.
type ErrRejected struct { //nolint:errname // the name is the API agreed with the sensors
	Index int
	Err   error
}

func (e *ErrRejected) Error() string {
	if e.Err == nil {
		return fmt.Sprintf("observation %d rejected", e.Index)
	}
	return e.Err.Error()
}

// Unwrap lets errors.Is see the reason (inventory.ErrInvalid).
func (e *ErrRejected) Unwrap() error { return e.Err }

// Source says who saw a value. The inventory ranks values by it (DATA_MODEL 5.1).
type Source string

// The sources of an observation.
const (
	Manual  Source = "manual"
	Agent   Source = "agent"
	SNMP    Source = "snmp"
	Nmap    Source = "nmap"
	Scan    Source = "scan"
	Passive Source = "passive"
	// Ask is a device's own answer to a question the box asked it about itself because an admin allowed it (inventory INV-70): a
	// printer's IPP attributes. It states the device's maker, model and firmware; it is the device's word, never verified, and it never
	// states a kind or a service.
	Ask Source = "ask"
)

// Field is the property of a device an observation is about.
type Field string

// The observable fields.
const (
	Hostname Field = "hostname"
	MAC      Field = "mac"
	Vendor   Field = "vendor"
	Model    Field = "model"
	OS       Field = "os"
	Kind     Field = "kind"
	// SelfIP, StatedIP and IntendedIP carry an IPv4 address (the value) for the device the hint's MAC names, and act only on a
	// device that has no main address yet; on a device with one they are evidence only. None is an attribute of the device, none
	// ever takes an address another device holds, and none finds a device by address. Passive sources only. The value is an
	// address a host can hold (ClaimableAddr).
	//
	// SelfIP: the device's own IP packet says it is at the address (a MikroTik MNDP announcement, a multicast or broadcast
	// announcement to its link). It confirms the address, as an ARP reply does.
	SelfIP Field = "self_ip"
	// StatedIP: a frame states the address the device is managed at without being an IP packet from it (an LLDP management
	// address, a CDP address). The address is taken unconfirmed, and the join rules read it as the device's management address.
	StatedIP Field = "stated_ip"
	// IntendedIP: the address the device is about to take (the target of an ARP probe, the address a DHCP client requests from the
	// server that offered it). The address is taken unconfirmed when it is free; the join rules never read it: a device probing an
	// address another device holds (an address conflict) is another machine, not a card of it.
	IntendedIP Field = "intended_ip"
	// Refused: the passive sensor (or core's budget of the passive sensor's items) dropped a new value of one of the device's
	// attribute fields (the value: "os", "model", …) because the device's MAC said more new values in an hour than the budget takes:
	// a value the device really announces may then have been lost. MAC-only hint, passive source, at most once per hour per MAC and
	// field. It is no attribute and no address: the inventory keeps when it last came for the OS (inv_asset.os_refused_at), and while
	// one is recent the device's announced OS lines are guarded: each keeps the lower of its floor (kept on the device) and its
	// window's lowest and does not go, and an OS first seen then makes no line (inventory announcedOS).
	Refused Field = "refused"
)

// The agents that read a device's software list. Each replaces only its own list (an osquery node's list never removes what a
// Wazuh server or the box's own package read said); for ranking they are one class, Agent.
const (
	Osquery Source = "osquery" // an osquery node, or the package reporter that posts as one
	Wazuh   Source = "wazuh"   // a Wazuh server's inventory of one of its agents
	Box     Source = "box"     // the box's own package list
)

// ValidSoftwareSource reports whether s may send a software list: an agent (Osquery, Wazuh, Box) or a sensor. Agent and Manual
// may not: an agent list names the agent that read it, and a person's entries are set one by one.
func ValidSoftwareSource(s Source) bool {
	switch s {
	case Osquery, Wazuh, Box, SNMP, Nmap, Scan, Passive:
		return true
	}
	return false
}

// ClassOf is the class a software source ranks and finds its device as: Agent for the agents, the source itself otherwise.
func ClassOf(s Source) Source {
	switch s {
	case Osquery, Wazuh, Box:
		return Agent
	}
	return s
}

// ValidSource reports whether s is one of the sources.
func ValidSource(s Source) bool {
	switch s {
	case Manual, Agent, SNMP, Nmap, Scan, Passive, Ask:
		return true
	}
	return false
}

// ValidField reports whether f is one of the fields.
func ValidField(f Field) bool {
	switch f {
	case Hostname, MAC, Vendor, Model, OS, Kind, SelfIP, StatedIP, IntendedIP, Refused:
		return true
	}
	return false
}

// AttributeField reports whether f is an attribute of a device (hostname, MAC, vendor, model, OS, kind): what Refused may name.
func AttributeField(f Field) bool {
	switch f {
	case Hostname, MAC, Vendor, Model, OS, Kind:
		return true
	}
	return false
}

// AddressField reports whether f carries an address claim (SelfIP, StatedIP, IntendedIP) rather than an attribute of the device.
func AddressField(f Field) bool { return f == SelfIP || f == StatedIP || f == IntendedIP }

// ClaimableAddr reports whether a may be the value of an address claim (AddressField): a plain IPv4 address a host can hold, not
// 0.0.0.0/8, loopback, link-local (169.254.0.0/16: a host's own pick while it has no address), multicast, 240.0.0.0/4 or the
// broadcast address. The sensor sends only these and the inventory takes only these: one rule on both sides.
func ClaimableAddr(a netip.Addr) bool {
	return a.Is4() && a.IsGlobalUnicast() && a.As4()[0] != 0 && a.As4()[0] < 240
}

// AssetHint identifies the device an observation is about: the agent first, then the MAC, then the IP. A MAC, an IP or an
// Agent must be set, or a Device alone. A hint that matches no device creates one (unapproved, DATA_MODEL 5.1), except a hint with only an Agent:
// it reaches the device that agent is bound to, or nothing.
type AssetHint struct {
	IP  netip.Addr // IPv4 only; the zero value means unknown
	MAC string     // any common notation; stored lower-case aa:bb:cc:dd:ee:ff
	// Agent is the identity the box gave the reporting agent ("osquery:<node id>"), never a value the agent
	// chose; only an Agent source may set it. The device it is bound to keeps receiving that agent's reports when its
	// address changes. Lower-case letters, then ':', then 1 to 64 of [A-Za-z0-9._-].
	Agent string
	// From is the address an agent's report came from when the agent did not confirm it as one of its own (agent-intake: the
	// connection's address, not among the interfaces the node declared, as after a DHCP move before its next interfaces answer, or
	// behind NAT). Only with Agent and no IP (#829). It never finds, creates or moves a device; the inventory only compares it with
	// where a sensor last saw the bound device, to tell a moved machine from a spoofed binding.
	From netip.Addr
	// Device is the id of a device the source already holds the settings of (an SNMP read sent to a device's own read address,
	// which may be its management address, not its IP). Only an SNMP source may set it, and alone: no IP, MAC, Agent or From. The
	// observation goes to that device and nowhere else: it never finds a device by address, never creates or joins one, never moves
	// an address; an unknown id (a device deleted meanwhile) or the box drops it.
	Device string
}

// ValidAgentKey reports whether k has the shape of AssetHint.Agent.
func ValidAgentKey(k string) bool {
	prefix, id, ok := strings.Cut(k, ":")
	if !ok || prefix == "" || len(prefix) > 16 || id == "" || len(id) > 64 {
		return false
	}
	for _, r := range prefix {
		if r < 'a' || r > 'z' {
			return false
		}
	}
	return strings.IndexFunc(id, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '.' && r != '_' && r != '-'
	}) < 0
}

// Observation is one thing seen about one field of one device.
type Observation struct {
	AssetHint  AssetHint
	Field      Field
	Value      string
	Source     Source
	Confidence float64   // 0..1
	SeenAt     time.Time // zero means now
}

// Sink receives observations. A batch is stored in one transaction: all of it or none of it.
type Sink interface {
	Record(ctx context.Context, obs []Observation) error
}

// Software is one package or product an agent saw on a device.
type Software struct {
	Display    string // name the user recognises
	Vendor     string
	Product    string
	Version    string // may be empty
	CPE        string // optional
	KevKeys    []string
	Confidence float64
	// Guess marks software a sensor only guessed (an OS from nmap's fingerprint): it is stored and shown, but gets no KEV match
	// keys, so it raises no finding until a person adds it with its version. A Windows release a device named in its NTLM answer is
	// one too, with a version but no patch level.
	Guess bool
	// Packaged marks an agent's row read from the operating system's package database (osquery deb_packages or rpm_packages, the package reporter's apk, dpkg and rpm lists, Wazuh's
	// deb and rpm packages, the box's dpkg list): the distribution ships its fixes, so findings can say "install your distribution's
	// security updates". Programs and apps from other lists are false.
	Packaged bool
	// PkgVersion and PkgSource are a deb row's full Debian version ("1:9.6p1-3ubuntu13.14") or an apk row's Alpine release
	// ("10.2_p1-r1") and its source package ("openssh"), so findings can compare it with the version the distribution fixed a CVE in.
	// "" for every other row.
	PkgVersion, PkgSource string
	// Instance tells two readings of one product by the same source apart: the port a banner answered on ("tcp/22"), a package
	// name, an install. "" when the source has one reading of the product (two readings without one are told apart by version).
	// At most 120 printable characters.
	Instance string
	// Meta is who built a package row (PkgMeta): the zero value for every other row and for a source that does not read it.
	Meta PkgMeta
}

// Approver accepts the device an enrolled agent reports on: the person who made the enrolment token and ran the install
// vouched for the machine. mac is the MAC of the agent's card that holds hint.IP ("" when it reported none): the device is approved
// only when it was never seen with another MAC, so an address DHCP gave to a new machine never approves the old machine's row.
// found says the hint points to a device at all; a device a person marked suspicious, the box, one already approved or one seen with
// another MAC is left as it is. On that same machine's row (not the box) an OS the agent reported before agents sent a kind gives the
// device its kind (AgentKindOfOS, agent rank). reason is the audit detail (which token, made by whom). agentSaw is for a caller that
// is not answering a report from the machine right now (agent-intake's job after an upgrade): the device counts as found only when
// the agent itself once reported mac on it (an agent mac observation of that value), so a stored address another machine took since,
// seen with no MAC, is never approved.
type Approver interface {
	ApproveEnrolled(ctx context.Context, hint AssetHint, mac, reason string, agentSaw bool) (found bool, err error)
}

// AgentReleaser is told the agents (AssetHint.Agent) that no longer exist: a node replaced by a re-enrolment, revoked with its token, or
// pruned. The devices bound to them can then be bound by the next agent that reports on them. Optional: the inventory
// implements it next to Approver.
type AgentReleaser interface {
	ReleaseAgents(ctx context.Context, agents []string) error
}

// AgentReplacer moves the device bound to a dead agent over to the live agent of the same machine (agent-intake's replacement of a
// silent node, replace.go): in one write, the device bound to from and at address ip is bound to to instead, unless some device is
// already bound to to. moved says a device was rebound. Optional: the inventory implements it next to AgentReleaser.
type AgentReplacer interface {
	ReplaceAgent(ctx context.Context, from, to string, ip netip.Addr) (moved bool, err error)
}

// AgentDevice is what the inventory knows of one device for the agents that report on it: the agent bound to it (AssetHint.Agent,
// "" when none), its IPv4 (zero when none), its MAC ("" when none) and whether it is the box.
type AgentDevice struct {
	Agent string
	IP    netip.Addr
	MAC   string
	IsBox bool // the Vedette box itself, whose packages the box reads (no agent)
	// AgentOff: a person turned the agent off for this device (inv_asset.agent_source): the inventory refuses every agent's data for it,
	// so no agent reports it now and none can be asked.
	AgentOff bool
}

// AgentDevices finds a device by its inventory id; found is false when there is none. agent-intake reads it to ask the osquery node
// bound to a device for its software now ("I updated it", S-MIT-1) and to tell a Wazuh device by its address. AgentBindings is the
// other direction for every agent at once: each bound agent (AssetHint.Agent) with the id of its device, read in one query, for the
// agents list to say which device each node reads. Optional: the inventory implements it next to Approver.
type AgentDevices interface {
	AgentDevice(ctx context.Context, id string) (d AgentDevice, found bool, err error)
	AgentBindings(ctx context.Context) (map[string]string, error)
}

// SoftwareSink receives the software list of one device from one source (ValidSoftwareSource). The list replaces what that
// source read before; readings of other sources are untouched. scope nil is the whole list of the source; a non-nil scope names
// the instances (Software.Instance) this list covers, and only readings of those instances are replaced: a scan of a few ports
// leaves what the source read on the other ports.
type SoftwareSink interface {
	ReplaceSoftware(ctx context.Context, hint AssetHint, source Source, scope []string, items []Software) error
}

// Service is one port a sensor saw open on a device.
type Service struct {
	Port    int    // 1..65535
	Proto   string // "tcp" or "udp"
	Name    string // the service name, such as "ssh"; may be empty
	Product string // may be empty
	Version string // may be empty
	// Detail is what the service said about the device besides product and version (nmap's extra info and device type, the page
	// title, the certificate subject): evidence for identifying the device, never software. May be empty.
	Detail     string
	Confidence float64
}

// PortRange is the TCP ports From to To, both included.
type PortRange struct{ From, To int }

// ServiceScope says which ports a list of open ports covers. The zero value is the whole list of the source: every port, TCP and
// UDP. A scan of a few ports sets Ports to the ports it looked at, and only the rows of those TCP ports are replaced: a port the
// scan did not look at keeps the row another scan wrote.
type ServiceScope struct {
	// Ports are the TCP ports the scan looked at; nil is every port. A listed service must be a TCP port inside them.
	Ports []PortRange
	// NoVersions says the scan only found which ports are open (no service detection): a listed port that names no product keeps
	// the name, product and version its row has, and only a port that names one gets them updated.
	NoVersions bool
	// KeepFor is how long a row outside Ports that the source has not seen again is kept; 0 keeps it until the 90 days of
	// ServiceRetention. It only matters with Ports.
	KeepFor time.Duration
}

// PortInstance is the Software.Instance of what a source read on one port of a device with a product-and-version scan: a scan that
// looked at a few ports replaces the software of those instances only, and a port that closes takes its instance with it.
func PortInstance(port int) string { return fmt.Sprintf("port-%d", port) }

// StatedInstance is the Software.Instance of what a device states about its own firmware on its management interface (an iLO's page,
// an ESXi host's API), read by a scan's self-statement scripts: the device's own word, which the matcher trusts like an agent's. A
// guess (Software.Guess) never carries it.
const StatedInstance = "stated"

// InstanceNTLM is the Software.Instance of the Windows build a device names in its anonymous NTLM CHALLENGE (a scan's rdp-ntlm-info or
// http-ntlm-info): "10.0.<build>" without the monthly update revision. A scan that read it replaces it; a gentle look with titles
// replaces only it. The agent's or a person's version of the same line outranks it (inventory Resolve rule 4a).
const InstanceNTLM = "ntlm"

// ServiceSink receives the list of open ports of one device from one source. The list replaces the rows
// that source reported before inside its scope (rows of other sources are untouched); an empty list says that source saw none open.
// AddServices is for a partial look (a gentle scan of a few ports): ports not listed yet are added, a port the source already
// listed keeps what it said and is only marked seen, and nothing is removed.
type ServiceSink interface {
	ReplaceServices(ctx context.Context, hint AssetHint, source Source, scope ServiceScope, items []Service) error
	AddServices(ctx context.Context, hint AssetHint, source Source, items []Service) error
}
