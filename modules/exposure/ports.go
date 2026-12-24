package exposure

import (
	"context"
	"database/sql"
	"net/netip"
	"regexp"

	"github.com/knt048/vedette/core/events"
)

// Event names published by this module (CONTRACT, Events).
const (
	EventScanWritten    = "exposure.scan.written"
	EventTargetVerified = "exposure.target.verified"
	EventIssuesChanged  = "exposure.issues.changed"
)

// The reasons of exposure.issues.changed.
const (
	ChangedHandled       = "handled"        // a person handled issues
	ChangedReopened      = "reopened"       // a person opened handled issues again
	ChangedAcceptExpired = "accept_expired" // accepted risks ran out and their issues opened again
	ChangedTargetDeleted = "target_deleted" // a target went, with its issues, and its children moved up
	ChangedTreeMoved     = "tree_moved"     // a target added or edited took names (and their issues) or targets under it, or moved under another
)

// IssuesChangedEvent is the payload of exposure.issues.changed: issues changed outside a scan (a scan says its own changes with
// exposure.scan.written). It names no issue: a reader of the public issues (findings) reads them again. Count is how many issues
// changed (0 for a deleted target: it says only that the tree moved).
type IssuesChangedEvent struct {
	Reason string `json:"reason"`
	Count  int    `json:"count"`
}

// ScanWrittenEvent is the payload of exposure.scan.written: a scan wrote its rows. It is written in the scan's own transaction, so its
// size is bounded whatever the scan found (a firewall that answers on every port opens thousands): Opened and NewIssues hold at most
// MaxEventRows each, in the scan's order, and Counts says how many there are in all (NewServices, NewIssues); the rest are on the
// Exposure page. Opened and NewIssues name the target that holds each row once the tree settled: a port this scan found on a name
// its child target took over while it ran is the child's.
type ScanWrittenEvent struct {
	TargetID  string       `json:"target_id"`
	RunID     string       `json:"run_id"`
	At        string       `json:"at"` // when the rows were written (RFC 3339 UTC, milliseconds)
	First     bool         `json:"first"`
	Counts    ScanCounts   `json:"counts"`
	Opened    []OpenedPort `json:"opened"`
	NewIssues []NewIssue   `json:"new_issues"` // the issues that are open now and were not before this scan
}

// MaxEventRows bounds the rows of each list of ScanWrittenEvent.
const MaxEventRows = 50

// OpenedPort is a service a scan found open that was not before, as exposure.scan.written names it: the port and how it was named
// (ServiceLabel reads Service and Ident).
type OpenedPort struct {
	TargetID string `json:"target_id"`
	IP       string `json:"ip"`
	Port     int    `json:"port"`
	Service  string `json:"service"`
	Ident    string `json:"ident,omitempty"`
}

// scanWrittenEvent is the event of a written scan, its lists cut to MaxEventRows.
func scanWrittenEvent(targetID, runID, at string, first bool, counts ScanCounts, opened []OpenedService, fresh []NewIssue) ScanWrittenEvent {
	ev := ScanWrittenEvent{TargetID: targetID, RunID: runID, At: at, First: first, Counts: counts, Opened: []OpenedPort{}, NewIssues: []NewIssue{}}
	for _, o := range opened[:min(len(opened), MaxEventRows)] {
		ev.Opened = append(ev.Opened, OpenedPort{TargetID: o.TargetID, IP: o.IP, Port: o.Port, Service: clipText(o.Service, 64), Ident: clipText(o.Ident, 16)})
	}
	ev.NewIssues = append(ev.NewIssues, fresh[:min(len(fresh), MaxEventRows)]...)
	return ev
}

// TargetVerifiedEvent is the payload of exposure.target.verified: a domain proved, an IP found for the
// first time, or an IP that had expired and was seen again.
type TargetVerifiedEvent struct {
	TargetID string `json:"target_id"`
}

// Publisher is the event bus as this module needs it; *events.Bus satisfies it. Events are written in the transaction of the change
// they announce: a change commits with its events or not at all.
type Publisher interface {
	AddTx(ctx context.Context, tx *sql.Tx, e events.Event) error // in the transaction of the change it announces
}

// Resolver looks up TXT records; *net.Resolver satisfies it. Tests pass a fake: no test asks real DNS.
type Resolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
}

// EgressProber asks the three public "what is my IP" services once each (one round) and returns the
// address that at least two of them agree on, or ErrNoAgreement or ErrServicesDown. The answers are untrusted;
// the implementation parses them with net/netip. PublicServiceProber is the real one.
type EgressProber interface {
	Round(ctx context.Context) (netip.Addr, error)
}

// ScanTarget is what the scan module is told about the target it scans. User is who asked: the actor of the checks the runner
// makes through ScannableIP.
type ScanTarget struct {
	ID    string
	Kind  Kind
	Value string
	User  string
	// Set is which settings the run uses: a person's scan (SetManual) or a run its schedule started (SetAutomatic). Only ModeNow and
	// the settings of a second target read it (runMode decides every group); nothing else asks who started the run.
	Set ScanSet
	// Mode is what this scan may do: Full once the target's testing terms are accepted, else the basic scope. Every
	// scanner seam reads it here, and only here.
	Mode ScanMode
	// SkipPorts are the TCP ports this scan leaves out on every address (the target's deep-scan settings): no engine is sent to
	// them and nothing is concluded about them. SkipPaths are URL path prefixes the web scans leave out (ZAP; nuclei runs a template
	// only when every request it can send is known and outside them, the index listing each request). Gentle is the slower speed.
	// None of them is a permission; they only narrow.
	SkipPorts []int
	SkipPaths []string
	Gentle    bool
	// Groups are the groups the settings of the run's set allow (settingsFor: an automatic scan's with its confirmation gate): nmap's
	// full sweep runs the scripts of these groups; the disruptive checks follow Mode. Zero is none (narrowest).
	Groups Groups
	// Typed: the target is a public IP a person typed in (INV-35).
	Typed bool
	// Names is, on a domain's scan, which names under it this scan reaches (its scope, without the names its enabled children scan
	// themselves), read when the scan starts. The runner lists the other names it finds without probing them (Content.Listed); nil on an
	// IP target.
	Names *NamePlan
	// namesUnread says why this scan reaches fewer names than it should.
	namesUnread []string
	// Known are, on a domain's scan, the names its earlier scans listed (Name and Source of its stored names, newest first): the
	// runner looks them up and checks them in place of the certificate search's names when that search gives no answer, so a name the
	// target had is still scanned (INV-27). nil on an IP target.
	Known []HostRow
}

// Runner does the scan itself. It belongs to the scan module, which registers it with
// Service.SetRunner; exposure only decides whether a scan may happen (INV-1) and keeps the result.
// What it returns came from other hosts, so the service limits it before storing it (INV-10).
type Runner interface {
	Scan(ctx context.Context, t ScanTarget) (Content, error)
}

// PathChecker measures the vantage of a run (observe.go): what the network between the box and the Internet answers on a port for an
// address that is never routed (the RFC 5737 documentation ranges). A firewall's SIP or SCCP helper, a transparent proxy or a SYN proxy
// accepts a connect for any destination; an egress filter refuses one for any destination. Either way what the box sees on that port
// says nothing about a target (INV-44). cmd/vedette implements it with plain TCP connects that reach no one.
type PathChecker interface {
	// PathAnswers says, for each of ports, what a TCP connect to the never-routed addresses got: PortOpen (accepted), PortClosed (a
	// reset, or an ICMP refusal) or PortSilent (no answer), as two of the three addresses agree (PortSilent when they do not). An
	// error: nothing is known of these ports this run.
	PathAnswers(ctx context.Context, ports []int) (map[int]string, error)
	// SameAsPath says whether what ip answers on port (on a web or TLS port the TLS certificate, else the status, Server header and
	// page title of GET /; on any other port the banner a server that speaks first sends, nothing sent) is what a never-routed
	// address gets through the same network on that port: true when it is the network's own answer (a proxy's error page,
	// certificate or banner, or nothing sent by either), false when the target's own service answered. An error when nothing was
	// compared, a web or TLS read of the target that got no answer among them: the port stays the network's, its row is not retired.
	SameAsPath(ctx context.Context, ip netip.Addr, port int) (bool, error)
}

// Gateway tells the page which device probably answers the open ports of the box's public IP (S-EXP-1). cmd/vedette
// implements it from the host's default route, the inventory and the findings; exposure reads no other module's tables.
type Gateway interface {
	Gateway(ctx context.Context) (GatewayDevice, error)
}

// Appliances finds the inventory devices of the appliance families (content/adminpages) that ports on the Internet name (INV-33),
// all families in one read. cmd/vedette implements it from the inventory and the findings; exposure reads no other module's tables.
type Appliances interface {
	ApplianceDevices(ctx context.Context, qs []ApplianceQuery) (map[string]ApplianceMatch, error)
}

// ApplianceQuery says what makes a device one of a family: a device type of Kinds ("" and "unknown" included when listed), and its own
// vendor, model or OS that Device matches, or a software row with one of KevKeys (KEV vendor|product of the family's own OS, lower
// case). A PC, a switch, an access point or a NAS of the same vendor is not the family's appliance.
type ApplianceQuery struct {
	Family  string
	KevKeys []string
	Device  *regexp.Regexp
	Kinds   []string
}

// ApplianceMatch is the devices of one family: at most MaxApplianceDevices, More the others.
type ApplianceMatch struct {
	Devices []ApplianceDevice
	More    int
}

// GatewayDevice is the LAN default gateway and what Vedette knows of it. IP is the zero value when the box cannot tell its gateway;
// DeviceID is empty when no inventory device has that IP. Name is an untrusted label. OpenExploited counts the open findings
// (confirmed or suspected) of the device.
type GatewayDevice struct {
	IP            netip.Addr
	DeviceID      string
	Name          string
	OpenExploited int
}
