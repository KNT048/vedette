package scan

import (
	"context"
	"time"

	"github.com/knt048/vedette/core/events"
)

// Device is an inventory device as the scan module sees it.
type Device struct {
	ID       string
	Label    string // host name, or the IP when there is none
	IP       string // "" or "—" when unknown
	Kind     string // inventory kind; "unknown" until classified
	Approved bool
	Fragile  bool
	Box      bool // the Vedette box itself: scanned only when a person picks it
	Services []OpenPort
	// For the picker's search and filters only: never part of a policy decision.
	MAC      string // "" when unknown
	Vendor   string // "" when unknown
	LastSeen string // ISO time; "" when unknown
}

// OpenPort is an open port the inventory knows on a device.
type OpenPort struct {
	Port int
	Name string // nmap service name: http, https, ssh, ...
}

// Decision is inventory.VulnScanPolicy as scan needs it.
type Decision struct {
	Allowed bool
	Reason  string // inventory's reason: ok, box, no_ip, scope_not_confirmed, out_of_scope, regular_scan_never,
	// declared_by_hand, fragile_passive_only, unclassified_passive_only
	Careful bool   // fragile or unclassified: a quarter of the rate
	IP      string // the address the decision was made for
	// Scope is the inventory's scope reason (inside_network, included, outside_networks, by_hand, turned_off, not_local, ...);
	// Consentable says a person's pick may cross the refusal with consent for that device (POST /scans/runs override).
	Scope       string
	Consentable bool
}

// ReasonGone is the policy reason of a device deleted since the device list was read (review L6): it leaves the list.
const ReasonGone = "gone"

// Policy reasons of the inventory that scan maps to its own (contract.ts ScanTarget.reason).
const (
	reasonBox        = "box"
	reasonNever      = "regular_scan_never"
	reasonOutOfScope = "out_of_scope"
	reasonNoScope    = "scope_not_confirmed"
	reasonNoIP       = "no_ip" // a device in the inventory with no address (hand-added, LLDP only) is not "outside the scope"
	// reasonNeedsConsent: outside the automatic scope; a person's pick scans it only with their consent for it (override)
	reasonNeedsConsent = "needs_consent"
)

// FindingRef is a finding of a device: the CVEs scan may confirm or clear on it.
type FindingRef struct {
	ID      string
	AssetID string
	CVE     string
	Status  string // suspected, confirmed, mitigated, patched, false_positive, not_relevant, risk_accepted
	Basis   string // how it was matched: scan, version, product ("" = unknown)
}

// CheckRow is one CVE of a device that a check could act on; Suspected is false for a confirmed or mitigated finding.
type CheckRow struct {
	AssetID, CVE string
	Suspected    bool
}

// Evidence is what a confirming scan hands the findings module (S-SCAN-3): cleaned and capped already.
type Evidence struct {
	Summary   string // one sentence plus how to check it yourself
	Template  string // template path in the pack
	Request   string
	Response  string
	CheckedAt time.Time
}

// Findings is the findings module as scan needs it. Nil: results stay in the run, nothing is confirmed
// (CONTRACT, behaviour when findings is off).
type Findings interface {
	// List returns the findings of one device (a device is always named: there is no read of the whole box).
	List(ctx context.Context, assetID string) ([]FindingRef, error)
	// OpenFindingsOfCVE returns the open (suspected or confirmed) findings of one CVE on every device, newest first.
	OpenFindingsOfCVE(ctx context.Context, cve string) ([]FindingRef, error)
	// AwaitsMatch says a finding of the CVE may still open by itself: a device waits for the CVE's record, or for its first match.
	AwaitsMatch(ctx context.Context, cve string) (bool, error)
	// FindingIDsOfCVE returns the ids of the findings of one CVE in every state.
	FindingIDsOfCVE(ctx context.Context, cve string) ([]string, error)
	// CheckCounts returns the number of open findings per device and one row per (device, CVE) among the findings that are open
	// or mitigated (the newest finding of the pair decides Suspected).
	CheckCounts(ctx context.Context) ([]CheckRow, map[string]int, error)
	// ConfirmFromScan records a match and returns the id of the finding (INV-8). It is the only call: a scan without a
	// match is "no match reported" and never touches a finding.
	ConfirmFromScan(ctx context.Context, assetID, cve string, ev Evidence) (string, error)
}

// Publisher is the event bus as this module needs it; *events.Bus satisfies it.
type Publisher interface {
	Publish(ctx context.Context, evs ...events.Event) error
}

// KEVFeed is feeds' record of the KEV entries it announced (feeds.vuln.new_kev), read by the catch-up of the rescan
// job: the bus is best-effort, so an entry announced while scan was off or the process was down is found
// here. Nil: no catch-up, only the bus.
type KEVFeed interface {
	// NewKEVSince lists the entries announced after (at, cve), oldest first, at most limit.
	NewKEVSince(ctx context.Context, at time.Time, cve string, limit int) ([]AnnouncedKEV, error)
}

// AnnouncedKEV is one announced entry and when feeds announced it.
type AnnouncedKEV struct {
	NewKEV
	At time.Time
}
