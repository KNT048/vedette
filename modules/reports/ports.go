package reports

import (
	"context"
	"time"
)

// Everything reports reads from another module comes through these ports (FORBID-4): cmd/vedette adapts the real services.

// Device is a device as the reports need it. The list leaves out the devices a person ignored.
type Device struct {
	ID       string
	Name     string // hostname, else the IP
	IP       string
	Kind     string
	OS       string // "" = unknown
	Approved bool   // false = "Not added yet"
	// Brief: not added and only seen briefly (the Devices page's Seen briefly group): in no count of the Devices page, so in none of a report's coverage
	Brief   bool
	Fragile bool
	Ports   []int // open TCP/UDP service ports
	Box     bool  // this Vedette box: counted like the Devices page counts it; not in the PDPL inventory
	Agent   bool  // an agent on the device reports its software (osquery, Wazuh, the box's own host agent)
	// CannotCheck: the device was matched and nothing Vedette knows of it has a version to match (Home's "can't check yet"), and
	// nobody hid that marker; only an added device can be in that state.
	CannotCheck bool
	// CheckMuted: the same, with the marker hidden by a person: in no count of CannotCheck, still not checked. Checked: the last match
	// could compare it.
	CheckMuted, Checked bool
	Sources             []string // the source of each of vendor, model and OS that is known
}

// Inventory lists the devices a person did not ignore.
type Inventory interface {
	Devices(ctx context.Context) ([]Device, error)
}

// Finding is an open finding as the PDPL assessment reads it. Status is confirmed (a scan or a person confirmed it) or suspected:
// handled findings never arrive. Severity is one of critical, high, medium, low, info.
type Finding struct {
	ID, AssetID, CVE string
	// DeviceName names an asset the inventory does not hold (a public target of External exposure: its IP address or domain); ""
	// for a device, which the inventory names.
	DeviceName       string
	Status, Severity string
	FirstSeen        time.Time
	Agent            bool // the version compared is the one the device's own agent reports
}

// Findings lists every open finding of a watched device and of a public target of External exposure (the open count Home shows), for
// the PDPL assessment.
type Findings interface {
	All(ctx context.Context) ([]Finding, error)
}

// FindingView is a finding as findings.View shows it on every page, with the events that changed its state. The shapes are the
// findings contract's, so the document carries the same status, severity, verification, fix and handled line as the Findings page.
type FindingView struct {
	ID, CVE      string
	Device       DeviceRef
	Product      string // the software line, as Findings names it ("" = the fix's product)
	Version      string // the version the finding was matched on ("" = none)
	Status       string // the one status now (findings.StatusOf): an open code, or the resolution once handled
	Urgency      int    // the stored layer, 1 to 5
	Severity     *CveSeverity
	Verification Verification
	Fix          Fix
	Rest         *Fix     // the finding's own fix when Fix (its step's release) is not known to fix it; nil otherwise
	Handled      *Handled // the handling now; nil while open
	FirstSeen    time.Time
	Events       []FindingEvent // oldest first: created, handled, reopened, acceptance_expired
}

// FindingEvent is one change of a finding's state (fnd_finding_event). Handled is set on a handled event: who and how, from the
// event's stored fields, so the report says how it was handled at that time even when it was handled again since.
type FindingEvent struct {
	At      time.Time
	Kind    string // created, handled, reopened, acceptance_expired
	Handled *Handled
}

// FindingViews reads the findings of the watched devices (a device a person ignored is left out, as on every findings list) and of
// the public targets of External exposure, as Home and the Findings page count them, and the urgency reasons of the few the document
// lists. Read gives ctx the one read of the findings a document makes: Views and Reasons called with the context it returns answer
// from it, so the reasons are those of the findings listed.
type FindingViews interface {
	Read(ctx context.Context) context.Context
	Views(ctx context.Context) ([]FindingView, error)
	Reasons(ctx context.Context, ids []string) (map[string][]Reason, error)
	// First is Home's "Fix first" (findings.Service.FirstSteps), the n most urgent steps of the devices keep accepts that hold a finding
	// open accepts, in Home's order, the filters applied before the n are counted: what the summary's "Do these first" lists, so the
	// report and Home never advise another fix first.
	First(ctx context.Context, n int, keep func(deviceID string) bool, open func(findingID string) bool) ([]FirstStep, error)
}

// FirstStep is one step of Home's "Fix first": one device's update of one software line (the one release the lists name for the
// line, its step), with the step's open findings most urgent first, as Home lists them (the first is why the step is this urgent).
type FirstStep struct {
	DeviceID   string
	Product    string // the software line, as Findings names it ("" = the fix's product)
	Version    string // the version the line runs ("" = none)
	Fix        Fix    // the step's release
	LineChange bool   // the release is on another release line than Version: the device may not run it
	// Computer: the device is a PC, laptop or workstation. Infra: the step updates a network device, a hypervisor, storage or a server's
	// system, so installing it interrupts other people.
	Computer, Infra bool
	Findings        []StepFinding
}

// StepFinding is one finding of a step. Rest is its own fix when the step's release is not known to fix it (the step's rest: often
// the fix on the release line the device runs); nil otherwise.
type StepFinding struct {
	ID   string
	Rest *Fix
	// Due is the day CISA's list asks for the fix, Published the day the CVE was published (YYYY-MM-DD, "" when not known); Ransomware:
	// the list says ransomware attacks use it.
	Due, Published string
	Ransomware     bool
}

// Exposure reads every external exposure target as the report's section shows it, with the changes inside the period.
type Exposure interface {
	Targets(ctx context.Context, from, to time.Time) ([]ExposureTarget, error)
}

// DetectionCount is how many incidents of a kind had activity in the period, and when the newest was.
type DetectionCount struct {
	Kind   string
	N      int
	LastAt time.Time
}

// Detection is one incident of the period that matters: its kind, title, severity and device (DeviceID "" = none).
type Detection struct {
	Kind, Title, Severity string
	DeviceID, DeviceName  string
	Devices               int // how many devices it names; DeviceID is the first
	At                    time.Time
}

// DetectionGroup is the critical and high incidents of one kind on one device with activity in the period: how many, how many nobody
// closed, and how often it happened (Hits). Title is the newest one's.
type DetectionGroup struct {
	Kind, Title, Severity string
	DeviceID, DeviceName  string
	Incidents, Open, Hits int
	OpenCritical          int // of Open, the critical ones
	FirstAt, LastAt       time.Time
}

// Detections reads the incidents with activity in the period (notify): every kind counted whole, and the top few by severity
// then recency.
type Detections interface {
	Period(ctx context.Context, from, to time.Time, top int) ([]DetectionCount, []Detection, []DetectionGroup, error)
}

// FeedHealth is one enabled vulnerability feed: when it last loaded and whether that is older than its schedule allows.
type FeedHealth struct {
	ID, Name  string
	LastOK    time.Time // zero = never
	Stale     bool
	NotNeeded bool // a distribution feed no device needs now (the feeds module's state not_needed): not updated on purpose
}

// Feeds reads the health of the vulnerability feeds.
type Feeds interface {
	Health(ctx context.Context) ([]FeedHealth, error)
}

// KEVEntry is one entry of the exploited-vulnerability list (the PDPL risks name a finding's product by it).
type KEVEntry struct {
	CVE, Vendor, Product string
	Display              string // the product name Findings shows (feeds.DisplayOf); "" = "<vendor> <product>"
}

// KEV lists the exploited-vulnerability list.
type KEV interface {
	Entries(ctx context.Context) ([]KEVEntry, error)
}

// Mail is the digest sent by email. Path is the page of Vedette the mail links to. Document is the report it was made from, as it is
// kept; Management asks for its management page alone.
type Mail struct {
	Document            *Document `json:"-"`
	Management          bool      `json:"-"`
	Title, What, Action string
	Items               []string
	Path                string
}

// Mailer sends through the email channel of notify (INV-4). Ready says whether it can now and, when it cannot, why in a
// sentence for a person.
type Mailer interface {
	Ready(ctx context.Context) (ok bool, reason string)
	Send(ctx context.Context, to []string, m Mail) error
}

// Block is a piece of data given to the AI, fenced there as untrusted.
type Block struct{ Source, Text string }

// Summary is the AI's answer.
type Summary struct {
	Paragraphs          []string
	Model, Profile      string
	TokensIn, TokensOut int
}

// AI asks the ai module for a commentary. Job is "pdpl-assessment". Errors that a person should see are *apierr.Error.
type AI interface {
	Available(job string) bool
	Summarize(ctx context.Context, actor, job, task string, data []Block) (Summary, error)
}

// Modules says whether a module is on.
type Modules interface {
	Enabled(id string) bool
}
