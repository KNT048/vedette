// Package health is the box's own state: what worked and has turned bad. Modules register checks that say what is wrong now; the
// engine keeps one episode for each problem from the first time it is seen until it ends, and tells the Sink about the ones a
// person should act on. See CONTRACT.md. The package imports no module.
package health

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sync"
	"time"
)

// Code names a condition of the catalogue, for example "backup.failed".
type Code string

// Level is how serious a problem is, on the scale of the alert channels.
type Level string

// The levels, lowest first.
const (
	Low      Level = "low"
	Medium   Level = "medium"
	High     Level = "high"
	Critical Level = "critical"
)

var levels = []Level{Low, Medium, High, Critical}

// Rank orders levels: Low is 1, Critical is 4, anything else 0.
func (l Level) Rank() int { return slices.Index(levels, l) + 1 }

// Valid reports whether l is one of the four levels.
func (l Level) Valid() bool { return l.Rank() > 0 }

// Device is an inventory device a problem is about.
type Device struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Problem is one thing a check finds wrong now. Code and ObjectID together say which problem it is: the same pair on a later
// run is the same problem.
type Problem struct {
	Code Code
	// ObjectID is the stable id of what is wrong (a source, a schedule, a certificate); empty for the box itself.
	ObjectID string
	// Object is the name a person knows it by; it may change without making a new problem.
	Object string
	// Level is one of the levels of the catalogue entry; empty means the first.
	Level Level
	// Detail is what is particular to this case, one or two plain sentences. It holds no secret.
	Detail string
	// Link is a path inside Vedette where the object is, for example "/settings/backup".
	Link    string
	Devices []Device
	// Unknown says this one object could not be read this time: what is open for it stays, and nothing opens. A check also
	// uses it for a symptom whose cause it reports itself (a silent source behind a listener that is down). Every field but
	// Code and ObjectID is ignored.
	Unknown bool
}

// Area groups conditions for the reader of the log.
type Area string

// The areas.
const (
	AreaBox           Area = "box"
	AreaBackup        Area = "backup"
	AreaUpdates       Area = "updates"
	AreaThreatData    Area = "threat_data"
	AreaSensors       Area = "sensors"
	AreaLogs          Area = "logs"
	AreaTraps         Area = "traps"
	AreaScanning      Area = "scanning"
	AreaExposure      Area = "exposure"
	AreaAgents        Area = "agents"
	AreaNotifications Area = "notifications"
	AreaAI            Area = "ai"
	AreaResponse      Area = "response"
	AreaAccounts      Area = "accounts"
)

var areas = []Area{
	AreaBox, AreaBackup, AreaUpdates, AreaThreatData, AreaSensors, AreaLogs, AreaTraps, AreaScanning, AreaExposure, AreaAgents,
	AreaNotifications, AreaAI, AreaResponse, AreaAccounts,
}

// Need is a part of an installation that not every box has.
type Need string

// The parts.
const (
	NeedHost    Need = "host"    // the host service: an appliance install, not a container alone
	NeedSensor  Need = "sensor"  // a sensor on a network
	NeedScanner Need = "scanner" // the scan workers
)

var needs = []Need{NeedHost, NeedSensor, NeedScanner}

// Box says what this installation has, for the engine to decide which checks run.
type Box interface {
	// Enabled reports whether a module is on.
	Enabled(module string) bool
	// Installed reports whether the part is there.
	Installed(n Need) bool
}

// Check is one cheap read of the current state that a module offers.
type Check struct {
	// Name is "<module>/<what>", unique; the episodes it opened are kept under it.
	Name string
	Area Area
	// Module is the module that must be on; its episodes end silently as turned off when it is not. "core" is always on.
	Module string
	// Needs are the parts that must be installed; without one the check does not run.
	Needs []Need
	// Codes are the conditions Run can report. An open episode of this check that a later run does not report has ended
	// (for a condition that ends by itself).
	Codes []Code
	// Run returns every problem of those codes that exists now. known false, or an error, means the state could not be read:
	// nothing opens and nothing ends. It runs about once a minute, must be quick, and makes no network call.
	Run func(ctx context.Context) (problems []Problem, known bool, err error)
	// Ended is asked why a problem is no longer reported, so that a removed object is not told as fixed. Nil means always
	// EndRecovered.
	Ended func(ctx context.Context, code Code, objectID string) (EndReason, error)
}

// EndReason is why an episode ended. Only EndRecovered is told to the people who got the alert.
type EndReason string

// The reasons.
const (
	EndRecovered EndReason = "recovered"
	EndTurnedOff EndReason = "turned_off" // the module or the feature was turned off
	EndRemoved   EndReason = "removed"    // the object was deleted
	EndReplaced  EndReason = "replaced"   // another object took its place
	EndQuiet     EndReason = "quiet"      // nothing more of it happened: nothing is told
	EndRestored  EndReason = "restored"   // a restore brought back a database from another time
)

var endReasons = []EndReason{EndRecovered, EndTurnedOff, EndRemoved, EndReplaced, EndRestored, EndQuiet}

// Valid reports whether r is one of the reasons.
func (r EndReason) Valid() bool { return slices.Contains(endReasons, r) }

// ErrInvalid is wrapped when a check is malformed or registered twice.
var ErrInvalid = errors.New("health: invalid check")

var checkNameRE = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}/[a-z][a-z0-9_-]{0,63}$`)

// Registry holds the checks of the build. Modules add to it while the box is wired; the engine reads it.
type Registry struct {
	mu     sync.Mutex
	checks []Check
}

// NewRegistry returns an empty Registry.
func NewRegistry() *Registry { return &Registry{} }

// Add registers a check. Several checks may report the same code, each for its own objects.
func (r *Registry) Add(c Check) error {
	switch {
	case !checkNameRE.MatchString(c.Name):
		return fmt.Errorf("%w: name %q must match %s", ErrInvalid, c.Name, checkNameRE)
	case !slices.Contains(areas, c.Area):
		return fmt.Errorf("%w: %s: unknown area %q", ErrInvalid, c.Name, c.Area)
	case c.Module == "":
		return fmt.Errorf("%w: %s has no module", ErrInvalid, c.Name)
	case c.Run == nil:
		return fmt.Errorf("%w: %s has no Run", ErrInvalid, c.Name)
	case len(c.Codes) == 0:
		return fmt.Errorf("%w: %s reports no code", ErrInvalid, c.Name)
	}
	for _, n := range c.Needs {
		if !slices.Contains(needs, n) {
			return fmt.Errorf("%w: %s: unknown part %q", ErrInvalid, c.Name, n)
		}
	}
	for _, code := range c.Codes {
		if _, ok := Lookup(code); !ok {
			return fmt.Errorf("%w: %s: code %q is not in the catalogue", ErrInvalid, c.Name, code)
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if slices.ContainsFunc(r.checks, func(o Check) bool { return o.Name == c.Name }) {
		return fmt.Errorf("%w: %s is registered twice", ErrInvalid, c.Name)
	}
	r.checks = append(r.checks, c)
	return nil
}

// Checks returns the registered checks in the order they were added.
func (r *Registry) Checks() []Check {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.checks)
}

// Alert is one open episode as the Sink gets it: the words of the catalogue and what is particular to this case.
type Alert struct {
	// EpisodeID identifies the alert: Open with an id it already has returns that incident and sends nothing.
	EpisodeID string
	Code      Code
	ObjectID  string
	Object    string
	Level     Level
	Title     string // the catalogue's title
	What      string // the catalogue's meaning, then the detail
	Action    string // the catalogue's action
	Link      string
	Devices   []Device
	Since     time.Time // when the problem was first seen
}

// SendState is how far the message of an alert got.
type SendState string

// The states.
const (
	SendDelivered SendState = "delivered" // at least one channel has it
	SendPending   SendState = "pending"   // queued or held by quiet hours: it goes by itself
	SendFailed    SendState = "failed"    // no channel has it: none set up or on, or every attempt failed. Tried again.
	SendWithheld  SendState = "withheld"  // the alert settings keep it from every channel; tried again, they may widen
)

// Delivery is what became of an incident the Sink opened.
type Delivery struct {
	State SendState
	// Closed says a person resolved the incident: it is not sent or opened again while the episode lasts.
	Closed bool
}

// ErrSinkOff is returned by a Sink that records nothing now (notifications are off). The engine tries again later.
var ErrSinkOff = errors.New("health: alerts are off")

// ErrDirectWaiting is returned by SendDirect while the same alert waits to be tried again: no channel has it.
var ErrDirectWaiting = errors.New("health: the direct alert waits to be tried again")

// Sink tells people about alerts. The notify module implements it, wired in cmd/vedette. The engine calls it from one
// goroutine, except SendDirect.
type Sink interface {
	// Open records an incident for each alert and queues its message, and returns the incident ids in the order of the alerts.
	// summary sends one message naming them all in place of one each (a burst, or what was already wrong after an upgrade).
	// It is idempotent per EpisodeID.
	Open(ctx context.Context, alerts []Alert, summary bool) (incidentIDs []string, err error)
	// Raise gives the incident the alert's higher level and sends it again.
	Raise(ctx context.Context, incidentID string, a Alert) error
	// End resolves the incident with the reason. A message still waiting is withdrawn; for EndRecovered the channels that got
	// the problem are told it is over. Ending a resolved or unknown incident does nothing.
	End(ctx context.Context, incidentID string, reason EndReason) error
	// Delivery reports how far the incident's message got.
	Delivery(ctx context.Context, incidentID string) (Delivery, error)
	// Resend queues the messages of these open incidents again, one message for them all when there are several. It sends
	// nothing to a channel that already has the incident.
	Resend(ctx context.Context, incidentIDs []string) error
	// SendDirect sends the alert now from channel settings held in memory, without writing anything: for when the database
	// cannot be written. It returns nil only when a channel has taken the alert, now or lately; the caller tries again
	// otherwise, and the Sink limits how often it really sends.
	SendDirect(ctx context.Context, a Alert) error
}
