// Package outcome is the one shape of "what came of it" for a person's write that changes what findings reads of a device: a
// corrected OS or version, software added or removed, a product confirmed or rejected, a question answered. The write's handler
// matches the device again in the request (findings' Settle) and answers with what the match changed, so the page says "closed 2 ·
// now asks 1 because …" or "nothing changed", never a fixed "saved, checks again" (contract: web/src/lib/outcome.ts).
//
// The type lives here, outside both modules, so inventory (which never imports findings) and findings can both name it.
//
// Standard library only.
package outcome

import (
	"encoding/json"
	"slices"
	"time"
)

// State is how far the result is known.
type State string

// The states of an outcome.
const (
	// Settled: every device the write named was matched again; the counts are the result.
	Settled State = "settled"
	// Pending: a match was still running when the request's wait ended. It goes on (or the findings.match reader matches the device);
	// GET /findings/outcome with Since and Follow.After reads the result later. The counts are what changed so far.
	Pending State = "pending"
	// Failed: a match ended with an error, or the result could not be read; FailedWhy says it in words. The write stands; the hourly
	// match pass matches the device again. With Follow, another device's match still runs.
	Failed State = "failed"
	// FindingsOff: the findings module is off, so nothing was matched; the write itself is saved.
	FindingsOff State = "findings_off"
	// Unknown: read later, nothing shows whether the devices were matched since the write (the box restarted while a match a person's
	// write left running was not done); the hourly match pass matches them.
	Unknown State = "unknown"
)

// MaxCVEs is how many CVE ids a count lists; the count says how many there are in all.
const MaxCVEs = 5

// CVEs is a count of the CVEs of devices that changed one way and the first MaxCVEs of their ids, in order: a CVE counts once per
// device, whatever number of its findings (one per software line, a device merged into another) changed the same way, and is listed
// once.
type CVEs struct {
	Count int      `json:"count"`
	CVEs  []string `json:"cves"`
	seen  map[string]bool
}

// Add counts cve on device once (added again it changes nothing); its id is listed once, while fewer than MaxCVEs are.
func (c *CVEs) Add(device, cve string) {
	k := device + "\x00" + cve
	if c.seen[k] {
		return
	}
	if c.seen == nil {
		c.seen = map[string]bool{}
	}
	c.seen[k] = true
	c.Count++
	if cve != "" && len(c.CVEs) < MaxCVEs && !slices.Contains(c.CVEs, cve) {
		c.CVEs = append(c.CVEs, cve)
	}
}

// Millis is a time the API writes in UTC to the millisecond, always with three digits ("2026-12-10T09:21:04.120Z"): a page sends it
// back as since, and a time cut to the second would count changes from before the write.
type Millis struct{ time.Time }

// MillisLayout is how Millis is written.
const MillisLayout = "2006-01-02T15:04:05.000Z"

// MarshalJSON writes the time in MillisLayout.
func (m Millis) MarshalJSON() ([]byte, error) {
	return json.Marshal(m.UTC().Format(MillisLayout))
}

// UnmarshalJSON reads an RFC 3339 time.
func (m *Millis) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return err
	}
	m.Time = t
	return nil
}

// MarshalJSON writes no CVE as an empty list, never null.
func (c CVEs) MarshalJSON() ([]byte, error) {
	type plain CVEs
	if c.CVEs == nil {
		c.CVEs = []string{}
	}
	return json.Marshal(plain(c))
}

// Questions is what changed of the questions Vedette asks about the devices.
type Questions struct {
	// Open is how many questions wait for a person on the devices now.
	Open int `json:"open"`
	// Added is how many questions the change added (asked for the first time).
	Added int `json:"added"`
	// Removed is how many questions are no longer asked (decided, answered, or their software gone); nil when not known (an outcome
	// read later, from the history: a question that went leaves no row).
	Removed *int `json:"removed"`
	// AskedAgain is how many questions a person had answered are asked again (the answer no longer applies).
	AskedAgain int `json:"asked_again"`
	// Reason is the main thing the added or asked-again questions ask, in words ("which platform the device runs"); "" when none was
	// added. With none added and some open, the main thing the open ones ask.
	Reason string `json:"reason"`
}

// Follow is how to read the result of a pending outcome later: GET /findings/outcome?device=…&since=…&after=….
type Follow struct {
	// After is the last event of the event log when the write was done: the result is known once the devices were matched past it.
	After int64 `json:"after"`
	// OtherChanges: the write's outcome already includes other changes (a match running or queued, old news waiting for the reader):
	// send it back, so the later read says so too.
	OtherChanges bool `json:"other_changes"`
}

// Outcome is what came of a person's write for the findings of the devices it changed. Times are UTC, to the millisecond, like every
// other time of the API.
type Outcome struct {
	State State `json:"state"`
	// Since is when the write started: the counts are the changes of the devices' findings and questions from then on.
	Since Millis `json:"since"`
	// Devices are the devices matched again (or to be).
	Devices []string `json:"devices"`
	// Opened are new findings; Closed findings that closed (patched, not relevant, a false positive: the data no longer detects
	// them, or a person said so); Handled findings handled as accepted risk or mitigated (still affected: never told as closed);
	// Reopened handled findings that opened again.
	Opened    CVEs      `json:"opened"`
	Closed    CVEs      `json:"closed"`
	Handled   CVEs      `json:"handled"`
	Reopened  CVEs      `json:"reopened"`
	Questions Questions `json:"questions"`
	// OtherChanges: something else changed the devices' software since Since (a sensor, an agent or another person), so the counts
	// include more than this write.
	OtherChanges bool `json:"other_changes"`
	// UnchangedWhy says in words why nothing changed, when the write was matched and nothing did; "" otherwise.
	UnchangedWhy string `json:"unchanged_why,omitempty"`
	// FailedWhy says in words why a match failed (State Failed); "" otherwise.
	FailedWhy string `json:"failed_why,omitempty"`
	// Follow is set while State is Pending.
	Follow *Follow `json:"follow,omitempty"`
}

// Changed reports whether any finding or question changed.
func (o Outcome) Changed() bool {
	q := o.Questions
	return o.Opened.Count+o.Closed.Count+o.Handled.Count+o.Reopened.Count+q.Added+q.AskedAgain > 0 || q.Removed != nil && *q.Removed > 0
}
