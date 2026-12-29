package notify

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/knt048/vedette/core/textfmt"
	"github.com/knt048/vedette/modules/notify/channel"
)

// Notice kinds that travel through Publish.
const (
	KindVuln     = "vuln"
	KindIncident = "incident"
)

// Notice is one thing to tell people about. A vulnerability notice (S-ALERT-1)
// carries the devices the finding matched; an incident does not.
type Notice struct {
	ID       string
	Kind     string // KindVuln or KindIncident
	Severity Severity
	Product  string   // vulnerability: grouping key, e.g. "QNAP Photo Station"
	CVEs     []string // vulnerability
	// FindingIDs are the findings this notice is about (vulnerability); they let the finding page list who was told.
	FindingIDs []string
	// Event is the finding event the notice tells (NoticeCreated, NoticeUrgencyChanged, NoticeReopened, NoticeAcceptanceExpired,
	// NoticeFirstRun); "" for a notice that tells none. A notice of the kinds that tell an urgency (created, urgency_changed, first_run)
	// is recorded at its layer (FindingLayers, else Layer) and is not sent for a finding already told at that layer or a more urgent one.
	Event NoticeEvent
	// FindingLayers is the layer each of FindingIDs is told at, parallel to it; empty = Layer for all.
	FindingLayers []int
	Devices       []string // names of the matched devices (vulnerability: at least one)
	Title         string   // one plain sentence
	What          string   // what happened and how urgent
	Action        string   // what to do first
	Change        string   // vulnerability changed since it was first told ("now critical (was medium)"): added to its line of a digest
	// Reasons is the finding page's reasons line (the status and its sources with their dates: "Exploited: CISA KEV (4 Mar);
	// fix by 25 Mar 2025"), from findings; a digest puts it on the finding's line, so a grouped alert says why as the page does.
	Reasons string
	// Status (the badge, "Exploited") and Verification (how Vedette knows the device is affected) are the finding page's
	// first and second lines; a digest line carries them with the reasons line.
	Status, Verification string
	// Layer is the urgency layer of the vulnerability (FindingInfo.Layer).
	Layer int
	// Exploited: the finding is exploited in the wild (FindingInfo.Exploited; of a summary, one of its findings is). Only such a notice
	// is queued on a channel (INV-32); a digest says "exploited" only when every notice is.
	Exploited bool `json:",omitempty"`
	// Lines are the detail lines of a notice about several findings (a first-run summary): one per finding, worded as a digest line
	// ("<product>: <CVE> on <device> — <reasons> · <verification>"), in the order of FindingIDs. Empty: the message lists the CVEs.
	Lines []string `json:",omitempty"`
	// More counts the findings the notice tells but does not list (a first-run summary of more findings than an event lists).
	More int `json:",omitempty"`
	// Forced: a person asked to send it now (History, Send now). The channels' minimum severity does not hold it back; everything else does.
	Forced bool   `json:",omitempty"`
	Link   string // absolute URL of the finding or incident in Vedette
	At     time.Time

	// IncidentKind (incidents) and DeviceIDs (parallel to Devices, when the ids are known) only feed the structured
	// fields of the webhook payload (kind, devices[]); the text channels do not use them.
	IncidentKind string
	DeviceIDs    []string
	// NewOnly (incidents of kind access): the message lists only the steps no earlier message had named when it was queued.
	NewOnly bool `json:",omitempty"`
	// The next three are for the alerts about Vedette's own problems (system.go). IncidentID is the one incident of the
	// message ("" for a message of several), Only limits it to these channels, After keeps it waiting that long.
	IncidentID string         `json:",omitempty"`
	Only       []channel.Type `json:"-"`
	After      time.Duration  `json:"-"`
	// Attempt and LookedUp: the notice says that a connection was blocked, or that a name was only looked up (IncidentInput). A device that
	// joins later is added only to a waiting notice that says the same of it.
	Attempt  bool `json:",omitempty"`
	LookedUp bool `json:",omitempty"`
	// NotBefore is the end of that wait, set when the notice is queued and kept with it: a row that also waits for quiet hours
	// does not leave before it.
	NotBefore time.Time `json:",omitzero"`
	// Asks: the notice asks a person a question (an access incident). The minimum of the trigger and of the channels does not hold it back;
	// a trigger that is off and quiet hours do.
	Asks bool `json:",omitempty"`
	// StepLines are what happened, one line each ("14:05 admin signed in to fw-01 from 203.0.113.7"), at most 6: every channel shows them.
	StepLines []string `json:",omitempty"`
	// Steps are the keys of the steps the notice tells: those on its lines and those it only counts.
	Steps []string `json:",omitempty"`
}

// Sendable implements INV-2: a vulnerability notice needs at least one matched
// device with a name (FORBID-1); blank names do not count. Other kinds are
// always sendable. Group, GroupHeld and Batch.Message enforce it themselves.
func (n Notice) Sendable() bool {
	if n.Kind != KindVuln {
		return true
	}
	for _, d := range n.Devices {
		if strings.TrimSpace(d) != "" {
			return true
		}
	}
	return false
}

// exploited says whether the notice is about a vulnerability exploited in the wild (Exploited, findings' answer).
func (n Notice) exploited() bool { return n.Exploited }

// SplitSendable separates the notices that may be sent from the count of
// vulnerability notices dropped for matching no device (HistoryResponse.suppressed).
func SplitSendable(ns []Notice) (send []Notice, suppressed int) {
	for _, n := range ns {
		if n.Sendable() {
			send = append(send, n)
		} else {
			suppressed++
		}
	}
	return send, suppressed
}

// Batch is a set of notices that go out as one message on one channel. Build it
// with Group or GroupHeld: they filter by the channel's min_severity and by
// sendability, and Message refuses a batch that was not built that way.
type Batch struct {
	Notices []Notice
	min     Severity // the channel's min_severity; the zero value passes nothing
	link    string   // a digest of several products: the findings list (digest)
}

// ErrUnsendable means a batch holds a notice that must not go to its channel (FORBID-1, INV-4).
var ErrUnsendable = errors.New("notify: batch holds a notice that must not be sent")

// held is the window used when quiet hours end: everything held for one product goes out together.
const held = 366 * 24 * time.Hour

// Group makes the batches of the notices due now on one channel (floor is its min_severity): notices that are not sendable (FORBID-1)
// or below floor (INV-4) are dropped first, so a low notice can never ride in a batch to a high-only channel; each other notice is a
// batch of its own, in the order of their times (digest then merges the vulnerability batches of one run, INV-3).
func Group(ns []Notice, floor Severity) []Batch { return group(ns, 0, floor) }

// GroupHeld groups the notices kept during quiet hours: one batch
// per product, whatever the window setting, so people get one message when the
// window ends rather than one per notice. Same filtering as Group; a critical
// notice still stays a batch of its own.
func GroupHeld(ns []Notice, floor Severity) []Batch { return group(ns, held, floor) }

func group(ns []Notice, window time.Duration, floor Severity) []Batch {
	sorted := make([]Notice, 0, len(ns))
	for _, n := range ns {
		if n.Sendable() && (n.Forced || n.Asks || MeetsMin(n.Severity, floor)) {
			sorted = append(sorted, n)
		}
	}
	slices.SortStableFunc(sorted, func(a, b Notice) int { return a.At.Compare(b.At) })
	var out []Batch
	open := map[string]int{} // product key -> index in out of the batch still accepting notices
	for _, n := range sorted {
		key := strings.ToLower(strings.TrimSpace(n.Product))
		if window > 0 && n.Kind == KindVuln && key != "" && n.Severity != Critical {
			if i, ok := open[key]; ok && n.At.Sub(out[i].Notices[0].At) <= window {
				out[i].Notices = append(out[i].Notices, n)
				continue
			}
			open[key] = len(out)
		}
		out = append(out, Batch{Notices: []Notice{n}, min: floor})
	}
	return out
}

// digest merges the vulnerability batches a channel sends in one run into one message: the first matching after a
// product is added makes a burst of findings, often critical (never grouped by window), and one message each floods the chat
// and runs into the provider's rate limit. Nothing waits longer for this: only batches already due now are merged. Critical notices
// come first. Incident batches stay their own message. A digest of several products links to the findings list filtered to the statuses
// of its findings; link makes a path of the box an address.
func digest(release []Batch, link func(path string) string) []Batch {
	at := -1
	var notices []Notice
	var out []Batch
	for _, b := range release {
		if b.Notices[0].Kind != KindVuln || b.Notices[0].Event == NoticeFirstRun { // a summary has its own title and words: never a line
			out = append(out, b)
			continue
		}
		if at < 0 {
			at = len(out)
			out = append(out, b)
		}
		notices = append(notices, b.Notices...)
	}
	if at < 0 || len(notices) == len(out[at].Notices) {
		return release // one vulnerability batch or none: nothing to merge
	}
	slices.SortStableFunc(notices, func(a, b Notice) int {
		if (a.Severity == Critical) != (b.Severity == Critical) {
			if a.Severity == Critical {
				return -1
			}
			return 1
		}
		return a.At.Compare(b.At)
	})
	out[at] = Batch{Notices: notices, min: out[at].min, link: link(findingsListOf(noticeLayers(notices)))}
	return out
}

// Listed is the notices the message of the batch names one by one, in its order: at most channel.MaxItems (the message counts the
// rest in "and N more"). A chat channel may send fewer lines whole (channel.Listed); only the lines sent count as told.
func (b Batch) Listed() []Notice {
	return b.Notices[:min(len(b.Notices), channel.MaxItems)]
}

// Told is the notices a message of the batch on channel t actually names: one notice is the message itself; of several, the
// ones whose line t sends whole (channel.Listed of msg, the message of the batch).
func (b Batch) Told(t channel.Type, msg channel.Message) []Notice {
	l := b.Listed()
	if len(b.Notices) == 1 {
		return l
	}
	return l[:min(len(l), channel.Listed(t, msg))]
}

// Severity is the highest severity in the batch.
func (b Batch) Severity() Severity {
	best := Info
	for _, n := range b.Notices {
		if n.Severity.rank() > best.rank() {
			best = n.Severity
		}
	}
	return best
}

const maxBatchDevices = 5

// Message renders the batch as one channel.Message (what, urgency, what to do
// first, link; S-ALERT-1). A single notice is passed through; several notices of
// one product become "N vulnerabilities in <product> ...", with one detail line
// per notice. Strings stay unescaped: each adapter escapes for its own target.
// It returns ErrUnsendable for an empty batch, a notice that is not sendable
// or below the channel's min_severity, or a batch not built by Group.
func (b Batch) Message() (channel.Message, error) {
	if len(b.Notices) == 0 {
		return channel.Message{}, ErrUnsendable
	}
	for _, n := range b.Notices {
		if !n.Sendable() || !n.Forced && !n.Asks && !MeetsMin(n.Severity, b.min) {
			return channel.Message{}, ErrUnsendable
		}
	}
	first := b.Notices[0]
	if len(b.Notices) == 1 {
		m := channel.Message{ID: first.ID, Kind: first.Kind, IncidentKind: first.IncidentKind, Severity: string(first.Severity), Title: first.Title, Device: joinDevices(first.Devices),
			Devices: deviceRefs(first.Devices, first.DeviceIDs), What: first.What, Action: first.Action, Link: first.Link}
		switch {
		case first.Kind != KindIncident:
		case first.IncidentKind == string(IncidentSystem):
			m.Incident, m.Resolved = first.IncidentID, strings.HasPrefix(first.ID, overPrefix)
		default:
			m.Incident = incidentOfNotice(first.ID)
		}
		if first.Kind == KindIncident && len(first.Lines) > 0 { // a grouped system alert
			m.Items, m.More = slices.Clone(first.Lines), first.More
		}
		if first.IncidentKind == string(IncidentAccess) { // what happened, a line each
			m.Items, m.More = slices.Clone(first.StepLines), max(first.More, 0)
		}
		if first.Kind == KindVuln {
			m.Items = slices.Clone(first.CVEs)
			if len(first.Lines) > 0 { // a summary: one line per finding, as a digest says it
				m.Items, m.More = slices.Clone(first.Lines), max(first.More, 0)
			}
		}
		return m, nil
	}
	var devices, items, products []string
	perProduct := map[string]int{}
	for _, n := range b.Notices {
		for _, d := range n.Devices {
			if strings.TrimSpace(d) != "" && !slices.Contains(devices, d) {
				devices = append(devices, d)
			}
		}
		p := strings.TrimSpace(n.Product)
		if perProduct[p]++; perProduct[p] == 1 {
			products = append(products, p)
		}
	}
	mixed := len(products) > 1
	allExploited := true
	for _, n := range b.Notices {
		allExploited = allExploited && n.exploited()
	}
	listed := b.Listed()
	for _, n := range listed {
		items = append(items, itemLine(n, mixed))
	}
	more := len(b.Notices) - len(listed)
	if mixed { // a digest of a burst across products
		var names []string
		for _, p := range products {
			c := perProduct[p]
			if p == "" {
				p = "other products"
			}
			names = append(names, fmt.Sprintf("%s (%s)", p, textfmt.GroupDigits(c)))
		}
		link := b.link
		if link == "" {
			link = first.Link
		}
		title := fmt.Sprintf("%s exploited vulnerabilities match your devices", textfmt.GroupDigits(len(b.Notices)))
		what := fmt.Sprintf("%s vulnerabilities that attackers are using match devices in your network: %s.", textfmt.GroupDigits(len(b.Notices)), strings.Join(names, ", "))
		if !allExploited { // some are urgent for another reason (a public exploit, a critical flaw on an edge device)
			title = fmt.Sprintf("%s vulnerabilities need patching on your devices", textfmt.GroupDigits(len(b.Notices)))
			what = fmt.Sprintf("%s vulnerabilities match devices in your network: %s.", textfmt.GroupDigits(len(b.Notices)), strings.Join(names, ", "))
		}
		return channel.Message{
			ID: first.ID, Kind: first.Kind, Severity: string(b.Severity()),
			Title:  title,
			Device: joinDevices(devices), Devices: deviceRefs(devices, nil),
			What:   what,
			Action: "Open the findings in Vedette and start with the critical ones.", Items: items, More: more, Link: link,
		}, nil
	}
	title := fmt.Sprintf("%s: %s vulnerabilities are being exploited", first.Product, textfmt.GroupDigits(len(b.Notices)))
	what := fmt.Sprintf("%s vulnerabilities in %s are being exploited and match your devices.", textfmt.GroupDigits(len(b.Notices)), first.Product)
	if !allExploited {
		title = fmt.Sprintf("%s: %s vulnerabilities need patching", first.Product, textfmt.GroupDigits(len(b.Notices)))
		what = fmt.Sprintf("%s vulnerabilities in %s match your devices.", textfmt.GroupDigits(len(b.Notices)), first.Product)
	}
	// One "What to do first" for every finding the message names: the action they share, else the way to each one's fix (a
	// finding's action names its own fixed release, which may leave the others open).
	action := first.Action
	for _, n := range b.Notices {
		if n.Action != first.Action {
			action = groupedAction
			break
		}
	}
	return channel.Message{
		ID: first.ID, Kind: first.Kind, Severity: string(b.Severity()),
		Title:  title,
		Device: joinDevices(devices), Devices: deviceRefs(devices, nil),
		What:   what,
		Action: action, Items: items, More: more, Link: cmp.Or(b.link, first.Link),
	}, nil
}

// groupedAction is the "What to do first" of a message of several findings of one product whose fixes differ.
const groupedAction = "Open the findings in Vedette: each one names the release that fixes it."

// itemLine is the line a message gives one finding's notice among others: "[<product>: ]<CVE> on <device>[: <change>] — <reasons> ·
// <verification>", at most channel.MaxItemRunes long. withProduct names the product first (a digest of several products, a summary).
func itemLine(n Notice, withProduct bool) string {
	line := strings.Join(dedupe(n.CVEs), ", ")
	change := n.Change
	if line == "" {
		line, change = n.Title, "" // the title already says what changed
	}
	if withProduct && strings.TrimSpace(n.Product) != "" {
		line = strings.TrimSpace(n.Product) + ": " + line
	}
	if d := joinDevices(n.Devices); d != "" {
		line += " on " + d
	}
	if change != "" {
		line += ": " + change
	}
	if why := findingLine(n, channel.MaxItemRunes-utf8.RuneCountInString(line)-3); why != "" {
		line += " — " + why
	}
	return line
}

// findingLine is what a digest line says of its finding after the CVE and the device, as the finding page says it: the reasons line
// (which starts with the status), or the status when there is no reason, then the verification line, in at most room runes. A line
// longer than a channel keeps is cut in the reasons, never in the verification line: the reasons are shortened with "…", or left out
// when the verification line alone fills the room.
func findingLine(n Notice, room int) string {
	why := strings.TrimSpace(n.Reasons)
	if why == "" {
		why = strings.TrimSpace(n.Status)
	}
	v := strings.TrimSpace(n.Verification)
	join := func(a, b string) string {
		if a == "" || b == "" {
			return a + b
		}
		return a + " · " + b
	}
	if line := join(why, v); utf8.RuneCountInString(line) <= room || room <= 0 {
		return line
	}
	left := room - utf8.RuneCountInString(v) - len(" · ")
	if v == "" {
		left = room
	}
	if left < 12 { // no useful part of the reasons fits: the verification line alone
		return string([]rune(v)[:min(utf8.RuneCountInString(v), max(room, 0))])
	}
	return join(string([]rune(why)[:left-1])+"…", v)
}

// deviceRefs pairs device names with their ids (ids may be missing).
func deviceRefs(names, ids []string) []channel.DeviceRef {
	var out []channel.DeviceRef
	for i, n := range names {
		if strings.TrimSpace(n) == "" {
			continue
		}
		r := channel.DeviceRef{Name: n}
		if i < len(ids) {
			r.ID = ids[i]
		}
		out = append(out, r)
	}
	return out
}

func joinDevices(all []string) string {
	var ds []string
	for _, d := range all {
		if strings.TrimSpace(d) != "" {
			ds = append(ds, d)
		}
	}
	if len(ds) > maxBatchDevices {
		return strings.Join(ds[:maxBatchDevices], ", ") + fmt.Sprintf(" and %s more", textfmt.GroupDigits(len(ds)-maxBatchDevices))
	}
	return strings.Join(ds, ", ")
}

func dedupe(in []string) []string {
	var out []string
	for _, s := range in {
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}
