package reports

import (
	"cmp"
	"slices"
	"strings"
	"time"
)

// The management page of the report (Brief) and the work plan (Plan). Both are read from the same rows and Home steps as every other
// section, by fixed rules: no text is written by a person or an AI but the note (INV-1, INV-16).

// The levels of a Brief: what its headline says.
const (
	LevelAct     = "act"     // a device runs software attackers are known to exploit
	LevelPlan    = "plan"    // nothing exploited; an update with public attack code, or an alert nobody explained
	LevelClear   = "clear"   // nothing urgent on what Vedette could check
	LevelUnknown = "unknown" // no device could be checked, so nothing can be said
)

// The kinds of a Decision.
const (
	DecideMaintenance = "maintenance" // agree a time to update network devices and servers
	DecideReplace     = "replace"     // replace a device, or isolate it: no update it is known to run fixes it
	DecideRetire      = "retire"      // remove or replace a product at its end of life; the device stays
	DecidePaid        = "paid"        // buy extended support, or move to a supported release
	DecideCoverage    = "coverage"    // let the agent on the devices Vedette can't check
)

const (
	maxDecisionDevices = 5
	maxReplace         = 3 // devices to replace and products to retire a page asks for, each; the rest are counted
	maxUnexplained     = 3
	maxBriefSteps      = 4 // steps after "today": the computers and the three devices that clear the most
	maxPlanSteps       = 60
	maxNextItems       = 40
	// maxSteps is how many of Home's steps a document reads. They come most urgent first, so a longer list only loses updates with no
	// known exploit, and then the count of flaws published in the period is left out rather than wrong.
	maxSteps = 5000
)

// Decision is one thing only management can settle. Hidden: a person left it out of the next report.
type Decision struct {
	Key         string      `json:"key"`
	Kind        string      `json:"kind"`
	Devices     []DeviceRef `json:"devices"`
	Systems     []string    `json:"systems"` // what runs on each of Devices, in the same order; empty for coverage
	DeviceCount int         `json:"device_count"`
	Findings    int         `json:"findings"`   // exploited findings behind it
	Ransomware  int         `json:"ransomware"` // of them, used in ransomware attacks
	Unfixed     int         `json:"unfixed"`    // of them, with no fixed release known
	Product     string      `json:"product,omitempty"`
	From        string      `json:"from,omitempty"`
	To          string      `json:"to,omitempty"`
	EndOfLife   bool        `json:"end_of_life,omitempty"`
	WithAgent   int         `json:"with_agent,omitempty"` // coverage: devices that have the agent
	Hidden      bool        `json:"hidden,omitempty"`
}

// BriefStep is how many exploited findings are left once a part of the plan is done.
type BriefStep struct {
	Kind   string     `json:"kind"` // now, computers, device, others
	Device *DeviceRef `json:"device"`
	System string     `json:"system,omitempty"`
	Left   int        `json:"left"`
}

// Unexplained is one critical event nobody has closed: an alert, or an admin page open to the Internet.
type Unexplained struct {
	Kind   string     `json:"kind"` // a detection kind, or exposed
	Title  string     `json:"title"`
	Device *DeviceRef `json:"device"`
	Hits   int        `json:"hits"`
	At     string     `json:"at"`
	Target string     `json:"target,omitempty"`
}

// BriefUpdate is one update seen in the period.
type BriefUpdate struct {
	Product  string    `json:"product"`
	Device   DeviceRef `json:"device"`
	Findings int       `json:"findings"`
}

// Brief is the management page.
type Brief struct {
	Level       string        `json:"level"`
	Devices     int           `json:"devices"`       // the devices the Devices page counts
	AtRisk      int           `json:"at_risk"`       // of them, those with an exploited finding
	AtRiskOther int           `json:"at_risk_other"` // devices not added and public addresses with one
	Exploited   int           `json:"exploited"`     // open findings under attack or exploited
	Overdue     int           `json:"overdue"`       // of them, past the date CISA asks for the fix
	Checked     int           `json:"checked"`
	Unchecked   int           `json:"unchecked"` // Vedette can't check them yet, a hidden marker included
	Updates     int           `json:"updates"`   // updates seen in the period
	UpdatesTop  *BriefUpdate  `json:"updates_top"`
	PlanSteps   int           `json:"plan_steps"`     // updates that cover the exploited findings
	PlanPCs     int           `json:"plan_computers"` // of them, on computers
	NextSteps   int           `json:"next_steps"`     // updates with public attack code
	Decisions   []Decision    `json:"decisions"`
	MoreAsked   int           `json:"decisions_more"` // decisions of the same kinds the page has no room for
	Mitigated   int           `json:"mitigated"`      // exploited findings a measure blocks: still affected, in no other figure
	Steps       []BriefStep   `json:"steps"`
	Unexplained []Unexplained `json:"unexplained"`
	MoreEvents  int           `json:"unexplained_more"`
	OpenBefore  int           `json:"open_before"`
	OpenNow     int           `json:"open_now"`
	NewOpen     int           `json:"new_open"`            // found in the period and still open
	Published   *int          `json:"published,omitempty"` // of them, published in the period; absent when not counted
	NoExploit   int           `json:"no_exploit"`          // open findings with no known exploit
	KeptSince   *string       `json:"kept_since,omitempty"`
	Note        string        `json:"note"`
}

// PlanStep is one update of one software line of one device.
type PlanStep struct {
	FindingID  string `json:"finding_id"`
	Status     string `json:"status"`
	Product    string `json:"product"`
	Version    string `json:"version"`
	Fix        Fix    `json:"fix"`
	Exploited  int    `json:"exploited"`
	Findings   int    `json:"findings"`
	Due        string `json:"due"`      // the oldest date CISA asks for the fix; "" when none
	Unproven   int    `json:"unproven"` // exploited findings the update is not known to fix
	LineChange bool   `json:"line_change"`
}

// PlanDevice is the updates of one device.
type PlanDevice struct {
	Device DeviceRef  `json:"device"`
	Steps  []PlanStep `json:"steps"`
}

// Plan is the work plan: First covers every exploited finding, Next the updates with public attack code or a critical flaw on an edge
// device.
type Plan struct {
	FirstSteps    int          `json:"first_steps"`
	FirstFindings int          `json:"first_findings"`
	Exploited     int          `json:"exploited"`
	Open          int          `json:"open"`
	First         []PlanDevice `json:"first"`
	FirstMore     int          `json:"first_more"`
	NextSteps     int          `json:"next_steps"`
	NextNoFix     int          `json:"next_no_fix"`
	Next          []PlanDevice `json:"next"`
	NextMore      int          `json:"next_more"`
}

// openStep is one of Home's steps with those of its findings the report lists as open.
type openStep struct {
	st        FirstStep
	device    DeviceRef
	rows      []row
	rest      map[string]*Fix
	exploited int
	unproven  int // exploited, and the update is not known to fix it
	unfixed   int // exploited, and no fixed release is known
	ransom    int
	due       string
	urgency   int
}

func namesRelease(f Fix) bool {
	return f.Version != nil && *f.Version != "" || f.Ref != nil && *f.Ref != ""
}

// openSteps keeps the steps that hold a finding open in the report, in Home's order.
func openSteps(open []row, steps []FirstStep) []openStep {
	byID := make(map[string]row, len(open))
	for _, r := range open {
		byID[r.f.ID] = r
	}
	var out []openStep
	for _, st := range steps {
		o := openStep{st: st, rest: map[string]*Fix{}, urgency: len(openCodes)}
		for _, f := range st.Findings {
			r, ok := byID[f.ID]
			if !ok {
				continue
			}
			o.rows, o.rest[f.ID] = append(o.rows, r), f.Rest
			o.urgency = min(o.urgency, r.f.Urgency)
			if r.f.Urgency > 2 {
				continue
			}
			o.exploited++
			if f.Ransomware {
				o.ransom++
			}
			if f.Due != "" && (o.due == "" || f.Due < o.due) {
				o.due = f.Due
			}
			switch {
			case f.Rest != nil:
				o.unproven++
				if !namesRelease(*f.Rest) {
					o.unfixed++
				}
			case !namesRelease(st.Fix):
				o.unproven++
				o.unfixed++
			}
		}
		if len(o.rows) > 0 {
			o.device = o.rows[0].device()
			out = append(out, o)
		}
	}
	return out
}

// system is the product the step updates, as people name it ("FortiGate", "VMware ESXi").
func (o openStep) system() string { return clip(cmp.Or(o.st.Fix.Product, o.st.Product), 200) }

func (o openStep) step() PlanStep {
	return PlanStep{FindingID: o.rows[0].f.ID, Status: layerCode(o.urgency), Product: clip(cmp.Or(o.st.Product, o.st.Fix.Product, o.rows[0].f.CVE), 200),
		Version: clip(o.st.Version, 100), Fix: o.st.Fix, Exploited: o.exploited, Findings: len(o.rows), Due: o.due, Unproven: o.unproven, LineChange: o.st.LineChange}
}

// planOf is the work plan: the steps by device, devices and steps in Home's order.
func planOf(open []row, steps []openStep) *Plan {
	p := &Plan{Open: len(open), First: []PlanDevice{}, Next: []PlanDevice{}}
	add := func(list *[]PlanDevice, o openStep) {
		i := slices.IndexFunc(*list, func(d PlanDevice) bool { return d.Device.ID == o.device.ID })
		if i < 0 {
			i = len(*list)
			*list = append(*list, PlanDevice{Device: o.device})
		}
		(*list)[i].Steps = append((*list)[i].Steps, o.step())
	}
	for _, o := range steps {
		switch {
		case o.urgency <= 2:
			p.FirstSteps++
			p.FirstFindings += len(o.rows)
			p.Exploited += o.exploited
			if p.FirstSteps <= maxPlanSteps {
				add(&p.First, o)
			}
		case o.urgency <= 4:
			p.NextSteps++
			if o.st.Fix.Kind == "none_yet" {
				p.NextNoFix++
			}
			if p.NextSteps <= maxNextItems {
				add(&p.Next, o)
			}
		}
	}
	p.FirstMore, p.NextMore = max(0, p.FirstSteps-maxPlanSteps), max(0, p.NextSteps-maxNextItems)
	return p
}

// briefOf is the management page.
func briefOf(in docInput, open, fresh, handled, still []row, before int, steps []openStep, from, to time.Time) *Brief {
	b := &Brief{Decisions: []Decision{}, Steps: []BriefStep{}, Unexplained: []Unexplained{}, OpenBefore: before, OpenNow: len(open), Note: in.draft.Note}
	listed := map[string]bool{}
	withAgent := 0
	var unchecked []DeviceRef
	for _, d := range in.devices {
		if d.Brief || !d.Approved {
			continue
		}
		b.Devices++
		listed[d.ID] = true
		if d.Agent {
			withAgent++
		}
		switch {
		case d.CannotCheck || d.CheckMuted:
			b.Unchecked++
			unchecked = append(unchecked, DeviceRef{ID: d.ID, Name: clip(d.Name, 200), Added: true})
		case d.Checked || d.Box: // the box reads its own software
			b.Checked++
		}
	}
	risk := map[string]bool{}
	for _, r := range open {
		switch {
		case r.f.Urgency <= 2:
			b.Exploited++
			risk[r.f.Device.ID] = true
		case r.f.Urgency >= len(openCodes):
			b.NoExploit++
		}
	}
	for id := range risk {
		if listed[id] {
			b.AtRisk++
		} else {
			b.AtRiskOther++
		}
	}
	day := to.In(in.loc).Format(time.DateOnly)
	for _, o := range steps {
		switch {
		case o.urgency <= 2:
			b.PlanSteps++
			if o.st.Computer {
				b.PlanPCs++
			}
		case o.urgency <= 4:
			b.NextSteps++
		}
		for _, f := range o.st.Findings {
			if _, ok := o.rest[f.ID]; ok && f.Due != "" && f.Due < day && o.isExploited(f.ID) {
				b.Overdue++
			}
		}
	}
	b.updatesOf(handled)
	b.growthOf(in, fresh, steps, from, to)
	for _, r := range still {
		if r.f.Urgency <= 2 {
			b.Mitigated++
		}
	}
	b.Decisions, b.MoreAsked = decisionsOf(steps, unchecked, b.Devices, withAgent, in.draft.Hidden)
	b.Steps = briefSteps(b.Exploited, steps)
	b.Unexplained, b.MoreEvents = unexplainedOf(in)
	switch {
	case b.Exploited > 0:
		b.Level = LevelAct
	case b.NextSteps > 0 || len(b.Unexplained) > 0:
		b.Level = LevelPlan
	case b.Checked == 0:
		b.Level = LevelUnknown
	default:
		b.Level = LevelClear
	}
	return b
}

func (o openStep) isExploited(id string) bool {
	return slices.ContainsFunc(o.rows, func(r row) bool { return r.f.ID == id && r.f.Urgency <= 2 })
}

// updatesOf counts the updates seen in the period: one per device, product and release it moved to. Software that went away is not an
// update.
func (b *Brief) updatesOf(handled []row) {
	at := map[string]int{}
	var ups []BriefUpdate
	for _, r := range handled {
		h := r.h.handled
		if h.Resolution != "patched" || h.Via == "software_removed" {
			continue
		}
		to := ""
		if h.ToVersion != nil {
			to = *h.ToVersion
		}
		k := strings.Join([]string{r.f.Device.ID, r.product(), to}, "\x1f")
		i, ok := at[k]
		if !ok {
			i = len(ups)
			at[k] = i
			ups = append(ups, BriefUpdate{Product: r.product(), Device: r.device()})
		}
		ups[i].Findings++
	}
	b.Updates = len(ups)
	if len(ups) > 0 {
		top := slices.MaxFunc(ups, func(x, y BriefUpdate) int { return cmp.Compare(x.Findings, y.Findings) })
		b.UpdatesTop = &top
	}
}

// growthOf says how many of the findings that joined the open ones in the period were published in it: the rest are older flaws found
// by checking deeper, not new danger.
func (b *Brief) growthOf(in docInput, fresh []row, steps []openStep, from, to time.Time) {
	isNew := map[string]bool{}
	for _, r := range fresh {
		if r.h.openAtTo {
			b.NewOpen++
			isNew[r.f.ID] = true
		}
	}
	if in.keptSince.After(from) && !in.keptSince.After(to) {
		k := ts(in.keptSince)
		b.KeptSince = &k
	}
	since, seen, n := from.In(in.loc).Format(time.DateOnly), 0, 0
	for _, o := range steps {
		for _, f := range o.st.Findings {
			if isNew[f.ID] {
				seen++
				if f.Published >= since && f.Published != "" {
					n++
				}
			}
		}
	}
	if seen == b.NewOpen {
		b.Published = &n
	}
}

// decisionsOf are the things only management can settle, by fixed rules over the exploited findings (INV-16).
func decisionsOf(steps []openStep, unchecked []DeviceRef, devices, withAgent int, hidden []string) (list []Decision, more int) {
	out := []Decision{}
	window := Decision{Key: DecideMaintenance, Kind: DecideMaintenance}
	paid := Decision{Key: DecidePaid, Kind: DecidePaid}
	addDevice := func(d *Decision, o openStep) {
		if !slices.ContainsFunc(d.Devices, func(x DeviceRef) bool { return x.ID == o.device.ID }) {
			d.Devices = append(d.Devices, o.device)
			d.Systems = append(d.Systems, o.system())
		}
		d.Findings += o.exploited
		d.Ransomware += o.ransom
		d.Unfixed += o.unfixed
	}
	var replace, retire []Decision
	// one decision per device to replace or product to retire, every step of it counted
	join := func(list *[]Decision, d Decision, o openStep) {
		i := slices.IndexFunc(*list, func(x Decision) bool { return x.Key == d.Key })
		if i < 0 {
			i = len(*list)
			*list = append(*list, d)
		}
		addDevice(&(*list)[i], o)
	}
	for _, o := range steps {
		if o.exploited == 0 {
			continue
		}
		eol := o.st.Fix.Kind == "end_of_life"
		switch {
		case eol && !o.st.Infra: // the product goes, not the device it is on
			join(&retire, Decision{Key: clip(DecideRetire+":"+o.system(), 120), Kind: DecideRetire, Product: o.system(), EndOfLife: true}, o)
		case o.st.Infra && (eol || o.st.LineChange):
			d := Decision{Key: DecideReplace + ":" + o.device.ID, Kind: DecideReplace, Product: o.step().Product, From: clip(o.st.Version, 100), EndOfLife: eol}
			if o.st.Fix.Version != nil {
				d.To = clip(*o.st.Fix.Version, 100)
			}
			join(&replace, d, o)
		case o.st.Fix.Channel == "esu":
			addDevice(&paid, o)
		case o.st.Infra && namesRelease(o.st.Fix):
			addDevice(&window, o)
		}
	}
	if len(window.Devices) > 0 {
		out = append(out, window)
	}
	for _, l := range [][]Decision{replace, retire} { // the ones behind the most findings; one left out makes room for the next
		slices.SortStableFunc(l, func(a, b Decision) int { return cmp.Compare(b.Findings, a.Findings) })
		shown := 0
		for _, d := range l {
			if d.Hidden = slices.Contains(hidden, d.Key); !d.Hidden {
				if shown == maxReplace {
					more++
					continue
				}
				shown++
			}
			out = append(out, d)
		}
	}
	if len(paid.Devices) > 0 {
		out = append(out, paid)
	}
	if n := len(unchecked); n > 0 && n*5 >= devices { // a fifth of the devices or more: the report itself is not complete without them
		out = append(out, Decision{Key: DecideCoverage, Kind: DecideCoverage, Devices: unchecked, WithAgent: withAgent})
	}
	for i := range out {
		out[i].DeviceCount = len(out[i].Devices)
		out[i].Devices = out[i].Devices[:min(len(out[i].Devices), maxDecisionDevices)]
		if out[i].Systems = out[i].Systems[:min(len(out[i].Systems), maxDecisionDevices)]; out[i].Systems == nil {
			out[i].Systems = []string{}
		}
		out[i].Hidden = slices.Contains(hidden, out[i].Key)
	}
	return out, more
}

// briefSteps is what the plan removes: the exploited findings left after the computers are updated, then after each of the devices that
// clear the most. Only a finding an update is known to fix leaves; a release the device may not run removes nothing.
func briefSteps(exploited int, steps []openStep) []BriefStep {
	out := []BriefStep{}
	computers := 0
	type dev struct {
		ref    DeviceRef
		system string
		n      int
	}
	var devs []dev
	for _, o := range steps {
		n := o.exploited - o.unproven
		if n <= 0 || o.st.LineChange {
			continue
		}
		if o.st.Computer {
			computers += n
			continue
		}
		if i := slices.IndexFunc(devs, func(d dev) bool { return d.ref.ID == o.device.ID }); i >= 0 {
			devs[i].n += n
		} else {
			devs = append(devs, dev{o.device, o.system(), n})
		}
	}
	if computers == 0 && len(devs) == 0 {
		return out
	}
	left := exploited
	out = append(out, BriefStep{Kind: "now", Left: left})
	if computers > 0 {
		left -= computers
		out = append(out, BriefStep{Kind: "computers", Left: left})
	}
	slices.SortStableFunc(devs, func(a, b dev) int { return cmp.Compare(b.n, a.n) })
	others := 0
	for i, d := range devs {
		if i >= maxBriefSteps-1 {
			others += d.n
			continue
		}
		left -= d.n
		ref := d.ref
		out = append(out, BriefStep{Kind: "device", Device: &ref, System: d.system, Left: left})
	}
	if others > 0 {
		out = append(out, BriefStep{Kind: "others", Left: left - others})
	}
	return out
}

// unexplainedOf lists the critical alerts nobody closed and the admin pages the Internet reaches.
func unexplainedOf(in docInput) (list []Unexplained, more int) {
	out := []Unexplained{}
	if in.exposure != nil {
		for _, t := range in.exposure.Targets {
			for _, i := range t.TopIssues {
				if !i.AdminPage {
					continue
				}
				u := Unexplained{Kind: "exposed", Title: i.Title, Hits: 1, Target: t.Value}
				if t.LastScanAt != nil {
					u.At = *t.LastScanAt
				}
				out = append(out, u)
			}
		}
	}
	// an admin page the Internet reaches comes before the alerts: it is open now
	if in.detections.on {
		for _, g := range in.detections.groups {
			if g.OpenCritical == 0 || !slices.Contains(detectionKinds, g.Kind) {
				continue
			}
			a := alertGroup(in, g)
			out = append(out, Unexplained{Kind: a.Kind, Title: a.Title, Device: a.Device, Hits: a.Hits, At: a.LastAt})
		}
	}
	n := min(len(out), maxUnexplained)
	return out[:n], len(out) - n
}

// alertGroups are the serious alerts of the period as the document names them: one row per device and kind, however many alerts it raised.
func alertGroups(in docInput) []AlertGroup {
	out := []AlertGroup{}
	for _, open := range []bool{true, false} { // what nobody closed first, so a full list never hides it
		for _, g := range in.detections.groups {
			if (g.Open > 0) == open && slices.Contains(detectionKinds, g.Kind) && len(out) < maxAlertGroups {
				out = append(out, alertGroup(in, g))
			}
		}
	}
	return out
}

func alertGroup(in docInput, g DetectionGroup) AlertGroup {
	a := AlertGroup{Kind: g.Kind, Title: clip(g.Title, 200), Severity: g.Severity, Incidents: g.Incidents, Open: g.Open, Hits: g.Hits, FirstAt: ts(g.FirstAt), LastAt: ts(g.LastAt)}
	if g.DeviceID != "" {
		i := slices.IndexFunc(in.devices, func(d Device) bool { return d.ID == g.DeviceID })
		var dev Device
		if i >= 0 {
			dev = in.devices[i]
		}
		ref := DeviceRef{ID: g.DeviceID, Name: clip(cmp.Or(dev.Name, g.DeviceName, g.DeviceID), 200), Added: i < 0 || dev.Approved}
		if ref.Added || in.def.Options.IncludeNotAdded {
			a.Device = &ref
		}
	}
	return a
}
