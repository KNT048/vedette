package findings

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/knt048/vedette/core/store"
)

// Possible findings. A CVE of software a device runs that Vedette cannot decide is a possible finding: an open question about one CVE
// (fnd_question), never a fnd_finding row, so it is never in the open totals, an alert, a report or Home's trend. It is counted apart,
// shown inside By device and By fix, and says machine-readably why it is undecided (QuestionDetail.Undecided). A finding of the same
// (device, CVE, line) always wins: the question is then not listed. A check of the CVE's advisories may settle it ("not affected" from
// the vendor's advisory: listed as settled, not counted) or propose a verdict (the AI's: a proposal a person confirms or rejects; the
// CVE stays possible meanwhile).

// The states of a possible row (PossibleRowJS.state).
const (
	PossibleOpen     = "possible" // undecided, unchecked or checked without a verdict, or a rejected proposal
	PossibleProposal = "proposal" // an AI proposal waiting for a person
	PossibleSettled  = "settled"  // the box settled it not affected from the vendor's advisory
)

// PossibleItem is one possible CVE of one line of one device.
type PossibleItem struct {
	Question  Question
	CVE       string
	Check     *Check // the check of its evidence; nil when none
	Exploited bool   // the CVE is on an exploited list
	State     string
	// Due says the AI's reading of the line is due (none yet, or an older one to read again): with Check, what Checkable reads.
	Due bool
	// Unread says the last check could read none of the CVE's pages (they failed; the next check tries again).
	Unread bool
	// Held says the automatic reading leaves it until a time, and why (its last AI call was refused or failed); nil when not held.
	Held *Held
	// OlderBuild says it is reported only for an older build (markOlderBuilds): listed and counted apart; nil otherwise.
	OlderBuild *OlderBuild
	// Deferred says an update its line already needs covers it (markDeferred): grouped under that fix, counted apart and left out of
	// the automatic research; nil otherwise.
	Deferred *Deferred
}

// DistroPending says the item waits for the distribution's word on its own package (cause distro_silent): it is listed and counted
// apart from the main possible list, like the older-build group, and the device badge leaves it out. It is never checked (checkable).
func (it PossibleItem) DistroPending() bool {
	return it.State == PossibleOpen && distroPendingQuestion(it.Question)
}

// distroPendingQuestion says an unanswered question waits for the distribution's word on its own package (its undecided reason is a
// distribution's silence, distroSilentReasons): the one definition of the group, which Needs your input leaves out too.
func distroPendingQuestion(q Question) bool {
	u := q.Detail.Undecided
	return q.Answer == "" && u != nil && slices.Contains(distroSilentReasons, u.Reason)
}

// WindowsPatch says the item waits for the update revision of a Windows line read with its build alone (undecided windows_patch_level,
// winBuildOnly): its device's one entry of PossibleCounts.WindowsPatchWaiting stands for it, so it is not listed one by one, not
// counted in Possible or its causes, not asked in Needs your input, never checked (checkable) and never researched.
func (it PossibleItem) WindowsPatch() bool {
	return it.State == PossibleOpen && windowsPatchQuestion(it.Question)
}

// windowsPatchQuestion says an unanswered question waits for a Windows line's update revision: the one definition of the group.
func windowsPatchQuestion(q Question) bool {
	u := q.Detail.Undecided
	return q.Answer == "" && u != nil && u.Reason == UndecidedWindowsPatch
}

// Checkable says the item can be checked now: its evidence has a check identity and no check of that evidence is stored (none, or
// only one made on older evidence of the CVE record, which applies until a new check replaces it, or one that stored only that no page
// could be read, from before the AI read the record when no page reads).
func (it PossibleItem) Checkable() bool {
	if it.Question.CheckKey == "" {
		return false
	}
	if it.Check != nil && it.Check.Reading != nil {
		return it.Due
	}
	return it.Check == nil || it.Check.Stale || it.Check.noPageRead()
}

// noPageRead says the check stored only that no reference page could be read (decided by structure, no_reference_page or fetch_failed).
func (c Check) noPageRead() bool {
	return c.DecidedBy == DecidedStructured && c.Verdict == VerdictUnsure && c.Undecided != nil &&
		(c.Undecided.Reason == UndecidedNoReference || c.Undecided.Reason == UndecidedFetchFailed)
}

// Bulk says a proposal may be confirmed together with others of its class: never an exploited CVE proposed "not affected" (a person
// confirms that one row by row).
func (it PossibleItem) Bulk() bool {
	return it.State == PossibleProposal && (!it.Exploited || it.Check.Verdict != VerdictNotAffected)
}

// possibleItems reads the possible CVEs of devices nobody ignored (of one device when device is set): every unanswered question about a
// CVE (each CVE of a version_needed question of a line), less those a finding of the same (device, CVE, line) has.
func (s *Service) possibleItems(ctx context.Context, device string) ([]PossibleItem, error) {
	return s.possibleItemsOf(ctx, device, false)
}

// possibleItemsOf is possibleItems; review adds the questions that wait beside the open finding of an older AI reading (Detail.Review,
// P-12), which only Review AI answers lists.
func (s *Service) possibleItemsOf(ctx context.Context, device string, review bool) ([]PossibleItem, error) {
	qs, err := s.openQuestions(ctx, device)
	if err != nil {
		return nil, err
	}
	checks, err := checksFor(ctx, s.rd(ctx), qs)
	if err != nil {
		return nil, err
	}
	readings, err := readingsFor(ctx, s.rd(ctx), qs)
	if err != nil {
		return nil, err
	}
	had, err := s.findingKeys(ctx, device)
	if err != nil {
		return nil, err
	}
	exploited, err := s.exploitedOf(ctx, questionCVEs(qs))
	if err != nil {
		return nil, err
	}
	in := causeInputs{checks: checks, readings: readings, exploited: exploited, unread: s.unreadKeys(), held: s.heldKeys(s.now()), now: s.now()}
	var out []PossibleItem
	add := func(q Question, cve string) {
		if cve == "" || had[lineKey(cve, q.SoftwareID)] && (!review || !q.Detail.Review) {
			return
		}
		out = append(out, possibleItemOf(q, cve, in))
	}
	for _, q := range qs {
		switch {
		case q.Kind == QuestionNothingToCheck:
		case q.CVE != "":
			add(q, q.CVE)
		default:
			for _, c := range q.Detail.CVEList {
				add(q, c)
			}
		}
	}
	slices.SortStableFunc(out, func(a, b PossibleItem) int {
		return cmp.Or(cmp.Compare(a.Question.AssetID, b.Question.AssetID), cmp.Compare(a.Question.SoftwareID, b.Question.SoftwareID),
			-cmpBool(a.Exploited, b.Exploited), cmp.Compare(a.CVE, b.CVE))
	})
	if err := s.markDeferred(ctx, device, out); err != nil {
		return nil, err
	}
	return out, nil
}

// causeInputs is what the state and the cause of a possible CVE are read from: the checks and the AI's readings of the questions (by
// check key), the exploited list, the check keys whose pages the last check could not read, the AI's reading as it stands, and now.
// The lists (possibleItems) and the coverage of a match pass (pairStates) read a possible CVE the same way, through possibleItemOf and
// PossibleCause.
type causeInputs struct {
	checks    map[string]Check
	readings  map[string]lineReading
	exploited map[string]bool
	unread    map[string]bool
	held      map[string]Held // the check keys the automatic reading leaves for now (possible.go only; the coverage does not read it)
	rs        ReadState
	now       time.Time
	judge     judgeInputs // the coverage only (coverjudge.go): the pass's set and the AI's answers; the lists do not read it
}

// possibleItemOf is the possible CVE cve of question q as the lists show it: its check (the box's own reading of the vendor's advisory
// first, else the AI's reading of the line), and its state (settled, a proposal for a person, or open).
func possibleItemOf(q Question, cve string, in causeInputs) PossibleItem {
	it := PossibleItem{Question: q, CVE: cve, Exploited: in.exploited[cve], State: PossibleOpen}
	if q.CheckKey == "" || q.CVE != cve {
		return it
	}
	it.Unread = in.unread[q.CheckKey]
	if h, ok := in.held[q.CheckKey]; ok {
		it.Held = &h
	}
	c, ok := in.checks[q.CheckKey]
	r, read := in.readings[q.CheckKey]
	it.Due = q.Detail.Check != nil && (!read || r.due(*q.Detail.Check, in.now))
	switch {
	case ok && !c.Stale && c.Settled(): // the box's own reading of the vendor's advisory comes first
	case read && q.Detail.Check != nil && (r.applied != nil || r.rejected != nil):
		st := r.applied
		if st == nil {
			st = r.rejected
		}
		c, ok = st.asCheck(*q.Detail.Check), true
	}
	if !ok {
		return it
	}
	it.Check = &c
	switch {
	case c.Settled() && c.Verdict == VerdictNotAffected:
		it.State = PossibleSettled
	case c.Proposal():
		it.State = PossibleProposal
	}
	return it
}

func cmpBool(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return 1
	}
	return -1
}

// findingKeys is the (CVE, line) of every finding, in any state, of a device (of every device when device is ""), but a finding the AI's
// reading opened and Vedette closed when the reading went (a person rejected it, or the shared feed withdrew it): its CVE is undecided
// again, so possible, never gone.
func (s *Service) findingKeys(ctx context.Context, device string) (map[string]bool, error) {
	rows, err := s.rd(ctx).QueryContext(ctx, `SELECT cve, ifnull(software_id, '') FROM fnd_finding WHERE `+eqOrAll("asset_id", "?1", device)+`
		AND NOT (range_origin = ?2 AND state = 'handled' AND ifnull(via, '') IN (?3, ?4))`, device, RangeAIRead, string(ViaDataCorrected), string(ViaSharedWithdrawn))
	if err != nil {
		return nil, fmt.Errorf("findings: reading findings: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]bool{}
	for rows.Next() {
		var cve, sw string
		if err := rows.Scan(&cve, &sw); err != nil {
			return nil, fmt.Errorf("findings: reading findings: %w", err)
		}
		out[lineKey(cve, sw)] = true
	}
	return out, rows.Err()
}

// exploitedSet is the CVEs on an exploited list.
func (s *Service) exploitedSet(ctx context.Context) (map[string]bool, error) {
	vs, err := s.cfg.Feeds.Vulns(ctx)
	if err != nil {
		return nil, fmt.Errorf("findings: reading the exploited list: %w", err)
	}
	out := make(map[string]bool, len(vs))
	for _, v := range vs {
		out[v.CVE] = true
	}
	return out, nil
}

// exploitedOf is which of these CVEs are on the exploited lists (Feeds.Listed: those alone), not the whole list with its ranges
// (Feeds.Vulns), which a read of the possible CVEs does not need.
func (s *Service) exploitedOf(ctx context.Context, cves []string) (map[string]bool, error) {
	if len(cves) == 0 {
		return map[string]bool{}, nil
	}
	out, err := s.cfg.Feeds.Listed(ctx, cves)
	if err != nil {
		return nil, fmt.Errorf("findings: reading the exploited list: %w", err)
	}
	if out == nil {
		out = map[string]bool{}
	}
	return out, nil
}

// questionCVEs is every CVE these questions ask about (a question's own, or each of a group's), once.
func questionCVEs(qs []Question) []string {
	seen := map[string]bool{}
	var out []string
	add := func(c string) {
		if c != "" && !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	for _, q := range qs {
		add(q.CVE)
		for _, c := range q.Detail.CVEList {
			add(c)
		}
	}
	return out
}

// PossibleCounts is contract.ts PossibleCounts: the possible CVEs (open and proposals) but those reported only for an older build,
// those waiting for the distribution and those an update their line needs covers, each group apart, the AI proposals waiting, the ones a check can still look at, and the ones the
// box settled from an advisory.
type PossibleCounts struct {
	Possible   int `json:"possible"`
	OlderBuild int `json:"older_build"` // reported only for an older build (OlderBuild), not in Possible
	// DistroPending: waiting for the distribution's word on its own package (DistroPending), not in Possible or its causes;
	// DistroPendingExploited how many of them are on an exploited list
	DistroPending          int `json:"distro_pending"`
	DistroPendingExploited int `json:"distro_pending_exploited"`
	// Deferred: covered by an update their line already needs (PossibleItem.Deferred), not in Possible or its causes; never exploited
	Deferred  int `json:"deferred"`
	Proposals int `json:"proposals"`
	// Researched: undecided pairs (any group, settled ones not) the customer's AI researched, whatever the verdict (a proposal, unsure,
	// a reading that keeps the CVE possible); derived from the readings' research, nothing stored
	Researched int            `json:"researched"`
	Unchecked  int            `json:"unchecked"`
	Settled    int            `json:"settled"`
	Causes     map[string]int `json:"causes"` // the possible CVEs of Possible by cause (PossibleCause), every cause of the list present
	// DistroWaiting is what the distributions have not assessed yet: of DistroPending, the questions whose distribution states that it is
	// still triaging the CVE for the package (distro_triage), one entry per (distribution, release), the most CVEs first (P-11)
	DistroWaiting []DistroWaiting `json:"distro_waiting"`
	// WindowsPatch: the items waiting for a Windows line's update revision (PossibleItem.WindowsPatch), not in Possible or its causes;
	// WindowsPatchWaiting stands for them, one entry per device, the devices with the most exploited CVEs first. Home and the device
	// badge count each entry as one item that needs review.
	WindowsPatch        int                   `json:"windows_patch"`
	WindowsPatchWaiting []WindowsPatchWaiting `json:"windows_patch_waiting"`
}

// WindowsPatchWaiting is contract.ts WindowsPatchWaiting: the CVEs of one device that wait for its Windows line's update revision,
// which the network read gave without (winBuildOnly).
type WindowsPatchWaiting struct {
	Device   DistroWaitingDevice `json:"device"`
	deviceID string
	Build    string   `json:"build"`    // the version the line states, "10.0.26100"
	Releases []string `json:"releases"` // the release it is, or the client and the server release of the build; empty when not known
	Count    int      `json:"count"`    // the CVEs, each once
	// ExploitedCVEs are the CVEs of Count on an exploited list, by name: CISA's first, then VulnCheck's, the newest first in each.
	ExploitedCVEs []WindowsPatchCVE `json:"exploited_cves"`
}

// WindowsPatchCVE is one exploited CVE of a WindowsPatchWaiting and the list that names it (nil when the question did not record it).
type WindowsPatchCVE struct {
	CVE  string  `json:"cve"`
	List *string `json:"list"`
}

// windowsPatchWaiting groups the items waiting for a Windows line's update revision (WindowsPatch) by device: one entry each, with the
// build and releases of the device's line with the most of them.
func windowsPatchWaiting(items []PossibleItem) []WindowsPatchWaiting {
	type group struct {
		cves      map[string]bool
		exploited map[string]string // CVE -> its list
		lines     map[string]int    // software id -> its CVEs
		wait      map[string]*WindowsPatchWait
	}
	groups := map[string]*group{}
	for _, it := range items {
		if !it.WindowsPatch() {
			continue
		}
		q := it.Question
		g := groups[q.AssetID]
		if g == nil {
			g = &group{cves: map[string]bool{}, exploited: map[string]string{}, lines: map[string]int{}, wait: map[string]*WindowsPatchWait{}}
			groups[q.AssetID] = g
		}
		g.cves[it.CVE] = true
		g.lines[q.SoftwareID]++
		w := q.Detail.Windows
		if w != nil && g.wait[q.SoftwareID] == nil {
			g.wait[q.SoftwareID] = w
		}
		if it.Exploited {
			list := ""
			if w != nil {
				list = w.List
			}
			if prev, ok := g.exploited[it.CVE]; !ok || listRank(list) < listRank(prev) {
				g.exploited[it.CVE] = list
			}
		}
	}
	out := []WindowsPatchWaiting{}
	for id, g := range groups {
		e := WindowsPatchWaiting{deviceID: id, Device: DistroWaitingDevice{ID: id}, Count: len(g.cves), Releases: []string{}, ExploitedCVEs: []WindowsPatchCVE{}}
		line := ""
		for sw, n := range g.lines {
			if line == "" || n > g.lines[line] || n == g.lines[line] && sw < line {
				line = sw
			}
		}
		if w := g.wait[line]; w != nil {
			e.Build, e.Releases = w.Build, append(e.Releases, w.Releases...)
		}
		for c, list := range g.exploited {
			x := WindowsPatchCVE{CVE: c}
			if list != "" {
				x.List = &list
			}
			e.ExploitedCVEs = append(e.ExploitedCVEs, x)
		}
		slices.SortFunc(e.ExploitedCVEs, func(a, b WindowsPatchCVE) int {
			return cmp.Or(cmp.Compare(listRank(deref(a.List)), listRank(deref(b.List))), cveNewerFirst(a.CVE, b.CVE))
		})
		out = append(out, e)
	}
	slices.SortFunc(out, func(a, b WindowsPatchWaiting) int {
		return cmp.Or(cmp.Compare(len(b.ExploitedCVEs), len(a.ExploitedCVEs)), cmp.Compare(b.Count, a.Count), strings.Compare(a.deviceID, b.deviceID))
	})
	return out
}

// listRank orders the exploited lists a WindowsPatchWaiting names: CISA's, VulnCheck's, then one not recorded.
func listRank(list string) int {
	switch list {
	case WindowsListCISA:
		return 0
	case WindowsListVulnCheck:
		return 1
	}
	return 2
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// cveNewerFirst orders CVE ids by year, then number, the newest first; an id that does not read comes last, by text.
func cveNewerFirst(a, b string) int {
	ya, na, oka := cveNumbers(a)
	yb, nb, okb := cveNumbers(b)
	switch {
	case oka && okb:
		return cmp.Or(cmp.Compare(yb, ya), cmp.Compare(nb, na))
	case oka != okb:
		return -cmpBool(oka, okb)
	}
	return strings.Compare(a, b)
}

// cveNumbers is the year and the number of a CVE id ("CVE-2025-62215": 2025, 62215).
func cveNumbers(id string) (year, n int, ok bool) {
	rest, found := strings.CutPrefix(id, "CVE-")
	y, num, found2 := strings.Cut(rest, "-")
	if !found || !found2 {
		return 0, 0, false
	}
	var err1, err2 error
	year, err1 = strconv.Atoi(y)
	n, err2 = strconv.Atoi(num)
	return year, n, err1 == nil && err2 == nil
}

// DistroWaiting is contract.ts DistroWaiting: the CVEs one distribution has not assessed yet for its packages of one release, as the
// questions waiting for it state (QuestionDetail.Distro, reason distro_triage).
type DistroWaiting struct {
	Distribution string `json:"distribution"`
	Release      string `json:"release"`
	Count        int    `json:"count"`        // the CVEs (each once, whatever the devices and packages)
	Exploited    int    `json:"exploited"`    // of them, on an exploited list
	DeviceCount  int    `json:"device_count"` // the devices with one of them
	// Rows are the items (device, software, CVE: what DistroPending counts) the count line stands for: those of CVEs not on an exploited
	// list. ExploitedRows are the items of the exploited CVEs, which are listed one by one instead.
	Rows          int `json:"rows"`
	ExploitedRows int `json:"exploited_rows"`
	// Devices are the devices with one of them by name, at most distroWaitingDevices (nameDistroDevices names them); DevicesMore how many
	// more there are, so a person can find the rows the device lists leave out
	Devices     []DistroWaitingDevice `json:"devices"`
	DevicesMore int                   `json:"devices_more"`
	deviceIDs   []string
	// Packages are the software with the most of them (at most distroWaitingPackages), the most first; PackagesTotal how many there are
	Packages      []DistroWaitingPackage `json:"packages"`
	PackagesTotal int                    `json:"packages_total"`
}

// DistroWaitingDevice is one device of a DistroWaiting.
type DistroWaitingDevice struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// distroWaitingDevices is how many devices a DistroWaiting names.
const distroWaitingDevices = 10

// nameDistroDevices names the devices of every waiting group of c as the lists name them: by name, at most distroWaitingDevices of a
// distribution's group, the rest counted; the device of each Windows entry.
func (s *Service) nameDistroDevices(ctx context.Context, c *PossibleCounts) error {
	var ids []string
	for _, g := range c.DistroWaiting {
		ids = append(ids, g.deviceIDs...)
	}
	for _, w := range c.WindowsPatchWaiting {
		ids = append(ids, w.deviceID)
	}
	if len(ids) == 0 {
		return nil
	}
	ref, err := s.refs(ctx, uniqueIDs(ids), nil, nil)
	if err != nil {
		return err
	}
	for i := range c.WindowsPatchWaiting {
		w := &c.WindowsPatchWaiting[i]
		w.Device.Name = ref.device(w.deviceID).Name
	}
	for i := range c.DistroWaiting {
		g := &c.DistroWaiting[i]
		for _, id := range g.deviceIDs {
			g.Devices = append(g.Devices, DistroWaitingDevice{ID: id, Name: ref.device(id).Name})
		}
		slices.SortFunc(g.Devices, func(a, b DistroWaitingDevice) int {
			return cmp.Or(strings.Compare(a.Name, b.Name), strings.Compare(a.ID, b.ID))
		})
		if len(g.Devices) > distroWaitingDevices {
			g.DevicesMore, g.Devices = len(g.Devices)-distroWaitingDevices, g.Devices[:distroWaitingDevices]
		}
	}
	return nil
}

// DistroWaitingPackage is one software of a DistroWaiting, named as the device pages name its lines (the name most of the questions of
// its source package give, QuestionDetail.Software: "Linux kernel", not the source package "linux"), how many of its CVEs it is waiting
// on, and how many of those are exploited (each CVE once, a subset of Count). Source packages whose lines go by one name are one software.
type DistroWaitingPackage struct {
	Name      string `json:"name"`
	Count     int    `json:"count"`
	Exploited int    `json:"exploited"`
}

// mostNamed is the name the most questions give, the first in name order of those that tie.
func mostNamed(names map[string]int) string {
	best := ""
	for n, c := range names {
		if c > names[best] || c == names[best] && n < best {
			best = n
		}
	}
	return best
}

// distroWaitingPackages is how many packages a DistroWaiting names.
const distroWaitingPackages = 10

// distroWaiting groups the items waiting for their distribution's triage (DistroPending, reason distro_triage) by distribution and
// release; a question stored before its distribution was kept (QuestionDetail.Distro nil) is left out until the next match writes it.
func distroWaiting(items []PossibleItem) []DistroWaiting {
	type group struct {
		cves, exploited, devices map[string]bool
		rows, exploitedRows      int
		pkgs                     map[string]map[string]bool // source package: its CVEs
		names                    map[string]map[string]int  // source package: the names of its lines, by question
	}
	groups := map[[2]string]*group{}
	for _, it := range items {
		q := it.Question
		u, d := q.Detail.Undecided, q.Detail.Distro
		if !it.DistroPending() || u == nil || u.Reason != DistroTriaging || d == nil {
			continue
		}
		k := [2]string{d.Distribution, d.Release}
		g := groups[k]
		if g == nil {
			g = &group{cves: map[string]bool{}, exploited: map[string]bool{}, devices: map[string]bool{}, pkgs: map[string]map[string]bool{},
				names: map[string]map[string]int{}}
			groups[k] = g
		}
		g.cves[it.CVE], g.devices[q.AssetID] = true, true
		if it.Exploited {
			g.exploited[it.CVE] = true
			g.exploitedRows++
		} else {
			g.rows++
		}
		if g.pkgs[d.Package] == nil {
			g.pkgs[d.Package], g.names[d.Package] = map[string]bool{}, map[string]int{}
		}
		g.pkgs[d.Package][it.CVE] = true
		g.names[d.Package][cmpNonEmpty(strings.TrimSpace(q.Detail.Software), d.Package)]++
	}
	out := []DistroWaiting{}
	for k, g := range groups {
		named := map[string]map[string]bool{} // the software's name: its CVEs, every source package of that name's
		for pkg, cves := range g.pkgs {
			name := mostNamed(g.names[pkg])
			if named[name] == nil {
				named[name] = map[string]bool{}
			}
			maps.Copy(named[name], cves)
		}
		w := DistroWaiting{Distribution: k[0], Release: k[1], Count: len(g.cves), Exploited: len(g.exploited), DeviceCount: len(g.devices), Rows: g.rows, ExploitedRows: g.exploitedRows, Devices: []DistroWaitingDevice{}, deviceIDs: slices.Sorted(maps.Keys(g.devices)),
			PackagesTotal: len(named), Packages: []DistroWaitingPackage{}}
		for name, cves := range named {
			p := DistroWaitingPackage{Name: name, Count: len(cves)}
			for c := range cves {
				if g.exploited[c] {
					p.Exploited++
				}
			}
			w.Packages = append(w.Packages, p)
		}
		slices.SortFunc(w.Packages, func(a, b DistroWaitingPackage) int {
			return cmp.Or(cmp.Compare(b.Count, a.Count), strings.Compare(a.Name, b.Name))
		})
		w.Packages = w.Packages[:min(len(w.Packages), distroWaitingPackages)]
		out = append(out, w)
	}
	slices.SortFunc(out, func(a, b DistroWaiting) int {
		return cmp.Or(cmp.Compare(b.Count, a.Count), strings.Compare(a.Distribution, b.Distribution), strings.Compare(a.Release, b.Release))
	})
	return out
}

func countPossible(items []PossibleItem, rs ReadState) PossibleCounts {
	c := PossibleCounts{Causes: make(map[string]int, len(PossibleCauses)), DistroWaiting: distroWaiting(items), WindowsPatchWaiting: windowsPatchWaiting(items)}
	for _, k := range PossibleCauses {
		c.Causes[k] = 0
	}
	for _, it := range items {
		switch it.State {
		case PossibleSettled:
			c.Settled++
			continue
		case PossibleProposal:
			c.Proposals++
		}
		if it.Check != nil && it.Check.Reading != nil && it.Check.Reading.Research != nil {
			c.Researched++
		}
		if it.Checkable() && it.Deferred == nil { // a check leaves a deferred CVE (checkUnits)
			c.Unchecked++
		}
		if it.WindowsPatch() { // its device's entry stands for it
			c.WindowsPatch++
			continue
		}
		if it.DistroPending() {
			c.DistroPending++
			if it.Exploited {
				c.DistroPendingExploited++
			}
			continue
		}
		if it.Deferred != nil {
			c.Deferred++
			continue
		}
		if it.OlderBuild != nil {
			c.OlderBuild++
			continue
		}
		c.Possible++
		c.Causes[PossibleCause(it, rs)]++
	}
	return c
}

// possibleByDevice is how many possible CVEs (not settled) each device has, those reported only for an older build apart: the device
// badge's counts when nothing open is more urgent. Those waiting for the distribution are not counted (the badge leaves them out), nor
// those an update their line needs covers (the device has that open finding, which the badge shows). Those waiting for a Windows
// line's update revision count as one, their device's entry (WindowsPatchWaiting): never a clean badge while it waits.
func possibleByDevice(items []PossibleItem) (main, older map[string]int) {
	main, older = map[string]int{}, map[string]int{}
	windows := map[string]bool{}
	defer func() {
		for id := range windows {
			main[id]++
		}
	}()
	for _, it := range items {
		switch {
		case it.WindowsPatch():
			windows[it.Question.AssetID] = true
		case it.State == PossibleSettled, it.DistroPending(), it.Deferred != nil:
		case it.OlderBuild != nil:
			older[it.Question.AssetID]++
		default:
			main[it.Question.AssetID]++
		}
	}
	return main, older
}

// PossibleFilter selects the rows of GET /findings/possible.
type PossibleFilter struct {
	Device string
	Q      string
	State  string // "" every row but the settled ones; possible, proposal or settled
}

// PossibleRowJS is contract.ts PossibleRow.
type PossibleRowJS struct {
	ID        string         `json:"id"` // the question
	CVE       string         `json:"cve"`
	Kind      string         `json:"kind"`
	Device    deviceRefJS    `json:"device"`
	Software  *softwareRefJS `json:"software"`
	Severity  *cveSeverityJS `json:"severity"`
	Exploited bool           `json:"exploited"`
	State     string         `json:"state"`
	Undecided *Undecided     `json:"undecided"`
	Line      *string        `json:"line"`
	Fixes     []string       `json:"fixes"`
	Check     *CheckJS       `json:"check"`
	Checkable bool           `json:"checkable"`
	Bulk      bool           `json:"bulk"`
	Cause     *string        `json:"cause"` // PossibleCause; null for a settled row
	Held      *HeldJS        `json:"held"`  // the automatic reading leaves it until a time; null when not held, settled, or that reading cannot run now
	// OlderBuild: reported only for an older build, listed apart (markOlderBuilds); null otherwise
	OlderBuild *OlderBuild `json:"older_build"`
	// Finding is the open finding an older AI reading of the line opened, which this newer "not affected" answer would close once a
	// person confirms it (Review AI answers only); absent otherwise.
	Finding *string `json:"finding,omitempty"`
	// DistroPending: waiting for the distribution, listed apart in its own group (PossibleItem.DistroPending: the one definition)
	DistroPending bool `json:"distro_pending"`
	// Deferred: covered by an update its line already needs, grouped under that fix (PossibleItem.Deferred); null otherwise
	Deferred *DeferredJS `json:"deferred"`
	// Choices are the answers of a platform question (kind platform, or not_comparable of attribute platform), each with what it decides,
	// as the match that asked computed them (platformAnswersFor); absent for every other question and for one stored before they were.
	Choices []UncheckedAnswer `json:"choices,omitempty"`
	// Distro: a question that waits for the distribution's word on its own package, the distribution and the device's release
	// (QuestionDetail.Distro); null otherwise, and on a question stored before it was kept.
	Distro *PossibleDistroJS `json:"distro"`
}

// PossibleDistroJS is contract.ts PossibleDistro.
type PossibleDistroJS struct {
	Distribution string `json:"distribution"`
	Release      string `json:"release"`
}

// DeferredJS is contract.ts PossibleDeferred.
type DeferredJS struct {
	Anchor     string  `json:"anchor"`
	AnchorKind string  `json:"anchor_kind"`
	AnchorCVE  string  `json:"anchor_cve"`
	FixKey     *string `json:"fix_key"`
	Kind       FixKind `json:"kind"`
	Version    *string `json:"version"`
	Raised     bool    `json:"raised"`
}

func deferredJS(d *Deferred) *DeferredJS {
	if d == nil {
		return nil
	}
	out := &DeferredJS{Anchor: d.Anchor, AnchorKind: d.AnchorKind, AnchorCVE: d.AnchorCVE, Kind: d.Fix.Kind, Raised: d.Raised}
	if d.FixKey != "" {
		k := d.FixKey
		out.FixKey = &k
	}
	if d.Fix.Version != "" {
		v := d.Fix.Version
		out.Version = &v
	}
	return out
}

// HeldJS is contract.ts PossibleHeld.
type HeldJS struct {
	Until  string `json:"until"`
	Reason string `json:"reason"` // one of HeldReasons
}

// CheckJS is contract.ts PossibleCheck: a check's verdict as the lists show it, with the pages it read.
type CheckJS struct {
	Key        string        `json:"key"`
	DecidedBy  string        `json:"decided_by"`
	Verdict    string        `json:"verdict"`
	Confidence *string       `json:"confidence"`
	Reason     string        `json:"reason"`
	Quote      string        `json:"quote"`
	Sources    []CheckSource `json:"sources"`
	Model      *string       `json:"model"`
	CheckedBy  string        `json:"checked_by"`
	CheckedAt  string        `json:"checked_at"`
	Rejected   bool          `json:"rejected"`
	Reading    *ReadingJS    `json:"reading"`
}

// ReadingJS is contract.ts AiReading: the AI's reading of the vendor's statement for a release line, as the box checked it.
type ReadingJS struct {
	Status       string  `json:"status"`
	Line         string  `json:"line"`
	StatedLine   *string `json:"stated_line"`
	Introduced   *string `json:"introduced"`
	FixedIn      *string `json:"fixed_in"`
	LastAffected *string `json:"last_affected"`
	Host         *string `json:"host"`
	VendorPage   bool    `json:"vendor_page"`
	QuoteFound   bool    `json:"quote_found"`
	// Research is how the customer's AI researched the line (P-12); null for a reading of the pages the box fetched.
	Research *LineResearch `json:"research"`
}

func readingJS(st *LineStatement) *ReadingJS {
	if st == nil {
		return nil
	}
	opt := func(s string) *string {
		if s == "" {
			return nil
		}
		return &s
	}
	return &ReadingJS{Status: st.Status, Line: st.Line, StatedLine: opt(st.StatedLine), Introduced: opt(st.Introduced), FixedIn: opt(st.FixedIn),
		LastAffected: opt(st.Last), Host: opt(st.Host), VendorPage: st.VendorPage, QuoteFound: st.QuoteFound, Research: st.Research}
}

func checkJS(c *Check) *CheckJS {
	if c == nil {
		return nil
	}
	out := &CheckJS{Key: c.Key, DecidedBy: c.DecidedBy, Verdict: c.Verdict, Reason: c.Reason, Quote: c.Quote, Sources: c.Sources, CheckedBy: c.CheckedBy,
		CheckedAt: store.FormatTS(c.CheckedAt), Rejected: c.RejectedBy != "", Reading: readingJS(c.Reading)}
	if out.Sources == nil {
		out.Sources = []CheckSource{}
	}
	if c.Confidence != "" {
		v := c.Confidence
		out.Confidence = &v
	}
	if c.Model != "" {
		v := c.Model
		out.Model = &v
	}
	return out
}

// PossibleList is contract.ts PossibleList.
type PossibleList struct {
	Items  []PossibleRowJS `json:"items"`
	Total  int             `json:"total"`
	Counts PossibleCounts  `json:"counts"`
}

// Possible reads one page of the possible CVEs (of one device, of a search, of one state), with the counts of the whole set of the
// device or of every device.
func (s *Service) Possible(ctx context.Context, f PossibleFilter, p Page) (PossibleList, error) {
	out := PossibleList{Items: []PossibleRowJS{}}
	err := s.readTx(ctx, func(ctx context.Context) error {
		items, err := s.possibleItems(ctx, f.Device)
		if err != nil {
			return err
		}
		rs := s.ReadState(ctx)
		s.markOlderBuilds(ctx, items, rs)
		out.Counts = countPossible(items, rs)
		if err := s.nameDistroDevices(ctx, &out.Counts); err != nil {
			return err
		}
		var assets, lines, cves []string
		for _, it := range items {
			assets, lines, cves = append(assets, it.Question.AssetID), append(lines, it.Question.SoftwareID), append(cves, it.CVE)
		}
		ref, err := s.refs(ctx, uniqueIDs(assets), uniqueIDs(nonEmpty(lines)), uniqueIDs(cves))
		if err != nil {
			return err
		}
		q := strings.ToLower(strings.TrimSpace(f.Q))
		var rows []PossibleRowJS
		for _, it := range items {
			if f.State == "" && it.State == PossibleSettled || f.State != "" && it.State != f.State || it.WindowsPatch() {
				continue // its device's entry of the counts stands for a Windows line's question (WindowsPatchWaiting)
			}
			r := possibleRow(it, ref, rs)
			if q != "" && !possibleMatches(r, q) {
				continue
			}
			rows = append(rows, r)
		}
		out.Total = len(rows)
		lo, hi := p.cut(len(rows))
		out.Items = append(out.Items, rows[lo:hi]...)
		return nil
	})
	return out, err
}

func nonEmpty(xs []string) []string {
	return slices.DeleteFunc(slices.Clone(xs), func(x string) bool { return x == "" })
}

func possibleRow(it PossibleItem, ref refs, rs ReadState) PossibleRowJS {
	q := it.Question
	r := PossibleRowJS{ID: q.ID, CVE: it.CVE, Kind: string(q.Kind), Device: deviceRef(ref.device(q.AssetID)), Exploited: it.Exploited, State: it.State,
		Undecided: q.Detail.Undecided, Fixes: q.Detail.Fixes, Check: checkJS(it.Check), Checkable: it.Checkable(), Bulk: it.Bulk(), OlderBuild: it.OlderBuild,
		DistroPending: it.DistroPending(), Deferred: deferredJS(it.Deferred)}
	if r.Fixes == nil {
		r.Fixes = []string{}
	}
	if d := q.Detail.Distro; d != nil {
		r.Distro = &PossibleDistroJS{Distribution: d.Distribution, Release: d.Release}
	}
	if c := PossibleCause(it, rs); c != "" {
		r.Cause = &c
		// it says when the automatic reading reads it again: only while that reading can run (otherwise the cause says what waits)
		if it.Held != nil && rs.Ready && rs.Auto && !rs.BudgetReached {
			r.Held = &HeldJS{Until: store.FormatTS(it.Held.Until), Reason: it.Held.Reason}
		}
	}
	if r.Undecided == nil {
		r.Undecided = &Undecided{Reason: UndecidedRangesDoNotCover}
	}
	if q.Detail.Line != "" {
		line := q.Detail.Line
		r.Line = &line
	}
	if l, ok := ref.lines[q.SoftwareID]; ok && q.SoftwareID != "" {
		sw := &softwareRefJS{ID: l.ID, Name: cmp.Or(q.Detail.Software, l.Display)}
		if v := cmp.Or(q.Detail.Version, l.Version); v != "" {
			sw.Version = &v
		}
		r.Software = sw
	}
	if c, ok := ref.scores[it.CVE]; ok {
		r.Severity = severityJS(&c)
	}
	if len(q.Detail.Answers) > 0 && (q.Kind == QuestionPlatform || q.Kind == QuestionNotComparable && q.Detail.Attribute == AttrPlatform) {
		r.Choices = q.Detail.Answers
	}
	return r
}

func possibleMatches(r PossibleRowJS, q string) bool {
	has := func(v string) bool { return v != "" && strings.Contains(strings.ToLower(v), q) }
	return has(r.CVE) || has(r.Device.Name) || r.Device.IP != nil && has(*r.Device.IP) || r.Software != nil && has(r.Software.Name)
}

// UndecidedAudit is one group of the undecided audit (GET /findings/possible/audit): a reason, how many possible CVEs carry it, and the
// distinct rows or advisory texts that blocked them, so the cases the box cannot decide can be grouped by phrasing.
type UndecidedAudit struct {
	Reason   string   `json:"reason"`
	Count    int      `json:"count"`
	Examples []string `json:"examples"` // distinct blocking rows or advisory snippets (with their address), at most 20
}

// PossibleAudit groups every possible CVE and every check that left one undecided by its undecided reason.
func (s *Service) PossibleAudit(ctx context.Context) ([]UndecidedAudit, error) {
	var out []UndecidedAudit
	err := s.readTx(ctx, func(ctx context.Context) error {
		items, err := s.possibleItems(ctx, "")
		if err != nil {
			return err
		}
		by := map[string]*UndecidedAudit{}
		for _, it := range items {
			if it.State == PossibleSettled {
				continue
			}
			u := it.Question.Detail.Undecided
			if it.Check != nil && it.Check.Undecided != nil {
				u = it.Check.Undecided // the check read further than the match did
			}
			if u == nil {
				continue
			}
			g := by[u.Reason]
			if g == nil {
				g = &UndecidedAudit{Reason: u.Reason, Examples: []string{}}
				by[u.Reason] = g
			}
			g.Count++
			ex := strings.Join(u.Ranges, "; ")
			if u.Text != "" {
				ex = u.URL + ": " + u.Text
			}
			if ex != "" && len(g.Examples) < 20 && !slices.Contains(g.Examples, ex) {
				g.Examples = append(g.Examples, ex)
			}
		}
		for _, g := range by {
			out = append(out, *g)
		}
		slices.SortFunc(out, func(a, b UndecidedAudit) int { return cmp.Or(b.Count-a.Count, cmp.Compare(a.Reason, b.Reason)) })
		return nil
	})
	if out == nil {
		out = []UndecidedAudit{}
	}
	return out, err
}
