package findings

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/knt048/vedette/core/store"
)

// Decision coverage (M-14). Each match pass counts, for every (software line, CVE) the catalogue relates on the devices it matched,
// what decided it and, for what stays undecided, why: decided by the source whose data decided (the range-origin vocabulary of
// fnd_finding.range_origin, plus the platform list) as affected or not affected, or possible by its cause (PossibleCause, the one
// function the lists call too: a question's CVE is counted as the lists show it). A pair the matcher reached that ended as neither a finding, a question nor a
// proof is counted under a CoverageOther class: it is undecided and no one is told why, so its target is zero. A pair counts decided
// "not affected" only when the closing gate proves it (or a person answered): one the matcher ruled out or decided not affected that the
// gate does not prove is undecided under CoverageUnproved, with the gate's cause. Beside it, the identity coverage
// counts the software lines by how the box knows what product they are (CoverageIdentity*), and coverjudge.go what the pass cannot
// reach: the installations nothing can judge and the distribution's pairs it missed. The counts are of the readings the pass
// made: a device the pass found unchanged keeps the counts of its last full match. Each pass's sum is one row of fnd_coverage_run, only
// when it is of every device of the inventory (covers.pass); the counting changes no finding or question.

// The identity methods of a software line.
const (
	IdentityStated    = "stated"    // its source states the product: a CPE (nmap, SNMP, the agent's OS) or the distribution's package
	IdentityCatalogue = "catalogue" // the product catalogue gives it CPE names (content/catalog/products)
	IdentityRecord    = "record"    // its own vendor and product name the product of a CVE record or NVD row it is matched to
	IdentityNone      = "none"      // nothing in the catalogue is matched to it
	// IdentityMetadata (metaidentity.go): its package metadata points at one vendor whose own product its package name spells.
	// IdentityConfirmed (confirmidentity.go): a person confirmed that product for the line, and its package reads as it did then.
	// IdentityAI (aiidentity.go): the customer's AI chose its product among the catalogue's.
)

// IdentityMethods lists the identity methods, in the order the coverage shows them.
var IdentityMethods = []string{IdentityStated, IdentityCatalogue, IdentityRecord, IdentityConfirmed, IdentityMetadata, IdentityAI, IdentityAIFamily, IdentityNone}

// CoveragePlatformList was the source of a "not affected" the platform list decided (content/catalog/platform-limits.json, hand data).
// The list no longer decides any pair (it asks); the name stays only for coverage rows stored before.
const CoveragePlatformList = "platform_list"

// CoverageDistroNoFix is the source of a pair the distribution's data decides "affected, no fix yet" for a CVE on no exploited list:
// decided affected, with no finding until the fix or an exploited list comes (distroVerdict), so counted apart from RangeDistro.
const CoverageDistroNoFix = "distro_no_fix"

// CoverageOther is the cause of a pair the matcher reached that is neither decided nor a possible finding with a reason the box gives.
// The coverage tells three such classes apart (CoverageOther* below, each starting with CoverageOther), so the unnamed share says where
// it comes from. A question always has a named cause (PossibleCause).
const CoverageOther = "other"

// The unnamed classes: nobody is told why these pairs are undecided.
const (
	// CoverageOtherDistroSilent: a distribution's package whose distribution's data has no word on the CVE (only it may decide the
	// package: NVD's upstream ranges do not see its backported fixes), for no cause of DistroSilences (a release a person gave). Such a
	// pair with a cause is counted under it (distroSilence).
	CoverageOtherDistroSilent = "other_distro_silent"
	// CoverageOtherRecordUnread: the record or NVD's rows name the product, and the matcher read nothing it could compare (no bounded
	// range, a row shape it does not read).
	CoverageOtherRecordUnread = "other_record_unread"
	// CoverageOtherDropped: the matcher matched the product or needed a version, and neither a finding nor a question came of it (a
	// match on the name alone, an old entry, that is not on the could-not-check list).
	CoverageOtherDropped = "other_dropped"
)

// CoverageDistroLoading is the cause of a pair that waits for the distribution's security data (distroWaits): undecided, never
// decided. Its detail names the feeds waited for, comma separated (DeviceCheck.MissingData).
const CoverageDistroLoading = "distro_loading"

// CoverageOutsideWindow is the cause of a related pair whose CVE is outside the reporting window on a line that holds no finding of it
// (M-15): read for a sure finding only, so it raises no question and no finding, and its pair is stored with this cause and counted
// apart (deviceCover.outside), neither decided nor undecided.
const CoverageOutsideWindow = "outside_window"

// Coverage is the decision coverage of the last match pass.
type Coverage struct {
	At      time.Time `json:"at"`
	Devices int       `json:"devices"` // devices the pass matched
	Lines   int       `json:"lines"`   // their software lines (and the network OS a device states without one)
	Pairs   int       `json:"pairs"`   // (line, CVE) the catalogue relates on them
	// OutsideWindow is how many CVEs of the pass's match set (CVEs naming a product the devices run) are outside the reporting window
	// with no finding holding them (window.go): read for a sure finding only, neither decided nor undecided, not in Pairs.
	OutsideWindow int `json:"outside_window"`
	// OutsideWindowPairs is how many (line, CVE) pairs of those CVEs the pass stored with the cause CoverageOutsideWindow: related to a
	// line, read for a sure finding only, counted apart from Pairs.
	OutsideWindowPairs int `json:"outside_window_pairs"`
	// OlderLoading: the first fill of the older CVEs of the devices' software is owed or under way (feeds old tier), so their findings
	// are still to come. Read when the coverage is asked, never part of a pass's counts.
	OlderLoading bool             `json:"older_loading"`
	Decided      []CoverageSource `json:"decided"`  // by source, the most pairs first
	Possible     []CoverageCause  `json:"possible"` // by cause, the most first
	Identity     []CoverageMethod `json:"identity"` // by method, in IdentityMethods order
	// NoFix is the pairs of Decided's CoverageDistroNoFix (affected, no fix from the distribution yet, no finding) by the distribution's
	// reason, in NoFixReasons order (the lowest priorities last); a reason with no pair is left out.
	NoFix []CoverageNoFix `json:"no_fix"`
	// Unjudged is the installations nothing on the box can judge, by cause (coverjudge.go); DistroMissed the pairs a loaded distribution
	// row states anything about that the pass did not relate (zero by construction). Both nil in a row stored before they were counted.
	Unjudged     *CoverageUnjudged     `json:"unjudged"`
	DistroMissed *CoverageDistroMissed `json:"distro_missed"`
}

// CoverageUnproved is the cause of a pair the matcher decided "not affected" (or ruled out) that the closing gate does not prove not
// affected: undecided, its detail the gate's cause (GateCause), UnprovedAffectedStated or UnprovedAdvisory. Only a gate's proof or a
// person's answer counts a pair decided "not affected".
const CoverageUnproved = "unproved"

// The details of CoverageUnproved beside the gate's causes.
const (
	// UnprovedAffectedStated: the gate reads a statement that the installation is affected.
	UnprovedAffectedStated = "affected_stated"
	// UnprovedAdvisory: the box settled it from the vendor's advisory text, which the gate takes no proof from.
	UnprovedAdvisory = "vendor_advisory"
)

// CoverageNoFix is how many pairs the distribution states affected with no fix yet for one reason, and how many of them are of a
// device's running kernel (its Kernel row: one flaw of the kernel the device runs, whatever kernel packages it keeps).
type CoverageNoFix struct {
	Reason string `json:"reason"`
	Pairs  int    `json:"pairs"`
	Kernel int    `json:"kernel"`
}

// NoFixNoReason is the reason of an "affected, no fix yet" the distribution states no reason for: Ubuntu's needed, deferred and
// pending (its security data does not tell them apart), Debian's open entry with a security update expected.
const NoFixNoReason = "none_stated"

// NoFixReasons are the reasons of an "affected, no fix yet", in the order they are shown: none stated, then Debian's reasons for
// publishing no security update, then the lowest priorities (Debian's unimportant, Ubuntu's negligible), which come last.
var NoFixReasons = []string{NoFixNoReason, "postponed", "minor", "ignored", "end_of_life", "unimportant", "negligible"}

// noFixOf is the reason the coverage counts the distribution's "affected, no fix yet" of row s under (NoFixReasons; a reason the list
// does not know is counted as none stated), and whether s is the device's running kernel.
func noFixOf(s Software, in swInfo, v Vuln) noFixWord {
	a, _ := distroVerdict(in, v)
	r := a.reason
	if !slices.Contains(NoFixReasons, r) {
		r = NoFixNoReason
	}
	return noFixWord{reason: r, kernel: isKernelRow(s)}
}

// noFixWord is noFixOf's answer.
type noFixWord struct {
	reason string
	kernel bool
}

// CoverageSource is how many pairs one source decided, each way.
type CoverageSource struct {
	By          string `json:"by"`
	Affected    int    `json:"affected"`
	NotAffected int    `json:"not_affected"`
}

// CoverageCause is how many pairs stay undecided for one cause, and the same pairs by the matcher's own reason (Details): the cause says
// which step of deciding is missing, the detail which record shape blocked the match, for the root-cause work on the matcher.
type CoverageCause struct {
	Cause   string           `json:"cause"`
	Count   int              `json:"count"`
	Details []CoverageDetail `json:"details"` // the most first; empty for an unnamed class and in a row stored before details were kept
}

// CoverageDetail is how many pairs of a cause the matcher left undecided for one reason: its Undecided.Reason (UndecidedReasons), else
// the question's kind.
type CoverageDetail struct {
	Detail string `json:"detail"`
	Count  int    `json:"count"`
}

// causeDetail is one (cause, detail) key of the counts.
type causeDetail struct{ cause, detail string }

// CoverageMethod is how many software lines one identity method identifies.
type CoverageMethod struct {
	Method string `json:"method"`
	Lines  int    `json:"lines"`
}

// deviceCover is one device's counts.
type deviceCover struct {
	lines    int
	decided  map[string][2]int // source -> affected, not affected
	possible map[causeDetail]int
	outside  int // the pairs stored with the cause CoverageOutsideWindow: neither decided nor undecided (M-15)
	identity map[string]int
	// unlinked are the lines of identity none the AI may be asked about (unlinkedOf), by name; byAI the names of the lines the AI
	// identified (a person's "Not this product" matches these devices again at once).
	unlinked map[nameKey]identityAsk
	byAI     map[nameKey]bool
	// stuck are the programs whose version could not be compared (stuckOf), by name
	stuck map[nameKey]stuckVersion
	// firsts are the lines a device states whose match found no CVE, the first-match check may ask about (silentLines), by key
	firsts map[firstKey]firstAsk
	gate   map[gateCount]int // the closing gate's answers in shadow (gateCount without n)
	noFix  map[string][2]int // affected, no fix yet: reason -> pairs, of them the running kernel's
	// installs: the device's installations; unjudged: cause -> those nothing can judge, of them with an exploited product's name;
	// missed: the distribution's pairs the pass did not relate, by package, missedExploited of them on an exploited list (coverjudge.go)
	installs        int
	unjudged        map[string][2]int
	named           map[namedHint]int
	missed          map[missedPackage]int
	missedExploited int
	// unanswered: the related pairs the pass left without a state (unansweredPairs), read only when the service checks them
	// (Service.auditPairs: the package's tests and the measurement on copies of real databases); nil otherwise
	unanswered []string
}

// covers is the counts of each device the pass matched, by device id, and the sum of the last pass.
type covers struct {
	mu   sync.Mutex
	m    map[string]deviceCover
	last *Coverage
	gone map[string]gateGone // the closing gate's answers in shadow for the findings closed as gone since the last pass
	gate gateReport          // the last pass's answers of the closing gate in shadow (gateshadow.go): in memory only
}

// unlinked is every line of identity none of the devices' last full matches, once per name (an agent's reading before a person's or
// the device's own word, else the first device's, by device id), with the devices that have it.
func (c *covers) unlinked() ([]identityAsk, map[nameKey][]string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []identityAsk
	at, devices := map[nameKey]int{}, map[nameKey][]string{}
	for _, id := range slices.Sorted(maps.Keys(c.m)) {
		for k, a := range c.m[id].unlinked {
			if i, ok := at[k]; !ok {
				at[k] = len(out)
				out = append(out, a)
			} else if a.agent && !out[i].agent {
				out[i] = a
			}
			devices[k] = append(devices[k], id)
		}
	}
	slices.SortFunc(out, func(a, b identityAsk) int {
		return cmp.Or(strings.Compare(a.key.publisher, b.key.publisher), strings.Compare(a.key.name, b.key.name))
	})
	return out, devices
}

// withName is the devices whose last full match had a line of name k, unidentified or identified by the AI, by id.
func (c *covers) withName(k nameKey) []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []string
	for id, d := range c.m {
		if _, ok := d.unlinked[k]; ok || d.byAI[k] {
			out = append(out, id)
		}
	}
	slices.Sort(out)
	return out
}

// withNames is the devices whose last full match had a line of any name of ks, unidentified or identified by the AI, by id.
func (c *covers) withNames(ks map[nameKey]bool) []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []string
	for id, d := range c.m {
		for k := range ks {
			if _, ok := d.unlinked[k]; ok || d.byAI[k] {
				out = append(out, id)
				break
			}
		}
	}
	slices.Sort(out)
	return out
}

func (c *covers) set(id string, d deviceCover) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[string]deviceCover{}
	}
	c.m[id] = d
}

// pass keeps only the devices of live (every device of the inventory the pass covers) and, when each of them has counts (of this pass's
// match, or of its last full match when the pass found it unchanged or could not read it), stores their sum as the last pass's coverage,
// with the CVEs the pass set aside as outside the reporting window. It returns the devices of live without counts, sorted: when there
// are any, the sum is of part of the inventory and the last complete coverage stands (the first pass after a start has no earlier
// counts, so a device it could not count would otherwise go missing from the coverage until the next pass). The closing gate's answers
// in shadow are summed only on a pass that recorded them (shadow): a pass without it reports none, even of a device that kept its
// counts from an earlier pass, and drops the closures recorded meanwhile.
func (c *covers) pass(live map[string]bool, at time.Time, outside int, shadow bool) (missing []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	maps.DeleteFunc(c.m, func(id string, _ deviceCover) bool { return !live[id] })
	for id := range live {
		if _, ok := c.m[id]; !ok {
			missing = append(missing, id)
		}
	}
	slices.Sort(missing)
	out := Coverage{At: at, OutsideWindow: outside, Decided: []CoverageSource{}, Possible: []CoverageCause{}, Identity: []CoverageMethod{}, NoFix: []CoverageNoFix{}}
	decided, possible, identity, noFix := map[string][2]int{}, map[causeDetail]int{}, map[string]int{}, map[string][2]int{}
	unjudged, missed, installs, missedExploited := map[string][2]int{}, map[missedPackage]int{}, 0, 0
	named := map[namedHint]int{}
	var gate map[gateCount]int // nil when the shadow is off
	for _, d := range c.m {
		installs += d.installs
		for k, n := range d.unjudged {
			s := unjudged[k]
			unjudged[k] = [2]int{s[0] + n[0], s[1] + n[1]}
		}
		for k, n := range d.missed {
			missed[k] += n
		}
		missedExploited += d.missedExploited
		for k, n := range d.named {
			named[k] += n
		}
		for k, n := range d.gate {
			if !shadow {
				break
			}
			if gate == nil {
				gate = map[gateCount]int{}
			}
			gate[k] += n
		}
		out.Devices++
		out.Lines += d.lines
		for k, n := range d.decided {
			s := decided[k]
			decided[k] = [2]int{s[0] + n[0], s[1] + n[1]}
			out.Pairs += n[0] + n[1]
		}
		for k, n := range d.possible {
			possible[k] += n
			out.Pairs += n
		}
		out.OutsideWindowPairs += d.outside
		for k, n := range d.identity {
			identity[k] += n
		}
		for k, n := range d.noFix {
			s := noFix[k]
			noFix[k] = [2]int{s[0] + n[0], s[1] + n[1]}
		}
	}
	for _, r := range NoFixReasons {
		if n := noFix[r]; n[0] > 0 {
			out.NoFix = append(out.NoFix, CoverageNoFix{Reason: r, Pairs: n[0], Kernel: n[1]})
		}
	}
	for by, n := range decided {
		out.Decided = append(out.Decided, CoverageSource{By: by, Affected: n[0], NotAffected: n[1]})
	}
	slices.SortFunc(out.Decided, func(a, b CoverageSource) int {
		return cmp.Or((b.Affected+b.NotAffected)-(a.Affected+a.NotAffected), cmp.Compare(a.By, b.By))
	})
	index := map[string]int{}
	for k, n := range possible {
		i, ok := index[k.cause]
		if !ok {
			i = len(out.Possible)
			index[k.cause] = i
			out.Possible = append(out.Possible, CoverageCause{Cause: k.cause, Details: []CoverageDetail{}})
		}
		c := &out.Possible[i]
		c.Count += n
		if k.detail != "" {
			c.Details = append(c.Details, CoverageDetail{Detail: k.detail, Count: n})
		}
	}
	for i := range out.Possible {
		slices.SortFunc(out.Possible[i].Details, func(a, b CoverageDetail) int { return cmp.Or(b.Count-a.Count, cmp.Compare(a.Detail, b.Detail)) })
	}
	slices.SortFunc(out.Possible, func(a, b CoverageCause) int { return cmp.Or(b.Count-a.Count, cmp.Compare(a.Cause, b.Cause)) })
	for _, m := range IdentityMethods {
		out.Identity = append(out.Identity, CoverageMethod{Method: m, Lines: identity[m]})
	}
	out.Unjudged, out.DistroMissed = unjudgedSum(installs, unjudged, named), distroMissedSum(missed, missedExploited)
	c.gate = gateReport{}
	if shadow && (gate != nil || c.gone != nil) {
		c.gate = gateReport{would: sortedGateCounts(gate), gone: c.takeGone()}
	}
	c.gone = nil
	if len(missing) == 0 {
		c.last = &out
	}
	return missing
}

// get is the last pass's coverage; false before the first pass.
func (c *covers) get() (Coverage, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.last == nil {
		none := Coverage{Decided: []CoverageSource{}, Possible: []CoverageCause{}, Identity: []CoverageMethod{}, NoFix: []CoverageNoFix{}}
		for _, m := range IdentityMethods {
			none.Identity = append(none.Identity, CoverageMethod{Method: m})
		}
		return none, false
	}
	return *c.last, true
}

// coverageKeep is how many passes fnd_coverage_run keeps (the newest).
const coverageKeep = 30

// Coverage is the decision coverage of the last match pass: the one this service ran, else the newest stored (a pass before the box
// restarted); false (every count 0) when there is none.
func (s *Service) Coverage(ctx context.Context) (Coverage, bool, error) {
	c, ok, err := s.lastCoverage(ctx)
	if s.cfg.OlderLoading != nil { // not part of the pass: a fill of the older CVEs that is owed or under way now
		c.OlderLoading = s.cfg.OlderLoading(ctx)
	}
	return c, ok, err
}

func (s *Service) lastCoverage(ctx context.Context) (Coverage, bool, error) {
	if c, ok := s.covers.get(); ok {
		return c, true, nil
	}
	none, _ := s.covers.get()
	var at, raw string
	err := s.rd(ctx).QueryRowContext(ctx, `SELECT ran_at, counts FROM fnd_coverage_run ORDER BY id DESC LIMIT 1`).Scan(&at, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return none, false, nil
	}
	if err != nil {
		return none, false, fmt.Errorf("findings: reading the last coverage: %w", err)
	}
	c := none
	t, err := parseTS(at)
	if err != nil || json.Unmarshal([]byte(raw), &c) != nil {
		return none, false, nil // an unreadable row: as if none (the next pass writes a new one)
	}
	c.At = t
	for i := range c.Possible { // a row stored before details were kept: its cause is the undecided reason itself, with no details
		if c.Possible[i].Details == nil {
			c.Possible[i].Details = []CoverageDetail{}
		}
	}
	return c, true, nil
}

// storeCoverage records the coverage of a pass (fnd_coverage_run) and keeps the newest coverageKeep.
func (s *Service) storeCoverage(ctx context.Context) error {
	c, ok := s.covers.get()
	if !ok {
		return nil
	}
	at := c.At
	c.At = time.Time{}
	b, err := json.Marshal(struct {
		Coverage
		At struct{} `json:"at,omitzero"`
	}{Coverage: c})
	if err != nil {
		return fmt.Errorf("findings: coverage counts: %w", err)
	}
	return s.cfg.DB.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO fnd_coverage_run (ran_at, counts) VALUES (?, ?)`, store.FormatTS(at), string(b)); err != nil {
			return fmt.Errorf("findings: storing the coverage: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM fnd_coverage_run WHERE id NOT IN (SELECT id FROM fnd_coverage_run ORDER BY id DESC LIMIT ?)`, coverageKeep); err != nil {
			return fmt.Errorf("findings: pruning coverage runs: %w", err)
		}
		return nil
	})
}

// pairState is what decided one (line, CVE) pair, or why it is undecided.
type pairState struct {
	by       string // the deciding source; "" when undecided
	affected bool
	cause    string // undecided: why (PossibleCause, DistroSilences, silentCauses), or outside the reporting window (counted apart)
	detail   string // undecided with a question: the matcher's own reason (coverDetail)
	// gate: for a pair decided not affected by a proof or ruled out, the closing gate's answer in shadow (gateWould), its cause and
	// the producer of the step that decided it; "" otherwise. exploited: some exploitation signal names the CVE (Vuln.exploited), on
	// such a pair and on one only pairStates' net relates (no finding, question or proof of it); false on every other.
	gate, gateCause, gateBy string
	exploited               bool
	// noFix: decided by CoverageDistroNoFix, the distribution's reason (NoFixReasons), and kernel whether the line is the device's
	// running kernel; "" and false otherwise
	noFix  string
	kernel bool
}

// coverOf counts device dm.a's pairs and lines from the readings of its match (dm, every entry read) and its findings and questions as
// the pass's write left them (rows), with what the possible CVEs of those questions are read from (in: the same as the lists) and what
// the installations nothing can judge and the distribution's missed pairs are read from (in.judge). It returns the pair states it
// counted too, by lineKey (stored as the device's verdict rows, verdict.go).
func coverOf(ctx context.Context, dm *devMatch, rows deviceRows, in causeInputs) (deviceCover, map[string]pairState, error) {
	state, linked, err := pairStates(ctx, dm, rows, in)
	if err != nil {
		return deviceCover{}, nil, err
	}
	d := deviceCover{decided: map[string][2]int{}, possible: map[causeDetail]int{}, identity: map[string]int{}}
	for _, st := range state {
		d.countPair(st)
	}
	d.installs, d.unjudged, d.named = unjudgedOf(dm, in.judge)
	d.missed, d.missedExploited = distroMissedOf(dm, state, in.judge)
	counted := map[string]bool{}
	for i, s := range dm.sws { // the first row of a line is its effective reading
		if s.ID == "" || counted[s.ID] {
			continue
		}
		counted[s.ID] = true
		d.lines++
		m := identityOf(s, dm.infos[i], linked[storedLine(s.ID)])
		d.identity[m]++
		if p := s.AIProduct; p != nil && (m == IdentityAI || m == IdentityAIFamily || m == IdentityMetadata || m == IdentityConfirmed || p.Linked) {
			if d.byAI == nil {
				d.byAI = map[nameKey]bool{}
			}
			d.byAI[nameKey{p.Publisher, p.Name}] = true
		}
		if ask, ok := unlinkedOf(s, dm.infos[i], m); ok {
			if d.unlinked == nil {
				d.unlinked = map[nameKey]identityAsk{}
			}
			if have, ok := d.unlinked[ask.key]; !ok || ask.agent && !have.agent {
				d.unlinked[ask.key] = ask
			}
		}
	}
	d.gate = gateCounts(state)
	d.stuck = stuckOf(dm, state)
	d.firsts = silentLines(dm, rows)
	return d, state, nil
}

// countPair counts pair state st in d's decided, possible, no-fix and outside-the-window counts.
func (d *deviceCover) countPair(st pairState) {
	why := ""
	if st.by != "" && !st.affected {
		why = unproved(st)
	}
	switch {
	case why != "": // the matcher's "not affected" that the closing gate does not prove: undecided
		d.possible[causeDetail{CoverageUnproved, why}]++
	case st.by != "" && st.affected:
		n := d.decided[st.by]
		d.decided[st.by] = [2]int{n[0] + 1, n[1]}
		if st.noFix != "" {
			if d.noFix == nil {
				d.noFix = map[string][2]int{}
			}
			k := d.noFix[st.noFix]
			k[0]++
			if st.kernel {
				k[1]++
			}
			d.noFix[st.noFix] = k
		}
	case st.by != "":
		n := d.decided[st.by]
		d.decided[st.by] = [2]int{n[0], n[1] + 1}
	case st.cause == CoverageOutsideWindow: // counted apart, never undecided (M-15)
		d.outside++
	default:
		detail := st.detail
		if unnamed(st.cause) {
			detail = "" // an unnamed class has no reason of its own to count by (answeredElsewhere is for the device's page)
		}
		d.possible[causeDetail{st.cause, detail}]++
	}
}

// unproved is why the closing gate does not prove pair st "not affected" as the matcher decided it: the gate's cause, or what the gate
// reads instead (UnprovedAffectedStated, an identity rule), or UnprovedAdvisory for the box's own reading of an advisory's text; "" when
// the gate proves it or a person answered (the gate takes a person's answer as a proof).
func unproved(st pairState) string {
	switch {
	case st.by == RangePerson || st.gate == GateNotAffected.String():
		return ""
	case st.gate == gateWouldIdentity:
		return string(CauseIdentityRule)
	case st.gate == GateAffected.String():
		return UnprovedAffectedStated
	case st.gate != "":
		return cmp.Or(st.gateCause, string(CauseNoProof))
	case st.by == RangeAdvisory:
		return UnprovedAdvisory
	}
	return string(CauseNoProof) // a step that recorded nothing for the gate
}

// pairStates is the state of every pair of device dm.a, by lineKey, and the lines (stored id) with a related pair. It marks the rows
// that reached a related pair of an entry whose key or record names the row itself (dm.relatedRow): a line's other installation, or a
// row only the distribution's data reaches, is not tied to a product by them.
func pairStates(ctx context.Context, dm *devMatch, rows deviceRows, in causeInputs) (map[string]pairState, map[string]bool, error) {
	dm.relatedRow = make([]bool, len(dm.sws))
	related := map[string]string{}   // lineKey of every pair a row of the line reached -> its unnamed class, if nothing else decides it
	proofs := map[string]string{}    // lineKey -> the source of the proof of "not affected"
	ruledOut := map[string]string{}  // lineKey -> the source of the rows that name another product (no proof)
	said := map[string]bool{}        // lineKey -> a person's answer about the line's system settles it (outSaid)
	waiting := map[string][]string{} // lineKey -> the feeds of the distribution's data a row of it waits for (distroWaits)
	wait := func(key string, i int, v Vuln) bool {
		_, feeds, ok := distroWaitsOn(dm.infos[i], v)
		if ok {
			waiting[key] = slices.Compact(slices.Sorted(slices.Values(append(waiting[key], feeds...))))
		}
		return ok
	}
	hotWait := map[string]bool{}       // lineKey of waiting -> some exploitation signal names the CVE
	var shadows map[string]*pairShadow // lineKey -> what the closing gate reads from the steps that decided it (Match.gate); nil when off
	linked := map[string]bool{}        // stored line id -> the line has a related pair
	noFix := map[string]noFixWord{}    // lineKey -> the distribution's "affected, no fix yet" that decides it (class DistroNoFixYet)
	hot := map[string]bool{}           // lineKey -> some exploitation signal names the CVE, for a pair only the net below relates
	seen := make(map[string]bool, len(dm.vulns))
	visited := make([]bool, len(dm.sws)) // the rows of the entry being counted its reading read (entryRead.visited)
	for vi, v := range dm.vulns {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		if !ValidCVE(v.CVE) || seen[v.CVE] {
			continue
		}
		seen[v.CVE] = true
		// names says the entry's key or its record's rows name row i (as the candidates below are read, without the distribution's
		// data): the row is tied to a product by it. A row only the distribution's data reaches is not (Alpine's data, which lists
		// fixed CVEs only, is no identity of its package), nor one an entry about another product reaches. Asked once per row.
		ek := keyOf(v)
		names := func(i int) bool {
			return dm.relatedRow[i] || keyedBy(dm.keys[i], ek) || dm.named[i][vi] && recordNames(dm.sws[i], dm.infos[i], v)
		}
		e := dm.read(vi)
		k := 0 // the next proof of e.provedEach: they come in the order of the outNotAffected rows
		for _, o := range e.outs {
			s := dm.sws[o.row]
			line := storedLine(s.ID)
			key := lineKey(v.CVE, line)
			if related[key] == "" {
				related[key] = CoverageOtherDropped
			}
			linked[line], dm.relatedRow[o.row] = true, names(o.row)
			if o.gate != nil && (o.out == outNotAffected || o.out == outRuledOut) {
				if shadows == nil {
					shadows = map[string]*pairShadow{}
				}
				sh := shadows[key]
				if sh == nil {
					sh = &pairShadow{row: o.row, v: vi}
					shadows[key] = sh
				}
				sh.steps = append(sh.steps, o.gate)
			}
			switch o.out {
			case outNotAffected:
				if k < len(e.provedEach) {
					if _, ok := proofs[key]; !ok {
						proofs[key] = proofBy(dm.a, s, dm.infos[o.row], v, e.provedEach[k])
					}
					k++
				}
			case outRuledOut:
				if o.waits && wait(key, o.row, v) {
					hotWait[key] = v.exploited()
					continue
				}
				if _, ok := ruledOut[key]; !ok {
					ruledOut[key] = v.rangeOrigin()
				}
			case outSaid:
				said[key] = true
			}
		}
		// A row only its chosen product reached (the AI's or its package metadata's), whose reading of that product the guard set aside:
		// related, undecided until a person confirms the product (identity_unproven).
		for _, i := range e.weak {
			line := storedLine(dm.sws[i].ID)
			if key := lineKey(v.CVE, line); related[key] == "" {
				related[key] = CauseIdentityUnproven
			}
			linked[line], dm.relatedRow[i] = true, names(i)
		}
		// A row the entry's key or its rows name, that the matcher read and left with nothing (a record row it cannot read, a
		// distribution's package its data has no word on): the catalogue relates it all the same, undecided.
		reached := make(map[int]bool, len(e.outs)+len(e.apart))
		for _, o := range e.outs {
			reached[o.row] = true
		}
		for _, i := range e.apart { // an identity rule says the row is another product than the entry's: not related
			reached[i] = true
		}
		cand := dm.namedRows[vi]
		if v.Vendor != "" || v.Product != "" {
			cand = dm.allRows
		}
		for _, i := range e.visited {
			visited[i] = true
		}
		for _, i := range cand {
			s := dm.sws[i]
			// every pair the data relates (relatedPair) has a state, whatever the match made of it: the safety net under the outcomes
			rel := relNone
			if !reached[i] {
				rel = relatedBy(dm, i, vi, ek, readersOf(visited[i]))
			}
			if rel == relNone {
				continue
			}
			line, class := storedLine(s.ID), CoverageOtherRecordUnread
			if dm.a.windowMode(v, line) == readSure {
				// an old CVE on a line that holds no finding of it: stored, counted apart (M-15). It ties no line to a product, so the
				// identity and the installations nothing can judge read as they do for the CVEs inside the window.
				if key := lineKey(v.CVE, line); related[key] == "" {
					related[key], hot[key] = CoverageOutsideWindow, v.exploited()
				}
				continue
			}
			if key := lineKey(v.CVE, line); wait(key, i, v) {
				hotWait[key] = v.exploited()
			}
			switch in := dm.infos[i]; {
			case rel == relReader:
				// a pair only the matcher's readers relate takes the cause the matcher gives where it drops it; a pair the record or the
				// distribution names keeps the class it had before causes were named
				switch class = whySilent(dm, i, vi); class {
				case CoverageDistroNoFix:
					class = DistroNoFixYet
				case silentSaid:
					said[lineKey(v.CVE, line)] = true
				}
			case in.pkgBuilt() && !upstreamJudges(in, v):
				// only its distribution's word may decide it: decided "affected, no fix yet" (DistroNoFixYet), or why it has no word
				if c := distroSilence(in, v); c != "" {
					class = c
				} else if _, ok := distroVerdict(in, v); !ok {
					class = CoverageOtherDistroSilent
				}
			}
			// the distribution's "affected, no fix yet" on one reading of the line decides it, whatever another reading's silence
			if key := lineKey(v.CVE, line); related[key] == "" || class == DistroNoFixYet {
				related[key], hot[key] = class, v.exploited()
				if class == DistroNoFixYet {
					noFix[key] = noFixOf(s, dm.infos[i], v)
				}
			}
			if rel == relNamed { // a pair only the readers relate ties no line to a product (identity, the AI's identification queue)
				linked[line], dm.relatedRow[i] = true, names(i)
			}
		}
		for _, i := range e.visited {
			visited[i] = false
		}
	}
	state := map[string]pairState{}
	for _, f := range rows.findings {
		if f.Detected {
			state[lineKey(f.CVE, f.SoftwareID)] = pairState{by: cmp.Or(f.RangeOrigin, RangeNVD), affected: true}
			linked[f.SoftwareID] = true
		}
	}
	ask := func(q Question, cve string) {
		key := lineKey(cve, q.SoftwareID)
		if _, ok := state[key]; ok || cve == "" {
			return
		}
		linked[q.SoftwareID] = true
		if q.Answer != "" {
			state[key] = pairState{by: RangePerson, affected: q.Answer == AnswerAffected}
			return
		}
		// as the lists read it: settled from the vendor's advisory the box read itself (an AI reading never settles), else possible
		// with its cause (PossibleCause)
		it := possibleItemOf(q, cve, in)
		if it.State == PossibleSettled {
			state[key] = pairState{by: RangeAdvisory}
			return
		}
		state[key] = pairState{cause: PossibleCause(it, in.rs), detail: coverDetail(q)}
	}
	for _, q := range rows.questions {
		switch {
		case q.Kind == QuestionNothingToCheck:
		case q.CVE != "":
			ask(q, q.CVE)
		default:
			for _, c := range q.Detail.CVEList {
				ask(q, c)
			}
		}
	}
	for key, class := range related {
		if _, ok := state[key]; ok {
			continue
		}
		if err := ctx.Err(); err != nil { // the closing gate's answers below take most of the time
			return nil, nil, err
		}
		switch {
		case class == DistroNoFixYet: // the distribution says affected and has no fix: decided, raised once a fix or an exploitation signal comes;
			// another installation's proof does not close it
			state[key] = pairState{by: CoverageDistroNoFix, affected: true, noFix: noFix[key].reason, kernel: noFix[key].kernel}
		case said[key]: // a person's answer about the line's system (inventory INV-60): a person's word, as an answered question
			state[key] = pairState{by: RangePerson}
		case waiting[key] != nil: // the distribution's word is not on the box: undecided, whatever another reading made of the line
			state[key] = pairState{cause: CoverageDistroLoading, detail: strings.Join(waiting[key], ","), exploited: hotWait[key]}
		case proofs[key] != "":
			state[key] = shadows[key].on(dm, pairState{by: proofs[key]})
		case ruledOut[key] != "":
			state[key] = shadows[key].on(dm, pairState{by: ruledOut[key]})
		default: // related, and neither a finding, a question nor a proof
			state[key] = pairState{cause: class, exploited: hot[key]}
		}
	}
	markAnswered(dm, state)
	return state, linked, nil
}

// pairShadow is the steps that decided one pair "not affected" or "ruled out" (their Match.gate), with the first row that reached it
// and the entry.
type pairShadow struct {
	row, v int
	steps  []*gateShadow
}

// on is st with the closing gate's answer in shadow; st itself when no step recorded one.
func (sh *pairShadow) on(dm *devMatch, st pairState) pairState {
	if sh == nil {
		return st
	}
	v := dm.vulns[sh.v]
	var c GateCause
	st.gate, c, st.gateBy = gateWould(dm.a, dm.sws[sh.row], dm.infos[sh.row], v, sh.steps)
	st.gateCause, st.exploited = string(c), v.exploited()
	return st
}

// gateCounts counts the gate's answers in shadow of the pairs of state.
func gateCounts(state map[string]pairState) map[gateCount]int {
	var out map[gateCount]int // nil when no pair has one (the shadow is off)
	for _, st := range state {
		if st.gate != "" {
			if out == nil {
				out = map[gateCount]int{}
			}
			out[gateCount{by: st.by, producer: st.gateBy, would: st.gate, cause: st.gateCause, exploited: st.exploited}]++
		}
	}
	return out
}

// coverDetail is the matcher's own reason a question's CVE is undecided: its Undecided.Reason, else the question's kind (a question the
// matcher asks for an input, such as the version, carries no reason).
func coverDetail(q Question) string {
	if u := q.Detail.Undecided; u != nil && u.Reason != "" {
		return u.Reason
	}
	return string(q.Kind)
}

// relatedPair says the vulnerability data relates row i of device dm to entry vi, whatever the match made of the pair: the row is no
// guess (observe.Software.Guess), and the entry's exploited-list key reaches it (keyedBy), or NVD's list may name it (devMatch.named)
// and one of the ways the matcher takes such an entry to a row says so: its record's rows name the product (recordNames), the
// distribution's data speaks for the package (distroSpeaks), viaNVD reads it (nvdReaches), or the vendor's rows read in the product's
// version scheme speak for the line (schemeDecides). No other way: the relation is never wider than what the matcher itself reads.
// Every such pair, but one an identity rule places on another product (entryRead.apart), ends a match pass with a stored state
// (pairStates; checked independently by unansweredPairs).
func relatedPair(dm *devMatch, i, vi int) bool {
	return relatedBy(dm, i, vi, keyOf(dm.vulns[vi]), readersAsked) != relNone
}

// relation is how the data relates a pair (relatedBy).
type relation uint8

const (
	relNone   relation = iota
	relNamed           // the entry's key, its record's rows or the distribution's data name the line (the coverage's relation before causes)
	relReader          // only the matcher's own readers reach it (nvdReaches, schemeDecides): whySilent names its cause
)

// readers is how relatedBy asks whether the matcher's readers reach a row (nvdReaches).
type readers uint8

const (
	readersNone  readers = iota // the entry's reading did not read the row (speakRows set it aside): no reader of the entry reaches it
	readersRead                 // it read the row: what its read found (devMatch.reachOf), asked again only where the read did not ask
	readersAsked                // asked anew, whatever the read did (relatedPair: the count apart from the pass, unansweredPairs)
)

// readersOf is the readers mode of a row the entry's reading read (entryRead.visited) or not.
func readersOf(read bool) readers {
	if read {
		return readersRead
	}
	return readersNone
}

// relatedBy is how relatedPair relates row i to entry vi, with the entry's key read once (keyOf), asking the readers as r says: the pass
// asks only of the rows its reading read and takes what that read found, and unansweredPairs, which asks anew of every row, checks
// that nothing is lost.
func relatedBy(dm *devMatch, i, vi int, ek entryKey, r readers) relation {
	s := dm.sws[i]
	switch {
	case s.Guess:
		return relNone
	case keyedBy(dm.keys[i], ek):
		return relNamed
	case !dm.named[i][vi]:
		return relNone
	}
	v, in := dm.vulns[vi], dm.infos[i]
	switch {
	case recordNames(s, in, v) || distroSpeaks(in, v):
		return relNamed
	case r == readersRead && dm.reachOf(i, vi) || r == readersAsked && nvdReaches(dm.a, s, in, v) || schemeDecides(dm.a, s, in, v):
		return relReader
	}
	return relNone
}

// auditAllPairs, set by the package's tests, checks every service's counted devices as Service.auditPairs does.
var auditAllPairs bool

// unansweredPairs is every pair of device dm the data relates (relatedPair, every row by every entry of the match set with a valid
// CVE id) that is not placed on another product (entryRead.apart) and has no state in state, as "CVE on line" texts, sorted. It is the
// count the stored pair states are checked by, read apart from the way pairStates builds them: empty after every pass.
func unansweredPairs(dm *devMatch, state map[string]pairState) []string {
	var out []string
	for vi, v := range dm.vulns {
		if !ValidCVE(v.CVE) {
			continue
		}
		e := dm.read(vi)
		for i, s := range dm.sws {
			if slices.Contains(e.apart, i) || !relatedPair(dm, i, vi) {
				continue
			}
			if _, ok := state[lineKey(v.CVE, storedLine(s.ID))]; !ok {
				out = append(out, v.CVE+" on "+cmp.Or(s.ID, "the stated OS"))
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// recordNames says a row of v names the product of the line read as in (its CPE, its name or an alias), whatever versions it gives,
// as the matcher reads the rows that name a line (rowEntries): an entry about another line of the product (Edge Legacy's on a
// Chromium Edge, a row about no version beside versioned rows of the product) does not concern the line, so the pair is not related.
func recordNames(s Software, in swInfo, v Vuln) bool {
	return len(rowEntries(s, in, v)) > 0
}

// identityOf is how the box knows what product line s is: its source states it, the catalogue names it, its package metadata or the
// customer's AI chose it, or its own name reaches a record (linked: a pair of the line is related), else none.
func identityOf(s Software, in swInfo, linked bool) string {
	switch {
	case in.hasCPE || in.pkgBuilt():
		return IdentityStated
	case len(aliasesOf(s.Vendor, s.Product)) > 0:
		return IdentityCatalogue
	case s.AIProduct != nil:
		return s.AIProduct.method()
	case linked:
		return IdentityRecord
	}
	return IdentityNone
}

// proofBy is the source of a proof m that row s of device a is not affected by v, as resolve names the origin of a finding.
func proofBy(a Asset, s Software, in swInfo, v Vuln, m Match) string {
	switch {
	case m.pkgFixed:
		return RangeDistro
	}
	if d, ok := distroVerdict(in, v); ok {
		if d.kind == distroReleasedAfter { // counted apart: a release published after every fix, not a row about it
			return ReasonReleasedAfterFix
		}
		return RangeDistro
	}
	if lr := lineJudge(a, s, in, v); lr.decides() {
		return lr.origin()
	}
	if r, ok := schemeJudge(a, s, in, v); ok && r.origin != "" {
		return r.origin
	}
	return v.rangeOrigin()
}

// rowOut is one row an entry reached and how (entryRead.outs), with what the closing gate reads from a "not affected" or a "ruled
// out" (Match.gate).
type rowOut struct {
	row  int
	out  outcome
	gate *gateShadow
	// fromMatch: a rule of what the match no longer opens ruled out a reading that matched (quieted): another reading's proof of the
	// line does not close it (gateStepsOf)
	fromMatch bool
	// waits: the distribution's data for the row's package is not on the box (distroWaits): nothing was decided
	waits bool
}

// causeInputsOf is what the possible CVEs of questions qs are read from in the coverage of a pass, as the lists read them.
func (s *Service) causeInputsOf(ctx context.Context, qs []Question, exploited map[string]bool) (causeInputs, error) {
	checks, err := checksFor(ctx, s.rd(ctx), qs)
	if err != nil {
		return causeInputs{}, err
	}
	readings, err := readingsFor(ctx, s.rd(ctx), qs)
	if err != nil {
		return causeInputs{}, err
	}
	return causeInputs{checks: checks, readings: readings, exploited: exploited, unread: s.unreadKeys(), rs: s.ReadState(ctx), now: s.now()}, nil
}
