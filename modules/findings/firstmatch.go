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

	"github.com/knt048/vedette/content/cpenames"
	"github.com/knt048/vedette/core/productid"
	"github.com/knt048/vedette/core/store"
)

// The first-match check. A product line a device states (its firmware, its OS, a service a scan read; a person's line too) whose match
// found no CVE may only be named in a way the vulnerability data does not use: NVD wrote iLO 4 as integrated_lights-out_4 while the
// device says "iLO 4 firmware". The rules (aliases, the kind fold, the dictionary's short model names) catch most of them; for what
// they leave, the box asks the customer's AI once per product and version line (firstKey: shared by every device with the same pair, so
// ten identical printers are one question): which NVD product name the line is known by, and which CVEs it believes affect the version.
//
// Never a loop: the question is the ai module's ledger's (kind first-match, one print), asked once; a new version of the product on a
// device is a new line, so one more question; a feed update, a restart or a new match asks nothing. Without an AI profile, with the
// automatic reading off, or with the identification's share of today's automatic reads used up, nothing is asked.
//
// The AI's word decides nothing by itself:
//   - its product name is kept only when NVD's CPE dictionary has it (content/cpenames, the dictionary's product names, embedded); a
//     kept name is stored for the product (fnd_first_check) and given to every line of it as a chosen product (Software.AIProduct,
//     Linked): it only opens, as the AI's identification of software does (devMatch.aiGuard), labelled with the AI, and a person's
//     "Not this product" drops it for good. Through it the match scope names the product, so the catalogue's older CVEs of it are read
//     (feeds' old tier) and every later CVE of it comes through the normal match;
//   - each CVE it names is kept only when the catalogue holds it and its record names the line's product or the kept name: the normal
//     match then compares the version with the record's ranges, and what it cannot decide goes to the research like any other question.
//     A CVE the catalogue does not hold yet is said so; one whose record names other products only is dropped.
//
// What leaves the box: the line's maker, product and version as the device states them (the box's own device and account names, email
// addresses and user folders replaced), its kind (firmware, operating system, application, hardware) and the NVD names the box already
// compared it under, to the customer's own AI profile for explaining findings, within the identification's share of the daily automatic
// reads.

// AskKindFirstMatch is the ledger kind of the first-match check (ai's first-match).
const AskKindFirstMatch = "first-match"

// The limits of the first-match check.
const (
	firstMatchAutoMax    = 25               // the most lines one run asks about
	firstMatchBatch      = 5                // the lines of one AI call
	firstMatchPerDevice  = 3                // the most lines of one device the check looks at
	firstMatchRunTimeout = 20 * time.Minute // up to 5 calls one after another
	firstMatchReasonMax  = 200
	firstPrint           = "fm1" // the only print: nothing but a new line asks again
)

// The outcomes of a first-match check (fnd_first_check.outcome).
const (
	FirstLinked          = "linked"            // the AI's NVD name is in the dictionary and is kept for the product
	FirstCompared        = "compared"          // the AI's NVD name is one the box already compared the line under
	FirstUnknown         = "unknown"           // the AI named no product
	FirstNotInDictionary = "not_in_dictionary" // NVD's CPE dictionary has no product of that name
	// FirstAlreadyLinked is how the device page shows a linked answer whose name is not the product's: an earlier check of the product
	// linked it to another name, which stays (readFirstLinks). Never stored.
	FirstAlreadyLinked = "already_linked"
	// FirstAsking is how the device page shows a line whose call runs now (the ledger's claim). Never stored.
	FirstAsking = "asking"
)

// The states of a CVE the AI named.
const (
	FirstCVEListed       = "listed"        // the catalogue holds it and its record names the product: the match compares it
	FirstCVENotHeld      = "not_held"      // the catalogue does not hold it (yet)
	FirstCVEOtherProduct = "other_product" // its record names other products only: dropped
)

// FirstMatchChecker is what the first-match check needs from outside findings (the binary's adapter over the ai module): the Identifier
// implements it. nil: no check.
type FirstMatchChecker interface {
	// CheckFirstMatch asks the AI the NVD name and the CVEs of each line (one call, the explain-finding job's profile and budget; actor
	// SystemUser is the automatic check, held to the identification's share of the daily automatic reads).
	CheckFirstMatch(ctx context.Context, actor string, req FirstMatchRequest) (FirstMatchAnswer, error)
}

// FirstMatchRequest is the lines of one first-match call.
type FirstMatchRequest struct{ Items []FirstMatchItem }

// FirstMatchItem is one line asked about: its maker, product and version as stated (names scrubbed), its kind and the names the box
// compared it under.
type FirstMatchItem struct {
	Index                         int
	Maker, Product, Version, Kind string
	Compared                      []string
	Ask                           *AskQuery
}

// FirstMatchAnswer is the AI's answer: one reading per line.
type FirstMatchAnswer struct {
	Readings          []FirstMatchReading
	Model, ActivityID string
}

// FirstMatchReading is the AI's reading of one line: the NVD name's vendor and product ("" when none), the CVEs it named and why.
type FirstMatchReading struct {
	Index        int
	Vendor, Name string
	CVEs         []string
	Reason       string
}

// firstKey is the question of a line: its product and release line.
type firstKey struct{ product, line string }

func (k firstKey) item() string { return k.product + "\x1f" + k.line }

// firstAsk is one line as the check asks about it.
type firstAsk struct {
	key                                    firstKey
	maker, product, display, version, kind string
	compared                               []string        // the names the line was compared under, vendor:product as a CPE writes them
	own                                    map[string]bool // productid.NormKey of every name the line's own identities read
	name                                   nameKey         // IdentityKey of the line ("" when it has none)
	// placed: the identification of software chose the line's product (P-9): its answer is the line's, nothing is asked, and the
	// device page says what it chose (FirstMatchChecks).
	placed bool
	// linked: the line's product is a first-match link (Software.AIProduct Linked): an identification of its name answered after
	// the link does not replace it (linkFirst), so the line is asked about as any other.
	linked bool
	// line is the stored line (storedLine): the device page shows no note for a line the data relates to a CVE (FirstMatchChecks).
	// Never part of what is asked.
	line string
}

// firstMatchOf is line s of a match (in its reading) as the first-match check asks about it: ok false when
// the line is not one the check is for. It is a line the device or a person states (not an agent's program list: the identification of
// software is for those; not a distribution's package, whose distribution's data speaks for it; not a guess; not a Windows release,
// whose Microsoft data speaks for it) with a version the device or a person gave, and no product a package's metadata, another box's AI
// or a person chose. A line whose product this box's AI chose through the identification of software is one (placed): the AI answered
// for it, so it is only shown, never asked about.
func firstMatchOf(s Software, in swInfo) (firstAsk, bool) {
	if s.ID == "" || s.Guess || s.Packaged || s.Source == "agent" || !in.given || !strings.ContainsAny(s.Version, "0123456789") {
		return firstAsk{}, false
	}
	if _, win := winDevice(in); win {
		return firstAsk{}, false
	}
	placed, linked := false, s.AIProduct != nil && s.AIProduct.Linked
	if p := s.AIProduct; p != nil && !p.Linked {
		if p.Shared || p.method() != IdentityAI {
			return firstAsk{}, false
		}
		placed = true
	}
	product := productKey(s)
	if product == "" {
		return firstAsk{}, false
	}
	a := firstAsk{key: firstKey{product: clipRunes(product, 500), line: clipRunes(releaseLine(product, s.Version, statedBuild(s)), 200)},
		maker: s.Vendor, product: s.Product, display: s.Display, version: s.Version, kind: lineKind(s, in), own: map[string]bool{}, placed: placed,
		linked: linked, line: storedLine(s.ID)}
	if in.hasCPE {
		v, _ := in.cpe.Vendor.Literal()
		p, _ := in.cpe.Product.Literal()
		if v != "" && p != "" {
			a.compared = append(a.compared, strings.ToLower(v+":"+p))
			a.own[productid.NormKey(v, p)] = true
		}
	}
	for _, id := range in.ids {
		if id.vendor != "" && id.product != "" && !id.weak && !id.short {
			a.own[productid.NormKey(id.vendor, id.product)] = true
		}
	}
	a.own[productid.NormKey(s.Vendor, s.Product)] = true
	if pub, name, ok := IdentityKey(s); ok {
		a.name = nameKey{pub, name}
	}
	return a, true
}

// lineKind is the kind of line s as the AI is told it: by its CPE's part, else by its name.
func lineKind(s Software, in swInfo) string {
	if in.hasCPE {
		switch p, _ := in.cpe.Part.Literal(); p {
		case "o":
			return "operating system or firmware"
		case "h":
			return "hardware"
		case "a":
			return "application"
		}
	}
	if strings.Contains(strings.ToLower(s.Product+" "+s.Display), "firmware") {
		return "firmware"
	}
	return "device software"
}

// silentLines is, for device dm.a matched with rows, the lines whose match found no CVE: no open finding and no unanswered question
// is on them. At most firstMatchPerDevice to ask about, and as many the identification placed (firstAsk.placed), in the order of the
// match.
func silentLines(dm *devMatch, rows deviceRows) map[firstKey]firstAsk {
	busy := map[string]bool{}
	for _, f := range rows.findings {
		if f.Open() && f.SoftwareID != "" {
			busy[f.SoftwareID] = true
		}
	}
	for _, q := range rows.questions {
		if q.Answer == "" && q.SoftwareID != "" {
			busy[q.SoftwareID] = true
		}
	}
	var out map[firstKey]firstAsk
	var asked, placed int
	for i, s := range dm.sws {
		if s.ID == "" || busy[s.ID] {
			continue
		}
		a, ok := firstMatchOf(s, dm.infos[i])
		if !ok {
			continue
		}
		n := &asked
		if a.placed {
			n = &placed
		}
		if _, ok := out[a.key]; ok || *n >= firstMatchPerDevice {
			continue
		}
		if out == nil {
			out = map[firstKey]firstAsk{}
		}
		out[a.key] = a
		*n++
	}
	return out
}

// firsts is every silent line of the devices' last full matches the check may ask about (not placed), once per key (the first
// device's reading, by device id), with the devices that have it.
func (c *covers) firsts() ([]firstAsk, map[firstKey][]string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []firstAsk
	devices := map[firstKey][]string{}
	for _, id := range slices.Sorted(maps.Keys(c.m)) {
		for k, a := range c.m[id].firsts {
			if a.placed {
				continue
			}
			if _, ok := devices[k]; !ok {
				out = append(out, a)
			}
			devices[k] = append(devices[k], id)
		}
	}
	slices.SortFunc(out, func(a, b firstAsk) int {
		return cmp.Or(strings.Compare(a.key.product, b.key.product), strings.Compare(a.key.line, b.key.line))
	})
	return out, devices
}

// firstsOf is the silent lines of device id's last full match, in key order.
func (c *covers) firstsOf(id string) []firstAsk {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := slices.Collect(maps.Values(c.m[id].firsts))
	slices.SortFunc(out, func(a, b firstAsk) int {
		return cmp.Or(strings.Compare(a.key.product, b.key.product), strings.Compare(a.key.line, b.key.line))
	})
	return out
}

// firstRow is one row of fnd_first_check.
type firstRow struct {
	key                 firstKey
	outcome             string
	vendor, name, said  string
	cves                []FirstMatchCVE
	reason, model, actv string
	at                  time.Time
}

// FirstMatchCVE is a CVE the AI named for a line, and what the box made of it (FirstCVE*).
type FirstMatchCVE struct {
	CVE   string `json:"cve"`
	State string `json:"state"`
}

// firstChecks reads fnd_first_check.
func (s *Service) firstChecks(ctx context.Context, q querier) (map[firstKey]firstRow, error) {
	rows, err := q.QueryContext(ctx, `SELECT product, line, outcome, vendor, name, said, cves, reason, model, ifnull(activity_id, ''), at FROM fnd_first_check`)
	if err != nil {
		return nil, fmt.Errorf("findings: reading the first-match checks: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[firstKey]firstRow{}
	for rows.Next() {
		var r firstRow
		var cves, at string
		if err := rows.Scan(&r.key.product, &r.key.line, &r.outcome, &r.vendor, &r.name, &r.said, &cves, &r.reason, &r.model, &r.actv, &at); err != nil {
			return nil, fmt.Errorf("findings: reading the first-match checks: %w", err)
		}
		_ = json.Unmarshal([]byte(cves), &r.cves) // a row the table's check let in: a list, or nothing to show
		r.at, _ = parseTS(at)
		out[r.key] = r
	}
	return out, rows.Err()
}

// readFirstLinks is, by product key, the NVD name the first linked check of the product kept (read with the identities). The first
// name stays the product's for good: a later check of another version that names another product is kept as an answer
// (FirstAlreadyLinked on the device page) but never replaces it, so the AI's later word can never close what its first word opened on
// devices it was not asked about.
func readFirstLinks(ctx context.Context, q querier) (map[string]firstRow, error) {
	rows, err := q.QueryContext(ctx, `SELECT product, line, vendor, name, at FROM fnd_first_check WHERE outcome = 'linked' ORDER BY at, line`)
	if err != nil {
		return nil, fmt.Errorf("findings: reading the first-match links: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]firstRow{}
	for rows.Next() {
		var r firstRow
		var at string
		if err := rows.Scan(&r.key.product, &r.key.line, &r.vendor, &r.name, &at); err != nil {
			return nil, fmt.Errorf("findings: reading the first-match links: %w", err)
		}
		r.at, _ = parseTS(at)
		r.outcome = FirstLinked
		if _, ok := out[r.key.product]; !ok { // the oldest first: the first link wins
			out[r.key.product] = r
		}
	}
	return out, rows.Err()
}

// linkOf is the product a first-match check linked line s's product to, as the line's chosen product (Linked), nil when none, when the
// line is not one the check is for, or a person said the line is not that product.
func (ids *identities) linkOf(s Software) *AIProduct {
	if len(ids.links) == 0 || s.AIProduct != nil || s.Guess || s.Packaged || s.Source == "agent" {
		return nil
	}
	r, ok := ids.links[productKey(s)]
	if !ok {
		return nil
	}
	pub, name, ok := IdentityKey(s)
	if !ok || ids.rejected[nameKey{pub, name}][productid.NormKey(r.vendor, r.name)] {
		return nil
	}
	return &AIProduct{Vendor: r.vendor, Product: r.name, Title: linkTitle(r.vendor, r.name), Publisher: pub, Name: name, CPE: linkCPE(r.vendor, r.name),
		Linked: true}
}

// linkTitle is an NVD name as a person reads it ("hp integrated lights-out 4").
func linkTitle(vendor, name string) string {
	return strings.ReplaceAll(strings.ReplaceAll(vendor+" "+name, "_", " "), `\`, "")
}

// linkCPE is the CPE 2.3 name of every version of an NVD product name (any part).
func linkCPE(vendor, name string) string {
	return "cpe:2.3:*:" + vendor + ":" + name + ":*:*:*:*:*:*:*:*"
}

// firstState is the one first-match run at a time.
type firstState struct {
	mu      sync.Mutex
	running bool
}

// firstChecker is the first-match door: the Identifier, when it has one.
func (s *Service) firstChecker() FirstMatchChecker {
	c, _ := s.cfg.Identifier.(FirstMatchChecker)
	return c
}

// firstReady says the automatic check may ask now: a door, an AI that can run, the automatic reading on and the identification's share
// of today's reads not used up.
func (s *Service) firstReady(ctx context.Context) bool {
	if s.firstChecker() == nil || s.cfg.Checker == nil || s.cfg.Checker.Ready(ctx) != nil {
		return false
	}
	b := s.cfg.Checker.Budget(ctx)
	return b.Auto && !b.IdentifyReached
}

// AutoFirstMatch starts the first-match check of the lines the last match pass left with no CVE, in the background, when the AI can
// run (firstReady). It returns whether a run started; nothing happens while another runs.
func (s *Service) AutoFirstMatch(ctx context.Context) bool {
	if !s.firstReady(ctx) {
		return false
	}
	asks, devices := s.covers.firsts()
	if len(asks) == 0 {
		return false
	}
	s.first.mu.Lock()
	if s.first.running {
		s.first.mu.Unlock()
		return false
	}
	s.first.running = true
	s.first.mu.Unlock()
	go func() {
		bg, cancel := context.WithTimeout(store.Detach(ctx), firstMatchRunTimeout)
		defer cancel()
		func() {
			defer func() {
				s.first.mu.Lock()
				s.first.running = false
				s.first.mu.Unlock()
			}()
			if _, err := s.firstMatch(bg, asks, devices); err != nil {
				s.cfg.Log.WarnContext(bg, "findings: the first-match check failed", "error", err)
			}
		}()
		s.matchPassedOver(bg)
	}()
	return true
}

// firstDue is one line to ask about, with its question.
type firstDue struct {
	ask   firstAsk
	q     AskQuery
	alone bool // a call of its own: the ledger asks for it (a batch it was in was refused in a way one line may cause)
}

// firstMatch asks the AI about the lines of asks the ledger lets it ask (once per key), stores what the box verified, and matches again
// the devices (devices: by key) whose product got a name. It returns how many lines got one. A budget or a missing profile stops it;
// what was stored stays. A call that fails after it was sent leaves its lines to the ledger's wait; aiFailStreak such calls in a row stop
// the run.
func (s *Service) firstMatch(ctx context.Context, asks []firstAsk, devices map[firstKey][]string) (int, error) {
	checker := s.firstChecker()
	if checker == nil {
		return 0, nil
	}
	ids, err := s.identities(ctx)
	if err != nil {
		return 0, err
	}
	stored, err := s.firstChecks(ctx, s.rd(ctx))
	if err != nil {
		return 0, err
	}
	var due []firstDue
	for _, a := range asks {
		if a.placed || !a.linked && ids.placed(a.name) { // the identification of software placed it: its product decides
			continue
		}
		_, have := stored[a.key]
		due = append(due, firstDue{ask: a, q: AskQuery{Item: a.key.item(), Print: firstPrint, Have: have}})
	}
	if due, err = s.firstAsks(ctx, due); err != nil || len(due) == 0 {
		return 0, err
	}
	if len(due) > firstMatchAutoMax {
		due = due[:firstMatchAutoMax]
	}
	var private []string
	if s.cfg.Identifier != nil {
		if private, err = s.cfg.Identifier.PrivateNames(ctx); err != nil {
			return 0, err
		}
	}
	scrub := newScrubber(private, nil)
	linked, streak := 0, 0
	touched := map[string]bool{}
	for _, batch := range firstBatches(due) {
		batch, keys, err := s.firstTake(ctx, batch)
		if err != nil {
			return linked, err
		}
		if len(batch) == 0 {
			continue
		}
		req := FirstMatchRequest{}
		for k, d := range batch {
			req.Items = append(req.Items, FirstMatchItem{Index: k + 1, Maker: scrub.clean(d.ask.maker), Product: scrub.clean(cmpNonEmpty(d.ask.display, d.ask.product)),
				Version: scrub.clean(d.ask.version), Kind: d.ask.kind, Compared: d.ask.compared, Ask: &d.q})
		}
		ans, err := checker.CheckFirstMatch(ctx, SystemUser, req)
		if err != nil {
			s.aiLines.leave(AskKindFirstMatch, keys)
			if stop := (*CheckStop)(nil); errors.As(err, &stop) {
				break // no profile, or a budget: what was stored stays, the rest waits for the next pass
			}
			s.cfg.Log.WarnContext(ctx, "findings: a first-match call failed; the AI module keeps when its lines are asked again", "lines", len(batch), "error", err)
			if refused := (*ItemRefused)(nil); !errors.As(err, &refused) || refused.Systemic {
				streak++
			}
			if streak >= aiFailStreak {
				break
			}
			continue
		}
		streak = 0
		rows := s.verifyFirst(ctx, batch, ans, s.now())
		err = s.storeFirst(ctx, rows)
		s.aiLines.leave(AskKindFirstMatch, keys) // after the store: the identification reads the link from here on
		if err != nil {
			return linked, err
		}
		if l := s.ledger(); l != nil {
			qs := make([]AskQuery, len(batch))
			for k, d := range batch {
				qs[k] = d.q
			}
			if err := l.AskDone(ctx, AskKindFirstMatch, qs); err != nil {
				s.cfg.Log.WarnContext(ctx, "findings: recording kept first-match checks failed", "error", err)
			}
		}
		for _, r := range rows {
			if r.outcome == FirstLinked {
				linked++
				for _, d := range devices[r.key] {
					touched[d] = true
				}
			}
		}
	}
	s.rematch(ctx, slices.Sorted(maps.Keys(touched)), "the first-match check linked its product") // the names apply now, through the match
	return linked, nil
}

// firstTake is the lines of batch the check asks about now: it takes each line's name (aiLines) and leaves one the identification of
// software holds or placed since the run began (read after the take, so a placement stored before the other job let the name go is
// seen; a linked line keeps its link, linkFirst), with the names it took.
func (s *Service) firstTake(ctx context.Context, batch []firstDue) ([]firstDue, []nameKey, error) {
	keys := make([]nameKey, len(batch))
	for i, d := range batch {
		keys[i] = d.ask.name
	}
	took := s.aiLines.take(AskKindFirstMatch, keys)
	ids, err := s.identities(ctx)
	if err != nil {
		s.aiLines.leave(AskKindFirstMatch, keys)
		return nil, nil, err
	}
	var out []firstDue
	var held, free []nameKey
	for i, d := range batch {
		switch {
		case !took[i]:
		case !d.ask.linked && ids.placed(d.ask.name):
			free = append(free, d.ask.name)
		default:
			out, held = append(out, d), append(held, d.ask.name)
		}
	}
	s.aiLines.leave(AskKindFirstMatch, free)
	return out, held, nil
}

// placed says the identification of software chose a product for name k that no person rejected: its answer is the line's, the
// first-match check asks nothing. The zero name (a line with no IdentityKey) is never placed.
func (ids *identities) placed(k nameKey) bool {
	r, ok := ids.ai[k]
	return ok && k != (nameKey{}) && r.Choice == ChoiceProduct && !ids.rejected[k][r.product().key()]
}

// firstAsks is the lines of due the ledger lets the box ask now (a line asked before is never asked again by itself); without a ledger,
// the lines the box holds no answer for.
func (s *Service) firstAsks(ctx context.Context, due []firstDue) ([]firstDue, error) {
	l := s.ledger()
	if l == nil {
		return slices.DeleteFunc(due, func(d firstDue) bool { return d.q.Have }), nil
	}
	qs := make([]AskQuery, len(due))
	for i, d := range due {
		qs[i] = d.q
	}
	states, err := l.AskStates(ctx, AskKindFirstMatch, qs)
	if err != nil {
		return nil, err
	}
	for i := range due {
		due[i].alone = states[due[i].q.Item].Alone
	}
	return slices.DeleteFunc(due, func(d firstDue) bool { return !states[d.q.Item].Due }), nil
}

// firstBatches cuts due into calls of firstMatchBatch lines, a line the ledger asks alone in a call of its own.
func firstBatches(due []firstDue) [][]firstDue {
	var out [][]firstDue
	var cur []firstDue
	for _, d := range due {
		if d.alone {
			out = append(out, []firstDue{d})
			continue
		}
		if cur = append(cur, d); len(cur) == firstMatchBatch {
			out, cur = append(out, cur), nil
		}
	}
	if len(cur) > 0 {
		out = append(out, cur)
	}
	return out
}

// verifyFirst is the rows the box keeps of the AI's answer for a batch: the name only when NVD's CPE dictionary has it, each CVE with
// what the catalogue says of it. A line the answer skipped is kept as unknown with the box's own reason, so it is not asked again.
func (s *Service) verifyFirst(ctx context.Context, batch []firstDue, ans FirstMatchAnswer, now time.Time) []firstRow {
	by := map[int]FirstMatchReading{}
	var names []cpenames.Name
	var cves []string
	for _, r := range ans.Readings {
		if _, ok := by[r.Index]; ok || r.Index < 1 || r.Index > len(batch) {
			continue
		}
		by[r.Index] = r
		if r.Vendor != "" && r.Name != "" {
			names = append(names, cpenames.Name{Vendor: r.Vendor, Product: r.Name})
		}
		for _, c := range r.CVEs {
			if ValidCVE(c) && !slices.Contains(cves, c) {
				cves = append(cves, c)
			}
		}
	}
	found := cpenames.Lookup(names)
	recs := s.firstRecords(ctx, cves)
	out := make([]firstRow, 0, len(batch))
	for k, d := range batch {
		row := firstRow{key: d.ask.key, outcome: FirstUnknown, model: clipRunes(ans.Model, 80), actv: ans.ActivityID, at: now}
		r, ok := by[k+1]
		if !ok {
			row.reason = "The AI gave no answer for this product."
			out = append(out, row)
			continue
		}
		row.reason = oneLine(r.Reason, firstMatchReasonMax)
		names := maps.Clone(d.ask.own) // the names a CVE's record may name to be this line's
		if r.Vendor != "" && r.Name != "" {
			row.said = clipRunes(r.Vendor+":"+r.Name, 301)
			n, ok := found[cpenames.Name{Vendor: strings.ToLower(r.Vendor), Product: strings.ToLower(r.Name)}]
			switch {
			case !ok:
				row.outcome = FirstNotInDictionary
			case d.ask.own[productid.NormKey(n.Vendor, n.Product)]:
				row.outcome, row.vendor, row.name = FirstCompared, n.Vendor, n.Product
			default:
				row.outcome, row.vendor, row.name = FirstLinked, clipRunes(n.Vendor, 100), clipRunes(n.Product, 200)
				names[productid.NormKey(n.Vendor, n.Product)] = true
			}
		}
		for _, c := range r.CVEs {
			if !ValidCVE(c) || slices.ContainsFunc(row.cves, func(x FirstMatchCVE) bool { return x.CVE == c }) {
				continue
			}
			row.cves = append(row.cves, FirstMatchCVE{CVE: c, State: cveStateFor(recs[c], names)})
		}
		out = append(out, row)
	}
	return out
}

// firstRecords is the catalogue's record of each CVE (the zero record when it holds none), empty when it cannot be read.
func (s *Service) firstRecords(ctx context.Context, cves []string) map[string]CVERecordText {
	if len(cves) == 0 || s.cfg.Checker == nil {
		return nil
	}
	if rr, ok := s.cfg.Checker.(RecordsReader); ok {
		if got, err := rr.Records(ctx, cves); err == nil {
			return got
		}
	}
	out := map[string]CVERecordText{}
	for _, c := range cves {
		if r, err := s.cfg.Checker.Record(ctx, c); err == nil {
			out[c] = r
		}
	}
	return out
}

// cveStateFor is what the catalogue says of a named CVE: not held, its record names one of names (productid.NormKey, either spelling of
// a kind word), or only other products.
func cveStateFor(rec CVERecordText, names map[string]bool) string {
	if rec.Description == "" && len(rec.Rows) == 0 && rec.Stamp == "" {
		return FirstCVENotHeld
	}
	for _, r := range rec.Rows {
		v, p := productid.Norm(r.Vendor), productid.Norm(r.Product)
		if names[productid.NormKey(v, p)] {
			return FirstCVEListed
		}
		for n := range names { // one maker whatever its spelling (hp, hpe), either spelling of a kind word
			nv, np, _ := strings.Cut(n, "|")
			if productid.ModelAliasMaker(nv) == productid.ModelAliasMaker(v) && productid.WithoutKind(np) == productid.WithoutKind(p) {
				return FirstCVEListed
			}
		}
	}
	return FirstCVEOtherProduct
}

// storeFirst writes the rows (one per line: a new answer replaces the last) and drops the kept identities, which carry the links.
func (s *Service) storeFirst(ctx context.Context, rows []firstRow) error {
	if len(rows) == 0 {
		return nil
	}
	err := s.write(ctx, func(tx *sql.Tx, _ time.Time, _ func(string, any)) error {
		for _, r := range rows {
			cves, err := json.Marshal(nonNilCVEs(r.cves))
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO fnd_first_check (product, line, outcome, vendor, name, said, cves, reason, model, activity_id, at)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULLIF(?, ''), ?) ON CONFLICT (product, line) DO UPDATE SET outcome = excluded.outcome,
				vendor = excluded.vendor, name = excluded.name, said = excluded.said, cves = excluded.cves, reason = excluded.reason,
				model = excluded.model, activity_id = excluded.activity_id, at = excluded.at WHERE fnd_first_check.outcome <> 'linked'`, r.key.product, r.key.line, r.outcome, r.vendor, r.name,
				r.said, string(cves), clipRunes(r.reason, 400), clipRunes(r.model, 200), clipRunes(r.actv, 96), store.FormatTS(r.at)); err != nil {
				return fmt.Errorf("findings: storing a first-match check: %w", err)
			}
		}
		return nil
	})
	names := map[string]bool{}
	for _, r := range rows {
		names[r.key.product] = true
	}
	s.idCache.dropNames(names)
	return err
}

func nonNilCVEs(xs []FirstMatchCVE) []FirstMatchCVE {
	if xs == nil {
		return []FirstMatchCVE{}
	}
	return xs
}

// FirstMatchCheck is where the first-match check of one line of a device stands, as its page shows it.
type FirstMatchCheck struct {
	// Line is the line as the device states it, Version its version.
	Line    string `json:"line"`
	Version string `json:"version"`
	// State: waiting (the AI will be asked once), asking (a call runs now), failed (the last call gave nothing the box could keep, Why says what; the box tries
	// again only as its AI module allows: NextAt, Wait, Final), or the outcome (FirstLinked, FirstCompared, FirstUnknown, FirstNotInDictionary; FirstAlreadyLinked: the AI linked
	// it to Said, but an earlier check linked the product to Name, which stays).
	State string `json:"state"`
	// Name is the NVD name kept (linked, compared), nil otherwise; Said the name the AI gave when the dictionary has none.
	Name *string `json:"name"`
	Said *string `json:"said"`
	// CVEs are the CVEs the AI named, with what the box made of each.
	CVEs []FirstMatchCVE `json:"cves"`
	// At is when the AI answered, nil while it has not.
	At *string `json:"at"`
	// Why is, on a failed line, what went wrong with the last call (FirstWhy*); nil otherwise.
	Why *string `json:"why"`
	// Wait is, on a waiting or failed line, what holds the next call now (FirstWait*: the provider's hold, today's reads, this month's
	// budget); nil when nothing but the ledger's own wait does.
	Wait *string `json:"wait"`
	// NextAt is, on a waiting or failed line, the earliest time the box asks again; nil when it asks at its next pass, when Wait has
	// no time (this month's budget), or when it does not ask by itself (Final).
	NextAt *string `json:"next_at"`
	// Final is, on a failed line, that the box does not ask again by itself: a new build, an administrator's change to the AI settings
	// (request_refused) or another AI model for the task does (ai INV-4c).
	Final bool `json:"final"`
}

// placedName is the product the identification of software chose for name k as the device page names it, NVD's CPE dictionary's
// spelling (the page says the name is NVD's), and when it was chosen; ok false when the identification placed no product, or chose a
// name the dictionary does not have (a CVE record's product key, an exploited-list entry): the page then says nothing of the line.
func placedName(ids *identities, k nameKey) (name, at string, ok bool) {
	r, have := ids.ai[k]
	if !have || !ids.placed(k) || r.Record {
		return "", "", false
	}
	want := cpenames.Name{Vendor: strings.ToLower(r.Vendor), Product: strings.ToLower(r.Product)}
	n, found := cpenames.Lookup([]cpenames.Name{want})[want]
	if !found {
		return "", "", false
	}
	return clipRunes(n.String(), 301), store.FormatTS(r.At), true
}

// Why a first-match line failed (FirstMatchCheck.Why), from the ai ledger's failure kind.
const (
	FirstWhyRefused   = "request_refused" // the AI provider refused the request the box sent (no answer)
	FirstWhyBadFormat = "bad_format"      // the answer was not in the format the box asked for
	FirstWhyUnusable  = "answer_unusable" // the answer was cut off, over a limit, declined by the model, not kept or lost
	FirstWhyHook      = "hook_refused"    // a hook stopped the question's text
	FirstWhyHooksLate = "hooks_late"      // the hooks could not finish in time (the box's side)
	FirstWhyRepeat    = "repeat_limit"    // the box's repeat limit stopped the call: nothing was sent
	FirstWhyAIFailed  = "ai_failed"       // the provider did not answer in time, or failed after it began
)

// What holds the next first-match call now (FirstMatchCheck.Wait).
const (
	FirstWaitHeld   = "provider_held" // the provider refused a background call before it answered: the calls wait (until NextAt)
	FirstWaitReads  = "reads_used"    // today's automatic reads are used (until NextAt, the next box day)
	FirstWaitShare  = "share_used"    // the identifications' share of today's reads is used (until NextAt, the next box day)
	FirstWaitBudget = "budget_paused" // this month's budget for background jobs holds them (no time)
)

// firstWhyOf is the Why of a ledger failure kind.
func firstWhyOf(fail string) string {
	switch fail {
	case "request_refused":
		return FirstWhyRefused
	case "bad_format":
		return FirstWhyBadFormat
	case "cut_off", "hook_answer", "run_limit", "model_refused", "not_kept", "lost":
		return FirstWhyUnusable
	case "hook_question":
		return FirstWhyHook
	case "hooks_late":
		return FirstWhyHooksLate
	case "repeat_limit":
		return FirstWhyRepeat
	}
	return FirstWhyAIFailed // timeout, provider
}

// firstGate is whether the automatic first-match check can ask now, and if not, why and until when.
type firstGate struct {
	off   bool      // no AI can run it, or the automatic reading is off: a line not checked yet is not shown
	wait  string    // FirstWait*, "" when the check may ask now
	until time.Time // until when wait holds; zero with a wait: no time can be promised
}

// firstGateNow reads the first-match check's gate (firstGateOf).
func (s *Service) firstGateNow(ctx context.Context, now time.Time) firstGate {
	if s.firstChecker() == nil || s.cfg.Checker == nil || s.cfg.Checker.Ready(ctx) != nil {
		return firstGate{off: true}
	}
	return firstGateOf(s.cfg.Checker.Budget(ctx), now)
}

// firstGateOf is the gate the read budget b sets at now: of every hold, the one that ends last (today's reads or their share until the
// next box day, the provider's hold until its end), and this month's budget, which has no end to promise, over any of them.
func firstGateOf(b ReadBudget, now time.Time) firstGate {
	if !b.Auto {
		return firstGate{off: true}
	}
	if b.IdentifyReached && !b.IdentifyBack.After(now) {
		return firstGate{wait: FirstWaitBudget}
	}
	var g firstGate
	if b.IdentifyReached {
		g.wait, g.until = FirstWaitShare, b.IdentifyBack
		if b.DailyUsed {
			g.wait = FirstWaitReads
		}
	}
	if b.IdentifyHeld.After(now) && b.IdentifyHeld.After(g.until) {
		g.wait, g.until = FirstWaitHeld, b.IdentifyHeld
	}
	return g
}

// firstPending fills c, a line the box holds no answer for, from its ledger state st and the gate g: asking while a call runs; failed
// with why and when it is asked again when its last call failed, else waiting with what holds it. The time is the latest of the
// ledger's own wait and the gate's, and none when the gate has no end (this month's budget). The state is the question's, shared by
// every device with the line's product and release line (firstKey): a device that joins a line that failed for another device reads
// the same failure, which is the box's word on the question it would ask for it too. ok false: not shown.
func firstPending(c *FirstMatchCheck, st AskState, g firstGate, now time.Time) bool {
	if g.off {
		return false // no AI can be asked: the check is skipped, and nothing is said
	}
	if st.Asking {
		c.State = FirstAsking
		return true
	}
	var next time.Time
	if st.Fail != "" {
		c.State, c.Why = "failed", optional(firstWhyOf(st.Fail))
		switch {
		case st.Final:
			c.Final = true
			return true
		case st.Until.After(now):
			next = st.Until // the ledger's own wait after the failure
		}
	}
	switch {
	case g.wait != "" && g.until.IsZero():
		c.Wait, next = optional(g.wait), time.Time{} // no end to promise
	case g.wait != "" && (next.IsZero() || g.until.After(next)):
		c.Wait, next = optional(g.wait), g.until
	}
	if !next.IsZero() {
		c.NextAt = optional(store.FormatTS(next))
	}
	return true
}

// FirstMatchChecks is the first-match check of each line of device id the last match left with no CVE: what the AI said and the box
// kept, waiting while it has not been asked, failed when its last call gave nothing to keep, with why and when it is asked again
// (firstPending). Empty when the device has no such line, and for a line not checked yet while no AI can run it or the automatic
// reading is off (the check is skipped then).
func (s *Service) FirstMatchChecks(ctx context.Context, id string) ([]FirstMatchCheck, error) {
	asks := s.covers.firstsOf(id)
	out := []FirstMatchCheck{}
	if len(asks) == 0 {
		return out, nil
	}
	// a line the data relates to a CVE (a stored pair state, M-14s) has its count on the page: a note that only says no CVE matched it
	// would contradict that, so the page shows none for it; a note that says which name the AI linked the line to stays. What the AI
	// is asked about stays as it is: this only chooses what the page shows.
	paired, err := pairedLines(ctx, s.rd(ctx), id)
	if err != nil {
		return nil, err
	}
	stored, err := s.firstChecks(ctx, s.rd(ctx))
	if err != nil {
		return nil, err
	}
	var states map[string]AskState
	if l := s.ledger(); l != nil {
		var qs []AskQuery
		for _, a := range asks {
			if _, ok := stored[a.key]; !ok && !a.placed {
				qs = append(qs, AskQuery{Item: a.key.item(), Print: firstPrint, Have: false})
			}
		}
		if len(qs) > 0 {
			if states, err = l.AskStates(ctx, AskKindFirstMatch, qs); err != nil {
				return nil, err
			}
		}
	}
	now := s.now()
	gate := s.firstGateNow(ctx, now)
	ids, err := s.identities(ctx)
	if err != nil {
		return nil, err
	}
	for _, a := range asks {
		c := FirstMatchCheck{Line: strings.TrimSpace(cmpNonEmpty(a.display, strings.TrimSpace(a.maker+" "+a.product))), Version: a.version, CVEs: []FirstMatchCVE{}}
		r, ok := stored[a.key]
		switch {
		case a.placed: // the identification of software chose its product, which the match uses: that is what the AI linked it to
			n, at, ok := placedName(ids, a.name)
			if !ok {
				continue
			}
			c.State, c.Name, c.At = FirstLinked, &n, &at
		case ok:
			c.State, c.CVEs = r.outcome, nonNilCVEs(r.cves)
			at := store.FormatTS(r.at)
			c.At = &at
			if r.name != "" {
				n := r.vendor + ":" + r.name
				c.Name = &n
			}
			if r.outcome == FirstNotInDictionary && r.said != "" {
				said := r.said
				c.Said = &said
			}
			if l, ok := ids.links[a.key.product]; ok && r.outcome == FirstLinked && (l.vendor != r.vendor || l.name != r.name) { // another name is the product's
				said, kept := r.vendor+":"+r.name, l.vendor+":"+l.name
				c.State, c.Name, c.Said = FirstAlreadyLinked, &kept, &said
			}
		default:
			c.State = "waiting"
			if !firstPending(&c, states[a.key.item()], gate, now) {
				continue
			}
		}
		if paired[a.line] && c.State != FirstLinked && c.State != FirstAlreadyLinked {
			continue
		}
		out = append(out, c)
	}
	return out, nil
}

// pairedLines is the stored lines of device id with at least one stored pair state (fnd_verdict).
func pairedLines(ctx context.Context, q querier, id string) (map[string]bool, error) {
	rows, err := q.QueryContext(ctx, `SELECT DISTINCT software_id FROM fnd_verdict WHERE asset_id = ?`, id)
	if err != nil {
		return nil, fmt.Errorf("findings: reading the lines with stored pair states: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]bool{}
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			return nil, fmt.Errorf("findings: reading the lines with stored pair states: %w", err)
		}
		out[line] = true
	}
	return out, rows.Err()
}
