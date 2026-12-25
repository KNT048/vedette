package findings

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/pagetext"
	"github.com/knt048/vedette/core/productid"
	"github.com/knt048/vedette/core/store"
)

// Checking possible findings, the app first. A person starts one check (POST /findings/possible/check); it runs in the background over
// the possible CVEs that have a check identity and no stored check, at most possibleCheckMax of them, one CVE at a time:
//
//  1. the box's own data already ran (the match pass made the question because it decided nothing);
//  2. the box fetches the CVE's reference pages (https, chosen by their tags) and reads them itself (readAdvisory): a CSAF or OpenVEX
//     status the closing gate proves for this product and version, or a stated affected range (a vendor's plain text only opens), is the
//     box's own verdict (decided by advisory), applied by the next match like any range data, with the statement quoted;
//  3. only what that leaves undecided goes to the AI (PossibleChecker.Propose): its verdict is a proposal a person confirms or rejects,
//     rated confident (its quote is in the page word for word and names a range of the version's line) or likely (the rest); unsure
//     decides nothing and keeps the AI's reason.
//
// Each check is stored once per evidence identity (fnd_possible_check) with how it was decided, and the CVE's undecided reason and
// blocking evidence when it stays undecided. A check that failed (no answer, a budget, the provider) stores nothing here: the ai
// module's ledger keeps the failure and when the line may be asked again.

// possibleCheckMax is the most evidence identities a person's check takes at once.
const (
	possibleCheckMax   = 40
	possibleCheckItems = 10 // the most products of one CVE in one AI call
)

// PossibleChecker is what a check of possible findings needs from outside findings (the binary's adapter over feeds and the ai module).
// nil: no check (the AI module is off).
type PossibleChecker interface {
	// Ready is nil when a check can run; else an error a person can read (no AI profile, the skill off).
	Ready(ctx context.Context) error
	// Record is the CVE's description and its references as the catalogue holds them.
	Record(ctx context.Context, cve string) (CVERecordText, error)
	// Fetch reads public reference pages over HTTPS (the box's own requests, no AI).
	Fetch(ctx context.Context, urls []string) []FetchedPage
	// VendorDomains is the registrable domains the CVE Program's CNA list gives for these vendors' own CNAs (feeds' VendorDomains):
	// where a product vendor's own CSAF or OpenVEX document may come from (ownDocument). Empty when the list holds none of them.
	VendorDomains(ctx context.Context, vendors []string) ([]string, error)
	// Research asks the customer's AI to research one CVE for one release line (P-12: the research job, its quick and strong
	// profiles, its mode and budget; actor SystemUser is the automatic research, held to the daily number of automatic AI calls and its
	// share of the month's tokens).
	Research(ctx context.Context, actor string, req ResearchRequest) (ResearchAnswer, error)
	// Budget is how the automatic reading stands: switched on or off in the AI settings, and whether its reads are used up for now.
	Budget(ctx context.Context) ReadBudget
}

// ReadBudget is how the automatic reading of advisories stands (the AI settings).
type ReadBudget struct {
	Auto bool // it runs by itself after a match pass
	// Reached: today's reads for the reading and the research (what the identifications' pending calls leave of them), or this
	// month's tokens for background jobs, are used up
	Reached bool
	// IdentifyReached: today's reads, the identifications' share of them, or this month's tokens for background jobs are used up (the
	// automatic identification of software waits)
	IdentifyReached bool
	// IdentifyBack is, while IdentifyReached by today's reads (not this month's tokens), when they come back: the start of the next box
	// day; zero otherwise.
	IdentifyBack time.Time
	// DailyUsed is, with IdentifyBack, that today's reads are all used, not only the identifications' share of them.
	DailyUsed bool
	// IdentifyHeld is until when the identifications' background calls wait because their AI provider refused the last one before it
	// answered (the ai module's provider hold); zero when none.
	IdentifyHeld time.Time
	// ResearchReached: the research share of this month's budget is used up (the research waits; the cause is ai_budget)
	ResearchReached bool
	// OldBefore: a CVE published before it is researched from the box's own data only, never on the web (the AI setting; zero: none
	// is). A line of such a CVE whose research by an earlier version went to the web is researched once more under the rule.
	OldBefore time.Time
}

// CheckStop is a Propose error that stops the whole check (the AI unavailable, this month's budget reached): Reason is the sentence
// a person reads. RetryAfter, when set, is when the AI can be asked again (the automatic research's share of the hour): the research
// worker rests that long instead of researchPause when it is shorter. DailyReads is set when today's automatic reads, or the
// identifications' share of them, ran out: the work left is still pending (Identifier.ReportPending), unlike a stop for an AI that
// cannot run.
type CheckStop struct {
	Reason     string
	RetryAfter time.Duration
	DailyReads bool
}

func (e *CheckStop) Error() string { return e.Reason }

// ItemRefused is a Propose error about the items of that one call only (a hook stopped its text, the answer was not usable, a safety
// limit of the ai module stopped that call's input, or its question was asked before): the check goes on with the next item, and the
// ai module's ledger keeps when these items are asked again, so one item that cannot be read is never first again at every run. Reason is the sentence a person reads. Systemic is set when the provider's answer was not usable
// (outside the schema, cut off): that may be the model rather than the item, so such calls count toward aiFailStreak too; a hook's
// refusal is about the item's own text and does not.
type ItemRefused struct {
	Reason     string
	RetryAfter time.Duration
	Systemic   bool
}

func (e *ItemRefused) Error() string { return e.Reason }

// A call that failed for a reason Propose did not name (the provider answered an error or timed out, the hooks could not finish in
// time) leaves its items to the ai module's ledger, which keeps when they are asked again. aiFailStreak such calls in a row, or
// answers that could not be used (ItemRefused Systemic), with no answer between, mean the AI is not answering at all: the run stops
// there instead of failing every item that is left. The identification of software keeps the same streak.
const aiFailStreak = 3

// pageBytes is the bytes of the pages as received.
func pageBytes(pages []FetchedPage) int {
	n := 0
	for _, p := range pages {
		n += p.Bytes
	}
	return n
}

// unitsOf is how many units the lines hold.
func unitsOf(lines []lineAsk) int {
	n := 0
	for _, l := range lines {
		n += len(l.units)
	}
	return n
}

// CVERecordText is the public text of a CVE's record: its description, the CNA's solution, the affected rows of every product it names
// and its references.
type CVERecordText struct {
	Description string
	Solution    string // the CNA's solution text, "" when none
	Workaround  string // the CNA's workaround text, "" when none
	Kept        bool   // the reporting window keeps the CVE whatever its age: an exploited list, an exploited signal, an alert here, a recent public exploit
	Read        bool   // the CNA's record was read: "" in Solution and Workaround says it gives none (false: only NVD's copy is held)
	Rows        []RecordRow
	Refs        []RefLink
	// Stamp is the record's stamp as the catalogue holds it now (feeds.RecordStamps); "" when unknown. A research reads the record as
	// it is now, so its reading is keyed by this stamp, whatever stamp a question's older match carries.
	Stamp string
	// Modified is the CVE record's own dateUpdated as the catalogue holds it (not NVD's lastModified, which moves for NVD-only reasons);
	// zero when the box has not read the CVE record. A shared research item older than it is not used (community.go).
	Modified time.Time
	// Published is the day the CVE was published (zero when unknown): a line first released after it came after every fix the vendor
	// had stated (releasedAfterFix).
	Published time.Time
}

// RecordRow is one affected row of a CVE record as a person reads it, with the product it is about (the record's words).
type RecordRow struct {
	Vendor, Product string
	Edition         string // the edition the row's CPE pins (sw_edition, "esr"), "" when none
	// NotEditions: the row's CPE writes no edition ("-", CPE 2.3's NA) while other rows of its product pin these: the row is about the
	// build of none of them ("acme widget (edition not esr)"). Empty otherwise.
	NotEditions []string
	Text        string // "acme widget (edition esr): affected from 3.0 before 3.4.2 [nvd]"
	// Origin is who wrote the row (nvd, cna, adp), VendorCNA that the record's writer is the row's vendor (its list is the vendor's own
	// word), DefaultStatus the record's word on an unlisted version (affected, unaffected, unknown; "" for NVD's rows): the research's
	// digest says them.
	Origin, DefaultStatus string
	VendorCNA             bool
}

// forEdition says the row may speak for a build of edition (a CPE sw_edition, "" when unknown): it pins no edition, or that one, and is
// not about the build of no edition beside it. A row about another build of the product is that build's statement.
func (r RecordRow) forEdition(edition string) bool {
	e := strings.ToLower(strings.TrimSpace(edition))
	if e == "" {
		return true
	}
	if r.Edition != "" {
		return strings.EqualFold(r.Edition, e)
	}
	return !slices.ContainsFunc(r.NotEditions, func(n string) bool { return strings.EqualFold(n, e) })
}

// recordRowsMax is the most rows of the record one reading sends (the item's own product first).
const recordRowsMax = 40

// readRecordRows is the record's rows the AI reads for the product: its own rows first, then every other product's, at most recordRowsMax;
// the rows the match read for the question when the record gave none.
func readRecordRows(rec CVERecordText, product string, q Question) []string {
	if len(rec.Rows) == 0 {
		return q.undecidedRows()
	}
	vendor, name, _ := strings.Cut(product, "|")
	own := func(r RecordRow) bool {
		return productid.SameName(r.Vendor, r.Product, vendor, name)
	}
	var mine, others []string
	for _, r := range rec.Rows {
		if t := strings.TrimSpace(r.Text); t != "" {
			if own(r) {
				mine = append(mine, t)
			} else {
				others = append(others, t)
			}
		}
	}
	out := append(mine, others...)
	return out[:min(len(out), recordRowsMax)]
}

// ownRowOnLine says a row of the record about product names a release of release line ("115.13" or "115.13.0" for line 115): an inference
// from another product's line N stands only while the record says nothing of this product's own line N.
func ownRowOnLine(rec CVERecordText, product, line string) bool {
	if line == "" {
		return false
	}
	vendor, name, _ := strings.Cut(product, "|")
	for _, r := range rec.Rows {
		if !productid.SameName(r.Vendor, r.Product, vendor, name) {
			continue
		}
		for _, tok := range reVersionToken.FindAllString(r.Text, -1) {
			if tok == line || dottedPrefix(line, tok) {
				return true
			}
		}
	}
	return false
}

// otherProductsRow is the product ("vendor product") of the record's row that quote is from, when that row is another product's, or
// this product's about another build than the item's edition (RecordRow.forEdition; then with the row's edition words: "vendor product
// (edition not esr)"), and the quote is in no row that may speak for the item, nor in the description or the solution: an answer
// relying on it reads another product's or build's statement, so it is an inference whatever the answer says (its bounds are that
// product's releases). edition is the item's (ProposeItem.Edition), "" when unknown. "" otherwise.
func otherProductsRow(rec CVERecordText, product, quote, edition string) string {
	if quoteFound(quote, rec.Description) || quoteFound(quote, rec.Solution) {
		return ""
	}
	vendor, name, _ := strings.Cut(product, "|")
	from := ""
	for _, r := range rec.Rows {
		if !quoteFound(quote, r.Text) {
			continue
		}
		label := strings.TrimSpace(r.Vendor + " " + r.Product)
		if productid.SameName(r.Vendor, r.Product, vendor, name) {
			if r.forEdition(edition) {
				return ""
			}
			if r.Edition != "" {
				label += " (edition " + strings.ToLower(r.Edition) + ")"
			} else {
				label += " (edition not " + strings.ToLower(strings.Join(r.NotEditions, " or ")) + ")"
			}
		}
		if from == "" {
			from = label
		}
	}
	return from
}

// unpairedBound names the other product of the record a release of the answer belongs to, when the quote names another product of the
// record: a bound the answer gives, the "before X" on the version's own train the quote states (its fix), and the version or line the
// quote names are this product's only when, at every place the quote names them, the nearest product name before it is this product's
// ("fixed in Browser ESR 115.42 and Mail 140.17": 115.42 is the browser's). A name inside a longer one is the longer one's ("Mail" in
// "Mail Server", "Mail-Server" or "MailServer"); a name is this product's for the vendor's same product or its edition ("Browser
// ESR"). A bound the quote does not hold is not this product's either. "" when the quote names no other product of the record, or every
// release it pairs is this product's.
func unpairedBound(rec CVERecordText, id CheckID, v ProposeVerdict) string {
	quote := strings.ToLower(oneLine(v.Quote, 400))
	vendor, name, _ := strings.Cut(id.Product, "|")
	own := func(rv, rp string) bool {
		p, n := productid.Norm(rp), productid.Norm(name)
		return productid.Norm(rv) == productid.Norm(vendor) && (p == n || strings.HasPrefix(p, n) && releaseWord[p[len(n):]])
	}
	type named struct {
		start, end int
		own        bool
		label      string
	}
	var found []named
	add := func(rv, rp string) {
		words := strings.FieldsFunc(strings.ToLower(rp), func(r rune) bool { return (r < 'a' || r > 'z') && (r < '0' || r > '9') })
		if len(strings.Join(words, "")) < 2 {
			return
		}
		for i, w := range words {
			words[i] = regexp.QuoteMeta(w)
		}
		re := regexp.MustCompile(`(?:^|[^a-z0-9])(` + strings.Join(words, `[\s_.\-]{0,2}`) + `)(?:$|[^a-z0-9])`)
		for _, m := range re.FindAllStringSubmatchIndex(quote, -1) {
			found = append(found, named{start: m[2], end: m[3], own: own(rv, rp), label: strings.TrimSpace(rv + " " + rp)})
		}
	}
	add(vendor, name)
	for _, r := range rec.Rows {
		add(r.Vendor, r.Product)
	}
	var names []named // a name inside a longer name of the quote is that longer name's
	other := ""
	for _, n := range found {
		if slices.ContainsFunc(found, func(o named) bool { return o.start <= n.start && o.end >= n.end && o.end-o.start > n.end-n.start }) {
			continue
		}
		names = append(names, n)
		if !n.own && other == "" {
			other = n.label
		}
	}
	if other == "" {
		return ""
	}
	pairedOwn := func(at int) string { // "" when the nearest name before at is this product's, else the product it is paired with
		var near *named
		for i := range names {
			n := &names[i]
			if n.end > at {
				continue
			}
			if near == nil || n.start > near.start || n.start == near.start && n.end > near.end {
				near = n
			}
		}
		switch {
		case near == nil:
			return other
		case !near.own:
			return near.label
		}
		return ""
	}
	bounds := []string{v.Introduced, v.FixedIn, v.LastAffected}
	for _, m := range reBefore.FindAllStringSubmatch(v.Quote, -1) {
		if x := strings.TrimRight(m[1], "."); onFixTrain(x, id.Version) {
			bounds = append(bounds, x)
		}
	}
	for i, b := range append(bounds, id.Version, id.Line, v.Line) {
		b = strings.ToLower(strings.TrimSpace(b))
		if b == "" {
			continue
		}
		at := tokenIndexes(quote, b)
		if len(at) == 0 && i < len(bounds) {
			return other // a bound the quote does not hold
		}
		for _, a := range at {
			if p := pairedOwn(a); p != "" {
				return p
			}
		}
	}
	return ""
}

// tokenIndexes are the places text (lower case) names tok as a whole version (namesToken): not inside a longer version, a sentence's
// last period may follow it.
func tokenIndexes(text, tok string) []int {
	word := func(c byte) bool { return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' }
	var out []int
	for from := 0; tok != ""; {
		i := strings.Index(text[from:], tok)
		if i < 0 {
			break
		}
		at, end := from+i, from+i+len(tok)
		from = at + 1
		if at > 0 && (word(text[at-1]) || text[at-1] == '.') {
			continue
		}
		if end < len(text) && (word(text[end]) || text[end] == '.' && end+1 < len(text) && word(text[end+1])) {
			continue
		}
		out = append(out, at)
	}
	return out
}

// recordText is the text of the record the AI reads as data block 0 and its quotes are looked up in: the description, the solution and
// the rows, one per line.
func recordText(rec CVERecordText, rows []string) string {
	parts := []string{strings.TrimSpace(rec.Description)}
	if s := strings.TrimSpace(rec.Solution); s != "" {
		parts = append(parts, s)
	}
	parts = append(parts, rows...)
	return strings.TrimSpace(strings.Join(parts, "\n"))
}

// RefLink is one reference of a CVE record with its tags ("Vendor Advisory", "Patch").
type RefLink struct {
	URL  string
	Tags []string
}

// FetchedPage is one reference page as the box read it (Status ok, failed or skipped, with a note).
type FetchedPage struct {
	URL, Title, Status, Note, Text string
	// Final is the address the page was read from, after redirects ("" when not known: the same as URL). A document is the vendor's
	// own only when both addresses are on the vendor's domain (documentVerdict), and a page a shared item points to is not read when it
	// leaves its host (sharedPage).
	Final string
	JSON  bool
	// Blocks is the page as headings, paragraphs and table rows (pagetext): what excerpts are cut from. Bytes: its body as received.
	Blocks []pagetext.Block
	Bytes  int
	// Vendor says the page is the vendor's own advisory: its reference is tagged vendor-advisory or it is on the vendor's host
	// (vendorHost). Only such a page may settle "not affected"; findings sets it from the CVE record.
	Vendor bool
	// Empty says the page answered but has no advisory text (emptyPages): fetching it again gives the same.
	Empty bool
}

// ProposeItem is one product version of a CVE the AI is asked about (no device data). Edition is the build's edition as a CPE
// sw_edition when the box knows it and the record's rows pin editions ("esr"), "" otherwise.
type ProposeItem struct {
	Index                                   int
	Vendor, Product, Version, Line, Edition string
	// Shown is the names the devices show the installed software by ("Java 8 Update 491"), those naming its vendor or product only
	// (shownNames): the AI maps the version to the vendor's labels with them.
	Shown []string
}

// ProposeRequest is one AI call: the CVE's public record and pages, and the items.
type ProposeRequest struct {
	CVE, Description string
	Rows             []string
	Items            []ProposeItem
	Pages            []FetchedPage
}

// ProposeVerdict is the AI's answer for one item: the vendor's statement for the item's release line.
type ProposeVerdict struct {
	Index                             int
	Status                            string // affected, fixed, not_affected or unsure
	Introduced, FixedIn, LastAffected string // the bounds the AI read ("" when none)
	Line                              string // the release line as the statement names it
	Reason, Quote                     string
	Source                            int // 1-based page index, 0 for the record
	// InferredFrom names the other product of the record whose release line the answer infers this one's from ("" when the text states
	// it for this product): such an answer may only say "affected" (readingOfAnswer).
	InferredFrom string
}

// ProposeAnswer is the answer of one AI call.
type ProposeAnswer struct {
	Verdicts                   []ProposeVerdict
	Model, Profile, ActivityID string
}

// CheckRun is contract.ts PossibleCheckRun: how the last check stands.
type CheckRun struct {
	Running   bool `json:"running"`
	Total     int  `json:"total"`
	Done      int  `json:"done"`
	Advisory  int  `json:"advisory"`  // decided by the box from a vendor's advisory
	Proposals int  `json:"proposals"` // AI proposals made (a reading of an exploited CVE as not affected, which a person confirms)
	Readings  int  `json:"readings"`  // AI readings of a vendor's statement stored (one per release line)
	Undecided int  `json:"undecided"` // checked, still undecided
	Failed    int  `json:"failed"`    // not checked: a fetch or AI call failed (asked again by the next check)
	// LinesTotal is the release lines of the check's CVEs, LinesDone those with an answer: read before this check (an AI's reading that
	// stands) or by it. A pass that stopped leaves the rest to the next one, which counts the same lines again.
	LinesTotal int     `json:"lines_total"`
	LinesDone  int     `json:"lines_done"`
	Stopped    *string `json:"stopped"` // why the check stopped before the end (a budget, the AI unavailable); nil otherwise
	By         string  `json:"by"`
	StartedAt  string  `json:"started_at"`
	FinishedAt *string `json:"finished_at"`
}

// checkState is the service's one check at a time.
type checkState struct {
	mu     sync.Mutex
	run    *CheckRun
	unread map[string]time.Time // check keys whose pages could not be read, when (the next check tries again)
	rq     researchQueue        // the research worker's queue (researchqueue.go)
	// adopted: adoptStanding ran since the start (dueUnits)
	adopted atomic.Bool
	// lines is the release lines of the last dueUnits and how many have an answer (CheckRun.LinesTotal, LinesDone)
	lines struct{ total, done int }
	// due is the lines a finding the AI's reading opened stands on whose reading is due again (the record changed, or the page was not
	// fetched for statementRecheck): they have no question, so the match notes them here for the next check (noteReadingDue).
	due map[string]checkUnit
	// lastFail is the last AI call of a check that failed, when and the box's sentence for it (CheckStatus shows it): the items wait
	// for their retry, and without it a person would only see the check "running"
	lastFail *CheckFailure
}

// CheckFailure is the last failed AI call of the checks as the check's state shows it.
type CheckFailure struct {
	At     string `json:"at"`
	Reason string `json:"reason"`
}

// noteReadingDue notes that the reading behind the finding of question q is due again (called by the match).
func (s *Service) noteReadingDue(q Question) {
	if q.CheckKey == "" || q.Detail.Check == nil {
		return
	}
	s.check.mu.Lock()
	defer s.check.mu.Unlock()
	if s.check.due == nil {
		s.check.due = map[string]checkUnit{}
	}
	u, ok := s.check.due[q.CheckKey]
	if !ok {
		u = checkUnit{key: q.CheckKey, cve: q.CVE, id: *q.Detail.Check, q: q}
	}
	if !slices.Contains(u.devs, q.AssetID) {
		u.devs = append(u.devs, q.AssetID)
	}
	s.check.due[q.CheckKey] = u
}

// unitsToCheck is what a check reads: the checkable possible items, and the lines of findings the AI's reading opened whose reading is
// due again (left in check.due until a check reads them: runPossibleCheck).
func (s *Service) unitsToCheck(ctx context.Context, items []PossibleItem) []checkUnit {
	units := checkUnits(items, s.scoresOf(ctx, items))
	s.byLineAge(ctx, units)
	s.check.mu.Lock()
	due := maps.Clone(s.check.due) // a line leaves check.due only once a check read it (runPossibleCheck)
	s.check.mu.Unlock()
	have := map[string]bool{}
	for _, u := range units {
		have[u.key] = true
	}
	var extra []checkUnit
	for _, k := range slices.Sorted(mapsKeys(due)) {
		if !have[k] {
			extra = append(extra, due[k])
		}
	}
	slices.SortStableFunc(extra, func(a, b checkUnit) int { return strings.Compare(a.cve, b.cve) })
	s.byLineAge(ctx, extra)
	return append(units, extra...) // a finding is open already: the possible CVEs come first
}

// cveLine is a release line of a CVE as a check counts it (CheckRun.LinesTotal).
func cveLine(cve string, id CheckID) string { return cve + "\x1f" + id.Product + "\x1f" + id.Line }

// lineCount is the release lines of the possible items the AI may research (and of the units, the lines of findings it opened whose
// reading is due again), and how many of them have an answer: no item on the line is due for a check, or its reading stands (byLineAge).
// The lines a pass leaves (a failed call, a stop, the box stopping) are counted again by the next pass, so the count goes on across them.
func lineCount(items []PossibleItem, units []checkUnit) (total, done int) {
	answered := map[string]bool{}
	for _, it := range items {
		if it.Question.CheckKey == "" || it.Question.Detail.Check == nil || !checkable(it.Question) || it.Deferred != nil || it.SupportEnded != nil {
			continue // a deferred row is not researched (checkUnits)
		}
		k := cveLine(it.CVE, *it.Question.Detail.Check)
		if _, ok := answered[k]; !ok {
			answered[k] = true
		}
		if it.Checkable() {
			answered[k] = false
		}
	}
	for _, u := range units {
		k := cveLine(u.cve, u.id)
		answered[k] = answered[k] || u.answered
	}
	for _, ok := range answered {
		if ok {
			done++
		}
	}
	return len(answered), done
}

// byLineAge notes whether each unit's line has an answer that stands (an AI's reading that is not due for research) and orders the
// units by CVE, the CVE whose line waits longest first: a line with no such answer, then the oldest look at one (asked or found
// unchanged). A pass after one that stopped so goes on with the lines it left, instead of walking the lines it read. The order of checkUnits (exploited, then CVSS) holds among CVEs that wait alike; a CVE's units stay together.
func (s *Service) byLineAge(ctx context.Context, units []checkUnit) {
	if len(units) == 0 {
		return
	}
	cves := make([]string, 0, len(units))
	for _, u := range units {
		cves = append(cves, u.cve)
	}
	sts, err := statementsOf(ctx, s.rd(ctx), uniqueIDs(cves))
	if err != nil {
		s.cfg.Log.WarnContext(ctx, "findings: reading the AI's readings to order a check failed", "error", err)
		return
	}
	oldest := map[string]time.Time{} // per CVE: the oldest look at one of its lines; zero = a line has no answer
	for i := range units {
		u := &units[i]
		r := readingFor(sts, u.cve, u.id)
		last := r.newest()
		if last != nil && last.Line != u.id.Line {
			last = r.rejected // as linesToAsk: another line's reading that covers this one is not this line's own
		}
		var at time.Time
		if u.answered = last != nil && !last.toResearch(); u.answered {
			at = last.AskedAt
			if last.SeenAt.After(at) {
				at = last.SeenAt
			}
		}
		if o, ok := oldest[u.cve]; !ok || at.Before(o) {
			oldest[u.cve] = at
		}
	}
	slices.SortStableFunc(units, func(a, b checkUnit) int { return oldest[a.cve].Compare(oldest[b.cve]) })
}

// unreadKeys is the check keys whose pages the last check could not read.
func (s *Service) unreadKeys() map[string]bool {
	s.check.mu.Lock()
	defer s.check.mu.Unlock()
	out := make(map[string]bool, len(s.check.unread))
	for k := range s.check.unread {
		out[k] = true
	}
	return out
}

func (s *Service) markUnread(keys []string, unread bool, now time.Time) {
	s.check.mu.Lock()
	defer s.check.mu.Unlock()
	if s.check.unread == nil {
		s.check.unread = map[string]time.Time{}
	}
	for _, k := range keys {
		if unread {
			s.check.unread[k] = now
		} else {
			delete(s.check.unread, k)
		}
	}
}

// Why the automatic reading leaves an item for now (Held.Reason), a closed list a person reads as a label (never the provider's words).
const (
	HeldHookRefused    = "hook_refused"    // a hook stopped the text of its call
	HeldRequestRefused = "request_refused" // the AI provider refused the request the box sent (tried again later, and after an update)
	HeldAnswerUnusable = "answer_unusable" // the AI's answer was outside the format or cut off
	HeldAIFailed       = "ai_failed"       // the AI provider failed, or the hooks could not finish in time
)

// HeldReasons is the closed list of Held.Reason.
var HeldReasons = []string{HeldHookRefused, HeldRequestRefused, HeldAnswerUnusable, HeldAIFailed}

// Held is until when the automatic reading leaves an item, and why (one of HeldReasons); a zero Until: until a person checks it (the
// ledger's final failure).
type Held struct {
	Until  time.Time
	Reason string
}

// ReadState is how the AI's reading stands now, as PossibleCause reads it.
func (s *Service) ReadState(ctx context.Context) ReadState {
	if s.cfg.Checker == nil || s.cfg.Checker.Ready(ctx) != nil {
		return ReadState{}
	}
	b := s.cfg.Checker.Budget(ctx)
	return ReadState{Ready: true, Auto: b.Auto, BudgetReached: b.Reached || b.ResearchReached}
}

// The API errors of a check.
var (
	ErrCheckUnavailable = &APIError{"ai_unavailable", 409, "Checking possible findings needs the AI assistant with an AI model for explaining findings (Settings, AI)."}
	ErrNothingToCheck   = &APIError{"nothing_to_check", 409, "Every possible finding was checked already; a new check runs when a version or a CVE record changes."}
	ErrNoProposal       = &APIError{"not_found", 404, "No such proposal: it was answered, rejected or the evidence changed."}
	ErrProposalPerRow   = &APIError{"invalid", 400, "An exploited CVE proposed not affected is confirmed one by one, after reading its sources."}
	ErrNeedsAdmin       = &APIError{"forbidden", 403, "Recording a CVE as affected on your word needs an administrator."}
)

// SetChecker sets the door a check of possible findings goes through (the binary sets it once while wiring, before serving).
func (s *Service) SetChecker(c PossibleChecker) { s.cfg.Checker = c }

// CheckStatus is how the last check stands (nil when none ran since the box started), with whether a check can run now.
func (s *Service) CheckStatus(ctx context.Context) (run *CheckRun, ready error) {
	st := s.CheckState(ctx)
	return st.Run, st.Ready
}

// CheckHealth is what the check's state adds for a person: the last failed AI call and until when the research worker rests after a stop.
// Shown only; it decides nothing.
type CheckHealth struct {
	LastFailure *CheckFailure // nil when no AI call of a check failed since the box started
	PausedUntil *string       // the worker rests until then (a stop: failed calls in a row, a budget); nil when it does not
}

// CheckStateView is CheckStatus with CheckHealth.
type CheckStateView struct {
	Run   *CheckRun
	Ready error
	CheckHealth
}

// CheckState is the check's state for GET /findings/possible/check.
func (s *Service) CheckState(ctx context.Context) CheckStateView {
	var out CheckStateView
	s.check.mu.Lock()
	if s.check.run != nil {
		c := *s.check.run
		out.Run = &c
	}
	if f := s.check.lastFail; f != nil {
		c := *f
		out.LastFailure = &c
	}
	if p := s.check.rq.pause; p.After(s.now()) {
		at := store.FormatTS(p)
		out.PausedUntil = &at
	}
	s.check.mu.Unlock()
	out.Ready = s.checkReady(ctx)
	return out
}

// checkReady is why a check cannot run now; nil when it can.
func (s *Service) checkReady(ctx context.Context) error {
	if s.cfg.Checker == nil {
		return ErrCheckUnavailable
	}
	if err := s.cfg.Checker.Ready(ctx); err != nil {
		return &APIError{"ai_unavailable", 409, err.Error()}
	}
	return nil
}

// checkUnit is one evidence identity a check reads, with the items (devices) that share it.
type checkUnit struct {
	key  string
	cve  string
	id   CheckID
	q    Question // one of its questions (for the software's name and the undecided reason the match gave)
	devs []string
	// answered: the unit's line has an AI's reading that stands (byLineAge), counted in CheckRun.LinesDone from the start
	answered bool
}

// StartPossibleCheck queues a person's check of the possible CVEs (of one device when device is set) in front of the research worker's
// queue, their retry times cleared, and returns the check's state. The worker checks them at once, beside what is due; CheckStatus
// follows it.
func (s *Service) StartPossibleCheck(ctx context.Context, device, actor string) (CheckRun, error) {
	if err := ValidUser(actor); err != nil {
		return CheckRun{}, err
	}
	if _, err := s.CheckStatus(ctx); err != nil {
		return CheckRun{}, err
	}
	items, err := s.possibleItems(ctx, device)
	if err != nil {
		return CheckRun{}, err
	}
	units := s.unitsToCheck(ctx, s.researchItems(ctx, items))
	if len(units) == 0 {
		return CheckRun{}, ErrNothingToCheck
	}
	if len(units) > possibleCheckMax {
		units = units[:possibleCheckMax]
	}
	return s.push(units, actor), nil
}

// queuedRunLocked is the check's state after a person queued n units: the running pass, or a new one waiting for the worker. The
// caller holds s.check.mu and has not woken the worker yet: a run made after the wake could start after the worker already ended
// the queue (a budget stop), and would then say "running" for ever.
func (s *Service) queuedRunLocked(n int, actor string) CheckRun {
	if s.check.run == nil || !s.check.run.Running {
		s.check.run = &CheckRun{Running: true, By: actor, StartedAt: store.FormatTS(s.now())}
	}
	out := *s.check.run
	out.Total += n
	return out
}

// possibleAutoMax is the most evidence identities one pass of the research worker takes; the next pass takes the rest.
const possibleAutoMax = 200

// AutoRead wakes the research worker after a match pass (new possible CVEs, a changed record) and says whether there is work for it: the
// AI can run, the automatic reading is on and its budget is not used up.
func (s *Service) AutoRead(ctx context.Context) bool {
	if s.cfg.Checker == nil || s.cfg.Checker.Ready(ctx) != nil {
		return false
	}
	if b := s.cfg.Checker.Budget(ctx); !b.Auto || b.Reached || b.ResearchReached {
		return false
	}
	s.wakeResearch()
	return true
}

// scoresOf is the CVSS score of the items' CVEs (none when they cannot be read: the order then falls back to the CVE).
func (s *Service) scoresOf(ctx context.Context, items []PossibleItem) map[string]CVSS {
	var cves []string
	for _, it := range items {
		if it.Checkable() {
			cves = append(cves, it.CVE)
		}
	}
	scores, err := s.cfg.Feeds.CVSS(ctx, uniqueIDs(cves))
	if err != nil {
		s.cfg.Log.WarnContext(ctx, "findings: reading CVSS scores for a check failed", "error", err)
		return nil
	}
	return scores
}

// checkUnits groups the checkable possible items by evidence identity: exploited CVEs first, then the highest CVSS score, then by CVE.
// A line every device's row of which is deferred (an update its line needs covers it) is left; a line one device's row is not
// deferred on is researched, for every device.
func checkUnits(items []PossibleItem, scores map[string]CVSS) []checkUnit {
	by := map[string]int{}
	var out []checkUnit
	exploited := map[string]bool{}
	open := map[string]bool{} // check keys with a row that is not deferred
	for _, it := range items {
		if it.Deferred == nil && it.SupportEnded == nil {
			open[it.Question.CheckKey] = true
		}
	}
	for _, it := range items {
		if !it.Checkable() || it.Question.Detail.Check == nil || !checkable(it.Question) {
			continue // a question the distribution's data or the device's own version decides is never sent to the AI, whatever key it kept
		}
		if !open[it.Question.CheckKey] {
			continue // every device's row of the line is deferred
		}
		exploited[it.CVE] = exploited[it.CVE] || it.Exploited
		if i, ok := by[it.Question.CheckKey]; ok {
			out[i].devs = append(out[i].devs, it.Question.AssetID)
			continue
		}
		by[it.Question.CheckKey] = len(out)
		out = append(out, checkUnit{key: it.Question.CheckKey, cve: it.CVE, id: *it.Question.Detail.Check, q: it.Question, devs: []string{it.Question.AssetID}})
	}
	slices.SortStableFunc(out, func(a, b checkUnit) int {
		if exploited[a.cve] != exploited[b.cve] {
			if exploited[a.cve] {
				return -1
			}
			return 1
		}
		if sa, sb := scores[a.cve].Score, scores[b.cve].Score; sa != sb {
			if sa > sb {
				return -1
			}
			return 1
		}
		return strings.Compare(a.cve, b.cve)
	})
	return out
}

// runPossibleCheck checks the units CVE by CVE, researchParallel CVEs at once (drain), and a person's requests pushed meanwhile ahead of
// them; each CVE's checks are stored as soon as it ends, and its devices matched again when it stored a check or a reading, so a result
// shows within minutes (a look that found every reading still standing matches no device). It ends when
// every unit is checked, a check stops the run (a budget, the AI unavailable, failed calls in a row: no new CVE starts, and the
// worker rests researchPause) or ctx ends (shutdown: no new call starts; a call cut short stores nothing and its line stays due),
// and writes one audit row.
func (s *Service) runPossibleCheck(ctx context.Context, units []checkUnit, actor string) {
	var groups [][]checkUnit
	for i := 0; i < len(units); {
		j := i
		for j < len(units) && units[j].cve == units[i].cve {
			j++
		}
		groups = append(groups, units[i:j])
		i = j
	}
	var (
		streak  atomic.Int64 // AI calls in a row that failed with no answer between (aiFailStreak)
		stopped string
		matchMu sync.Mutex
		later   = laterMatch{devices: map[string]bool{}}
		taken   = make([]bool, len(groups))
		seen    = map[string]bool{} // the keys this run took: a key pushed and due alike is checked once
	)
	answered := map[string]bool{} // the run's lines, whether each has an answer
	s.check.mu.Lock()
	for _, u := range units {
		answered[cveLine(u.cve, u.id)] = answered[cveLine(u.cve, u.id)] || u.answered
	}
	if s.check.run.LinesTotal == 0 { // a run of chosen units: its own lines
		s.check.run.LinesTotal, s.check.run.LinesDone = lineCount(nil, units)
	}
	s.check.mu.Unlock()
	// take hands out the next group, under the check's lock: a person's pushed request first, then the run's groups in order; none
	// once the run stopped or ctx ended.
	take := func(busy map[string]bool) (groupJob, bool) {
		s.check.mu.Lock()
		defer s.check.mu.Unlock()
		if stopped != "" || ctx.Err() != nil {
			return groupJob{}, false
		}
		start := func(job groupJob) (groupJob, bool) {
			job.units = slices.DeleteFunc(job.units, func(u checkUnit) bool { return seen[u.key] })
			if len(job.units) == 0 {
				return job, false
			}
			if s.check.rq.inflight == nil {
				s.check.rq.inflight, s.check.rq.tried = map[string]bool{}, map[string]time.Time{}
			}
			for _, u := range job.units {
				seen[u.key], s.check.rq.inflight[u.key], s.check.rq.tried[u.key] = true, true, s.now()
				if _, ok := answered[cveLine(u.cve, u.id)]; !ok {
					answered[cveLine(u.cve, u.id)] = u.answered
					s.check.run.LinesTotal++
				}
			}
			return job, true
		}
		for i := 0; i < len(s.check.rq.pushed); i++ {
			p := s.check.rq.pushed[i]
			if busy[p.unit.cve] {
				continue
			}
			job := groupJob{actor: p.actor}
			rest := s.check.rq.pushed[:0]
			for _, q := range s.check.rq.pushed {
				if q.unit.cve == p.unit.cve && q.actor == p.actor {
					job.units = append(job.units, q.unit)
				} else {
					rest = append(rest, q)
				}
			}
			s.check.rq.pushed = rest
			i = -1 // the queue changed: look again from its start
			if job, ok := start(job); ok {
				s.check.run.Total += len(job.units)
				return job, true
			}
		}
		for i, g := range groups {
			if taken[i] || busy[g[0].cve] {
				continue
			}
			taken[i] = true
			if job, ok := start(groupJob{units: slices.Clone(g), actor: actor}); ok {
				return job, true
			}
		}
		return groupJob{}, false
	}
	check := func(job groupJob) {
		group := job.units
		res := s.checkCVE(ctx, group, job.actor, &streak)
		failed, checks, readings := res.failed, res.checks, res.readings
		if len(checks) > 0 || len(readings) > 0 || len(res.seen) > 0 || len(res.rehash) > 0 || len(res.promote) > 0 {
			// stored even when the box is shutting down: the answer was paid for
			wctx, cancel := context.WithTimeout(store.Detach(ctx), eventWriteTimeout)
			err := s.storeChecks(wctx, checks, readings, res.seen, res.rehash, res.promote)
			cancel()
			if err != nil {
				s.cfg.Log.WarnContext(ctx, "findings: storing checks of possible findings failed", "cve", group[0].cve, "error", err)
				failed, checks, readings = len(group), nil, nil
			} else if l := s.ledger(); l != nil && len(res.done) > 0 {
				// the answers are kept: their questions are answered (an answer not stored stays a claim the ledger counts as a failed try)
				wctx, cancel := context.WithTimeout(store.Detach(ctx), eventWriteTimeout)
				if err := l.AskDone(wctx, AskKindResearch, res.done); err != nil {
					s.cfg.Log.WarnContext(ctx, "findings: recording kept research answers failed", "cve", group[0].cve, "error", err)
				}
				cancel()
			}
		}
		// The match reads the checks and the readings. A look that found every reading still standing (the same page, or a new record
		// that still has the quote) only moves its last look or its record identity on: no finding or question changes, so no device is
		// matched again for it.
		changed := len(checks) > 0 || len(readings) > 0
		devices := map[string]bool{}
		for _, u := range group {
			for _, d := range u.devs {
				if changed {
					devices[d] = true
				}
			}
		}
		if changed { // a check and a reading apply to every device on their line, not only to those this check looked at
			others, err := devicesOfCVE(ctx, s.rd(ctx), group[0].cve)
			if err != nil {
				s.cfg.Log.WarnContext(ctx, "findings: reading the devices of a CVE after a check failed", "cve", group[0].cve, "error", err)
			}
			for _, d := range others {
				devices[d] = true
			}
		}
		// a line a match noted due leaves check.due once it was read: a check that stored nothing because a call or a read failed, or the
		// run stopped or the box is stopping, leaves it for a later pass (a pass that never reached it, or a person's queue cut or
		// dropped, never took it out)
		read := changed || failed == 0 && res.left == 0 && res.stop == ""
		matchMu.Lock()
		// a match of another CVE's devices that ran before this CVE was stored noted its lines due; they were just checked, and this
		// CVE's own match below notes again those still due (under matchMu, so no other match reads the state before the store)
		s.check.mu.Lock()
		for _, u := range group {
			if read {
				delete(s.check.due, u.key)
			}
		}
		s.check.mu.Unlock()
		// what an advisory or the AI decided is applied by the match, the one detection writer: for several CVEs at once (laterMatch)
		if due := later.add(devices, job.actor != SystemUser || s.opensExploited(ctx, readings, checks), s.now()); len(due) > 0 {
			t0 := s.now()
			s.rematch(ctx, due, "a check")
			later.ran(t0, s.now())
		}
		matchMu.Unlock()
		s.check.mu.Lock()
		defer s.check.mu.Unlock()
		for _, u := range group {
			delete(s.check.rq.inflight, u.key)
			if res.left > 0 || res.stop != "" {
				delete(s.check.rq.tried, u.key) // cut short by the box stopping or a stop: due again once the worker goes on
			}
		}
		newly := 0 // the lines this CVE's check answered for the first time
		answer := func(cve string, id CheckID) {
			if done, ok := answered[cveLine(cve, id)]; ok && !done {
				answered[cveLine(cve, id)] = true
				newly++
			}
		}
		for _, st := range readings {
			answer(st.CVE, CheckID{Product: st.Product, Line: st.Line})
		}
		for _, c := range checks {
			if c.DecidedBy == DecidedAdvisory {
				answer(c.CVE, c.ID)
			}
		}
		r := s.check.run
		r.Done += len(group) - res.left
		r.LinesDone += newly
		r.Failed += failed
		for _, c := range checks {
			switch {
			case c.DecidedBy == DecidedAdvisory:
				r.Advisory++
			case c.Verdict == VerdictUnsure:
				r.Undecided++
			default:
				r.Proposals++
			}
		}
		r.Readings += len(readings)
		if res.stop != "" && stopped == "" {
			stopped = res.stop
			rest := researchPause
			if res.stopAfter > 0 { // the AI can be asked again sooner (the automatic research's share of the hour): rest only that long
				rest = min(rest, res.stopAfter)
			}
			s.check.rq.pause = s.now().Add(rest)
			// a person's queue ends with the stop (a budget, the AI unavailable): said once, in the check's state; its lines stay due.
			// A stop with a retry time (the automatic research's share of the hour) holds the automatic research only: the queue stays
			// and runs while the automatic research rests.
			if res.stopAfter == 0 {
				s.check.rq.pushed = nil
			}
		}
	}
	drain(take, check)
	s.rematch(ctx, slices.Sorted(mapsKeys(later.devices)), "a check") // what still waits, before the run says it is done
	if stopped == "" && ctx.Err() != nil {
		stopped = "The box is stopping; the lines left are read when it runs again."
	}
	var final CheckRun
	s.check.mu.Lock()
	r := s.check.run
	r.Running = false
	at := store.FormatTS(s.now())
	r.FinishedAt = &at
	if stopped != "" {
		r.Stopped = &stopped
	}
	final = *r
	s.check.mu.Unlock()
	detail := fmt.Sprintf("checked %d possible findings: %d decided from vendor advisories, %d release lines read by AI, %d still undecided, %d not checked",
		final.Done, final.Advisory, final.Readings, final.Undecided, final.Failed)
	if actor == SystemUser {
		detail = "automatic reading: " + detail
	}
	if stopped != "" {
		detail += "; stopped: " + stopped
	}
	wctx, cancel := context.WithTimeout(store.Detach(ctx), eventWriteTimeout)
	defer cancel()
	if err := s.cfg.DB.Write(wctx, func(tx *sql.Tx) error {
		return s.cfg.Audit.Append(wctx, tx, audit.Entry{User: actor, Action: "findings.possible_checked", Target: "possible", Detail: clipBytes(detail, 500)})
	}); err != nil {
		s.cfg.Log.WarnContext(ctx, "findings: auditing a check failed", "error", err)
	}
	s.changed(ctx)
}

func mapsKeys[K comparable, V any](m map[K]V) func(func(K) bool) {
	return func(yield func(K) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

// cveCheck is what the check of one CVE produced: checks of exact versions (the box's own reading, or undecided), the AI's readings of
// release lines, the readings whose page was fetched again and found unchanged, how many units were not checked, and why the run
// stops ("" when it goes on).
type cveCheck struct {
	checks   []Check
	readings []LineStatement
	seen     []string
	rehash   []rehash // readings that survived a re-read of the record, to its new identity
	failed   int
	left     int // units not started or cut short because the box is stopping (due again, not failed)
	stop     string
	// promote are readings that stand whose web research predates the old-CVE rule but whose CVE the rule does not cover now (recent,
	// or the setting off): their research version moves on, so the line is not looked at again for it
	promote []string
	// stopAfter is when the AI can be asked again after the stop (CheckStop.RetryAfter); 0 when the stop does not say
	stopAfter time.Duration
	// done are the questions answered: the ledger records them kept once their readings are stored (AskDone)
	done []AskQuery
	// held is the units the ledger did not let the automatic research ask (answered for this input, held or final)
	held int
}

// rehash is a reading kept across a re-read of the CVE record: its key, the record's new identity and the versions of the line it
// was kept for (a person's rejection covers a reading version by version: coveredBy).
type rehash struct {
	key, record string
	ids         []CheckID
}

// laterMatch gathers the devices a check run has news for, so they are matched for several CVEs at once: a match reads a device whole
// whatever changed (10 seconds and more for a computer with hundreds of programs), and a run checks hundreds of CVEs of one device. The
// next match waits matchRestTimes the time the last one took, at least matchRestLeast and at most matchRestMost; the first one of a run,
// an exploited CVE called affected and a check a person asked for do not wait.
type laterMatch struct {
	devices map[string]bool
	next    time.Time
}

const (
	matchRestTimes = 4
	matchRestLeast = 15 * time.Second
	matchRestMost  = 5 * time.Minute
)

// add takes the devices of one checked CVE and returns those to match now (none: they wait).
func (l *laterMatch) add(devices map[string]bool, urgent bool, now time.Time) []string {
	maps.Copy(l.devices, devices)
	if len(l.devices) == 0 || !urgent && now.Before(l.next) {
		return nil
	}
	out := slices.Sorted(mapsKeys(l.devices))
	clear(l.devices)
	return out
}

// ran sets when the next match may run, after one from start to end.
func (l *laterMatch) ran(start, end time.Time) {
	l.next = end.Add(min(max(matchRestTimes*end.Sub(start), matchRestLeast), matchRestMost))
}

// opensExploited says one of the readings or of the checks (an advisory the box read itself) calls a version affected by a CVE that is exploited (or a list that cannot be read may name).
func (s *Service) opensExploited(ctx context.Context, readings []LineStatement, checks []Check) bool {
	var cves []string
	for _, st := range readings {
		if st.Status == StatementAffected || st.Status == StatementFixed {
			cves = append(cves, st.CVE)
		}
	}
	for _, c := range checks {
		if c.Verdict == VerdictAffected {
			cves = append(cves, c.CVE)
		}
	}
	if len(cves) == 0 {
		return false
	}
	ex, err := s.cfg.Feeds.Exploited(ctx, cves)
	return err != nil || slices.ContainsFunc(cves, func(c string) bool { return ex[c] })
}

// unitIDs is the check identities of units.
func unitIDs(units []checkUnit) []CheckID {
	out := make([]CheckID, 0, len(units))
	for _, u := range units {
		out = append(out, u.id)
	}
	return out
}

// lineAsk is one release line of a CVE the AI is asked about, with the units (exact versions) on it.
type lineAsk struct {
	units []checkUnit
	last  *LineStatement // the newest stored reading of the line, nil when none
}

// checkCVE checks the units of one CVE: the pages first, then the AI, once per release line, for what they leave. stop is set when the
// run must stop (the AI unavailable, a budget reached, aiFailStreak failed calls in a row): what was decided so far is returned. streak
// is the run's count of AI calls in a row that failed for a reason Propose did not name or whose answer was not usable (ItemRefused
// Systemic), with no answer between: an answer sets it to 0, a call a hook refused leaves it, since it says nothing about the AI.
func (s *Service) checkCVE(ctx context.Context, group []checkUnit, actor string, streak *atomic.Int64) (res cveCheck) {
	cve := group[0].cve
	now := s.now()
	feed := s.community.idx.Load() // one feed for the whole check of the CVE
	rec, err := s.cfg.Checker.Record(ctx, cve)
	if err != nil {
		res.failed = len(group)
		return res
	}
	urls := chooseRefs(rec.Refs, group[0].id.Product)
	var pages []FetchedPage
	if len(urls) > 0 {
		pages = s.cfg.Checker.Fetch(ctx, urls)
	}
	markVendorPages(pages, rec.Refs, group[0].id.Product)
	emptyPages(pages, cve, group)
	read := slices.ContainsFunc(pages, func(p FetchedPage) bool { return p.Status == "ok" })
	sources := make([]CheckSource, 0, len(pages))
	for _, p := range pages {
		sources = append(sources, CheckSource{URL: p.URL, Title: p.Title, Status: p.Status, Note: p.Note})
	}
	keys := make([]string, 0, len(group))
	for _, u := range group {
		keys = append(keys, u.key)
	}
	s.markUnread(keys, !read && len(urls) > 0 && slices.ContainsFunc(pages, func(p FetchedPage) bool { return !p.Empty }), now)
	var ask []checkUnit
	var unparsed = map[string]*Undecided{}
	doc := slices.ContainsFunc(pages, func(p FetchedPage) bool { return p.Status == "ok" && p.JSON })
	domains := map[string][]string{} // the product vendor's registrable domains, by product (read only when a document was fetched)
	for _, u := range group {
		d, seen := domains[u.id.Product]
		if doc && !seen {
			var err error
			if d, err = s.cfg.Checker.VendorDomains(ctx, ownVendors(u.id.Product)); err != nil {
				d = nil // unread: no document is the vendor's own (fail closed)
			}
			domains[u.id.Product] = d
		}
		v, ok, why := readAdvisory(pages, u.id, cve, d)
		if ok {
			c := Check{Key: u.key, CVE: cve, ID: u.id, DecidedBy: DecidedAdvisory, Verdict: v.verdict, Quote: v.quote, Sources: citeSource(sources, v.url),
				Reason: advisoryReason(v), CheckedBy: actor, CheckedAt: now}
			res.checks = append(res.checks, c)
			continue
		}
		unparsed[u.key] = why
		ask = append(ask, u)
	}
	if len(ask) == 0 {
		return res
	}
	// The AI reads the whole record (its description, solution and every product's rows) beside the pages; when no page could be read
	// (none referenced, a script-rendered shell, a refusal) it reads the record alone, as a person would. A record with no text and no
	// page read is not sent: nothing is stored, and the next check tries the pages again.
	rows := readRecordRows(rec, group[0].id.Product, group[0].q)
	recText := recordText(rec, rows)
	if !read && recText == "" {
		res.failed = len(ask)
		s.markUnread(keys, true, now)
		return res
	}
	okPages := slices.DeleteFunc(slices.Clone(pages), func(p FetchedPage) bool { return p.Status != "ok" })
	lines, err := s.linesToAsk(ctx, cve, ask, nil)
	if err != nil {
		res.failed = len(ask)
		return res
	}
	// a line whose newest reading still stands is not asked again: the same record, or a new one whose text, or whose cited page, still
	// has the reading's quote (a record re-read keeps the reading, its record identity moves on), and a page that reads the same now (an
	// unsure reading is asked again after statementRecheck; a rejected one never for the same page)
	fetchPage := s.pageFetcher(ctx)
	fetchOne := func(u string) (string, bool) {
		p, ok := fetchPage(u)
		return p.Text, ok
	}
	fetchShared := sharedPage(fetchPage) // a page a shared item points to: never one it redirects to on another site
	vendorDomains := s.vendorDomainsOf(ctx)
	// The research of the CVE is shared by its lines of one vendor's products: the pages an earlier line's research read on the web are
	// handed to the next line's as pages the box holds (excerpts cut from them, the quote checked against them), and once one line's
	// research went to the web the next one does not search and fetch the same sources again (Researched).
	shared := map[string][]FetchedPage{} // by vendor: the pages the research read for an earlier line
	webRead := map[string]bool{}         // by vendor: an earlier line's research went to the web
	// an old CVE researched from the box's own data only: a line an earlier research version read on the web is researched once again
	// under that rule (researchReader 5), from the box's data alone
	var boxOnly bool
	if before := s.cfg.Checker.Budget(ctx).OldBefore; !before.IsZero() {
		at := publishedOrIDYear(cve, rec.Published)
		boxOnly = !at.IsZero() && at.Before(before)
	}
	asks := lines[:0]
	var (
		askOf []lineQuestion // the question of each line of asks
		adopt []AskQuery     // lines whose reading stands for the record as it is now: answered without asking (the ledger)
	)
	for _, l := range lines {
		id := l.units[0].id
		if rec.Stamp != "" {
			id.Record = recordHash(rec.Stamp) // the record as it is now, what the research reads
		}
		q := lineQuestion{item: researchItem(cve, id), mark: researchMark(id)}
		st := l.last
		unsureAgain := st != nil && st.RejectedBy == "" && st.Status == StatementUnsure && st.Research == nil && now.Sub(st.AskedAt) >= statementRecheck
		// only a reading that decides nothing is redone: a decided answer (a quote the box found) is kept, its version moved on
		redoOld := boxOnly && st != nil && st.webBeforeOldRule() && (st.Status == StatementUnsure || !st.QuoteFound)
		// a research a stop cut after a paid answer: the layer it left is run once (the ledger's resume)
		partial := st != nil && st.RejectedBy == "" && !st.IsCommunity() && st.Research != nil && st.Research.Detail.Partial != ""
		if st != nil && st.webBeforeOldRule() && !redoOld {
			res.promote = append(res.promote, st.Key)
		}
		stands := func() {
			adopt = append(adopt, AskQuery{Item: q.item, Print: researchPrint(rec, id.Product, ""), Have: true})
		}
		q.reason = askOnce
		if st == nil {
			q.reason = askNew
		}
		if st != nil && !unsureAgain && !st.toResearch() && !redoOld && !partial {
			sameRecord := st.RecordHash == cmpNonEmpty(id.Record, recordHash(""))
			q.reason = askChanged
			switch {
			case sameRecord && st.Research != nil && !onPages(st, okPages):
				// a page only the AI's tools read: the box never had its text to compare, so a quote it found must still be on it (no
				// tokens); an answer no found quote backs has nothing on the page to change, and is researched again only on a new record
				if now.Sub(st.SeenAt) < statementRecheck || !st.QuoteFound || stillQuoted(st, okPages, recText, fetchOne) {
					res.seen = append(res.seen, st.Key)
					stands()
					continue
				}
				q.reason = askGone
			case sameRecord: // the record or a page the box read
				text, ok := pageText(st, okPages, recText)
				// the same text; or a changed one where an answer that decides nothing has nothing to lose, or the quote still stands:
				// the page's other words (dates, counters, other products) are no new input
				if ok && (pageHash(text) == st.PageHash || !decidedReading(st) || stillQuoted(st, okPages, recText, fetchOne)) {
					res.seen = append(res.seen, st.Key)
					stands()
					continue
				}
				if ok {
					q.reason = askGone // a decided reading whose quote left its page: asked once for that page
				}
			case stillQuoted(st, okPages, recText, fetchOne): // the record was read again and the quote still stands
				res.rehash = append(res.rehash, rehash{key: st.Key, record: cmpNonEmpty(id.Record, recordHash("")), ids: unitIDs(l.units)})
				stands()
				continue
			}
		}
		extra := ""
		switch {
		case q.reason == askGone:
			extra = "gone:" + hashHex(st.URL+"\x1f"+st.Quote)
		case redoOld:
			extra = "boxonly"
		}
		q.print = researchPrint(rec, id.Product, extra)
		q.last = st
		q.id = id
		asks = append(asks, l)
		askOf = append(askOf, q)
	}
	// The ledger (system only: a person's check always asks): a line whose question was answered for this input is not asked again
	// (its reading moves to the record as it is now), one held or final waits. A person's check, and a line the ledger has no word on
	// (the answers from before the ledger whose record did not move were adopted at the start, adoptStanding), asks.
	if l := s.ledger(); l != nil {
		if err := l.AskAdopt(ctx, AskKindResearch, adopt); err != nil {
			s.cfg.Log.WarnContext(ctx, "findings: recording research answers that stand failed", "cve", cve, "error", err)
		}
		if actor == SystemUser && len(asks) > 0 {
			qs := make([]AskQuery, len(askOf))
			for i, q := range askOf {
				qs[i] = AskQuery{Item: q.item, Print: q.print, Have: true}
			}
			states, err := l.AskStates(ctx, AskKindResearch, qs)
			if err != nil {
				res.failed += unitsOf(asks)
				return res
			}
			keep, kq := asks[:0], askOf[:0]
			var marks []string
			var mark string
			for i, ln := range asks {
				q, st := askOf[i], states[askOf[i].item]
				switch {
				case !st.Due && st.Kept && q.reason == askChanged && q.last != nil:
					// the record changed in nothing the research reads: the reading stands for it, with no call
					res.rehash = append(res.rehash, rehash{key: q.last.Key, record: cmpNonEmpty(q.id.Record, recordHash("")), ids: unitIDs(ln.units)})
					continue
				case st.Due:
					keep, kq = append(keep, ln), append(kq, q)
					continue
				}
				marks, mark = append(marks, q.item), q.mark // not asked by itself: not taken again until the record moves on
				res.held += len(ln.units)
			}
			if len(marks) > 0 {
				if err := l.AskMark(ctx, AskKindResearch, marks, mark); err != nil {
					s.cfg.Log.WarnContext(ctx, "findings: marking research questions failed", "cve", cve, "error", err)
				}
			}
			asks, askOf = keep, kq
		}
	}
	// the dates Vedette's own data holds of the CVE, for the research beside the digest (researchFacts): read once, only when a line is asked
	var entry Vuln
	if len(asks) > 0 {
		entry = s.researchEntry(ctx, cve)
	}
	for i, l := range asks {
		if ctx.Err() != nil { // the box is stopping: no new call starts, these lines stay due
			for _, l := range asks[i:] {
				res.left += len(l.units)
			}
			return res
		}
		id := l.units[0].id
		if rec.Stamp != "" {
			id.Record = recordHash(rec.Stamp)
		}
		vendor, product, _ := strings.Cut(id.Product, "|")
		var versions, installed []string
		for _, u := range l.units {
			if !slices.Contains(versions, u.id.Release()) {
				versions = append(versions, u.id.Release())
			}
			if !slices.Contains(installed, u.id.Version) {
				installed = append(installed, u.id.Version)
			}
		}
		var keys []string
		for _, u := range l.units {
			keys = append(keys, u.key)
		}
		qs := make([]Question, 0, len(l.units))
		for _, u := range l.units {
			qs = append(qs, u.q)
		}
		// a vendor's CSAF or OpenVEX document an item of the shared feed points to is read here, as if the box had found it (P-14): a
		// version it decides is settled from the vendor's word, never from the item's
		docs := communityDocuments(feed, cve, l.units, rec, okPages, nil, fetchPage, vendorDomains, actor, now)
		res.checks = append(res.checks, docs...)
		if len(docs) == len(l.units) {
			continue
		}
		// a line the shared research feed calls affected is read from it, with no AI call (P-14): the reading goes through every rule a
		// research's does. A shared "not affected" never replaces the box's own research: it is stored as a proposal beside it, and the
		// research's reading (asked after it, so the newer one) is the line's own answer
		if st, ok := communityReading(feed, cve, id, l.units, rec, okPages, recText, fetchShared, vendorDomains, now); ok {
			if st.Research.Detail.Verdict == VerdictAffected {
				res.readings = append(res.readings, st)
				continue
			}
			// asked a tick before the research: the box's own reading is the newer one whatever the rows' order (a research that
			// stores its answer again under an existing key keeps that row), so the line is not due again
			st.AskedAt, st.SeenAt = now.Add(-time.Millisecond), now.Add(-time.Millisecond)
			res.readings = append(res.readings, st)
		}
		linePages := okPages
		if more := shared[vendor]; len(more) > 0 {
			linePages = append(slices.Clone(okPages), more...)
		}
		views := s.lineAssets(ctx, l.units)
		item := ProposeItem{Vendor: vendor, Product: catalogueName(id.Product, product), Version: strings.Join(versions, ", "), Line: id.Line, Edition: edition(l.units[0].q),
			Shown: shownNames(qs, id.Product, views)}
		req := ResearchRequest{CVE: cve, Description: recordText(CVERecordText{Description: rec.Description, Solution: rec.Solution}, nil), Rows: rows, Item: item,
			Pages: linePages, Digest: researchDigest(cve, rec, rows), Facts: researchFacts(rec, entry, id.Product, installed), Platforms: platformsOf(views),
			Excerpts: researchExcerpts(cve, rec, linePages, id.Product), VendorRows: slices.ContainsFunc(rec.Rows, func(r RecordRow) bool { return r.VendorCNA }),
			VendorPage: slices.ContainsFunc(linePages, func(p FetchedPage) bool { return p.Vendor }), Researched: webRead[vendor],
			Published: rec.Published}
		q := askOf[i]
		req.Ask = &AskQuery{Item: q.item, Print: q.print, Have: true}
		ans, err := s.cfg.Checker.Research(ctx, actor, req)
		var stopErr *CheckStop
		paidStop := err != nil && errors.As(err, &stopErr) && ans.Layer != "" // a stop after a paid answer: it is kept, then the run stops
		if err != nil && !paidStop {
			n := 0
			for _, l := range asks[i:] {
				n += len(l.units)
			}
			if ctx.Err() != nil { // cut short by the box stopping: nothing is held, the lines stay due
				res.left += n
				return res
			}
			if stopErr != nil {
				res.failed += n
				res.stop, res.stopAfter = stopErr.Reason, stopErr.RetryAfter
				return res
			}
			// only this line's items: the ai module's ledger keeps the failure and when the line may be asked again (a restart does
			// not ask it again), and the check goes on with the next line
			res.failed += len(keys)
			why := err.Error()
			s.check.mu.Lock()
			s.check.lastFail = &CheckFailure{At: store.FormatTS(now), Reason: clipBytes(why, 400)}
			s.check.mu.Unlock()
			if refused := (*ItemRefused)(nil); errors.As(err, &refused) {
				if refused.Systemic {
					streak.Add(1)
				}
			} else {
				streak.Add(1)
			}
			s.cfg.Log.InfoContext(ctx, "findings: an AI research of a possible CVE was not made", "cve", cve, "items", len(keys), "reason", clipBytes(why, 300))
			if n := streak.Load(); n >= aiFailStreak { // the AI answers nothing at all: the run stops here, the items left wait
				res.failed += unitsOf(asks[i+1:])
				res.stop = fmt.Sprintf("The AI failed on %d calls in a row (%s); the research goes on later.", n, why)
				return res
			}
			continue
		}
		streak.Store(0)
		s.check.mu.Lock()
		s.check.lastFail = nil // the AI answers again: an older failure no longer explains anything
		s.check.mu.Unlock()
		res.done = append(res.done, *req.Ask)
		if slices.ContainsFunc(ans.Steps, func(st ResearchStep) bool { return st.Web != "" && st.Web != "none" && st.Error == "" }) {
			webRead[vendor] = true
		}
		shared[vendor] = sharePages(shared[vendor], linePages, ans.Read, rec.Refs, id.Product)
		v, pages := researchVerdict(ans, linePages)
		if len(pages) > len(linePages) { // the research's own page: the vendor's when the record tags it so or it is on the vendor's host
			markVendorPages(pages[len(linePages):], rec.Refs, id.Product)
		}
		if v.InferredFrom == "" && (v.Source < 1 || v.Source > len(pages)) {
			v.InferredFrom = otherProductsRow(rec, id.Product, v.Quote, edition(l.units[0].q)) // another product's or build's row is its statement
		}
		if v.InferredFrom == "" {
			v.InferredFrom = unpairedBound(rec, id, v) // a release the sentence pairs with another product is that product's
		}
		st := readingOfAnswer(cve, id, v, pages, recText, rec.Refs, ProposeAnswer{Model: ans.Model, Profile: ans.Profile, ActivityID: ans.ActivityID}, actor, now)
		// the quote counts only where the box found it: in text the AI's tools returned, in the digest, or on a live fetch of its page
		st.QuoteFound = st.Quote != "" && quoteChecked(ans.QuoteCheck)
		if st.Status == StatementAffected && v.InferredFrom != "" && ownRowOnLine(rec, id.Product, st.StatedLine) {
			st.Status = StatementUnsure // the record has a row of this product on the line: its own row, not another product's, decides
			st.Reason = oneLine(ownRowOfRecord+st.StatedLine+", so another product's line decides nothing: "+st.Reason, 600)
		}
		// the basis is the box's, never the model's: stated only when the quote the box found names this product itself with a release
		// or line that covers the installed version, every release it names paired with the product's own name; anything else (another
		// edition or product, a release it does not pair with this product, no version) is not the vendor's statement for this product:
		// unpaired, which may open a finding, never gives a fix, and whose "not affected" is a proposal (an inference from another
		// product's line stays inferred)
		// only the installed build's own edition may stand between the name and the release: an edition the record pins for another
		// build of the product (a server edition, an extended-support one) is that build's, not this one's
		var eds []string
		if e := strings.ToLower(strings.TrimSpace(edition(l.units[0].q))); e != "" {
			eds = []string{e}
		}
		ids := make([]CheckID, 0, len(l.units))
		for _, u := range l.units {
			ids = append(ids, u.id)
		}
		if st.Basis == BasisStated && !st.statedForAll(ids, ownNames(rec, id.Product), eds, ownVendors(id.Product)) {
			st.Basis = BasisUnpaired
		}
		// a line the vendor's list leaves out, first released after every fix it states: a proposal for a person when the box checked
		// both sentences and the dates (releasedAfterFix); never when the reading already decides every version of the line
		var later *ReleasedAfterFix
		if ans.Ground == GroundReleasedAfterFix && !decidesEvery(st, ids) {
			// any exploitation signal (or a list that cannot be read) asks for the fix's own date
			signalled, err := s.cfg.Feeds.Exploited(ctx, []string{cve})
			exploited := err != nil || signalled[cve]
			ev, why := releasedAfterFix(rec, ids, st, ans, exploited, ownNames(rec, id.Product), eds, ownVendors(id.Product), now)
			switch {
			case ev != nil:
				later = ev
				st.Status, st.Basis = StatementNotAffected, BasisInferred
				st.Reason = ev.sentence(id.Product)
			case why != "" && (st.Status == StatementNotAffected || st.Status == StatementFixed):
				st.Status = StatementUnsure
				st.Reason = oneLine(notProposed+why+". "+st.Reason, 600)
			}
			st.Key = st.identity()
		}
		ans.Basis = BasisStated // what the research detail shows is the box's basis: stated or inferred, never the model's claim
		if st.Basis != BasisStated {
			ans.Basis = BasisInferred
		}
		ans.Fetch = ResearchFetch{Pages: len(okPages), Bytes: pageBytes(okPages)}
		for _, e := range req.Excerpts {
			ans.Fetch.ExcerptChars += len(e.Text)
		}
		r := lineResearchOf(ans)
		r.Detail.ReleasedAfterFix = later
		r.Detail.Claims = researchClaims(cve, id.Product, rec, ans, now) // page facts for the shared feed, beside the verdict
		// what a held answer's guards read later (heldanswer.go): the record's own row on the line speaks, not the AI
		r.Detail.Guarded = true
		for _, line := range []string{id.Line, st.StatedLine} {
			if (line == id.Line || dottedPrefix(line, id.Version)) && recordSpeaksOfLine(rec, id.Product, line, edition(l.units[0].q)) {
				r.Detail.OwnRow = true
			}
		}
		st.Research = &r
		res.readings = append(res.readings, st)
		if paidStop { // the paid answer is kept; the rest of the run waits for the stop
			res.failed += unitsOf(asks[i+1:])
			res.stop, res.stopAfter = stopErr.Reason, stopErr.RetryAfter
			return res
		}
	}
	return res
}

// The reasons a line goes to the research (lineQuestion.reason).
const (
	askNew     = "new"     // no reading yet
	askOnce    = "once"    // a reading an earlier reader made, a shared one, or one a stop cut halfway: researched once
	askChanged = "changed" // the record changed and the reading's quote is not on it any more
	askGone    = "gone"    // a decided reading whose quote left the page it cites
)

// lineQuestion is a line's question as the research asks it (the ledger's item and print), why it is asked, and the change marker
// the scheduler compares (researchMark).
type lineQuestion struct {
	item, print, mark, reason string
	last                      *LineStatement
	id                        CheckID
}

// researchMark is the scheduler's marker of a line: the record as the question names it and the research's version. A line the ledger
// does not let the automatic research ask is not taken again until it changes.
func researchMark(id CheckID) string {
	return hashHex("m1\x1f" + id.Record + "\x1f" + strconv.Itoa(researchReader))
}

// decidedReading says a reading decides something on a quote the box found: only such a reading is asked again when its quote leaves
// its page.
func decidedReading(st *LineStatement) bool {
	return st.Status != StatementUnsure && st.QuoteFound
}

// publishedOrIDYear is the day a CVE was published, or, when the box does not know it, the end of the year its id names (CVE-2015-2590:
// the end of 2015): a CVE whose id year ended before the old-CVE day counts as old. Zero when neither is known.
func publishedOrIDYear(cve string, published time.Time) time.Time {
	if !published.IsZero() {
		return published
	}
	var y int
	if _, err := fmt.Sscanf(cve, "CVE-%d-", &y); err != nil || y < 1999 {
		return time.Time{}
	}
	return time.Date(y+1, 1, 1, 0, 0, 0, 0, time.UTC)
}

// sharedPagesMax bounds the pages one CVE's research hands from line to line, per vendor.
const sharedPagesMax = 8

// sharePages adds to shared the pages a line's research read (read), as pages the box holds for the next line's research: their text
// as the model read it, cut into blocks so excerpts can be cut from them, a vendor's page marked so. A page the line already had
// (have) or that has no text is not added again.
func sharePages(shared, have, read []FetchedPage, refs []RefLink, product string) []FetchedPage {
	for _, p := range read {
		if len(shared) >= sharedPagesMax {
			break
		}
		same := func(q FetchedPage) bool { return q.URL == p.URL }
		if p.Status != "ok" || strings.TrimSpace(p.Text) == "" || slices.ContainsFunc(have, same) || slices.ContainsFunc(shared, same) {
			continue
		}
		pg := []FetchedPage{{URL: p.URL, Title: p.Title, Status: "ok", Text: p.Text, Blocks: pagetext.Plain(p.Text, true), Bytes: len(p.Text)}}
		markVendorPages(pg, refs, product)
		shared = append(shared, pg[0])
	}
	return shared
}

// edition is the build's edition as a CPE sw_edition the reading tells the AI (ProposeItem.Edition), "" when none.
func edition(q Question) string {
	if q.Detail.Attribute == AttrUnlistedLine { // the edition is known, its line is what the rows do not list
		if e, _ := mozillaEdition("", q.Detail.Version); e == mozillaPlain {
			return "" // a normal release the rows name the ESR alone for: no edition word stands in its name
		}
		return mozillaESR
	}
	return ""
}

// ownNames is how the record and the catalogue name the product (lower case, words joined by spaces): the product key's name, the
// catalogue's display name, product name and other names, and the product of the record's own rows.
func ownNames(rec CVERecordText, product string) []string {
	vendor, name, _ := strings.Cut(product, "|")
	var out []string
	add := func(n string) {
		n = strings.Join(strings.Fields(strings.ToLower(strings.ReplaceAll(n, "_", " "))), " ")
		if len(n) >= 2 && !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	add(name)
	if p, ok := productid.ByKey(product); ok {
		add(p.Display)
		add(p.Product)
		for _, a := range p.Also { // the catalogue's other names of the product ("Synology|DSM")
			_, n, _ := strings.Cut(a, "|")
			add(n)
		}
	}
	for _, r := range rec.Rows {
		if productid.SameName(r.Vendor, r.Product, vendor, name) {
			add(r.Product)
		}
	}
	return out
}

// reVersionLike is any version-like token of a sentence (lower case), the token in group 1: one starting with a digit ("115", "115.42",
// "115.x", "8.6.5p1", "21.4r2-s3", a date "2026-01-15") or a short letter prefix with a dotted or dashed release ("v115.42", "r2-s3").
// Every value a reading may take as a bound, a line or a fix is one of these.
var reVersionLike = regexp.MustCompile(`(?:^|[^0-9a-z])([a-z]{1,3}[0-9]+(?:[.\-_][0-9a-z]+)+|[0-9][0-9a-z]*(?:[.\-_][0-9a-z]+)*)`)

// namedWithThisProduct says every version-like token in quote (reVersionLike: a whole number, a wildcard line or a date too) follows one
// of the product's own names (names), with only spaces, or one of its own edition words, between ("Mail 115.42", "Mail ESR 115.42"):
// only such a quote may settle "not affected" or give a fix. A CVE id is no version, and a number inside one of the product's own names
// ("Server 2019") is the name's. A quote with no version, a version after another name ("Mail Server 115.42", a name the record does not
// know) or after no name ("fixed in 115.42", "3 issues") is not.
func namedWithThisProduct(quote string, names, editions, vendors []string) bool {
	q := strings.ToLower(quote)
	if len(q) != len(quote) {
		return false // a quote whose case changes its length: positions would not line up with the original's words
	}
	var spans [][]int
	for _, m := range reVersionLike.FindAllStringSubmatchIndex(q, -1) {
		spans = append(spans, m[2:4])
	}
	if len(spans) == 0 {
		return false
	}
	// a name of this product ends p, and the word before it is the vendor's name, the start, punctuation or a lower-case word: a
	// capitalised other word makes it another product's name ("Thunder Mail")
	endsWithName := func(p string) bool {
		for _, n := range names {
			if !strings.HasSuffix(p, n) || len(p) > len(n) && isAlnum(p[len(p)-len(n)-1]) {
				continue
			}
			head := strings.TrimRight(p[:len(p)-len(n)], " \t")
			if head == "" || !isAlnum(head[len(head)-1]) {
				return true
			}
			k := len(head)
			for k > 0 && isAlnum(head[k-1]) {
				k--
			}
			w := head[k:]
			if slices.Contains(vendors, w) || quote[len(head)-len(w)] >= 'a' && quote[len(head)-len(w)] <= 'z' {
				return true
			}
		}
		return false
	}
	for _, sp := range spans {
		before := q[:sp[0]]
		if strings.HasSuffix(before, "cve-") || endsWithName(q[:sp[1]]) {
			continue // a CVE id, or a number of one of the product's own names
		}
		p := strings.TrimRight(before, " \t")
		if len(p) == len(before) {
			return false // no space before the version ("v115.42", "(115.42")
		}
		if endsWithName(p) {
			continue
		}
		ok := false
		for _, e := range editions {
			if !strings.HasSuffix(p, e) || len(p) > len(e) && isAlnum(p[len(p)-len(e)-1]) {
				continue
			}
			rest := p[:len(p)-len(e)]
			if r := strings.TrimRight(rest, " \t"); len(r) < len(rest) && endsWithName(r) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

// linesToAsk groups the units by release line (product and line), with the newest stored reading of each line; the readings whose key
// is in gone are left out (shared readings about to be withdrawn: applyCommunity).
func (s *Service) linesToAsk(ctx context.Context, cve string, units []checkUnit, gone map[string]bool) ([]lineAsk, error) {
	sts, err := statementsOf(ctx, s.rd(ctx), []string{cve})
	if err != nil {
		return nil, err
	}
	if len(gone) > 0 {
		sts = slices.DeleteFunc(sts, func(st LineStatement) bool { return gone[st.Key] })
	}
	var out []lineAsk
	at := map[string]int{}
	for _, u := range units {
		k := u.id.Product + "\x1f" + u.id.Line
		if i, ok := at[k]; ok {
			out[i].units = append(out[i].units, u)
			continue
		}
		at[k] = len(out)
		r := readingFor(sts, cve, u.id)
		l := lineAsk{units: []checkUnit{u}, last: r.newest()}
		if l.last != nil && l.last.Line != u.id.Line {
			l.last = r.rejected // another line's reading that covers this one is not this line's own
		}
		out = append(out, l)
	}
	return out, nil
}

// pageText is the text a reading was read from as the box fetched it now: its page, or the CVE record; ok false when the page was not
// read this time.
func pageText(st *LineStatement, pages []FetchedPage, record string) (string, bool) {
	if st.URL == "" {
		return record, true
	}
	for _, p := range pages {
		if p.URL == st.URL {
			return p.Text, true
		}
	}
	return "", false
}

// readingOfAnswer is the AI's answer for one release line as the box keeps it: the quote looked up word for word in the text the box
// fetched (a page, or the record's text for source 0), a version bound kept only when the quote or the cited page names it, a "fixed"
// with no bound left unsure, and a page that is not about this CVE (it names neither the CVE nor an advisory the record references:
// aboutCVE) left unsure whatever the AI read in it. An answer inferred from another product's release line keeps no bound (they are
// the other product's) and stands only as "affected" with a quote naming a release of the item's line (namedByRelease) or the line
// itself; anything else it says is unsure.
func readingOfAnswer(cve string, id CheckID, v ProposeVerdict, pages []FetchedPage, record string, refs []RefLink, ans ProposeAnswer, actor string,
	now time.Time) LineStatement {
	cited := citedText(v.Source, pages, record)
	quote := oneLine(v.Quote, 400)
	st := LineStatement{CVE: cve, Product: id.Product, Line: id.Line, StatedLine: clipBytes(strings.TrimSpace(v.Line), 200),
		RecordHash: cmpNonEmpty(id.Record, recordHash("")), PageHash: pageHash(cited.text), Status: v.Status, Reason: oneLine(v.Reason, 600), Quote: quote,
		URL: cited.url, Host: hostOf(cited.url), QuoteFound: quote != "" && quoteFound(quote, cited.text),
		Model: cmpNonEmpty(ans.Model, "unknown"), Profile: cmpNonEmpty(ans.Profile, "unknown"), Activity: ans.ActivityID, AskedBy: actor, AskedAt: now, SeenAt: now,
		Basis: BasisStated}
	if v.Source >= 1 && v.Source <= len(pages) {
		st.VendorPage = pages[v.Source-1].Vendor
	}
	// a bound counts when the quote names it, or the cited page does (a tracker's "present-in" and "fixed-in" lines are two sentences);
	// only a bound the quote names may settle a version as not affected or become the fix (pastFix, fix)
	bound := func(b string) string {
		b = strings.TrimSpace(b)
		if len(b) > 100 || !namesToken(quote, b) && !namesToken(cited.text, b) {
			return ""
		}
		return b
	}
	st.Introduced, st.FixedIn, st.Last = bound(v.Introduced), bound(v.FixedIn), bound(v.LastAffected)
	switch st.Status {
	case StatementAffected, StatementNotAffected, StatementUnsure:
	case StatementFixed:
		if st.FixedIn == "" && st.Last == "" {
			st.Status = StatementUnsure // "fixed" in a release the text does not name decides nothing
		}
	default:
		st.Status = StatementUnsure
	}
	if from := oneLine(v.InferredFrom, 100); from != "" {
		st.Basis = BasisInferred
		st.Introduced, st.FixedIn, st.Last = "", "", "" // the bounds of another product are none of this one's
		st.Reason = oneLine("Inferred from "+from+": "+v.Reason, 600)
		if t, ok := st.onQuotedTrain(id); ok && st.Status == StatementAffected {
			st = t
		}
		switch {
		case st.Status == StatementNotAffected: // a person decides it, like every "not affected" the AI reads (a proposal)
		case st.Status != StatementAffected || !st.coversLine(id) && !st.namedByRelease(id):
			st.Status = StatementUnsure
			st.Reason = oneLine("An inference from "+from+inferredNoLine+v.Reason, 600)
		}
	}
	if cited.url != "" && v.Status != StatementUnsure && !aboutCVE(cited.text, cve, refs) {
		st.Status = StatementUnsure
		st.Reason = pageNotAboutCVE + cve + " nor an advisory the CVE record references, so it decides nothing for this CVE."
	} else if cited.url != "" && v.Status != StatementUnsure && !cveTextOf(pages[v.Source-1], cve).holds(quote) {
		st.Status = StatementUnsure
		st.Reason = pageOfSeveralCVEs + " and the quote is in what it says of another one, so it decides nothing for " + cve + "."
	}
	st.Key = st.identity()
	return st
}

// catalogueName is the product's name as the catalogue writes it: never the software's name as the device or a person wrote it, which
// may carry the device's own name.
func catalogueName(key, product string) string {
	if p, ok := productid.ByKey(key); ok && p.Display != "" {
		return p.Display
	}
	return product
}

func cmpNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// emptyPages marks a page read whose text names neither the CVE nor a product of the group as not read and empty: it is no advisory of
// this CVE (a script-rendered portal's shell, "Loading … Refresh", names neither), and its text is not sent to the AI.
func emptyPages(pages []FetchedPage, cve string, group []checkUnit) {
	for i := range pages {
		p := &pages[i]
		if p.Status != "ok" {
			continue
		}
		if cveMentions(p.Text, cve) || slices.ContainsFunc(group, func(u checkUnit) bool { return mentionsProduct(p.Text, u.id) }) {
			continue
		}
		p.Status, p.Empty, p.Text = "failed", true, ""
		p.Note = "the page has no advisory text about this CVE (it may need a browser)"
	}
}

// markVendorPages marks the pages that are the vendor's own advisory (FetchedPage.Vendor): the reference is tagged vendor-advisory, or
// the page is on the vendor's host.
func markVendorPages(pages []FetchedPage, refs []RefLink, product string) {
	vendor, _, _ := strings.Cut(product, "|")
	tagged := map[string]bool{} // the addresses of the references tagged vendor-advisory
	for _, r := range refs {
		if slices.ContainsFunc(r.Tags, func(t string) bool { return refTag(t) == "vendor-advisory" }) {
			tagged[r.URL], tagged[httpsForm(r.URL)] = true, true
		}
	}
	for i, p := range pages {
		u, err := url.Parse(p.URL)
		pages[i].Vendor = p.Vendor || tagged[p.URL] || err == nil && vendorHost(u.Hostname(), vendor)
	}
}

// vendorHost says host is the vendor's own: the label before its top-level domain (or before a country's second level, as in
// juniper.co.jp) is the vendor's name in letters and digits ("paloaltonetworks.com" for Palo Alto Networks). A host that carries the
// vendor's word elsewhere (juniper.example.com) is not.
// It only marks a page for reading (the AI, the cut of its text) and never makes a document the vendor's own word: the closing gate
// asks the vendor's registrable domains instead (ownDocument).
func vendorHost(host, vendor string) bool {
	v := productid.Norm(vendor)
	labels := strings.Split(strings.TrimSuffix(strings.ToLower(host), "."), ".")
	n := len(labels)
	if v == "" || n < 2 {
		return false
	}
	i := n - 2
	if n >= 3 && len(labels[n-1]) == 2 && slices.Contains([]string{"co", "com", "net", "org", "ac", "ne", "or", "gov"}, labels[n-2]) {
		i = n - 3
	}
	return productid.Norm(labels[i]) == v
}

// undecidedRows is the range rows the match read for the question, as text for the AI and the audit.
func (q Question) undecidedRows() []string {
	if q.Detail.Undecided == nil {
		return nil
	}
	return q.Detail.Undecided.Ranges
}

type citation struct{ text, url string }

// citedText is the text the AI's source number points at: a page (1-based) or the record (0).
func citedText(source int, pages []FetchedPage, record string) citation {
	if source >= 1 && source <= len(pages) {
		return citation{text: pages[source-1].Text, url: pages[source-1].URL}
	}
	return citation{text: record}
}

// citeSource marks the page a verdict's quote is from.
func citeSource(sources []CheckSource, url string) []CheckSource {
	out := slices.Clone(sources)
	for i := range out {
		if out[i].URL == url {
			out[i].Cited = true
		}
	}
	return out
}

func advisoryReason(v advisoryVerdict) string {
	if v.verdict == VerdictAffected {
		return "The vendor's advisory lists a range of releases that contains this version."
	}
	return "The vendor's advisory states the fixed release of this version's release line, and this version is at or past it."
}

// The tags of the references a check reads, in the order it reads them, in the catalogue's words (the CVE record's, which NVD's tags
// are stored in too); a page tagged exploit is never fetched.
var refTagOrder = []string{"vendor-advisory", "release-notes", "patch", "mitigation", "third-party-advisory"}

// refTag is a reference tag in the catalogue's words: lower case, words joined by dashes ("Vendor Advisory" is vendor-advisory).
func refTag(t string) string { return strings.ToLower(strings.Join(strings.Fields(t), "-")) }

// chooseRefs picks the references a check reads, best first: https only, by tag (refTagOrder; untagged after them), a host that names
// the product's vendor first among equals; an http one as its https form (httpsForm); never one tagged exploit, broken link or not
// applicable. At most refCandidates, refsPerHost of one site; the fetcher
// reads up to 8 of them.
func chooseRefs(refs []RefLink, product string) []string {
	vendor, _, _ := strings.Cut(strings.ToLower(product), "|")
	vendor = strings.Fields(vendor + " x")[0]
	type cand struct {
		url  string
		rank int
	}
	var cs []cand
	for _, r := range refs {
		u := httpsForm(r.URL)
		if u == "" || slices.ContainsFunc(r.Tags, func(t string) bool {
			return refTag(t) == "exploit" || refTag(t) == "broken-link" || refTag(t) == "not-applicable"
		}) {
			continue
		}
		rank := len(refTagOrder) * 2
		for i, t := range refTagOrder {
			if slices.ContainsFunc(r.Tags, func(x string) bool { return refTag(x) == t }) {
				rank = min(rank, i*2)
			}
		}
		host := strings.ToLower(strings.TrimPrefix(u, "https://"))
		if h, _, ok := strings.Cut(host, "/"); ok {
			host = h
		}
		if vendor == "" || !strings.Contains(host, vendor) {
			rank++
		}
		cs = append(cs, cand{u, rank})
	}
	slices.SortStableFunc(cs, func(a, b cand) int { return a.rank - b.rank })
	var out []string
	perHost := map[string]int{}
	for _, c := range cs {
		if len(out) == refCandidates {
			break
		}
		host := strings.ToLower(strings.TrimPrefix(c.url, "https://"))
		host, _, _ = strings.Cut(host, "/")
		if perHost[host] == refsPerHost { // copies of one list (a mailing-list archive) leave room for other sites
			continue
		}
		perHost[host]++
		out = append(out, c.url)
	}
	return out
}

// httpsForm is a reference's address as the box reads it: https as it is, http as its https form (old records cite the vendor's
// advisory over http; the site redirects or serves the same page); "" for any other scheme.
func httpsForm(raw string) string {
	low := strings.ToLower(raw)
	switch {
	case strings.HasPrefix(low, "https://"):
		return raw
	case strings.HasPrefix(low, "http://"):
		return "https://" + raw[len("http://"):]
	}
	return ""
}

// refCandidates is the most references a check hands the box's fetcher, which reads up to 8 usable ones (vendor's first);
// refsPerHost the most of one site.
const (
	refCandidates = 16
	refsPerHost   = 2
)

// storeChecks stores the checks and readings of one CVE in one write: a key checked meanwhile keeps its first check; a reading found
// unchanged by a new fetch (seen) is touched.
func (s *Service) storeChecks(ctx context.Context, cs []Check, readings []LineStatement, seen []string, moved []rehash, promote []string) error {
	now := s.now()
	return s.cfg.DB.Write(ctx, func(tx *sql.Tx) error {
		for _, c := range cs {
			if err := insertCheck(ctx, tx, c); err != nil {
				return err
			}
		}
		idx := s.community.idx.Load() // the feed as it is when the write begins: a newer one was swapped in before it withdrew anything
		for _, st := range readings {
			if !idx.carries(st) {
				continue // read from a feed since replaced that no longer carries its item: the line stays due, read from the current one
			}
			st.Key = st.identity() // what the reading states, as every check of it last left it
			if err := storeStatement(ctx, tx, st); err != nil {
				return err
			}
			if st.Research != nil {
				if err := storeResearch(ctx, tx, st.Key, *st.Research); err != nil {
					return err
				}
			}
		}
		for _, m := range moved {
			if err := rehashStatement(ctx, tx, m.key, m.record, m.ids, now); err != nil {
				return err
			}
		}
		for _, k := range seen {
			if err := touchStatement(ctx, tx, k, now); err != nil {
				return err
			}
		}
		for _, k := range promote {
			if _, err := tx.ExecContext(ctx, `UPDATE fnd_line_research SET detail = json_set(detail, '$.reader', ?) WHERE statement_key = ?`, researchReader, k); err != nil {
				return fmt.Errorf("findings: moving a research to the current version: %w", err)
			}
		}
		return nil
	})
}

// ---- proposals ----

// ConfirmProposal is a person's "yes" to an AI proposal of one possible CVE (question id): affected records the finding, whose basis
// and confirmation come from who stated the version (never from the AI), with the AI's quote as its evidence; not affected answers the
// question "not affected" (listed under Answered, can be asked again). One audit row, the finding's history.
// admin says the person may record "affected" on their word (as answering affected); without it an affected proposal is 403.
func (s *Service) ConfirmProposal(ctx context.Context, questionID, user string, admin bool) (string, error) {
	if err := ValidUser(user); err != nil {
		return "", err
	}
	var found string
	err := s.write(ctx, func(tx *sql.Tx, now time.Time, emit func(string, any)) error {
		var err error
		found, err = s.confirmOne(ctx, tx, questionID, user, now, emit, nil, admin)
		return err
	})
	return found, err
}

// confirmOne confirms the proposal of one question inside a write. exploited is set when the confirmation is one of a bulk: an
// exploited CVE proposed not affected is then refused (ErrProposalPerRow).
func (s *Service) confirmOne(ctx context.Context, tx *sql.Tx, questionID, user string, now time.Time, emit func(string, any), exploited map[string]bool,
	admin bool) (string, error) {
	q, err := scanQuestion(tx.QueryRowContext(ctx, `SELECT `+questionColumns+` FROM fnd_question WHERE id = ?`, questionID))
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNoProposal
	}
	if err != nil {
		return "", fmt.Errorf("findings: reading a question: %w", err)
	}
	if q.Answer != "" || q.CheckKey == "" || q.CVE == "" {
		return "", ErrNoProposal
	}
	cs, err := checksFor(ctx, tx, []Question{q})
	if err != nil {
		return "", err
	}
	c, ok := cs[q.CheckKey]
	if (!ok || !c.Settled() || c.Stale) && q.Detail.Check != nil { // the AI's reading of the line, as the lists show it
		rs, err := readingsFor(ctx, tx, []Question{q})
		if err != nil {
			return "", err
		}
		if r, okR := rs[q.CheckKey]; okR && r.applied != nil {
			c, ok = r.applied.asCheck(*q.Detail.Check), true
		}
	}
	if !ok || !c.Proposal() {
		return "", ErrNoProposal
	}
	if c.Verdict == VerdictAffected && !admin {
		return "", ErrNeedsAdmin
	}
	if exploited != nil && c.Verdict == VerdictNotAffected && exploited[q.CVE] {
		return "", ErrProposalPerRow
	}
	found := ""
	answer := AnswerNotAffected
	if c.Verdict == VerdictAffected {
		answer = AnswerAffected
		a, okA, err := s.cfg.Inventory.MatchInput(ctx, q.AssetID)
		if err != nil {
			return "", fmt.Errorf("findings: reading the device: %w", err)
		}
		if !okA {
			return "", ErrNoProposal
		}
		lines := deviceLines(a)
		// the CVE's entry as the match reads it (an exploited list's, or the catalogue's for a CVE on none): its fix and urgency
		vs, err := s.cfg.Feeds.MatchSet(ctx, NewMatchScope([]Asset{a}, []string{q.CVE}))
		if err != nil {
			return "", fmt.Errorf("findings: reading the catalogue: %w", err)
		}
		v := Vuln{CVE: q.CVE}
		if i := slices.IndexFunc(vs, func(x Vuln) bool { return x.CVE == q.CVE }); i >= 0 {
			v = vs[i]
		}
		d, okD := lineDetection(a, lines, q.SoftwareID, v, RangeAIConfirmed, Evidence{Summary: aiConfirmedNote(Question{AnsweredBy: user, Detail: q.Detail}, c), CheckedAt: now})
		if !okD {
			return "", ErrNoProposal
		}
		fs, err := queryFindings(ctx, tx, `asset_id = ? AND cve = ? AND ifnull(software_id, '') = ?`, q.AssetID, q.CVE, q.SoftwareID)
		if err != nil {
			return "", err
		}
		f, isNew := Finding{ID: store.NewID("f"), AssetID: q.AssetID, CVE: q.CVE}, true
		if len(fs) == 1 {
			f, isNew = fs[0], false
		}
		g, _, err := s.step(ctx, tx, f, isNew, Trigger{Kind: TrDetected, At: now, Detection: d}, emit)
		if err != nil {
			return "", err
		}
		found = g.ID
	}
	if _, err := tx.ExecContext(ctx, `UPDATE fnd_question SET answer = ?, answered_by = ?, answered_at = ?, answered_how = ? WHERE id = ?`, answer, user,
		store.FormatTS(now), AnsweredProposal, q.ID); err != nil {
		return "", fmt.Errorf("findings: answering a question: %w", err)
	}
	detail := questionAuditDetail(q, "confirmed the AI proposal "+strings.ReplaceAll(c.Verdict, "_", " ")+" ("+c.Confidence+")")
	if c.Quote != "" {
		detail += ": \"" + oneLine(c.Quote, 200) + "\""
	}
	return found, s.cfg.Audit.Append(ctx, tx, audit.Entry{User: user, Action: "findings.proposal_confirmed", Target: q.ID, Detail: clipBytes(detail, 500)})
}

// RejectProposal is a person's "no" to an AI proposal or to the AI's reading of a vendor's statement (key: a check key or a reading's
// key). A proposal's check stays stored (it is not asked again) and is marked rejected, so the CVE is possible again on every device
// that shares it. A reading is marked rejected and stays stored, so the same page is never applied again: every device on its line is
// matched again at once, a finding it opened closes, and its CVE is possible again until a changed page or record is read. One audit
// row.
func (s *Service) RejectProposal(ctx context.Context, key, user string) error {
	if err := ValidUser(user); err != nil {
		return err
	}
	if !checkKeyRE.MatchString(key) {
		return ErrNoProposal
	}
	var devices []string
	err := s.write(ctx, func(tx *sql.Tx, now time.Time, _ func(string, any)) error {
		devices = nil
		res, err := tx.ExecContext(ctx, `UPDATE fnd_line_statement SET rejected_by = ?, rejected_at = ? WHERE statement_key = ? AND rejected_by IS NULL`,
			user, store.FormatTS(now), key)
		if err != nil {
			return fmt.Errorf("findings: rejecting a reading: %w", err)
		}
		if n, _ := res.RowsAffected(); n == 1 {
			st, err := scanStatement(tx.QueryRowContext(ctx, `SELECT `+statementColumns+` FROM fnd_line_statement WHERE statement_key = ?`, key))
			if err != nil {
				return fmt.Errorf("findings: reading a reading: %w", err)
			}
			// one rejection covers the line's other readings that say the same for a version (coveredBy, in the resolution)
			if devices, err = devicesOfCVE(ctx, tx, st.CVE); err != nil {
				return err
			}
			where := cmpNonEmpty(st.Host, "the CVE record")
			return s.cfg.Audit.Append(ctx, tx, audit.Entry{User: user, Action: "findings.ai_reading_rejected", Target: key,
				Detail: clipBytes(fmt.Sprintf("%s on %s line %s: rejected the AI's reading of %s (%s)", st.CVE, st.Product, st.Line, where,
					strings.ReplaceAll(st.Status, "_", " ")), 500)})
		}
		res, err = tx.ExecContext(ctx, `UPDATE fnd_possible_check SET rejected_by = ?, rejected_at = ? WHERE check_key = ? AND decided_by = 'ai' AND verdict <> 'unsure'
			AND rejected_by IS NULL`, user, store.FormatTS(now), key)
		if err != nil {
			return fmt.Errorf("findings: rejecting a proposal: %w", err)
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNoProposal
		}
		cs, err := checksOf(ctx, tx, []string{key})
		if err != nil {
			return err
		}
		c := cs[key]
		return s.cfg.Audit.Append(ctx, tx, audit.Entry{User: user, Action: "findings.proposal_rejected", Target: key,
			Detail: clipBytes(fmt.Sprintf("%s on %s %s: rejected the AI proposal %s", c.CVE, c.ID.Product, c.ID.Version, strings.ReplaceAll(c.Verdict, "_", " ")), 500)})
	})
	if err != nil {
		return err
	}
	s.rematch(ctx, devices, "a rejected reading") // the rejection applies to every device on the line now, through the match (the one detection writer)
	return nil
}

// devicesOfCVE is every device with a finding the AI's reading opened or a question about cve.
func devicesOfCVE(ctx context.Context, q querier, cve string) ([]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT asset_id FROM fnd_finding WHERE cve = ?1 AND range_origin = ?2 UNION SELECT asset_id FROM fnd_question WHERE cve = ?1
		ORDER BY 1`, cve, RangeAIRead)
	if err != nil {
		return nil, fmt.Errorf("findings: reading the devices of a CVE: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("findings: reading the devices of a CVE: %w", err)
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// ownVendors is the vendor's name as the product key and the catalogue write it (lower case).
func ownVendors(product string) []string {
	vendor, _, _ := strings.Cut(product, "|")
	out := []string{strings.ToLower(strings.TrimSpace(vendor))}
	if p, ok := productid.ByKey(product); ok && p.Vendor != "" {
		out = append(out, strings.ToLower(strings.TrimSpace(p.Vendor)))
	}
	return out
}
