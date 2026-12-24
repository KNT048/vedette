package findings

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/knt048/vedette/core/pagetext"
	"github.com/knt048/vedette/core/productid"
	"github.com/knt048/vedette/core/store"
)

// P-12 The customer's AI researches what the box cannot decide. Where the box's own readers (the record's rows, NVD, a vendor's CSAF
// or plain-text ranges on a reference page) decide nothing, the check asks the research job once per (CVE, product, release line), for
// every device and version on that line: findings hands it a digest of what the box read for free (the record's rows and who wrote
// each, the references with their tags, the pages the box read), apart from it the dates Vedette's own data holds (researchFacts),
// and the kinds of devices the line runs on, never a device's name or address. The answer is kept as the line's reading
// (fnd_line_statement, P-6) with the research behind it (fnd_line_research: the layer, where the quote was found, the tokens and every
// step), and applied by the match like any reading:
//
//   - "affected" with a quote the box found (in text the AI's tools returned, in the digest, or on a live fetch of the cited page)
//     opens a finding, range origin ai_read; with no checked quote it decides nothing;
//   - "not affected" never closes anything: it waits for a person in the review queue (GET /findings/review);
//   - "unsure" keeps the CVE possible with the AI's reason.
//
// A reading survives a re-read of the CVE record (a new stamp: a reader update, a new row elsewhere) while its quote is still found in
// the new record text or on the cited page: its record identity moves on, no tokens are spent.

// ResearchRequest is one research: one CVE for one release line (Item), with the public record, the pages the box read and the digest
// findings built from them.
type ResearchRequest struct {
	CVE, Description string
	Rows             []string
	Item             ProposeItem
	Pages            []FetchedPage
	Digest           string
	// Facts are the dates Vedette's own data holds beside the record (researchFacts). They travel apart from the digest and are never a
	// text a quote is looked up in: a quote found there would be credited to the CVE record (researchVerdict), and these are not its
	// words.
	Facts     string
	Platforms []string // the kinds of devices the line runs on ("workstation, Microsoft Windows 11 Pro"), no names or addresses
	// Excerpts are what the AI reads of the pages (researchExcerpts); Pages stay whole for the quote check. VendorRows: the record has
	// rows its writer, the vendor, states; VendorPage: a page of the vendor was read.
	Excerpts               []Excerpt
	VendorRows, VendorPage bool
	// Published is the day the CVE was published (zero when unknown): the research of an old CVE may keep to the box's own data.
	Published time.Time
	// Researched: an earlier line's research of this CVE (a product of the same vendor) went to the web, and the pages it read are among
	// Pages: this one does not search and fetch the same sources again (checkCVE).
	Researched bool
	// Ask is the line's question in the ai module's ledger (researchItem, researchPrint): the automatic research is refused when it is
	// not due; a person's research is recorded.
	Ask *AskQuery
}

// Excerpt is one passage cut from a page the box read: Source is the page's number in ResearchRequest.Pages (1-based).
type Excerpt struct {
	Source int
	URL    string
	Text   string
}

// excerptBudget is the most characters of excerpts one research carries.
const excerptBudget = 24000

// researchExcerpts cuts from the pages the box read (in their order: the vendor's first) the passages that name the CVE or an advisory
// the record cites (pagetext.Cut: a table row with its header rows, a heading's section, a paragraph with its heading, a short page
// whole, the head of a page about the CVE and its rows naming the product), each passage once, at most excerptBudget characters.
func researchExcerpts(cve string, rec CVERecordText, pages []FetchedPage, product string) []Excerpt {
	refs := make([]string, 0, len(rec.Refs))
	for _, r := range rec.Refs {
		refs = append(refs, r.URL)
	}
	advs := pagetext.AdvisoryIDs(rec.Description+"\n"+rec.Solution, refs)
	ids := pagetext.IDPattern(cve, advs)
	vendor, name, _ := strings.Cut(product, "|")
	prx := pagetext.ProductPattern(vendor, strings.ReplaceAll(name, "_", " "))
	seen := map[string]bool{}
	var out []Excerpt
	total := 0
	for i, p := range pages {
		if p.Status != "ok" {
			continue
		}
		for _, ps := range pagetext.Cut(p.Blocks, ids, prx, pagetext.Dedicated(p.URL, p.Title, cve, advs, p.Vendor)) {
			key := strings.ToLower(strings.Join(strings.Fields(ps.Text), " "))
			if seen[key] {
				continue // the same passage twice (mirrored errata, a page and its copy)
			}
			if total+len(ps.Text) > excerptBudget {
				return out
			}
			seen[key] = true
			total += len(ps.Text)
			out = append(out, Excerpt{Source: i + 1, URL: p.URL, Text: ps.Text})
		}
	}
	return out
}

// ResearchStep is one layer of a research as it ran (contract.ts AiResearchStep).
type ResearchStep struct {
	Layer      string   `json:"layer"`
	Model      string   `json:"model"`
	Profile    string   `json:"profile"`
	Web        string   `json:"web"`
	TokensIn   int      `json:"tokens_in"`
	TokensOut  int      `json:"tokens_out"`
	Searches   int      `json:"searches"`
	Pages      []string `json:"pages"`
	Verdict    string   `json:"verdict"`
	Confidence string   `json:"confidence"`
	QuoteCheck string   `json:"quote_check"`
	Error      string   `json:"error,omitempty"`
	// ExcerptChars is the characters of excerpts the call carried (Web none: the excerpts only; provider or box: the web fallback).
	ExcerptChars int `json:"excerpt_chars"`
	// Refused are the addresses the AI asked the box's fetch tool for that the job's data did not hold: not opened (at most 20).
	Refused []string `json:"refused,omitempty"`
}

// ResearchAnswer is the answer of a research as findings reads it: Verdict is the answer as a reading of the line (Status affected,
// not_affected or unsure, or fixed when the AI named the fix; its bounds, line, quote, reason and the product it inferred from; Source
// is set by findings), URL the page of the quote ("" for the digest), QuoteCheck where the box found the quote (tool, digest, live,
// not_found, none) and QuotedText the text it was found in.
type ResearchAnswer struct {
	Verdict                    ProposeVerdict
	Confidence, Basis, Trap    string
	URL                        string
	QuoteCheck, QuotedText     string
	Mode, Layer, Note          string
	Model, Profile, ActivityID string
	Steps                      []ResearchStep
	TokensIn, TokensOut        int
	Fallback                   bool // a call with web tools ran
	// Ground is what a "not affected" rests on beyond the quote: "none", or GroundReleasedAfterFix with ReleaseQuote, the sentence of the
	// line's first release with its date, from ReleaseURL ("" for the digest), and ReleaseCheck, where the box found it.
	Ground, ReleaseQuote, ReleaseURL, ReleaseCheck string
	// FixQuote is a sentence dating the vendor's fix, from FixURL, and FixCheck where the box found it: a later line of an exploited CVE
	// needs it (releasedAfterFix).
	FixQuote, FixURL, FixCheck string
	// Fetch is what the box read for the research (set by findings): the pages, their bytes, and the excerpts' characters.
	Fetch ResearchFetch
	// Read are the pages the research's tools read with their text (Status ok): handed to the research of the CVE's next line.
	Read []FetchedPage
	// Claims are the version ranges the research's sources state for the product on every release train, and Default what a source says
	// of the versions it does not list (Status "" or "unknown": nothing): asked only while the box shares its research, each quote
	// looked up in what the research read (QuoteCheck). Findings keeps the ones it can share (researchClaims).
	Claims  []AnswerClaim
	Default AnswerClaim
	// Partial is the layer a stop left to run after this answer was paid for ("" when the research ran whole): the answer stands, and
	// the line is researched once more for that layer alone.
	Partial string
}

// AnswerClaim is one statement of a research's sources about the product: Status affected or unaffected, the bounds as the page
// writes them, the page (URL, "" for the CVE record) and its sentence, and where the box found the sentence (QuoteCheck: tool or digest,
// never a live fetch).
type AnswerClaim struct {
	Status, Introduced, Fixed, LastAffected string
	URL, Quote, QuoteCheck                  string
}

// ResearchFetch is what the box read for one research: the reference pages read, their bytes as received, and the excerpts cut.
type ResearchFetch struct {
	Pages        int `json:"pages"`
	Bytes        int `json:"bytes"`
	ExcerptChars int `json:"excerpt_chars"`
}

// researchReader is the version of the research: a line read by an older one is researched again once (toResearch). 2: the box's
// excerpts first, the web only as a fallback.
// 3: http references read as https, no web for a vendor-written record, the shown name with the version.
// 4: a line first released after every stated fix may be proposed not affected (releasedAfterFix); a reading of 3 that opened nothing
// is researched once more (toResearch), one that opened a finding stays.
// 5: a CVE published more than 24 months ago is researched from the box's own data only (the AI setting, ReadBudget.OldBefore); a line
// of such a CVE whose earlier research went to the web and still stands as a possible CVE is researched once more under that rule
// (checkCVE); no other line is researched again for this version.
const researchReader = 5

// The quote checks of a research (fnd_line_research.quote_check).
const (
	QuoteTool     = "tool"
	QuoteDigest   = "digest"
	QuoteLive     = "live"
	QuoteNotFound = "not_found"
	QuoteNone     = "none"
	// QuotePerson: a reading from an earlier shared research feed whose quote the feed's maintainer read on the page by eye; the feed
	// no longer carries such claims, and a reading of this box's own research never has it. Kept as a stored value only.
	QuotePerson = "person"
)

func quoteChecked(c string) bool { return c == QuoteTool || c == QuoteDigest || c == QuoteLive }

// LineResearch is one row of fnd_line_research: the research behind a reading.
type LineResearch struct {
	Layer      string         `json:"layer"`
	QuoteCheck string         `json:"quote_check"`
	Tokens     int            `json:"tokens"`
	Detail     ResearchDetail `json:"detail"`
}

// ResearchDetail is fnd_line_research.detail: the mode, the AI's own answer (before the box's checks of the reading), its confidence
// and the trap it checked, what the research could not do, and every layer.
type ResearchDetail struct {
	Mode       string         `json:"mode"`
	Verdict    string         `json:"verdict"`
	Confidence string         `json:"confidence"`
	Basis      string         `json:"basis"`
	FixedIn    string         `json:"fixed_in"`
	Trap       string         `json:"trap"`
	Note       string         `json:"note"`
	Steps      []ResearchStep `json:"steps"`
	// Reader is the research's version (researchReader); 0 for one before the excerpts.
	Reader   int           `json:"reader"`
	Fallback bool          `json:"fallback"`
	Fetch    ResearchFetch `json:"fetch"`
	// ReleasedAfterFix is the box's check of a line the vendor's list leaves out, first released after every fix it states: set only
	// when the reading's "not affected" rests on it (a proposal a person confirms).
	ReleasedAfterFix *ReleasedAfterFix `json:"released_after_fix,omitempty"`
	// Community is set only on a reading of the shared research feed (mode community): who shared it and where its quote is. nil
	// otherwise, and on a community reading stored before it was kept.
	Community *CommunityResearch `json:"community,omitempty"`
	// Claims are what the research's sources state about the product on every release train (researchClaims), as the shared research
	// feed carries them: kept in fnd_line_research.detail only (storedDetail), never shown by the API.
	Claims []ResearchClaim `json:"-"`
	// Partial is the layer a stop left to run (ResearchAnswer.Partial): kept in fnd_line_research.detail only, the line stays due
	// until a research runs it.
	Partial string `json:"-"`
	// Guarded says the box stored what a held answer's guards need (heldanswer.go): its page was checked and OwnRow is read from the
	// record. OwnRow says the record has its own row of the product on the line. Both kept in fnd_line_research.detail only.
	Guarded bool `json:"-"`
	OwnRow  bool `json:"-"`
}

// ResearchClaim is one fact a research's sources state about the product, kept for the shared research feed: an affected or unaffected
// range (its bounds canonical in Scheme, the product's wire scheme) or a page's default (no bounds), the page ("" for the CVE record),
// its sentence, and where the box found the sentence.
type ResearchClaim struct {
	Status       string `json:"status"`
	Scope        string `json:"scope"`
	Scheme       string `json:"scheme"`
	Introduced   string `json:"introduced,omitempty"`
	Fixed        string `json:"fixed,omitempty"`
	LastAffected string `json:"last_affected,omitempty"`
	URL          string `json:"url,omitempty"`
	Quote        string `json:"quote"`
	QuoteCheck   string `json:"quote_check"`
}

// CommunityResearch is what a reading of the shared research feed says about its source (ResearchDetail.Community): the finding page and
// Review AI answers show it under "From the community".
type CommunityResearch struct {
	Contributors int `json:"contributors"` // how many other boxes had shared the item when this box read it (the feed's count; display only)
	// VendorDomain: the quote is on a page of a registrable domain the product vendor's own CNA gives in the CVE Program's list
	// (PossibleChecker.VendorDomains, vendorPage: the same test a vendor's CSAF or OpenVEX document passes; never a page anyone can write
	// on, nor a page of a site of many projects), as this box computed it when it
	// read the item, never the feed's word; false for a quote from the CVE record, from any other site, or when the list could not be read.
	VendorDomain bool `json:"vendor_domain"`
	// Feed and Item are the feed version the reading came in and the key of the claim that decided it (communityfeed.ClaimKey); CPE is
	// the claim's product id (its vendor and product name the closing gate's scope: communityProofs); Withdrawn is when a later feed no
	// longer carried that item, or the feed was switched off (zero while it stands). Kept in fnd_line_research.detail only
	// (storedCommunity): the API never shows them, and a withdrawn reading is never shown at all.
	// Verified: this box found the quote itself, in the CVE record or on the page it read (QuoteDigest, QuoteLive of its own reading);
	// false when the item's own quote check stands, whatever it claims.
	Verified  bool      `json:"-"`
	Feed      string    `json:"-"`
	Item      string    `json:"-"`
	CPE       string    `json:"-"`
	Withdrawn time.Time `json:"-"`
	// Default: the deciding claim is a page's default (what it says of the versions it lists no range for); it then decides only the
	// Versions it was read for (communityVersion), as the page's other ranges and the trains they end on decided which those are.
	Default  bool     `json:"-"`
	Versions []string `json:"-"`
}

// storedCommunity is CommunityResearch as fnd_line_research.detail keeps it, with the marks the API leaves out.
type storedCommunity struct {
	Contributors int       `json:"contributors"`
	VendorDomain bool      `json:"vendor_domain"`
	Verified     bool      `json:"verified,omitempty"`
	Feed         string    `json:"feed,omitempty"`
	Item         string    `json:"item,omitempty"`
	CPE          string    `json:"cpe,omitempty"`
	Withdrawn    time.Time `json:"withdrawn,omitzero"`
	Default      bool      `json:"default,omitempty"`
	Versions     []string  `json:"versions,omitempty"`
}

func (c CommunityResearch) stored() storedCommunity {
	return storedCommunity(c)
}

// UnmarshalJSON reads the stored form (storedCommunity): the marks come back with the reading.
func (c *CommunityResearch) UnmarshalJSON(b []byte) error {
	var s storedCommunity
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	*c = CommunityResearch(s)
	return nil
}

// storedDetail is the JSON fnd_line_research.detail keeps: the detail, its community part in the stored form.
func storedDetail(d ResearchDetail) ([]byte, error) {
	out := struct {
		ResearchDetail
		Community *storedCommunity `json:"community,omitempty"` // shadows ResearchDetail.Community
		Claims    []ResearchClaim  `json:"claims,omitempty"`
		Partial   string           `json:"partial,omitempty"`
		Guarded   bool             `json:"guarded,omitempty"`
		OwnRow    bool             `json:"own_row,omitempty"`
	}{ResearchDetail: d, Claims: d.Claims, Partial: d.Partial, Guarded: d.Guarded, OwnRow: d.OwnRow}
	if d.Community != nil {
		c := d.Community.stored()
		out.Community = &c
	}
	return json.Marshal(out)
}

func lineResearchOf(a ResearchAnswer) LineResearch {
	layer := a.Layer
	if layer != "strong" {
		layer = "quick"
	}
	qc := a.QuoteCheck
	if !quoteChecked(qc) && qc != QuoteNone {
		qc = QuoteNotFound
	}
	steps := a.Steps
	if steps == nil {
		steps = []ResearchStep{}
	}
	for i := range steps {
		if steps[i].Pages == nil {
			steps[i].Pages = []string{}
		}
	}
	return LineResearch{Layer: layer, QuoteCheck: qc, Tokens: max(0, a.TokensIn+a.TokensOut), Detail: ResearchDetail{Mode: oneLine(a.Mode, 20),
		Verdict: oneLine(a.Verdict.Status, 20), Confidence: oneLine(a.Confidence, 10), Basis: oneLine(a.Basis, 10), FixedIn: oneLine(a.Verdict.FixedIn, 100),
		Trap: oneLine(a.Trap, 300), Note: oneLine(a.Note, 300), Steps: steps, Reader: researchReader, Fallback: a.Fallback, Fetch: a.Fetch,
		Partial: oneLine(a.Partial, 20)}}
}

func storeResearch(ctx context.Context, tx *sql.Tx, key string, r LineResearch) error {
	b, err := storedDetail(r.Detail)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO fnd_line_research (statement_key, layer, quote_check, tokens, detail) VALUES (?, ?, ?, ?, ?)
		ON CONFLICT (statement_key) DO UPDATE SET layer = excluded.layer, quote_check = excluded.quote_check, tokens = excluded.tokens, detail = excluded.detail`,
		key, r.Layer, r.QuoteCheck, r.Tokens, string(b)); err != nil {
		return fmt.Errorf("findings: storing a research: %w", err)
	}
	return nil
}

// researchColumn reads the research of a reading with it ("" when none), as one JSON object.
const researchColumn = `ifnull((SELECT json_object('layer', r.layer, 'quote_check', r.quote_check, 'tokens', r.tokens, 'detail', json(r.detail))
	FROM fnd_line_research r WHERE r.statement_key = fnd_line_statement.statement_key), '')`

func parseResearch(s string) *LineResearch {
	if s == "" {
		return nil
	}
	var r LineResearch
	if json.Unmarshal([]byte(s), &r) != nil {
		return nil
	}
	var claims struct {
		Detail struct {
			Claims  []ResearchClaim `json:"claims"`
			Partial string          `json:"partial"`
			Guarded bool            `json:"guarded"`
			OwnRow  bool            `json:"own_row"`
		} `json:"detail"`
	}
	if json.Unmarshal([]byte(s), &claims) == nil {
		r.Detail.Claims, r.Detail.Partial = claims.Detail.Claims, claims.Detail.Partial
		r.Detail.Guarded, r.Detail.OwnRow = claims.Detail.Guarded, claims.Detail.OwnRow
	}
	if r.Detail.Steps == nil {
		r.Detail.Steps = []ResearchStep{}
	}
	return &r
}

// researchDigest is what the box read for free about the CVE, for the research: who wrote the record and whether that is the vendor,
// the description and the vendor's solution, every row with where it comes from, and the references with their tags.
func researchDigest(cve string, rec CVERecordText, rows []string) string {
	var b strings.Builder
	b.WriteString(cve + "\n")
	vendorRow, cnaRow := false, false
	for _, r := range rec.Rows {
		vendorRow = vendorRow || r.VendorCNA
		cnaRow = cnaRow || r.Origin == "cna"
	}
	switch {
	case vendorRow:
		b.WriteString("Record writer: the vendor's own CNA (its rows are the vendor's word on its releases).\n")
	case cnaRow:
		b.WriteString("Record writer: a third party, not the vendor (its rows list what it tested; they never prove other releases unaffected).\n")
	}
	if !rec.Read {
		b.WriteString("Only NVD's copy of the record is held (the CNA's record was not read).\n")
	}
	// each on one line: a quote is checked inside one line of the digest (it never joins two)
	flat := func(s string) string { return strings.Join(strings.Fields(s), " ") }
	if d := flat(rec.Description); d != "" {
		b.WriteString(pagetext.LabelDescription + clipBytes(d, 1500) + "\n")
	}
	if s := flat(rec.Solution); s != "" {
		b.WriteString(pagetext.LabelSolution + clipBytes(s, 600) + "\n")
	}
	if w := flat(rec.Workaround); w != "" {
		b.WriteString(pagetext.LabelWorkaround + clipBytes(w, 400) + "\n")
	}
	for _, r := range rows {
		b.WriteString(pagetext.LabelRecordRow + clipBytes(r, 300) + "\n")
	}
	for _, r := range rec.Rows {
		if r.DefaultStatus != "" && r.DefaultStatus != "unknown" {
			fmt.Fprintf(&b, "Default status of %s %s rows: %s\n", r.Vendor, r.Product, r.DefaultStatus)
		}
	}
	for i, r := range rec.Refs {
		if i == 25 {
			break
		}
		b.WriteString(pagetext.LabelReference + clipBytes(r.URL, 300))
		if len(r.Tags) > 0 {
			b.WriteString(" [" + strings.Join(r.Tags, ", ") + "]")
		}
		b.WriteString("\n")
	}
	return strings.TrimSpace(b.String())
}

// researchFacts is what Vedette's own data holds of the CVE beside the record, one fact a line, for the research beside the digest
// (ResearchRequest.Facts, never the record's words): the day the CVE was published (the record's day, not the fix's); for each product
// the line's own rows name (keyProduct), the day the release line holding an installed release was first released (endoflife.date,
// releaseLineOf; never for a pre-release build, which ships before its line's first release, notPlainRelease, as lineAfterFix) and the
// fixed releases NVD or the product's own CNA states (FixBounds, nearestFixes); and CISA's exploited-list entry, the day CISA added it
// and its required action. The fixes go with no day: a bound's day is only the latest a source may have stated them (NVD's last change
// of the CVE, or the day the box read the record), often years after the fix, and read as the fix's day it would put a later line
// before it. Nothing of another list (VulnCheck's data stays on the box), nothing of a device. Whole facts only, at most factsBudget
// bytes: past it a whole fact is left out, never cut, the fixes before the release lines (the digest's rows state the fixes too, only
// the facts give a line's first release day; the publication day and CISA's entry are short and always kept). A fixed release longer
// than factsFixLen is counted, never cut. "" when Vedette holds none of them.
func researchFacts(rec CVERecordText, v Vuln, product string, versions []string) string {
	return wholeFacts(factsOf(rec, v, product, versions), factsBudget)
}

// fact is one line of researchFacts and its rank: past the budget, rank 0 is kept first, then 1, then 2.
type fact struct {
	text string
	rank int
}

// factsOf is researchFacts' facts in their order: the publication day and CISA's entry rank 0 (short, always kept), the release lines 1
// (only the facts give a line's first release day), the fixed releases 2 (the digest's rows state them too).
func factsOf(rec CVERecordText, v Vuln, product string, versions []string) []fact {
	var facts []fact
	published := rec.Published
	if published.IsZero() {
		published = v.Published
	}
	if !published.IsZero() {
		facts = append(facts, fact{"Published: the CVE was published on " + published.UTC().Format(time.DateOnly) + " (the day of its record, not of its fix).", 0})
	}
	own := keyProduct(product)
	name := func(p ProductRef) string { return oneLine(p.Vendor, 60) + " " + oneLine(p.Product, 60) }
	seen := map[string]bool{}
	for _, r := range v.Releases {
		if !own(r.Product) {
			continue
		}
		for _, ver := range versions {
			if notPlainRelease(ver) {
				continue
			}
			l, ok := releaseLineOf([]ProductReleases{r}, r.Product, ver)
			if k := productid.NormKey(r.Product.Vendor, r.Product.Product) + "|" + l.Line; ok && !seen[k] {
				seen[k] = true
				facts = append(facts, fact{fmt.Sprintf("Release line: %s %s was first released on %s (%s).", name(r.Product), oneLine(l.Line, 40),
					l.Released.Format(time.DateOnly), releaseDateSource), 1})
			}
		}
	}
	var refs []ProductRef // the products with fixes, in the bounds' order, each once with every fix its bounds state
	fixes, long := map[string][]string{}, map[string][]string{}
	for _, f := range v.FixBounds {
		if !own(f.Product) {
			continue
		}
		k := productid.NormKey(f.Product.Vendor, f.Product.Product)
		if !slices.ContainsFunc(refs, func(r ProductRef) bool { return productid.NormKey(r.Vendor, r.Product) == k }) {
			refs = append(refs, f.Product)
		}
		for _, x := range f.Fixes {
			switch x = oneLine(x, 200); {
			case x == "" || slices.Contains(fixes[k], x) || slices.Contains(long[k], x):
			case utf8.RuneCountInString(x) > factsFixLen: // never cut inside a release: counted, not listed
				long[k] = append(long[k], x)
			default:
				fixes[k] = append(fixes[k], x)
			}
		}
	}
	ref := ""
	if len(versions) > 0 {
		ref = versions[0]
	}
	for _, p := range refs {
		k := productid.NormKey(p.Vendor, p.Product)
		list, below, above, other := nearestFixes(fixes[k], ref)
		if len(list) == 0 {
			continue
		}
		var more []string
		if below > 0 {
			more = append(more, fmt.Sprintf("%d more below %s", below, list[0]))
		}
		if above > 0 {
			more = append(more, fmt.Sprintf("%d more above %s", above, list[len(list)-1]))
		}
		if other > 0 {
			more = append(more, fmt.Sprintf("%d more", other))
		}
		if n := len(long[k]); n > 0 {
			more = append(more, fmt.Sprintf("%d more too long to list", n))
		}
		text := strings.Join(list, ", ")
		if len(more) > 0 {
			text += " and " + strings.Join(more, " and ")
		}
		facts = append(facts, fact{fmt.Sprintf("Fixes stated: NVD's or the vendor's own rows of %s state the fixed releases %s.", name(p), text), 2})
	}
	if cisaListed(v) {
		f := "Exploited: the CVE is on CISA's Known Exploited Vulnerabilities catalog"
		if !v.DateAdded.IsZero() {
			f += ", added on " + v.DateAdded.UTC().Format(time.DateOnly)
		}
		f += "."
		if a := oneLine(v.RequiredAction, 300); a != "" {
			f += " CISA's required action: " + a
		}
		facts = append(facts, fact{f, 0})
	}
	return facts
}

// wholeFacts is the facts as lines within budget bytes, in their order: each whole or not at all, by rank (a fact that does not fit is
// left out and the next one tried).
func wholeFacts(facts []fact, budget int) string {
	kept, size := make([]bool, len(facts)), 0
	for rank := range 3 {
		for i, f := range facts {
			if f.rank == rank && size+len(f.text)+1 <= budget+1 { // one line break between two facts
				kept[i], size = true, size+len(f.text)+1
			}
		}
	}
	var b strings.Builder
	for i, f := range facts {
		if kept[i] {
			b.WriteString(f.text + "\n")
		}
	}
	return strings.TrimSpace(b.String())
}

// factsBudget is the most bytes of facts one research carries, the ai module's researchFactsMax; factsFixes is the most fixed releases
// one fact lists (the rest are counted), and factsFixLen the most characters of one it lists (a longer one is counted, never cut).
const (
	factsBudget = 1500
	factsFixes  = 8
	factsFixLen = 40
)

// keyProduct says a product the CVE's rows name (as a CPE names it) is the catalogue product key: one of the catalogue product's NVD
// names, or, for a product the catalogue does not list, the key's own vendor and product, compared as productid.NormKey or as one
// productid.LooseKey.
func keyProduct(key string) func(ProductRef) bool {
	var keys []string
	if p, ok := productid.ByKey(key); ok && p.HasCPE() {
		for _, c := range p.CPEs {
			if !c.Prefix {
				keys = append(keys, productid.NormKey(c.Vendor, c.Product))
			}
		}
	} else if v, pr, _ := strings.Cut(key, "|"); productid.Norm(v) != "" && productid.Norm(pr) != "" {
		keys = append(keys, productid.NormKey(v, pr))
	}
	loose := make([]string, 0, len(keys)) // the same products under any spelling of their maker (productid.LooseKey)
	for _, k := range keys {
		if l := productid.LooseOfKey(k); l != "" {
			loose = append(loose, l)
		}
	}
	return func(r ProductRef) bool {
		if productid.Norm(r.Vendor) == "" || productid.Norm(r.Product) == "" {
			return false
		}
		return slices.Contains(keys, productid.NormKey(r.Vendor, r.Product)) || slices.Contains(loose, productid.LooseKey(r.Vendor, r.Product))
	}
}

// nearestFixes is the fixed releases a fact lists, in the version order: every one up to factsFixes, else the ones nearest the installed
// release ref (those of its own major release first, then the nearest below or above it in the version order); and how many of the others
// are below the first listed, above the last, or neither (a release the version order cannot place).
func nearestFixes(fixes []string, ref string) (list []string, below, above, other int) {
	sorted := slices.Clone(fixes)
	slices.SortStableFunc(sorted, func(a, b string) int { c, _ := compareBound(a, b); return c })
	if len(sorted) <= factsFixes {
		return sorted, 0, 0, 0
	}
	pos := 0 // the fixes at or below ref
	for i, f := range sorted {
		if c, ok := compareBound(f, ref); ok && c <= 0 {
			pos = i + 1
		}
	}
	major := func(s string) string { m, _, _ := strings.Cut(reLeadingNums.FindString(s), "."); return m }
	same := func(i int) bool { m := major(sorted[i]); return m != "" && m == major(ref) }
	dist := func(i int) int {
		if i < pos {
			return pos - 1 - i
		}
		return i - pos
	}
	idx := make([]int, len(sorted))
	for i := range idx {
		idx[i] = i
	}
	slices.SortStableFunc(idx, func(a, b int) int {
		if same(a) != same(b) {
			if same(a) {
				return -1
			}
			return 1
		}
		return cmp.Compare(dist(a), dist(b))
	})
	keep := idx[:factsFixes]
	slices.Sort(keep)
	for _, k := range keep {
		list = append(list, sorted[k])
	}
	for i, f := range sorted {
		lo, okLo := compareBound(f, list[0])
		hi, okHi := compareBound(f, list[len(list)-1])
		switch {
		case slices.Contains(keep, i):
		case okLo && lo < 0:
			below++
		case okHi && hi > 0:
			above++
		default:
			other++
		}
	}
	return list, below, above, other
}

// researchEntry is the CVE's entry as the match reads it (its release lines, fix bounds and exploited-list entry), for researchFacts;
// the CVE alone when it cannot be read: the research then goes without those facts.
func (s *Service) researchEntry(ctx context.Context, cve string) Vuln {
	vs, err := s.cfg.Feeds.MatchSet(ctx, NewMatchScope(nil, []string{cve}))
	if i := slices.IndexFunc(vs, func(v Vuln) bool { return v.CVE == cve }); err == nil && i >= 0 {
		return vs[i]
	}
	return Vuln{CVE: cve}
}

// platformsOf is the kinds of devices the units run on, as the research reads them: each device's kind and, when it names no device,
// its system; never a name, a host name or an address. At most 5.
func platformsOf(views map[string]AssetView) []string {
	var out []string
	for _, id := range slices.Sorted(mapsKeys(views)) {
		v := views[id]
		p := strings.TrimSpace(v.Kind)
		if d := strings.TrimSpace(v.Display); d != "" && d != v.Kind && !namesDevice(d, v) {
			p = strings.TrimSpace(p + ", " + d)
		}
		if p != "" && !slices.Contains(out, p) && len(out) < 5 {
			out = append(out, oneLine(p, 120))
		}
	}
	return out
}

// lineAssets is the devices of a line's units; nil when the inventory cannot say (then nothing about them is sent).
func (s *Service) lineAssets(ctx context.Context, units []checkUnit) map[string]AssetView {
	var ids []string
	for _, u := range units {
		ids = append(ids, u.devs...)
	}
	views, err := s.cfg.Inventory.Assets(ctx, uniqueIDs(ids))
	switch {
	case err != nil:
		return nil
	case views == nil:
		return map[string]AssetView{}
	}
	return views
}

// namesDevice says text carries the device's own name, host name or address.
func namesDevice(text string, v AssetView) bool {
	low := strings.ToLower(text)
	for _, n := range []string{v.Name, v.IP, v.ID} {
		if n != "" && n != NoIP && strings.Contains(low, strings.ToLower(n)) {
			return true
		}
	}
	return v.Hostname != nil && *v.Hostname != "" && strings.Contains(low, strings.ToLower(*v.Hostname))
}

// researchVerdict is the research's answer as a reading of the line: a quote found in what the box read itself is credited to where it
// was found (the reference page the box fetched, else the CVE record: Source 0), never to the page the AI cited; a quote its tools or a
// live fetch found is the cited page among the pages the box read, else a page of the research's own appended to pages; a "not affected" whose fix
// the quote or the text it was found in names is a fixed line.
func researchVerdict(a ResearchAnswer, pages []FetchedPage) (ProposeVerdict, []FetchedPage) {
	v := a.Verdict
	v.Index = 0
	// "not affected" because the installed release has the fix: a fixed line, so each version is placed against the fix (pastFix); an
	// "affected" keeps its bounds (the version inside them), and an inference never states a fix
	if v.Status == StatementNotAffected && v.InferredFrom == "" && a.Basis != BasisInferred && (v.FixedIn != "" || v.LastAffected != "") {
		if b := cmpNonEmpty(v.FixedIn, v.LastAffected); namesToken(v.Quote, b) || namesToken(a.QuotedText, b) {
			v.Status = StatementFixed
		}
	}
	// an inference from the line's release date is no inference from another product: its quote is still this product's list, whose
	// bounds the box checks (releasedAfterFix)
	if a.Basis == BasisInferred && v.InferredFrom == "" && a.Ground != GroundReleasedAfterFix {
		v.InferredFrom = "a product sharing its code (the AI's inference)"
	}
	switch {
	case a.QuoteCheck == QuoteDigest:
		// found in what the box read itself: one of the reference pages it fetched (that page, whatever the AI cited), else the CVE
		// record as the box digested it, never the page the AI named
		for i, p := range pages {
			if p.Text != "" && p.Text == a.QuotedText {
				v.Source = i + 1
				return v, pages
			}
		}
		v.Source = 0
	case a.URL == "":
		v.Source = 0
	default:
		for i, p := range pages {
			if p.URL == a.URL {
				v.Source = i + 1
				return v, pages
			}
		}
		pages = append(slices.Clone(pages), FetchedPage{URL: a.URL, Status: "ok", Text: a.QuotedText})
		v.Source = len(pages)
	}
	return v, pages
}

// stillQuoted says a reading still stands on what the box reads now: its quote is in the record's text (a reading of the record) or on
// its cited page as the box fetched it this time (pages, else fetch reads it). A reading the box made from the page's text before
// research kept a hash of that text: unchanged text stands too.
func stillQuoted(st *LineStatement, pages []FetchedPage, record string, fetch func(string) (string, bool)) bool {
	if st.URL == "" {
		return st.Quote != "" && quoteFound(st.Quote, record)
	}
	text, ok := pageText(st, pages, record)
	if !ok && fetch != nil {
		text, ok = fetch(st.URL)
	}
	if !ok {
		return false
	}
	if st.Research == nil && pageHash(text) == st.PageHash {
		return true
	}
	return st.Quote != "" && (quoteFound(st.Quote, text) || normQuoteIn(st.Quote, text))
}

// lineVersions is every version a device has on the release line (product, line) of cve (lineVersionsOf).
func lineVersions(ctx context.Context, q querier, cve, product, line string) ([]CheckID, error) {
	ref := lineRef{CVE: cve, Product: product, Line: line}
	vs, err := lineVersionsOf(ctx, q, []lineRef{ref})
	return vs[ref], err
}

// lineRef names one release line of a product for one CVE.
type lineRef struct{ CVE, Product, Line string }

// lineVersionsOf is every version a device has on each of the release lines refs, as the stored rows name it, read in one query for
// every CVE of refs: the check identity of each question of the CVE on the line, and the version of each finding of the CVE, in any
// state (a finding a rejection closed opens again if the cover goes), whose version falls on the line (its build is not stored: read
// without one).
func lineVersionsOf(ctx context.Context, q querier, refs []lineRef) (map[lineRef][]CheckID, error) {
	out := map[lineRef][]CheckID{}
	byCVE := map[string][]lineRef{}
	for _, r := range refs {
		if !slices.Contains(byCVE[r.CVE], r) {
			byCVE[r.CVE] = append(byCVE[r.CVE], r)
		}
	}
	if len(byCVE) == 0 {
		return out, nil
	}
	cves, err := json.Marshal(slices.Sorted(mapsKeys(byCVE)))
	if err != nil {
		return nil, err
	}
	rows, err := q.QueryContext(ctx, `SELECT cve, 1, ifnull(json_extract(detail, '$.check.product'), ''), ifnull(json_extract(detail, '$.check.line'), ''),
			json_extract(detail, '$.check.version'), ifnull(json_extract(detail, '$.check.build'), '') FROM fnd_question
		WHERE cve IN (SELECT value FROM json_each(?1)) AND json_extract(detail, '$.check.version') IS NOT NULL
		UNION SELECT cve, 0, '', '', matched_version, '' FROM fnd_finding WHERE cve IN (SELECT value FROM json_each(?1)) AND matched_version IS NOT NULL`,
		string(cves))
	if err != nil {
		return nil, fmt.Errorf("findings: reading the versions of a line: %w", err)
	}
	defer func() { _ = rows.Close() }()
	add := func(r lineRef, id CheckID) {
		if !slices.Contains(out[r], id) {
			out[r] = append(out[r], id)
		}
	}
	for rows.Next() {
		var cve, product, line, version, build string
		var asked bool
		if err := rows.Scan(&cve, &asked, &product, &line, &version, &build); err != nil {
			return nil, fmt.Errorf("findings: reading the versions of a line: %w", err)
		}
		for _, r := range byCVE[cve] {
			switch {
			case asked && r.Product == product && r.Line == line:
				add(r, CheckID{Product: product, Line: line, Version: version, Build: build})
			case !asked && releaseLine(r.Product, version, "") == r.Line:
				add(r, CheckID{Product: r.Product, Line: r.Line, Version: version})
			}
		}
	}
	return out, rows.Err()
}

// normQuoteIn is the research's tolerant quote check (markup, typographic quotes, Markdown marks and letter case folded).
func normQuoteIn(quote, text string) bool {
	q := normQuote(quote)
	return len(q) >= 12 && strings.Contains(normQuote(text), q)
}

var quoteFold = strings.NewReplacer("‘", "'", "’", "'", "“", `"`, "”", `"`, "–", "-", "—", "-", " ", " ", "*", " ", "_", " ", "`", " ", "#", " ")

func normQuote(s string) string { return foldSpace(quoteFold.Replace(s)) }

// rehashStatement moves a reading that survived a re-read of the record (key, kept for the versions ids) to the record's new identity.
// The readings of the same line and page on the old record that a person rejected, or that a rejection covers for a version of the
// line (refusal: ids, and every version a device has on the line, lineVersions), move with it, so every cover between them holds: a
// re-read that changes nothing the reading says never lifts a person's "no", for any device. Any other reading stays on the record its
// quote was checked against.
func rehashStatement(ctx context.Context, tx *sql.Tx, key, record string, ids []CheckID, now time.Time) error {
	var cve string
	switch err := tx.QueryRowContext(ctx, `SELECT cve FROM fnd_line_statement WHERE statement_key = ?`, key).Scan(&cve); {
	case errors.Is(err, sql.ErrNoRows):
		return nil // gone since the check read it
	case err != nil:
		return fmt.Errorf("findings: reading a reading to keep across a record re-read: %w", err)
	}
	sts, err := statementsOf(ctx, tx, []string{cve})
	if err != nil {
		return err
	}
	k := slices.IndexFunc(sts, func(st LineStatement) bool { return st.Key == key })
	if k < 0 {
		return nil
	}
	kept := sts[k]
	more, err := lineVersions(ctx, tx, cve, kept.Product, kept.Line)
	if err != nil {
		return err
	}
	says := linesSays(sts, cve, append(slices.Clone(ids), more...))
	for j := range sts {
		st := &sts[j]
		if j == k || st.Product != kept.Product || st.Line != kept.Line || st.URL != kept.URL || st.RecordHash != kept.RecordHash {
			continue
		}
		if refusal(sts, says, j) == nil {
			continue
		}
		if _, err := tx.ExecContext(ctx, `UPDATE fnd_line_statement SET record_hash = ? WHERE statement_key = ?`, record, st.Key); err != nil {
			return fmt.Errorf("findings: keeping a rejection across a record re-read: %w", err)
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE fnd_line_statement SET record_hash = ?, seen_at = ? WHERE statement_key = ?`, record, store.FormatTS(now), key); err != nil {
		return fmt.Errorf("findings: keeping a reading across a record re-read: %w", err)
	}
	return nil
}

// onPages says the reading's cited text is one the box read itself this time: the record, or one of its reference pages.
func onPages(st *LineStatement, pages []FetchedPage) bool {
	if st.URL == "" {
		return true
	}
	return slices.ContainsFunc(pages, func(p FetchedPage) bool { return p.URL == st.URL })
}

// ---- the review queue (P-12): the AI's answers, affected and not affected, which wait for a person ----

// ReviewFilter selects the rows of GET /findings/review.
type ReviewFilter struct {
	Device, Software, Q string
	Confidence          string // high, medium or low: the AI's own confidence ("" every one)
	Quote               string // checked: the box found the quote; unchecked: it did not ("" both)
}

// ReviewList is contract.ts ReviewList.
type ReviewList struct {
	Items     []PossibleRowJS `json:"items"`
	Total     int             `json:"total"`
	Exploited int             `json:"exploited"` // rows of the filter whose CVE is exploited: confirmed in bulk only when the request names them
}

// reviewable says the possible CVE is an AI answer, affected or not affected, waiting for a person.
func reviewable(it PossibleItem) bool {
	return it.State == PossibleProposal && it.Check != nil && it.Check.DecidedBy == DecidedAI && it.Check.RejectedBy == ""
}

// aiConfidence is the AI's own confidence of the reading behind a check ("" for a reading made before research).
func aiConfidence(c *Check) string {
	if c == nil || c.Reading == nil || c.Reading.Research == nil {
		return ""
	}
	return c.Reading.Research.Detail.Confidence
}

// Review reads one page of the review queue: the AI's answers (of one device, one software line, a confidence, an
// evidence class, a search), exploited CVEs first.
func (s *Service) Review(ctx context.Context, f ReviewFilter, p Page) (ReviewList, error) {
	out := ReviewList{Items: []PossibleRowJS{}}
	err := s.displayTx(ctx, func(ctx context.Context) error {
		items, err := s.possibleItemsOf(ctx, f.Device, true)
		if err != nil {
			return err
		}
		rs := s.ReadState(ctx)
		var keep []PossibleItem
		for _, it := range items {
			switch {
			case !reviewable(it):
			case f.Software != "" && it.Question.SoftwareID != f.Software:
			case f.Confidence != "" && aiConfidence(it.Check) != f.Confidence:
			case f.Quote == "checked" && (it.Check.Reading == nil || !it.Check.Reading.QuoteFound):
			case f.Quote == "unchecked" && it.Check.Reading != nil && it.Check.Reading.QuoteFound:
			default:
				keep = append(keep, it)
			}
		}
		slices.SortStableFunc(keep, func(a, b PossibleItem) int { return -cmpBool(a.Exploited, b.Exploited) })
		var assets, lines, cves []string
		for _, it := range keep {
			assets, lines, cves = append(assets, it.Question.AssetID), append(lines, it.Question.SoftwareID), append(cves, it.CVE)
		}
		ref, err := s.refs(ctx, uniqueIDs(assets), uniqueIDs(nonEmpty(lines)), uniqueIDs(cves))
		if err != nil {
			return err
		}
		q := strings.ToLower(strings.TrimSpace(f.Q))
		var rows []PossibleRowJS
		for _, it := range keep {
			r := possibleRow(it, ref, rs)
			if q != "" && !possibleMatches(r, q) {
				continue
			}
			if it.Question.Detail.Review {
				if id, err := s.openAIFinding(ctx, it.Question, it.CVE); err != nil {
					return err
				} else if id != "" {
					r.Finding = &id
				}
			}
			if it.Exploited {
				out.Exploited++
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

// ReviewSkip is one row a bulk confirmation left: not_waiting (no such AI answer waits: answered, rejected, or the evidence changed),
// needs_admin (an "affected" answer, which only an administrator records) or exploited (a "not affected" on an exploited CVE the request
// did not name).
type ReviewSkip struct {
	ID     string `json:"id"`
	CVE    string `json:"cve"`
	Reason string `json:"reason"`
}

// ReviewConfirmed is contract.ts ReviewConfirmed.
type ReviewConfirmed struct {
	Confirmed int          `json:"confirmed"`
	Findings  int          `json:"findings"` // of them, the affected ones: a finding each
	Skipped   []ReviewSkip `json:"skipped"`
}

// ErrReviewIDs is a bulk confirmation with no row or too many.
var ErrReviewIDs = &APIError{"invalid", 400, fmt.Sprintf("Tick from 1 to %d AI answers to confirm.", MaxBulk)}

// ConfirmReview confirms the AI's answers of the questions ids in one transaction, each as ConfirmProposal does: "not affected" answers
// its question (listed under Handled and Answered, reopenable), "affected" records the finding, which only an admin may (admin: else the
// row stays, skipped needs_admin). A "not affected" row whose CVE is exploited is confirmed only when its CVE is in includeExploited (the
// person ticked it by name); an exploited list that cannot be read confirms nothing.
func (s *Service) ConfirmReview(ctx context.Context, ids, includeExploited []string, user string, admin bool) (ReviewConfirmed, error) {
	out := ReviewConfirmed{Skipped: []ReviewSkip{}}
	if err := ValidUser(user); err != nil {
		return out, err
	}
	ids = uniqueIDs(ids)
	if len(ids) == 0 || len(ids) > MaxBulk {
		return out, ErrReviewIDs
	}
	items, err := s.possibleItemsOf(ctx, "", true) // fails closed when the exploited lists cannot be read
	if err != nil {
		return out, err
	}
	byID := map[string]PossibleItem{}
	for _, it := range items {
		if it.Question.CVE == it.CVE {
			byID[it.Question.ID] = it
		}
	}
	var confirm []string
	rematch := map[string]bool{} // devices whose AI finding a confirmation closes: matched again at once
	for _, id := range ids {
		it, ok := byID[id]
		switch {
		case !ok || !reviewable(it):
			out.Skipped = append(out.Skipped, ReviewSkip{ID: id, CVE: it.CVE, Reason: "not_waiting"})
		case it.Check.Verdict == VerdictAffected && !admin:
			out.Skipped = append(out.Skipped, ReviewSkip{ID: id, CVE: it.CVE, Reason: "needs_admin"})
		case it.Check.Verdict == VerdictNotAffected && it.Exploited && !slices.Contains(includeExploited, it.CVE):
			out.Skipped = append(out.Skipped, ReviewSkip{ID: id, CVE: it.CVE, Reason: "exploited"})
		default:
			confirm = append(confirm, id)
			if it.Question.Detail.Review {
				rematch[it.Question.AssetID] = true
			}
		}
	}
	before := len(out.Skipped)
	err = s.write(ctx, func(tx *sql.Tx, now time.Time, emit func(string, any)) error {
		out.Confirmed, out.Findings, out.Skipped = 0, 0, out.Skipped[:before]
		// the exploited lists are read again inside the write that answers: a CVE listed since the read above is confirmed only when
		// named; a list that cannot be read confirms nothing
		exploited, err := s.exploitedSet(ctx)
		if err != nil {
			return err
		}
		unnamed := map[string]bool{}
		for c := range exploited {
			if !slices.Contains(includeExploited, c) {
				unnamed[c] = true
			}
		}
		for _, id := range confirm {
			found, err := s.confirmOne(ctx, tx, id, user, now, emit, unnamed, admin)
			if err != nil {
				switch {
				case errors.Is(err, ErrNoProposal):
					out.Skipped = append(out.Skipped, ReviewSkip{ID: id, CVE: byID[id].CVE, Reason: "not_waiting"})
					continue
				case errors.Is(err, ErrProposalPerRow):
					out.Skipped = append(out.Skipped, ReviewSkip{ID: id, CVE: byID[id].CVE, Reason: "exploited"})
					continue
				case errors.Is(err, ErrNeedsAdmin): // the answer changed to affected since it was read above
					out.Skipped = append(out.Skipped, ReviewSkip{ID: id, CVE: byID[id].CVE, Reason: "needs_admin"})
					continue
				}
				return err
			}
			out.Confirmed++
			if found != "" {
				out.Findings++
			}
		}
		return nil
	})
	if err != nil {
		return out, err
	}
	// the person's "not affected" ends the finding the older AI reading kept open: the match applies the answer now
	s.rematch(ctx, slices.Sorted(mapsKeys(rematch)), "a confirmation")
	return out, nil
}

// openAIFinding is the open finding of the question's device, CVE and line ("" when none).
func (s *Service) openAIFinding(ctx context.Context, q Question, cve string) (string, error) {
	var id string
	err := s.rd(ctx).QueryRowContext(ctx, `SELECT id FROM fnd_finding WHERE asset_id = ? AND cve = ? AND ifnull(software_id, '') = ? AND state = 'open' LIMIT 1`,
		q.AssetID, cve, q.SoftwareID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return id, err
}

// shownNames is the names the devices show the installed software by (QuestionDetail.Software), for the research: only a name that
// names the product's vendor or the first word of its name (so a name of the customer's own never leaves the box), never one with a
// path or an address in it (a per-user install) or the name of one of the line's devices (views; none when they are not known), each
// once, at most 5.
func shownNames(qs []Question, product string, views map[string]AssetView) []string {
	if views == nil {
		return nil
	}
	vendor, name, _ := strings.Cut(strings.ToLower(product), "|")
	words := strings.Fields(strings.NewReplacer("_", " ", "-", " ").Replace(name))
	var keys []string
	if v := strings.Fields(vendor); len(v) > 0 && len(v[0]) >= 3 {
		keys = append(keys, v[0])
	}
	if len(words) > 0 && len(words[0]) >= 3 {
		keys = append(keys, words[0])
	}
	var out []string
	for _, q := range qs {
		shown := oneLine(q.Detail.Software, 120)
		if shown == "" || slices.Contains(out, shown) || len(out) == 5 || strings.ContainsAny(shown, `/\@~`) {
			continue
		}
		device := false
		for _, v := range views {
			device = device || namesDevice(shown, v)
		}
		if device {
			continue
		}
		low := " " + strings.Map(func(r rune) rune {
			if unicode.IsLetter(r) || unicode.IsDigit(r) {
				return unicode.ToLower(r)
			}
			return ' '
		}, shown) + " "
		if slices.ContainsFunc(keys, func(k string) bool { return strings.Contains(low, " "+k+" ") }) {
			out = append(out, shown)
		}
	}
	return out
}
