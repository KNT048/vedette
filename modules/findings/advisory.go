package findings

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/knt048/vedette/core/pagetext"
	"github.com/knt048/vedette/core/productid"
	"github.com/knt048/vedette/core/versionscheme"
)

// Reading a vendor's advisory without AI. Before any AI call, the box reads the CVE's reference pages itself. A CSAF advisory's or an
// OpenVEX document's statuses of a product its CPE identifies are proofs read through the closing gate (csafvex.go): a stated fix or
// "not affected" of this product at this version, on the vendor's own document, settles "not affected"; a stated affected version opens.
// Ranges read from text (the plain-text phrasing vendors such as Juniper write: "23.2 versions from 23.2R2-S1 before 23.2R2-S5", "All
// versions before 21.4R3-S9"; a CSAF document's known_affected versions under a product name) only open: "affected" needs the version
// inside a stated range, compared with the product's version scheme. They never say "not affected": a regular expression over prose, or
// a list of the affected versions, states nothing about a version it leaves out, nor which product, build or platform it speaks for.
// What decides is quoted. A page that decides nothing leaves the CVE to the AI (whose "not affected" a person confirms), and the
// unparsed text is kept for an audit (Undecided unparsed_vendor_text, ranges_do_not_decide).

// advisoryVerdict is what one page decided for one version.
type advisoryVerdict struct {
	verdict string // VerdictAffected or VerdictNotAffected
	quote   string
	url     string
}

// textRange is one range a page states: start "" is no start (all versions before), endIncl says the end is included.
type textRange struct {
	start, end string
	line       string // the release line the phrase names ("23.2"), "" for "all versions"
	endIncl    bool
	quote      string
}

var (
	// "All versions before 21.4R3-S9", "all versions prior to 7.4.1"
	reAllBefore = regexp.MustCompile(`(?i)\ball versions (?:before|prior to|earlier than)\s+([0-9][0-9A-Za-z.\-_]*[0-9A-Za-z])`)
	// "23.2 versions from 23.2R2-S1 before 23.2R2-S5", "23.2 versions before 23.2R2-S5", "24.2 versions prior to 24.2R2-S3"
	reLineRange = regexp.MustCompile(`(?i)\b([0-9]+(?:\.[0-9]+)*[A-Za-z0-9]*)\s+versions?\s+(?:from\s+([0-9][0-9A-Za-z.\-_]*[0-9A-Za-z])\s+)?(?:before|prior to|earlier than)\s+([0-9][0-9A-Za-z.\-_]*[0-9A-Za-z])`)
	// "versions 7.0.0 through 7.0.12", "from 7.0.0 through 7.0.12"
	reThrough = regexp.MustCompile(`(?i)\b(?:versions?|from)\s+([0-9][0-9A-Za-z.\-_]*[0-9A-Za-z])\s+(?:through|to)\s+([0-9][0-9A-Za-z.\-_]*[0-9A-Za-z])`)
	// the verb right before a reThrough match that makes it an upgrade path ("upgrade from X to Y", "customers should update from")
	reUpgradeVerb = regexp.MustCompile(`(?i)\b(?:upgrad[a-z]*|updat[a-z]*|migrat[a-z]*|move|moving|switch[a-z]*|transition[a-z]*)\s+(?:[a-z]+\s+){0,2}$`)
)

// textRanges reads the ranges a page's text states, each with the sentence it is in.
func textRanges(text string) []textRange {
	var out []textRange
	for _, sentence := range sentences(text) {
		for _, m := range reAllBefore.FindAllStringSubmatch(sentence, -1) {
			out = append(out, textRange{end: m[1], quote: sentence})
		}
		for _, m := range reLineRange.FindAllStringSubmatch(sentence, -1) {
			out = append(out, textRange{line: m[1], start: m[2], end: m[3], quote: sentence})
		}
		for _, m := range reThrough.FindAllStringSubmatchIndex(sentence, -1) {
			if reUpgradeVerb.MatchString(sentence[:m[0]]) { // "upgrade from 7.2 to 7.2.1-69057-5": the path to the fix, not a range
				continue
			}
			out = append(out, textRange{start: sentence[m[2]:m[3]], end: sentence[m[4]:m[5]], endIncl: true, quote: sentence})
		}
	}
	return out
}

// sentences cuts a page's text into lines and sentences short enough to quote.
func sentences(text string) []string {
	var out []string
	for _, l := range strings.FieldsFunc(text, func(r rune) bool { return r == '\n' || r == '\r' || r == '•' || r == ';' }) {
		for _, s := range strings.SplitAfter(l, ". ") {
			if s = strings.TrimSpace(s); s != "" {
				out = append(out, clipBytes(s, 400))
			}
		}
	}
	return out
}

// mentionsProduct says a page names the product (its catalogue name or its product word).
func mentionsProduct(text string, id CheckID) bool {
	low := strings.ToLower(text)
	_, product, _ := strings.Cut(id.Product, "|")
	if product != "" && strings.Contains(low, strings.ToLower(product)) {
		return true
	}
	if p, ok := productid.ByKey(id.Product); ok && p.Display != "" && strings.Contains(low, strings.ToLower(p.Display)) {
		return true
	}
	return false
}

// readAdvisory decides, from the pages a check read, whether the version of id is affected, deterministically: a document's stated status
// through the closing gate (vendorDomains: the product vendor's registrable domains, ownDocument), or "affected" from ranges read in
// text; ok is false when no page decides it. unparsed is a part of a page that names the product but gave no readable range (for the audit).
func readAdvisory(pages []FetchedPage, id CheckID, cve string, vendorDomains []string) (v advisoryVerdict, ok bool, unparsed *Undecided) {
	scheme := productScheme(id.Product)
	for _, p := range pages {
		if p.Status != "ok" || p.Text == "" {
			continue
		}
		var rs []textRange
		names := cveMentions(p.Text, cve)
		if p.JSON {
			// a CSAF document's affected versions under a product name come first: affected wins, so the vendor's page and a third
			// party's copy of it give the same answer; then its stated statuses, through the closing gate
			rs = csafRanges(p.Text, id, cve)
			if verdict, quote, decided := judgeTextRanges(rs, id.Version, id.Build, scheme); decided && verdict == VerdictAffected {
				return advisoryVerdict{verdict: VerdictAffected, quote: quote, url: p.URL}, true, nil
			}
			if v, ok := documentVerdict(p, id, cve, vendorDomains); ok {
				return v, true, nil
			}
		} else if names && mentionsProduct(p.Text, id) { // plain text decides only on a page about this CVE, from what it says of this CVE
			own := cveTextOf(p, cve)
			if rs = own.ranges(); len(rs) == 0 && own.whole == "" && len(textRanges(p.Text)) > 0 {
				if unparsed == nil { // ranges stand on the page, every one under another CVE
					unparsed = &Undecided{Reason: UndecidedOtherCVEsRanges, URL: p.URL, Text: clipBytes(own.first(p.Text, id), undecidedText)}
				}
				continue
			}
		}
		if len(rs) == 0 {
			if unparsed == nil && !p.JSON && mentionsProduct(p.Text, id) {
				unparsed = &Undecided{Reason: UndecidedUnparsedVendor, URL: p.URL, Text: snippetAround(p.Text, id)}
			}
			continue
		}
		// ranges read from text only open: "affected" from any page fails safe; what they leave out is no statement
		if verdict, quote, decided := judgeTextRanges(rs, id.Version, id.Build, scheme); decided && verdict == VerdictAffected {
			return advisoryVerdict{verdict: VerdictAffected, quote: quote, url: p.URL}, true, nil
		}
		if unparsed == nil {
			unparsed = &Undecided{Reason: UndecidedRangesDoNotCover, URL: p.URL, Text: clipBytes(rs[0].quote, undecidedText)}
			for _, r := range rs {
				if len(unparsed.Ranges) == undecidedRows {
					break
				}
				unparsed.Ranges = append(unparsed.Ranges, "["+r.start+", "+r.end+map[bool]string{true: "]", false: ")"}[r.endIncl])
			}
		}
	}
	return advisoryVerdict{}, false, unparsed
}

var reCVEID = regexp.MustCompile(`(?i)\bCVE-[0-9]{4}-[0-9]{4,}\b`)

// cveMentions says whether text names cve.
func cveMentions(text, cve string) bool {
	return slices.ContainsFunc(reCVEID.FindAllString(text, -1), func(m string) bool { return strings.EqualFold(m, cve) })
}

// cveText is what one page says of one CVE. A page that names no other CVE says it all of that CVE (whole). On a page that names
// others too (a project's list of every flaw, a quarterly patch table, a browser's release notes, a bulletin of several flaws), each
// block belongs to the CVEs it is written under (blockOwners): a heading's section to the CVEs its heading names, a table row or a
// paragraph to the CVEs it names, the short label of a list entry ("CVE-2099-0001: ...") to the blocks that follow it up to the next
// CVE or heading; a block under no CVE (the page's head, an "Affected products" section) is the page's shared text.
//
// What the box reads as ranges of this CVE (ranges): its own blocks, and the shared text only when no block under a CVE states a range
// (a bulletin stating its affected versions once speaks for every CVE it names; a page stating them per CVE speaks per CVE). What a
// quote of the AI or of the shared feed may stand on (holds): its own blocks and the shared text, never a block under other CVEs only.
// A range or a sentence written under another CVE ("the fix for CVE-2099-0001 was incomplete; this issue affects versions 3.0.0
// through 3.2.4" in the entry of CVE-2099-0002) is never this CVE's.
type cveText struct {
	whole string   // the page's text, when it names no other CVE
	own   []string // else the runs of consecutive blocks under this CVE
	share []string // and the runs of the page's shared text
	// perCVE says a block under some CVE states a range: the shared text then says nothing of this one
	perCVE bool
}

// cveTextOf cuts what page p says of cve (cveText). A page without blocks is cut into its lines.
func cveTextOf(p FetchedPage, cve string) cveText {
	if !namesOtherCVE(p.Text, cve) {
		return cveText{whole: p.Text}
	}
	blocks := p.Blocks
	if len(blocks) == 0 {
		blocks = pagetext.Plain(p.Text, true)
	}
	var out cveText
	owners := blockOwners(blocks)
	kind := func(i int) int { // 1 own, 2 shared, 0 another CVE's
		switch {
		case owners[i] == nil:
			return 2
		case slices.ContainsFunc(owners[i], func(c string) bool { return strings.EqualFold(c, cve) }):
			return 1
		}
		return 0
	}
	for i := 0; i < len(blocks); {
		k := kind(i)
		j := i
		var lines []string
		for ; j < len(blocks) && kind(j) == k; j++ {
			lines = append(lines, blocks[j].Text)
			if owners[j] != nil && len(textRanges(blocks[j].Text)) > 0 {
				out.perCVE = true
			}
		}
		switch run := strings.Join(lines, "\n"); k {
		case 1:
			out.own = append(out.own, run)
		case 2:
			out.share = append(out.share, run)
		}
		i = j
	}
	return out
}

// Bounds of a list entry's label (labelIDs) and of the blocks it carries after it.
const (
	labelText   = 160   // a block this short whose last word is a CVE id is a label ("Important: request smuggling CVE-X")
	titleText   = 40    // a block this short with no CVE and no sentence's end is a section's title ("Affected versions")
	labelBlocks = 40    // at most this many blocks follow a label
	labelChars  = 20000 // of at most this much text; past it the blocks are no CVE's and no page's shared text
)

// lostOwner marks the blocks past a label's bounds: written under some CVE, which one is not known.
var lostOwner = []string{"-"}

// blockOwners gives each block the CVEs it is written under (upper case), nil for the page's shared text. A heading naming CVEs owns
// its section (down to the next heading of its level or higher): the CVEs it names as its subject (labelIDs), else every one it
// names. A block that names CVEs as its subject (a row: every CVE it names) is theirs, inside a section of another CVE too, and a
// paragraph doing so (a list entry's label, "CVE-X: ...", "... (CVE-X)") carries the blocks after it up to the next such block, a
// heading or a section's title. A block that only mentions a CVE inside a sentence ("the fix for CVE-X was incomplete") belongs to the
// entry or section it stands in.
func blockOwners(blocks []pagetext.Block) [][]string {
	owners := make([][]string, len(blocks))
	type section struct {
		level int
		ids   []string
	}
	var open []section // the headings naming CVEs whose sections are open
	var label []string
	left, chars := 0, 0
	for i, b := range blocks {
		ids := cveIDs(b.Text)
		subject := labelIDs(b.Text)
		if b.Kind == pagetext.Row {
			subject = ids
		}
		if b.Kind == pagetext.Heading {
			for len(open) > 0 && open[len(open)-1].level >= b.Level {
				open = open[:len(open)-1]
			}
			label = nil
			if len(ids) > 0 {
				open = append(open, section{level: b.Level, ids: cmpSlice(subject, ids)})
			}
		}
		var inSection []string
		if len(open) > 0 {
			inSection = open[len(open)-1].ids
		}
		switch {
		case b.Kind == pagetext.Heading:
			owners[i], label = inSection, nil
		case len(subject) > 0:
			owners[i], label = subject, nil
			if b.Kind != pagetext.Row {
				label, left, chars = subject, labelBlocks, 0
			}
		case label != nil && len(ids) == 0 && len(b.Text) <= titleText && !strings.ContainsAny(b.Text, ".:;!?"):
			owners[i], label = inSection, nil // a section's title ends the entry
		case label != nil && left > 0 && chars+len(b.Text) <= labelChars:
			owners[i] = label
			left, chars = left-1, chars+len(b.Text)
		case label != nil:
			owners[i] = lostOwner
		case inSection != nil:
			owners[i] = inSection
		case len(ids) > 0:
			owners[i] = ids // a mention under no CVE's entry: the CVEs it names
		}
	}
	return owners
}

func cmpSlice(a, b []string) []string {
	if len(a) > 0 {
		return a
	}
	return b
}

// labelIDs are the CVE ids a block names as its subject (upper case): ids that start it ("CVE-X: ...", "CVE-X and CVE-Y affect ..."),
// an id followed by a colon ("[$NA][1112] High CVE-X: Type Confusion"), ids in parentheses that end it ("... (CVE-X)", "(CVE-X,
// CVE-Y)"), and the id that ends a short block with no sentence's end after it ("Important: request smuggling CVE-X"). An id inside a
// sentence ("The fix for CVE-X was incomplete; ...", "A follow-up to CVE-X.") is a mention, not a subject.
func labelIDs(text string) []string {
	ms := reCVEID.FindAllStringIndex(text, -1)
	if len(ms) == 0 {
		return nil
	}
	sep := func(s string) bool { // only separators of a list of ids
		s = strings.TrimSpace(s)
		return s == "" || s == "," || s == "/" || s == "&" || strings.EqualFold(s, "and") || strings.EqualFold(s, ", and") || s == ";"
	}
	alnum := func(s string) bool {
		return strings.IndexFunc(s, func(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }) >= 0
	}
	var out []string
	add := func(m []int) {
		if id := strings.ToUpper(text[m[0]:m[1]]); !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	// the ids that start the block
	if !alnum(text[:ms[0][0]]) {
		add(ms[0])
		for k := 1; k < len(ms) && sep(text[ms[k-1][1]:ms[k][0]]); k++ {
			add(ms[k])
		}
	}
	for k, m := range ms {
		rest := text[m[1]:]
		if strings.HasPrefix(strings.TrimLeft(rest, " "), ":") { // "CVE-X: ..."
			add(m)
		}
		// the ids in parentheses that end the block
		if strings.TrimRight(strings.TrimSpace(rest), ".") == ")" {
			j := k
			for j > 0 && sep(text[ms[j-1][1]:ms[j][0]]) {
				j--
			}
			if strings.HasSuffix(strings.TrimSpace(text[:ms[j][0]]), "(") {
				for _, x := range ms[j : k+1] {
					add(x)
				}
			}
		}
		// the id that ends a short block with no sentence's end after it
		if k == len(ms)-1 && len(text) < labelText && strings.Trim(rest, " )]") == "" {
			add(m)
		}
	}
	return out
}

// cveIDs are the CVE ids text names, upper case, each once.
func cveIDs(text string) []string {
	var out []string
	for _, m := range reCVEID.FindAllString(text, -1) {
		if m = strings.ToUpper(m); !slices.Contains(out, m) {
			out = append(out, m)
		}
	}
	return out
}

// ranges are the ranges the page states of the CVE, each once: its own blocks, and the shared text of a page that states no range
// under a CVE.
func (c cveText) ranges() []textRange {
	if c.whole != "" {
		return textRanges(c.whole)
	}
	runs := c.own
	if !c.perCVE {
		runs = append(slices.Clone(runs), c.share...)
	}
	var out []textRange
	seen := map[textRange]bool{}
	for _, t := range runs {
		for _, r := range textRanges(t) {
			if !seen[r] {
				seen[r] = true
				out = append(out, r)
			}
		}
	}
	return out
}

// holds says a quote read on the page may speak of the CVE: anything on a page about it alone; on a page of several CVEs, a quote in
// one run of its own blocks or of the shared text (word for word, or as the research's tolerant check reads it), never one under
// other CVEs only.
func (c cveText) holds(quote string) bool {
	if c.whole != "" {
		return true
	}
	q := pagetext.DropLabels(quote)
	return slices.ContainsFunc(append(slices.Clone(c.own), c.share...), func(t string) bool { return quoteFound(q, t) || normQuoteIn(q, t) })
}

// first is the text an audit keeps of what the page says of the CVE: its first own run, else the text around the product's word.
func (c cveText) first(text string, id CheckID) string {
	if len(c.own) > 0 {
		return c.own[0]
	}
	return snippetAround(text, id)
}

// namesOtherCVE says text names a CVE other than cve.
func namesOtherCVE(text, cve string) bool {
	return slices.ContainsFunc(reCVEID.FindAllString(text, -1), func(m string) bool { return !strings.EqualFold(m, cve) })
}

// quoteAboutCVE says a quote read on page p speaks of cve: the page is about the CVE (aboutCVE), and on a page that names other CVEs
// too, the quote is not under other CVEs only (cveText.holds).
func quoteAboutCVE(p FetchedPage, quote, cve string, refs []RefLink) bool {
	return aboutCVE(p.Text, cve, refs) && cveTextOf(p, cve).holds(quote)
}

// snippetAround is up to undecidedText bytes of text around the first mention of the product's word.
func snippetAround(text string, id CheckID) string {
	_, product, _ := strings.Cut(id.Product, "|")
	i := strings.Index(strings.ToLower(text), strings.ToLower(product))
	if i < 0 || product == "" {
		i = 0
	}
	start := max(0, i-100)
	for start > 0 && start < len(text) && text[start]&0xC0 == 0x80 {
		start--
	}
	return clipBytes(strings.TrimSpace(text[start:]), undecidedText)
}

// judgeTextRanges decides one version against the ranges a page states: affected inside one (the first that contains it is quoted); not
// affected only when a range of the version's own release train ends at or before it, none contains it and no exact release of the
// train the page lists is later (trainCleared); else nothing.
func judgeTextRanges(rs []textRange, version, build string, scheme *versionscheme.Scheme) (verdict, quote string, ok bool) {
	if scheme != nil {
		installed, okI := scheme.Installed(version, build)
		if !okI {
			return "", "", false
		}
		var spans []versionscheme.Span
		var quotes []string
		for _, r := range rs {
			start := r.start
			if start == "" && r.line != "" {
				start = r.line // "23.2 versions before 23.2R2-S5": from the line's start
			}
			ex, in := r.end, ""
			if r.endIncl {
				ex, in = "", r.end
			}
			sp, okS := scheme.ReleaseSpan(start, ex, in)
			if !okS {
				continue
			}
			spans, quotes = append(spans, sp), append(quotes, r.quote)
		}
		for i, sp := range spans {
			if versionscheme.Judge(installed, []versionscheme.Span{sp}).State == versionscheme.Affected {
				return VerdictAffected, quotes[i], true
			}
		}
		// a page's list of exact releases (a CSAF known_affected version) says nothing of a release it does not list (trainCleared)
		if len(spans) > 0 && trainCleared(installed, spans, nil) {
			for i, sp := range spans {
				if sp.End != nil && sp.End.Train == installed.Train && sp.End.Variant == installed.Variant && !oneRelease(sp) {
					return VerdictNotAffected, quotes[i], true
				}
			}
		}
		return "", "", false
	}
	// no scheme: only "affected" is decided, by the generic order, inside a range with an end (never for a version a build qualifies)
	if build != "" {
		return "", "", false
	}
	for _, r := range rs {
		start := r.start
		if start == "" {
			start = r.line
		}
		if start != "" {
			if c, okC := CompareVersions(version, start); !okC || c < 0 {
				continue
			}
		}
		c, okC := CompareVersions(version, r.end)
		if okC && (c < 0 || r.endIncl && c == 0) && (r.line == "" || strings.HasPrefix(version, r.line)) {
			return VerdictAffected, r.quote, true
		}
	}
	return "", "", false
}

// csafRanges reads a CSAF advisory's ranges of the product for the CVE: the known_affected product ids of the CVE, each a product
// version (an exact release) or a vers range ("vers:generic/>=23.2R2-S1|<23.2R2-S5") under a product name that names the product.
func csafRanges(doc string, id CheckID, cve string) []textRange {
	var d struct {
		ProductTree struct {
			Branches []csafBranch `json:"branches"`
		} `json:"product_tree"`
		Vulnerabilities []struct {
			CVE           string `json:"cve"`
			ProductStatus struct {
				KnownAffected []string `json:"known_affected"`
			} `json:"product_status"`
		} `json:"vulnerabilities"`
	}
	if json.Unmarshal([]byte(doc), &d) != nil {
		return nil
	}
	products := map[string]csafProduct{}
	for _, b := range d.ProductTree.Branches {
		walkCSAF(b, "", products)
	}
	var out []textRange
	for _, v := range d.Vulnerabilities {
		if !strings.EqualFold(v.CVE, cve) {
			continue
		}
		for _, pid := range v.ProductStatus.KnownAffected {
			p, ok := products[pid]
			if !ok || !mentionsProduct(p.name, id) {
				continue
			}
			quote := clipBytes("known_affected: "+p.name+" "+p.version, 400)
			if strings.HasPrefix(strings.ToLower(p.version), "vers:") {
				out = append(out, versRanges(p.version, quote)...)
				continue
			}
			out = append(out, textRange{start: p.version, end: p.version, endIncl: true, quote: quote})
		}
	}
	return out
}

type csafBranch struct {
	Category string       `json:"category"`
	Name     string       `json:"name"`
	Branches []csafBranch `json:"branches"`
	Product  *struct {
		ProductID string `json:"product_id"`
	} `json:"product"`
}

type csafProduct struct{ name, version string }

func walkCSAF(b csafBranch, name string, out map[string]csafProduct) {
	switch b.Category {
	case "product_name", "product_family":
		name = strings.TrimSpace(name + " " + b.Name)
	case "product_version", "product_version_range":
		if b.Product != nil && b.Product.ProductID != "" {
			out[b.Product.ProductID] = csafProduct{name: name, version: b.Name}
		}
	}
	for _, c := range b.Branches {
		walkCSAF(c, name, out)
	}
}

// versRanges reads a vers range ("vers:generic/>=23.2R2-S1|<23.2R2-S5", "vers:generic/<21.4R3-S9"): each lower bound with the upper
// bound after it is one range.
func versRanges(vers, quote string) []textRange {
	_, body, ok := strings.Cut(vers, "/")
	if !ok {
		return nil
	}
	var out []textRange
	var cur textRange
	for _, c := range strings.Split(body, "|") {
		c = strings.TrimSpace(c)
		switch {
		case strings.HasPrefix(c, ">="):
			cur = textRange{start: c[2:], quote: quote}
		case strings.HasPrefix(c, "<="):
			cur.end, cur.endIncl, cur.quote = c[2:], true, quote
			out, cur = append(out, cur), textRange{}
		case strings.HasPrefix(c, "<"):
			cur.end, cur.quote = c[1:], quote
			out, cur = append(out, cur), textRange{}
		case c != "" && !strings.ContainsAny(c, "<>=!*"):
			out = append(out, textRange{start: c, end: c, endIncl: true, quote: quote})
		}
	}
	return slices.DeleteFunc(out, func(r textRange) bool { return r.end == "" })
}

// quoteFound says the AI's quote is in the page it cited (or the record), word for word once whitespace is folded: the guard against a
// sentence the AI made up. It is no second reading of the verdict.
func quoteFound(quote, text string) bool {
	q := foldSpace(quote)
	return len(q) >= 12 && strings.Contains(foldSpace(text), q)
}

func foldSpace(s string) string { return strings.ToLower(strings.Join(strings.Fields(s), " ")) }

// quoteNamesRange says a quote names a release range of the version's own line: it names the version or its release line and a
// range word ("before", "through", "prior to", "earlier than", "from", "up to"). A lexical check of the quote, not a reading of it.
func quoteNamesRange(quote string, id CheckID) bool {
	low := strings.ToLower(quote)
	// the version as a whole ("7.4.10" does not name 7.4.1; a sentence's last period may follow it), the line also inside a release
	version := regexp.MustCompile(`(?:^|[^0-9a-z.])` + regexp.QuoteMeta(strings.ToLower(id.Version)) + `(?:$|[^0-9a-z.]|\.(?:$|[^0-9a-z]))`)
	names := id.Version != "" && version.MatchString(low) || id.Line != "" && regexp.MustCompile(`(?:^|[^0-9.])`+regexp.QuoteMeta(strings.ToLower(id.Line))+`(?:$|[^0-9])`).MatchString(low)
	if !names {
		return false
	}
	for _, w := range []string{"before", "through", "prior to", "earlier than", "from ", "up to", "and earlier", "and later"} {
		if strings.Contains(low, w) {
			return true
		}
	}
	return false
}
