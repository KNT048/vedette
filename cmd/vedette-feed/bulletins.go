package main

// The vendor bulletins step of aggregate (--bulletins-dir): the facts file bulletins.json (core/bulletinfacts) made from the saved
// pages (bulletins_store.go) and their readings by the code reader (bulletins_read.go), with no network and no model: the same
// directory gives the same file. A reading by any other reader, or of another text, counts as not read yet. A statement becomes a fact only when its CVE id and every release it names stand as tokens of
// their own on the page's text, its product is one of the source's (by the names the vendor writes it with), its fixed release reads
// in the product's version scheme and is of a major release the product has (the changelog's own release, for a changelog), and its
// status says the product is affected with a fixed release (or, for a changelog line, that the release fixes it). Everything else is listed in the summary as not shipped, with why.
//
// The facts file is rewritten only when its facts change, with a newer version; the summary is the one-screen review of what changed
// (new, changed and withdrawn facts with the page's own words and address). A page whose text changed and has no reading yet keeps
// the facts the current file has from it until it is read. Any file that does not read (a page whose text is not the one its meta
// records, a reading, the current facts file, the sources, the KEV catalogue given) writes no facts file: every error is printed and
// the command exits with exitBulletins.

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/knt048/vedette/cmd/vedette-feed/evidence"
	"github.com/knt048/vedette/core/bulletinfacts"
	"github.com/knt048/vedette/core/productid"
	"github.com/knt048/vedette/core/versionscheme"
	"github.com/knt048/vedette/modules/feeds"
)

// errBulletins is the error of a bulletins step that wrote no facts file.
var errBulletins = errors.New("the vendor bulletins were not read: no facts file was written")

// exitBulletins is the exit status of a run whose bulletins step failed (the steps before it, when asked, succeeded).
const exitBulletins = 4

var (
	// bVersionTokenRE is a release inside free text: two or more dotted numbers, a build after a dash ("7.2.1-69057-11").
	bVersionTokenRE = regexp.MustCompile(`[0-9]+(?:\.[0-9]+)+(?:-[0-9]+)*`)
	bRangeRE        = regexp.MustCompile(`(?i)^\s*(?:from\s+)?v?([0-9][0-9A-Za-z._-]*)\s*(?:-|–|to|through)\s*v?([0-9][0-9A-Za-z._-]*)\s*$`)
	bFromOnRE       = regexp.MustCompile(`(?i)^\s*v?([0-9][0-9A-Za-z._-]*)\s*(?:\+|and later|and newer|and above|or later|or newer)\s*$`)
	bMajorRE        = regexp.MustCompile(`^[0-9]+`)
)

type bulletinsRun struct {
	sources, dir, out, summary, kev string
}

// bKey is what a fact is about, for telling a changed fact from a new one: the page, the CVE, the product and the fixed release's line.
type bKey struct{ source, url, cve, product, line string }

type bChange struct {
	old, cur bulletinfacts.Fact
}

type bUnread struct {
	vendor, url, cve, product, status, why string
}

type bReport struct {
	pages, read, waiting, noCVE int
	statements                  int
	facts                       []bulletinfacts.Fact
	quotes                      map[bulletinfacts.Fact]string // the reader's quote, when it is on the page; by quoteKey
	texts                       map[string]string             // page address -> text, every saved page that names a CVE
	vendors                     map[string]string             // source id -> vendor
	unread                      []bUnread
	notes                       []string // pages whose reading has a note (a CVE it found no fix for), and the note
	waitingPages                []string
	unsettled                   []string // pages waiting for a reading, or read with a note: they keep the current file's facts
	conflicts                   []string
	fromDropped                 int
	carried                     int
	added, withdrawn            []bulletinfacts.Fact
	changed                     []bChange
	version, oldVersion         string
	unchanged                   bool
	kev                         map[string]bool // nil: no catalogue given
	errs                        []string
}

func runBulletins(run bulletinsRun, now time.Time, stdout, stderr io.Writer) error {
	rep := &bReport{quotes: map[bulletinfacts.Fact]string{}, texts: map[string]string{}, vendors: map[string]string{}}
	facts, ok := rep.collect(run)
	var old bulletinfacts.Facts
	if ok {
		data, err := ojReadFile(run.out, bulletinfacts.MaxBytes)
		switch {
		case errors.Is(err, fs.ErrNotExist):
		case err != nil:
			rep.errs = append(rep.errs, "the current facts file: "+err.Error())
		default:
			if old, err = bulletinfacts.Parse(data); err != nil {
				rep.errs = append(rep.errs, "the current facts file does not read: "+err.Error())
			}
		}
	}
	if run.kev != "" && len(rep.errs) == 0 {
		rep.readKEV(run.kev)
	}
	if len(rep.errs) > 0 {
		for _, e := range rep.errs {
			_, _ = fmt.Fprintln(stderr, "vedette-feed: bulletins:", e)
		}
		return errBulletins
	}
	facts = rep.carry(facts, old.Facts)
	rep.facts = facts
	rep.diff(old.Facts, facts)
	rep.oldVersion = old.Version
	var data []byte
	if old.Version != "" && len(rep.added)+len(rep.changed)+len(rep.withdrawn) == 0 {
		rep.version, rep.unchanged = old.Version, true
	} else {
		v, err := nextVersion(old.Version, now)
		if err != nil {
			return err
		}
		if data, err = bulletinfacts.Encode(bulletinfacts.Facts{Schema: bulletinfacts.Schema, Version: v, Facts: facts}); err != nil {
			return err
		}
		rep.version = v
	}
	// the review first: a new facts file never stands without the review of its version
	if err := writeFile(run.summary, []byte(bulletinsSummary(rep))); err != nil {
		return err
	}
	if data != nil {
		if err := writeFile(run.out, data); err != nil {
			return err
		}
	}
	state := "written"
	if rep.unchanged {
		state = "unchanged"
	}
	_, _ = fmt.Fprintf(stdout, "vedette-feed: bulletins: %d pages (%d read, %d waiting for a reading, %d name no CVE), %d statements; %d facts (%d new, %d changed, %d withdrawn, %d kept from pages not read again), %d statements not shipped; version %s (%s)\n",
		rep.pages, rep.read, rep.waiting, rep.noCVE, rep.statements, len(facts), len(rep.added), len(rep.changed), len(rep.withdrawn), rep.carried,
		len(rep.unread), rep.version, state)
	return writeChannels(run, now, stdout, stderr)
}

// collect reads every source's saved pages and readings into facts (in Less order, each once); false when a file did not read.
func (rep *bReport) collect(run bulletinsRun) ([]bulletinfacts.Fact, bool) {
	srcs, err := loadBulletinSources(run.sources)
	if err != nil {
		rep.errs = append(rep.errs, err.Error())
		return nil, false
	}
	var facts []bulletinfacts.Fact
	for _, s := range srcs {
		if s.Index.Kind == kindChannels {
			continue // its own file (writeChannels)
		}
		rep.vendors[s.ID] = s.Vendor
		pages, errs := savedPages(run.dir, s.ID)
		rep.errs = append(rep.errs, errs...)
		for _, p := range pages {
			rep.pages++
			if !pageNamesCVE(p.text) {
				rep.noCVE++
				continue
			}
			rep.texts[p.meta.URL] = p.text
			rd, err := readReading(run.dir, p)
			switch {
			case errors.Is(err, fs.ErrNotExist):
				rep.waiting++
				rep.waitingPages = append(rep.waitingPages, p.meta.URL)
				rep.unsettled = append(rep.unsettled, p.meta.URL)
				continue
			case err != nil:
				rep.errs = append(rep.errs, s.ID+"/"+p.id+".reading.json: "+err.Error())
				continue
			case rd.SHA256 != p.meta.SHA256 || rd.Model != crReader: // not read yet by the code reader (bulletins-read)
				rep.waiting++
				rep.waitingPages = append(rep.waitingPages, p.meta.URL)
				rep.unsettled = append(rep.unsettled, p.meta.URL)
				continue
			}
			rep.read++
			if rd.Note != "" {
				rep.notes = append(rep.notes, p.meta.URL+": "+rd.Note)
				rep.unsettled = append(rep.unsettled, p.meta.URL)
			}
			for _, st := range rd.Statements {
				rep.statements++
				f, why := judgeStatement(s, p, st)
				if why != "" {
					rep.unread = append(rep.unread, bUnread{vendor: s.Vendor, url: p.meta.URL, cve: st.CVE, product: st.Product, status: st.Status, why: why})
					continue
				}
				facts = append(facts, f)
				if _, ok := rep.quotes[quoteKey(f)]; !ok && evidence.QuoteOnPage(st.Quote, p.text) {
					rep.quotes[quoteKey(f)] = st.Quote
				}
			}
		}
	}
	if len(rep.errs) > 0 {
		return nil, false
	}
	return rep.settle(facts), true
}

// judgeStatement makes a reading's statement a fact of page p, or says why it is not one.
func judgeStatement(s bulletinSource, p savedPage, st readStatement) (bulletinfacts.Fact, string) {
	cve := strings.ToUpper(strings.TrimSpace(st.CVE))
	if !bulletinfacts.CVERE.MatchString(cve) {
		return bulletinfacts.Fact{}, "not a CVE id"
	}
	if !textHasToken(p.text, cve) {
		return bulletinfacts.Fact{}, "the CVE id is not on the page"
	}
	switch st.Status {
	case stNotAffected:
		return bulletinfacts.Fact{}, "not affected: only affected releases with a fix are shipped"
	case stNoFix:
		return bulletinfacts.Fact{}, "no fix: only affected releases with a fix are shipped"
	}
	fixed, ok := oneRelease(st.Fixed)
	if !ok {
		return bulletinfacts.Fact{}, "no single fixed release"
	}
	prod, ok := s.productOf(st.Product)
	if !ok {
		return bulletinfacts.Fact{}, "not a product of this source"
	}
	if s.Index.Kind == kindRSSFull && !slices.ContainsFunc(prod.PageNames, func(n string) bool { return textHasToken(p.text, n) }) {
		return bulletinfacts.Fact{}, "the page does not name the product"
	}
	if !textHasToken(p.text, fixed) {
		return bulletinfacts.Fact{}, "the fixed release is not on the page"
	}
	if s.Index.Kind == kindChangelog && fixed != p.id {
		return bulletinfacts.Fact{}, "a changelog fixes in its own release only"
	}
	fv, ok := bulletinfacts.Release(prod.Key, fixed)
	if !ok || !bulletinfacts.ReleaseRE.MatchString(fixed) {
		return bulletinfacts.Fact{}, "the fixed release is not a release of the product"
	}
	if !slices.Contains(prod.Majors, bMajorRE.FindString(fixed)) {
		return bulletinfacts.Fact{}, "the fixed release is of a major release the product does not have"
	}
	for _, tok := range bVersionTokenRE.FindAllString(st.Affected, 20) {
		if !textHasToken(p.text, tok) {
			return bulletinfacts.Fact{}, "an affected release is not on the page"
		}
	}
	return bulletinfacts.Fact{Source: s.ID, URL: p.meta.URL, Date: p.meta.Date, CVE: cve, Product: prod.Key, Fixed: fixed,
		From: fromOf(st.Affected, prod.Key, fv, p.text)}, ""
}

// oneRelease is the one release a fixed field names: the field itself when it is one, else the only release in it ("7.25.1 or
// later"); false for none or several.
func oneRelease(s string) (string, bool) {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(strings.TrimPrefix(s, "v"), "V")
	if bulletinfacts.ReleaseRE.MatchString(s) {
		return s, true
	}
	toks := bVersionTokenRE.FindAllString(s, 3)
	if len(toks) != 1 {
		return "", false
	}
	return toks[0], true
}

// fromOf is the first affected release an affected field states as a range ("7.20 - 7.25", "from 7.20 to 7.25", "7.20 and later"):
// a release of the product on the page, before the fixed one (and the range's end before it too); "" otherwise.
func fromOf(affected, key string, fixed versionscheme.Version, text string) string {
	var first, last string
	if m := bRangeRE.FindStringSubmatch(affected); m != nil {
		first, last = m[1], m[2]
	} else if m := bFromOnRE.FindStringSubmatch(affected); m != nil {
		first = m[1]
	} else {
		return ""
	}
	before := func(s string) bool {
		v, ok := bulletinfacts.Release(key, s)
		if !ok || !bulletinfacts.ReleaseRE.MatchString(s) || !textHasToken(text, s) {
			return false
		}
		c, ok := versionscheme.Compare(v, fixed)
		return ok && c < 0
	}
	if !before(first) || last != "" && !before(last) {
		return ""
	}
	return first
}

// quoteKey is a fact without its first affected release and day: the key of its reader's quote, which settle does not change.
func quoteKey(f bulletinfacts.Fact) bulletinfacts.Fact {
	f.From, f.Date = "", ""
	return f
}

// settle sorts the facts and makes them one each: two statements of one fact keep no first affected release unless they agree, and
// a first affected release that would reach over another fact's fix of the same CVE and product is dropped (the other line's fix
// stands). Two fixed releases of one CVE in one line are listed as conflicts (both ship: a box takes the later).
func (rep *bReport) settle(facts []bulletinfacts.Fact) []bulletinfacts.Fact {
	slices.SortFunc(facts, func(a, b bulletinfacts.Fact) int {
		return cmp.Or(bulletinfacts.Compare(a, b), strings.Compare(a.From, b.From), strings.Compare(a.Date, b.Date))
	})
	var out []bulletinfacts.Fact
	for _, f := range facts {
		if n := len(out); n > 0 && bulletinfacts.Compare(out[n-1], f) == 0 {
			if out[n-1].From != f.From {
				out[n-1].From = ""
			}
			continue
		}
		out = append(out, f)
	}
	type group struct{ product, cve string }
	groups := map[group][]int{}
	for i, f := range out {
		g := group{f.Product, f.CVE}
		groups[g] = append(groups[g], i)
	}
	for _, g := range slices.SortedFunc(maps.Keys(groups), func(a, b group) int {
		return cmp.Or(strings.Compare(a.product, b.product), bulletinfacts.CompareCVE(a.cve, b.cve))
	}) {
		idx := groups[g]
		lines := map[string][]string{}
		for _, i := range idx {
			f := &out[i]
			fv, _ := bulletinfacts.Release(f.Product, f.Fixed)
			if !slices.Contains(lines[fv.Train], f.Fixed) {
				lines[fv.Train] = append(lines[fv.Train], f.Fixed)
			}
			if f.From == "" {
				continue
			}
			from, _ := bulletinfacts.Release(f.Product, f.From)
			for _, j := range idx {
				ov, ok := bulletinfacts.Release(out[j].Product, out[j].Fixed)
				if !ok || out[j].Fixed == f.Fixed {
					continue
				}
				lo, ok1 := versionscheme.Compare(from, ov)
				hi, ok2 := versionscheme.Compare(ov, fv)
				if ok1 && ok2 && lo <= 0 && hi < 0 {
					f.From = ""
					rep.fromDropped++
					break
				}
			}
		}
		for _, l := range slices.Sorted(maps.Keys(lines)) {
			if fx := lines[l]; len(fx) > 1 {
				rep.conflicts = append(rep.conflicts, fmt.Sprintf("%s, %s, line %s: fixed in %s", g.cve, catalogueName(g.product), l, strings.Join(fx, " and ")))
			}
		}
	}
	return out
}

// carry adds to facts the current file's facts of pages that are saved but wait for a reading of their new text, or whose reading
// has a note (a CVE the reader found no fix for).
func (rep *bReport) carry(facts, old []bulletinfacts.Fact) []bulletinfacts.Fact {
	if len(rep.unsettled) == 0 || len(old) == 0 {
		return facts
	}
	waiting := map[string]bool{}
	for _, u := range rep.unsettled {
		waiting[u] = true
	}
	for _, f := range old {
		if waiting[f.URL] && !slices.ContainsFunc(facts, func(x bulletinfacts.Fact) bool { return bulletinfacts.Compare(x, f) == 0 }) {
			facts = append(facts, f)
			rep.carried++
		}
	}
	slices.SortFunc(facts, bulletinfacts.Compare)
	return facts
}

func keyOf(f bulletinfacts.Fact) bKey {
	line := f.Fixed
	if v, ok := bulletinfacts.Release(f.Product, f.Fixed); ok {
		line = v.Train
	}
	return bKey{f.Source, f.URL, f.CVE, f.Product, line}
}

// diff sorts the facts against the current file's: new, changed (same page, CVE, product and line; another fixed release, first
// affected release or day) and withdrawn.
func (rep *bReport) diff(old, cur []bulletinfacts.Fact) {
	was := map[bKey][]bulletinfacts.Fact{}
	for _, f := range old {
		was[keyOf(f)] = append(was[keyOf(f)], f)
	}
	now := map[bKey][]bulletinfacts.Fact{}
	for _, f := range cur {
		now[keyOf(f)] = append(now[keyOf(f)], f)
	}
	for _, f := range cur {
		olds := was[keyOf(f)]
		switch {
		case slices.Contains(olds, f):
		case len(olds) == 1 && len(now[keyOf(f)]) == 1:
			rep.changed = append(rep.changed, bChange{old: olds[0], cur: f})
		default:
			rep.added = append(rep.added, f)
		}
	}
	for _, f := range old {
		nows := now[keyOf(f)]
		if slices.Contains(nows, f) || len(nows) == 1 && len(was[keyOf(f)]) == 1 {
			continue
		}
		rep.withdrawn = append(rep.withdrawn, f)
	}
}

// readKEV reads the CISA KEV catalogue file given, for the summary's KEV column.
func (rep *bReport) readKEV(path string) {
	data, err := ojReadFile(path, feeds.MaxBodyBytes)
	if err != nil {
		rep.errs = append(rep.errs, "the KEV catalogue: "+err.Error())
		return
	}
	cat, err := feeds.ParseKEV(data)
	if err != nil || len(cat.Vulns) == 0 {
		rep.errs = append(rep.errs, "the KEV catalogue does not read")
		return
	}
	rep.kev = make(map[string]bool, len(cat.Vulns))
	for _, v := range cat.Vulns {
		rep.kev[v.CVE] = true
	}
}

func catalogueName(key string) string {
	if p, ok := productid.ByKey(key); ok && p.Display != "" {
		return p.Display
	}
	return key
}

// ---- the summary ----

// The review is read in a terminal before the signing password is typed: plain text, one row per vendor, product and CVE, with the
// page's own words for the releases it ships.
const (
	bQuoteRunes   = 160
	bShownUnread  = 20 // not-shipped rows shown; the rest counted
	bShownPages   = 20 // page notes shown; the rest counted
	bQuoteContext = 50 // runes kept before the fixed release when a long sentence is cut
)

// cell is text in a Markdown table cell as a terminal shows it: plainText, and "\" and "|" escaped so it does not end the cell.
// Nothing else changes.
func cell(s string, n int) string {
	return strings.NewReplacer(`\`, `\\`, "|", `\|`).Replace(plainText(s, n))
}

// plainText is text from a page as a terminal may show it: control characters (C0, DEL, C1) and direction characters as spaces, so
// no escape sequence or carriage return of a page rewrites the terminal, spaces collapsed, at most n runes.
func plainText(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069 || r == 0x200e || r == 0x200f || r == 0x061c {
			return ' '
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if utf8.RuneCountInString(s) > n {
		s = string([]rune(s)[:n-1]) + "…"
	}
	return s
}

func pageCell(u string) string { return cell(strings.TrimPrefix(u, "https://"), 160) }

// sentences is a page's text cut into lines, and each line into sentences: a sentence ends at ".", "!" or "?" followed by a space
// and a capital letter, so a release ("7.24.2.") never ends one inside itself.
func sentences(text string) []string {
	var out []string
	for line := range strings.SplitSeq(text, "\n") {
		start := 0
		for i := 0; i+2 < len(line); i++ {
			if (line[i] == '.' || line[i] == '!' || line[i] == '?') && line[i+1] == ' ' && line[i+2] >= 'A' && line[i+2] <= 'Z' {
				out = append(out, strings.TrimSpace(line[start:i+1]))
				start = i + 2
			}
		}
		if t := strings.TrimSpace(line[start:]); t != "" {
			out = append(out, t)
		}
	}
	return out
}

// bQuote is the page words a review row shows: the sentence of one of its pages that names the most of the row's fixed releases of
// that page (each a token of its own), then one that names the CVE too, then the shortest, then the first page and sentence; when
// that sentence does not name the CVE, the page's shortest sentence that does is shown with it, in the page's order (a changelog's
// header names the release, its line names the CVE). The reader's quote only when no sentence names any of the releases. pages is
// how many pages the row's facts come from.
type bQuote struct {
	text, url string
	pages     int
}

func (rep *bReport) quoteFor(facts []bulletinfacts.Fact) bQuote {
	byURL := map[string][]string{}
	for _, f := range facts {
		if !slices.Contains(byURL[f.URL], f.Fixed) {
			byURL[f.URL] = append(byURL[f.URL], f.Fixed)
		}
	}
	urls := slices.Sorted(maps.Keys(byURL))
	q := bQuote{pages: len(urls)}
	best, bestCVE, bestLen, bestAt := 0, false, 0, 0
	var tok string
	for _, u := range urls {
		for at, sent := range sentences(rep.texts[u]) {
			n, first := 0, ""
			for _, fx := range byURL[u] {
				if lineHasToken(sent, fx) {
					n++
					if first == "" {
						first = fx
					}
				}
			}
			if n == 0 {
				continue
			}
			hasCVE := lineHasToken(sent, facts[0].CVE)
			l := utf8.RuneCountInString(sent)
			if n > best || n == best && (hasCVE && !bestCVE || hasCVE == bestCVE && l < bestLen) {
				best, bestCVE, bestLen, bestAt, q.text, q.url, tok = n, hasCVE, l, at, sent, u, first
			}
		}
	}
	if best > 0 {
		q.text = around(q.text, tok)
		if !bestCVE {
			q.text = withCVE(q.text, bestAt, rep.texts[q.url], facts[0].CVE)
		}
		return q
	}
	for _, f := range facts {
		if t := rep.quotes[quoteKey(f)]; t != "" {
			q.text, q.url = t, f.URL
			return q
		}
	}
	q.url = facts[0].URL
	return q
}

// withCVE is the quote of sentence at of text with the text's shortest sentence that names cve, in the text's order, both within
// bQuoteRunes runes; the quote alone when no sentence names cve or there is no room.
func withCVE(quote string, at int, text, cve string) string {
	other, otherAt := "", 0
	for i, sent := range sentences(text) {
		if lineHasToken(sent, cve) && (other == "" || utf8.RuneCountInString(sent) < utf8.RuneCountInString(other)) {
			other, otherAt = sent, i
		}
	}
	room := bQuoteRunes - utf8.RuneCountInString(quote) - 3
	if other == "" || room < 30 {
		return quote
	}
	if utf8.RuneCountInString(other) > room {
		other = aroundIn(other, cve, room)
	}
	if otherAt < at {
		return other + " … " + quote
	}
	return quote + " … " + other
}

// around is a sentence cut to bQuoteRunes runes around the token it was chosen for.
func around(s, tok string) string { return aroundIn(s, tok, bQuoteRunes) }

// aroundIn is s cut to n runes around tok, "…" marking each cut end.
func aroundIn(s, tok string, n int) string {
	rs := []rune(s)
	if len(rs) <= n {
		return s
	}
	at := utf8.RuneCountInString(s[:max(strings.Index(strings.ToLower(s), strings.ToLower(tok)), 0)])
	start := max(0, min(at-min(bQuoteContext, n/3), len(rs)-n+1))
	end := min(len(rs), start+n-2)
	out := string(rs[start:end])
	if start > 0 {
		out = "…" + out
	}
	if end < len(rs) {
		out += "…"
	}
	return out
}

// bRow is one row of the review: the facts of one vendor, product and CVE (for a changed row, before and after).
type bRow struct {
	vendor, product, cve string
	facts, old           []bulletinfacts.Fact
}

// rows groups facts by vendor, product and CVE; the CVEs in CISA's KEV catalogue first, then by vendor, product and CVE.
func (rep *bReport) rows(facts []bulletinfacts.Fact, old []bulletinfacts.Fact) []bRow {
	type key struct{ vendor, product, cve string }
	idx := map[key]int{}
	var out []bRow
	add := func(f bulletinfacts.Fact, before bool) {
		k := key{rep.vendors[f.Source], f.Product, f.CVE}
		i, ok := idx[k]
		if !ok {
			i = len(out)
			idx[k] = i
			out = append(out, bRow{vendor: k.vendor, product: f.Product, cve: f.CVE})
		}
		if before {
			out[i].old = append(out[i].old, f)
		} else {
			out[i].facts = append(out[i].facts, f)
		}
	}
	for _, f := range facts {
		add(f, false)
	}
	for _, f := range old {
		add(f, true)
	}
	slices.SortFunc(out, func(a, b bRow) int {
		if ka, kb := rep.kev[a.cve], rep.kev[b.cve]; ka != kb {
			if ka {
				return -1
			}
			return 1
		}
		return cmp.Or(strings.Compare(a.vendor, b.vendor), strings.Compare(a.product, b.product), bulletinfacts.CompareCVE(a.cve, b.cve))
	})
	return out
}

// fixedList is the fixed releases of facts of one product in release order, each once ("6.49.21, 7.23.4, 7.24.2"); a first affected
// release follows its fix ("7.25.3 (from 7.25.1)").
func fixedList(facts []bulletinfacts.Fact) string {
	fs := slices.Clone(facts)
	slices.SortStableFunc(fs, func(a, b bulletinfacts.Fact) int {
		va, okA := bulletinfacts.Release(a.Product, a.Fixed)
		vb, okB := bulletinfacts.Release(b.Product, b.Fixed)
		if okA && okB {
			if c, ok := versionscheme.Compare(va, vb); ok && c != 0 {
				return c
			}
		}
		return strings.Compare(a.Fixed, b.Fixed)
	})
	var out []string
	for _, f := range fs {
		t := f.Fixed
		if f.From != "" {
			t += " (from " + f.From + ")"
		}
		if !slices.Contains(out, t) {
			out = append(out, t)
		}
	}
	return cell(strings.Join(out, ", "), 120)
}

// bulletinsSummary is the review of one run: what changed (new, changed, withdrawn facts, a row per vendor, product and CVE, with
// the page's words), then the counts, what was not shipped and why, and the pages still to read.
func bulletinsSummary(r *bReport) string {
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format, a...) }
	table := func(header string, rows []bRow, row func(x bRow) string) {
		w("%s", header)
		for i, x := range rows {
			line := row(x)
			if i == maxRows || b.Len()+len(line) > maxSummaryBytes-summaryRoom {
				w("\nAnd %d more not shown (the summary keeps under %d bytes; the facts file's diff has every fact).\n", len(rows)-i, maxSummaryBytes)
				break
			}
			b.WriteString(line)
		}
		w("\n")
	}
	kev := func(cve string) string {
		switch {
		case r.kev == nil:
			return "not read"
		case r.kev[cve]:
			return "**yes**"
		}
		return "no"
	}
	page := func(q bQuote) string {
		if q.pages > 1 {
			return pageCell(q.url) + fmt.Sprintf(" (+%d more)", q.pages-1)
		}
		return pageCell(q.url)
	}
	w("# Vendor bulletins: proposed update\n\n")
	if r.unchanged {
		w("The facts are unchanged (version %s, %d facts).\n\n", cell(r.version, 64), len(r.facts))
	} else {
		w("Version %s, after %s: %d new, %d changed and %d withdrawn facts, %d in all. Review every row below before signing.\n\n",
			cell(r.version, 64), cell(orNone(r.oldVersion), 64), len(r.added), len(r.changed), len(r.withdrawn), len(r.facts))
	}
	if len(r.notes) > 0 {
		w("## CVEs the reader found no fix for\n\nThese pages name a CVE the reader (bulletins_read.go) read no fixed release for: the current file's facts from them are kept. " +
			"A page that does state a fix in words the reader does not know needs the reader taught them.\n\n")
		for i, n := range r.notes {
			if i == bShownPages {
				w("- and %d more\n", len(r.notes)-i)
				break
			}
			w("- %s\n", cell(strings.TrimPrefix(n, "https://"), 300))
		}
		w("\n")
	}
	w("A fact says the vendor names a release as fixing the CVE in the product; the quote is the page's sentence that names it. " +
		"A statement is kept only when its CVE id and every release it names are on the page, its product is one of the source's, and its release reads in the product's version scheme.\n\n")

	w("## New\n\n")
	if added := r.rows(r.added, nil); len(added) == 0 {
		w("None.\n\n")
	} else {
		table("| Vendor | Product | CVE | KEV | Fixed in | Quote | Page |\n|---|---|---|---|---|---|---|\n", added, func(x bRow) string {
			q := r.quoteFor(x.facts)
			return fmt.Sprintf("| %s | %s | %s | %s | %s | %s | %s |\n", cell(x.vendor, 40), cell(catalogueName(x.product), 60), cell(x.cve, 24), kev(x.cve),
				fixedList(x.facts), cell(orNone(q.text), bQuoteRunes), page(q))
		})
	}
	w("## Changed\n\n")
	var cur, was []bulletinfacts.Fact
	for _, c := range r.changed {
		cur, was = append(cur, c.cur), append(was, c.old)
	}
	if changed := r.rows(cur, was); len(changed) == 0 {
		w("None.\n\n")
	} else {
		table("| Vendor | Product | CVE | KEV | Was | Now | Quote | Page |\n|---|---|---|---|---|---|---|---|\n", changed, func(x bRow) string {
			q := r.quoteFor(x.facts)
			return fmt.Sprintf("| %s | %s | %s | %s | %s | %s | %s | %s |\n", cell(x.vendor, 40), cell(catalogueName(x.product), 60), cell(x.cve, 24), kev(x.cve),
				fixedList(x.old), fixedList(x.facts), cell(orNone(q.text), bQuoteRunes), page(q))
		})
	}
	w("## Withdrawn\n\n")
	if gone := r.rows(r.withdrawn, nil); len(gone) == 0 {
		w("None.\n\n")
	} else {
		w("The page no longer states these (it changed, or it is no longer saved).\n\n")
		table("| Vendor | Product | CVE | KEV | Fixed in | Page |\n|---|---|---|---|---|---|\n", gone, func(x bRow) string {
			urls := map[string]bool{}
			for _, f := range x.facts {
				urls[f.URL] = true
			}
			return fmt.Sprintf("| %s | %s | %s | %s | %s | %s |\n", cell(x.vendor, 40), cell(catalogueName(x.product), 60), cell(x.cve, 24), kev(x.cve),
				fixedList(x.facts), page(bQuote{url: slices.Sorted(maps.Keys(urls))[0], pages: len(urls)}))
		})
	}
	if len(r.conflicts) > 0 {
		w("## One CVE, one line, two fixed releases\n\nBoth ship. Check which the vendor means.\n\n")
		for _, c := range r.conflicts {
			w("- %s\n", cell(c, 200))
		}
		w("\n")
	}

	w("Pages: %d saved, %d read, %d waiting for a reading, %d name no CVE. Statements: %d read, %d facts (%d kept from pages waiting for a reading, %d first affected releases left out), %d not shipped.\n\n",
		r.pages, r.read, r.waiting, r.noCVE, r.statements, len(r.facts), r.carried, r.fromDropped, len(r.unread))

	w("## Not shipped\n\n")
	if len(r.unread) == 0 {
		w("None.\n\n")
	} else {
		why := map[string]int{}
		for _, u := range r.unread {
			why[u.why]++
		}
		var parts []string
		for _, k := range slices.Sorted(maps.Keys(why)) {
			parts = append(parts, fmt.Sprintf("%s: %d", k, why[k]))
		}
		w("%d statements: %s.\n\n", len(r.unread), strings.Join(parts, "; "))
		w("| Vendor | CVE | Product as written | Status | Why | Page |\n|---|---|---|---|---|---|\n")
		for i, u := range r.unread {
			if i == bShownUnread {
				w("\nAnd %d more.\n", len(r.unread)-i)
				break
			}
			w("| %s | %s | %s | %s | %s | %s |\n", cell(u.vendor, 40), cell(u.cve, 24), cell(orNone(u.product), 60), cell(u.status, 16), cell(u.why, 100), pageCell(u.url))
		}
		w("\n")
	}
	if len(r.waitingPages) > 0 {
		w("## Pages waiting for a reading\n\n")
		for i, u := range r.waitingPages {
			if i == bShownPages {
				w("- and %d more\n", len(r.waitingPages)-i)
				break
			}
			w("- %s\n", pageCell(u))
		}
		w("\n")
	}
	return b.String()
}
