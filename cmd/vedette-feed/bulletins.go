package main

// The vendor bulletins step of aggregate (--bulletins-dir): the facts file bulletins.json (core/bulletinfacts) made from the saved
// pages (bulletins_store.go) and their readings (bulletins_read.go), with no network and no model: the same directory gives the same
// file. The reader is never trusted. A statement becomes a fact only when its CVE id and every release it names stand as tokens of
// their own on the page's text, its product is one of the source's (by the names the vendor writes it with), its fixed release reads
// in the product's version scheme and is of a major release the product has (on a line that names the product too, for a source
// whose pages name many products; the changelog's own release, for a changelog), and its status says the product is affected with a
// fixed release. Everything else is listed in the summary as not shipped, with why.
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
	"strconv"
	"strings"
	"time"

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
	quotes                      map[bulletinfacts.Fact]string // by quoteKey
	vendors                     map[string]string             // source id -> vendor
	unread                      []bUnread
	notes                       []string // pages read with no statements it could give, and why
	waitingPages                []string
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
	rep := &bReport{quotes: map[bulletinfacts.Fact]string{}, vendors: map[string]string{}}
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
	if old.Version != "" && len(rep.added)+len(rep.changed)+len(rep.withdrawn) == 0 {
		rep.version, rep.unchanged = old.Version, true
	} else {
		v, err := nextVersion(old.Version, now)
		if err != nil {
			return err
		}
		data, err := bulletinfacts.Encode(bulletinfacts.Facts{Schema: bulletinfacts.Schema, Version: v, Facts: facts})
		if err != nil {
			return err
		}
		if err := writeFile(run.out, data); err != nil {
			return err
		}
		rep.version = v
	}
	if err := writeFile(run.summary, []byte(bulletinsSummary(rep))); err != nil {
		return err
	}
	state := "written"
	if rep.unchanged {
		state = "unchanged"
	}
	_, _ = fmt.Fprintf(stdout, "vedette-feed: bulletins: %d pages (%d read, %d waiting for a reading, %d name no CVE), %d statements; %d facts (%d new, %d changed, %d withdrawn, %d kept from pages not read again), %d statements not shipped; version %s (%s)\n",
		rep.pages, rep.read, rep.waiting, rep.noCVE, rep.statements, len(facts), len(rep.added), len(rep.changed), len(rep.withdrawn), rep.carried,
		len(rep.unread), rep.version, state)
	return nil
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
		rep.vendors[s.ID] = s.Vendor
		pages, errs := savedPages(run.dir, s.ID)
		rep.errs = append(rep.errs, errs...)
		for _, p := range pages {
			rep.pages++
			if !pageNamesCVE(p.text) {
				rep.noCVE++
				continue
			}
			rd, err := readReading(run.dir, p)
			switch {
			case errors.Is(err, fs.ErrNotExist):
				rep.waiting++
				rep.waitingPages = append(rep.waitingPages, p.meta.pageURL())
				continue
			case err != nil:
				rep.errs = append(rep.errs, s.ID+"/"+p.id+".reading.json: "+err.Error())
				continue
			case rd.SHA256 != p.meta.SHA256:
				rep.waiting++
				rep.waitingPages = append(rep.waitingPages, p.meta.pageURL())
				continue
			}
			rep.read++
			if rd.Note != "" {
				rep.notes = append(rep.notes, p.meta.pageURL()+": "+rd.Note)
			}
			for _, st := range rd.Statements {
				rep.statements++
				f, why := judgeStatement(s, p, st)
				if why != "" {
					rep.unread = append(rep.unread, bUnread{vendor: s.Vendor, url: p.meta.pageURL(), cve: st.CVE, product: st.Product, status: st.Status, why: why})
					continue
				}
				facts = append(facts, f)
				if _, ok := rep.quotes[quoteKey(f)]; !ok {
					rep.quotes[quoteKey(f)] = shownQuote(st.Quote, f.Fixed, p.text)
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
	if s.NameOnFixedLine && !nameBesideFixed(p.text, fixed, prod.Names) {
		return bulletinfacts.Fact{}, "no line of the page names the product with the fixed release"
	}
	for _, tok := range bVersionTokenRE.FindAllString(st.Affected, 20) {
		if !textHasToken(p.text, tok) {
			return bulletinfacts.Fact{}, "an affected release is not on the page"
		}
	}
	return bulletinfacts.Fact{Source: s.ID, URL: p.meta.pageURL(), Date: p.meta.Date, CVE: cve, Product: prod.Key, Fixed: fixed,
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

// nameBesideFixed says a line of text holds the fixed release and one of the product's names, each a token of its own.
func nameBesideFixed(text, fixed string, names []string) bool {
	for line := range strings.SplitSeq(text, "\n") {
		if lineHasToken(line, fixed) && slices.ContainsFunc(names, func(n string) bool { return lineHasToken(line, n) }) {
			return true
		}
	}
	return false
}

// quoteKey is a fact without its first affected release and day: the key of its quote, which settle does not change.
func quoteKey(f bulletinfacts.Fact) bulletinfacts.Fact {
	f.From, f.Date = "", ""
	return f
}

// shownQuote is the words the summary shows for a fact: the reader's quote when it is on the page, else the page's first line that
// holds the fixed release.
func shownQuote(quote, fixed, text string) string {
	if evidence.QuoteOnPage(quote, text) {
		return quote
	}
	for line := range strings.SplitSeq(text, "\n") {
		if lineHasToken(line, fixed) {
			return "(page) " + line
		}
	}
	return ""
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

// carry adds to facts the current file's facts of pages that are saved but wait for a reading of their new text.
func (rep *bReport) carry(facts, old []bulletinfacts.Fact) []bulletinfacts.Fact {
	if len(rep.waitingPages) == 0 || len(old) == 0 {
		return facts
	}
	waiting := map[string]bool{}
	for _, u := range rep.waitingPages {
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

// bulletinsSummary is the review of one run: what a box would newly raise, change or stop raising, with the page's own words, on
// one screen; then the counts, the conflicts, what was not shipped and why, and the pages still to read.
func bulletinsSummary(r *bReport) string {
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format, a...) }
	table := func(header string, n int, row func(i int) string) {
		w("%s", header)
		for i := range n {
			line := row(i)
			if i == maxRows || b.Len()+len(line) > maxSummaryBytes-summaryRoom {
				w("\nAnd %d more not shown (the summary keeps under %d bytes; the facts file's diff has every fact).\n", n-i, maxSummaryBytes)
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
	fixedText := func(f bulletinfacts.Fact) string {
		if f.From != "" {
			return md(f.From, 40) + " to before " + md(f.Fixed, 40)
		}
		return md(f.Fixed, 40)
	}
	w("# Vendor bulletins: proposed update\n\n")
	if r.unchanged {
		w("The facts are unchanged (version %s, %d facts).\n\n", md(r.version, 64), len(r.facts))
	} else {
		w("Version %s, after %s: %d new, %d changed and %d withdrawn facts, %d in all. Review every row below before signing.\n\n",
			md(r.version, 64), md(orNone(r.oldVersion), 64), len(r.added), len(r.changed), len(r.withdrawn), len(r.facts))
	}
	w("A fact says the vendor's page states the CVE in the product and names the release that fixes it: a box raises the CVE on the releases of that line before it (from the first affected release, when the page gives one), and never closes a finding with it. A statement is kept only when its CVE id and every release it names are on the page, its product is one of the source's, and its fixed release reads in the product's version scheme.\n\n")

	row := func(f bulletinfacts.Fact) string {
		return fmt.Sprintf("| %s | %s | %s | %s | %s | %s | %s |\n", md(r.vendors[f.Source], 40), md(catalogueName(f.Product), 60), md(f.CVE, 24), kev(f.CVE),
			fixedText(f), md(orNone(r.quotes[quoteKey(f)]), 160), pageRef(f.URL))
	}
	header := "| Vendor | Product | CVE | KEV | Fixed in | Quote | Page |\n|---|---|---|---|---|---|---|\n"
	w("## New\n\n")
	if len(r.added) == 0 {
		w("None.\n\n")
	} else {
		table(header, len(r.added), func(i int) string { return row(r.added[i]) })
	}
	w("## Changed\n\n")
	if len(r.changed) == 0 {
		w("None.\n\n")
	} else {
		table("| Vendor | Product | CVE | KEV | Was | Now | Quote | Page |\n|---|---|---|---|---|---|---|---|\n", len(r.changed), func(i int) string {
			c := r.changed[i]
			return fmt.Sprintf("| %s | %s | %s | %s | %s (%s) | %s (%s) | %s | %s |\n", md(r.vendors[c.cur.Source], 40), md(catalogueName(c.cur.Product), 60),
				md(c.cur.CVE, 24), kev(c.cur.CVE), fixedText(c.old), md(c.old.Date, 10), fixedText(c.cur), md(c.cur.Date, 10), md(orNone(r.quotes[quoteKey(c.cur)]), 160), pageRef(c.cur.URL))
		})
	}
	w("## Withdrawn\n\n")
	if len(r.withdrawn) == 0 {
		w("None.\n\n")
	} else {
		w("The page no longer states these (it changed, or it is no longer saved).\n\n")
		table("| Vendor | Product | CVE | KEV | Fixed in | Page |\n|---|---|---|---|---|---|\n", len(r.withdrawn), func(i int) string {
			f := r.withdrawn[i]
			return fmt.Sprintf("| %s | %s | %s | %s | %s | %s |\n", md(r.vendors[f.Source], 40), md(catalogueName(f.Product), 60), md(f.CVE, 24), kev(f.CVE),
				fixedText(f), pageRef(f.URL))
		})
	}
	if len(r.conflicts) > 0 {
		w("## One CVE, one line, two fixed releases\n\nBoth ship; a box raises the CVE up to the later one. Check which the vendor means.\n\n")
		for _, c := range r.conflicts {
			w("- %s\n", md(c, 200))
		}
		w("\n")
	}

	w("## Counts\n\n| What | Count |\n|---|---|\n")
	counts := [][2]string{
		{"Pages saved", strconv.Itoa(r.pages)},
		{"Pages read", strconv.Itoa(r.read)},
		{"Pages waiting for a reading", strconv.Itoa(r.waiting)},
		{"Pages that name no CVE (not read)", strconv.Itoa(r.noCVE)},
		{"Statements read", strconv.Itoa(r.statements)},
		{"Facts", strconv.Itoa(len(r.facts))},
		{"Facts kept from pages waiting for a reading", strconv.Itoa(r.carried)},
		{"First affected releases left out (another line's fix in their range)", strconv.Itoa(r.fromDropped)},
		{"Statements not shipped", strconv.Itoa(len(r.unread))},
	}
	why := map[string]int{}
	for _, u := range r.unread {
		why[u.why]++
	}
	for _, k := range slices.Sorted(maps.Keys(why)) {
		counts = append(counts, [2]string{"Not shipped: " + k, strconv.Itoa(why[k])})
	}
	for _, c := range counts {
		w("| %s | %s |\n", c[0], c[1])
	}
	w("\n")

	w("## Not shipped\n\n")
	if len(r.unread) == 0 {
		w("None.\n\n")
	} else {
		table("| Vendor | CVE | Product as written | Status | Why | Page |\n|---|---|---|---|---|---|\n", len(r.unread), func(i int) string {
			u := r.unread[i]
			return fmt.Sprintf("| %s | %s | %s | %s | %s | %s |\n", md(u.vendor, 40), md(u.cve, 24), md(orNone(u.product), 60), md(u.status, 16), md(u.why, 100), pageRef(u.url))
		})
	}
	if len(r.notes) > 0 || len(r.waitingPages) > 0 {
		w("## Pages\n\n")
		for i, n := range r.notes {
			if i == maxRows {
				w("- and %d more read with a note\n", len(r.notes)-i)
				break
			}
			w("- read, %s\n", md(n, 300))
		}
		for i, u := range r.waitingPages {
			if i == maxRows {
				w("- and %d more waiting for a reading\n", len(r.waitingPages)-i)
				break
			}
			w("- waiting for a reading: %s\n", pageRef(u))
		}
		w("\n")
	}
	return b.String()
}
