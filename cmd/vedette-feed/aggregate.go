package main

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io/fs"
	"maps"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/knt048/vedette/cmd/vedette-feed/evidence"
	"github.com/knt048/vedette/core/communityfeed"
	"github.com/knt048/vedette/modules/feeds"
)

// aggregator turns the submissions into the proposed feed. Its network is the box's own page reader (read); tests replace it.
type aggregator struct {
	read      evidence.ReadFunc
	now       func() time.Time
	hostGap   time.Duration // between two requests to one registrable domain
	recordGap time.Duration // between two requests for CVE records (one host, the CVE Program's repository)
	workers   int           // registrable domains read at the same time
	maxTime   time.Duration // for every fetch of the run; a page not reached by then keeps its items out of this run
	// maintainer is the feed maintainer's own directory of submissions (maintainer/ on the submissions branch); "" when there is none
	maintainer string
	// community is the directory of community files (community/ on main, CommunitySchema); "" when there is none
	community string
	kev       func(ctx context.Context) (map[string]bool, string, error) // the CVE ids of the KEV catalog and its version
	// cnas reads the CVE Program's CNA list: which domains are a vendor's own (evidence.VendorRule); nil, or an error, and no page is
	cnas func(ctx context.Context) (*feeds.CNAIndex, error)
}

// Caps of one run. A page past maxPagesPerDomain, or a record past maxRecords, waits for a later run (the order of the pages of one
// domain turns with the day, so every page is reached in time).
const (
	rankIDs           = 2 // ids of one fact counted to order the reading (acceptance counts them all)
	maxPagesPerDomain = 20
	maxRecords        = 2000
)

const timeLimitNote = "not fetched: the run's time limit was reached"

var domainCapNote = fmt.Sprintf("not fetched: more than %d pages of one domain in this run (tried on a later run)", maxPagesPerDomain)

// pageResult is one page as this run read it.
type pageResult struct {
	ok    bool
	text  string
	note  string
	final string // the address read after redirects, "" when it is the address asked
}

// candidate is a submitted item whose quote this run checked (or that the reviewed feed already holds with the same page and quote).
type candidate struct {
	submitted
	where    string // where the quote was checked: "page", "record", "feed" (the same page and quote are in the reviewed feed)
	inCNA    bool   // a record quote found in the CNA's own text
	namesCVE string // "yes" or "no": the page's text names the CVE; "" when the page was not read this run
	vendor   string // how the page is the vendor's own domain (only worked out for not affected items); "" when it is not
	final    string // the address the page was read from after redirects this run; "" when the address asked, or not read
}

// group is the candidates that state the same fact (groupKey).
type group struct {
	key          string
	members      []candidate
	contributors int
	rep          candidate
	accepted     string // how the group was accepted; "" when held
	held         string // why the group was held
	sent         string // for a group that needs agreement: when its copies arrived and whether they are identical (sentOf)
	conflict     bool
	withdrawn    bool // the maintainer withdrew the fact (held, withdrawnHeld)
}

// entry is one item as the summary lists it.
type entry struct {
	item     communityfeed.FeedItem
	why      string
	vendor   string
	namesCVE string
	inFeed   bool
	sent     string
}

type change struct {
	old, new communityfeed.FeedItem
	what     string
}

type conflict struct {
	cve, product, line string
	sides              []entry
}

type failedPage struct {
	url   string
	note  string
	items int
}

type notFound struct {
	item  submitted
	where string
}

// report is what a run did, for the summary.
type report struct {
	subs           submissions
	oldVersion     string
	newVersion     string
	feedItems      int
	pagesRead      int
	alreadyChecked int
	failed         []failedPage
	notFound       []notFound
	recordsFailed  []string
	cnasFailed     string // why the CNA list could not be read this run ("" when it was): no page counted as a vendor's own
	cnas           int    // CNAs of the list read this run
	cnasDigest     string // sha256 of the list read this run
	questions      questionsReport
	added          []entry
	updated        []change
	held           []entry
	conflicts      []conflict
	groups         int
	withdrawals    []*withdrawal // every valid withdrawal of the maintainer's files, with what it did this run
	withdrawn      []removal     // the reviewed items the withdrawals removed
	community      []communityResult
}

// aggregate reads the current feed at outPath (none yet, or "": an empty feed), the submissions under subsDir ("": none), the
// maintainer's files and the community files, and returns the run's report and the new feed file, nil when the feed does not change.
func (a *aggregator) aggregate(ctx context.Context, subsDir, outPath string) (*report, []byte, error) {
	old, err := readFeed(outPath)
	if err != nil {
		return nil, nil, err
	}
	var subs submissions
	if subsDir != "" {
		if subs, err = readSubmissions(subsDir, false); err != nil {
			return nil, nil, err
		}
	}
	if a.maintainer != "" {
		own, err := readSubmissions(a.maintainer, true)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, nil, err
		}
		for i := range own.rejected {
			own.rejected[i].file = "maintainer/" + own.rejected[i].file
		}
		for _, w := range own.withdrawals {
			w.file = "maintainer/" + w.file
		}
		subs.files += own.files
		subs.badFiles += own.badFiles
		subs.items = append(subs.items, own.items...)
		subs.rejected = append(subs.rejected, own.rejected...)
		subs.withdrawals = own.withdrawals
	}
	if a.community != "" {
		com, err := readCommunity(a.community, a.now())
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, nil, err
		}
		subs.files += com.files
		subs.badFiles += com.badFiles
		subs.items = append(subs.items, com.items...)
		subs.rejected = append(subs.rejected, com.rejected...)
	}
	// the maintainer's withdrawals in force, decided from the items as read (not from this run's reading of pages)
	active, read, badWithdrawals := inForce(subs.withdrawals, subs.items, a.now())
	subs.rejected = append(subs.rejected, badWithdrawals...)
	rep := &report{subs: subs, oldVersion: old.Version, feedItems: len(old.Items), withdrawals: read}
	ctx, cancel := context.WithTimeout(ctx, a.maxTime)
	defer cancel()

	known := map[string]bool{} // page and quote of every reviewed item not withdrawn: checked when it entered the feed
	for _, it := range old.Items {
		if active[groupKey(it.Item)] == nil {
			known[it.URL+"\x00"+it.Quote] = true
		}
	}
	// how many boxes sent each fact (before any check): what is read first when the run cannot read everything
	support := supportOf(subs.items)
	// the CVE records first: of a quote that cites the record, of every fact that needs agreement (the pages the record references,
	// the vendor's domains), and of every page read this run (a page the record references is read first)
	recordNeed := map[string]int{}
	for _, s := range subs.items {
		if s.URL == communityfeed.RecordURL(s.CVE) || needsAgreement(s.Item) || !known[s.URL+"\x00"+s.Quote] {
			recordNeed[s.CVE] = max(recordNeed[s.CVE], support[groupKey(s.Item)])
		}
	}
	records := map[string]*evidence.Record{}
	a.fetchRecords(ctx, byNeed(recordNeed, a.now().UTC().Format(time.DateOnly)), records, rep)
	cnas := a.readCNAs(ctx, rep)

	pages := a.fetchAll(ctx, a.pageQueue(subs.items, known, support, records, cnas), evidence.Slot, maxPagesPerDomain, a.hostGap)
	for _, p := range pages {
		if p.ok {
			rep.pagesRead++
		}
	}

	failed := map[string]*failedPage{}
	var cands []candidate
	for _, s := range subs.items {
		c := candidate{submitted: s}
		switch {
		case s.maintainer && s.QuoteCheck == communityfeed.QuotePerson: // the maintainer read it on a page no program reads
			c.where = "person"
		case s.URL == communityfeed.RecordURL(s.CVE):
			rec := records[s.CVE]
			if rec == nil {
				rep.notFound = append(rep.notFound, notFound{item: s, where: "the CVE record could not be read"})
				continue
			}
			found, inCNA := rec.QuoteInRecord(s.Quote)
			c.where, c.inCNA = "record", inCNA
			if !found {
				rep.notFound = append(rep.notFound, notFound{item: s, where: "not in the CVE record's text"})
				continue
			}
		case known[s.URL+"\x00"+s.Quote]:
			c.where = "feed"
			rep.alreadyChecked++
		default:
			p := pages[s.URL]
			if !p.ok {
				f := failed[s.URL]
				if f == nil {
					f = &failedPage{url: s.URL, note: p.note}
					failed[s.URL] = f
				}
				f.items++
				continue
			}
			if !evidence.QuoteOnPage(s.Quote, p.text) {
				rep.notFound = append(rep.notFound, notFound{item: s, where: "not on the page"})
				continue
			}
			c.where, c.namesCVE, c.final = "page", "no", p.final
			if evidence.NamesCVE(p.text, s.CVE) {
				c.namesCVE = "yes"
			}
		}
		cands = append(cands, c)
	}
	for _, u := range slices.Sorted(maps.Keys(failed)) {
		rep.failed = append(rep.failed, *failed[u])
	}

	groups := groupCandidates(cands)
	rep.groups = len(groups)
	for _, g := range groups {
		decide(g, records, cnas)
	}
	// the maintainer's withdrawals first: a withdrawn item conflicts with nothing (its correction may state the opposite verdict)
	holdWithdrawn(groups, active)
	reviewed := withdrawFromFeed(old.Items, active, rep)
	markConflicts(groups, reviewed, rep)
	items := merge(reviewed, groups, rep)
	rep.community = communityResults(subs, rep, pages, known, groups, items)
	rep.questions = a.openQuestions(ctx, subs.questions, items, records, rep)

	if len(rep.added) == 0 && len(rep.updated) == 0 && len(rep.withdrawn) == 0 {
		rep.newVersion = old.Version
		return rep, nil, nil
	}
	version, err := nextVersion(old.Version, a.now())
	if err != nil {
		return nil, nil, err
	}
	rep.newVersion = version
	out, err := encodeFeed(communityfeed.Feed{Schema: communityfeed.FeedSchema, Version: version,
		Published: a.now().UTC().Format(time.RFC3339), Items: items})
	if err != nil {
		return nil, nil, err
	}
	return rep, out, nil
}

// readFeed reads the reviewed feed; a missing file is an empty feed. A feed this aggregator cannot read whole is an error: it never
// writes over reviewed items it would drop.
func readFeed(path string) (communityfeed.Feed, error) {
	if path == "" {
		return communityfeed.Feed{Schema: communityfeed.FeedSchema}, nil
	}
	data, err := os.ReadFile(path) //nolint:gosec // G304: the feed file the command was given
	if errors.Is(err, fs.ErrNotExist) {
		return communityfeed.Feed{Schema: communityfeed.FeedSchema}, nil
	}
	if err != nil {
		return communityfeed.Feed{}, fmt.Errorf("reading the current feed: %w", err)
	}
	f, dropped, err := communityfeed.ParseFeed(data)
	if err != nil {
		return communityfeed.Feed{}, fmt.Errorf("the current feed: %w", err)
	}
	if dropped > 0 {
		return communityfeed.Feed{}, fmt.Errorf("the current feed has %d items that do not validate: fix them by hand first", dropped)
	}
	return f, nil
}

// fetchAll reads each address of urls once, in their order of need: the addresses of one slot (slot(u): a registrable domain) one
// after the other with gap between them, at most perSlot of them (0: no cap; the others are answered domainCapNote), and the slots
// in parallel (workers), started in the order of their first address.
func (a *aggregator) fetchAll(ctx context.Context, urls []string, slot func(string) string, perSlot int, gap time.Duration) map[string]pageResult {
	bySlot := map[string][]string{}
	var slots []string
	out := make(map[string]pageResult, len(urls))
	for _, u := range urls {
		s := slot(u)
		if _, seen := bySlot[s]; !seen {
			slots = append(slots, s)
		}
		if perSlot > 0 && len(bySlot[s]) >= perSlot {
			out[u] = pageResult{note: domainCapNote}
			continue
		}
		bySlot[s] = append(bySlot[s], u)
	}
	var mu sync.Mutex
	jobs := make(chan string)
	var wg sync.WaitGroup
	for range max(1, a.workers) {
		wg.Go(func() {
			for s := range jobs {
				for i, u := range bySlot[s] {
					if i > 0 {
						pause(ctx, gap)
					}
					r := pageResult{note: timeLimitNote}
					if ctx.Err() == nil {
						pg := a.read(ctx, u)
						r = pageResult{ok: pg.OK, text: pg.Text, note: cmp.Or(pg.Note, "the page could not be read")}
						if pg.Final != u {
							r.final = pg.Final
						}
					}
					mu.Lock()
					out[u] = r
					mu.Unlock()
				}
			}
		})
	}
	for _, s := range slots {
		jobs <- s
	}
	close(jobs)
	wg.Wait()
	return out
}

func pause(ctx context.Context, d time.Duration) {
	if d <= 0 {
		return
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
	case <-ctx.Done():
	}
}

// fetchRecords reads the CVE records of cves not read yet into records (nil for one that could not be read).
func (a *aggregator) fetchRecords(ctx context.Context, cves []string, records map[string]*evidence.Record, rep *report) {
	var urls []string
	for _, c := range cves {
		if _, done := records[c]; !done && len(urls) < maxRecords {
			urls = append(urls, evidence.RecordURL(c))
		}
	}
	pages := a.fetchAll(ctx, urls, evidence.HostOf, 0, a.recordGap)
	for _, c := range cves {
		if _, done := records[c]; done {
			continue
		}
		records[c] = nil
		if p := pages[evidence.RecordURL(c)]; p.ok {
			if rec, ok := evidence.ParseRecord(p.text, c); ok {
				records[c] = rec
				continue
			}
		}
		rep.recordsFailed = append(rep.recordsFailed, c)
	}
}

// supportOf is, per fact (groupKey), how many distinct boxes sent it before any check, at most rankIDs: it only orders the reading,
// and senders choose how many ids they use (acceptance counts every id, distinctContributors).
func supportOf(items []submitted) map[string]int {
	byKey := map[string][]candidate{}
	for _, s := range items {
		k := groupKey(s.Item)
		byKey[k] = append(byKey[k], candidate{submitted: s})
	}
	out := make(map[string]int, len(byKey))
	for k, ms := range byKey {
		out[k] = min(distinctContributors(ms), rankIDs)
	}
	return out
}

// byNeed is the keys of need, the highest need first, ties in an order that turns with day (so a run that reaches a cap does not
// always leave out the same keys).
func byNeed(need map[string]int, day string) []string {
	keys := slices.Sorted(maps.Keys(need))
	turn := make(map[string]uint64, len(keys))
	for _, k := range keys {
		turn[k] = dayTurn(day, k)
	}
	slices.SortStableFunc(keys, func(a, b string) int { return cmp.Or(cmp.Compare(need[b], need[a]), cmp.Compare(turn[a], turn[b])) })
	return keys
}

// dayTurn is a key's place in the order of one day.
func dayTurn(day, key string) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(day + "\x00" + key))
	return h.Sum64()
}

// pageQueue is the pages this run reads, most needed first: a page a receiving box can re-read (rereadable) or on the product
// vendor's own domain, then the pages of facts more boxes sent; ties in an order that turns with the
// day, so a domain with more pages than its cap has every page read over a few runs. A page whose quote the reviewed feed already
// holds, and the CVE record itself, are not read.
func (a *aggregator) pageQueue(items []submitted, known map[string]bool, support map[string]int, records map[string]*evidence.Record,
	cnas *feeds.CNAIndex) []string {
	type rank struct {
		tier, support int
		turn          uint64
	}
	ranks := map[string]rank{}
	day := a.now().UTC().Format(time.DateOnly)
	for _, s := range items {
		if s.URL == communityfeed.RecordURL(s.CVE) || known[s.URL+"\x00"+s.Quote] || s.maintainer && s.QuoteCheck == communityfeed.QuotePerson {
			continue
		}
		r, seen := ranks[s.URL]
		if !seen {
			r = rank{tier: 1, turn: dayTurn(day, s.URL)}
		}
		rec := records[s.CVE]
		if evidence.Rereadable(s.URL, rec, evidence.OwnRecord(s.Product, rec, cnas)) || evidence.VendorRule(s.URL, s.Product, rec, cnas) != "" {
			r.tier = 0
		}
		r.support = max(r.support, support[groupKey(s.Item)])
		ranks[s.URL] = r
	}
	urls := slices.Sorted(maps.Keys(ranks))
	slices.SortStableFunc(urls, func(x, y string) int {
		a, b := ranks[x], ranks[y]
		return cmp.Or(cmp.Compare(a.tier, b.tier), cmp.Compare(b.support, a.support), cmp.Compare(a.turn, b.turn))
	})
	return urls
}

// groupKey is the fact an item states, as a receiving box applies it. An affected or fixed item that applies by its ranges speaks for
// every version through those ranges, whatever release line its sender had: the line is not part of the fact. An item that applies
// to its line (and every not affected item: a box never reads a not affected item's ranges) states the verdict and scope of that
// line, read by its line rule. Bounds are compared as written, with their scheme: Validate admits only their canonical form in the
// item's scheme (communityfeed.CanonicalVersion), so two boxes that read the same page write the same bounds. The scope note, the
// reason, the page, the quote, the model and the dates describe the evidence, not the fact.
func groupKey(it communityfeed.Item) string {
	parts := []string{it.CVE, it.Product.CPE, it.Product.Purl, it.Verdict, it.Basis, it.Scheme} // bounds are canonical in their scheme
	if it.AppliesTo == communityfeed.AppliesRanges && it.Verdict != communityfeed.VerdictNotAffected {
		rs := make([]string, 0, len(it.Ranges))
		for _, r := range it.Ranges {
			rs = append(rs, r.Introduced+"/"+r.Fixed+"/"+r.LastAffected)
		}
		slices.Sort(rs)
		parts = append(parts, "ranges", strings.Join(slices.Compact(rs), ","))
	} else {
		parts = append(parts, "line", strings.ToLower(it.Line), strconv.Itoa(it.LineRule), it.Scope.FixedIn, it.Scope.Introduced,
			it.Scope.LastAffected)
	}
	return strings.Join(parts, "\x1f")
}

// levelKey is a product's release line on which two facts with opposite verdicts conflict ("" for an item with no line).
func levelKey(it communityfeed.Item) string {
	if it.Line == "" {
		return ""
	}
	return strings.Join([]string{it.CVE, it.Product.CPE, it.Product.Purl, strings.ToLower(it.Line), strconv.Itoa(it.LineRule)}, "\x1f")
}

func groupCandidates(cands []candidate) []*group {
	byKey := map[string]*group{}
	for _, c := range cands {
		k := groupKey(c.Item)
		g := byKey[k]
		if g == nil {
			g = &group{key: k}
			byKey[k] = g
		}
		g.members = append(g.members, c)
	}
	out := make([]*group, 0, len(byKey))
	for _, k := range slices.Sorted(maps.Keys(byKey)) {
		g := byKey[k]
		g.contributors = distinctContributors(g.members)
		g.rep = best(g.members)
		out = append(out, g)
	}
	return out
}

// distinctContributors is how many distinct boxes sent a fact: the most distinct contributor ids within one month. A box's id
// changes on the first of each month, so one box that sends the same fact in two months has two ids; within a month two ids are
// two boxes.
func distinctContributors(members []candidate) int {
	byMonth := map[string]map[string]bool{}
	for _, m := range members {
		if byMonth[m.month] == nil {
			byMonth[m.month] = map[string]bool{}
		}
		byMonth[m.month][m.contributor] = true
	}
	n := 0
	for _, ids := range byMonth {
		n = max(n, len(ids))
	}
	return n
}

// best is the item a group publishes: the reading of the newest record, then of the newest page, then the newest research, then
// the first by its encoding (so the choice never depends on the order of the files).
func best(members []candidate) candidate {
	return slices.MinFunc(members, func(a, b candidate) int {
		return cmp.Or(
			cmp.Compare(b.RecordModified, a.RecordModified), // the layout sorts as text
			cmp.Compare(b.PageFetched, a.PageFetched),
			cmp.Compare(b.ResearchedAt, a.ResearchedAt),
			bytes.Compare(canonical(feedItem(a.Item, 1)), canonical(feedItem(b.Item, 1))),
		)
	})
}

// needsAgreement says a reading makes some version not affected on a receiving box: a not affected reading; an affected or fixed
// reading that applies by its ranges (a box reads each range as "fixed in", so a version past its end on the same train is not
// affected); a fixed reading of a line (past its fix the line is not affected). Only an affected reading of a line makes none.
func needsAgreement(it communityfeed.Item) bool {
	return it.Verdict == communityfeed.VerdictNotAffected || it.AppliesTo == communityfeed.AppliesRanges || it.Verdict == communityfeed.VerdictFixed
}

// decide accepts or holds a group. A group with an item from the maintainer's own files is accepted with that item. A reading that makes no version not affected needs one checked quote. One that does
// (needsAgreement) needs two distinct boxes that agree on pages a receiving box can re-read and no sender can write on (the CVE
// record, or a rereadable page: an id costs nothing, so the page must not be the sender's to write), or a checked quote on the vendor's own
// domain (evidence.VendorRule: a domain the CNA list gives for the product's vendor or the record's CNA, cnas; nil, and no page is)
// read this run on a page that names the CVE; that item is then the one published.
func decide(g *group, records map[string]*evidence.Record, cnas *feeds.CNAIndex) {
	g.sent = sentOf(g.members)
	// the feed's maintainer reviews every change anyway: an item from their own files, checked on its page (or read there by eye),
	// is accepted as theirs
	var own []candidate
	for _, m := range g.members {
		if m.maintainer {
			own = append(own, m)
		}
	}
	if len(own) > 0 {
		g.rep = best(own)
		g.accepted = "the feed's maintainer, quote checked on the page"
		if g.rep.where == "person" {
			g.accepted = "the feed's maintainer, quote read on the page by eye"
		}
		return
	}
	if !needsAgreement(g.rep.Item) {
		g.accepted = "a checked quote"
		g.sent = ""
		return
	}
	rec := records[g.rep.CVE]
	var vendor, counted []candidate
	for i := range g.members {
		m := &g.members[i]
		switch {
		case m.where == "record" && m.inCNA && evidence.OwnRecord(m.Product, rec, cnas): // a third party's CNA speaks for no vendor
			m.vendor = "the vendor's own CNA's text in the CVE record"
		case m.where == "page" && m.namesCVE == "yes": // a page that does not name the CVE may be quoted for another one
			m.vendor = evidence.VendorRule(m.URL, m.Product, rec, cnas)
			if m.final != "" && evidence.VendorRule(m.final, m.Product, rec, cnas) == "" {
				m.vendor = "" // redirected off the vendor's site: the page read is not the vendor's
			}
		}
		if m.vendor != "" {
			vendor = append(vendor, *m)
		}
		own := evidence.OwnRecord(m.Product, rec, cnas)
		if m.where == "record" || evidence.Rereadable(m.URL, rec, own) && (m.final == "" || evidence.Rereadable(m.final, rec, own)) {
			counted = append(counted, *m)
		}
	}
	switch n := distinctContributors(counted); {
	case n >= 2:
		g.accepted = fmt.Sprintf("%d boxes agree on pages the CVE record references", n)
		g.rep = best(counted)
		if len(vendor) > 0 {
			g.rep = best(vendor)
		}
	case len(vendor) > 0:
		g.rep = best(vendor)
		g.accepted = "a checked quote on " + g.rep.vendor
	case rec == nil:
		g.rep = best(g.members)
		g.held = "needs two boxes on pages the CVE record references, or the vendor's page; the CVE record was not read this run"
	default:
		g.rep = best(g.members)
		g.held = "needs two boxes on pages the CVE record references, or a checked quote on the vendor's own page naming the CVE"
	}
}

// sentOf is when a group's copies arrived (the relay's first and last day) and whether two boxes sent identical copies (the same
// page, quote, model and research day): what lets a reviewer tell independent boxes from one sender under two ids.
func sentOf(members []candidate) string {
	days := make([]string, 0, len(members))
	copies := map[string]string{} // the copy's fields -> the first contributor that sent it
	identical := false
	for _, m := range members {
		days = append(days, m.day)
		k := m.URL + "\x00" + m.Quote + "\x00" + m.Model + "\x00" + m.ResearchedAt
		if c, seen := copies[k]; seen && c != m.contributor {
			identical = true
		} else if !seen {
			copies[k] = m.contributor
		}
	}
	slices.Sort(days)
	when := days[0]
	if last := days[len(days)-1]; last != when {
		when += " to " + last
	}
	if identical {
		return when + ", identical copies: yes"
	}
	return when + ", identical copies: no"
}

func isNegative(verdict string) bool { return verdict == communityfeed.VerdictNotAffected }

// markConflicts holds every group on a release line where the submissions or the reviewed feed state opposite verdicts (not affected
// against affected or fixed) and lists them. The reviewed items stay as they are.
func markConflicts(groups []*group, feed []communityfeed.FeedItem, rep *report) {
	type side struct{ neg, pos bool }
	levels := map[string]*side{}
	note := func(it communityfeed.Item) {
		k := levelKey(it)
		if k == "" {
			return
		}
		if levels[k] == nil {
			levels[k] = &side{}
		}
		if isNegative(it.Verdict) {
			levels[k].neg = true
		} else {
			levels[k].pos = true
		}
	}
	for _, g := range groups {
		if g.withdrawn {
			continue
		}
		for _, m := range g.members {
			note(m.Item)
		}
	}
	for _, it := range feed {
		note(it.Item)
	}
	byLevel := map[string]*conflict{}
	add := func(k string, it communityfeed.Item, e entry) {
		c := byLevel[k]
		if c == nil {
			c = &conflict{cve: it.CVE, product: productName(it.Product), line: it.Line}
			byLevel[k] = c
		}
		c.sides = append(c.sides, e)
	}
	for _, g := range groups {
		if g.withdrawn {
			continue
		}
		seen := map[string]bool{}
		for _, m := range g.members {
			k := levelKey(m.Item)
			if s := levels[k]; s != nil && s.neg && s.pos && !seen[k] {
				seen[k] = true
				g.conflict = true
				add(k, m.Item, entry{item: feedItem(m.Item, g.contributors), why: "submitted"})
			}
		}
	}
	for _, it := range feed {
		k := levelKey(it.Item)
		if s := levels[k]; s != nil && s.neg && s.pos && byLevel[k] != nil {
			add(k, it.Item, entry{item: it, why: "in the reviewed feed", inFeed: true})
		}
	}
	for _, k := range slices.Sorted(maps.Keys(byLevel)) {
		rep.conflicts = append(rep.conflicts, *byLevel[k])
	}
}

// merge applies the accepted groups to the reviewed items (without those the maintainer withdrew, withdrawFromFeed). Policy: a
// reviewed item is never removed or replaced by a submission; a group with the same fact raises its contributors (never lowers them)
// and, when it read a newer CVE record, replaces its evidence. A reviewed item no submission repeats stays as it is: only a
// withdrawal in the maintainer's own files removes one (WithdrawalSchema). A group whose fact is withdrawn is left out.
func merge(feed []communityfeed.FeedItem, groups []*group, rep *report) []communityfeed.FeedItem {
	items := make([]communityfeed.FeedItem, len(feed))
	byKey := map[string]int{}
	for i, it := range feed {
		items[i] = normalise(it)
		if _, dup := byKey[groupKey(it.Item)]; !dup {
			byKey[groupKey(it.Item)] = i
		}
	}
	for _, g := range groups {
		e := entry{item: feedItem(g.rep.Item, g.contributors), why: cmp.Or(g.accepted, g.held), vendor: g.rep.vendor, namesCVE: g.rep.namesCVE,
			sent: g.sent}
		switch {
		case g.conflict, g.withdrawn:
			continue
		case g.accepted == "":
			if _, inFeed := byKey[g.key]; !inFeed {
				rep.held = append(rep.held, e)
			}
			continue
		}
		i, ok := byKey[g.key]
		if !ok {
			items = append(items, e.item)
			rep.added = append(rep.added, e)
			continue
		}
		upd, what := items[i], []string{}
		if g.rep.RecordModified > upd.RecordModified {
			upd.Item = normalise(e.item).Item
			what = append(what, "evidence of a newer CVE record")
		}
		if g.contributors > upd.Contributors {
			what = append(what, fmt.Sprintf("contributors %d to %d", upd.Contributors, g.contributors))
			upd.Contributors = g.contributors
		}
		if len(what) > 0 && !bytes.Equal(canonical(upd), canonical(items[i])) {
			rep.updated = append(rep.updated, change{old: items[i], new: upd, what: strings.Join(what, ", ")})
			items[i] = upd
		}
	}
	slices.SortFunc(items, compareItems)
	return items
}

func feedItem(it communityfeed.Item, contributors int) communityfeed.FeedItem {
	return normalise(communityfeed.FeedItem{Item: it, Contributors: contributors})
}

// normalise writes an item's empty ranges as [] (the box's encoder may write null).
func normalise(it communityfeed.FeedItem) communityfeed.FeedItem {
	if it.Ranges == nil {
		it.Ranges = []communityfeed.Range{}
	}
	return it
}

func canonical(it communityfeed.FeedItem) []byte {
	b, _ := json.Marshal(normalise(it))
	return b
}

func compareItems(a, b communityfeed.FeedItem) int {
	return cmp.Or(
		cmp.Compare(a.CVE, b.CVE),
		cmp.Compare(a.Product.CPE, b.Product.CPE),
		cmp.Compare(a.Product.Purl, b.Product.Purl),
		cmp.Compare(strings.ToLower(a.Line), strings.ToLower(b.Line)),
		cmp.Compare(a.Verdict, b.Verdict),
		cmp.Compare(a.AppliesTo, b.AppliesTo),
		bytes.Compare(canonical(a), canonical(b)),
	)
}

func productName(p communityfeed.Product) string {
	return cmp.Or(p.CPE, p.Purl)
}

// nextVersion is the version of a changed feed: YYYY.MM.DD.N of today (UTC), N counting the day's releases, strictly newer than the
// current version (a current version ahead of today's date is counted on from).
func nextVersion(cur string, now time.Time) (string, error) {
	day := now.UTC().Format("2006.01.02")
	n := 1
	if rest, ok := strings.CutPrefix(cur, day+"."); ok {
		if k, err := strconv.Atoi(rest); err == nil && k >= 1 {
			n = k + 1
		}
	}
	v := day + "." + strconv.Itoa(n)
	if communityfeed.NewerVersion(v, cur) {
		return v, nil
	}
	parts := strings.Split(cur, ".")
	if k, err := strconv.Atoi(parts[len(parts)-1]); len(parts) == 4 && err == nil && k >= 0 {
		parts[3] = strconv.Itoa(k + 1)
		if v := strings.Join(parts, "."); communityfeed.NewerVersion(v, cur) {
			return v, nil
		}
	}
	return "", fmt.Errorf("no version newer than the current %q can be made: set the version by hand", cur)
}

// encodeFeed writes the feed file: indented, items sorted, a final newline; it must read back whole.
func encodeFeed(f communityfeed.Feed) ([]byte, error) {
	if len(f.Items) > communityfeed.MaxFeedItems {
		return nil, fmt.Errorf("the feed would have %d items, more than a box reads (%d)", len(f.Items), communityfeed.MaxFeedItems)
	}
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return nil, err
	}
	b = append(b, '\n')
	back, dropped, err := communityfeed.ParseFeed(b)
	if err != nil {
		return nil, fmt.Errorf("the new feed does not read back: %w", err)
	}
	if dropped > 0 || len(back.Items) != len(f.Items) {
		return nil, fmt.Errorf("the new feed does not read back whole: %d items dropped", dropped)
	}
	return b, nil
}
