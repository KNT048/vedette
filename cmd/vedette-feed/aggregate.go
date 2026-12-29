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
	"github.com/knt048/vedette/core/feedguard"
	"github.com/knt048/vedette/modules/feeds"
)

// aggregator turns the submissions into the proposed feed. Its network is the box's own page reader (read); tests replace it.
type aggregator struct {
	read      evidence.ReadFunc
	now       func() time.Time
	hostGap   time.Duration // between two requests to one registrable domain
	recordGap time.Duration // between two requests for CVE records (one host, the CVE Program's repository)
	workers   int           // registrable domains read at the same time
	maxTime   time.Duration // for every fetch of the run; a page not reached by then keeps its claims out of this run
	// maintainer is the feed maintainer's own directory of withdrawals (maintainer/ on the submissions branch); "" when there is none
	maintainer string
	// cnas reads the CVE Program's CNA list: which domains are a vendor's own (evidence.VendorRule); nil, or an error, and no page is
	cnas func(ctx context.Context) (*feeds.CNAIndex, error)
	// idSources is where the identity step reads the public CVE data (identity_check.go)
	idSources identitySources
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

// candidate is a submitted claim whose quote this run checked (or that the reviewed feed already holds with the same page and quote).
type candidate struct {
	submitted
	where    string // where the quote was checked: "page", "record", "feed" (the same page and quote are in the reviewed feed)
	inCNA    bool   // a record quote found in the CNA's own text
	namesCVE string // "yes" or "no": the page's text names the CVE; "" when the page was not read this run
	vendor   string // how the page is the vendor's own domain; "" when it is not
	final    string // the address the page was read from after redirects this run; "" when the address asked, or not read
	class    string // what kind of page the quote is on, for the report (pageVendor ...); set by decide
	context  string // the text around the quote on the page or record read this run (contextAround); "" when not read
}

// group is the candidates that state the same fact (communityfeed.GroupKey).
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

// entry is one claim as the summary lists it.
type entry struct {
	claim    communityfeed.FeedClaim
	why      string
	vendor   string
	namesCVE string
	class    string
	context  string
	inFeed   bool
	sent     string
	both     bool // the product has affected and unaffected claims of the CVE (bothStatuses)
}

type change struct {
	old, new communityfeed.FeedClaim
	what     string
	class    string // of the evidence the group would publish (its representative), for the report
	namesCVE string
	context  string
}

// conflict is the claims held back on one point: the same bounds (or one page's default) stated both affected and unaffected.
type conflict struct {
	cve, product, what string
	sides              []entry
}

type failedPage struct {
	url    string
	note   string
	claims int
}

type notFound struct {
	claim submitted
	where string
}

// report is what a run did, for the summary.
type report struct {
	subs           submissions
	oldVersion     string
	newVersion     string
	feedClaims     int
	pagesRead      int
	alreadyChecked int
	failed         []failedPage
	notFound       []notFound
	recordsFailed  []string
	cnasFailed     string // why the CNA list could not be read this run ("" when it was): no page counted as a vendor's own
	cnas           int    // CNAs of the list read this run
	cnasDigest     string // sha256 of the list read this run
	added          []entry
	updated        []change
	held           []entry
	conflicts      []conflict
	groups         int
	withdrawals    []*withdrawal               // every valid withdrawal of the maintainer's files, with what it did this run
	withdrawn      []removal                   // the reviewed claims the withdrawals removed
	leftOut        []communityfeed.FeedClaim   // the reviewed claims today's rules no longer accept (readFeed)
	records        map[string]*evidence.Record // the CVE records read this run, by CVE: the report quotes their text
}

// aggregate reads the current feed at outPath (none yet, or "": an empty feed), the submissions under subsDir ("": none), the
// maintainer's withdrawals, and returns the run's report and the new feed file, nil when the feed does not change.
func (a *aggregator) aggregate(ctx context.Context, subsDir, outPath string) (*report, []byte, error) {
	old, leftOut, err := readFeed(outPath)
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
		subs.rejected = append(subs.rejected, own.rejected...)
		subs.withdrawals = own.withdrawals
	}
	active, read, badWithdrawals := inForce(subs.withdrawals, a.now())
	subs.rejected = append(subs.rejected, badWithdrawals...)
	rep := &report{subs: subs, oldVersion: old.Version, feedClaims: len(old.Claims), leftOut: leftOut, withdrawals: read}
	ctx, cancel := context.WithTimeout(ctx, a.maxTime)
	defer cancel()

	known := map[string]bool{} // page and quote of every reviewed claim not withdrawn: checked when it entered the feed
	for _, c := range old.Claims {
		if active[communityfeed.GroupKey(c.Fact)] == nil {
			known[c.URL+"\x00"+c.Quote] = true
		}
	}
	// how many boxes sent each fact (before any check): what is read first when the run cannot read everything
	support := supportOf(subs.claims)
	// the CVE records first, of every claim: a quote that cites the record, the pages the record references (a page a receiving box
	// can re-read is read first, and only boxes quoted on such pages count as the contributors published), the vendor's domains, and
	// the record's last change (no claim may be newer)
	recordNeed := map[string]int{}
	for _, s := range subs.claims {
		recordNeed[s.CVE] = max(recordNeed[s.CVE], support[communityfeed.GroupKey(s.Fact)])
	}
	records := map[string]*evidence.Record{}
	a.fetchRecords(ctx, byNeed(recordNeed, a.now().UTC().Format(time.DateOnly)), records, rep)
	rep.records = records
	cnas := a.readCNAs(ctx, rep)

	pages := a.fetchAll(ctx, a.pageQueue(subs.claims, known, support, records, cnas), evidence.Slot, maxPagesPerDomain, a.hostGap)
	for _, p := range pages {
		if p.ok {
			rep.pagesRead++
		}
	}

	failed := map[string]*failedPage{}
	var cands []candidate
	for _, s := range subs.claims {
		c := candidate{submitted: s}
		switch {
		case s.URL == communityfeed.RecordURL(s.CVE):
			rec := records[s.CVE]
			if rec == nil {
				rep.notFound = append(rep.notFound, notFound{claim: s, where: "the CVE record could not be read"})
				continue
			}
			found, inCNA := rec.QuoteInRecord(s.Quote)
			c.where, c.inCNA = "record", inCNA
			if !found {
				rep.notFound = append(rep.notFound, notFound{claim: s, where: "not in the CVE record's text"})
				continue
			}
			c.context = contextAround(rec.CNAText()+"\n"+rec.ADPText(), s.Quote)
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
				f.claims++
				continue
			}
			if !evidence.QuoteOnPage(s.Quote, p.text) {
				rep.notFound = append(rep.notFound, notFound{claim: s, where: "not on the page"})
				continue
			}
			c.where, c.namesCVE, c.final, c.context = "page", "no", p.final, contextAround(p.text, s.Quote)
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
		decide(g, records, cnas, a.now())
	}
	// the maintainer's withdrawals first: a withdrawn fact conflicts with nothing (its correction may state the opposite status)
	holdWithdrawn(groups, active)
	reviewed := withdrawFromFeed(old.Claims, active, rep)
	markConflicts(groups, reviewed, rep)
	claims := merge(reviewed, groups, rep)
	markBoth(rep, groups, reviewed)

	if len(rep.added) == 0 && len(rep.updated) == 0 && len(rep.withdrawn) == 0 && len(rep.leftOut) == 0 {
		rep.newVersion = old.Version
		return rep, nil, nil
	}
	version, err := nextVersion(old.Version, a.now())
	if err != nil {
		return nil, nil, err
	}
	rep.newVersion = version
	out, err := encodeFeed(communityfeed.Feed{Schema: communityfeed.FeedSchema, Version: version,
		Published: a.now().UTC().Format(time.RFC3339), Claims: claims})
	if err != nil {
		return nil, nil, err
	}
	return rep, out, nil
}

// readFeed reads the reviewed feed; a missing file is an empty feed. A claim an earlier version of the rules let in and today's do not
// (well-formed, but its quote does not carry its bounds: communityfeed.NamesBound) is left out and returned, so a rule made stricter
// cleans the feed on the next run with nobody's help; every box with that rule drops it too. Anything else this aggregator cannot read
// is an error, and so is a rule that would leave out an abnormal share of the CVEs (core/feedguard): it never writes over those.
func readFeed(path string) (f communityfeed.Feed, leftOut []communityfeed.FeedClaim, err error) {
	if path == "" {
		return communityfeed.Feed{Schema: communityfeed.FeedSchema}, nil, nil
	}
	data, err := os.ReadFile(path) //nolint:gosec // G304: the feed file the command was given
	if errors.Is(err, fs.ErrNotExist) {
		return communityfeed.Feed{Schema: communityfeed.FeedSchema}, nil, nil
	}
	if err != nil {
		return communityfeed.Feed{}, nil, fmt.Errorf("reading the current feed: %w", err)
	}
	f, dropped, err := communityfeed.ParseFeed(data)
	if err != nil {
		return communityfeed.Feed{}, nil, fmt.Errorf("the current feed: %w", err)
	}
	if dropped == 0 {
		return f, nil, nil
	}
	var all communityfeed.Feed
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&all); err != nil {
		return communityfeed.Feed{}, nil, fmt.Errorf("the current feed: %w", err)
	}
	for _, c := range all.Claims {
		if c.Contributors >= 1 && c.Validate() == nil && !communityfeed.NamesBound(c.Claim) {
			leftOut = append(leftOut, c)
		}
	}
	if len(leftOut) != dropped {
		return communityfeed.Feed{}, nil, fmt.Errorf("the current feed has %d claims that do not validate: fix them by hand first", dropped-len(leftOut))
	}
	if closing, standing := droppedCVEs(claimCVEs(all.Claims), claimCVEs(f.Claims)); feedguard.Abnormal(closing, standing) {
		return communityfeed.Feed{}, nil, fmt.Errorf("the rules of this version would leave out the claims of %d of the current feed's %d CVEs at once: nothing is written", closing, standing)
	}
	return f, leftOut, nil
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
func supportOf(claims []submitted) map[string]int {
	byKey := map[string][]candidate{}
	for _, s := range claims {
		k := communityfeed.GroupKey(s.Fact)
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
func (a *aggregator) pageQueue(claims []submitted, known map[string]bool, support map[string]int, records map[string]*evidence.Record,
	cnas *feeds.CNAIndex) []string {
	type rank struct {
		tier, support int
		turn          uint64
	}
	ranks := map[string]rank{}
	day := a.now().UTC().Format(time.DateOnly)
	for _, s := range claims {
		if s.URL == communityfeed.RecordURL(s.CVE) || known[s.URL+"\x00"+s.Quote] {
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
		r.support = max(r.support, support[communityfeed.GroupKey(s.Fact)])
		ranks[s.URL] = r
	}
	urls := slices.Sorted(maps.Keys(ranks))
	slices.SortStableFunc(urls, func(x, y string) int {
		a, b := ranks[x], ranks[y]
		return cmp.Or(cmp.Compare(a.tier, b.tier), cmp.Compare(b.support, a.support), cmp.Compare(a.turn, b.turn))
	})
	return urls
}

func groupCandidates(cands []candidate) []*group {
	byKey := map[string]*group{}
	for _, c := range cands {
		k := communityfeed.GroupKey(c.Fact)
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

// best is the evidence a group publishes: a quote on the vendor's own site first, then the page and quote the most boxes sent, then
// the reading of the newest record, then the newest research, then the first by its encoding (so the choice never depends on the
// order of the files).
func best(members []candidate) candidate {
	boxes := map[string]map[string]bool{} // page and quote -> the contributors that sent them
	for _, m := range members {
		k := m.URL + "\x00" + m.Quote
		if boxes[k] == nil {
			boxes[k] = map[string]bool{}
		}
		boxes[k][m.month+"\x00"+m.contributor] = true
	}
	vendorFirst := func(c candidate) int {
		if c.vendor != "" {
			return 0
		}
		return 1
	}
	return slices.MinFunc(members, func(a, b candidate) int {
		return cmp.Or(
			cmp.Compare(vendorFirst(a), vendorFirst(b)),
			cmp.Compare(len(boxes[b.URL+"\x00"+b.Quote]), len(boxes[a.URL+"\x00"+a.Quote])),
			cmp.Compare(b.RecordModified, a.RecordModified), // the layout sorts as text
			cmp.Compare(b.ResearchedAt, a.ResearchedAt),
			bytes.Compare(canonical(feedClaim(a.Claim, 1)), canonical(feedClaim(b.Claim, 1))),
		)
	})
}

// needsAgreement says a fact makes some version not affected on a receiving box, or speaks for versions its page lists no range for:
// an unaffected range, or a default (either status). Only an affected range needs no more than its own checked quote: a receiving box
// opens a finding inside it, and reads a version past its end as not affected only with two boxes or the vendor's page it read itself.
func needsAgreement(f communityfeed.Fact) bool {
	return f.Status == communityfeed.StatusUnaffected || f.Scope == communityfeed.ScopeDefault
}

// decide accepts or holds a group. An affected range needs one checked quote. An unaffected range needs two distinct boxes that agree
// on pages a receiving box can re-read and no sender can write on (the CVE record, or a rereadable page: an id costs nothing, so the
// page must not be the sender's to write), or a checked quote on the vendor's own domain (evidence.VendorRule: a domain the CNA list
// gives for the product's vendor or the record's CNA, cnas; nil, and no page is) read this run on a page that names the CVE. A default
// (either status) speaks for every version its page lists no range for: it needs the vendor's own page (contributor ids are cheap). A
// quote on the vendor's page is the one published.
//
// A claim read from a record newer than the CVE record's own last change (record_modified after its dateUpdated; after the next day
// when the record was not read or states none) is left out: its date would win the published evidence and pass every box's check of
// a stale claim. The contributors published are the distinct boxes whose quote is on a page no sender writes (the CVE record, a
// rereadable page, the vendor's own page): ids cost nothing on a sender's own page, and a receiving box reads two contributors as two
// boxes (at least one, the claim's own). The evidence published is one of those boxes' whenever there is one, never a page a sender
// wrote beside them.
func decide(g *group, records map[string]*evidence.Record, cnas *feeds.CNAIndex, now time.Time) {
	rec := records[g.rep.CVE]
	latest, why := now.UTC().Add(24*time.Hour), "its record_modified is after the next day"
	if rec != nil {
		if t, ok := rec.Updated(); ok {
			latest, why = t, "its record_modified is after the CVE record's last change"
		}
	}
	dated := slices.DeleteFunc(slices.Clone(g.members), func(m candidate) bool {
		at, ok := communityfeed.ParseRecordTime(m.RecordModified)
		return !ok || at.After(latest)
	})
	if len(dated) == 0 {
		g.held, g.sent, g.contributors = why, sentOf(g.members), 1
		return
	}
	g.members = dated
	g.sent = sentOf(g.members)
	var vendor, counted, trusted []candidate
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
		own := evidence.OwnRecord(m.Product, rec, cnas)
		rereadable := m.where == "record" || evidence.Rereadable(m.URL, rec, own) && (m.final == "" || evidence.Rereadable(m.final, rec, own))
		m.class = pageClass(*m, rereadable)
		if m.vendor != "" {
			vendor = append(vendor, *m)
		}
		if rereadable {
			counted = append(counted, *m)
		}
		if rereadable || m.vendor != "" {
			trusted = append(trusted, *m)
		}
	}
	// the evidence published is a trusted member's whenever there is one (the vendor's page first): a receiving box reads the
	// contributors as boxes on that evidence, and cannot re-read a page a sender wrote
	g.contributors = max(1, distinctContributors(trusted))
	g.rep = best(g.members)
	if len(trusted) > 0 {
		g.rep = best(trusted)
	}
	f := g.rep.Fact
	switch n := distinctContributors(counted); {
	case !needsAgreement(f):
		g.accepted, g.sent = "a checked quote", ""
	case len(vendor) > 0:
		g.rep = best(vendor)
		g.accepted = "a checked quote on " + g.rep.vendor
	case f.Scope == communityfeed.ScopeDefault && rec == nil:
		g.held = "a default needs a checked quote on the vendor's own page; the CVE record was not read this run"
	case f.Scope == communityfeed.ScopeDefault:
		g.held = "a default needs a checked quote on the vendor's own page naming the CVE"
	case n >= 2:
		g.accepted = fmt.Sprintf("%d boxes agree on pages the CVE record references", n)
		g.rep = best(counted)
	case rec == nil:
		g.held = "needs two boxes on pages the CVE record references, or the vendor's page; the CVE record was not read this run"
	default:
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

// conflictKey is the point on which two claims with opposite statuses conflict: the same bounds of a range, or the default of one
// page (a page's default speaks only beside that page's own ranges, so two pages may state two defaults).
func conflictKey(c communityfeed.Claim) string {
	parts := []string{c.CVE, c.Product.CPE, c.Product.Purl, c.Scheme, c.Scope}
	if c.Scope == communityfeed.ScopeDefault {
		parts = append(parts, c.URL)
	} else {
		parts = append(parts, c.Introduced, c.Fixed, c.LastAffected)
	}
	return strings.Join(parts, "\x1f")
}

// markConflicts holds every group with a claim on a point (conflictKey) that the submissions or the reviewed feed state both affected
// and unaffected, and lists them. The reviewed claims stay as they are. No overlap of two ranges is computed: a receiving box
// judges the ranges of a product together.
func markConflicts(groups []*group, feed []communityfeed.FeedClaim, rep *report) {
	type side struct{ neg, pos bool }
	points := map[string]*side{}
	note := func(c communityfeed.Claim) {
		k := conflictKey(c)
		if points[k] == nil {
			points[k] = &side{}
		}
		if c.Status == communityfeed.StatusUnaffected {
			points[k].neg = true
		} else {
			points[k].pos = true
		}
	}
	for _, g := range groups {
		if g.withdrawn {
			continue
		}
		for _, m := range g.members {
			note(m.Claim)
		}
	}
	for _, c := range feed {
		note(c.Claim)
	}
	byPoint := map[string]*conflict{}
	add := func(k string, c communityfeed.Claim, e entry) {
		x := byPoint[k]
		if x == nil {
			x = &conflict{cve: c.CVE, product: productName(c.Product), what: claimText(c.Fact)}
			if c.Scope == communityfeed.ScopeDefault {
				x.what += " of " + strings.TrimPrefix(c.URL, "https://")
			}
			byPoint[k] = x
		}
		x.sides = append(x.sides, e)
	}
	for _, g := range groups {
		if g.withdrawn {
			continue
		}
		seen := map[string]bool{}
		for _, m := range g.members {
			k := conflictKey(m.Claim)
			if s := points[k]; s != nil && s.neg && s.pos && !seen[k] {
				seen[k] = true
				g.conflict = true
				add(k, m.Claim, entry{claim: feedClaim(m.Claim, g.contributors), why: "submitted"})
			}
		}
	}
	for _, c := range feed {
		k := conflictKey(c.Claim)
		if s := points[k]; s != nil && s.neg && s.pos && byPoint[k] != nil {
			add(k, c.Claim, entry{claim: c, why: "in the reviewed feed", inFeed: true})
		}
	}
	for _, k := range slices.Sorted(maps.Keys(byPoint)) {
		rep.conflicts = append(rep.conflicts, *byPoint[k])
	}
}

// markBoth flags the summary's new and held claims of a product that has both affected and unaffected claims of the CVE among the
// submissions (withdrawn facts aside) and the reviewed feed: not a conflict (two ranges, or a range and a default, may well both be
// true), but what a reviewer looks at together.
func markBoth(rep *report, groups []*group, feed []communityfeed.FeedClaim) {
	type side struct{ neg, pos bool }
	products := map[string]*side{}
	note := func(f communityfeed.Fact) {
		k := f.CVE + "\x1f" + f.Product.CPE + "\x1f" + f.Product.Purl
		if products[k] == nil {
			products[k] = &side{}
		}
		if f.Status == communityfeed.StatusUnaffected {
			products[k].neg = true
		} else {
			products[k].pos = true
		}
	}
	for _, g := range groups {
		if !g.withdrawn {
			note(g.rep.Fact)
		}
	}
	for _, c := range feed {
		note(c.Fact)
	}
	both := func(f communityfeed.Fact) bool {
		s := products[f.CVE+"\x1f"+f.Product.CPE+"\x1f"+f.Product.Purl]
		return s != nil && s.neg && s.pos
	}
	for _, list := range [][]entry{rep.added, rep.held} {
		for i := range list {
			list[i].both = both(list[i].claim.Fact)
		}
	}
}

// merge applies the accepted groups to the reviewed claims (without those the maintainer withdrew, withdrawFromFeed). Policy: a
// reviewed claim is never removed or replaced by a submission; a group with the same fact raises its contributors (never lowers them)
// and, when it read a newer CVE record, replaces its evidence. A reviewed claim no submission repeats stays as it is: only a
// withdrawal in the maintainer's own files removes one (WithdrawalSchema). A group whose fact is withdrawn is left out.
func merge(feed []communityfeed.FeedClaim, groups []*group, rep *report) []communityfeed.FeedClaim {
	claims := slices.Clone(feed)
	byKey := map[string]int{}
	for i, c := range feed {
		if _, dup := byKey[communityfeed.GroupKey(c.Fact)]; !dup {
			byKey[communityfeed.GroupKey(c.Fact)] = i
		}
	}
	for _, g := range groups {
		e := entry{claim: feedClaim(g.rep.Claim, g.contributors), why: cmp.Or(g.accepted, g.held), vendor: g.rep.vendor, namesCVE: g.rep.namesCVE,
			sent: g.sent, class: g.rep.class, context: g.rep.context}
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
			claims = append(claims, e.claim)
			rep.added = append(rep.added, e)
			continue
		}
		upd, what := claims[i], []string{}
		if g.rep.RecordModified > upd.RecordModified {
			upd.Claim = e.claim.Claim
			what = append(what, "evidence of a newer CVE record")
		}
		if g.contributors > upd.Contributors {
			what = append(what, fmt.Sprintf("contributors %d to %d", upd.Contributors, g.contributors))
			upd.Contributors = g.contributors
		}
		if len(what) > 0 && !bytes.Equal(canonical(upd), canonical(claims[i])) {
			rep.updated = append(rep.updated, change{old: claims[i], new: upd, what: strings.Join(what, ", "), class: g.rep.class,
				namesCVE: g.rep.namesCVE, context: g.rep.context})
			claims[i] = upd
		}
	}
	slices.SortFunc(claims, compareClaims)
	return claims
}

func feedClaim(c communityfeed.Claim, contributors int) communityfeed.FeedClaim {
	return communityfeed.FeedClaim{Claim: c, Contributors: contributors}
}

func canonical(c communityfeed.FeedClaim) []byte {
	b, _ := json.Marshal(c)
	return b
}

// compareClaims orders the feed: by CVE, then product, then the fact, then the encoding.
func compareClaims(a, b communityfeed.FeedClaim) int {
	return cmp.Or(
		cmp.Compare(a.CVE, b.CVE),
		cmp.Compare(a.Product.CPE, b.Product.CPE),
		cmp.Compare(a.Product.Purl, b.Product.Purl),
		cmp.Compare(communityfeed.GroupKey(a.Fact), communityfeed.GroupKey(b.Fact)),
		bytes.Compare(canonical(a), canonical(b)),
	)
}

// claimText is a fact as the summary says it: "affected range 2.55 to before 2.55.3", "unaffected default".
func claimText(f communityfeed.Fact) string {
	if f.Scope == communityfeed.ScopeDefault {
		return f.Status + " default"
	}
	out := f.Status + " range " + f.Introduced
	switch {
	case f.Fixed != "":
		out += " to before " + f.Fixed
	case f.LastAffected == f.Introduced:
		out = f.Status + " release " + f.Introduced
	case f.LastAffected != "":
		out += " to " + f.LastAffected
	default:
		out += " and later"
	}
	return out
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

// encodeFeed writes the feed file: indented, claims sorted, a final newline; it must read back whole.
func encodeFeed(f communityfeed.Feed) ([]byte, error) {
	if len(f.Claims) > communityfeed.MaxFeedClaims {
		return nil, fmt.Errorf("the feed would have %d claims, more than a box reads (%d)", len(f.Claims), communityfeed.MaxFeedClaims)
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
	if dropped > 0 || len(back.Claims) != len(f.Claims) {
		return nil, fmt.Errorf("the new feed does not read back whole: %d claims dropped", dropped)
	}
	return b, nil
}
