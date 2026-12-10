package main

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/knt048/vedette/modules/feeds"
	"github.com/knt048/vedette/modules/findings"
)

// A device's match set is the exploited lists' entries and the catalogue entries of the CVEs its products reach (MatchSet), and each
// entry depends on the feeds' data alone, never on the device: the rematch of every device after a pull built the same entries once
// per device (most of a large device's match, 10 s and more on a small box). They are kept, each built once however many matches ask
// for it at the same time, and every device's set is put together from them. feeds tells after every committed write which CVEs' rows
// it changed (feeds MatchChanges): a newer state keeps every other entry, builds those again and splices the exploited lists' part; a
// change of what every entry reads (a table watched whole, a feed switched, the CNA list's freshness: MatchChange.All and Global) starts
// again. What the clock changes is read again for every set: the distributions' state (distroState), the reporting window
// (OutsideWindow) and the line sources' freshness and support (withLines).

// matchKeepIdle is how long kept entries nobody asked for stay (the warm-reads job drops them): longer than the hourly pass, so a box
// with devices keeps them while it runs; a quiet box gives the memory back.
const matchKeepIdle = 75 * time.Minute

// matchKeepMax is how long a state follows the journal before every entry is built again: a safety net for a write the database could
// not name to anyone (none is known), at the cost of one full build twice a day.
const matchKeepMax = 12 * time.Hour

// errBuildEnded is what the waiters of a build get when it ended without an answer (a panic).
var errBuildEnded = errors.New("feeds: the kept match entries were not built")

// matchKept is the entries kept at one position of feeds' journal (seq) under one Global, last asked for at used.
type matchKept struct {
	seq      uint64
	global   string
	born     time.Time // when every entry was built last (an empty state)
	used     time.Time
	list     *keptList             // the exploited lists' entries; nil until a set asks for them
	products *keptProducts         // the products the catalogue's ranges name (feeds RangeProducts); nil until a set asks
	cves     map[string]*keptEntry // the catalogue entry of each CVE a set asked for
	names    *keptNames            // one copy of each string the kept entries hold (intern), shared with the states that follow
	// baseList and listChanged: the list of an earlier state and the CVEs changed since it, from which this state's list is made (nil:
	// read whole); dropped once it is made. baseProducts and productsChanged: the same for the products.
	baseList        *keptList
	listChanged     []string
	baseProducts    *keptProducts
	productsChanged []string
}

// keptNames is the strings the kept entries hold, each once.
type keptNames struct {
	mu sync.Mutex
	m  map[string]string
}

// keptList is the exploited lists' entries with the readings that do not depend on the clock (withSchemed, withDescribed,
// withReleases), once done is closed: err, or the entries and their CVEs (listed).
type keptList struct {
	done   chan struct{}
	vulns  []findings.Vuln
	listed map[string]bool
	err    error
}

// keptProducts is feeds' RangeProducts of a state once done is closed: err, or the products.
type keptProducts struct {
	done chan struct{}
	p    []feeds.RangeProduct
	err  error
}

// keptEntry is a catalogue CVE's entry (entriesOf with the readings that do not depend on the clock) once done, shared by every CVE of
// one build, is closed: err, or v (nil: the catalogue holds nothing of the CVE).
type keptEntry struct {
	done chan struct{}
	v    *findings.Vuln
	err  error
}

// clock is the time of the kept data (now: tests); time.Now when nil.
func (c *vulnCache) clock() time.Time {
	if c.now != nil {
		return c.now()
	}
	return time.Now()
}

// dropIdleMatch drops the kept match entries nobody asked for in matchKeepIdle.
func (c *vulnCache) dropIdleMatch(now time.Time) {
	c.mu.Lock()
	if c.match != nil && (now.Sub(c.match.used) >= matchKeepIdle || now.Before(c.match.used)) {
		c.match = nil
	}
	c.mu.Unlock()
}

// keptMatchSet is matchSet of a scope that reaches products (not PinnedOnly), put together from the kept entries.
func (a findingsFeeds) keptMatchSet(ctx context.Context, scope findings.MatchScope) ([]findings.Vuln, error) {
	g, err := a.keptState(ctx)
	if err != nil {
		return nil, err
	}
	list, err := a.keptList(ctx, g)
	if err != nil {
		return nil, err
	}
	cves, keep, err := a.scopeCVEs(ctx, scope, list.listed, func() ([]feeds.RangeProduct, error) { return a.keptProducts(ctx, g) })
	if err != nil {
		return nil, err
	}
	entries, err := a.keptEntries(ctx, g, cves)
	if err != nil {
		return nil, err
	}
	out := make([]findings.Vuln, len(list.vulns), len(list.vulns)+len(cves))
	copy(out, list.vulns)
	listed := len(out)
	for _, cve := range cves {
		if v := entries[cve]; v != nil && keep(*v) {
			out = append(out, *v)
		}
	}
	// what the clock changes, read for this set alone
	ds, err := a.distroState(ctx)
	if err != nil {
		return nil, err
	}
	for i := range out {
		ds.set(&out[i])
	}
	if more := out[listed:]; len(more) > 0 { // the reporting window: an exploited list's entry is never outside it
		ids := make([]string, len(more))
		for i, v := range more {
			ids[i] = v.CVE
		}
		outside, err := a.st.OutsideWindow(ctx, ids, time.Now())
		if err != nil {
			return nil, err
		}
		for i := range more {
			more[i].OutsideWindow = outside[more[i].CVE]
		}
	}
	if err := a.withLines(ctx, out); err != nil {
		return nil, err
	}
	return out, nil
}

// keptState is the kept entries as of feeds' journal now: the same state when nothing changed, a state that follows it when some CVEs
// changed, or an empty one (no state yet, or a change of what every entry reads).
func (a findingsFeeds) keptState(ctx context.Context) (*matchKept, error) {
	c := a.cache
	for {
		c.mu.Lock()
		g := c.match
		c.mu.Unlock()
		var since uint64
		if g != nil {
			since = g.seq
		}
		ch, err := a.st.MatchChanges(ctx, since) // read before the data: what is kept under it is at least as new as it
		if err != nil {
			return nil, err
		}
		now := c.clock()
		c.mu.Lock()
		if c.match != g { // another set moved the state (or the warm-reads job dropped it) meanwhile: read the changes from that one
			c.mu.Unlock()
			continue
		}
		switch {
		case g == nil || ch.All || ch.Global != g.global || now.Sub(g.born) >= matchKeepMax || now.Before(g.born):
			g = &matchKept{seq: ch.Seq, global: ch.Global, born: now, cves: map[string]*keptEntry{}, names: &keptNames{m: map[string]string{}}}
		case ch.Seq != g.seq:
			g = g.next(ch)
		}
		g.used = now
		c.match = g
		c.mu.Unlock()
		return g, nil
	}
}

// next is the state that follows g once ch.CVEs changed (under the cache's lock): g's finished entries of the other CVEs, and g's list
// and products to make its own from. An entry still being built is built again here: a build that fails then never stays in a newer
// state.
func (g *matchKept) next(ch feeds.MatchChange) *matchKept {
	changed := make(map[string]bool, len(ch.CVEs))
	for _, cve := range ch.CVEs {
		changed[cve] = true
	}
	n := &matchKept{seq: ch.Seq, global: g.global, born: g.born, cves: make(map[string]*keptEntry, len(g.cves)), names: g.names}
	// n's list and products are made from g's, or, when g made none, from g's own base with every CVE changed since it
	if g.list != nil {
		n.baseList, n.listChanged = g.list, ch.CVEs
	} else {
		n.baseList, n.listChanged = g.baseList, slices.Concat(g.listChanged, ch.CVEs)
	}
	if g.products != nil {
		n.baseProducts, n.productsChanged = g.products, ch.CVEs
	} else {
		n.baseProducts, n.productsChanged = g.baseProducts, slices.Concat(g.productsChanged, ch.CVEs)
	}
	for cve, e := range g.cves {
		if changed[cve] {
			continue
		}
		select {
		case <-e.done:
			if e.err == nil {
				n.cves[cve] = e
			}
		default:
		}
	}
	return n
}

// keptList is g's exploited lists' entries: made by the first set that asks, the others wait for it. A waiter whose build failed
// builds them itself (the failed build left g), as a reader of the list does (Vulns).
func (a findingsFeeds) keptList(ctx context.Context, g *matchKept) (*keptList, error) {
	c := a.cache
	for {
		c.mu.Lock()
		k := g.list
		if k == nil {
			k = &keptList{done: make(chan struct{}), err: errBuildEnded}
			g.list = k
			base, changed, b := g.baseList, g.listChanged, c.base
			c.mu.Unlock()
			// the others wait for it: the first caller leaving ends nothing, the service stopping does
			a.buildList(sharedReadCtx(ctx, b), g, k, base, changed)
			if k.err != nil {
				return nil, k.err
			}
			return k, nil
		}
		wait := c.testAwait
		c.mu.Unlock()
		if wait != nil {
			wait(nil)
		}
		select {
		case <-k.done:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		if k.err == nil {
			return k, nil
		}
	}
}

// buildList makes k, g's exploited lists' entries: from base (the previous state's list, when it was made) with the entries of the
// changed CVEs read again, else read whole. A build that failed leaves g, so the next set builds them again.
func (a findingsFeeds) buildList(ctx context.Context, g *matchKept, k *keptList, base *keptList, changed []string) {
	defer func() { // also on a panic: nobody waits forever
		a.cache.mu.Lock()
		if k.err != nil {
			if g.list == k {
				g.list = nil
			}
		} else {
			g.baseList, g.listChanged = nil, nil // made: the earlier list can go
		}
		a.cache.mu.Unlock()
		close(k.done)
	}()
	if base != nil {
		select {
		case <-base.done:
		case <-ctx.Done():
			k.err = ctx.Err()
			return
		}
	}
	var vulns []findings.Vuln
	var reads map[string]feeds.MatchRead // what the entries read of their ranges
	gone := map[string]bool{}
	if base != nil && base.err == nil && len(changed) > 2*len(base.vulns)+1000 {
		base = nil // more changed CVEs than the list holds (a pull that rewrites every CVE): reading it whole costs less
	}
	if base != nil && base.err == nil { // the previous state's entries of the CVEs that did not change, and the changed ones read again
		fresh, freshReads, err := a.listEntries(ctx, changed) // the changed CVEs on a list now, each the entry the whole list's read gives
		if err != nil {
			k.err = err
			return
		}
		touched := len(fresh) > 0
		for _, cve := range changed {
			gone[cve] = true
			touched = touched || base.listed[cve]
		}
		if !touched { // no listed CVE changed and none came on a list: the same part
			k.vulns, k.listed, k.err = base.vulns, base.listed, nil
			return
		}
		vulns, reads = fresh, freshReads
	} else {
		all, allReads, err := a.listEntries(ctx, nil) // read now, not the list Vulns keeps per MatchStamp: the state's seq is newer than that list may be
		if err != nil {
			k.err = err
			return
		}
		vulns, reads = all, allReads
		base = nil
	}
	if a.cache.testBuilt != nil {
		a.cache.testBuilt(nil)
	}
	findings.ParseCPEs(vulns)
	if err := a.withKept(ctx, vulns, reads); err != nil {
		k.err = err
		return
	}
	for i := range vulns {
		exactKept(&vulns[i])
	}
	if base != nil {
		kept := make([]findings.Vuln, 0, len(base.vulns)+len(vulns))
		for _, v := range base.vulns {
			if !gone[v.CVE] {
				kept = append(kept, v)
			}
		}
		vulns = append(kept, vulns...)
		slices.SortStableFunc(vulns, func(x, y findings.Vuln) int { return strings.Compare(x.CVE, y.CVE) }) // KevVulns' order
	}
	listed := make(map[string]bool, len(vulns))
	for i := range vulns {
		listed[vulns[i].CVE] = true
	}
	k.vulns, k.listed, k.err = vulns, listed, nil
}

// productsSplice is the most changed CVEs whose ranges' products are read one by one into the previous state's; past it, a whole read
// (one walk of an index) costs less.
const productsSplice = 20_000

// keptProducts is g's RangeProducts, made once as keptList is: the previous state's with the products of the changed CVEs' ranges,
// else read whole.
func (a findingsFeeds) keptProducts(ctx context.Context, g *matchKept) ([]feeds.RangeProduct, error) {
	c := a.cache
	for {
		c.mu.Lock()
		k := g.products
		if k == nil {
			k = &keptProducts{done: make(chan struct{}), err: errBuildEnded}
			g.products = k
			base, changed, b := g.baseProducts, g.productsChanged, c.base
			c.mu.Unlock()
			a.buildProducts(sharedReadCtx(ctx, b), g, k, base, changed)
			return k.p, k.err
		}
		c.mu.Unlock()
		select {
		case <-k.done:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		if k.err == nil {
			return k.p, nil
		}
	}
}

func (a findingsFeeds) buildProducts(ctx context.Context, g *matchKept, k *keptProducts, base *keptProducts, changed []string) {
	defer func() {
		a.cache.mu.Lock()
		if k.err != nil {
			if g.products == k {
				g.products = nil
			}
		} else {
			g.baseProducts, g.productsChanged = nil, nil
		}
		a.cache.mu.Unlock()
		close(k.done)
	}()
	if base != nil {
		select {
		case <-base.done:
		case <-ctx.Done():
			k.err = ctx.Err()
			return
		}
	}
	if base == nil || base.err != nil || len(changed) > productsSplice {
		k.p, k.err = a.st.RangeProducts(ctx)
		return
	}
	more, err := a.st.RangeProductsOf(ctx, changed)
	if err != nil {
		k.err = err
		return
	}
	seen := make(map[feeds.RangeProduct]bool, len(base.p))
	p := slices.Clip(base.p)
	for _, x := range base.p {
		seen[x] = true
	}
	for _, x := range more {
		if !seen[x] {
			seen[x] = true
			p = append(p, x)
		}
	}
	k.p, k.err = p, nil
}

// keptEntries are the catalogue entries of cves in g, by CVE (nil: the catalogue holds nothing of it): the CVEs no set asked for yet are
// built here, once, and those another set is building are waited for. The CVEs of another set's build that failed are built again
// here (the failed build left g); a failure of this set's own build is its answer.
func (a findingsFeeds) keptEntries(ctx context.Context, g *matchKept, cves []string) (map[string]*findings.Vuln, error) {
	c := a.cache
	out := make(map[string]*findings.Vuln, len(cves))
	for len(cves) > 0 {
		asked := make(map[string]*keptEntry, len(cves))
		var mine []string
		var done chan struct{}
		c.mu.Lock()
		for _, cve := range cves {
			e, ok := g.cves[cve]
			if !ok {
				if done == nil {
					done = make(chan struct{})
				}
				e = &keptEntry{done: done, err: errBuildEnded}
				g.cves[cve] = e
				mine = append(mine, cve)
			}
			asked[cve] = e
		}
		wait, base := c.testAwait, c.base
		c.mu.Unlock()
		if len(mine) > 0 {
			a.buildEntries(sharedReadCtx(ctx, base), g, mine, asked, done)
		}
		if wait != nil && len(mine) < len(cves) {
			wait(cves)
		}
		var again []string
		for cve, e := range asked {
			select {
			case <-e.done:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			switch {
			case e.err == nil:
				out[cve] = e.v
			case e.done == done:
				return nil, e.err
			default:
				again = append(again, cve)
			}
		}
		cves = again
	}
	return out, nil
}

// buildEntries builds the entries of cves (asked: their kept entries, all closed by done); a build that failed leaves g, so the next
// set builds them again.
func (a findingsFeeds) buildEntries(ctx context.Context, g *matchKept, cves []string, asked map[string]*keptEntry, done chan struct{}) {
	err := errBuildEnded // until the build ends well
	defer func() {       // also on a panic: nobody waits forever
		a.cache.mu.Lock()
		for _, cve := range cves {
			e := asked[cve]
			if e.err = err; err != nil && g.cves[cve] == e {
				delete(g.cves, cve)
			}
		}
		a.cache.mu.Unlock()
		close(done)
	}()
	if a.cache.testBuilt != nil {
		a.cache.testBuilt(cves)
	}
	vulns, reads, rerr := a.entriesOf(ctx, cves)
	if rerr != nil {
		err = rerr
		return
	}
	if rerr := a.withKept(ctx, vulns, reads); rerr != nil {
		err = rerr
		return
	}
	g.names.mu.Lock()
	for i := range vulns {
		v := &vulns[i]
		exactKept(v)
		v.Affected, v.Distro, v.UnlistedUnaffected, v.VendorLists = exact(v.Affected), exact(v.Distro), exact(v.UnlistedUnaffected), exact(v.VendorLists)
		g.intern(v)
		asked[v.CVE].v = v
	}
	g.names.mu.Unlock()
	findings.ParseCPEs(vulns) // on the rows kept, before the entries are shared: every match reads them
	err = nil
}

// exactKept puts what withKept read of v in arrays of their own length, and caps v's other slices: a kept entry holds no room its
// build's appends left, and a set's append to a copy of it makes a copy.
func exactKept(v *findings.Vuln) {
	*v = clipVuln(*v)
	v.Schemed, v.Described, v.Releases, v.FixBounds = exact(v.Schemed), exact(v.Described), exact(v.Releases), exact(v.FixBounds)
}

// intern has v's rows and distribution words hold the copy of each name and version g's other entries hold (g.names, under its
// lock): the same product, release and package names come back in thousands of rows.
func (g *matchKept) intern(v *findings.Vuln) {
	in := func(s string) string {
		if k, ok := g.names.m[s]; ok {
			return k
		}
		g.names.m[s] = s
		return s
	}
	for i := range v.Affected {
		af := &v.Affected[i]
		af.CPE, af.LineFix = in(af.CPE), in(af.LineFix)
		af.Range = findings.VersionRange{StartIncl: in(af.Range.StartIncl), StartExcl: in(af.Range.StartExcl), EndIncl: in(af.Range.EndIncl), EndExcl: in(af.Range.EndExcl)}
		for j := range af.Platforms {
			af.Platforms[j] = in(af.Platforms[j])
		}
	}
	for i := range v.Distro {
		d := &v.Distro[i]
		d.Distro, d.Release, d.Package, d.Status, d.Fixed, d.Reason = in(d.Distro), in(d.Release), in(d.Package), in(d.Status), in(d.Fixed), in(d.Reason)
	}
}

// exact is s in an array of its own length.
func exact[S ~[]E, E any](s S) S {
	if cap(s) == len(s) {
		return s
	}
	out := make(S, len(s))
	copy(out, s)
	return out
}

// withKept adds to vulns the readings of their entries that do not depend on the clock: the rows a version scheme reads, from what
// their build read of their ranges (reads: setSchemed), and the description's statements and the release lines (withDescribed,
// withReleases).
func (a findingsFeeds) withKept(ctx context.Context, vulns []findings.Vuln, reads map[string]feeds.MatchRead) error {
	setSchemed(vulns, reads)
	if err := a.withDescribed(ctx, vulns); err != nil {
		return err
	}
	return a.withReleases(ctx, vulns)
}
