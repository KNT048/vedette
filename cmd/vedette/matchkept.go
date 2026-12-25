package main

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"maps"
	"math"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/knt048/vedette/core/productid"
	"github.com/knt048/vedette/modules/feeds"
	"github.com/knt048/vedette/modules/findings"
)

// A device's match set is the exploited lists' entries and the catalogue entries of the CVEs its products reach (MatchSet), and each
// entry depends on the feeds' data alone, never on the device: the rematch of every device after a pull built the same entries once
// per device (most of a large device's match, 10 s and more on a small box). They are kept, each built once however many matches ask
// for it at the same time, and every device's set is put together from them. feeds tells after every committed write which CVEs' rows
// it changed (feeds MatchChanges): a newer state keeps every other entry, builds those again and splices the exploited lists' part. The
// release lines an entry carries (withReleases) are read by product, not by CVE: each entry keeps the products its rows name
// (releaseProducts), and a write of the lines of some products (MatchChange.Products, a daily endoflife.date pull) builds again the
// entries that name one of them, in the catalogue and on the lists; a change of what every entry reads (a table watched whole, a feed
// switched, the CNA list's freshness: MatchChange.All and Global) starts again. Each scope's reach (the CVEs its products and packages reach, reachOf) is kept the same way: a newer state reads again whether
// the changed CVEs are reached. What the clock changes is read again for every set: the distributions' state (distroState), the
// reporting window (OutsideWindow) and the line sources' freshness and support (withLines); the CVEs the line sources speak about
// (LineCVEs: a table no write names by CVE) are read for every set too.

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
	// reach is what each scope a set asked with reaches (keptReach), by what the reach reads of the scope (reachID); tick counts the
	// asks, so the scope asked for least recently goes first past reachKeep.
	reach map[[32]byte]*reachSlot
	tick  uint64
	// baseList, listChanged and listLines: the list of an earlier state, the CVEs changed since it and the products whose release lines
	// changed since it, from which this state's list is made (nil: read whole); dropped once it is made. baseProducts and
	// productsChanged: the same for the products (which read no release lines).
	baseList        *keptList
	listChanged     []string
	listLines       []string
	baseProducts    *keptProducts
	productsChanged []string
}

// keptNames is the strings the kept entries hold, each once.
type keptNames struct {
	mu sync.Mutex
	m  map[string]string
}

// keptList is the exploited lists' entries with the readings that do not depend on the clock (withSchemed, withDescribed,
// withReleases), once done is closed: err, or the entries, their CVEs (listed) and the products each one's rows name (lines, by CVE:
// releaseProducts).
type keptList struct {
	done   chan struct{}
	vulns  []findings.Vuln
	listed map[string]bool
	lines  map[string][]string
	err    error
}

// keptProducts is feeds' RangeProducts of a state once done is closed: err, or the products, and both: the names (vendor and product)
// both a record's range and a CPE's of the products name. A state that follows keeps a product whose last range went (it adds the
// changed CVEs' products to the earlier state's): one that reaches nothing is the same as none, but a record's product of the same
// names as a CPE's still named would reach that CPE's ranges through a scope that keeps only the record's (reachedCVEs reads again
// whether such a product is still named).
type keptProducts struct {
	done chan struct{}
	p    []feeds.RangeProduct
	both map[feeds.ProductKey]bool
	err  error
}

// keptEntry is a catalogue CVE's entry (entriesOf with the readings that do not depend on the clock) once done, shared by every CVE of
// one build, is closed: err, or v (nil: the catalogue holds nothing of the CVE) and the products its rows name (lines: releaseProducts).
type keptEntry struct {
	done  chan struct{}
	v     *findings.Vuln
	lines []string
	err   error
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
	cves, keep, err := a.scopeCVEs(ctx, scope, list.listed, g)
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
	// what the clock changes, and EPSS (its daily pull writes every row), read for this set alone
	ds, err := a.distroState(ctx)
	if err != nil {
		return nil, err
	}
	ids := make([]string, len(out))
	for i := range out {
		ids[i] = out[i].CVE
	}
	scores, err := a.st.EPSSOf(ctx, ids)
	if err != nil {
		return nil, err
	}
	for i := range out {
		ds.set(&out[i])
		out[i].EPSS = scores[out[i].CVE]
	}
	if more := out[listed:]; len(more) > 0 { // the reporting window: an exploited list's entry is never outside it
		outside, err := a.st.OutsideWindow(ctx, ids[listed:], time.Now())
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

// keptPinned is the entry of each of cves the match sets' kept entries hold (nil: the catalogue holds nothing of it), as a read of
// pinned CVEs gives it (what a set reads again, the scores and the line sources' word, read here), and the CVEs they do not hold. It
// builds none, and leaves the kept state as it is: a page asks every few seconds while a pull writes, and only a match moves the state.
func (a findingsFeeds) keptPinned(ctx context.Context, cves []string) (map[string]*findings.Vuln, []string, error) {
	c := a.cache
	out := make(map[string]*findings.Vuln, len(cves))
	c.mu.Lock()
	g := c.match
	c.mu.Unlock()
	if g == nil {
		return out, cves, nil
	}
	ch, err := a.st.MatchChanges(ctx, g.seq) // what the state's entries do not say yet
	if err != nil {
		return nil, nil, err
	}
	if now := c.clock(); ch.All || ch.Global != g.global || now.Sub(g.born) >= matchKeepMax || now.Before(g.born) {
		return out, cves, nil
	}
	changed, lines := setOf(ch.CVEs), setOf(ch.Products)
	current := func(cve string, products []string) bool {
		return !changed[cve] && (len(lines) == 0 || !slices.ContainsFunc(products, func(p string) bool { return lines[p] }))
	}
	var have []findings.Vuln
	var rest []string
	c.mu.Lock()
	list := &keptList{} // the exploited lists' entries, sorted by CVE, when they are made; g.cves holds no CVE on a list
	if k := g.list; k != nil && ended(k.done) && k.err == nil {
		list = k
	}
	for _, cve := range cves {
		if i, ok := slices.BinarySearchFunc(list.vulns, cve, func(v findings.Vuln, cve string) int { return strings.Compare(v.CVE, cve) }); ok && current(cve, list.lines[cve]) {
			have = append(have, list.vulns[i])
			continue
		}
		e := g.cves[cve]
		switch {
		case e == nil || !ended(e.done) || e.err != nil || !current(cve, e.lines):
			rest = append(rest, cve)
		case e.v == nil:
			out[cve] = nil
		default:
			have = append(have, *e.v)
		}
	}
	c.mu.Unlock()
	if len(have) == 0 {
		return out, rest, nil
	}
	ids := cvesIn(have)
	scores, err := a.st.EPSSOf(ctx, ids)
	if err != nil {
		return nil, nil, err
	}
	if err := a.withLines(ctx, have); err != nil {
		return nil, nil, err
	}
	for i := range have {
		v := clipVuln(have[i])
		v.EPSS = scores[v.CVE]
		out[v.CVE] = &v
	}
	return out, rest, nil
}

func cvesIn(vs []findings.Vuln) []string {
	out := make([]string, len(vs))
	for i := range vs {
		out[i] = vs[i].CVE
	}
	return out
}

func setOf(xs []string) map[string]bool {
	m := make(map[string]bool, len(xs))
	for _, x := range xs {
		m[x] = true
	}
	return m
}

func ended(done <-chan struct{}) bool {
	select {
	case <-done:
		return true
	default:
		return false
	}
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
			g = &matchKept{seq: ch.Seq, global: ch.Global, born: now, cves: map[string]*keptEntry{}, names: &keptNames{m: map[string]string{}},
				reach: map[[32]byte]*reachSlot{}}
		case ch.Seq != g.seq:
			g = g.next(ch)
		}
		g.used = now
		c.match = g
		c.mu.Unlock()
		return g, nil
	}
}

// next is the state that follows g once ch.CVEs and the release lines of ch.Products changed (under the cache's lock): g's entries of
// the other CVEs that name none of those products, and g's list, products and reaches to make its own from (the products and reaches
// read no release lines). An entry still being built comes along too, but when release lines changed (which products it names is not
// known yet): the build of a large device's entries takes longer than a pull takes to write its next page.
func (g *matchKept) next(ch feeds.MatchChange) *matchKept {
	changed, lines := setOf(ch.CVEs), setOf(ch.Products)
	n := &matchKept{seq: ch.Seq, global: g.global, born: g.born, cves: make(map[string]*keptEntry, len(g.cves)), names: g.names,
		reach: make(map[[32]byte]*reachSlot, len(g.reach)), tick: g.tick}
	// n's list and products are made from g's, or, when g made none, from g's own base with every CVE changed since it
	if g.list != nil {
		n.baseList, n.listChanged, n.listLines = g.list, ch.CVEs, ch.Products
	} else {
		n.baseList, n.listChanged, n.listLines = g.baseList, slices.Concat(g.listChanged, ch.CVEs), slices.Concat(g.listLines, ch.Products)
	}
	if g.products != nil {
		n.baseProducts, n.productsChanged = g.products, ch.CVEs
	} else {
		n.baseProducts, n.productsChanged = g.baseProducts, slices.Concat(g.productsChanged, ch.CVEs)
	}
	for id, s := range g.reach { // each reach is made from g's, or from g's own base, with the CVEs changed since
		ns := &reachSlot{used: s.used}
		switch {
		case s.r != nil:
			ns.base, ns.changed, ns.changedN = s.r, [][]string{ch.CVEs}, len(ch.CVEs)
		case s.base != nil:
			ns.base, ns.changed, ns.changedN = s.base, append(slices.Clip(s.changed), ch.CVEs), s.changedN+len(ch.CVEs)
		default:
			continue
		}
		if ns.changedN <= reachSpliceMax { // else read whole when a set asks: nothing to keep
			n.reach[id] = ns
		}
	}
	for cve, e := range g.cves {
		if changed[cve] {
			continue
		}
		if !ended(e.done) {
			if len(lines) == 0 {
				n.cves[cve] = e
			}
			continue
		}
		if e.err == nil && (len(lines) == 0 || !slices.ContainsFunc(e.lines, func(p string) bool { return lines[p] })) {
			n.cves[cve] = e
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
			base, changed, lines, b := g.baseList, g.listChanged, g.listLines, c.base
			c.mu.Unlock()
			// the others wait for it: the first caller leaving ends nothing, the service stopping does
			a.buildList(sharedReadCtx(ctx, b), g, k, base, changed, lines)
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
// changed CVEs and of those whose rows name a product of lines (whose release lines changed) read again, else read whole. A build that
// failed leaves g, so the next set builds them again.
func (a findingsFeeds) buildList(ctx context.Context, g *matchKept, k *keptList, base *keptList, changed, lines []string) {
	defer func() { // also on a panic: nobody waits forever
		a.cache.mu.Lock()
		if k.err != nil {
			if g.list == k {
				g.list = nil
			}
		} else {
			g.baseList, g.listChanged, g.listLines = nil, nil, nil // made: the earlier list can go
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
	if base != nil && base.err == nil && len(lines) > 0 { // base is made: the entries that read those products' lines are known
		read := make(map[string]bool, len(lines))
		for _, p := range lines {
			read[p] = true
		}
		changed = slices.Clip(changed) // shared with the states that follow: appended to as a copy
		for cve, ps := range base.lines {
			if slices.ContainsFunc(ps, func(p string) bool { return read[p] }) {
				changed = append(changed, cve)
			}
		}
	}
	if base != nil && base.err == nil {
		held := 0
		for _, cve := range changed {
			if base.listed[cve] {
				held++
			}
		}
		if held > max(1000, len(base.vulns)/2) {
			base = nil // a pull that rewrites most of the list: reading it whole costs less
		}
	}
	if base != nil && base.err == nil && len(changed) == 0 { // only lines no listed entry reads changed (listEntries of nil reads whole)
		k.vulns, k.listed, k.lines, k.err = base.vulns, base.listed, base.lines, nil
		return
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
			k.vulns, k.listed, k.lines, k.err = base.vulns, base.listed, base.lines, nil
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
	var products map[string][]string
	if base != nil {
		products = make(map[string][]string, len(base.lines)+len(vulns))
		for cve, ps := range base.lines {
			if !gone[cve] {
				products[cve] = ps
			}
		}
	} else {
		products = make(map[string][]string, len(vulns))
	}
	for i := range vulns {
		exactKept(&vulns[i])
		if ps := releaseProducts(&vulns[i]); len(ps) > 0 {
			products[vulns[i].CVE] = ps
		}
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
	k.vulns, k.listed, k.lines, k.err = vulns, listed, products, nil
}

// productsSplice is the most changed CVEs whose ranges' products are read one by one into the previous state's; past it, a whole read
// (one walk of an index) costs less.
const productsSplice = 20_000

// keptProducts is g's RangeProducts, made once as keptList is: the previous state's with the products of the changed CVEs' ranges,
// else read whole.
func (a findingsFeeds) keptProducts(ctx context.Context, g *matchKept) (*keptProducts, error) {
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
			if k.err != nil {
				return nil, k.err
			}
			return k, nil
		}
		c.mu.Unlock()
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
		p, err := a.st.RangeProducts(ctx)
		if err != nil {
			k.err = err
			return
		}
		named := make(map[feeds.ProductKey]bool, len(p))
		both := map[feeds.ProductKey]bool{}
		for _, x := range p { // each product once: a name seen before is the other kind's
			key := feeds.ProductKey{Vendor: x.Vendor, Product: x.Product}
			if named[key] {
				both[key] = true
			}
			named[key] = true
		}
		k.p, k.both, k.err = p, both, nil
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
	both, own := base.both, false // base's is shared with the states that follow it: copied before a name is added
	for _, x := range more {
		if !seen[x] {
			seen[x] = true
			p = append(p, x)
			if seen[feeds.RangeProduct{Vendor: x.Vendor, Product: x.Product, Record: !x.Record}] {
				if !own {
					both, own = maps.Clone(base.both), true
					if both == nil {
						both = map[feeds.ProductKey]bool{}
					}
				}
				both[feeds.ProductKey{Vendor: x.Vendor, Product: x.Product}] = true
			}
		}
	}
	k.p, k.both, k.err = p, both, nil
}

// reachOf is what products (keys, as RangeProducts names them) and distribution packages reach in the catalogue: the CVEs a generic
// range of the products names (named, sorted: RangeCVEs), and those a vendor's own rows of them (SchemeCVEs) or a distribution's word
// about the packages (DistroCVEs) reach (more).
func (a findingsFeeds) reachOf(ctx context.Context, keys []feeds.ProductKey, pkgs []feeds.DistroPackage) ([]string, map[string]bool, error) {
	named, err := a.st.RangeCVEs(ctx, keys)
	if err != nil {
		return nil, nil, err
	}
	scheme, err := a.st.SchemeCVEs(ctx, keys)
	if err != nil {
		return nil, nil, err
	}
	distro, err := a.st.DistroCVEs(ctx, pkgs)
	if err != nil {
		return nil, nil, err
	}
	more := make(map[string]bool, len(scheme)+len(distro))
	for _, c := range slices.Concat(scheme, distro) {
		more[c] = true
	}
	return named, more, nil
}

// reachKeep is how many scopes' reaches a state keeps: one per device a match asked for and the pass's, on all but the largest boxes;
// past it, the scope asked for least recently goes.
const reachKeep = 256

// A reach is made from an earlier state's by reading again the rows of the changed CVEs, which costs about as much per CVE as a whole
// read costs per CVE the scope reaches (on a copy of a box: 5 ms for 300 changed CVEs, 70 ms for 5,000; a whole read 20 ms for a device
// reaching 1,000 CVEs, 310 ms for one reaching 25,000). So it is made so while the changed CVEs are no more than the CVEs the earlier
// reach holds or reachSpliceMin, else read whole; a state keeps no earlier reach past reachSpliceMax changed CVEs.
const (
	reachSpliceMin = 1_000
	reachSpliceMax = 50_000
)

// keptReach is what one scope's products and packages reach in the catalogue (reachOf) in a state, once done is closed: err, or the
// CVEs a generic range of the products names (named, sorted) and those a vendor's own rows or a distribution's word reach (more).
// Read only: the states that follow share it.
type keptReach struct {
	done  chan struct{}
	named []string
	more  map[string]bool
	err   error
}

// reachSlot is a scope's reach in a state: r once a set asked for it; until then an earlier state's (base) and the CVEs changed since
// it (changed: one list per state, changedN in all), to make r from. used is the state's tick when a set last asked for it.
type reachSlot struct {
	r        *keptReach
	base     *keptReach
	changed  [][]string
	changedN int
	used     uint64
}

// reachID is what reachOf reads of a scope: its products' keys (lower case, as RangeCVEs reads them) and its packages, each sorted
// and once. Scopes with the same ID reach the same CVEs: the pass's every device and exposure's, a device's match and its checks.
func reachID(keys []feeds.ProductKey, pkgs []feeds.DistroPackage) [32]byte {
	ks := make([][]string, 0, len(keys))
	for _, k := range keys {
		ks = append(ks, []string{strings.ToLower(k.Vendor), strings.ToLower(k.Product)})
	}
	ps := make([][]string, 0, len(pkgs))
	for _, p := range pkgs {
		ps = append(ps, []string{p.Distro, p.Release, p.Package})
	}
	h := sha256.New()
	var b []byte
	for _, part := range [][][]string{ks, ps} {
		slices.SortFunc(part, slices.Compare[[]string])
		part = slices.CompactFunc(part, slices.Equal[[]string])
		b = binary.AppendUvarint(b[:0], uint64(len(part)))
		_, _ = h.Write(b)
		for _, fields := range part {
			for _, f := range fields { // each field with its length: no two lists write the same bytes
				b = binary.AppendUvarint(b[:0], uint64(len(f)))
				_, _ = h.Write(b)
				_, _ = h.Write([]byte(f))
			}
		}
	}
	return [32]byte(h.Sum(nil))
}

// keptReach is reachOf of keys and pkgs in g, made once as keptProducts is: from an earlier state's with the changed CVEs read again,
// else read whole.
func (a findingsFeeds) keptReach(ctx context.Context, g *matchKept, keys []feeds.ProductKey, pkgs []feeds.DistroPackage) ([]string, map[string]bool, error) {
	id := reachID(keys, pkgs)
	c := a.cache
	for {
		c.mu.Lock()
		if g.reach == nil {
			g.reach = map[[32]byte]*reachSlot{}
		}
		s := g.reach[id]
		if s == nil {
			if len(g.reach) >= reachKeep {
				g.dropLeastAsked()
			}
			s = &reachSlot{}
			g.reach[id] = s
		}
		g.tick++
		s.used = g.tick
		k := s.r
		if k == nil {
			k = &keptReach{done: make(chan struct{}), err: errBuildEnded}
			s.r = k
			base, changed, b := s.base, s.changed, c.base
			c.mu.Unlock()
			a.buildReach(sharedReadCtx(ctx, b), s, k, base, changed, keys, pkgs)
			return k.named, k.more, k.err
		}
		c.mu.Unlock()
		select {
		case <-k.done:
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		}
		if k.err == nil {
			return k.named, k.more, nil
		}
	}
}

// dropLeastAsked drops the reach a set asked for least recently (under the cache's lock).
func (g *matchKept) dropLeastAsked() {
	var drop [32]byte
	least := uint64(math.MaxUint64)
	for id, s := range g.reach {
		if s.used < least {
			drop, least = id, s.used
		}
	}
	delete(g.reach, drop)
}

// buildReach makes k, the reach of s: from base (an earlier state's) with the changed CVEs read again, else read whole. A CVE no write
// changed since base kept the rows the reach reads (its ranges, its distribution rows: feeds' MatchChanges names every write to them)
// and the feeds' switches (MatchChange.Global, else the state starts empty), so it reaches the same products and packages as in base.
// A build that failed leaves s, so the next set builds it again.
func (a findingsFeeds) buildReach(ctx context.Context, s *reachSlot, k *keptReach, base *keptReach, changed [][]string, keys []feeds.ProductKey, pkgs []feeds.DistroPackage) {
	defer func() { // also on a panic: nobody waits forever
		a.cache.mu.Lock()
		if k.err != nil {
			if s.r == k {
				s.r = nil
			}
		} else {
			s.base, s.changed, s.changedN = nil, nil, 0 // made: the earlier reach can go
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
	cves := slices.Concat(changed...)
	slices.Sort(cves)
	cves = slices.Compact(cves) // a CVE changed in more than one state
	if base == nil || base.err != nil || len(cves) > max(reachSpliceMin, len(base.named)+len(base.more)) {
		k.named, k.more, k.err = a.reachOf(ctx, keys, pkgs)
		return
	}
	named, scheme, err := a.st.RangeCVEsOf(ctx, keys, cves)
	if err != nil {
		k.err = err
		return
	}
	distro, err := a.st.DistroCVEsOf(ctx, pkgs, cves)
	if err != nil {
		k.err = err
		return
	}
	k.named, k.more = spliceReach(base, cves, named, slices.Concat(scheme, distro))
	k.err = nil
}

// spliceReach is base's reach with the changed CVEs' read again (named, more: those of cves the products and packages reach now):
// base's own slices when none of them moved in or out.
func spliceReach(base *keptReach, cves, named, more []string) ([]string, map[string]bool) {
	gone := make(map[string]bool, len(cves))
	for _, c := range cves {
		gone[c] = true
	}
	nowNamed := make(map[string]bool, len(named))
	for _, c := range named {
		nowNamed[c] = true
	}
	nowMore := make(map[string]bool, len(more))
	for _, c := range more {
		nowMore[c] = true
	}
	moved := false
	for _, c := range cves {
		_, wasNamed := slices.BinarySearch(base.named, c)
		if wasNamed != nowNamed[c] || base.more[c] != nowMore[c] {
			moved = true
			break
		}
	}
	if !moved {
		return base.named, base.more
	}
	n := make([]string, 0, len(base.named)+len(named))
	for _, c := range base.named {
		if !gone[c] {
			n = append(n, c)
		}
	}
	n = append(n, named...)
	slices.Sort(n)
	m := make(map[string]bool, len(base.more)+len(nowMore))
	for c := range base.more {
		if !gone[c] {
			m[c] = true
		}
	}
	for c := range nowMore {
		m[c] = true
	}
	return n, m
}

// keptEntries are the catalogue entries of cves in g, by CVE (nil: the catalogue holds nothing of it): the CVEs no set asked for yet are
// built here, once, and those another set is building are waited for. The CVEs of another set's build that failed are built again
// here (the failed build left the state it was begun for, and is passed over in one that follows); a failure of this set's own build is its
// answer.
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
			if !ok || ended(e.done) && e.err != nil {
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
	for i := range vulns {
		asked[vulns[i].CVE].lines = releaseProducts(&vulns[i])
	}
	g.names.mu.Lock()
	for i := range vulns {
		v := &vulns[i]
		exactKept(v)
		v.Affected, v.Distro, v.UnlistedUnaffected, v.VendorLists = exact(v.Affected), exact(v.Distro), exact(v.UnlistedUnaffected), exact(v.VendorLists)
		v.StatedUnaffected = exact(v.StatedUnaffected)
		g.intern(v)
	}
	g.names.mu.Unlock()
	findings.ParseCPEs(vulns) // on the rows kept, before the entries are shared: every match reads them
	for _, v := range vulns { // each entry a copy of its own: one that pointed into the build's array would keep every entry of the build
		asked[v.CVE].v = &v
	}
	err = nil
}

// releaseProducts are the products whose release lines withReleases reads for v: the product of each row's CPE (cpeNames) and its
// sibling names (productid.ReleaseSiblings), normalised (productid.Norm: feeds MatchChange.Products names a product so), each once,
// sorted. A kept entry that names none of the products whose lines a write changed carries the same lines after it.
func releaseProducts(v *findings.Vuln) []string {
	var out []string
	for _, af := range v.Affected {
		if vendor, p, ok := cpeNames(af.CPE); ok {
			out = append(out, productid.Norm(p))
			for _, s := range productid.ReleaseSiblings(vendor, p) {
				out = append(out, productid.Norm(s))
			}
		}
	}
	slices.Sort(out)
	return slices.Clip(slices.Compact(out))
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
		af.Range = findings.VersionRange{StartIncl: in(af.Range.StartIncl), StartExcl: in(af.Range.StartExcl), EndIncl: in(af.Range.EndIncl), EndExcl: in(af.Range.EndExcl), VendorBranch: af.Range.VendorBranch}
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
