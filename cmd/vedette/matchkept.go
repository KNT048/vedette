package main

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/knt048/vedette/modules/findings"
)

// A device's match set is the exploited lists' entries and the catalogue entries of the CVEs its products reach (MatchSet), and each
// entry depends on the feeds' state alone, never on the device: the rematch of every device after a pull built the same entries once
// per device (most of a large device's match, 10 s and more on a small box). They are kept per feeds state (feedsStamps: MatchStamp,
// and PullStamp, which every committed write of the feeds module moves), each built once however many matches ask for it at the same
// time, and every device's set is put together from them. What the clock changes is read again for every set: the distributions'
// state (distroState), the reporting window (OutsideWindow) and the line sources' freshness and support (withLines).

// matchKeepIdle is how long kept entries nobody asked for stay (the warm-reads job drops them): a rematch of every device and the
// hourly pass read them, a quiet box gives the memory back.
const matchKeepIdle = 15 * time.Minute

// errBuildEnded is what the waiters of a build get when it ended without an answer (a panic).
var errBuildEnded = errors.New("feeds: the kept match entries were not built")

// matchKept is the entries kept under one feeds state (stamp), read since at, last asked for at used. A write that moved no stamp (none
// of the feeds module's does) is read once pinnedTTL has passed, as for the pinned entries.
type matchKept struct {
	stamp    string
	at, used time.Time
	list     *keptList             // the exploited lists' entries; nil until a set asks for them
	cves     map[string]*keptEntry // the catalogue entry of each CVE a set asked for
	namesMu  sync.Mutex
	names    map[string]string // one copy of each string the kept entries hold (intern)
}

// keptList is the exploited lists' entries with the readings that do not depend on the clock (withSchemed, withDescribed,
// withReleases), once done is closed: err, or the entries and their CVEs (listed).
type keptList struct {
	done   chan struct{}
	vulns  []findings.Vuln
	listed map[string]bool
	err    error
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
	cves, keep, err := a.scopeCVEs(ctx, scope, list.listed)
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

// keptState is the kept entries of the current feeds state, started empty when the state moved since, or when they were read
// pinnedTTL ago or more.
func (a findingsFeeds) keptState(ctx context.Context) (*matchKept, error) {
	stamp, err := feedsStamps(ctx, a.st) // read before the data: what is kept under it is at least as new as it
	if err != nil {
		return nil, err
	}
	c := a.cache
	now := c.clock()
	c.mu.Lock()
	defer c.mu.Unlock()
	g := c.match
	if g == nil || g.stamp != stamp || now.Sub(g.at) >= pinnedTTL || now.Before(g.at) {
		g = &matchKept{stamp: stamp, at: now, cves: map[string]*keptEntry{}, names: map[string]string{}}
		c.match = g
	}
	g.used = now
	return g, nil
}

// keptList is g's exploited lists' entries: built by the first set that asks, the others wait for that build. A waiter whose build
// failed builds them itself (the failed build left g), as a reader of the list does (Vulns).
func (a findingsFeeds) keptList(ctx context.Context, g *matchKept) (*keptList, error) {
	c := a.cache
	for {
		c.mu.Lock()
		k := g.list
		if k == nil {
			k = &keptList{done: make(chan struct{}), err: errBuildEnded}
			g.list = k
			base := c.base
			c.mu.Unlock()
			// the others wait for it: the first caller leaving ends nothing, the service stopping does
			a.buildList(sharedReadCtx(ctx, base), g, k)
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

// buildList builds k, g's exploited lists' entries; a build that failed leaves g, so the next set builds them again.
func (a findingsFeeds) buildList(ctx context.Context, g *matchKept, k *keptList) {
	defer func() { // also on a panic: nobody waits forever
		if k.err != nil {
			a.cache.mu.Lock()
			if g.list == k {
				g.list = nil
			}
			a.cache.mu.Unlock()
		}
		close(k.done)
	}()
	if a.cache.testBuilt != nil {
		a.cache.testBuilt(nil)
	}
	kev, err := a.Vulns(ctx)
	if err != nil {
		k.err = err
		return
	}
	vulns := make([]findings.Vuln, len(kev))
	for i, v := range kev { // the shared list is never written: each entry's readings go on a copy
		vulns[i] = clipVuln(v)
	}
	if err := a.withKept(ctx, vulns); err != nil {
		k.err = err
		return
	}
	listed := make(map[string]bool, len(vulns))
	for i := range vulns {
		exactKept(&vulns[i])
		listed[vulns[i].CVE] = true
	}
	k.vulns, k.listed, k.err = vulns, listed, nil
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
	vulns, rerr := a.entriesOf(ctx, cves)
	if rerr != nil {
		err = rerr
		return
	}
	if rerr := a.withKept(ctx, vulns); rerr != nil {
		err = rerr
		return
	}
	g.namesMu.Lock()
	for i := range vulns {
		v := &vulns[i]
		exactKept(v)
		v.Affected, v.Distro, v.UnlistedUnaffected, v.VendorLists = exact(v.Affected), exact(v.Distro), exact(v.UnlistedUnaffected), exact(v.VendorLists)
		g.intern(v)
		asked[v.CVE].v = v
	}
	g.namesMu.Unlock()
	findings.ParseCPEs(vulns) // on the rows kept, before the entries are shared: every match reads them
	err = nil
}

// exactKept puts what withKept read of v in arrays of their own length, and caps v's other slices: a kept entry holds no room its
// build's appends left, and a set's append to a copy of it makes a copy.
func exactKept(v *findings.Vuln) {
	*v = clipVuln(*v)
	v.Schemed, v.Described, v.Releases, v.FixBounds = exact(v.Schemed), exact(v.Described), exact(v.Releases), exact(v.FixBounds)
}

// intern has v's rows and distribution words hold the copy of each name and version g's other entries hold (g.names, under
// g.namesMu): the same product, release and package names come back in thousands of rows.
func (g *matchKept) intern(v *findings.Vuln) {
	in := func(s string) string {
		if k, ok := g.names[s]; ok {
			return k
		}
		g.names[s] = s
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

// withKept adds to vulns the readings of their entries that do not depend on the clock.
func (a findingsFeeds) withKept(ctx context.Context, vulns []findings.Vuln) error {
	if err := a.withSchemed(ctx, vulns); err != nil {
		return err
	}
	if err := a.withDescribed(ctx, vulns); err != nil {
		return err
	}
	return a.withReleases(ctx, vulns)
}
