package main

import (
	"context"
	"sync"
	"time"

	"github.com/knt048/vedette/modules/feeds"
)

// feedsAt is a position in feeds' journal of its writes (feeds MatchChanges): the CVEs' rows, the feeds' settings and what is read
// anew for every match set, as of one moment. The zero value is no position.
type feedsAt struct {
	seq    uint64
	global string
	set    uint64
}

// feedsSince is the journal's position now and what changed after at: the CVEs whose data changed, or all when an answer about any CVE
// may differ (no position yet, a feed switched, a line source, the scores, a product's release lines). A reader asks before it reads
// the data: what it reads is then at least as new as the position.
func feedsSince(ctx context.Context, st *feeds.Store, at feedsAt) (now feedsAt, all bool, cves []string, err error) {
	ch, err := st.MatchChanges(ctx, at.seq)
	if err != nil {
		return feedsAt{}, false, nil, err
	}
	now = feedsAt{seq: ch.Seq, global: ch.Global, set: ch.PerSet}
	return now, ch.All || now.global != at.global || now.set != at.set || len(ch.Products) > 0, ch.CVEs, nil
}

// cveKept keeps an answer per CVE read from the catalogue (a pinned entry, a record's text) until feeds' journal names the CVE or what
// every answer reads, and at most pinnedTTL. A pull of the whole catalogue writes a page every few seconds for hours, and hardly any
// page names a CVE this box asks for: the other answers stay.
type cveKept[T any] struct {
	mu   sync.Mutex
	at   feedsAt   // the answers in m are the data's as of at, or newer
	born time.Time // pinnedTTL counts from here: what the clock changes (a line source gone stale, a release line's support that ended)
	m    map[string]T
	// used: the CVEs a read other than the warm-reads job's asked for since the job last read the answers again: only those are read
	// again (renew), so the kept set follows what is read
	used map[string]bool

	testAfter func() // tests: after has read the journal, and does not hold the lock yet
}

// follow drops what changed since the last call, everything once pinnedTTL is over, and says the position the kept answers are at.
func (c *cveKept[T]) follow(ctx context.Context, st *feeds.Store, now time.Time) (feedsAt, error) {
	for {
		c.mu.Lock()
		from := c.at
		c.mu.Unlock()
		to, all, cves, err := feedsSince(ctx, st, from)
		if err != nil {
			return feedsAt{}, err
		}
		c.mu.Lock()
		if c.at != from { // another reader followed meanwhile: from its position
			c.mu.Unlock()
			continue
		}
		if c.m == nil || all || now.Sub(c.born) >= pinnedTTL || now.Before(c.born) {
			c.m, c.born = map[string]T{}, now
		}
		for _, cve := range cves {
			delete(c.m, cve)
		}
		c.at = to
		c.mu.Unlock()
		return to, nil
	}
}

// get is the kept answers of cves and those not kept (miss, each once). A read of the warm-reads job (warmKey) does not count as used.
func (c *cveKept[T]) get(ctx context.Context, cves []string) (have map[string]T, miss []string) {
	have = make(map[string]T, len(cves))
	seen := make(map[string]bool, len(cves))
	warm := ctx.Value(warmKey{}) != nil
	c.mu.Lock()
	defer c.mu.Unlock()
	if !warm && c.used == nil {
		c.used = map[string]bool{}
	}
	for _, cve := range cves {
		if seen[cve] {
			continue
		}
		seen[cve] = true
		if !warm {
			c.used[cve] = true
		}
		if v, ok := c.m[cve]; ok {
			have[cve] = v
		} else {
			miss = append(miss, cve)
		}
	}
	return have, miss
}

// put keeps the answers read after the position from was taken, but those of the CVEs that changed since: they may be older than the
// change.
func (c *cveKept[T]) put(ctx context.Context, st *feeds.Store, from feedsAt, read map[string]T) error {
	return c.after(ctx, st, from, func(to feedsAt, changed map[string]bool) {
		if c.m == nil || c.at.global != to.global || c.at.set != to.set {
			return // the kept answers are of another state: the next reader starts them again
		}
		for cve, v := range read {
			if !changed[cve] {
				c.m[cve] = v
			}
		}
	})
}

// after runs fn under the lock with the journal's position now, not before the kept answers' own, and the CVEs that changed since from.
// It does not when every answer may have changed.
func (c *cveKept[T]) after(ctx context.Context, st *feeds.Store, from feedsAt, fn func(to feedsAt, changed map[string]bool)) error {
	for {
		to, all, cves, err := feedsSince(ctx, st, from)
		if err != nil || all {
			return err
		}
		changed := setOf(cves)
		if c.testAfter != nil {
			c.testAfter()
		}
		c.mu.Lock()
		if c.at.seq > to.seq { // another reader followed a newer write meanwhile
			c.mu.Unlock()
			continue
		}
		fn(to, changed)
		c.mu.Unlock()
		return nil
	}
}

// aging says the kept answers are about to expire and have not yet: what expired unread is left to the next person's read.
func (c *cveKept[T]) aging(now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	age := now.Sub(c.born)
	return len(c.m) > 0 && age >= pinnedTTL-warmAhead && age < pinnedTTL
}

// renew reads again the kept answers somebody read since the last renewal and puts them in at once, for another pinnedTTL: a reader
// never finds them missing while they are read. The others leave the kept set.
func (c *cveKept[T]) renew(ctx context.Context, st *feeds.Store, now time.Time, read func(ctx context.Context, cves []string) (map[string]T, error)) error {
	from, _, _, err := feedsSince(ctx, st, feedsAt{})
	if err != nil {
		return err
	}
	c.mu.Lock()
	var cves []string
	for cve := range c.m {
		if c.used[cve] {
			cves = append(cves, cve)
		}
	}
	c.used = nil
	c.mu.Unlock()
	if len(cves) == 0 {
		return nil
	}
	fresh, err := read(ctx, cves)
	if err != nil {
		return err
	}
	return c.after(ctx, st, from, func(to feedsAt, changed map[string]bool) {
		if c.at.global != to.global || c.at.set != to.set {
			return // a change of what every answer reads: as in put, the next reader starts again
		}
		for cve := range changed {
			delete(fresh, cve)
		}
		c.m, c.at, c.born = fresh, to, now
	})
}
