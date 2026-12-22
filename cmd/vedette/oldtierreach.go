package main

import (
	"context"
	"sync"

	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/modules/feeds"
	"github.com/knt048/vedette/modules/findings"
)

// oldReachHold carries what the last match pass over every device read (findings Service Reached) to feeds (Deps.Reach): feeds is built
// before findings, so each side finds the other's end through the database they share.
type oldReachHold struct {
	mu sync.Mutex
	r  findings.Reach
	ok bool
}

var (
	oldReachMu    sync.Mutex
	oldReachHolds = map[*store.DB]*oldReachHold{}
)

func oldReachHoldOf(db *store.DB) *oldReachHold {
	oldReachMu.Lock()
	defer oldReachMu.Unlock()
	h := oldReachHolds[db]
	if h == nil {
		h = &oldReachHold{}
		oldReachHolds[db] = h
	}
	return h
}

// set keeps the last complete pass's reading.
func (h *oldReachHold) set(r findings.Reach) {
	h.mu.Lock()
	h.r, h.ok = r, true
	h.mu.Unlock()
}

// read is feeds' Deps.Reach: ok is false until a pass counted every device since the box started.
func (h *oldReachHold) read(context.Context) (feeds.Reach, bool, error) {
	h.mu.Lock()
	r, ok := h.r, h.ok
	h.mu.Unlock()
	if !ok {
		return feeds.Reach{}, false, nil
	}
	return feedsReach(r), true, nil
}

// feedsReach is a findings reading of what devices run as feeds takes it (Deps.Reach, Service.OlderFor). Keep reads a range's product as
// the matcher does (feeds.MatchName: a CVE record's product key as the catalogue resolves it).
func feedsReach(r findings.Reach) feeds.Reach {
	return feeds.Reach{CVEs: r.CVEs, Products: r.Products,
		Keep: func(vendor, product string, record bool) bool {
			v, p := feeds.MatchName(vendor, product, record)
			return r.Keep(v, p, record) || record && r.Keep(vendor, product, true)
		}}
}
