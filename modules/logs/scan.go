package logs

import (
	"net/netip"
	"sync"
	"time"

	"github.com/knt048/vedette/modules/logs/signature"
)

// One computer of the office network that tries many others is a scan. The destinations of each source are kept in memory for a short
// window; a restart forgets at most that window.
const (
	scanWindow  = 10 * time.Minute
	scanTargets = 15 // destinations in the window from which it is a scan
	maxScanDsts = 40
	maxScanSrcs = 2000
)

type scans struct {
	mu   sync.Mutex
	srcs map[netip.Addr]map[netip.Addr]time.Time // source: destination and when it was last tried
}

// note counts one connection between two inside addresses and returns how many addresses its source has tried in the window when
// this one is a new one and they are enough to be a scan, else 0. So a scan is written once at its start and grows with each new
// address, not with each line.
func (s *scans) note(c signature.InsideConn, at time.Time) (targets int) {
	src, dst := c.Src.Unmap(), c.Dst.Unmap()
	if !src.IsValid() || src == dst {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.srcs == nil {
		s.srcs = map[netip.Addr]map[netip.Addr]time.Time{}
	}
	seen := s.srcs[src]
	if seen == nil {
		if len(s.srcs) >= maxScanSrcs {
			s.drop()
		}
		seen = map[netip.Addr]time.Time{}
		s.srcs[src] = seen
	}
	for d, t := range seen {
		if at.Sub(t) > scanWindow {
			delete(seen, d)
		}
	}
	if _, again := seen[dst]; again {
		seen[dst] = at
		return 0
	}
	if len(seen) >= maxScanDsts {
		return 0
	}
	seen[dst] = at
	if len(seen) < scanTargets {
		return 0
	}
	return len(seen)
}

// drop forgets the source with the fewest destinations.
func (s *scans) drop() {
	var least netip.Addr
	n := maxScanDsts + 1
	for a, seen := range s.srcs {
		if len(seen) < n {
			least, n = a, len(seen)
		}
	}
	delete(s.srcs, least)
}
