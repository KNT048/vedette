package exposure

import (
	"context"
	"net/netip"
	"time"
)

// boxEgress says whether t is an IP the box found as its own egress address (never a typed IP or a domain).
func boxEgress(t Target) bool {
	return t.Kind == KindIP && !t.Typed && t.Method == methodBoxEgress && !t.VerifiedAt.IsZero()
}

// currentEgress is the box's current public IP as its records say: the box_egress address with the latest sighting ("" when none
// has one). Only the NAT-loopback verdict reads it (observe.go); it decides nothing about what may be scanned.
func currentEgress(all []Target, now time.Time) string {
	var latest time.Time
	cur := ""
	for _, t := range all {
		if !boxEgress(t) {
			continue
		}
		if at := t.provedAt(now); at.After(latest) {
			latest, cur = at, t.Value
		}
	}
	return cur
}

// typedAddr is the typed IP target whose address ip is: ok false when ip is no typed IP target.
func (s *Service) typedAddr(ctx context.Context, ip netip.Addr) (t Target, ok bool) {
	t, found, err := loadTargetByValue(ctx, s.cfg.DB.Reader(), ip.String())
	if err != nil || !found || !t.Typed {
		return Target{}, false
	}
	return t, true
}
