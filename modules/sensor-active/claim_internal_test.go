package sensoractive

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"
)

// A LAN nmap job never starts on an address another job in progress scans (a sweep batch in one nmap slot, a device's check in
// the other): it waits until that job takes its targets away, then publishes its own; a stop while it waits ends it.
func TestAJobWaitsForTheAddressAnotherJobScans(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		a, b := netip.MustParseAddr("192.168.10.12"), netip.MustParseAddr("192.168.10.13")
		sweep := &running{targets: []netip.Addr{a, netip.MustParseAddr("192.168.10.14")}}
		check := &running{}
		s := &Service{curs: map[string]*running{"run-sweep": sweep, "": check}}
		done := make(chan error, 1)
		go func() { done <- s.claimTargets(t.Context(), []netip.Addr{a}, 50) }()
		<-time.After(5 * time.Second)
		synctest.Wait()
		select {
		case err := <-done:
			t.Fatalf("the check started on an address the sweep scans: %v", err)
		default:
		}
		if err := s.claimTargets(t.Context(), []netip.Addr{b}, 50); err != nil { // another address is free at once
			t.Fatal(err)
		}
		s.mu.Lock()
		sweep.targets = nil // the batch ended
		s.mu.Unlock()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		s.mu.Lock()
		got := check.targets
		s.mu.Unlock()
		if len(got) != 1 || got[0] != a {
			t.Fatalf("the check's targets: %v", got)
		}

		ctx, cancel := context.WithCancel(t.Context())
		s.curs["run-other"] = &running{targets: []netip.Addr{b}}
		go func() { done <- s.claimTargets(ctx, []netip.Addr{b}, 50) }()
		synctest.Wait()
		cancel()
		if err := <-done; !errors.Is(err, ErrStopped) {
			t.Fatalf("a stop while it waits: %v", err)
		}
	})
}
