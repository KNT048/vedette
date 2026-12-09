package sensoractive

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/knt048/vedette/modules/sensor-active/nmapargv"
)

// A device's scan never starts on an address another job in progress scans (a sweep batch in one nmap slot, a device's check in
// the other): it waits until that job takes its targets away, then publishes its own; a stop while it waits ends it. A sweep
// batch never waits (a device's weekly scan of every port would hold it for up to an hour).
func TestAJobWaitsForTheAddressAnotherJobScans(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		a, b := netip.MustParseAddr("192.168.10.12"), netip.MustParseAddr("192.168.10.13")
		sweep := &running{targets: []netip.Addr{a, netip.MustParseAddr("192.168.10.14")}}
		check := &running{}
		s := &Service{curs: map[string]*running{"run-sweep": sweep, "": check}}
		done := make(chan error, 1)
		go func() { done <- s.claimTargets(t.Context(), nmapargv.Normal, []netip.Addr{a}, 50) }()
		<-time.After(5 * time.Second)
		synctest.Wait()
		select {
		case err := <-done:
			t.Fatalf("the check started on an address the sweep scans: %v", err)
		default:
		}
		if err := s.claimTargets(t.Context(), nmapargv.Normal, []netip.Addr{b}, 50); err != nil { // another address is free at once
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
		go func() { done <- s.claimTargets(ctx, nmapargv.Normal, []netip.Addr{b}, 50) }()
		synctest.Wait()
		cancel()
		if err := <-done; !errors.Is(err, ErrStopped) {
			t.Fatalf("a stop while it waits: %v", err)
		}

		// a sweep batch while a device's scan holds a (outside a run the claim is the work of run "", here the pass's)
		sweeper := &running{}
		s.curs = map[string]*running{"run-check": {targets: []netip.Addr{a}}, "": sweeper}
		if err := s.claimTargets(t.Context(), nmapargv.Sweep, []netip.Addr{a, b}, 50); err != nil { // at once, no wait
			t.Fatal(err)
		}
		if got := sweeper.targets; len(got) != 2 {
			t.Fatalf("the batch's targets: %v", got)
		}
	})
}
