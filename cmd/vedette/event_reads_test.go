package main

import (
	"fmt"
	"testing"

	"github.com/knt048/vedette/modules/inventory"
)

// Every change of a device wakes every reader of the event log on the wired stack, yet those reads reuse the reader pool's idle
// connections instead of opening one each and closing it again (each such open parses the whole schema). A reader that reads the log
// outside the bus's limit, or a new burst of reads per event, shows here as connections closed over the pool's idle ones.
//
// The handlers' own reads are not limited and, under the race detector, now and then overlap the log reads: 0 to 2 connections in
// these 8 changes were measured with the limit, 76 to 127 without it (12 to 39 without -race in 6 changes). One per change is allowed.
func TestWiringEventsOpenNoReaderConnectionBeyondTheIdleOnes(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	s.kev("CVE-2026-1001", "Fortinet", "FortiOS")
	s.idle()
	before := s.d.DB.Reader().Stats().MaxIdleClosed
	const devices = 4
	for i := range devices {
		r, err := s.d.Inventory.AddDevice(t.Context(), "it@acme.example", inventory.AddInput{CatalogID: "fortigate", Version: "7.2.5", IP: fmt.Sprintf("192.168.30.%d", i+1)})
		if err != nil {
			t.Fatal(err)
		}
		s.idle() // the device is matched: findings are created
		if c, b := s.do("DELETE", "/inventory/devices/"+r.ID, "operator", ""); c != 204 {
			t.Fatalf("delete: %d %v", c, b)
		}
		s.idle()
	}
	if closed, changes := s.d.DB.Reader().Stats().MaxIdleClosed-before, int64(2*devices); closed > changes {
		t.Errorf("%d reader connections were opened beyond the idle ones and closed again in %d changes", closed, changes)
	}
	if n := s.events("findings.finding.created"); n != devices {
		t.Errorf("%d findings created, want %d: the events did not reach their readers", n, devices)
	}
}
