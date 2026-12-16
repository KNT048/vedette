package main

import (
	"testing"

	"github.com/knt048/vedette/modules/inventory"
)

// The reading's own name the inventory keeps under a person's name for the line reaches findings, which reads the device's build from it.
func TestFindingsSoftware_CarriesTheReadingsName(t *testing.T) {
	t.Parallel()
	const read = "VMware ESXi 8.0 Update 3 (build 24022510)"
	got := findingsSoftware(inventory.MatchSoftware{ID: "s", Display: "VMware ESXi", ReadName: read, Version: "8.0.3", Source: "nmap"})
	if got.ReadName != read || got.Display != "VMware ESXi" {
		t.Errorf("findings row: Display %q, ReadName %q; want the person's name and the reading's name", got.Display, got.ReadName)
	}
}
