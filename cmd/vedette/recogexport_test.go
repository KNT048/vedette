package main

import (
	"testing"

	"github.com/knt048/vedette/modules/core"
)

// The short copies of what devices said, and what was read of them, stay in the box's own backups: neither is in the data export. A
// person's "Not this" is a decision of theirs and is exported like the other decisions about devices.
func TestSaysNotInExportPolicy(t *testing.T) {
	t.Parallel()
	for _, tbl := range []string{"inv_says", "inv_recog"} {
		for _, c := range core.ExportPolicyColumns(tbl) {
			if cls := core.ExportColumnClass(tbl, c); cls != "skip" {
				t.Errorf("%s.%s is %s: the table is never exported", tbl, c, cls)
			}
		}
	}
	exported := 0
	for _, c := range core.ExportPolicyColumns("inv_recog_dismissed") {
		if core.ExportColumnClass("inv_recog_dismissed", c) == "export" {
			exported++
		}
	}
	if exported == 0 {
		t.Error("the dismissals are not exported")
	}
}

// The texts devices said are deleted at their retention whether or not Devices is on (housekeeping, like the other retentions the
// product states); the pass that reads the kept texts again is an ordinary job.
func TestSaysJobsAreWired(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	got := map[string]bool{}
	for _, j := range inventoryJobs(*s.d) {
		got[j.Name] = j.Housekeeping
	}
	if hk, ok := got["says-prune"]; !ok || !hk {
		t.Errorf("says-prune: present %v, housekeeping %v", ok, hk)
	}
	if hk, ok := got["recog-pass"]; !ok || hk {
		t.Errorf("recog-pass: present %v, housekeeping %v", ok, hk)
	}
	// the AI's reading decides what a device shows and calls out: it runs only while Devices is on
	if hk, ok := got["ai-identity"]; !ok || hk {
		t.Errorf("ai-identity: present %v, housekeeping %v", ok, hk)
	}
}
