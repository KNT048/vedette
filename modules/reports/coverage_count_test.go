package reports

import (
	"slices"
	"testing"
	"time"
)

// The coverage counts the way the Devices page and Home do: "Devices" are the added devices, "Not added" the ones waiting in To
// review (when the report includes them), and a device seen only briefly is in neither.
func TestCoverageCountsWhatTheDevicesPageCounts(t *testing.T) {
	in := docInput{devices: []Device{
		{ID: "a-1", Approved: true, Agent: true},
		{ID: "a-2", Approved: true, CannotCheck: true},
		{ID: "a-3", Approved: true},
		{ID: "n-1"},
		{ID: "n-2", Agent: true},
		{ID: "s-1", Brief: true},
		{ID: "s-2", Brief: true},
		{ID: "s-3", Brief: true},
	}}
	type got struct{ devices, agents, notAdded, cannot int }
	of := func(o Options) got {
		c := coverageOf(in, o)
		return got{c.Devices, c.WithAgent, c.NotAdded, c.CannotCheck}
	}
	on, off := DefaultOptions, DefaultOptions
	on.IncludeNotAdded, off.IncludeNotAdded = true, false
	if g, want := of(on), (got{3, 1, 2, 1}); g != want {
		t.Errorf("with the devices not added: %+v, want %+v", g, want)
	}
	if g, want := of(off), (got{3, 1, 0, 1}); g != want {
		t.Errorf("without them: %+v, want %+v", g, want)
	}
}

// A distribution feed no device needs is not updated on purpose: Coverage says so, after the feeds the box keeps up to date, and never
// marks it out of date (a report that read "Never updated" for Red Hat on a box with no Red Hat device showed five broken feeds).
func TestCoverageListsAFeedNoDeviceNeedsAfterTheOthersAndNeverStale(t *testing.T) {
	old := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	in := docInput{feeds: []FeedHealth{
		{ID: "debian-tracker", Name: "Debian security tracker", LastOK: old, Stale: true, NotNeeded: true},
		{ID: "cisa-kev", Name: "CISA KEV", LastOK: old},
		{ID: "redhat-osv", Name: "Red Hat", NotNeeded: true},
		{ID: "nvd", Name: "NVD", LastOK: old, Stale: true},
	}}
	c := coverageOf(in, DefaultOptions)
	var ids []string
	for _, f := range c.Feeds {
		ids = append(ids, f.ID)
	}
	if want := []string{"cisa-kev", "nvd", "debian-tracker", "redhat-osv"}; !slices.Equal(ids, want) {
		t.Fatalf("order %v, want %v", ids, want)
	}
	if f := c.Feeds[2]; !f.NotNeeded || f.Stale || f.LastOKAt == nil {
		t.Errorf("a feed no device needs: %+v", f)
	}
	if f := c.Feeds[1]; f.NotNeeded || !f.Stale {
		t.Errorf("a needed feed out of date stays so: %+v", f)
	}
}
