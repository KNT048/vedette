package reports

import "testing"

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
