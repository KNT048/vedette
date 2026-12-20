package main

import (
	"testing"
	"time"

	"github.com/knt048/vedette/core/api/oas"
	"github.com/knt048/vedette/modules/feeds"
)

// Coverage reads each feed's state from GET /feeds/sources: a feed the feeds module calls not_needed (a distribution feed no device
// runs at its last check) is not needed in the report, whatever its last pull; a feed with any other state keeps its staleness.
func TestReportFeedsReadTheFeedsStateNotNeeded(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	item := func(id, name string, state oas.FeedsGetFeedsSourcesOKItemsItemState) oas.FeedsGetFeedsSourcesOKItemsItem {
		return oas.FeedsGetFeedsSourcesOKItemsItem{ID: id, Name: name, Kind: oas.FeedsGetFeedsSourcesOKItemsItemKindVulnerabilities, Enabled: true,
			IntervalHours: 24, State: state}
	}
	srcs := &oas.FeedsGetFeedsSourcesOK{Items: []oas.FeedsGetFeedsSourcesOKItemsItem{
		item("debian-tracker", "Debian security tracker", oas.FeedsGetFeedsSourcesOKItemsItemStateNotNeeded),
		item("nvd", "NVD", oas.FeedsGetFeedsSourcesOKItemsItemStateOk),
	}}
	old := now.Add(-4 * 24 * time.Hour)
	st := &oas.FeedsGetFeedsStatusOK{Sources: []oas.FeedsGetFeedsStatusOKSourcesItem{
		{Name: "Debian security tracker", FetchedAt: old}, {Name: "NVD", FetchedAt: old},
	}}
	got, err := feedHealthOf(srcs, st, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].ID != "debian-tracker" || !got[0].NotNeeded || got[1].ID != "nvd" || got[1].NotNeeded || !got[1].Stale {
		t.Fatalf("health %+v", got)
	}
	if string(oas.FeedsGetFeedsSourcesOKItemsItemStateNotNeeded) != feeds.StateNotNeeded {
		t.Fatalf("the API's not_needed is %q, the feeds module's %q", oas.FeedsGetFeedsSourcesOKItemsItemStateNotNeeded, feeds.StateNotNeeded)
	}
}
