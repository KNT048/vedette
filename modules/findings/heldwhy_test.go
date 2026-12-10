package findings

import (
	"strings"
	"testing"
	"time"
)

// A finding the closing gate holds after the device moved to another version says what it runs now beside the version found affected,
// and what the data states of it: past the fix a vendor's range for one release line names on its own train, that the range states
// no newer release fixed; on another line, that nothing proves it not affected and why. The page reads the note and the version, and
// offers to confirm it patched. A newer move tells it again; the same reading does not. A hold with no version move says nothing more
// than its cause.
func TestHeld_AnUpdateSaysWhatTheDeviceRunsNowAndWhy(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, to string
		want     []string
	}{
		{"past the vendor's fix of its line", "10.5.7", []string{"The device now runs FRRouting 10.5.7, past 10.5.6, the release the vendor states fixes the 10.5 line (Vedette found 10.5.3 affected).",
			"does not state 10.5.7 fixed", "until you confirm it is patched"}},
		{"another line", "10.6.1", []string{"The device now runs FRRouting 10.6.1 (Vedette found 10.5.3 affected), and nothing proves 10.6.1 not affected:",
			"until you confirm it is patched, or the data decides"}},
	} {
		e := newEnv(t)
		e.inv.assets["a-1"] = AssetView{ID: "a-1", Name: "router-01", Hostname: ptr("router-01"), IP: "192.0.2.31", Kind: "router", Approved: true}
		v := branchVuln(RangeCNA, RangesCVEOrgPartial, frrBranch("10.5.0", "10.5.6"))
		dev := branchDevice("10.5.3")
		pass := func() Finding {
			t.Helper()
			e.advance(time.Hour)
			dev.Software[0].SeenAt = *e.clock
			if _, err := e.svc.UpsertFromMatch(t.Context(), dev, []Vuln{v}); err != nil {
				t.Fatal(err)
			}
			return e.only(t)
		}
		if f := pass(); f.State != StateOpen || !f.Detected {
			t.Fatalf("%s, setup: %s", tc.name, f.State)
		}
		dev.Software[0].Version = tc.to
		f := pass()
		if f.State != StateOpen || f.held() != CauseNoProof {
			t.Fatalf("%s: %s held %q", tc.name, f.State, f.held())
		}
		view, err := e.svc.View(t.Context(), f.ID)
		if err != nil {
			t.Fatal(err)
		}
		h := view.JSON().Held
		if h == nil || h.Note == nil || h.Version == nil || *h.Version != tc.to {
			t.Fatalf("%s: held %+v", tc.name, h)
		}
		for _, w := range tc.want {
			if !strings.Contains(*h.Note, w) {
				t.Errorf("%s: note %q lacks %q", tc.name, *h.Note, w)
			}
		}
		if n := e.heldEvents(t, f.ID); n != 1 {
			t.Errorf("%s: %d held events after the update", tc.name, n)
		}
		pass() // the same reading: told once
		if n := e.heldEvents(t, f.ID); n != 1 {
			t.Errorf("%s: the same reading told again: %d held events", tc.name, n)
		}
	}

	// a newer update is told again, with the version it runs now
	e := newEnv(t)
	e.inv.assets["a-1"] = AssetView{ID: "a-1", Name: "router-01", Hostname: ptr("router-01"), IP: "192.0.2.31", Kind: "router", Approved: true}
	v := branchVuln(RangeCNA, RangesCVEOrgPartial, frrBranch("10.5.0", "10.5.6"))
	dev := branchDevice("10.5.3")
	for _, ver := range []string{"10.5.3", "10.5.7", "10.5.8"} {
		dev.Software[0].Version = ver
		e.advance(time.Hour)
		dev.Software[0].SeenAt = *e.clock
		if _, err := e.svc.UpsertFromMatch(t.Context(), dev, []Vuln{v}); err != nil {
			t.Fatal(err)
		}
	}
	f := e.only(t)
	view, err := e.svc.View(t.Context(), f.ID)
	if err != nil {
		t.Fatal(err)
	}
	if h := view.JSON().Held; h == nil || h.Version == nil || *h.Version != "10.5.8" || h.Note == nil || !strings.Contains(*h.Note, "now runs FRRouting 10.5.8") {
		t.Errorf("a newer update: %+v", h)
	}
	if n := e.heldEvents(t, f.ID); n != 2 {
		t.Errorf("a newer update: %d held events, want 2", n)
	}
}

// A hold with no version move (the data changed, the device did not) keeps its cause's words only: no note, no version, no offer.
func TestHeld_AHoldWithoutAnUpdateAddsNothing(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.inv.assets["a-1"] = AssetView{ID: "a-1", Name: "router-01", Hostname: ptr("router-01"), IP: "192.0.2.31", Kind: "router", Approved: true}
	dev := branchDevice("10.5.3")
	for _, v := range []Vuln{branchVuln(RangeCNA, RangesCVEOrgPartial, frrBranch("10.5.0", "10.5.6")), branchVuln(RangeCNA, RangesCVEOrgPartial, frrBranch("10.5.0", "10.5.2"))} {
		e.advance(time.Hour)
		dev.Software[0].SeenAt = *e.clock
		if _, err := e.svc.UpsertFromMatch(t.Context(), dev, []Vuln{v}); err != nil {
			t.Fatal(err)
		}
	}
	f := e.only(t)
	if f.State != StateOpen || f.held() == "" {
		t.Fatalf("setup: %s held %q", f.State, f.held())
	}
	view, err := e.svc.View(t.Context(), f.ID)
	if err != nil {
		t.Fatal(err)
	}
	if h := view.JSON().Held; h == nil || h.Note != nil || h.Version != nil {
		t.Errorf("held without an update: %+v", h)
	}
}
