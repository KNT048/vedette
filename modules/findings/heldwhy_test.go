package findings

import (
	"strings"
	"testing"
	"time"
)

// A finding the closing gate holds after the device moved to another version says what it runs now beside the version found affected,
// and what the data states of it: at or past the fix the CVE record's range for one release line names on its own train, that the record
// lists one range per line, not every affected release, so it is no proof (said of the CVE record, whoever wrote it); on another line,
// or when a range of the line is affected again above it, that nothing proves it not affected and why, once (the history too). The page
// reads the note and the version, and offers to confirm it patched. A newer move tells it again; the same reading does not. A hold with
// no version move says nothing more than its cause.
func TestHeld_AnUpdateSaysWhatTheDeviceRunsNowAndWhy(t *testing.T) {
	t.Parallel()
	const record = "The record lists one range per release line, not every affected release, so Vedette does not take it as proof and keeps the finding open until you confirm it is patched."
	for _, tc := range []struct {
		name, to  string
		rows      []Affected
		want, not []string
	}{
		{"at the record's fix of its line", "10.5.6", nil, []string{"The device now runs FRRouting 10.5.6, the release the CVE record states fixes the 10.5 line (Vedette found 10.5.3 affected). " + record},
			[]string{"past", "vendor", "does not state"}},
		{"past the record's fix of its line", "10.5.7", nil, []string{"The device now runs FRRouting 10.5.7, past 10.5.6, the release the CVE record states fixes the 10.5 line (Vedette found 10.5.3 affected). " + record},
			[]string{"vendor", "does not state"}},
		// past every release the record states affected, its fix stated (INV-14y): held by that rule, which no later data decides
		{"another line", "10.6.1", nil, []string{"The device now runs FRRouting 10.6.1 (Vedette found 10.5.3 affected), and nothing proves 10.6.1 not affected:",
			"later than every version the CVE lists as affected", "until you confirm it is patched."}, []string{"CVE record states", "or the data decides"}},
		{"a range of its line affected again above it", "10.5.7", []Affected{frrBranch("10.5.0", "10.5.6"), frrBranch("10.5.8", "10.5.9")},
			[]string{"The device now runs FRRouting 10.5.7 (Vedette found 10.5.3 affected), and nothing proves 10.5.7 not affected:"}, []string{"CVE record states", "past"}},
	} {
		e := newEnv(t)
		e.inv.assets["a-1"] = AssetView{ID: "a-1", Name: "router-01", Hostname: ptr("router-01"), IP: "192.0.2.31", Kind: "router", Approved: true}
		rows := tc.rows
		if rows == nil {
			rows = []Affected{frrBranch("10.5.0", "10.5.6")}
		}
		v := branchVuln(RangeCNA, RangesCVEOrgPartial, rows...)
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
		want := CauseNoProof
		if tc.name == "another line" {
			want = CauseLineAfterFix
		}
		if f.State != StateOpen || f.held() != want {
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
		for _, w := range tc.not {
			if strings.Contains(*h.Note, w) {
				t.Errorf("%s: note %q says %q", tc.name, *h.Note, w)
			}
		}
		for _, ev := range view.JSON().Events { // the history says the note once, its reason with it
			if ev.Kind == string(EvHeld) && (ev.Note == nil || *ev.Note != *h.Note) {
				t.Errorf("%s: the held event says %v, the note %q", tc.name, ev.Note, *h.Note)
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

// A hold after an update at or past the CVE record's fix of the line, for a cause other than no_proof, says that cause too: the record's
// range is never the only reason given when the gate found another.
func TestHeld_MovedWordsSayAnotherCauseToo(t *testing.T) {
	t.Parallel()
	v := branchVuln(RangeCNA, RangesCVEOrgPartial, frrBranch("10.5.0", "10.5.6"))
	how := goneHow{via: ViaVersionMoved, from: "10.5.3", to: "10.5.7"}
	if got := movedWhy("FRRouting", how, v, CauseCommunityOnly); !strings.HasSuffix(got, "It also stays open because "+heldReason(CauseCommunityOnly)+".") {
		t.Errorf("community_only: %q", got)
	}
	if got := movedWhy("FRRouting", how, v, CauseNoProof); strings.Contains(got, "also stays open") {
		t.Errorf("no_proof: %q", got)
	}
}
