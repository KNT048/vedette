package findings

import (
	"strings"
	"testing"
	"time"
)

// A finding the data no longer detects closes only when the data proves it gone; otherwise it is held open, listed and detected, with
// the closing gate's cause and one held event. Acme Widget Server is a product no audit names, so only the rows below decide.
func TestReconcile_AFindingNothingProvesGoneIsHeld(t *testing.T) {
	t.Parallel()
	const cve = "CVE-2026-1001"
	const cpe = "cpe:2.3:a:acme:widget_server:*:*:*:*:*:*:*:*"
	widget := func(rows ...VersionRange) Vuln {
		v := Vuln{CVE: cve, NVDAnswered: true}
		for _, r := range rows {
			v.Affected = append(v.Affected, Affected{CPE: cpe, Range: r})
		}
		return v
	}
	exploited := func(v Vuln) Vuln {
		v.Vendor, v.Product, v.Source = "Acme", "Widget Server", "cisa-kev"
		return v
	}
	type world struct {
		e   *env
		dev Asset
	}
	newWorld := func(t *testing.T, version string) *world {
		e := newEnv(t)
		e.inv.assets["a-1"] = AssetView{ID: "a-1", Name: "app-01", Hostname: ptr("app-01"), IP: "192.0.2.21", Kind: "server", Approved: true}
		return &world{e: e, dev: Asset{ID: "a-1", Name: "app-01", Software: []Software{{ID: "s-1", Display: "Acme Widget Server",
			Vendor: "Acme", Product: "Widget Server", Version: version, Source: "agent"}}}}
	}
	pass := func(t *testing.T, w *world, v Vuln) Finding {
		t.Helper()
		w.e.advance(time.Hour)
		w.dev.Software[0].SeenAt = *w.e.clock
		if _, err := w.e.svc.UpsertFromMatch(t.Context(), w.dev, []Vuln{v}); err != nil {
			t.Fatal(err)
		}
		return w.e.only(t)
	}
	listed := func(t *testing.T, w *world) int {
		t.Helper()
		cards, err := w.e.svc.ByDevice(t.Context(), ListFilter{}, Page{Limit: PageMax})
		if err != nil {
			t.Fatal(err)
		}
		return cards.Findings
	}
	// the rows of two release lines, 2.4 and 3.1, each with its fix: 3.2.5 is outside every row, and no row states a fix on 3.2
	otherLines := []VersionRange{{StartIncl: "2.0", EndExcl: "2.4.5"}, {StartIncl: "3.0", EndExcl: "3.1.4"}}
	heldBy := func(t *testing.T, v Vuln) *world {
		t.Helper()
		w := newWorld(t, "3.2.5")
		if f := pass(t, w, v); f.State != StateOpen || !f.Detected || f.held() != "" {
			t.Fatalf("setup: %+v", f)
		}
		v.Affected = widget(otherLines...).Affected
		f := pass(t, w, v)
		if f.State != StateOpen || !f.Detected || f.held() == "" || w.e.heldEvents(t, f.ID) != 1 || listed(t, w) != 1 {
			t.Fatalf("outside every row, no fix stated on its line: %s detected %v held %q, %d held events, %d listed; want held open, "+
				"listed, with the gate's cause and one held event", f.State, f.Detected, f.held(), w.e.heldEvents(t, f.ID), listed(t, w))
		}
		t.Logf("held by %s", f.held())
		if f := pass(t, w, v); f.State != StateOpen || f.held() == "" || w.e.heldEvents(t, f.ID) != 1 {
			t.Fatalf("the next pass on the same data: %s held %q, %d held events; want still held, no new event", f.State, f.held(), w.e.heldEvents(t, f.ID))
		}
		return w
	}

	t.Run("a range change that proves nothing, then one that states the fix", func(t *testing.T) {
		t.Parallel()
		w := heldBy(t, widget(VersionRange{StartIncl: "3.0", EndExcl: "3.3"}))
		f := pass(t, w, widget(append(otherLines, VersionRange{StartIncl: "3.2.0", EndExcl: "3.2.3"})...)) // fixed in 3.2.3 on its line
		if f.State != StateHandled || f.Resolution != ResolutionNotRelevant || f.Via != ViaDataCorrected || f.ResolvedBy != SystemUser || f.Detected {
			t.Fatalf("a fix stated below the version on its line: %+v, want closed by Vedette as data corrected", f)
		}
		if !strings.Contains(f.Note, "outside every version range NVD lists for "+cve) {
			t.Errorf("closing note %q, want the proof's sentence", f.Note)
		}
		if f.held() != "" || listed(t, w) != 0 {
			t.Errorf("closed, yet held %q and %d listed", f.held(), listed(t, w))
		}
	})
	t.Run("an upgrade past a stated fix", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t, "3.2.1")
		v := widget(VersionRange{StartIncl: "3.0", EndExcl: "3.2.3"})
		if f := pass(t, w, v); f.State != StateOpen {
			t.Fatalf("setup: %+v", f)
		}
		w.dev.Software[0].Version = "3.2.3"
		f := pass(t, w, v)
		if f.State != StateHandled || f.Resolution != ResolutionPatched || f.Via != ViaVersionMoved || f.FromVersion != "3.2.1" || f.ToVersion != "3.2.3" ||
			w.e.heldEvents(t, f.ID) != 0 {
			t.Fatalf("upgraded to the stated fix: %+v, want patched via version_moved 3.2.1 → 3.2.3", f)
		}
	})
	t.Run("an exploited CVE is held the same way", func(t *testing.T) {
		t.Parallel()
		heldBy(t, exploited(widget(VersionRange{StartIncl: "3.0", EndExcl: "3.3"})))
	})
}
