package findings

import (
	"testing"

	"github.com/knt048/vedette/core/api/oas"
)

// The fix a reader lists for an open finding is its block's: nas01's CVE-2026-1001 needs 10.3 on its own, but By device and By fix
// list it under "update OpenSSH to 10.6" with the other two, so the report must say 10.6 too. Handled findings and those of an
// ignored device have none.
func TestListedFixes_TheBlockReleaseOfEachOpenFinding(t *testing.T) {
	e := modelEnv(t)
	got, err := e.svc.ListedFixes(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	cards := conform[oas.FindingsGetFindingsDevicesOK](t, e, "GET", "/findings/devices?device=a-nas", "viewer", "")
	block := cards.Items[0].Blocks[0].Fix
	for _, id := range []string{"f-n1", "f-n2", "f-n3"} {
		l, ok := got[id]
		if !ok || l.Fix.Version != "10.6" || l.Key != block.Key {
			t.Errorf("%s: listed %+v, want the block %s (10.6)", id, l, block.Key)
		}
	}
	for _, id := range []string{"f-h1", "f-h2", "f-i1"} {
		if l, ok := got[id]; ok {
			t.Errorf("%s (handled or on an ignored device) listed %+v", id, l)
		}
	}
	// Java 8 and Java 21 keep their own fixes: two lines of one product are two blocks
	if got["f-f2"].Fix.Version != "8u461" || got["f-f3"].Fix.Version != "21.0.8" {
		t.Errorf("java lines %+v %+v", got["f-f2"], got["f-f3"])
	}
}

// The listed fix of one finding is the one ListedFixes gives it: the release the lists name for its block.
func TestListedFix_OneFindingAsTheLists(t *testing.T) {
	t.Parallel()
	e := blockTargetWorld(t)
	all, err := e.svc.ListedFixes(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(all) == 0 {
		t.Fatal("no open finding")
	}
	for id, want := range all {
		got, ok, err := e.svc.ListedFix(t.Context(), id)
		if err != nil || !ok || got != want {
			t.Errorf("%s: ListedFix %+v %v %v, want %+v", id, got, ok, err, want)
		}
	}
	if _, ok, err := e.svc.ListedFix(t.Context(), "no-such-finding"); ok || err != nil {
		t.Errorf("an unknown finding: ok %v, %v", ok, err)
	}
}

// A device whose line has two blocks (no release clears every CVE) is one step: every open finding of the line is listed under the
// same step release, as By device and Home list it, and the finding whose own block is the other one keeps that block as its rest.
func TestListedFixes_OneStepPerDeviceLine(t *testing.T) {
	t.Parallel()
	e := blockTargetWorld(t)
	all, err := e.svc.ListedFixes(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	steps, rest := map[string]map[string]bool{}, 0
	for _, b := range listedBlocks(t, e) {
		k := b.asset + "|" + b.software
		if steps[k] == nil {
			steps[k] = map[string]bool{}
		}
		for id, l := range all {
			fs, err := e.svc.Findings(t.Context(), b.asset)
			if err != nil {
				t.Fatal(err)
			}
			for _, f := range fs {
				if f.ID == id && f.SoftwareID == b.software && f.AssetID == b.asset {
					steps[k][l.Step] = true
					if l.Step != l.Key {
						rest++
					}
				}
			}
		}
	}
	for k, s := range steps {
		if len(s) != 1 {
			t.Errorf("%s is listed under %d steps %v, want 1", k, len(s), s)
		}
	}
	if rest == 0 {
		t.Error("no finding is the rest of a step: the two-block device is not in the world")
	}
	cards, err := e.svc.ByDevice(t.Context(), ListFilter{Device: "web-02"}, Page{Limit: 10})
	if err != nil || len(cards.Items) != 1 || len(cards.Items[0].Blocks) != 1 {
		t.Fatalf("web-02 By device: %+v %v", cards.Items, err)
	}
	b := cards.Items[0].Blocks[0]
	for _, f := range b.Findings {
		if l := all[f.ID]; l.Step != b.Fix.Key || l.StepFix.Version != *b.Fix.Version {
			t.Errorf("%s: step %s %s, By device's %s", f.ID, l.Step, l.StepFix.Version, b.Fix.Key)
		}
		if f.RestFix != nil && (all[f.ID].Key != f.RestFix.Key || all[f.ID].Key == all[f.ID].Step) {
			t.Errorf("%s: rest %s, listed block %s", f.ID, f.RestFix.Key, all[f.ID].Key)
		}
	}
}
