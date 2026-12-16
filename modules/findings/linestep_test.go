package findings

import (
	"database/sql"
	"testing"
)

// A distribution's package release compares in its own distribution's order: Red Hat's ("2.34-290.el9_9.2" is no Debian version), and
// one release written with and without its zero epoch is one release, so a RHEL line's fixes combine into one step.
func TestCompareFix_PackageReleasesOfEachDistribution(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"2.34-60.el9_2.7", "2.34-290.el9_9.2", -1},
		{"0:2.34-284.el9_8.4", "2.34-284.el9_8.4", 0},
		{"2:1.20.1-32.el9_9.2", "2:1.20.1-24.el9_7.3", 1},
		{"1:3.5.10-1.el9_9", "3.5.1-7.el9_7", 1},       // epoch 1 is after any epoch 0
		{"2.4.58-1ubuntu8.21", "2.4.58-1ubuntu8.4", 1}, // Debian's order
		{"3.5.10-r0", "3.5.9-r3", 1},                   // Alpine's
	} {
		got, ok := compareFix(FixDistroUpdate, "x|y", c.a, c.b)
		if !ok || got != c.want {
			t.Errorf("compareFix(%q, %q) = %d, %v; want %d, true", c.a, c.b, got, ok, c.want)
		}
	}
}

func groupOf(sw string, kind FixKind, version string, n int) lineGroup {
	fx := Fix{Kind: kind, Version: version}
	return lineGroup{Asset: "d", Software: sw, Product: "acme|thing", Key: FixKey("acme|thing", fx), Fix: fx, All: n, N: n, Urgency: 5}
}

// Fixes of one family combine whatever their kind: Windows' update to a build and its cumulative update to a later build are one block,
// the later one with its KB; a RHEL line's package releases are one block, named without the zero epoch.
func TestCombine_OneFamilyIsOneBlock(t *testing.T) {
	t.Parallel()
	win := []lineGroup{groupOf("s", FixUpdate, "10.0.26300.10248", 688), groupOf("s", FixOSUpdate, "10.0.26300.10251", 34)}
	win[1].Fix.Ref = "KB5070001"
	combine(win, nil)
	if win[0].Block != win[1].Block || win[0].BlockFix.Kind != FixOSUpdate || win[0].BlockFix.Version != "10.0.26300.10251" || win[0].BlockFix.Ref != "KB5070001" {
		t.Errorf("Windows: blocks %q %q, fix %+v", win[0].Block, win[1].Block, win[0].BlockFix)
	}
	rh := []lineGroup{groupOf("s", FixDistroUpdate, "0:2.34-284.el9_8.4", 4), groupOf("s", FixDistroUpdate, "2.34-60.el9_2.7", 1), groupOf("s", FixDistroUpdate, "2.34-290.el9_9.2", 2)}
	combine(rh, nil)
	for _, g := range rh {
		if g.Block != rh[0].Block || g.BlockFix.Version != "2.34-290.el9_9.2" {
			t.Errorf("RHEL: %s in block %q (%s)", g.Fix.Version, g.Block, g.BlockFix.Version)
		}
	}
}

// Every software line of a device is in one step, its main block: a distribution's package release before an upstream release (the
// package manager installs the package), a release before no fix named; the line's other blocks are the step's rest.
func TestAssignSteps_OneStepPerLine(t *testing.T) {
	t.Parallel()
	gs := []lineGroup{
		groupOf("httpd", FixUpdate, "2.4.69", 9), groupOf("httpd", FixDistroUpdate, "2.4.62-13.el9_9.10", 6), groupOf("httpd", FixUnknown, "", 2),
		groupOf("junos", FixUpdate, "23.2R2-S7.7", 121), groupOf("junos", FixUnknown, "", 160), groupOf("junos", FixUpdate, "15.1R7-S7", 1),
		groupOf("sudo", FixUnknown, "", 1), groupOf("sudo", FixNoneYet, "", 3),
	}
	gs[3].Product, gs[5].Product = "juniper|junos", "juniper|junos" // two trains no order joins: two blocks
	gs[3].Key, gs[5].Key = FixKey("juniper|junos", gs[3].Fix), FixKey("juniper|junos", gs[5].Fix)
	combine(gs, nil)
	assignSteps(gs)
	want := map[string]string{"httpd": "2.4.62-13.el9_9.10", "junos": "23.2R2-S7.7", "sudo": ""}
	wantKind := map[string]FixKind{"httpd": FixDistroUpdate, "junos": FixUpdate, "sudo": FixNoneYet}
	for _, g := range gs {
		if g.StepFix.Version != want[g.Software] || g.StepFix.Kind != wantKind[g.Software] {
			t.Errorf("%s %s %s: step %+v, want %s %s", g.Software, g.Fix.Kind, g.Fix.Version, g.StepFix, wantKind[g.Software], want[g.Software])
		}
		if (g.Step == g.Block) != (g.BlockFix == g.StepFix) {
			t.Errorf("%s %s: step %q, own block %q", g.Software, g.Fix.Version, g.Step, g.Block)
		}
	}
}

// Inside one urgency layer By fix lists the step with the worst severity first, before the one with the most findings.
func TestByFix_WorstSeverityFirstInsideALayer(t *testing.T) {
	e := modelEnv(t)
	fixes, err := e.svc.ByFix(t.Context(), ListFilter{}, Page{Limit: PageMax})
	if err != nil {
		t.Fatal(err)
	}
	rank := func(s SeverityCounts) int {
		switch {
		case s.Critical > 0:
			return 4
		case s.High > 0:
			return 3
		case s.Medium > 0:
			return 2
		case s.Low > 0:
			return 1
		case s.None > 0:
			return 0
		}
		return -1
	}
	compared := 0
	for i := 1; i < len(fixes.Items); i++ {
		a, b := fixes.Items[i-1], fixes.Items[i]
		if a.Status != b.Status {
			continue
		}
		compared++
		if rank(a.Severity) < rank(b.Severity) {
			t.Errorf("%s (%s) before %s (%s) in layer %s", a.Fix.Key, a.Status, b.Fix.Key, b.Status, a.Status)
		}
	}
	if compared == 0 {
		t.Log("no two steps share a layer in the fixture")
	}
}

// A step is as urgent as what its release fixes: an exploited CVE of its rest (no fix yet) never makes the update read "Exploited,
// because of" that CVE, nor count among Home's fixes for exploited vulnerabilities. The Exploited tab, which selects only that CVE, still
// lists the step, then from its rest.
func TestByFix_TheRestNeverGivesTheStepItsStatus(t *testing.T) {
	e := modelEnv(t)
	ctx := t.Context()
	if err := e.db.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE fnd_finding SET urgency = 2 WHERE id = 'f-f4'`) // Java 21's no-fix-yet CVE, exploited
		return err
	}); err != nil {
		t.Fatal(err)
	}
	java21 := func(f ListFilter) *FixCardJS {
		fx, err := e.svc.ByFix(ctx, f, Page{Limit: PageMax})
		if err != nil {
			t.Fatal(err)
		}
		for i, c := range fx.Items {
			if ptrOr(c.Fix.Version) == "21.0.8" {
				return &fx.Items[i]
			}
		}
		return nil
	}
	c := java21(ListFilter{})
	if c == nil || c.Status == CodeExploited || c.Cause != "CVE-2026-2001" || c.Findings != 2 {
		t.Fatalf("Java 21 step: %+v, want the status and cause of CVE-2026-2001 (what 21.0.8 fixes), 2 findings", c)
	}
	if c = java21(ListFilter{Layers: []int{UrgencyExploited}}); c == nil || c.Status != CodeExploited || c.Cause != "CVE-2026-2002" {
		t.Errorf("Exploited tab: %+v, want the step listed with its exploited rest", c)
	}
	gs, err := e.svc.lineGroups(ctx, ListFilter{})
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range gs {
		if g.Software == "s-j21" && g.Step != g.Block && g.StepFix.Version != "21.0.8" {
			t.Errorf("Java 21's rest is under %q", g.Step)
		}
	}
}

// The step a line is listed under does not change with the tab: groups tied on findings are told apart by the urgency of all their
// findings, not by what the list selects.
func TestAssignSteps_TheSameStepOnEveryTab(t *testing.T) {
	t.Parallel()
	for _, selected := range [][2]int{{0, 3}, {5, 0}, {5, 3}} {
		pub, pro := groupOf("s", FixDistroUpdate, "1.2-1", 2), groupOf("s", FixDistroUpdate, "1.2-2", 2)
		pro.Fix.Channel = ChannelUbuntuPro
		pro.Key = FixKey("acme|thing", pro.Fix)
		pub.UAll, pro.UAll = 5, 3
		pub.Urgency, pro.Urgency = selected[0], selected[1]
		gs := []lineGroup{pub, pro}
		combine(gs, nil)
		assignSteps(gs)
		if gs[0].Step != gs[1].Block {
			t.Errorf("selected urgencies %v: step %q, want the Ubuntu Pro block (more urgent findings)", selected, gs[0].Step)
		}
	}
}
