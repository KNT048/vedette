package findings

import (
	"slices"
	"testing"

	"github.com/knt048/vedette/core/communityfeed"
	"github.com/knt048/vedette/core/namemap"
)

// A name leaves the box only when nothing placed it, the catalogue has something like it and it cannot say who runs the box.
func TestStuckNames_OnlyWhatNothingPlacedAndNothingThatNamesTheOwner(t *testing.T) {
	t.Parallel()
	e, _, fi := identityWorld(t)
	stuck := func() []communityfeed.StuckName {
		t.Helper()
		got, ready, err := e.svc.StuckNames(t.Context())
		if err != nil || ready != e.svc.sharedIDs.current().listedLoaded {
			t.Fatal(err)
		}
		return got
	}
	if got := stuck(); got != nil {
		t.Fatalf("before the placed names are loaded: %v", got)
	}
	e.svc.SetNameMap(t.Context(), "", nil)
	got := stuck()
	want := communityfeed.StuckName{Publisher: "acme software", Name: "widget studio player", Why: communityfeed.StuckNoProduct}
	if len(got) != 1 || got[0] != want { // "Zyxo Orbital Notes" has no product like it: nobody could place it
		t.Fatalf("stuck names %+v, want %+v", got, want)
	}
	for _, private := range [][]string{{"Widget"}, {"admin@acme.example"}, {"Ana Studio"}} {
		fi.private = private
		if got := stuck(); len(got) != 0 {
			t.Errorf("with %q of the box's own: %v was offered", private, got)
		}
	}
	fi.private = nil
	// a computer that did not report since its browser's sites are left out of the list still has them stored
	pc := e.inv.match["pc-01"]
	kept := pc.Software
	pc.Software = []Software{{ID: "sw-site", Display: "Widget Studio", Vendor: "widgets", Product: "Widget Studio", Version: "1.0.0.0", Source: "agent"}}
	pair := e.inv.match["pc-02"]
	pair.Software = nil
	e.inv.match["pc-01"], e.inv.match["pc-02"] = pc, pair
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := stuck(); len(got) != 0 {
		t.Errorf("the title and the host of a web site were offered: %v", got)
	}
	pc.Software[0].Version = "7.2"
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := stuck(); len(got) != 1 {
		t.Errorf("the program of that name was not offered: %v", got)
	}
	for _, source := range []string{"manual", "snmp"} { // a name a person typed, or a device says of itself
		pc.Software[0].Source = source
		if _, err := e.svc.Reconcile(t.Context()); err != nil {
			t.Fatal(err)
		}
		if got := stuck(); len(got) != 0 {
			t.Errorf("a name from %s was offered: %v", source, got)
		}
	}
	pair.Software = []Software{pc.Software[0]} // the same name, listed by the agent of a later device
	pair.Software[0].ID, pair.Software[0].Source = "sw-agent", "agent"
	e.inv.match["pc-02"] = pair
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := stuck(); len(got) != 1 {
		t.Errorf("a name an agent lists too was not offered: %v", got)
	}
	pc.Software, pair.Software = kept, nil
	e.inv.match["pc-01"], e.inv.match["pc-02"] = pc, pair
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	e.svc.SetNameMap(t.Context(), "2026.12.29.1", placed(namemap.FitFamily))
	if got := stuck(); len(got) != 0 {
		t.Errorf("a placed name was offered: %v", got)
	}
}

func TestNamesLeak(t *testing.T) {
	t.Parallel()
	scrub, own := newScrubber(nil, nil), ownWords([]string{"minh.tran@vuonxanh.example", "PC-KETOAN.vuonxanh.lan"}, nil)
	for _, raw := range []string{`C:\Tools\sync`, "sync for john@doe.org", "printer 10.1.2.3", "agent {3f2504e0-4f89-11d3}", "/opt/x"} {
		if !namesLeak(scrub, own, nameKey{"acme", "sync"}, raw) {
			t.Errorf("%q passed", raw)
		}
	}
	for _, name := range []string{"vuonxanh payroll", "tran tools"} {
		if !namesLeak(scrub, own, nameKey{"acme", name}) {
			t.Errorf("%q passed", name)
		}
	}
	if namesLeak(scrub, own, nameKey{"rarlab", "winrar"}, "RARLAB", "WinRAR 7.0 (64-bit)") {
		t.Error("a public name was held back")
	}
}

// A program of a known product whose version cannot be compared sends the product's public name, never its own; and nothing at all
// when its own name may say who runs the box.
func TestStuckNames_AKnownProductSendsItsPublicName(t *testing.T) {
	t.Parallel()
	e, _, _ := identityWorld(t)
	e.svc.SetNameMap(t.Context(), "", nil)
	counted := e.svc.covers.m["pc-01"]
	defer e.svc.covers.set("pc-01", counted) // the test stands a made-up pass in its place
	stuckWith := func(display string) []communityfeed.StuckName {
		t.Helper()
		sw := Software{ID: "sw-x", Display: display, Vendor: "Acme Software", Product: display, Version: "build seven", Source: "agent"}
		dm := &devMatch{sws: []Software{sw}, infos: []swInfo{{given: true, ver: sw.Version}}, vulns: e.feeds.vulns}
		e.svc.covers.set("pc-01", deviceCover{stuck: stuckOf(dm, map[string]pairState{
			cveWidgetIn + "\x1f" + sw.ID: {gateCause: string(CauseVersionUnreadable)},
		})})
		got, _, err := e.svc.StuckNames(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return slices.DeleteFunc(got, func(n communityfeed.StuckName) bool { return n.Why != communityfeed.StuckVersion })
	}
	got := stuckWith("Widget Studio Player Ketoan Edition")
	want := communityfeed.StuckName{Publisher: "acme", Name: "widget studio", Why: communityfeed.StuckVersion, CVE: cveWidgetIn,
		Shape: communityfeed.ShapeNone}
	if len(got) != 1 || got[0] != want {
		t.Errorf("sent %+v, want %+v", got, want)
	}
	for _, leaking := range []string{"Widget Studio Player - jdoe@clientco.com", `Widget Studio Player C:\Users\jdoe\kho`} {
		if got := stuckWith(leaking); len(got) != 0 {
			t.Errorf("%q sent %+v", leaking, got)
		}
	}
}
