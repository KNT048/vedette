package feeds

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/events"
)

// A new box: the first distribution pull comes before any device's package is known, so it keeps the exploited-list CVEs alone. The
// Feeds page calls that state an error as soon as packages are known, and the next check (not a day later, not after the 6-hour
// floor) pulls the whole file again, keeping the rows of every CVE for the devices' packages (whatever the catalogue holds); findings' match pass, their one reader, runs at once (Catalogue).
func TestDistroPullRunsAgainWhenPackagesAppear(t *testing.T) {
	t.Parallel()
	e, o := pullEnv(t)
	e.only(debianTrackerFeedID)
	e.mirror(debianTrackerFeedID, o.url("/tracker.json"))
	o.body("/tracker.json", `"v1"`, debianTierJSON)
	var got []RangesUpdatedEvent
	e.svc.Events = publishFunc(func(ev events.Event) {
		if r, ok := ev.Data.(RangesUpdatedEvent); ok {
			got = append(got, r)
		}
	})
	e.loadKEV()
	inv := &distroInv{}
	e.svc.Inventory = inv
	if err := e.svc.Fetch(t.Context(), debianTrackerFeedID); err != nil {
		t.Fatal(err)
	}
	if n := rowsOf(t, e.db, "feeds_distro_fix"); n != 2 || e.svc.distroBehind(t.Context(), e.feed(debianTrackerFeedID)) {
		t.Fatalf("no package yet: %d rows (want the CISA list's 2), behind %v", n, e.svc.distroBehind(t.Context(), e.feed(debianTrackerFeedID)))
	}
	if kept, _ := e.svc.st.distroKept(t.Context(), debianTrackerFeedID); !slices.Equal(kept, []string{"*"}) {
		t.Fatalf("kept for nothing is %v", kept)
	}
	if f := e.svc.live(t.Context(), e.feed(debianTrackerFeedID)); f.Status != "ok" {
		t.Fatalf("no package yet, nothing missing: %+v", f)
	}
	// an agent reports the packages a few minutes later
	e.setNow(e.clock().Add(5 * time.Minute))
	inv.got = map[string]map[string]bool{DistroDebian: {"sudo": true, "openssl": true}}
	inv.rel = map[string]map[string]bool{DistroDebian: {"12": true}}
	f := e.svc.live(t.Context(), e.feed(debianTrackerFeedID))
	if f.Status != "error" || f.Error == nil || !strings.Contains(*f.Error, distroPartialNote) {
		t.Fatalf("partly loaded: %+v", f)
	}
	if !e.svc.distroBehind(t.Context(), e.feed(debianTrackerFeedID)) {
		t.Fatal("not behind once packages are known")
	}
	got = nil
	if err := e.runPull(t.Context()); err != nil || o.count("/tracker.json") != 2 {
		t.Fatalf("the next check: %v, %d requests", err, o.count("/tracker.json"))
	}
	hits := o.all()
	if last := hits[len(hits)-1]; last.header.Get("If-None-Match") != "" {
		t.Fatalf("a conditional pull would keep the rows without the packages: %v", last.header)
	}
	// the CISA list's 2 rows, and of every CVE the packages the devices run, in every release Debian lists (the tracker is a
	// file of fixed and affected rows: DistroWant.EveryRelease): sudo's fix of CVE-2026-0001 in 12 and its "not affected" in 13, and
	// openssl's fix of CVE-2026-0002 (not curl, not glibc)
	var tier []string
	rows, err := e.db.Reader().QueryContext(t.Context(), `SELECT cve || '/' || release || '/' || package FROM feeds_distro_fix WHERE cve NOT IN ('CVE-2026-10001') ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		tier = append(tier, s)
	}
	_ = rows.Close()
	if !slices.Equal(tier, []string{"CVE-2026-0001/12/sudo", "CVE-2026-0001/13/sudo", "CVE-2026-0002/12/openssl"}) {
		t.Fatalf("tier rows %v", tier)
	}
	if len(got) != 1 || !got[0].Catalogue || len(got[0].CVEs) != 0 {
		t.Fatalf("events %+v, want one that runs findings' match pass", got)
	}
	if kept, _ := e.svc.st.distroKept(t.Context(), debianTrackerFeedID); !slices.Equal(kept, []string{"*", "@12", "openssl", "sudo"}) {
		t.Fatalf("kept %v", kept)
	}
	if f := e.svc.live(t.Context(), e.feed(debianTrackerFeedID)); f.Status != "ok" || e.svc.distroBehind(t.Context(), e.feed(debianTrackerFeedID)) {
		t.Fatalf("after the pull: %+v", f)
	}
	// a device moves to Debian 13: its release's rows are needed, after the 6-hour floor
	e.svc.Inventory.(*distroInv).rel[DistroDebian]["13"] = true
	if e.svc.distroBehind(t.Context(), e.feed(debianTrackerFeedID)) {
		t.Fatal("a new release within 6 hours of the last pull")
	}
	e.setNow(e.clock().Add(7 * time.Hour))
	if !e.svc.distroBehind(t.Context(), e.feed(debianTrackerFeedID)) {
		t.Fatal("not behind after a new release")
	}
}
