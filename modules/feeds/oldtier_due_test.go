package feeds

import (
	"bytes"
	"context"
	"database/sql"
	"net/http"
	"slices"
	"testing"
	"time"
)

// A box updated from a release without the old tier: its CVE records were read by the earlier release (the whole list done, the feed
// in its back-off after a failed pull), no fill was ever made. The first pass that hands what the devices run (ReachMoved) asks for the
// CVE Program's pull at once: that pull starts the fill and stores the older record of the device's product, instead of the fill
// waiting for the feed's next due pull. A second pass does not ask again.
func TestOldTier_AnUpdatedBoxStartsTheFillAfterTheFirstPass(t *testing.T) {
	t.Parallel()
	e, o, _ := recordEnv(t, true)
	ctx := t.Context()
	now := time.Date(2026, 11, 21, 10, 0, 0, 0, time.UTC)
	e.setNow(now)
	published := now.AddDate(-3, 0, 0).Format(time.DateOnly)
	o.serve(wholePath("2026-11-20"), func(w http.ResponseWriter, r *http.Request) {
		http.ServeContent(w, r, "a.zip", time.Time{}, bytes.NewReader(dailyArchive(t, map[string][]byte{
			"cves/2023/9xxx/CVE-2023-9001.json": recordJSON("CVE-2023-9001", published, `{"vendor":"acme","product":"box","versions":[{"version":"1.0","lessThan":"1.4","status":"affected"}]}`),
		})))
	})
	write(t, e.db, func(tx *sql.Tx) error {
		for _, q := range []string{
			`UPDATE feeds_source SET enabled = 1 WHERE id = 'nvd-recent'`, // the fill reads both lists: both feeds are on
			`UPDATE feeds_cve SET record_at = '2026-11-21T09:00:00.000Z'`, // every listed CVE's record read: nothing due by ID
			`UPDATE feeds_source SET last_success = '2026-11-21T07:00:00.000Z', last_fetch = '2026-11-21T09:59:00.000Z', failures = 2,
				status = 'error' WHERE id = 'cve-org'`, // the earlier release's last good pull, then failures: in its back-off
		} {
			if _, err := tx.ExecContext(ctx, q); err != nil {
				return err
			}
		}
		return saveNVDCursor(ctx, tx, selectorRecord, recentCursor{URL: recordCursorURL(o.url("/repo")), Mode: modeDone,
			From: time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC), To: now, Until: now})
	})
	e.svc.Reach = func(context.Context) (Reach, bool, error) {
		return Reach{Keep: acmeOnly, Products: []string{"acme:box"}}, true, nil
	}
	w := &wakes{}
	e.svc.Wake = w.wake
	due := func() bool {
		t.Helper()
		src, err := e.svc.st.source(ctx, cveOrgFeedID)
		if err != nil {
			t.Fatal(err)
		}
		return e.svc.dueNow(ctx, src, e.clock(), nil, nil).due
	}
	if due() {
		t.Fatal("setup: the CVE records are due before the pass")
	}

	e.svc.ReachMoved(ctx) // the first pass after the update handed what the devices run
	if !due() || !slices.Equal(w.all(), []string{JobPullHeavy}) {
		t.Fatalf("after the first pass: due %v, woke %v; want the CVE records due now and the heavy lane woken", due(), w.all())
	}
	if err := e.svc.Fetch(ctx, cveOrgFeedID); err != nil {
		t.Fatal(err)
	}
	if phase, err := e.svc.st.oldTierPhase(ctx); err != nil || phase != modeWalk {
		t.Fatalf("the fill's phase after the pull %q %v, want the CVE Program's list read and NVD's copy next", phase, err)
	}
	if !hasCVE(t, e.db, "CVE-2023-9001") || count(t, e.db, `SELECT count(*) FROM feeds_cve_old WHERE cve = 'CVE-2023-9001'`) != 1 {
		t.Fatal("the older record of the device's product was not kept")
	}
	if wholeReads(o) != 1 {
		t.Fatalf("%d reads of the whole list, want 1", wholeReads(o))
	}
	e.svc.ReachMoved(ctx) // the next pass: the fill is under way, nothing more is asked
	if _, asked := e.svc.requestFor(cveOrgFeedID); asked || len(w.all()) != 1 {
		t.Fatalf("a pass during the fill asked again: request %v, wakes %v", asked, w.all())
	}
}

// Nothing is asked when no fill is owed (no pass counted every device, or a feed the fill reads is off), and once asked, a pass within
// oldTierAskAgain does not ask again: a pull that failed keeps its back-off.
func TestOldTier_ReachMovedAsksOnlyWhenOwed(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	w := &wakes{}
	e.svc.Wake = w.wake
	asked := func() bool { _, ok := e.svc.requestFor(cveOrgFeedID); return ok }
	e.only(cveOrgFeedID, recentFeedID)
	e.svc.Reach = func(context.Context) (Reach, bool, error) { return Reach{}, false, nil }
	e.svc.ReachMoved(ctx)
	if asked() {
		t.Fatal("asked before a pass counted every device")
	}
	e.svc.Reach = func(context.Context) (Reach, bool, error) {
		return Reach{Keep: acmeOnly, Products: []string{"acme:box"}}, true, nil
	}
	e.only(cveOrgFeedID)
	e.svc.ReachMoved(ctx)
	if asked() {
		t.Fatal("asked while nvd-recent, which the fill reads, is off")
	}
	e.only(cveOrgFeedID, recentFeedID)
	e.svc.ReachMoved(ctx)
	if !asked() {
		t.Fatal("a fill never made was not asked for")
	}
	n := len(w.all())                                  // the switches woke the lanes too
	e.svc.clearRequest(cveOrgFeedID, e.clock(), false) // the pull ran and failed
	e.setNow(e.clock().Add(time.Hour))
	e.svc.ReachMoved(ctx)
	if asked() || len(w.all()) != n {
		t.Fatalf("asked again an hour later: wakes %v", w.all())
	}
	e.setNow(e.clock().Add(oldTierAskAgain))
	e.svc.ReachMoved(ctx)
	if !asked() || len(w.all()) != n+1 {
		t.Fatalf("not asked again after %v: wakes %v", oldTierAskAgain, w.all())
	}
}
