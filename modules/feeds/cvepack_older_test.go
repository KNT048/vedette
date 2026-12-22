package feeds

import (
	"context"
	"database/sql"
	"fmt"
	"testing"
	"time"
)

func acmeKeep(product string) Reach {
	return Reach{Products: []string{"acme:" + product, "rule:names-1"}, Keep: func(v, p string, _ bool) bool { return v == "acme" && p == product }}
}

func (b *packBox) older(r Reach, want OlderState) {
	b.t.Helper()
	got, err := b.svc.OlderFor(b.t.Context(), r)
	if err != nil || got != want {
		b.t.Fatalf("OlderFor %v: %q %v, want %q", r.Products, got, err, want)
	}
}

// loadedPackBox is a box that imported the pack and caught up.
func loadedPackBox(t *testing.T) *packBox {
	t.Helper()
	b := newPackBox(t)
	b.lane(b.svc.RunPull)
	b.job()
	b.lane(b.svc.RunPullHeavy)
	if d := loadState(t, b.svc.st, b.clock()); !d.Ready() {
		t.Fatalf("setup: %+v", d)
	}
	return b
}

// The first device of a product: its older CVEs come from the older part, by either source's word, whole; the download was made ahead;
// what NVD changed since the pack's day is applied though the daily update passed it by; a prune right after keeps them; a second
// product reads the same file.
func TestPackOlder_ADevicesProducts(t *testing.T) {
	t.Parallel()
	b := loadedPackBox(t)
	m := b.publish(packNow, nil)
	if b.partHits(m, 1) != 1 {
		t.Fatalf("the older part was downloaded %d times ahead", b.partHits(m, 1))
	}
	b.nvd["CVE-2022-5001"] = packOld("CVE-2022-5001", "box", "7.7", packNow.Add(-2*time.Hour)) // changed after the pack
	b.setNow(packNow.Add(3 * time.Hour))
	if err := b.svc.Fetch(t.Context(), recentFeedID); err != nil { // the daily update passes it by
		t.Fatal(err)
	}
	if hasCVE(t, b.db, "CVE-2022-5001") {
		t.Fatal("setup: the daily update stored a CVE of no device")
	}
	b.older(acmeKeep("box"), OlderLoading)
	b.older(acmeKeep("box"), OlderLoading)
	b.job()
	b.older(acmeKeep("box"), OlderReady)
	if b.told != 1 {
		t.Fatalf("findings was told %d times", b.told)
	}
	if count(t, b.db, `SELECT count(*) FROM feeds_cve_range WHERE cve = 'CVE-2022-5001' AND origin = 'nvd' AND end_excl = '7.7'`) != 1 {
		t.Fatal("the older record stayed as the pack had it")
	}
	for _, cve := range []string{"CVE-2022-5001", "CVE-2022-5003"} { // one admitted by NVD's word, one by its record's: both records of each
		if count(t, b.db, `SELECT count(*) FROM feeds_cve WHERE cve = '`+cve+`' AND nvd_at IS NOT NULL AND record_at IS NOT NULL`) != 1 {
			t.Fatalf("%s misses a record", cve)
		}
	}
	if hasCVE(t, b.db, "CVE-2022-5002") {
		t.Fatal("another product's CVE was stored")
	}
	if owed, err := b.svc.recordsOwed(t.Context(), b.o.url("/repo")); err != nil || !owed {
		t.Fatalf("the CVE Program's changes since the pack are not owed: %v", err)
	}
	b.svc.Reach = func(context.Context) (Reach, bool, error) { r := acmeKeep("box"); return r, true, nil } // a pass that counted none of them
	if err := b.svc.prune(t.Context(), b.clock(), nil); err != nil {
		t.Fatal(err)
	}
	if !hasCVE(t, b.db, "CVE-2022-5001") || !hasCVE(t, b.db, "CVE-2022-5003") {
		t.Fatal("the prune after the load dropped what it brought")
	}
	if on, err := b.svc.OldTierLoading(t.Context()); err != nil || on {
		t.Fatalf("still loading: %v", err)
	}

	b.older(acmeKeep("gadget"), OlderLoading)
	b.job()
	b.older(acmeKeep("gadget"), OlderReady)
	b.older(acmeKeep("box"), OlderReady)
	if !hasCVE(t, b.db, "CVE-2022-5002") || b.partHits(m, 1) != 1 {
		t.Fatalf("the second product: %d downloads", b.partHits(m, 1))
	}
	if wholeReads(b.o) != 0 {
		t.Fatal("a whole list was read")
	}
}

// A pass over no device starts, ends and marks nothing, with the pack or without it.
func TestPackOlder_NoProductIsNoLoad(t *testing.T) {
	t.Parallel()
	b := loadedPackBox(t)
	none := Reach{Products: []string{"rule:names-1"}, Keep: func(string, string, bool) bool { return false }}
	b.svc.Reach = func(context.Context) (Reach, bool, error) { return none, true, nil }
	for _, verify := range []func(msg, sig []byte) error{packVerify, nil} {
		b.svc.VerifyRelease = verify
		b.older(none, OlderReady)
		b.svc.ReachMoved(t.Context())
		if owed, err := b.svc.oldTierOwed(t.Context(), b.clock()); err != nil || owed || b.svc.olderAsked() {
			t.Fatalf("a load is owed for no product: %v", err)
		}
		if on, err := b.svc.OldTierLoading(t.Context()); err != nil || on {
			t.Fatalf("loading for no product: %v", err)
		}
	}
	if rowsOf(t, b.db, "feeds_old_scope") != 0 || b.cursor(selectorOldTier).Mode != "" {
		t.Fatal("a load of no product was marked")
	}
}

// NVD out of reach: the devices get the pack's data after a bounded wait, and NVD's changes stay owed until a later run reads them, which
// tells findings again.
func TestPackOlder_NVDUnreachable(t *testing.T) {
	t.Parallel()
	b := loadedPackBox(t)
	b.nvd["CVE-2022-5001"] = packOld("CVE-2022-5001", "box", "7.7", packNow.Add(-2*time.Hour))
	b.down = true
	b.older(acmeKeep("box"), OlderLoading)
	b.job()
	b.older(acmeKeep("box"), OlderReady)
	if b.told != 1 || b.cursor(selectorPackNVD).Mode != modeUpdate {
		t.Fatalf("told %d times, NVD's changes %+v", b.told, b.cursor(selectorPackNVD))
	}
	b.down = false
	b.setNow(packNow.Add(20 * time.Hour)) // a day of silence: asked up to now, from the pack's day
	b.job()
	if b.told != 2 || b.cursor(selectorPackNVD).Mode != modeDone ||
		count(t, b.db, `SELECT count(*) FROM feeds_cve_range WHERE cve = 'CVE-2022-5001' AND end_excl = '7.7'`) != 1 {
		t.Fatalf("told %d times, NVD's changes %+v", b.told, b.cursor(selectorPackNVD))
	}
}

// A kept pack older than packKeep is not read when a newer one is published, and is when there is none.
func TestPackOlder_NewestPackAfterThreeDays(t *testing.T) {
	t.Parallel()
	b := loadedPackBox(t)
	first := b.publish(packNow, nil)
	b.setNow(packNow.Add(packKeep + 24*time.Hour))
	b.older(acmeKeep("box"), OlderLoading)
	b.job()
	b.older(acmeKeep("box"), OlderReady)
	if b.partHits(first, 1) != 1 {
		t.Fatalf("the same pack was downloaded %d times", b.partHits(first, 1))
	}
	next := b.publish(b.clock(), nil)
	b.older(acmeKeep("gadget"), OlderLoading)
	b.job()
	b.older(acmeKeep("gadget"), OlderReady)
	if b.partHits(next, 1) != 1 {
		t.Fatalf("the newer pack was downloaded %d times", b.partHits(next, 1))
	}
	b.publish(packNow, nil) // an older pack served again
	b.setNow(b.clock().Add(packKeep + 24*time.Hour))
	b.older(acmeKeep("thirdname"), OlderLoading)
	b.job()
	if c := b.cursor(selectorPackOlder); c.URL != packURL(PackOlder, next.Version) {
		t.Fatalf("read %s", c.URL)
	}
}

// An older box, whose data never came with a pack, reads a new product from it too, and falls back to the whole lists when there is
// none: OlderFor says so, and the fill is asked for as before.
func TestPackOlder_AnyBoxAndTheFallback(t *testing.T) {
	t.Parallel()
	b := newPackBox(t)
	day := packNow.Truncate(24 * time.Hour)
	write(t, b.db, func(tx *sql.Tx) error {
		for sel, c := range map[string]recentCursor{
			selectorRecent: {URL: b.o.url("/nvd"), Mode: modeDone, From: packNow, To: packNow, Until: packNow},
			selectorRecord: {URL: recordCursorURL(b.o.url("/repo")), Mode: modeDone, From: day, To: packNow, Until: packNow},
		} {
			if err := saveNVDCursor(t.Context(), tx, sel, c); err != nil {
				return err
			}
		}
		return nil
	})
	reach := acmeKeep("box")
	b.svc.Reach = func(context.Context) (Reach, bool, error) { return reach, true, nil }
	b.svc.ReachMoved(t.Context())
	if _, asked := b.svc.requestFor(cveOrgFeedID); asked {
		t.Fatal("a whole list was asked for with a pack to read")
	}
	b.job()
	if !hasCVE(t, b.db, "CVE-2022-5001") {
		t.Fatal("the pass's product was not loaded")
	}
	b.older(reach, OlderReady)
	if owed, err := b.svc.oldTierOwed(t.Context(), b.clock()); err != nil || owed {
		t.Fatalf("a fill is owed after the load: %v", err)
	}

	b.srv.manifest = nil
	b.svc.packClean()
	reach = Reach{Products: []string{"acme:box", "acme:gadget", "rule:names-1"}, Keep: func(v, _ string, _ bool) bool { return v == "acme" }}
	b.svc.ReachMoved(t.Context())
	b.job()
	b.older(acmeKeep("gadget"), OlderUnavailable)
	if _, asked := b.svc.requestFor(cveOrgFeedID); !asked {
		t.Fatal("no fill of the whole lists was asked for when the pack could not be read")
	}
	b.setNow(b.clock().Add(packRetry))
	b.older(acmeKeep("gadget"), OlderLoading) // tried again
	b.setNow(b.clock().Add(packOlderWait))
	b.older(acmeKeep("gadget"), OlderUnavailable) // and no device waits for it for long
}

// CVEs a public list names after the import, older than the window and without a record, come from the older part, not one by one from
// NVD or from a walk over its whole set.
func TestPackOlder_NamedCVEs(t *testing.T) {
	t.Parallel()
	b := loadedPackBox(t)
	write(t, b.db, func(tx *sql.Tx) error {
		sigs := []publicSignal{}
		for i := range missingPerPull {
			sigs = append(sigs, publicSignal{CVE: fmt.Sprintf("CVE-2019-%04d", 1000+i), Date: packNow.AddDate(0, 0, -3), Detail: `{"entries":1}`})
		}
		sigs = append(sigs, publicSignal{CVE: "CVE-2022-5002", Date: packNow.AddDate(0, 0, -3), Detail: `{"entries":1}`})
		return applyPublicSignals(t.Context(), tx, packNow, exploitDBFeedID, sigs)
	})
	b.job()
	if count(t, b.db, `SELECT count(*) FROM feeds_cve WHERE cve = 'CVE-2022-5002' AND nvd_at IS NOT NULL AND record_at IS NOT NULL`) != 1 {
		t.Fatal("the named CVE has no record")
	}
	if rowsOf(t, b.db, "feeds_old_scope") != 0 || b.kinds("all")+b.kinds("id CVE-2022-5002")+b.kinds("id CVE-2019-1000") != 0 {
		t.Fatalf("scope %d rows, NVD asked %v", rowsOf(t, b.db, "feeds_old_scope"), b.asked)
	}
	at := b.cursor(selectorPackOlder).From
	b.setNow(packNow.Add(2 * packNamedAgain))
	b.job()
	if !b.cursor(selectorPackOlder).From.Equal(at) {
		t.Fatal("read again for the CVEs the pack does not hold")
	}
}

// A product no device has run for a week leaves the scope with its CVEs, so it is loaded again when it comes back.
func TestOldScope_FollowsTheDevices(t *testing.T) {
	t.Parallel()
	db := migratedDB(t)
	sqlDo(t, db, `INSERT INTO feeds_old_scope (name, filled_at) VALUES ('acme:box', '2026-11-01T00:00:00.000Z'), ('acme:gone', '2026-12-17T00:00:00.000Z'), ('rule:names-1', '2026-11-01T00:00:00.000Z')`)
	names := func() int { return rowsOf(t, db, "feeds_old_scope") }
	prune(t, db, oldNow, pruneReach{tier: true, ok: true, products: []string{"acme:box"}})
	if names() != 3 {
		t.Fatalf("%d names after a day without one", names())
	}
	prune(t, db, oldNow.Add(6*24*time.Hour+time.Hour), pruneReach{tier: true, ok: true, products: []string{"acme:box"}})
	if names() != 2 || count(t, db, `SELECT count(*) FROM feeds_old_scope WHERE name = 'acme:gone'`) != 0 {
		t.Fatalf("%d names after a week without one", names())
	}
}
