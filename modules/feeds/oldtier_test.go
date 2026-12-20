package feeds

import (
	"context"
	"database/sql"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/store"
)

var oldNow = time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

// acmeOnly keeps the one product the test devices run.
func acmeOnly(vendor, product string, _ bool) bool { return vendor == "acme" && product == "box" }

func oldRecord(cve string, published time.Time, vendor, product string) NVDRecord {
	return NVDRecord{CVE: cve, Published: published, LastModified: published, Status: "Analyzed",
		Affected: []AffectedRow{{CPE: "cpe:2.3:a:" + vendor + ":" + product + ":*:*:*:*:*:*:*:*", EndExcl: "2.0"}}}
}

// storeOld writes records as an NVD pull of the old tier does: the retention rule of now, the tier's admission on.
func storeOld(t *testing.T, db *store.DB, now time.Time, keep func(string, string, bool) bool, recs ...NVDRecord) {
	t.Helper()
	if err := db.Write(t.Context(), func(tx *sql.Tx) error {
		ret, err := retentionOf(t.Context(), tx, now, nil)
		if err != nil {
			return err
		}
		ret.old = oldAdmit{keep: keep, floor: now.AddDate(-oldFloorYears, 0, 0), cutoff: now.AddDate(0, 0, -windowDays)}
		_, err = writeNVDRecords(t.Context(), tx, recs, ret, now)
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

func hasCVE(t *testing.T, db *store.DB, cve string) bool {
	t.Helper()
	var n int
	if err := db.Reader().QueryRowContext(t.Context(), `SELECT count(*) FROM feeds_cve WHERE cve = ?`, cve).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n == 1
}

func prune(t *testing.T, db *store.DB, now time.Time, r pruneReach) {
	t.Helper()
	if err := db.Write(t.Context(), func(tx *sql.Tx) error { return pruneCatalogueTier(t.Context(), tx, now, nil, r) }); err != nil {
		t.Fatal(err)
	}
}

// A pass that counted an older CVE keeps it for a week: a prune that finds it unreached 6 days later keeps it, one 8 days later drops it.
func TestOldTier_PruneKeepsReachedForSevenDays(t *testing.T) {
	t.Parallel()
	db := migratedDB(t)
	storeOld(t, db, oldNow, acmeOnly, oldRecord("CVE-2024-1001", oldNow.AddDate(-2, 0, 0), "acme", "box"))
	if !hasCVE(t, db, "CVE-2024-1001") {
		t.Fatal("the fill did not keep the older CVE of the devices' product")
	}
	prune(t, db, oldNow.Add(time.Hour), pruneReach{tier: true, ok: true, cves: []string{"CVE-2024-1001"}})
	prune(t, db, oldNow.Add(6*24*time.Hour), pruneReach{tier: true, ok: true})
	if !hasCVE(t, db, "CVE-2024-1001") {
		t.Fatal("dropped 6 days after the pass that reached it")
	}
	prune(t, db, oldNow.Add(9*24*time.Hour), pruneReach{tier: true, ok: true})
	if hasCVE(t, db, "CVE-2024-1001") {
		t.Fatal("kept 8 days after the pass that reached it")
	}
	if n := count(t, db, `SELECT count(*) FROM feeds_cve_old`); n != 0 {
		t.Fatalf("%d tier rows left after the CVE went", n)
	}
}

// Until a pass has counted every device since the box started, nothing outside the window is dropped (the tier's CVEs are not known
// to be unreached yet); a box with no pass hook prunes as it always did.
func TestOldTier_NotReachedYetDefersPrune(t *testing.T) {
	t.Parallel()
	db := migratedDB(t)
	storeOld(t, db, oldNow, acmeOnly, oldRecord("CVE-2024-1002", oldNow.AddDate(-2, 0, 0), "acme", "box"))
	prune(t, db, oldNow.Add(time.Hour), pruneReach{tier: true, ok: true, cves: []string{"CVE-2024-1002"}})
	// an outside CVE nothing keeps (written whole, as a test does)
	write(t, db, func(tx *sql.Tx) error {
		_, err := writeNVDRecords(t.Context(), tx, []NVDRecord{oldRecord("CVE-2024-1003", oldNow.AddDate(-2, 0, 0), "other", "thing")}, retention{all: true}, oldNow)
		return err
	})
	prune(t, db, oldNow.Add(30*24*time.Hour), pruneReach{tier: true, ok: false})
	for _, c := range []string{"CVE-2024-1002", "CVE-2024-1003"} {
		if !hasCVE(t, db, c) {
			t.Fatalf("%s dropped before a pass counted every device", c)
		}
	}
	prune(t, db, oldNow.Add(30*24*time.Hour), pruneReach{tier: true, ok: true})
	if hasCVE(t, db, "CVE-2024-1002") || hasCVE(t, db, "CVE-2024-1003") {
		t.Fatal("older CVEs nothing reaches stay after a pass counted every device")
	}
	// no hook: the old rule
	write(t, db, func(tx *sql.Tx) error {
		_, err := writeNVDRecords(t.Context(), tx, []NVDRecord{oldRecord("CVE-2024-1004", oldNow.AddDate(-2, 0, 0), "other", "thing")}, retention{all: true}, oldNow)
		return err
	})
	prune(t, db, oldNow, pruneReach{})
	if hasCVE(t, db, "CVE-2024-1004") {
		t.Fatal("a box without the tier keeps an older CVE")
	}
}

// A CVE published more than ten years ago is never kept for the devices, however often a pass reaches it, and one inside the floor is.
func TestOldTier_TenYearFloor(t *testing.T) {
	t.Parallel()
	db := migratedDB(t)
	storeOld(t, db, oldNow, acmeOnly,
		oldRecord("CVE-2016-2001", oldNow.AddDate(-11, 0, 0), "acme", "box"),
		oldRecord("CVE-2018-2002", oldNow.AddDate(-9, 0, 0), "acme", "box"))
	if hasCVE(t, db, "CVE-2016-2001") {
		t.Fatal("the fill kept a CVE older than ten years")
	}
	if !hasCVE(t, db, "CVE-2018-2002") {
		t.Fatal("the fill dropped a CVE of nine years ago")
	}
	// a stored one that crosses the floor goes at the next prune
	write(t, db, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(t.Context(), `UPDATE feeds_cve SET published = ? WHERE cve = 'CVE-2018-2002'`, oldNow.AddDate(-11, 0, 0).Format("2006-01-02T15:04:05.000Z"))
		return err
	})
	prune(t, db, oldNow, pruneReach{tier: true, ok: true, cves: []string{"CVE-2018-2002"}})
	if hasCVE(t, db, "CVE-2018-2002") {
		t.Fatal("a CVE past the floor stays although a pass reached it")
	}
}

// The fill admits a record only for a product the devices run: another vendor's old CVE, and an old CVE of the same vendor's other
// product, are left out, for NVD's records and the CVE Program's alike.
func TestOldTier_FillAdmitsByProductOnly(t *testing.T) {
	t.Parallel()
	db := migratedDB(t)
	storeOld(t, db, oldNow, acmeOnly,
		oldRecord("CVE-2023-3001", oldNow.AddDate(-3, 0, 0), "acme", "box"),
		oldRecord("CVE-2023-3002", oldNow.AddDate(-3, 0, 0), "acme", "other"),
		oldRecord("CVE-2023-3003", oldNow.AddDate(-3, 0, 0), "elsewhere", "box"))
	if !hasCVE(t, db, "CVE-2023-3001") || hasCVE(t, db, "CVE-2023-3002") || hasCVE(t, db, "CVE-2023-3003") {
		t.Fatalf("admitted by product: %v %v %v", hasCVE(t, db, "CVE-2023-3001"), hasCVE(t, db, "CVE-2023-3002"), hasCVE(t, db, "CVE-2023-3003"))
	}
	if n := count(t, db, `SELECT count(*) FROM feeds_cve_old WHERE cve = 'CVE-2023-3001'`); n != 1 {
		t.Fatal("the admitted CVE is not noted in the tier")
	}
	// the CVE Program's records
	rec := func(cve, vendor, product string) CVERecord {
		return CVERecord{CVE: cve, State: RecordPublished, Published: oldNow.AddDate(-3, 0, 0), Updated: oldNow.AddDate(-3, 0, 0),
			Ranges: []Range{{CVE: cve, Origin: OriginCNA, Vendor: vendor, Product: product, EndExcl: "2.0"}}}
	}
	write(t, db, func(tx *sql.Tx) error {
		k, err := recordKeepOf(t.Context(), tx, oldNow, nil)
		if err != nil {
			return err
		}
		k.old = oldAdmit{keep: acmeOnly, floor: oldNow.AddDate(-oldFloorYears, 0, 0), cutoff: oldNow.AddDate(0, 0, -windowDays)}
		_, err = writeRecords(t.Context(), tx, []CVERecord{rec("CVE-2023-3011", "acme", "box"), rec("CVE-2023-3012", "acme", "other")}, k, oldNow)
		return err
	})
	if !hasCVE(t, db, "CVE-2023-3011") || hasCVE(t, db, "CVE-2023-3012") {
		t.Fatalf("a CVE record is admitted by product: %v %v", hasCVE(t, db, "CVE-2023-3011"), hasCVE(t, db, "CVE-2023-3012"))
	}
	if n := count(t, db, `SELECT count(*) FROM feeds_cve_old WHERE cve = 'CVE-2023-3011'`); n != 1 {
		t.Fatal("the admitted record's CVE is not noted in the tier")
	}
}

// A fill is owed when the tier was never filled, or when a product the devices run is not in the scope of the last fill; a product name the
// pass reads from a package is never in Reach.Products, so it asks for nothing. Not within a day of the last fill's start.
func TestOldTier_FillOwedOnAGainedProductNotAPackage(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	products := []string{"acme:box"}
	e.svc.Reach = func(context.Context) (Reach, bool, error) {
		return Reach{Keep: acmeOnly, Products: products}, true, nil
	}
	ctx := t.Context()
	owed := func() bool {
		t.Helper()
		got, err := e.svc.oldTierOwed(ctx, e.clock())
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	if !owed() {
		t.Fatal("a tier never filled is not owed")
	}
	if err := e.svc.startOldTier(ctx, e.clock()); err != nil {
		t.Fatal(err)
	}
	if owed() {
		t.Fatal("owed while a fill is under way")
	}
	if err := e.svc.oldTierRecordsDone(ctx); err != nil {
		t.Fatal(err)
	}
	write(t, e.db, func(tx *sql.Tx) error { return oldTierEnd(ctx, tx, e.clock().Add(time.Hour)) })
	e.setNow(e.clock().Add(2 * 24 * time.Hour))
	if owed() {
		t.Fatal("owed for products the fill read")
	}
	// the package a device gained: findings' Products never names it, so the list is the same
	if owed() {
		t.Fatal("a package asked for a fill")
	}
	products = []string{"acme:box", "acme:gadget"}
	if !owed() {
		t.Fatal("a product the devices gained did not ask for a fill")
	}
	e.setNow(e.clock().Add(-47 * time.Hour)) // within a day of the last fill's start
	if owed() {
		t.Fatal("a second fill within a day of the first")
	}
	// no pass yet: nothing is owed
	e.svc.Reach = func(context.Context) (Reach, bool, error) { return Reach{}, false, nil }
	e.setNow(e.clock().Add(10 * 24 * time.Hour))
	if owed() {
		t.Fatal("a fill before the first pass that counted every device")
	}
}

// The daily update stores a changed record of an older CVE the tier holds, and admits the one of a product the devices run that the
// catalogue does not hold yet, the day NVD changes it.
func TestOldTier_DailyUpdateAdmitsAChangedOldRecord(t *testing.T) {
	t.Parallel()
	db := migratedDB(t)
	storeOld(t, db, oldNow, acmeOnly, oldRecord("CVE-2023-4001", oldNow.AddDate(-3, 0, 0), "acme", "box"))
	later := oldNow.AddDate(0, 0, 20)
	changed := oldRecord("CVE-2023-4001", oldNow.AddDate(-3, 0, 0), "acme", "box")
	changed.LastModified = later
	changed.Description = "re-analysed"
	fresh := oldRecord("CVE-2022-4002", oldNow.AddDate(-4, 0, 0), "acme", "box")
	fresh.LastModified = later
	storeOld(t, db, later, acmeOnly, changed, fresh)
	var d string
	if err := db.Reader().QueryRowContext(t.Context(), `SELECT description FROM feeds_cve WHERE cve = 'CVE-2023-4001'`).Scan(&d); err != nil || d != "re-analysed" {
		t.Fatalf("the changed record of a tier CVE: %q %v", d, err)
	}
	if !hasCVE(t, db, "CVE-2022-4002") {
		t.Fatal("a changed older record of the devices' product was not admitted")
	}
	// the same update with the tier off (no pass yet) admits none of them
	storeOld(t, db, later, nil, oldRecord("CVE-2021-4003", oldNow.AddDate(-5, 0, 0), "acme", "box"))
	if hasCVE(t, db, "CVE-2021-4003") {
		t.Fatal("admitted while the tier is off")
	}
}

// A gap longer than NVD's change window drops the tier's CVEs that nothing else keeps (a pinned one stays) and the mark of the fill, so the
// fill is owed again.
func TestOldTier_GapDropsAndRefills(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	e.svc.Reach = func(context.Context) (Reach, bool, error) {
		return Reach{Keep: acmeOnly, Products: []string{"acme:box"}}, true, nil
	}
	e.svc.Pins = func(context.Context) ([]string, error) { return []string{"CVE-2023-5002"}, nil }
	storeOld(t, e.db, oldNow, acmeOnly, oldRecord("CVE-2023-5001", oldNow.AddDate(-3, 0, 0), "acme", "box"), oldRecord("CVE-2023-5002", oldNow.AddDate(-3, 0, 0), "acme", "box"))
	if err := e.svc.startOldTier(ctx, oldNow); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.oldTierRecordsDone(ctx); err != nil {
		t.Fatal(err)
	}
	write(t, e.db, func(tx *sql.Tx) error { return oldTierEnd(ctx, tx, oldNow.Add(time.Hour)) })
	url := "https://nvd.example.com/api"
	cur := &recentCursor{URL: url, Mode: modeDone, From: oldNow, To: oldNow, Until: oldNow}
	if recentGap(cur, url, oldNow.Add(30*24*time.Hour)) {
		t.Fatal("a month is no gap")
	}
	if !recentGap(cur, url, oldNow.Add(70*24*time.Hour)) {
		t.Fatal("70 days is a gap")
	}
	if err := e.svc.dropOldTier(ctx, oldNow.Add(70*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if hasCVE(t, e.db, "CVE-2023-5001") {
		t.Fatal("an unpinned tier CVE survived the gap")
	}
	if !hasCVE(t, e.db, "CVE-2023-5002") {
		t.Fatal("a pinned tier CVE was dropped")
	}
	e.setNow(oldNow.Add(70 * 24 * time.Hour))
	if owed, err := e.svc.oldTierOwed(ctx, e.clock()); err != nil || !owed {
		t.Fatalf("the fill after a gap: owed %v %v", owed, err)
	}
}

// An older release's prune deletes the catalogue rows and the foreign key empties the tier: the next fill is owed though the scope has
// its products; a fill that found nothing owes none again.
func TestOldTier_RollbackCascadeOwesAFill(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	e.svc.Reach = func(context.Context) (Reach, bool, error) {
		return Reach{Keep: acmeOnly, Products: []string{"acme:box"}}, true, nil
	}
	fill := func(at time.Time) {
		t.Helper()
		if err := e.svc.startOldTier(ctx, at); err != nil {
			t.Fatal(err)
		}
		if err := e.svc.oldTierRecordsDone(ctx); err != nil {
			t.Fatal(err)
		}
		if err := e.db.Write(ctx, func(tx *sql.Tx) error { return oldTierEnd(ctx, tx, at.Add(time.Hour)) }); err != nil {
			t.Fatal(err)
		}
	}
	// a fill that found nothing: no refill
	fill(oldNow)
	e.setNow(oldNow.Add(3 * 24 * time.Hour))
	if owed, err := e.svc.oldTierOwed(ctx, e.clock()); err != nil || owed {
		t.Fatalf("a fill that kept nothing owes another: %v %v", owed, err)
	}
	storeOld(t, e.db, oldNow, acmeOnly, oldRecord("CVE-2023-6001", oldNow.AddDate(-3, 0, 0), "acme", "box"))
	fill(oldNow.Add(4 * 24 * time.Hour))
	e.setNow(oldNow.Add(8 * 24 * time.Hour))
	if owed, err := e.svc.oldTierOwed(ctx, e.clock()); err != nil || owed {
		t.Fatalf("owed with the tier filled: %v %v", owed, err)
	}
	write(t, e.db, func(tx *sql.Tx) error { // what an older release's prune does
		_, err := tx.ExecContext(ctx, `DELETE FROM feeds_cve WHERE cve = 'CVE-2023-6001'`)
		return err
	})
	if n := count(t, e.db, `SELECT count(*) FROM feeds_cve_old`); n != 0 {
		t.Fatalf("the foreign key left %d tier rows", n)
	}
	if owed, err := e.svc.oldTierOwed(ctx, e.clock()); err != nil || !owed {
		t.Fatalf("an emptied tier owes no fill: %v %v", owed, err)
	}
}

// The distribution feeds keep their rows for every catalogue CVE: one the window sets aside included, whether every age is reported or not.
func TestOldTier_DistroKeepsEveryCatalogueCVE(t *testing.T) {
	t.Parallel()
	for _, everyAge := range []bool{false, true} {
		e := newEnv(t)
		storeOld(t, e.db, oldNow, acmeOnly, oldRecord("CVE-2023-7001", oldNow.AddDate(-3, 0, 0), "acme", "box"))
		write(t, e.db, func(tx *sql.Tx) error { return saveWindow(t.Context(), tx, everyAge, "t", oldNow) })
		var w Window
		write(t, e.db, func(tx *sql.Tx) (err error) { w, err = windowOf(t.Context(), tx, oldNow); return })
		rows, err := e.db.Reader().QueryContext(t.Context(), w.readSQL())
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for rows.Next() {
			var c string
			if err := rows.Scan(&c); err != nil {
				t.Fatal(err)
			}
			got = append(got, c)
		}
		_ = rows.Close()
		if !strings.Contains(strings.Join(got, " "), "CVE-2023-7001") {
			t.Fatalf("every age %v: the tier's CVE is not in the distribution tier: %v", everyAge, got)
		}
	}
}

// No automatic path asks a source for an older CVE of the tier by its ID (INV-34): the fill reads whole lists, the daily update reads
// the changes. A tier CVE that has no NVD record and no CVE record is the case a by-ID pass would pick up, as it does for a CVE a public
// list names; here the origin fails the test on any path it does not declare, and the requests are counted besides.
func TestOldTier_NeverAskedForByID(t *testing.T) {
	t.Parallel()
	e, o := pullEnv(t)
	e.svc.DataDir = t.TempDir()
	e.only(recentFeedID, cveOrgFeedID)
	e.mirror(recentFeedID, o.url("/nvd"))
	e.mirror(cveOrgFeedID, o.url("/repo"))
	n := &catalogueNVD{byID: map[string]bool{}, busy: map[string]bool{}}
	n.serve(o)
	recordsCurrent(t, e, o)
	o.serve("/repo/cves/deltaLog.json", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`[]`)) }) // no CVE changed
	ctx := t.Context()
	tier := []string{"CVE-2022-8001", "CVE-2021-8002", "CVE-2019-8003"}
	for _, c := range tier {
		n.byID[c] = true // NVD would answer if it were asked
	}
	write(t, e.db, func(tx *sql.Tx) error {
		for _, c := range tier {
			if _, err := tx.ExecContext(ctx, `INSERT INTO feeds_cve (cve, published, updated_at) VALUES (?, '2021-03-01T00:00:00.000Z', '2026-11-01T00:00:00.000Z')`, c); err != nil {
				return err
			}
			if err := touchOld(ctx, tx, c, e.clock()); err != nil {
				return err
			}
		}
		return nil
	})
	e.svc.Reach = func(context.Context) (Reach, bool, error) {
		return Reach{CVEs: tier, Keep: acmeOnly, Products: []string{"acme:box"}}, true, nil
	}
	if err := e.svc.startOldTier(ctx, e.clock()); err != nil { // the fill is done: the daily paths are what runs
		t.Fatal(err)
	}
	if err := e.svc.oldTierRecordsDone(ctx); err != nil {
		t.Fatal(err)
	}
	write(t, e.db, func(tx *sql.Tx) error { return oldTierEnd(ctx, tx, e.clock()) })
	for range 3 {
		for _, id := range []string{recentFeedID, cveOrgFeedID} {
			if err := e.svc.Fetch(ctx, id); err != nil {
				t.Fatal(err)
			}
		}
		e.setNow(e.clock().Add(25 * time.Hour))
	}
	if got := n.requests("id "); len(got) != 0 {
		t.Fatalf("NVD asked by ID for older CVEs: %v", got)
	}
	for _, h := range o.all() {
		for _, c := range tier {
			if strings.Contains(h.path, c) || strings.Contains(h.query, c) {
				t.Fatalf("a request named an older CVE of the tier: %+v", h)
			}
		}
	}
	for _, c := range tier {
		if !hasCVE(t, e.db, c) {
			t.Fatalf("%s left the catalogue while a pass reached it", c)
		}
	}
}

// The CVE Program's whole list, read for the old tier, stores an older record of a product the devices run and none other: the read of an
// archive entry no longer stops at the window for an older one, it reads it and asks the tier.
func TestOldTier_FillReadsTheListForTheDevicesProducts(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.only(cveOrgFeedID)
	ctx := t.Context()
	e.svc.DataDir = t.TempDir()
	published := oldNow.AddDate(-3, 0, 0).Format(time.DateOnly)
	other := oldNow.AddDate(-11, 0, 0).Format(time.DateOnly)
	files := map[string][]byte{
		"cves/2023/9xxx/CVE-2023-9001.json": recordJSON("CVE-2023-9001", published, `{"vendor":"acme","product":"box","versions":[{"version":"1.0","lessThan":"1.4","status":"affected"}]}`),
		"cves/2023/9xxx/CVE-2023-9002.json": recordJSON("CVE-2023-9002", published, `{"vendor":"acme","product":"other","versions":[{"version":"1.0","lessThan":"1.4","status":"affected"}]}`),
		"cves/2013/9xxx/CVE-2013-9003.json": recordJSON("CVE-2013-9003", other, `{"vendor":"acme","product":"box","versions":[{"version":"1.0","lessThan":"1.4","status":"affected"}]}`),
	}
	path := t.TempDir() + "/all.zip"
	if err := os.WriteFile(path, dailyArchive(t, files), 0o600); err != nil {
		t.Fatal(err)
	}
	src, err := e.svc.st.source(ctx, cveOrgFeedID)
	if err != nil {
		t.Fatal(err)
	}
	read := func() {
		t.Helper()
		run := &recordRun{src: src, tl: newTally()}
		if err := e.svc.readArchive(ctx, run, path, oldNow.Truncate(24*time.Hour), oldNow, false, nil); err != nil {
			t.Fatal(err)
		}
	}
	read() // no pass has counted every device: the window alone
	for _, c := range []string{"CVE-2023-9001", "CVE-2023-9002", "CVE-2013-9003"} {
		if hasCVE(t, e.db, c) {
			t.Fatalf("%s kept before a pass counted every device", c)
		}
	}
	e.svc.Reach = func(context.Context) (Reach, bool, error) {
		return Reach{Keep: acmeOnly, Products: []string{"acme:box"}}, true, nil
	}
	if err := e.svc.startOldTier(ctx, oldNow); err != nil {
		t.Fatal(err)
	}
	read()
	if !hasCVE(t, e.db, "CVE-2023-9001") || hasCVE(t, e.db, "CVE-2023-9002") || hasCVE(t, e.db, "CVE-2013-9003") {
		t.Fatalf("kept by product and floor: %v %v %v", hasCVE(t, e.db, "CVE-2023-9001"), hasCVE(t, e.db, "CVE-2023-9002"), hasCVE(t, e.db, "CVE-2013-9003"))
	}
	if n := count(t, e.db, `SELECT count(*) FROM feeds_cve_old WHERE cve = 'CVE-2023-9001'`); n != 1 {
		t.Fatal("the stored record is not noted in the tier")
	}
}

// The coverage and the tell wait for a fill only while the feeds the fill reads are on: with the CVE records feed off the fill cannot
// finish, so nothing says "loading" for ever.
func TestOldTier_LoadingOnlyWhileBothFeedsAreOn(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	e.svc.Reach = func(context.Context) (Reach, bool, error) {
		return Reach{Keep: acmeOnly, Products: []string{"acme:box"}}, true, nil
	}
	e.only(cveOrgFeedID, recentFeedID)
	if on, err := e.svc.OldTierLoading(ctx); err != nil || !on {
		t.Fatalf("both feeds on, never filled: %v %v", on, err)
	}
	e.only(recentFeedID)
	if on, err := e.svc.OldTierLoading(ctx); err != nil || on {
		t.Fatalf("the CVE records feed off: %v %v", on, err)
	}
	e.only(cveOrgFeedID)
	if on, err := e.svc.OldTierLoading(ctx); err != nil || on {
		t.Fatalf("nvd-recent off: %v %v", on, err)
	}
	if owed, _, err := e.svc.oldNVDOwed(ctx); err != nil || owed {
		t.Fatalf("the walk is owed while nvd-recent is off: %v %v", owed, err)
	}
}

// A box whose findings never counts every device would keep every aged-out CVE for ever: after a few days with no reading, or at once with
// no pass hook active (findings off), the prune is the old rule again, and the feed says so.
func TestOldTier_PruneFallsBackWhenNoPassCounts(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	e.svc.started = envStart
	e.svc.Reach = func(context.Context) (Reach, bool, error) { return Reach{}, false, nil }
	write(t, e.db, func(tx *sql.Tx) error {
		_, err := writeNVDRecords(ctx, tx, []NVDRecord{oldRecord("CVE-2024-1500", oldNow.AddDate(-2, 0, 0), "other", "thing")}, retention{all: true}, oldNow)
		return err
	})
	if err := e.svc.prune(ctx, envStart.Add(24*time.Hour), nil); err != nil {
		t.Fatal(err)
	}
	if !hasCVE(t, e.db, "CVE-2024-1500") {
		t.Fatal("dropped one day after the start while no pass counted")
	}
	if err := e.svc.prune(ctx, envStart.Add(4*24*time.Hour), nil); err != nil {
		t.Fatal(err)
	}
	if hasCVE(t, e.db, "CVE-2024-1500") {
		t.Fatal("kept for ever although no pass counted every device")
	}
	if !e.svc.oldTierFallback.Load() {
		t.Fatal("the fallback is not said")
	}
	// no hook active (findings off): at once
	write(t, e.db, func(tx *sql.Tx) error {
		_, err := writeNVDRecords(ctx, tx, []NVDRecord{oldRecord("CVE-2024-1501", oldNow.AddDate(-2, 0, 0), "other", "thing")}, retention{all: true}, oldNow)
		return err
	})
	e.svc.Reach = func(context.Context) (Reach, bool, error) { return Reach{}, false, ErrNoReach }
	if err := e.svc.prune(ctx, envStart.Add(5*24*time.Hour-23*time.Hour), nil); err != nil {
		t.Fatal(err)
	}
	if hasCVE(t, e.db, "CVE-2024-1501") {
		t.Fatal("kept while findings is off")
	}
}

// A product name past the scope's column is clipped on both sides, on a character boundary: it never owes a second fill.
func TestOldTier_ALongProductNameOwesNoSecondFill(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	long := "record:" + strings.Repeat("é", 300)
	e.svc.Reach = func(context.Context) (Reach, bool, error) {
		return Reach{Keep: acmeOnly, Products: []string{long}}, true, nil
	}
	if err := e.svc.startOldTier(ctx, e.clock()); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.oldTierRecordsDone(ctx); err != nil {
		t.Fatal(err)
	}
	if err := e.db.Write(ctx, func(tx *sql.Tx) error { return oldTierEnd(ctx, tx, e.clock().Add(time.Hour)) }); err != nil {
		t.Fatal(err)
	}
	e.setNow(e.clock().Add(3 * 24 * time.Hour))
	if owed, err := e.svc.oldTierOwed(ctx, e.clock()); err != nil || owed {
		t.Fatalf("a 300-character product owes another fill: %v %v", owed, err)
	}
	var bad int
	if err := e.db.Reader().QueryRowContext(ctx, `SELECT count(*) FROM feeds_old_scope WHERE name <> ''`).Scan(&bad); err != nil || bad != 1 {
		t.Fatalf("scope rows %d %v", bad, err)
	}
}

// Outside a fill the read of the CVE Program's whole list keeps skipping the records older than the window (no full parse of ten
// years), and a legacy record that does not parse while the fill reads is not counted as unreadable.
func TestOldTier_ARecordOlderThanTheWindowIsReadOnlyByAFill(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.only(cveOrgFeedID)
	ctx := t.Context()
	e.svc.DataDir = t.TempDir()
	published := oldNow.AddDate(-3, 0, 0).Format(time.DateOnly)
	files := map[string][]byte{
		"cves/2023/9xxx/CVE-2023-9101.json": recordJSON("CVE-2023-9101", published, `{"vendor":"acme","product":"box","versions":[{"version":"1.0","lessThan":"1.4","status":"affected"}]}`),
		"cves/2023/9xxx/CVE-2023-9102.json": []byte(`{"dataType":"CVE_RECORD","cveMetadata":{"cveId":"CVE-2023-9102","state":"PUBLISHED","datePublished":"` + published + `T10:00:00.000Z"},"containers":{"cna":"broken"}}`),
	}
	path := t.TempDir() + "/all.zip"
	if err := os.WriteFile(path, dailyArchive(t, files), 0o600); err != nil {
		t.Fatal(err)
	}
	src, err := e.svc.st.source(ctx, cveOrgFeedID)
	if err != nil {
		t.Fatal(err)
	}
	e.svc.Reach = func(context.Context) (Reach, bool, error) {
		return Reach{Keep: acmeOnly, Products: []string{"acme:box"}}, true, nil
	}
	read := func() *recordRun {
		t.Helper()
		run := &recordRun{src: src, tl: newTally()}
		if err := e.svc.readArchive(ctx, run, path, oldNow.Truncate(24*time.Hour), oldNow, false, nil); err != nil {
			t.Fatal(err)
		}
		return run
	}
	if read(); hasCVE(t, e.db, "CVE-2023-9101") {
		t.Fatal("a read that is no fill kept an older record")
	}
	if err := e.svc.startOldTier(ctx, oldNow); err != nil {
		t.Fatal(err)
	}
	run := read()
	if !hasCVE(t, e.db, "CVE-2023-9101") {
		t.Fatal("the fill did not keep the older record")
	}
	if run.unreadable != 0 {
		t.Fatalf("an older record that does not parse counted unreadable: %d", run.unreadable)
	}
}

// The ceiling: above oldTierMaxCVEs the oldest published go first, a pinned one stays.
func TestOldTier_CeilingDropsTheOldestFirst(t *testing.T) {
	old := oldTierMaxCVEs
	oldTierMaxCVEs = 3
	t.Cleanup(func() { oldTierMaxCVEs = old })
	db := migratedDB(t)
	var recs []NVDRecord
	for i := range 5 {
		recs = append(recs, oldRecord("CVE-2023-"+strings.Repeat("0", 3)+string(rune('1'+i))+"0", oldNow.AddDate(-2, 0, -i*10), "acme", "box"))
	}
	storeOld(t, db, oldNow, acmeOnly, recs...)
	// the oldest (i = 4) is pinned
	pinned := recs[4].CVE
	if err := db.Write(t.Context(), func(tx *sql.Tx) error {
		return pruneCatalogueTier(t.Context(), tx, oldNow.Add(time.Hour), []string{pinned}, pruneReach{tier: true, ok: true})
	}); err != nil {
		t.Fatal(err)
	}
	for i, r := range recs {
		want := i < 3 || i == 4
		if hasCVE(t, db, r.CVE) != want {
			t.Errorf("%s (older by %d days): kept %v, want %v", r.CVE, i*10, !want, want)
		}
	}
}

// Every aged-out CVE's selectors leave the tier alone: the fix history and Red Hat's documents are asked for CVEs a public list names or
// published inside the window, never for an older CVE kept for the devices' software.
func TestOldTier_HistoryAndVEXNeverTakeATierCVE(t *testing.T) {
	t.Parallel()
	e, _ := historyEnv(t)
	ctx := t.Context()
	const gitlab = "cpe:2.3:a:gitlab:gitlab:*:*:*:*:community:*:*:*"
	write(t, e.db, func(tx *sql.Tx) error {
		for _, q := range []string{
			`INSERT INTO feeds_cve (cve, published, modified, assigner, updated_at) VALUES ('CVE-2021-22999', '2021-04-23T18:15:08.127Z', '2026-08-06T05:16:35.427Z', 'gitlab', '2026-11-01T00:00:00.000Z')`,
			rangeSQL("CVE-2021-22999", "nvd", "gitlab", "gitlab", gitlab, "11.9.0", "13.8.8"),
			`INSERT INTO feeds_cve (cve, published, modified, assigner, updated_at) VALUES ('CVE-2021-23000', '2021-04-23T18:15:08.127Z', '2026-08-06T05:16:35.427Z', 'openssl', '2026-11-01T00:00:00.000Z')`,
			rangeSQL("CVE-2021-23000", "nvd", "openssl", "openssl", "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*", "1.1.1", "1.1.1k"),
			`INSERT INTO feeds_cve_old (cve, last_reached) VALUES ('CVE-2021-22999', '2026-11-09T00:00:00.000Z')`,
			`INSERT INTO feeds_cve_old (cve, last_reached) VALUES ('CVE-2021-23000', '2026-11-09T00:00:00.000Z')`,
		} {
			if _, err := tx.ExecContext(ctx, q); err != nil {
				return err
			}
		}
		return nil
	})
	due, err := e.svc.st.historyDue(ctx, e.clock())
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, a := range due {
		got = append(got, a.CVE)
	}
	if !slices.Contains(got, "CVE-2021-22205") || slices.Contains(got, "CVE-2021-22999") {
		t.Fatalf("fix history due %v", got)
	}
	want, _, err := e.svc.st.vexWanted(ctx, e.clock())
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(want, "CVE-2021-23000") {
		t.Fatalf("Red Hat VEX wants a tier CVE: %v", want)
	}
}

// A fill is not owed again within a day of the last one's start, whatever the products.
func TestOldTier_CooldownHoldsASecondFillBack(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	products := []string{"acme:box"}
	e.svc.Reach = func(context.Context) (Reach, bool, error) {
		return Reach{Keep: acmeOnly, Products: products}, true, nil
	}
	if err := e.svc.startOldTier(ctx, e.clock()); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.oldTierRecordsDone(ctx); err != nil {
		t.Fatal(err)
	}
	if err := e.db.Write(ctx, func(tx *sql.Tx) error { return oldTierEnd(ctx, tx, e.clock().Add(time.Hour)) }); err != nil {
		t.Fatal(err)
	}
	products = []string{"acme:box", "acme:new"}
	e.setNow(e.clock().Add(23 * time.Hour))
	if owed, err := e.svc.oldTierOwed(ctx, e.clock()); err != nil || owed {
		t.Fatalf("owed within a day: %v %v", owed, err)
	}
	e.setNow(e.clock().Add(2 * time.Hour))
	if owed, err := e.svc.oldTierOwed(ctx, e.clock()); err != nil || !owed {
		t.Fatalf("not owed a day later with a new product: %v %v", owed, err)
	}
}
