package feeds

import (
	"context"
	"database/sql"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

func (b *packBox) check(part string) packCheck {
	b.t.Helper()
	all, err := packChecks(b.t.Context(), b.db.Reader())
	if err != nil {
		b.t.Fatal(err)
	}
	i := slices.IndexFunc(all, func(c packCheck) bool { return c.Part == part })
	if i < 0 {
		return packCheck{}
	}
	return all[i]
}

// importedPackBox is loadedPackBox with a pack of forged records.
func importedPackBox(t *testing.T, forge func(string) string) *packBox {
	t.Helper()
	b := newPackBox(t)
	b.forge = forge
	b.publish(packNow, nil)
	b.lane(b.svc.RunPull)
	b.job()
	return b
}

// packRows is how many rows still count as read at the pack's time.
func (b *packBox) packRows() int {
	return count(b.t, b.db, `SELECT count(*) FROM feeds_cve WHERE nvd_at = '2026-12-22T03:00:00.000Z' OR record_at = '2026-12-22T00:00:00.000Z'`)
}

func forgeEnds(item string) string {
	return strings.Replace(item, `"versionEndExcluding":"`, `"versionEndExcluding":"0.0.`, 1)
}

// The check waits for the catch-up the devices wait for, then compares a sample of the import with NVD and the older part's when that
// is first read; nvd-recent says while it is owed; a pack that agrees is not checked again.
func TestPackCheck_AgreesAfterTheCatchUp(t *testing.T) {
	t.Parallel()
	b := importedPackBox(t, nil)
	b.job()
	if b.kinds("id") != 0 || !b.check(PackRecent).Drawn {
		t.Fatalf("NVD was asked before the feeds caught up: %v", b.asked)
	}
	b.lane(b.svc.RunPullHeavy)
	if d := loadState(t, b.svc.st, b.clock()); !d.Ready() {
		t.Fatalf("setup: %+v", d)
	}
	if f := b.shown(recentFeedID); f.Error == nil || !strings.Contains(*f.Error, "still to be compared with NVD") {
		t.Fatalf("the owed check is not said: %v", f.Error)
	}
	b.job()
	if c := b.check(PackRecent); c.Verdict != packAgrees || c.Asked[0] != mirrorNeed || b.kinds("id") != mirrorNeed {
		t.Fatalf("check %+v, %d questions", c, b.kinds("id"))
	}
	if f := b.shown(recentFeedID); strings.Contains(orEmpty(f.Error), "compared with NVD") {
		t.Fatalf("still said to be owed: %s", *f.Error)
	}
	b.older(acmeKeep("box"), OlderLoading)
	b.job()
	b.job()
	if c := b.check(PackOlder); c.Verdict != packAgrees || b.kinds("id") != 2*mirrorNeed {
		t.Fatalf("the older part's check %+v, %d questions", c, b.kinds("id"))
	}
}

// A device's older CVEs asked for in the middle of the check are loaded before its next question.
func TestPackCheck_StepsAsideForADevice(t *testing.T) {
	t.Parallel()
	b := importedPackBox(t, nil)
	b.lane(b.svc.RunPullHeavy)
	asked, at := 0, -1
	b.svc.OlderLoaded = func(context.Context) { at = b.kinds("id") }
	real := b.svc.wait
	b.svc.wait = func(ctx context.Context, d time.Duration) error {
		if b.kinds("id") == 3 && asked == 0 {
			asked++
			if _, err := b.svc.OlderFor(ctx, acmeKeep("box")); err != nil {
				t.Error(err)
			}
		}
		return real(ctx, d)
	}
	b.job()
	if asked != 1 || at < 3 || at > 4 || b.check(PackRecent).Verdict != packAgrees {
		t.Fatalf("loaded after %d questions, check %+v", at, b.check(PackRecent))
	}
}

// NVD not answering: the pack stays in use, the check stays owed and is tried again no sooner than an hour later.
func TestPackCheck_OwedWhileNVDDoesNotAnswer(t *testing.T) {
	t.Parallel()
	b := importedPackBox(t, nil)
	b.lane(b.svc.RunPullHeavy)
	b.down = true
	b.job()
	n := b.kinds("id")
	b.setNow(packNow.Add(10 * time.Minute))
	b.job()
	if b.kinds("id") != n || b.step() != packDone || b.nvdRows() == 0 {
		t.Fatalf("%d then %d questions, step %q", n, b.kinds("id"), b.step())
	}
	if f := b.shown(recentFeedID); !strings.Contains(orEmpty(f.Error), "still to be compared with NVD") {
		t.Fatalf("the owed check is not said: %v", orEmpty(f.Error))
	}
	b.down = false
	b.setNow(packNow.Add(packCheckAgain + time.Minute))
	b.job()
	if c := b.check(PackRecent); c.Verdict != packAgrees {
		t.Fatalf("check %+v", c)
	}
}

// A forged pack: what it brought counts as not read, older CVEs copied before the check failed too; the feeds read their sources again and
// replace it; the version is not used again; the feeds say so; and what no source states goes at the end.
func TestPackCheck_AForgedPackIsTakenBack(t *testing.T) {
	t.Parallel()
	b := importedPackBox(t, forgeEnds)
	b.older(acmeKeep("box"), OlderLoading) // a device before the check could run
	b.svc.Reach = func(context.Context) (Reach, bool, error) { return acmeKeep("box"), true, nil }
	b.job()
	b.lane(b.svc.RunPullHeavy)
	if !hasCVE(t, b.db, "CVE-2022-5001") {
		t.Fatal("setup: the older CVE was not copied")
	}
	write(t, b.db, func(tx *sql.Tx) error { // a CVE no source knows
		_, err := writeNVDRecords(t.Context(), tx, []NVDRecord{oldRecord("CVE-2026-0999", packNow.AddDate(0, 0, -9), "acme", "box")}, retention{all: true, readAt: b.cursor(selectorPack).Until}, packNow)
		return err
	})
	b.job()
	if b.check(PackRecent).Verdict != packTaken || b.check(PackOlder).Verdict != packTaken || b.step() != packRefused || b.packRows() != 0 {
		t.Fatalf("recent %+v, step %q, %d NVD records", b.check(PackRecent), b.step(), b.nvdRows())
	}
	for _, sel := range []string{selectorRecent, selectorRecord, selectorMirror, selectorOldTier, selectorPackNVD} {
		if b.cursor(sel).Mode != "" {
			t.Errorf("%s still says it is read: %+v", sel, b.cursor(sel))
		}
	}
	if count(t, b.db, `SELECT count(*) FROM feeds_cve_range WHERE cve = 'CVE-2022-5001'`) == 0 {
		t.Fatal("the ranges went before anything replaced them")
	}
	for _, id := range []string{recentFeedID, cveOrgFeedID} {
		if f := b.shown(id); !strings.Contains(orEmpty(f.Error), "does not agree with NVD (") || !strings.Contains(*f.Error, "is reading the sources again") {
			t.Fatalf("%s does not say it: %s", id, orEmpty(f.Error))
		}
	}
	b.older(acmeKeep("gadget"), OlderUnavailable)
	if _, err := b.svc.packFetch(t.Context(), b.clock()); err == nil {
		t.Fatal("the same version was taken again")
	}

	// the reload, from NVD's API and the CVE Program's whole list, the fill of the older CVEs with it
	b.setNow(packNow.Add(time.Hour))
	whole := dailyArchive(t, map[string][]byte{
		"cves/2026/1xxx/CVE-2026-1003.json": packRecordOf("CVE-2026-1003", "2026-11-22", "box"),
		"cves/2022/5xxx/CVE-2022-5001.json": packRecordOf("CVE-2022-5001", "2022-03-01", "box"),
	})
	b.o.serve(wholePath("2026-12-21"), func(w http.ResponseWriter, r *http.Request) {
		http.ServeContent(w, r, "a.zip", time.Time{}, strings.NewReader(string(whole)))
	})
	b.everything = true
	for range 6 {
		b.lane(b.svc.RunPullHeavy)
		b.setNow(b.clock().Add(10 * time.Minute))
	}
	if b.kinds("kev ") == 0 && b.kinds("kev") == 0 {
		t.Fatal("the exploited lists' records were not read whole")
	}
	b.job()
	if c := b.cursor(selectorPackBad); c.Mode != modeDone {
		t.Fatalf("the reload did not end: %+v; recent %+v, record %+v, old %+v", c, b.cursor(selectorRecent), b.cursor(selectorRecord), b.cursor(selectorOldTier))
	}
	if n := count(t, b.db, `SELECT count(*) FROM feeds_cve_range WHERE origin = 'nvd' AND end_excl LIKE '0.0.%'`); n != 0 {
		t.Fatalf("%d forged ranges left", n)
	}
	if count(t, b.db, `SELECT count(*) FROM feeds_cve_range WHERE cve = 'CVE-2022-5001' AND origin = 'nvd' AND end_excl = '1.4'`) != 1 {
		t.Fatal("NVD's own record of the older CVE is not back")
	}
	if count(t, b.db, `SELECT count(*) FROM feeds_cve_range WHERE cve = 'CVE-2026-0999'`) != 0 {
		t.Fatal("a CVE no source knows keeps its ranges")
	}
}

// Only the older part is wrong, on a box whose data never came with a pack: the records inside the window stay as they are.
func TestPackCheck_AForgedOlderPart(t *testing.T) {
	t.Parallel()
	b := importedPackBox(t, nil)
	b.lane(b.svc.RunPullHeavy)
	b.job()
	b.forge = func(it string) string {
		if strings.Contains(it, "CVE-2022-") {
			return forgeEnds(it)
		}
		return it
	}
	b.setNow(packNow.AddDate(0, 0, 4))
	b.publish(b.clock(), nil)
	b.older(acmeKeep("box"), OlderLoading)
	b.job()
	b.job()
	if b.check(PackOlder).Verdict != packTaken || b.step() != packDone {
		t.Fatalf("check %+v, step %q", b.check(PackOlder), b.step())
	}
	if count(t, b.db, `SELECT count(*) FROM feeds_cve WHERE cve = 'CVE-2022-5001' AND nvd_at IS NULL`) != 1 || b.nvdRows() < 300 {
		t.Fatalf("%d NVD records", b.nvdRows())
	}
	if b.cursor(selectorRecent).Mode != modeDone {
		t.Fatal("the window is read again for the older part")
	}
}

// What a record's change times say: the pack's own date cannot be used to hide a record from the comparison.
func TestPackTimes(t *testing.T) {
	t.Parallel()
	asOf := packNow
	at := func(h int) time.Time { return asOf.Add(time.Duration(h) * time.Hour) }
	for name, c := range map[string]struct {
		pack, live  time.Time
		same, wrong bool
	}{
		"the same state":                {at(-100), at(-100), true, false},
		"a change NVD does not know":    {at(-1), at(-100), false, true},
		"an old change the pack misses": {at(-500), at(-100), false, true},
		"changed about the pack's time": {at(-500), at(-10), false, false},
		"changed since":                 {at(-500), at(5), false, false},
	} {
		if same, wrong := packTimes(c.pack, c.live, asOf); same != c.same || wrong != c.wrong {
			t.Errorf("%s: %v %v", name, same, wrong)
		}
	}
	if err := packLineBad(PackManifest{NVDAsOf: asOf}, packLine{NVD: &NVDRecord{CVE: "CVE-2026-1", LastModified: at(1)}}); err == nil {
		t.Error("a record from after the pack's time was taken")
	}
}

// The verdict: the sample is judged alone too, whatever the exploited lists' records say, and too little to compare is no agreement.
func TestPackCheck_Decide(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		kev, asked [2]int
		want       string
	}{
		"agrees":                    {[2]int{0, 0}, [2]int{20, 0}, packAgrees},
		"hidden behind the lists":   {[2]int{1000, 0}, [2]int{20, 1}, packDiffers},
		"the lists' records differ": {[2]int{10, 3}, [2]int{20, 0}, packDiffers},
		"nothing left to compare":   {[2]int{3, 0}, [2]int{5, 0}, packUnclear},
	} {
		if got := (&packCheck{KEV: c.kev, Asked: c.asked}).decide(false); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
	if got := (&packCheck{Asked: [2]int{5, 0}, Samples: []packSample{{}}}).decide(false); got != "" {
		t.Errorf("decided early: %q", got)
	}
}

// The exploited lists' records nvd-kev's first pull brings are compared before they replace the pack's, at no request.
func TestPackCheck_ComparesTheExploitedListsRecords(t *testing.T) {
	t.Parallel()
	b := importedPackBox(t, forgeEnds)
	page, err := ParseNVD([]byte(`{"totalResults":2,"vulnerabilities":[{"cve":` + b.held["CVE-2021-7000"] + `},{"cve":` + b.held["CVE-2026-1007"] + `}]}`))
	if err != nil || len(page.Records) != 2 {
		t.Fatalf("setup: %+v %v", page, err)
	}
	write(t, b.db, func(tx *sql.Tx) error { return packCompareKEV(t.Context(), tx, page.Records, packNow) })
	if c := b.check(PackRecent); c.KEV != [2]int{2, 2} || b.kinds("id") != 0 {
		t.Fatalf("compared %v, asked %v", c.KEV, b.asked)
	}
}
