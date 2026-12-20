package feeds

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/store"
)

// A read of the whole list that meets the end of its pull's budget writes what it read, keeps the entry it reached and ends without
// failing; the next pull goes on from that entry (the ones before are not read again), and its end forgets the place. A slow box
// (a 2-CPU VM reads the list in about 9 minutes, longer than a pull leaves it) then finishes the read over a few pulls instead of
// failing each one and starting over. A place kept for another file is not used.
func TestCVERecords_ReadOfTheWholeListGoesOnWhereItStopped(t *testing.T) {
	t.Parallel()
	e, _, _ := recordEnv(t, true)
	now := time.Date(2026, 11, 21, 10, 0, 0, 0, time.UTC)
	e.setNow(now)
	ctx := t.Context()
	files := map[string][]byte{}
	for i := 1; i <= 6; i++ {
		cve := fmt.Sprintf("CVE-2026-700%d", i)
		files[fmt.Sprintf("cves/2026/7xxx/%s.json", cve)] = recordJSON(cve, "2026-10-01", `{"vendor":"Acme","product":"Box","versions":[{"version":"1.0","lessThan":"1.2","status":"affected"}]}`)
	}
	path := e.svc.recordWorkDir() + "/2026-11-20_all.zip"
	if err := os.MkdirAll(e.svc.recordWorkDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, dailyArchive(t, files), 0o600); err != nil {
		t.Fatal(err)
	}
	src, err := e.svc.st.source(ctx, cveOrgFeedID)
	if err != nil {
		t.Fatal(err)
	}
	midnight := time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC)
	read := func(stopAfter int) (*recordRun, error) {
		t.Helper()
		run := &recordRun{src: src, tl: newTally()}
		calls := 0
		stop := func() bool { calls++; return stopAfter > 0 && calls > stopAfter }
		return run, e.svc.readArchive(ctx, run, path, midnight, now, false, stop)
	}
	stored := func() int {
		return count(t, e.db, `SELECT count(*) FROM feeds_cve WHERE cve LIKE 'CVE-2026-700%' AND record_at IS NOT NULL`)
	}

	run, err := read(4) // the budget is spent after four entries
	if !errors.Is(err, errRecordsLater) || run.fromBulk != 4 || stored() != 4 {
		t.Fatalf("first pull: %v, %d read, %d stored; want it to stop after 4, written", err, run.fromBulk, stored())
	}
	if !strings.Contains(strings.Join(run.notes, " "), "goes on from there at the next check") {
		t.Fatalf("note %q", run.notes)
	}
	if at, _ := e.svc.st.nvdCursor(ctx, selectorRecordRead); at == nil || at.NextIndex != 4 {
		t.Fatalf("place kept %+v, want entry 4", at)
	}
	run, err = read(0) // the next pull: the last two entries only
	if err != nil || run.fromBulk != 2 || stored() != 6 {
		t.Fatalf("second pull: %v, %d read, %d stored; want the last 2 read, all 6 stored", err, run.fromBulk, stored())
	}
	if at, _ := e.svc.st.nvdCursor(ctx, selectorRecordRead); at != nil {
		t.Fatalf("the place stays after the read ended: %+v", at)
	}

	// a place kept for another file (a newer day's archive under the same name would differ in size) is not used
	if _, err := read(2); !errors.Is(err, errRecordsLater) {
		t.Fatal(err)
	}
	files["cves/2026/7xxx/CVE-2026-7007.json"] = recordJSON("CVE-2026-7007", "2026-10-01", `{"vendor":"Acme","product":"Box","defaultStatus":"affected"}`)
	if err := os.WriteFile(path, dailyArchive(t, files), 0o600); err != nil {
		t.Fatal(err)
	}
	if run, err := read(0); err != nil || run.fromBulk != 7 {
		t.Fatalf("another file: %v, %d read, want all 7", err, run.fromBulk)
	}
	// nor one kept for another feed address (an admin pointed the feed at a mirror): the same day's file of another source
	if _, err := read(3); !errors.Is(err, errRecordsLater) {
		t.Fatal(err)
	}
	moved := src
	moved.URL = "https://mirror.example/cvelistV5"
	run = &recordRun{src: moved, tl: newTally()}
	if err := e.svc.readArchive(ctx, run, path, midnight, now, false, nil); err != nil || run.fromBulk != 7 {
		t.Fatalf("another feed address: %v, %d read, want all 7", err, run.fromBulk)
	}
}

// A CVE the catalogue takes in while a read of the whole list is split over pulls (here: the CISA list adds an older CVE), whose entry
// an earlier pull read when nothing kept it, is read again from its entry when the read goes on: the end of the read would otherwise
// stamp it "not in the list" and no ask by ID would ever bring its record.
func TestCVERecords_AResumedReadReadsACVEKeptSinceItsEntryWasRead(t *testing.T) {
	t.Parallel()
	e, _, _ := recordEnv(t, true)
	now := time.Date(2026, 11, 21, 10, 0, 0, 0, time.UTC)
	e.setNow(now)
	ctx := t.Context()
	files := map[string][]byte{ // sorted by name: the 2019 entry comes first
		"cves/2019/7xxx/CVE-2019-7000.json": recordJSON("CVE-2019-7000", "2019-10-01", `{"vendor":"Acme","product":"Old","versions":[{"version":"1.0","lessThan":"1.5","status":"affected"}]}`),
	}
	for i := 1; i <= 4; i++ {
		cve := fmt.Sprintf("CVE-2026-700%d", i)
		files[fmt.Sprintf("cves/2026/7xxx/%s.json", cve)] = recordJSON(cve, "2026-10-01", `{"vendor":"Acme","product":"Box","defaultStatus":"affected"}`)
	}
	path := e.svc.recordWorkDir() + "/2026-11-20_all.zip"
	if err := os.MkdirAll(e.svc.recordWorkDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, dailyArchive(t, files), 0o600); err != nil {
		t.Fatal(err)
	}
	src, err := e.svc.st.source(ctx, cveOrgFeedID)
	if err != nil {
		t.Fatal(err)
	}
	midnight := time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC)
	read := func(stopAfter int) error {
		t.Helper()
		calls := 0
		stop := func() bool { calls++; return stopAfter > 0 && calls > stopAfter }
		return e.svc.readArchive(ctx, &recordRun{src: src, tl: newTally()}, path, midnight, now, false, stop)
	}
	if err := read(2); !errors.Is(err, errRecordsLater) { // the 2019 entry and one more: nothing keeps CVE-2019-7000 yet
		t.Fatal(err)
	}
	if n := count(t, e.db, `SELECT count(*) FROM feeds_cve WHERE cve = 'CVE-2019-7000' AND record_at IS NOT NULL`); n != 0 {
		t.Fatalf("an older CVE nothing keeps was stored")
	}
	applyV(t, e.db, epoch0, "cisa-kev", []Vuln{
		vuln("CVE-2024-3400", "Palo Alto Networks", "PAN-OS", "2024-04-12"),
		vuln("CVE-2026-0001", "Acme", "Gateway", "2026-11-01"),
		vuln("CVE-2026-0004", "Initech", "Portal", "2026-11-02"),
		vuln("CVE-2026-0005", "Acme", "Router", "2026-11-03"),
		vuln("CVE-2019-7000", "Acme", "Old", "2026-11-20"),
	}, false)
	// a pull whose budget is spent before it reaches the entry reads nothing again and keeps the place where it was
	run := &recordRun{src: src, tl: newTally()}
	if err := e.svc.readArchive(ctx, run, path, midnight, now, false, func() bool { return true }); !errors.Is(err, errRecordsLater) || run.fromBulk != 0 {
		t.Fatalf("budget spent at once: %v, %d read", err, run.fromBulk)
	}
	if at, _ := e.svc.st.nvdCursor(ctx, selectorRecordRead); at == nil || at.NextIndex != 2 {
		t.Fatalf("the place moved: %+v, want entry 2", at)
	}
	if err := read(0); err != nil {
		t.Fatal(err)
	}
	if n := count(t, e.db, `SELECT count(*) FROM feeds_cve WHERE cve = 'CVE-2019-7000' AND record_at = ?`, store.FormatTS(midnight)); n != 1 {
		t.Fatalf("the CVE kept since its entry was read has no record from the archive")
	}
	if n := count(t, e.db, `SELECT count(*) FROM feeds_cve_range WHERE cve = 'CVE-2019-7000' AND origin = 'cna'`); n == 0 {
		t.Fatalf("the CVE kept since its entry was read has no ranges")
	}
}

// The count that closes a pull still runs when the pull's budget ran out in its last write (the failure "count CVE records: context
// deadline exceeded" lost such pulls); a cancelled pull is not counted.
func TestRecordCountAfter_ABudgetThatRanOutStillCounts(t *testing.T) {
	t.Parallel()
	e, _, _ := recordEnv(t, true)
	spent, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	if _, err := recordCount(spent, e.db.Reader()); err == nil {
		t.Fatal("the plain count ran on a spent budget; the test proves nothing")
	}
	if _, err := recordCountAfter(spent, e.db.Reader()); err != nil {
		t.Fatalf("budget spent: %v, want the count", err)
	}
	stopped, stop := context.WithCancel(t.Context())
	stop()
	if _, err := recordCountAfter(stopped, e.db.Reader()); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled: %v, want context.Canceled", err)
	}
}
