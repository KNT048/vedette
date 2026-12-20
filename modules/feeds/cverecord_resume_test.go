package feeds

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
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
}
