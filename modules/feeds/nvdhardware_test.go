package feeds

import (
	"database/sql"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// nvdHardwareRecord is an NVD record of an operating system affected only on some hardware, as NVD writes Juniper's: an AND of the
// vulnerable OS with non-vulnerable hardware entries ("Junos OS on SRX300 or SRX320").
func nvdHardwareRecord(id string, hardware ...string) string {
	var hw []string
	for _, h := range hardware {
		hw = append(hw, fmt.Sprintf(`{"vulnerable":false,"criteria":"cpe:2.3:h:juniper:%s:-:*:*:*:*:*:*:*"}`, h))
	}
	return fmt.Sprintf(`{"cve":{"id":%q,"published":"2026-01-15T10:00:00.000","lastModified":"2026-01-16T10:00:00.000","vulnStatus":"Analyzed",`+
		`"configurations":[{"operator":"AND","nodes":[`+
		`{"operator":"OR","cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:o:juniper:junos:*:*:*:*:*:*:*:*","versionEndExcluding":"21.2"}]},`+
		`{"operator":"OR","negate":false,"cpeMatch":[%s]}]},`+
		`{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:juniper:j-web:*:*:*:*:*:*:*:*","versionEndExcluding":"3.0"}]}]}]}}`, id, strings.Join(hw, ","))
}

// NVD's record of an operating system names the hardware it is affected on (the AND of a configuration): the reader keeps that
// hardware with the row (vendor:product of each hardware CPE), "*" past nvdMaxHardware, for a wildcard name or for a hardware name
// that does not read (any vendor, too long), and none for a configuration without such a condition. Before, the hardware was dropped and the row read as every device of the OS.
func TestParseNVD_KeepsTheHardwareOfARunningOnCondition(t *testing.T) {
	t.Parallel()
	many := make([]string, nvdMaxHardware+1)
	for i := range many {
		many[i] = fmt.Sprintf("srx%d", 1000+i)
	}
	unreadable := strings.Replace(nvdHardwareRecord("CVE-2026-33794", "srx300", "UNREAD"), `cpe:2.3:h:juniper:UNREAD`, `cpe:2.3:h:*:ex4200`, 1)
	tooLong := nvdHardwareRecord("CVE-2026-33795", "srx300", "ex4200"+strings.Repeat("0", nvdMaxCPE))
	page := fmt.Sprintf(`{"totalResults":6,"vulnerabilities":[%s,%s,%s,%s,%s,%s]}`,
		nvdHardwareRecord("CVE-2026-33790", "srx300", "srx320", "srx300"),
		nvdHardwareRecord("CVE-2026-33791", many...),
		nvdHardwareRecord("CVE-2026-33792", "*"),
		nvdHardwareRecord("CVE-2026-33793"),
		unreadable, tooLong)
	d, err := ParseNVD([]byte(page))
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Records) != 6 {
		t.Fatalf("records %d", len(d.Records))
	}
	for _, tc := range []struct {
		i    int
		want []string
	}{{0, []string{"juniper:srx300", "juniper:srx320"}}, {1, []string{HardwareMany}}, {2, []string{HardwareMany}}, {3, []string{}},
		{4, []string{HardwareMany}}, {5, []string{HardwareMany}}} { // a name that does not read beside one that does: any device
		r := d.Records[tc.i]
		if len(r.Hardware) != len(r.Affected) || len(r.Affected) != 2 {
			t.Fatalf("%s: %d hardware lists for %d rows", r.CVE, len(r.Hardware), len(r.Affected))
		}
		if !slices.Equal(r.Hardware[0], tc.want) {
			t.Errorf("%s: OS row hardware %q, want %q", r.CVE, r.Hardware[0], tc.want)
		}
		if len(r.Hardware[1]) != 0 { // the application row's configuration names no hardware
			t.Errorf("%s: application row hardware %q", r.CVE, r.Hardware[1])
		}
	}
}

// The hardware is stored with the row and read back with it: "[]" for none, while a row written before the reader kept it (NULL)
// reads as not known. A record read again whose only change is the hardware NVD names is news for findings; one read again with
// none, where the row was written before, is not.
func TestNVDHardware_StoredAndReadWithTheRow(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, db := newStore(t)
	applyV(t, db, epoch0, kevFeedID, []Vuln{vuln("CVE-2026-33790", "Juniper", "Junos OS", "2026-11-01")}, false)
	osRow := AffectedRow{CPE: "cpe:2.3:o:juniper:junos:*:*:*:*:*:*:*:*", EndExcl: "21.2"}
	rec := NVDRecord{CVE: "CVE-2026-33790", Published: epoch0.AddDate(0, -1, 0), LastModified: epoch0.Add(-time.Hour), Status: "Analyzed",
		Affected: []AffectedRow{osRow}, Hardware: [][]string{{"juniper:srx300", "juniper:srx320"}}}
	write(t, db, func(tx *sql.Tx) error { return storeRecords(ctx, tx, []NVDRecord{rec}, epoch0) })
	read := func() Range {
		t.Helper()
		rs, err := readRanges(ctx, db.Reader(), `WHERE r.cve = 'CVE-2026-33790' AND r.origin = 'nvd'`)
		if err != nil || len(rs) != 1 {
			t.Fatal(rs, err)
		}
		return rs[0]
	}
	if r := read(); !r.HardwareRead || !slices.Equal(r.Hardware, []string{"juniper:srx300", "juniper:srx320"}) {
		t.Fatalf("stored %+v", r)
	}
	aff, err := s.KevAffected(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if a := aff["CVE-2026-33790"]; len(a) != 1 || !a[0].HardwareRead || len(a[0].Hardware) != 2 {
		t.Fatalf("KevAffected %+v", a)
	}

	// a row written before the reader kept the hardware
	write(t, db, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE feeds_cve_range SET hardware = NULL WHERE cve = 'CVE-2026-33790'`)
		return err
	})
	if r := read(); r.HardwareRead || r.Hardware != nil || r.AffectedRow().HardwareRead {
		t.Fatalf("a row written before reads as known: %+v", r)
	}
	none := rec
	none.Hardware = [][]string{{}}
	same := func(r NVDRecord) bool {
		t.Helper()
		var ok bool
		if err := db.Write(ctx, func(tx *sql.Tx) (err error) { ok, err = sameNVDRanges(ctx, tx, r); return err }); err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if !same(none) {
		t.Error("a row read again with no hardware where none was kept is news")
	}
	if same(rec) {
		t.Error("the hardware NVD names now is no news")
	}

	// a stored value that does not read may be any device
	write(t, db, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE feeds_cve_range SET hardware = '[1]' WHERE cve = 'CVE-2026-33790'`)
		return err
	})
	if r := read(); !r.HardwareRead || !slices.Equal(r.Hardware, []string{HardwareMany}) {
		t.Fatalf("unreadable hardware %+v", r)
	}
}

// A box whose NVD rows an older reader wrote reads NVD's whole set once more for the hardware (walkReaderOwed); one whose rows the
// current reader wrote (a new box), or that finished such a walk, does not.
func TestNVDHardware_AWalkIsOwedOnceForRowsWrittenBefore(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, db := newStore(t)
	const url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
	owed := func() bool {
		t.Helper()
		ok, err := s.walkReaderOwed(ctx, url)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	rec := NVDRecord{CVE: "CVE-2026-33790", Published: epoch0.AddDate(0, -1, 0), LastModified: epoch0.Add(-time.Hour), Status: "Analyzed",
		Affected: []AffectedRow{{CPE: "cpe:2.3:o:juniper:junos:*:*:*:*:*:*:*:*", EndExcl: "21.2"}}, Hardware: [][]string{{"juniper:srx300"}}}
	applyV(t, db, epoch0, kevFeedID, []Vuln{vuln("CVE-2026-33790", "Juniper", "Junos OS", "2026-11-01")}, false)
	write(t, db, func(tx *sql.Tx) error { return storeRecords(ctx, tx, []NVDRecord{rec}, epoch0) })
	if owed() {
		t.Error("rows the current reader wrote owe a walk")
	}
	write(t, db, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE feeds_cve_range SET hardware = NULL WHERE origin = 'nvd'`)
		return err
	})
	if !owed() {
		t.Error("rows written before owe no walk")
	}
	end := recentCursor{URL: walkReaderURL(url), Mode: modeDone, From: epoch0, To: epoch0, Until: epoch0}
	write(t, db, func(tx *sql.Tx) error { return saveNVDCursor(ctx, tx, selectorWalkReader, end) })
	if owed() {
		t.Error("a finished walk of the current reader is owed again")
	}
	old := recentCursor{URL: url + "#nvd-1", Mode: modeDone, From: epoch0, To: epoch0, Until: epoch0}
	write(t, db, func(tx *sql.Tx) error { return saveNVDCursor(ctx, tx, selectorWalkReader, old) })
	if !owed() {
		t.Error("a walk of an older reader counts for the current one")
	}
	started := recentCursor{URL: walkReaderURL(url), Mode: modeWalk, From: epoch0, To: epoch0, Until: epoch0}
	write(t, db, func(tx *sql.Tx) error { return saveNVDCursor(ctx, tx, selectorWalkReader, started) })
	if !owed() {
		t.Error("a walk of the current reader that is not finished counts as read")
	}
}

// A walk an older build started and this build finished read part of NVD's set with the older reader: it marks nothing, and the next
// pull reads the whole set again from its first record; that walk's end marks it read (walk_reader), and none is owed after it.
func TestNVDHardware_AWalkAnOlderBuildStartedIsReadAgain(t *testing.T) {
	t.Parallel()
	e, n := catalogueEnv(t)
	ctx := t.Context()
	n.walk = []string{"CVE-2019-0001", "CVE-2019-0002"}
	var url string
	if err := e.db.Reader().QueryRowContext(ctx, `SELECT url FROM feeds_source WHERE id = ?`, recentFeedID).Scan(&url); err != nil {
		t.Fatal(err)
	}
	// a kept CVE whose NVD row an older reader wrote (no hardware kept), and that build's walk half done
	applyV(t, e.db, epoch0, kevFeedID, []Vuln{vuln("CVE-2018-0500", "Juniper", "Junos OS", "2026-11-01")}, false)
	rec := NVDRecord{CVE: "CVE-2018-0500", Published: epoch0.AddDate(-1, 0, 0), LastModified: epoch0.Add(-time.Hour), Status: "Analyzed",
		Affected: []AffectedRow{{CPE: "cpe:2.3:o:juniper:junos:*:*:*:*:*:*:*:*", EndExcl: "21.2"}}, Hardware: [][]string{{}}}
	write(t, e.db, func(tx *sql.Tx) error { return storeRecords(ctx, tx, []NVDRecord{rec}, epoch0) })
	write(t, e.db, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE feeds_cve_range SET hardware = NULL WHERE origin = 'nvd'`); err != nil {
			return err
		}
		half := recentCursor{URL: url, Mode: modeWalk, From: e.clock(), To: e.clock(), Until: e.clock(), NextIndex: 1, Total: 2}
		return saveNVDCursor(ctx, tx, selectorWalk, half)
	})
	owed := func() bool {
		t.Helper()
		ok, err := e.svc.st.walkReaderOwed(ctx, url)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if err := e.svc.Fetch(ctx, recentFeedID); err != nil {
		t.Fatal(err)
	}
	if got := n.requests("walk"); len(got) != 1 || !strings.HasPrefix(got[0], "walk 1 ") {
		t.Fatalf("the older build's walk goes on: %v", got)
	}
	if !owed() {
		t.Fatal("a walk an older build started marks the set read by the current reader")
	}
	e.setNow(e.clock().Add(25 * time.Hour))
	if err := e.svc.Fetch(ctx, recentFeedID); err != nil {
		t.Fatal(err)
	}
	if got := n.requests("walk"); len(got) != 2 || !strings.HasPrefix(got[1], "walk 0 ") {
		t.Fatalf("the walk the current reader owes: %v", got)
	}
	if owed() {
		t.Fatal("the current reader's own walk did not mark the set read")
	}
	e.setNow(e.clock().Add(8 * 24 * time.Hour))
	if err := e.svc.Fetch(ctx, recentFeedID); err != nil {
		t.Fatal(err)
	}
	if got := n.requests("walk"); len(got) != 2 {
		t.Fatalf("walked again after the mark: %v", got)
	}
}
