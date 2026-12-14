package feeds

import (
	"database/sql"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// nvdRunningOnRecord is an NVD record of an application affected only while it runs in some environment: an AND of the vulnerable
// application with the non-vulnerable entries of one node ("Chrome running on Android"), negated or not.
func nvdRunningOnRecord(id string, negate bool, env ...string) string {
	var es []string
	for _, e := range env {
		es = append(es, fmt.Sprintf(`{"vulnerable":false,"criteria":%q}`, e))
	}
	return fmt.Sprintf(`{"cve":{"id":%q,"published":"2026-01-15T10:00:00.000","lastModified":"2026-01-16T10:00:00.000","vulnStatus":"Analyzed",`+
		`"configurations":[{"operator":"AND","nodes":[`+
		`{"operator":"OR","cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*","versionEndExcluding":"150.0.1"}]},`+
		`{"operator":"OR","negate":%t,"cpeMatch":[%s]}]},`+
		`{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:google:v8:*:*:*:*:*:*:*:*","versionEndExcluding":"15.0"}]}]}]}}`, id, negate, strings.Join(es, ","))
}

// The systems of a "running on" condition are kept with the row, and PlatformsMore ends the list when the condition holds anything
// else: an application the product runs with, a negated node ("not on"), a name that does not read, or more systems than the reader
// keeps. Hardware beside the systems is kept apart and adds nothing. Before, only the systems were kept, so "Chrome running on
// macOS or with another application" read as "on macOS only".
func TestParseNVD_MarksARunningOnConditionWithMoreThanSystems(t *testing.T) {
	t.Parallel()
	os := func(v, p string) string { return "cpe:2.3:o:" + v + ":" + p + ":-:*:*:*:*:*:*:*" }
	many := make([]string, nvdMaxPlatforms+1)
	for i := range many {
		many[i] = os("microsoft", fmt.Sprintf("windows_%d", i))
	}
	recs := []string{
		nvdRunningOnRecord("CVE-2026-40001", false, os("google", "android")),
		nvdRunningOnRecord("CVE-2026-40002", false, os("apple", "macos"), "cpe:2.3:a:google:chrome_frame:-:*:*:*:*:*:*:*"),
		nvdRunningOnRecord("CVE-2026-40003", true, os("microsoft", "windows")),
		nvdRunningOnRecord("CVE-2026-40004", false, many...),
		nvdRunningOnRecord("CVE-2026-40005", false, os("google", "android"), "cpe:2.3:h:google:pixel_8:-:*:*:*:*:*:*:*"),
		nvdRunningOnRecord("CVE-2026-40006", false, os("apple", "iphone_os"), "cpe:2.3:o:*:anything:-:*:*:*:*:*:*:*"),
		nvdRunningOnRecord("CVE-2026-40007", false, "cpe:2.3:a:wordpress:wordpress:*:*:*:*:*:*:*:*"),
		strings.Replace(nvdRunningOnRecord("CVE-2026-40008", true, os("google", "android")), `"vulnerable":false`, `"vulnerable":true`, 1),
	}
	d, err := ParseNVD([]byte(fmt.Sprintf(`{"totalResults":%d,"vulnerabilities":[%s]}`, len(recs), strings.Join(recs, ","))))
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Records) != len(recs) {
		t.Fatalf("records %d", len(d.Records))
	}
	for i, want := range [][]string{
		{"google:android"},
		{"apple:macos", PlatformsMore},
		{PlatformsMore},
		append(slices.Collect(func(yield func(string) bool) {
			for i := range nvdMaxPlatforms {
				if !yield(fmt.Sprintf("microsoft:windows_%d", i)) {
					return
				}
			}
		}), PlatformsMore),
		{"google:android"},
		{"apple:iphone_os", PlatformsMore},
		{PlatformsMore},
		{PlatformsMore}, // a negated node of vulnerable entries only
	} {
		r := d.Records[i]
		if len(r.Platforms) != len(r.Affected) || len(r.Affected) != 2 {
			t.Fatalf("%s: %d platform lists for %d rows", r.CVE, len(r.Platforms), len(r.Affected))
		}
		if !slices.Equal(r.Platforms[0], want) {
			t.Errorf("%s: platforms %q, want %q", r.CVE, r.Platforms[0], want)
		}
		if len(r.Platforms[1]) != 0 { // the second configuration has no condition
			t.Errorf("%s: v8 row platforms %q", r.CVE, r.Platforms[1])
		}
	}
	if h := d.Records[4].Hardware[0]; !slices.Equal(h, []string{"google:pixel_8"}) {
		t.Errorf("hardware beside the systems: %q", h)
	}
}

// The platforms are stored with the row and read back with whether the reader that keeps the whole condition wrote it
// (platforms_read): a row written before reads as not read. A record read again whose only change is its condition's systems, or
// whose row was written before with a condition that names some, is news for findings (it may decide now); one with none is not.
// The record stamp does not change for the reader's mark nor for the flag, so kept matches and research do not look changed.
func TestNVDPlatforms_StoredAndReadWithTheRow(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, db := newStore(t)
	const cve = "CVE-2026-40001"
	applyV(t, db, epoch0, kevFeedID, []Vuln{vuln(cve, "Google", "Chromium", "2026-11-01")}, false)
	row := AffectedRow{CPE: "cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*", EndExcl: "150.0.1"}
	rec := NVDRecord{CVE: cve, Published: epoch0.AddDate(0, -1, 0), LastModified: epoch0.Add(-time.Hour), Status: "Analyzed",
		Affected: []AffectedRow{row}, Platforms: [][]string{{"google:android"}}, Hardware: [][]string{{}}}
	store := func(r NVDRecord) {
		t.Helper()
		write(t, db, func(tx *sql.Tx) error { return storeRecords(ctx, tx, []NVDRecord{r}, epoch0) })
	}
	read := func() Range {
		t.Helper()
		rs, err := readRanges(ctx, db.Reader(), `WHERE r.cve = ? AND r.origin = 'nvd'`, cve)
		if err != nil || len(rs) != 1 {
			t.Fatal(rs, err)
		}
		return rs[0]
	}
	same := func(r NVDRecord) bool {
		t.Helper()
		var ok bool
		if err := db.Write(ctx, func(tx *sql.Tx) (err error) { ok, err = sameNVDRanges(ctx, tx, r); return err }); err != nil {
			t.Fatal(err)
		}
		return ok
	}
	stamp := func() string {
		t.Helper()
		st, err := s.RecordStamps(ctx, []string{cve})
		if err != nil {
			t.Fatal(err)
		}
		return st[cve]
	}
	store(rec)
	if r := read(); !r.PlatformsRead || !slices.Equal(r.Platforms, []string{"google:android"}) || !r.AffectedRow().PlatformsRead {
		t.Fatalf("stored %+v", r)
	}
	aff, err := s.KevAffected(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if a := aff[cve]; len(a) != 1 || !a[0].PlatformsRead || !slices.Equal(a[0].Platforms, []string{"google:android"}) {
		t.Fatalf("KevAffected %+v", a)
	}
	if !same(rec) {
		t.Error("the same record read again is news")
	}
	read1 := stamp()

	// a row written before the reader kept the whole condition
	write(t, db, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE feeds_cve_range SET platforms_read = NULL WHERE cve = ?`, cve)
		return err
	})
	if r := read(); r.PlatformsRead || r.AffectedRow().PlatformsRead {
		t.Fatalf("a row written before reads as read: %+v", r)
	}
	if stamp() != read1 {
		t.Error("the reader's flag changes the record's stamp")
	}
	if same(rec) {
		t.Error("a row written before with systems in its condition, read again, is no news")
	}
	none := rec
	none.Platforms = [][]string{{}}
	write(t, db, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE feeds_cve_range SET platforms = '[]' WHERE cve = ?`, cve)
		return err
	})
	if !same(none) {
		t.Error("a row written before with no condition, read again with none, is news")
	}

	// the condition holds more than the systems: the mark is read, and neither it nor the flag stamps the row
	write(t, db, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE feeds_cve_range SET platforms = '["google:android"]', platforms_read = NULL WHERE cve = ?`, cve)
		return err
	})
	before := stamp()
	more := rec
	more.Platforms = [][]string{{"google:android", PlatformsMore}}
	if same(more) {
		t.Error("a condition read whole now with more than its systems is no news")
	}
	store(more)
	if r := read(); !r.PlatformsRead || !slices.Equal(r.Platforms, []string{"google:android", PlatformsMore}) {
		t.Fatalf("stored with the mark %+v", r)
	}
	if stamp() != before {
		t.Error("the reader's mark changes the record's stamp")
	}

	// a stored value that does not read: unknown for a row the current reader wrote, none for one written before
	write(t, db, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE feeds_cve_range SET platforms = '[1]' WHERE cve = ?`, cve)
		return err
	})
	if r := read(); !slices.Equal(r.Platforms, []string{PlatformsMore}) {
		t.Fatalf("unreadable platforms of a read row %+v", r)
	}
	write(t, db, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE feeds_cve_range SET platforms_read = NULL WHERE cve = ?`, cve)
		return err
	})
	if r := read(); len(r.Platforms) != 0 {
		t.Fatalf("unreadable platforms of a row written before %+v", r)
	}
}

// A box whose NVD rows were written before the reader kept the whole condition reads NVD's whole set once more (walkReaderOwed), as
// for the hardware; rows the current reader wrote owe none.
func TestNVDPlatforms_AWalkIsOwedForRowsWrittenBefore(t *testing.T) {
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
	rec := NVDRecord{CVE: "CVE-2026-40001", Published: epoch0.AddDate(0, -1, 0), LastModified: epoch0.Add(-time.Hour), Status: "Analyzed",
		Affected: []AffectedRow{{CPE: "cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*", EndExcl: "150.0.1"}}, Platforms: [][]string{{"google:android"}}, Hardware: [][]string{{}}}
	applyV(t, db, epoch0, kevFeedID, []Vuln{vuln("CVE-2026-40001", "Google", "Chromium", "2026-11-01")}, false)
	write(t, db, func(tx *sql.Tx) error { return storeRecords(ctx, tx, []NVDRecord{rec}, epoch0) })
	if owed() {
		t.Error("rows the current reader wrote owe a walk")
	}
	write(t, db, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE feeds_cve_range SET platforms_read = NULL WHERE origin = 'nvd'`)
		return err
	})
	if !owed() {
		t.Error("rows written before the whole condition was kept owe no walk")
	}
	if !strings.HasSuffix(walkReaderURL(url), "#nvd-3") {
		t.Errorf("reader %s", walkReaderURL(url))
	}
}

// The rows of the product's own CNA that the generic comparison does not read (a vendor findings reads with its own rules, a range in
// the vendor's notation) reach findings by their names and systems (MatchRead.VendorUnread); a row the comparison reads, a third
// party's and NVD's do not. Names are as stored (lower case).
func TestVendorUnread_TheVendorsRowsTheMatchDoesNotRead(t *testing.T) {
	t.Parallel()
	rows := []Range{
		{CVE: "CVE-2026-40010", Origin: OriginCNA, Vendor: "microsoft", Product: "net100runtime", StartIncl: "10.0.0", EndExcl: "10.0.5", VersionType: "custom", VendorCNA: true},
		{CVE: "CVE-2026-40010", Origin: OriginCNA, Vendor: "acme", Product: "widget", EndExcl: "2.0", VersionType: "vendor:custom", VendorCNA: true},
		{CVE: "CVE-2026-40010", Origin: OriginCNA, Vendor: "acme", Product: "gadget", EndExcl: "2.0", VersionType: "semver", VendorCNA: true},
		{CVE: "CVE-2026-40010", Origin: OriginCNA, Vendor: "microsoft", Product: "teams", EndExcl: "2.0", VersionType: "custom"},
		{CVE: "CVE-2026-40010", Origin: OriginNVD, Part: "a", Vendor: "microsoft", Product: ".net", CPE: "cpe:2.3:a:microsoft:.net:*:*:*:*:*:*:*:*", EndExcl: "10.0.5", VendorCNA: true},
	}
	got := vendorUnread(rows)
	if len(got) != 2 || !strings.Contains(got[0].CPE, ":microsoft:") || !strings.Contains(got[1].CPE, ":acme:widget:") {
		t.Fatalf("vendor rows the match does not read: %+v", got)
	}
}
