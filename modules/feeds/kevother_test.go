package feeds

import (
	"database/sql"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// An exploited-list entry that words the product otherwise than the CVE record ("Acme Widget Suite" beside the record's "Widget
// Server") keeps the record's rows of that product, read beside NVD's and only ever saying "affected": the list's wording never loses
// the vendor's word that a version is affected, and another product's complete list never decides "not affected" for it. A CVE NVD
// has no rows for keeps the view as it was (the entry's own product only).
func TestKevAffected_TheRecordsOtherProductsOnlyEverSayAffected(t *testing.T) {
	t.Parallel()
	s, db := newStore(t)
	applyV(t, db, epoch0, "cisa-kev", []Vuln{vuln("CVE-2026-7101", "Acme", "Widget Suite", "2026-11-01"), vuln("CVE-2026-7102", "Acme", "Widget Suite", "2026-11-01")}, false)
	var recs []CVERecord
	for _, cve := range []string{"CVE-2026-7101", "CVE-2026-7102"} {
		r, err := ParseCVERecord(recordJSON(cve, "2026-11-01", `{"vendor":"Acme","product":"Widget Server","defaultStatus":"unaffected","versions":[{"version":"2.0","lessThan":"2.1.4","status":"affected","versionType":"custom"}]}`), cve)
		if err != nil {
			t.Fatal(err)
		}
		recs = append(recs, r)
	}
	write(t, db, func(tx *sql.Tx) error {
		k, err := recordKeepOf(t.Context(), tx, epoch0, nil)
		if err != nil {
			return err
		}
		if _, err := writeRecords(t.Context(), tx, recs, k, epoch0); err != nil {
			return err
		}
		_, err = tx.ExecContext(t.Context(), `INSERT INTO feeds_cve_range (cve, origin, part, vendor, product, cpe, start_incl, start_excl, end_incl, end_excl)
VALUES ('CVE-2026-7101', 'nvd', 'a', 'acme', 'widget_suite', 'cpe:2.3:a:acme:widget_suite:*:*:*:*:*:*:*:*', '2.0', '', '', '2.1.4')`)
		return err
	})
	aff, err := s.KevAffected(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var nvd, record int
	for _, r := range aff["CVE-2026-7101"] {
		switch r.CPE {
		case "cpe:2.3:a:acme:widget_suite:*:*:*:*:*:*:*:*":
			nvd++
		case "cpe:2.3:*:acme:widgetserver:*:*:*:*:*:*:*:*":
			record++
			if !r.AffectedOnly || r.VendorList || r.StartIncl != "2.0" || r.EndExcl != "2.1.4" {
				t.Errorf("the record's row of its other product %+v: want 2.0 before 2.1.4, only ever affected", r)
			}
		default:
			t.Errorf("unexpected row %+v", r)
		}
	}
	if nvd != 1 || record != 1 {
		t.Errorf("CVE with NVD's rows: %d NVD rows and %d record rows, want 1 and 1 (%s)", nvd, record, fmt.Sprint(aff["CVE-2026-7101"]))
	}
	if got := aff["CVE-2026-7102"]; len(got) != 0 {
		t.Errorf("CVE without NVD's rows: %+v, want none (the entry's own product has no row)", got)
	}
}

// A record that lists a product's trains as rows from no start, each before its own fixed release ("before 31.0.1", "before 28.3.1",
// "before 15.16.0": the vendor's stable line and two extended-support lines), does not mean what a row says read alone: "before
// 31.0.1" would call 28.3.1 and 15.16.0, which the same record names as fixed releases, affected: it would open the exploited CVE on a
// device that installed its line's fix and name another line's release as the fix. Each row is read for its own line (ownLines: 16 before
// 28.3.1, 29 before 31.0.1), beside NVD's rows of the product the exploited list names, and so are the rows of a product whose trains each
// start where they begin ("2.0 before 2.1.4", "3.0 before 3.0.9").
func TestKevAffected_ARecordsLadderOfTrainsNeverCallsAFixedReleaseAffected(t *testing.T) {
	t.Parallel()
	s, db := newStore(t)
	const cve = "CVE-2026-7103"
	applyV(t, db, epoch0, "cisa-kev", []Vuln{vuln(cve, "Acme", "Widget Suite", "2026-11-01")}, false)
	r, err := ParseCVERecord(recordJSON(cve, "2026-11-01", `{"vendor":"Acme","product":"Widget Mail","defaultStatus":"unaffected","versions":[
{"version":"unspecified","lessThan":"31.0.1","status":"affected","versionType":"custom"},
{"version":"unspecified","lessThan":"28.3.1","status":"affected","versionType":"custom"},
{"version":"unspecified","lessThan":"15.16.0","status":"affected","versionType":"custom"}]},
{"vendor":"Acme","product":"Widget Server","defaultStatus":"unaffected","versions":[
{"version":"2.0","lessThan":"2.1.4","status":"affected","versionType":"custom"},
{"version":"3.0","lessThan":"3.0.9","status":"affected","versionType":"custom"}]}`), cve)
	if err != nil {
		t.Fatal(err)
	}
	write(t, db, func(tx *sql.Tx) error {
		k, err := recordKeepOf(t.Context(), tx, epoch0, nil)
		if err != nil {
			return err
		}
		if _, err := writeRecords(t.Context(), tx, []CVERecord{r}, k, epoch0); err != nil {
			return err
		}
		_, err = tx.ExecContext(t.Context(), `INSERT INTO feeds_cve_range (cve, origin, part, vendor, product, cpe, start_incl, start_excl, end_incl, end_excl)
VALUES (?, 'nvd', 'a', 'acme', 'widget_mail', 'cpe:2.3:a:acme:widget_mail:*:*:*:*:*:*:*:*', '', '', '', '15.16.0')`, cve)
		return err
	})
	aff, err := s.KevAffected(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range aff[cve] {
		if r.CPE == "cpe:2.3:a:acme:widget_mail:*:*:*:*:*:*:*:*" {
			continue // NVD's
		}
		got = append(got, r.CPE+" "+r.StartIncl+r.StartExcl+"-"+r.EndExcl+r.EndIncl)
	}
	want := []string{"cpe:2.3:*:acme:widgetmail:*:*:*:*:*:*:*:* -15.16.0", "cpe:2.3:*:acme:widgetmail:*:*:*:*:*:*:*:* 16-28.3.1",
		"cpe:2.3:*:acme:widgetmail:*:*:*:*:*:*:*:* 29-31.0.1", "cpe:2.3:*:acme:widgetserver:*:*:*:*:*:*:*:* 2.0-2.1.4",
		"cpe:2.3:*:acme:widgetserver:*:*:*:*:*:*:*:* 3.0-3.0.9"}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Errorf("the record's rows read beside NVD's:\n got %q\nwant %q", got, want)
	}
}

// The trains of a record read beside NVD's for a product the exploited list does not name, as other vendors write them. Trains written
// by their last affected release ("31.0.0 and earlier", "28.3.0 and earlier") are a ladder too: the widest row would call 28.3.1, the
// release after the extended-support line's last affected one, affected, so only the lowest is read. A release listed alone is not a
// train, and a row for another operating system's builds is not a train of this one: each is read. A version whose numbers equal a
// bound but whose text differs ("2.0-h1" beside "2.0") is not compared, so no row is dropped for it.
func TestOtherRecordRows_ATrainLadderIsReadAsTheVendorMeansIt(t *testing.T) {
	t.Parallel()
	row := func(si, ei, ee string, platforms ...string) Range {
		return Range{CVE: "CVE-2026-7104", Origin: OriginCNA, Vendor: "acme", Product: "widgetmail", StartIncl: si, EndIncl: ei, EndExcl: ee,
			VersionType: "custom", DefaultStatus: DefaultUnknown, Platforms: platforms}
	}
	cases := []struct {
		name string
		rows []Range
		want []string
	}{
		{"last affected ladder", []Range{row("", "31.0.0", ""), row("", "28.3.0", ""), row("", "15.15.0", "")}, []string{"-15.15.0"}},
		{"release listed alone", []Range{row("", "", "2.0"), row("1.5", "1.5", "")}, []string{"-2.0", "1.5"}},
		{"one train per system", []Range{row("", "", "5.3.9", "windows"), row("", "", "5.3", "linux")}, []string{"-5.3.9", "-5.3"}},
		{"hotfix beside its base release", []Range{row("1.0", "2.0", ""), row("2.0", "", "2.0-h1")}, []string{"1.0-2.0", "2.0-2.0-h1"}},
	}
	for _, c := range cases {
		var got []string
		for _, r := range otherRecordRows(c.rows, "Acme", "Widget Suite") {
			if r.StartIncl == "" && r.EndIncl == "" && r.EndExcl == "" { // one release: its version is in the CPE
				got = append(got, strings.Split(r.CPE, ":")[5])
				continue
			}
			got = append(got, r.StartIncl+"-"+r.EndIncl+r.EndExcl)
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: read %q, want %q", c.name, got, c.want)
		}
	}
}
