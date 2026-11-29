package feeds

import (
	"database/sql"
	"fmt"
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
