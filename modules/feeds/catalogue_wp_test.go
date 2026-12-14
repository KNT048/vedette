package feeds

import (
	"database/sql"
	"fmt"
	"slices"
	"testing"
)

// The plugins and themes a record names by folder reach the exploited-list view whatever the list's own words are, are a partial list,
// and are no candidate product for the AI's identification of software.
func TestKevAffected_AFolderRowReachesTheListedCVEWhateverTheListCallsTheProduct(t *testing.T) {
	t.Parallel()
	s, db := newStore(t)
	applyV(t, db, epoch0, "cisa-kev", []Vuln{vuln("CVE-2025-66533", "Liquid Web / StellarWP", "GiveWP", "2026-11-01"),
		vuln("CVE-2025-66534", "Acme", "Widget Plugin", "2026-11-02")}, false)
	entry := fmt.Sprintf(patchstackEntry, "Liquid Web / StellarWP", "GiveWP", "give", "https://wordpress.org/plugins")
	recs := []CVERecord{}
	for _, c := range []string{"CVE-2025-66533", "CVE-2025-66534"} {
		r, err := ParseCVERecord(wpRecord(c, "Patchstack", entry), c)
		if err != nil {
			t.Fatal(err)
		}
		recs = append(recs, r)
	}
	write(t, db, func(tx *sql.Tx) error { // the second CVE has NVD's rows too
		_, err := applyAffected(t.Context(), tx, map[string][]AffectedRow{"CVE-2025-66534": {{CPE: "cpe:2.3:a:acme:widget:*:*:*:*:*:wordpress:*:*", EndExcl: "3.0"}}}, false, epoch0)
		return err
	})
	write(t, db, func(tx *sql.Tx) error {
		k, err := recordKeepOf(t.Context(), tx, epoch0, nil)
		if err != nil {
			return err
		}
		_, err = writeRecords(t.Context(), tx, recs, k, epoch0)
		return err
	})
	aff, err := s.KevAffected(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	const slugCPE = "cpe:2.3:a:wordpressplugin:give:*:*:*:*:*:wordpress:*:*"
	only := aff["CVE-2025-66533"]
	if len(only) != 1 || only[0].CPE != slugCPE || only[0].EndIncl != "4.13.1" || only[0].VendorList || only[0].AffectedOnly {
		t.Fatalf("CVE without NVD rows: %+v", only)
	}
	beside := aff["CVE-2025-66534"]
	if len(beside) != 2 || !slices.ContainsFunc(beside, func(r AffectedRow) bool { return r.CPE == slugCPE && r.AffectedOnly }) {
		t.Fatalf("CVE with NVD rows: %+v, want the folder row beside NVD's, only ever \"affected\"", beside)
	}
	src, err := s.RangesFromCVEOrg(t.Context())
	if err != nil || src["CVE-2025-66533"] != rangesCVEOrgPartial || src["CVE-2025-66534"] != "" {
		t.Fatalf("RangesFromCVEOrg = %v %v", src, err)
	}
	prods, err := s.CatalogueProducts(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range prods {
		if IsWordPressSlugVendor(p.Vendor) {
			t.Fatalf("a folder offered as a product the AI may choose: %+v", p)
		}
	}
}
