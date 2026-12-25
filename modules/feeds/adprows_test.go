package feeds

import (
	"database/sql"
	"slices"
	"testing"
)

func adpRow(vendor, product, si, ee string) Range {
	return Range{CVE: "CVE-2026-8001", Origin: OriginADP, Vendor: vendor, Product: product, StartIncl: si, EndExcl: ee, DefaultStatus: DefaultUnknown}
}

func nvdRow(vendor, product, si, ee string) Range {
	return Range{CVE: "CVE-2026-8001", Origin: OriginNVD, Part: "a", Vendor: vendor, Product: product, CPE: "cpe:2.3:a:" + vendor + ":" + product + ":*:*:*:*:*:*:*:*", StartIncl: si, EndExcl: ee}
}

func productsOf(rs []Range, origin string) []string {
	var out []string
	for _, r := range rs {
		if r.Origin == origin {
			out = append(out, r.Vendor+":"+r.Product)
		}
	}
	return out
}

// A third party's ADP row of a product that neither NVD nor the CNA names is read beside NVD's rows, and says only "affected".
func TestMatchRows_AnADPRowOfAnotherProductIsReadBesideNVD(t *testing.T) {
	t.Parallel()
	rows := []Range{
		nvdRow("openssl", "openssl", "1.0.2", "1.0.2zd"),
		adpRow("siemens", "SIMATIC S7-1500", "V2.0", "V2.9"),
		adpRow("siemens", "SIMATIC S7-1500", "V2.0", "V2.9"), // the same row from a second container
		adpRow("siemens", "SINEC NMS", "", ""),
	}
	rows[1].DefaultStatus, rows[3].DefaultStatus = DefaultUnaffected, DefaultUnaffected
	got := matchRows(rows)
	if want := []string{"siemens:SIMATIC S7-1500", "siemens:SINEC NMS"}; !slices.Equal(productsOf(got, OriginADP), want) {
		t.Fatalf("ADP rows read %v, want %v (one row for the same row twice)", productsOf(got, OriginADP), want)
	}
	for _, r := range got {
		if r.Origin != OriginADP {
			continue
		}
		if !r.AffectedOnly || r.VendorList || r.VendorCNA || r.DefaultStatus == DefaultUnaffected {
			t.Errorf("ADP row %+v: want only ever affected, never a complete list, never defaultStatus unaffected", r)
		}
	}
}

// An ADP row never speaks for a product NVD or the CNA names: their fixed and not-affected statements stand, whatever the ADP lists, and the
// same product under another spelling counts as the same product.
func TestMatchRows_AnADPRowNeverOverridesAnotherOriginsWordOnTheSameProduct(t *testing.T) {
	t.Parallel()
	nvd := nvdRow("siemens", "simatic_s7-1500", "2.0", "2.5") // 2.5 is NVD's fixed release
	cna := Range{CVE: "CVE-2026-8001", Origin: OriginCNA, Vendor: "siemens", Product: "SINEC NMS", EndExcl: "3.0", DefaultStatus: DefaultUnaffected}
	rows := []Range{
		nvd, cna,
		adpRow("Siemens", "SIMATIC S7-1500", "2.0", ""),   // NVD's product, spelled as the record writes it
		adpRow("siemens", "SINEC NMS", "", ""),            // the CNA's product: every version
		adpRow("siemens", "sinec_nms", "2.0", "9.9"),      // the CNA's product under NVD's spelling
		adpRow("siemens", "RUGGEDCOM APE1808", "", "1.2"), // named by no one else
	}
	got := matchRows(rows)
	if want := []string{"siemens:RUGGEDCOM APE1808"}; !slices.Equal(productsOf(got, OriginADP), want) {
		t.Errorf("ADP rows read %v, want only the product no other origin names %v", productsOf(got, OriginADP), want)
	}
	if len(productsOf(got, OriginNVD)) != 1 || len(productsOf(got, OriginCNA)) != 1 {
		t.Errorf("NVD's and the CNA's rows are changed: %+v", got)
	}
	// no NVD row: the rows of the record are read as before, the ADP's among them
	if got := matchRows(rows[1:]); len(productsOf(got, OriginADP)) != 4 {
		t.Errorf("without NVD's rows: %v", productsOf(got, OriginADP))
	}
}

// The exploited-list view and Ranges read the ADP row of a product NVD does not name beside NVD's rows, and a product NVD names keeps
// NVD's word alone: a version NVD states fixed is not called affected by an ADP.
func TestKevAffectedAndRanges_ADPRowsBesideNVD(t *testing.T) {
	t.Parallel()
	s, db := newStore(t)
	const cve = "CVE-2026-8002"
	applyV(t, db, epoch0, "cisa-kev", []Vuln{vuln(cve, "OpenSSL", "OpenSSL", "2026-11-01")}, false)
	write(t, db, func(tx *sql.Tx) error {
		ins := `INSERT INTO feeds_cve_range (cve, origin, part, vendor, product, cpe, start_incl, start_excl, end_incl, end_excl, default_status) VALUES (?, ?, ?, ?, ?, ?, ?, '', '', ?, ?)`
		for _, r := range [][]any{
			{cve, "nvd", "a", "openssl", "openssl", "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*", "1.0.2", "1.0.2zd", ""},
			{cve, "adp", "", "siemens", "simatic_s7-1500", "", "2.0", "2.9", "unaffected"},
			{cve, "adp", "", "openssl", "openssl", "", "1.0.2", "1.1.0", "unknown"}, // NVD's product: ignored
		} {
			if _, err := tx.ExecContext(t.Context(), ins, r...); err != nil {
				return err
			}
		}
		return nil
	})
	aff, err := s.KevAffected(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var nvd, adp int
	for _, r := range aff[cve] {
		switch r.CPE {
		case "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*":
			nvd++
			if r.AffectedOnly || r.EndExcl != "1.0.2zd" {
				t.Errorf("NVD's row changed: %+v", r)
			}
		case "cpe:2.3:*:siemens:simatic_s7-1500:*:*:*:*:*:*:*:*":
			adp++
			if !r.AffectedOnly || r.VendorList || r.DefaultUnaffected || r.StartIncl != "2.0" || r.EndExcl != "2.9" {
				t.Errorf("the ADP's row %+v: want 2.0 before 2.9, only ever affected", r)
			}
		default:
			t.Errorf("unexpected row %+v", r)
		}
	}
	if nvd != 1 || adp != 1 {
		t.Errorf("%d NVD rows and %d ADP rows, want 1 and 1: %+v", nvd, adp, aff[cve])
	}
	rs, err := s.Ranges(t.Context(), []ProductKey{{Vendor: "siemens", Product: "simatic_s7-1500"}, {Vendor: "openssl", Product: "openssl"}})
	if err != nil {
		t.Fatal(err)
	}
	if got := productsOf(rs, OriginADP); !slices.Equal(got, []string{"siemens:simatic_s7-1500"}) {
		t.Errorf("Ranges: ADP rows %v, want the Siemens row once", got)
	}
}

// NVD writes a product with a kind word ("dir-600_firmware"), an advisory without it ("DIR-600"): one product, so NVD's word stands.
// Two products that merely start alike are not one.
func TestMatchRows_AnADPRowOfNVDsProductWithAKindWordIsTheSameProduct(t *testing.T) {
	t.Parallel()
	rows := []Range{
		nvdRow("dlink", "dir-600_firmware", "", "2.17"),
		nvdRow("acme", "box", "", "2.0"),
		adpRow("D-Link", "DIR-600", "", ""),    // NVD's product without its kind word
		adpRow("acme", "box_hardware", "", ""), // the other way round
		adpRow("acme", "boxer", "", ""),        // another product
		adpRow("dlink", "dir-605l", "", "2.0"), // another product of the vendor
		adpRow("acme", "firmware", "", ""),     // nothing left once the word goes: no stripping
	}
	got := productsOf(matchRows(rows), OriginADP)
	if want := []string{"acme:boxer", "dlink:dir-605l", "acme:firmware"}; !slices.Equal(got, want) {
		t.Errorf("ADP rows read %v, want %v", got, want)
	}
}

// A third party lists a product's trains as rows from no start, each before its own fix: read alone, "before 31.0.1" calls the fixed
// releases 28.3.1 and 15.16.0 affected. The exploited-list view reads such an ADP row as it reads a CNA's (callsAFixAffected): not at
// all, while the row no other fix falls in stays.
func TestKevAffected_AnADPsLadderOfTrainsNeverCallsAFixedReleaseAffected(t *testing.T) {
	t.Parallel()
	s, db := newStore(t)
	const cve = "CVE-2026-8003"
	applyV(t, db, epoch0, "cisa-kev", []Vuln{vuln(cve, "OpenSSL", "OpenSSL", "2026-11-01")}, false)
	write(t, db, func(tx *sql.Tx) error {
		ins := `INSERT INTO feeds_cve_range (cve, origin, part, vendor, product, cpe, start_incl, start_excl, end_incl, end_excl, default_status) VALUES (?, ?, ?, ?, ?, ?, '', '', '', ?, 'unknown')`
		for _, r := range [][]any{
			{cve, "nvd", "a", "openssl", "openssl", "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*", "1.0.2zd"},
			{cve, "adp", "", "acme", "mail", "", "31.0.1"},
			{cve, "adp", "", "acme", "mail", "", "28.3.1"},
			{cve, "adp", "", "acme", "mail", "", "15.16.0"},
		} {
			if _, err := tx.ExecContext(t.Context(), ins, r...); err != nil {
				return err
			}
		}
		return nil
	})
	aff, err := s.KevAffected(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var ends []string
	for _, r := range aff[cve] {
		if r.ADPRow {
			ends = append(ends, r.EndExcl)
		}
	}
	if !slices.Equal(ends, []string{"15.16.0"}) {
		t.Errorf("ADP rows read with ends %v, want only the one no other row's fix falls in (15.16.0)", ends)
	}
}

// Without NVD's rows, an ADP's versions of a product the CNA names are read on the systems the CNA limits every entry of it to, whoever each
// says makes it: the ADP that writes the versions anew leaves the system out.
func TestMatchRows_AnADPRowIsReadOnTheCNAsSystems(t *testing.T) {
	t.Parallel()
	cna := func(sys ...string) Range {
		return Range{CVE: "CVE-2026-8001", Origin: OriginCNA, Vendor: "fernlang", Product: "fernruntime", VersionType: UnreadNotation, Platforms: sys}
	}
	for name, c := range map[string]struct {
		rows []Range
		want [][]string
	}{
		"limited to two systems":  {[]Range{cna("linux"), cna("macos"), adpRow("fernlang_foundation", "fernruntime", "3.12.0", "3.14.0")}, [][]string{{"linux"}, {"macos"}}},
		"one entry on any system": {[]Range{cna("linux"), cna(), adpRow("fernlang_foundation", "fernruntime", "3.12.0", "3.14.0")}, [][]string{nil}},
		"another product":         {[]Range{cna("linux"), adpRow("fernlang", "ferneditor", "3.12.0", "3.14.0")}, [][]string{nil}},
	} {
		var got [][]string
		for _, r := range matchRows(c.rows) {
			if r.Origin == OriginADP {
				got = append(got, r.Platforms)
			}
		}
		if !slices.EqualFunc(got, c.want, slices.Equal[[]string]) {
			t.Errorf("%s: the ADP's rows are read on %v, want %v", name, got, c.want)
		}
	}
}
