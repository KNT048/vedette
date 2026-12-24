package feeds

import (
	"database/sql"
	"reflect"
	"testing"
)

// ProductEnds reads every origin's rows of a product, the ones the match does not compare included.
func TestProductEnds_EveryOriginCounts(t *testing.T) {
	t.Parallel()
	const exact = "cpe:2.3:a:acme:widget_server:3.4.2:*:*:*:*:*:*:*"
	db := migratedDB(t)
	write(t, db, func(tx *sql.Tx) error {
		for _, cve := range []string{"CVE-2026-100901", "CVE-2026-100902", "CVE-2026-100903"} {
			if _, err := tx.ExecContext(t.Context(), `INSERT INTO feeds_cve (cve, assigner, updated_at) VALUES (?, 'acme', '2026-11-01T00:00:00.000Z')`, cve); err != nil {
				return err
			}
		}
		for _, q := range []string{
			// NVD's exact release and last affected release, and an ADP's fix
			rangeSQL("CVE-2026-100901", "nvd", "acme", "widget_server", exact, "", ""),
			rangeSQL("CVE-2026-100901", "adp", "acme", "widget_server", widgetCPE, "", "3.6.0"),
			// an ADP's row with no end, beside NVD's ended one
			rangeSQL("CVE-2026-100902", "nvd", "acme", "widget_server", exact, "", ""),
			rangeSQL("CVE-2026-100902", "adp", "acme", "widget_server", widgetCPE, "1.0", ""),
			// every version
			rangeSQL("CVE-2026-100903", "nvd", "acme", "widget_server", widgetCPE, "", ""),
		} {
			if _, err := tx.ExecContext(t.Context(), q); err != nil {
				return err
			}
		}
		return nil
	})
	got, err := NewStore(db).ProductEnds(t.Context(), []string{"CVE-2026-100901", "CVE-2026-100902", "CVE-2026-100903"})
	if err != nil {
		t.Fatal(err)
	}
	end := func(e ProductEnds) []ProductEnds {
		e.Vendor, e.Product = "acme", "widget_server"
		return []ProductEnds{e}
	}
	want := map[string][]ProductEnds{
		"CVE-2026-100901": end(ProductEnds{Before: []string{"3.6.0"}, UpTo: []string{"3.4.2"}}),
		"CVE-2026-100902": end(ProductEnds{Open: true, UpTo: []string{"3.4.2"}}),
		"CVE-2026-100903": end(ProductEnds{Open: true}),
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("ends %+v, want %+v", got, want)
	}
}
