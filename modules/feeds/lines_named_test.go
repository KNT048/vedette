package feeds

import (
	"database/sql"
	"slices"
	"testing"
)

// A CVE only a maker's bulletin ties to a product (NVD lists CVE-2022-0778 for OpenSSL alone, the HPE bulletin says iLO 4 below 2.81) is
// compared for a device that runs the product: LineNamedCVEs names the CVEs the by-name sources state for the products keep accepts,
// and none of a source switched off or of a product the devices do not run.
func TestLineNamedCVEs_TheCVEsAMakerStatesForWhatTheDevicesRun(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	write(t, e.db, func(tx *sql.Tx) error {
		for _, c := range []string{"CVE-2022-0778", "CVE-2023-28083", "CVE-2024-11111"} {
			if _, err := tx.ExecContext(ctx, `INSERT INTO feeds_cve (cve, published, nvd_status, updated_at) VALUES (?, '2022-03-15T00:00:00.000Z', 'Analyzed', '2026-11-01T00:00:00.000Z')`, c); err != nil {
				return err
			}
		}
		_, err := applyLines(ctx, tx, e.clock(), advisoriesFeedID, []lineStatement{
			{CVE: "CVE-2022-0778", Product: "hp|integrated lights-out 4", Rows: []lineRow{{Line: "0", Status: "affected", Fixed: "2.81", Explicit: true}}},
			{CVE: "CVE-2023-28083", Product: "hp|integrated lights-out 4", Rows: []lineRow{{Line: "0", Status: "affected", Fixed: "2.82", Explicit: true}}},
			{CVE: "CVE-2024-11111", Product: "hp|integrated lights-out 5", Rows: []lineRow{{Line: "0", Status: "affected", Fixed: "2.9", Explicit: true}}},
		})
		return err
	})
	st := NewStore(e.db)
	ilo4 := func(vendor, product string) bool { return vendor == "hp" && product == "integrated lights-out 4" }
	if got, err := st.LineNamedCVEs(ctx, ilo4); err != nil || !slices.Equal(got, []string{"CVE-2022-0778", "CVE-2023-28083"}) {
		t.Fatalf("CVEs stated for iLO 4: %v %v", got, err)
	}
	if got, err := st.LineNamedCVEs(ctx, func(string, string) bool { return false }); err != nil || len(got) != 0 {
		t.Fatalf("CVEs stated for nothing the devices run: %v %v", got, err)
	}
	write(t, e.db, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE feeds_source SET enabled = 0 WHERE id = ?`, advisoriesFeedID)
		return err
	})
	if got, err := st.LineNamedCVEs(ctx, ilo4); err != nil || len(got) != 0 {
		t.Fatalf("a source switched off still speaks: %v %v", got, err)
	}
}
