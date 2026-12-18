package feeds

import (
	"database/sql"
	"testing"
)

// The example CVE of a shared software identification: one catalogue CVE that names the product by its key's kind, the same for the
// same catalogue: a CVE on an exploited list first, then the lowest id by year and number (CVE-2026-9999 before CVE-2026-10000).
func TestExampleCVE_OneCVEOfTheKeyChosenTheSameWay(t *testing.T) {
	t.Parallel()
	s, db := newStore(t)
	now := epoch0
	write(t, db, func(tx *sql.Tx) error {
		box := []AffectedRow{{CPE: "cpe:2.3:a:acme:box:*:*:*:*:*:*:*:*", EndExcl: "2.0"}}
		if err := storeRecords(t.Context(), tx, []NVDRecord{
			{CVE: "CVE-2026-10000", Published: now, LastModified: now, Status: "Analyzed", Affected: box},
			{CVE: "CVE-2026-9999", Published: now, LastModified: now, Status: "Analyzed", Affected: box},
			{CVE: "CVE-2026-0203", Published: now, LastModified: now, Status: "Received", Affected: []AffectedRow{}},
		}, now); err != nil {
			return err
		}
		k, err := recordKeepOf(t.Context(), tx, now, nil)
		if err != nil {
			return err
		}
		_, err = writeRecords(t.Context(), tx, []CVERecord{{CVE: "CVE-2026-0203", State: RecordPublished, Assigner: "acme",
			Ranges: []Range{{CVE: "CVE-2026-0203", Origin: OriginCNA, Vendor: "acme", Product: "tool", EndExcl: "1.9", DefaultStatus: DefaultUnaffected}}}}, k, now)
		return err
	})
	ask := func(kind, vendor, product, want string) {
		t.Helper()
		got, err := s.ExampleCVE(t.Context(), kind, vendor, product)
		if err != nil || got != want {
			t.Errorf("ExampleCVE(%s, %s, %s) = %q, %v; want %q", kind, vendor, product, got, err, want)
		}
	}
	ask("cpe", "acme", "box", "CVE-2026-9999")
	ask("record", "acme", "tool", "CVE-2026-0203")
	ask("record", "acme", "box", "")
	ask("kev", "acme", "box", "")
	if _, err := s.ExampleCVE(t.Context(), "other", "acme", "box"); err == nil {
		t.Error("an unknown kind was answered")
	}
	write(t, db, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(t.Context(), `INSERT INTO feeds_source (id, builtin, name, kind, format, url, parser, created_at)
VALUES ('cf-own', 0, 'Own list', 'vulnerabilities', 'json', 'https://feeds.example.com/x.json', '{}', '2026-11-05T00:00:00.000Z')`); err != nil {
			return err
		}
		_, err := tx.ExecContext(t.Context(), `INSERT INTO feeds_kev (cve, list, source_id, vendor, product, name, date_added, updated_at)
VALUES ('CVE-2026-10000', 'custom:cf-own', 'cf-own', ' Acme ', 'Box', 'x', '2026-11-05', '2026-11-05T00:00:00.000Z')`)
		return err
	})
	ask("cpe", "acme", "box", "CVE-2026-10000") // on an exploited list first
	ask("kev", "acme", "box", "CVE-2026-10000") // the list's own words, lower-cased and trimmed
}
