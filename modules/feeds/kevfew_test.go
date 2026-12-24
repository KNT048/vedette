package feeds

import (
	"context"
	"database/sql"
	"reflect"
	"strings"
	"testing"
)

// planned is a query handle that notes how SQLite reads each query it runs.
type planned struct {
	t     *testing.T
	db    queryer
	plans []string
}

func (p *planned) QueryContext(ctx context.Context, q string, args ...any) (*sql.Rows, error) {
	rows, err := p.db.QueryContext(ctx, `EXPLAIN QUERY PLAN `+q, args...)
	if err != nil {
		p.t.Fatal(err)
	}
	plan := q
	for rows.Next() {
		var id, parent, unused int
		var step string
		if err := rows.Scan(&id, &parent, &unused, &step); err != nil {
			p.t.Fatal(err)
		}
		plan += "\n  " + step
	}
	if err := rows.Close(); err != nil {
		p.t.Fatal(err)
	}
	p.plans = append(p.plans, plan)
	return p.db.QueryContext(ctx, q, args...) //nolint:sqlclosecheck,rowserrcheck // the caller's
}

// A read of a few CVEs of the exploited lists says what the whole list's read says of them, and looks up their own rows alone: every match of
// a device and every part of a page makes such a read, and the catalogue has a million rows.
func TestKevAffected_AFewCVEsReadTheirOwnRows(t *testing.T) {
	t.Parallel()
	_, db := newStore(t)
	const nvd, adp, record, plugin, silent, unlisted = "CVE-2026-8101", "CVE-2026-8102", "CVE-2026-8103", "CVE-2026-8104", "CVE-2026-8105", "CVE-2026-8106"
	applyV(t, db, epoch0, "cisa-kev", []Vuln{vuln(nvd, "Acme", "Mail", "2026-11-01"), vuln(adp, "OpenSSL", "OpenSSL", "2026-11-01"), vuln(record, "Acme", "RouterOS", "2026-11-01"),
		vuln(plugin, "GiveWP", "Give", "2026-11-01"), vuln(silent, "Acme", "Box", "2026-11-01")}, false)
	write(t, db, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(t.Context(), `INSERT INTO feeds_cve (cve, updated_at) VALUES (?, '2026-11-01T00:00:00.000Z')`, unlisted); err != nil {
			return err
		}
		if _, err := tx.ExecContext(t.Context(), `UPDATE feeds_cve SET nvd_at = '2026-11-01T00:00:00.000Z', nvd_status = 'Analyzed'`); err != nil {
			return err
		}
		for _, r := range [][]any{ // CVE, origin, part, vendor, product, CPE, the end
			{nvd, "nvd", "a", "acme", "mail", "cpe:2.3:a:acme:mail:*:*:*:*:*:*:*:*", "2.0"},
			{adp, "nvd", "a", "openssl", "openssl", "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*", "1.0.2zd"},
			{adp, "adp", "", "siemens", "simatic", "", "2.9"},
			{record, "cna", "", "acme", "routeros", "", "7.1"},
			{plugin, "cna", "a", "wordpressplugin", "give", "cpe:2.3:a:wordpressplugin:give:*:*:*:*:*:wordpress:*:*", "3.14.2"},
			{unlisted, "nvd", "a", "acme", "mail", "cpe:2.3:a:acme:mail:*:*:*:*:*:*:*:*", "9.0"},
			{unlisted, "adp", "", "acme", "calendar", "", "9.0"},
			{unlisted, "cna", "a", "wordpressplugin", "other", "cpe:2.3:a:wordpressplugin:other:*:*:*:*:*:wordpress:*:*", "9.0"},
		} {
			if _, err := tx.ExecContext(t.Context(), `INSERT INTO feeds_cve_range (cve, origin, part, vendor, product, cpe, start_incl, start_excl, end_incl, end_excl, default_status)
VALUES (?, ?, ?, ?, ?, ?, '', '', '', ?, 'unknown')`, r...); err != nil {
				return err
			}
		}
		return nil
	})
	whole, err := kevAffected(t.Context(), db.Reader())
	if err != nil {
		t.Fatal(err)
	}
	from, err := rangesFromCVEOrg(t.Context(), db.Reader())
	if err != nil {
		t.Fatal(err)
	}
	if len(whole[nvd]) != 1 || len(whole[adp]) != 2 || len(whole[record]) != 1 || len(whole[plugin]) != 1 || whole[silent] == nil || from[record] == "" || from[plugin] == "" {
		t.Fatalf("the fixture does not reach every kind of row, so the comparison proves nothing: %+v %v", whole, from)
	}
	p := &planned{t: t, db: db.Reader()}
	for _, cves := range [][]string{{nvd}, {adp}, {record}, {plugin}, {silent}, {unlisted}, {}, {nvd, adp, record, plugin, silent, unlisted}} {
		want, wantFrom := map[string][]AffectedRow{}, map[string]string{}
		for _, c := range cves {
			if rows, ok := whole[c]; ok {
				want[c] = rows
			}
			if f, ok := from[c]; ok {
				wantFrom[c] = f
			}
		}
		if got, err := kevAffected(t.Context(), p, nonNil(cves)...); err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("the rows of %v alone: %+v (%v), in the whole list %+v", cves, got, err, want)
		}
		if got, err := rangesFromCVEOrg(t.Context(), p, nonNil(cves)...); err != nil || !reflect.DeepEqual(got, wantFrom) {
			t.Errorf("where the ranges of %v alone come from: %v (%v), in the whole list %v", cves, got, err, wantFrom)
		}
	}
	for _, plan := range p.plans {
		for _, bad := range []string{"\n  SCAN r", "\n  SCAN feeds_cve", "feeds_cve_range_product_idx", "feeds_kev_source_idx"} {
			if strings.Contains(plan, bad) {
				t.Errorf("a read of a few CVEs goes through the whole catalogue (%s):\n%s", strings.TrimSpace(bad), plan)
			}
		}
	}
}
