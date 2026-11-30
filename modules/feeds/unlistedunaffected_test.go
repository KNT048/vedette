package feeds

import (
	"database/sql"
	"strings"
	"testing"
	"time"
)

// The vendor's own word on the versions its record does not list (CVE JSON 5 defaultStatus "unaffected"): only the product's own CNA
// states it (a third party lists what it tested, an entry with no vendor does not say whose product it is), and it names the product
// with the names a record row gets for matching.
func TestUnlistedUnaffected_OnlyTheProductsOwnCNA(t *testing.T) {
	t.Parallel()
	ranged := `"versions":[{"version":"8.0.0","lessThan":"8.0.21","status":"affected","versionType":"semver"}]`
	for _, c := range []struct {
		name, assigner, entry string
		want                  bool
	}{
		{"unaffected, the vendor's CNA", "acme", `{"vendor":"Acme","product":"Box","defaultStatus":"unaffected",` + ranged + `}`, true},
		{"unaffected, a third party", "VulnCheck", `{"vendor":"Acme","product":"Box","defaultStatus":"unaffected",` + ranged + `}`, false},
		{"unaffected, no vendor named", "acme", `{"vendor":"n/a","product":"Box","defaultStatus":"unaffected",` + ranged + `}`, false},
		{"affected, the vendor's CNA", "acme", `{"vendor":"Acme","product":"Box","defaultStatus":"affected",` + ranged + `}`, false},
		{"unknown", "acme", `{"vendor":"Acme","product":"Box","defaultStatus":"unknown",` + ranged + `}`, false},
		{"absent", "acme", `{"vendor":"Acme","product":"Box",` + ranged + `}`, false},
	} {
		raw := strings.Replace(string(record(c.entry)), `"assignerShortName":"acme"`, `"assignerShortName":"`+c.assigner+`"`, 1)
		rec, err := ParseCVERecord([]byte(raw), "CVE-2026-1000")
		if err != nil || len(rec.Ranges) != 1 {
			t.Fatalf("%s: %+v %v", c.name, rec.Ranges, err)
		}
		cpe, ok := asRead(rec).Ranges[0].UnlistedUnaffectedCPE()
		if ok != c.want || ok && cpe != "cpe:2.3:*:acme:box:*:*:*:*:*:*:*:*" {
			t.Errorf("%s: %q %v, want %v", c.name, cpe, ok, c.want)
		}
	}
}

// With the product's name, the store gives the rows of the vendor's list, so the closing gate can read every listed version as
// affected and every other one as unaffected: only a list it can read whole (every row the generic comparison reads, no row of
// row the reader keeps as unaffected versions) and only of the product's own CNA.
func TestUnlistedUnaffected_GivesTheListOnlyWhenItReadsWhole(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC)
	semver := `{"version":"8.0.0","lessThan":"8.0.21","status":"affected","versionType":"semver"},{"version":"9.0.0","lessThan":"9.0.4","status":"affected","versionType":"semver"}`
	for _, c := range []struct {
		name, assigner, versions string
		names, rows              int
	}{
		{"the vendor's CNA, two ranges", "acme", semver, 1, 2},
		{"a third party", "testlab", semver, 0, 0},
		{"a row in the vendor's own notation", "acme", semver + `,{"version":"10.0 build 7","status":"affected","versionType":"custom"}`, 1, 0},
		// a stated unaffected span agrees with the default: the reader keeps the affected spans, and those are the list
		{"a row of unaffected versions", "acme", semver + `,{"version":"9.0.4","lessThan":"9.0.9","status":"unaffected","versionType":"semver"}`, 1, 2},
	} {
		s, db := newStore(t)
		raw := strings.Replace(string(record(`{"vendor":"Acme","product":"Widget Server","defaultStatus":"unaffected","versions":[`+c.versions+`]}`)),
			`"assignerShortName":"acme"`, `"assignerShortName":"`+c.assigner+`"`, 1)
		rec, err := ParseCVERecord([]byte(raw), "CVE-2026-1000")
		if err != nil {
			t.Fatal(err)
		}
		write(t, db, func(tx *sql.Tx) error {
			k, err := recordKeepOf(t.Context(), tx, now, nil)
			if err != nil {
				return err
			}
			_, err = writeRecords(t.Context(), tx, []CVERecord{rec}, k, now)
			return err
		})
		names, lists, err := s.UnlistedUnaffected(t.Context(), []string{rec.CVE})
		if err != nil {
			t.Fatal(err)
		}
		if len(names[rec.CVE]) != c.names || len(lists[rec.CVE]) != c.rows {
			t.Errorf("%s: names %v, rows %+v; want %d names, %d rows", c.name, names[rec.CVE], lists[rec.CVE], c.names, c.rows)
		}
		for _, r := range lists[rec.CVE] {
			if !strings.Contains(r.CPE, ":acme:widgetserver:") || r.StartIncl == "" || r.EndExcl == "" {
				t.Errorf("%s: row %+v", c.name, r)
			}
		}
	}
}
