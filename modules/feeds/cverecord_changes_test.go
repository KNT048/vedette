package feeds

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// A range's status changes before its end (CVE JSON 5 changes[]) are read where both of the ways CNAs write them agree (changeRows):
// the stretches a change to unaffected and one back to affected bound; a fix per release line only as the stretch before the first
// fix, a row that only says "affected"; a fix after an included end as an unaffected version alone. A WordPress add-on's entry keeps
// the reading before them.
func TestParseCVERecord_RangeChanges(t *testing.T) {
	t.Parallel()
	const u, k = DefaultUnaffected, DefaultUnknown
	type row struct {
		span
		lost bool
	}
	ver := func(start, end, changes string) string {
		return `{"version":"` + start + `","lessThan":"` + end + `","status":"affected","changes":[` + changes + `]}`
	}
	for _, c := range []struct {
		name, affected string
		want           []row // the generic rows; nil: the product is not read by the generic comparison
	}{
		{"alternating stretches", `{"vendor":"Acme","product":"Gateway","defaultStatus":"unaffected","versions":[` +
			ver("0.7.0", "2.2.2", `{"at":"1.19.25","status":"unaffected"},{"at":"1.20.0","status":"affected"},{"at":"1.21.14","status":"unaffected"},{"at":"2.0.0","status":"affected"}`) + `]}`,
			[]row{{span{si: "0.7.0", ee: "1.19.25", fixed: "1.19.25", def: u}, false}, {span{si: "1.20.0", ee: "1.21.14", fixed: "1.21.14", def: u}, false},
				{span{si: "2.0.0", ee: "2.2.2", def: u}, false}}},
		{"changes written out of order", `{"vendor":"Acme","product":"Gateway","versions":[` +
			ver("1.0", "3.0", `{"at":"2.0","status":"affected"},{"at":"1.5","status":"unaffected"}`) + `]}`,
			[]row{{span{si: "1.0", ee: "1.5", fixed: "1.5", def: k}, false}, {span{si: "2.0", ee: "3.0", def: k}, false}}},
		{"a fix per release line", `{"vendor":"Acme","product":"Gateway","versions":[` +
			ver("1.3.7", "*", `{"at":"2.1.3.4","status":"unaffected"},{"at":"2.1.9.1","status":"unaffected"},{"at":"2.2.1","status":"unaffected"}`) + `]}`,
			[]row{{span{si: "1.3.7", ee: "2.1.3.4", fixed: "2.1.3.4", def: k}, true}}},
		{"a fix per line makes the product's other rows say only affected", `{"vendor":"Acme","product":"Gateway","defaultStatus":"unaffected","versions":[` +
			ver("0", "1.15.5", `{"at":"1.14.10","status":"unaffected"}`) + `,{"version":"2.0","lessThan":"2.0.4","status":"affected"}]}`,
			[]row{{span{ee: "1.14.10", fixed: "1.14.10", def: k}, true}, {span{si: "2.0", ee: "2.0.4", def: k}, true}}},
		{"a fix after the last affected version", `{"vendor":"Acme","product":"Gateway","versions":[{"version":"n/a","lessThanOrEqual":"3.8.14","status":"affected","changes":[{"at":"3.8.15","status":"unaffected"}]}]}`,
			[]row{{span{ei: "3.8.14", fixed: "3.8.15", def: k}, false}}},
		{"fixes after the last affected version of each line: none is a row's fix", `{"vendor":"Acme","product":"Gateway","versions":[` +
			`{"version":"3.12.0","lessThanOrEqual":"3.12.9","status":"affected","changes":[{"at":"3.12.10","status":"unaffected"}]},` +
			`{"version":"3.13.0","lessThanOrEqual":"3.13.4","status":"affected","changes":[{"at":"3.13.5","status":"unaffected"}]}]}`,
			[]row{{span{si: "3.12.0", ei: "3.12.9", def: k}, false}, {span{si: "3.13.0", ei: "3.13.4", def: k}, false}}},
		{"a change at the included end: not read", `{"vendor":"Acme","product":"Gateway","versions":[{"version":"0","lessThanOrEqual":"1.7.7","status":"affected","changes":[{"at":"1.7.7","status":"unaffected"}]}]}`, nil},
		{"two changes the leading numbers do not order: not read", `{"vendor":"Acme","product":"Gateway","versions":[` +
			ver("12.1.0", "12.1.9", `{"at":"12.1.4-h12","status":"unaffected"},{"at":"12.1.4-h20","status":"affected"}`) + `]}`, nil},
		{"a change outside the range: not read", `{"vendor":"Acme","product":"Gateway","versions":[` + ver("1.0", "2.0", `{"at":"2.5","status":"unaffected"}`) + `]}`, nil},
		{"affected again while affected: not read", `{"vendor":"Acme","product":"Gateway","versions":[` + ver("1.0", "3.0", `{"at":"1.5","status":"affected"}`) + `]}`, nil},
		{"a WordPress marketplace item (no folder): as before", `{"vendor":"Acme","product":"Gateway","collectionURL":"https://themeforest.net/","packageName":"gateway","versions":[` +
			ver("1.0", "3.0", `{"at":"1.5","status":"unaffected"},{"at":"2.0","status":"affected"}`) + `]}`, nil},
	} {
		got, err := ParseCVERecord(record(c.affected), "CVE-2026-1000")
		var rows []row
		for _, r := range genericRows(got.Ranges) {
			rows = append(rows, row{spansOf([]Range{r})[0], r.Lost()})
		}
		if err != nil || !slices.Equal(rows, c.want) {
			t.Errorf("%s: %+v %v, want %+v", c.name, rows, err, c.want)
		}
	}
}

// An entry of more changes than it may have versions, in one range or spread over many, is not read by the generic comparison (the
// work stays bounded: every change after an included end is compared with every row).
func TestParseCVERecord_RangeChangesBounded(t *testing.T) {
	t.Parallel()
	var spread strings.Builder
	for i := range recordMaxVersions {
		if i > 0 {
			spread.WriteString(",")
		}
		fmt.Fprintf(&spread, `{"version":"0","lessThanOrEqual":"1.%d","status":"affected","changes":[{"at":"9.1","status":"unaffected"},{"at":"9.2","status":"unaffected"}]}`, i)
	}
	start := time.Now()
	got, err := ParseCVERecord(record(`{"vendor":"Acme","product":"Gateway","versions":[`+spread.String()+`]}`), "CVE-2026-1000")
	if err != nil || len(genericRows(got.Ranges)) != 0 || time.Since(start) > 10*time.Second {
		t.Errorf("changes spread over every version: %d generic rows %v, want none", len(genericRows(got.Ranges)), err)
	}
	var b strings.Builder
	for i := range recordMaxVersions + 1 {
		if i > 0 {
			b.WriteString(",")
		}
		st := "unaffected"
		if i%2 == 1 {
			st = "affected"
		}
		fmt.Fprintf(&b, `{"at":"1.%d","status":"%s"}`, i+1, st)
	}
	got, err = ParseCVERecord(record(`{"vendor":"Acme","product":"Gateway","versions":[{"version":"1.0","lessThan":"9.0","status":"affected","changes":[`+b.String()+`]}]}`), "CVE-2026-1000")
	if err != nil || len(genericRows(got.Ranges)) != 0 {
		t.Errorf("%d generic rows %v, want none", len(genericRows(got.Ranges)), err)
	}
}
