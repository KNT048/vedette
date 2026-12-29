package feeds

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// A range's status changes before its end (CVE JSON 5 changes[], changeRows): the stretches a change to unaffected and one back to
// affected bound; the fixed release of each line, which closes its line; a hotfix, which closes the release it is of; a fix after an included end
// as an unaffected version alone. A WordPress add-on's entry keeps the reading before them.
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
			[]row{{span{si: "1.3.7", ee: "2.1.3.4", fixed: "2.1.3.4", def: k}, false}, {span{si: "2.1.4", ee: "2.1.9.1", fixed: "2.1.9.1", def: k}, false},
				{span{si: "2.1.10", ee: "2.2.1", fixed: "2.2.1", def: k}, false}}},
		{"the fix of the range's own line", `{"vendor":"Acme","product":"Gateway","defaultStatus":"unaffected","versions":[` +
			ver("3.19.0", "3.19.*", `{"at":"3.19.18","status":"unaffected"}`) + `]}`,
			[]row{{span{si: "3.19.0", ee: "3.19.18", fixed: "3.19.18", def: u}, false}}},
		{"the fix of each older line inside the newest line's range", `{"vendor":"Acme","product":"Gateway","defaultStatus":"unaffected","versions":[` +
			ver("0.0.1", "2.1.2", `{"at":"1.21.12","status":"unaffected"},{"at":"1.20.17","status":"unaffected"}`) + `]}`,
			[]row{{span{si: "0.0.1", ee: "1.20.17", fixed: "1.20.17", def: u}, false}, {span{si: "1.21", ee: "1.21.12", fixed: "1.21.12", def: u}, false},
				{span{si: "1.22", ee: "2.1.2", def: u}, false}}},
		{"a hotfix closes its release, and the range goes on", `{"vendor":"Acme","product":"Gateway","defaultStatus":"unaffected","versions":[` +
			ver("0", "1.15.5", `{"at":"1.14.10-h2","status":"unaffected"}`) + `,{"version":"2.0","lessThan":"2.0.4","status":"affected"}]}`,
			[]row{{span{ee: "1.14.10-h2", fixed: "1.14.10-h2", def: u}, false}, {span{si: "1.14.11", ee: "1.15.5", fixed: "1.15.5", def: u}, false}, {span{si: "2.0", ee: "2.0.4", def: u}, false}}},
		{"a hotfix for each release, past the end the range names", `{"vendor":"Acme","product":"Gateway","defaultStatus":"unaffected","versions":[` +
			ver("10.2.0", "10.2.7-h24", `{"at":"10.2.7-h24","status":"unaffected"},{"at":"10.2.9-h21","status":"unaffected"},{"at":"10.2.8-h21","status":"unaffected"},{"at":"10.2.12-h6","status":"unaffected"},{"at":"10.2.14","status":"unaffected"}`) + `]}`,
			[]row{{span{si: "10.2.0", ee: "10.2.7-h24", fixed: "10.2.7-h24", def: u}, false}, {span{si: "10.2.8", ee: "10.2.8-h21", fixed: "10.2.8-h21", def: u}, false},
				{span{si: "10.2.9", ee: "10.2.9-h21", fixed: "10.2.9-h21", def: u}, false}, {span{si: "10.2.10", ee: "10.2.12-h6", fixed: "10.2.12-h6", def: u}, false},
				{span{si: "10.2.13", ee: "10.2.14", fixed: "10.2.14", def: u}, false}}},
		{"hotfixes of releases below the end, itself a release", `{"vendor":"Acme","product":"Gateway","versions":[` +
			ver("12.1.0", "12.1.8", `{"at":"12.1.8","status":"unaffected"},{"at":"12.1.7-h2","status":"unaffected"},{"at":"12.1.4-h8","status":"unaffected"}`) + `]}`,
			[]row{{span{si: "12.1.0", ee: "12.1.4-h8", fixed: "12.1.4-h8", def: k}, false}, {span{si: "12.1.5", ee: "12.1.7-h2", fixed: "12.1.7-h2", def: k}, false}}},
		{"the hotfixes in one text", `{"vendor":"Acme","product":"Gateway","defaultStatus":"affected","versions":[` +
			ver("11.2.0", "11.2.10-h2, 11.2.7-h8", `{"at":"11.2.10-h2","status":"unaffected"},{"at":"11.2.7-h8","status":"unaffected"}`) + `]}`,
			[]row{{span{si: "11.2.0", ee: "11.2.7-h8", fixed: "11.2.7-h8", def: k}, false}, {span{si: "11.2.8", ee: "11.2.10-h2", fixed: "11.2.10-h2", def: k}, false}, {span{ei: "11.2.0", def: k}, false}}},
		{"two hotfixes of one release: the first", `{"vendor":"Acme","product":"Gateway","versions":[` +
			ver("10.2.8", "10.2.8-h19", `{"at":"10.2.8-h19","status":"unaffected"},{"at":"10.2.8-h21","status":"unaffected"}`) + `]}`,
			[]row{{span{si: "10.2.8", ee: "10.2.8-h19", fixed: "10.2.8-h19", def: k}, false}}},
		{"a release below a hotfix: two readings, which agree on the versions before it", `{"vendor":"Acme","product":"Gateway","versions":[` +
			ver("10.2.0", "10.2.9-h1", `{"at":"10.2.5","status":"unaffected"}`) + `]}`, []row{{span{si: "10.2.0", ee: "10.2.5", fixed: "10.2.5", def: k}, true}}},
		{"a fix after the last affected version", `{"vendor":"Acme","product":"Gateway","versions":[{"version":"n/a","lessThanOrEqual":"3.8.14","status":"affected","changes":[{"at":"3.8.15","status":"unaffected"}]}]}`,
			[]row{{span{ei: "3.8.14", fixed: "3.8.15", def: k}, false}}},
		{"fixes after the last affected version of each line", `{"vendor":"Acme","product":"Gateway","versions":[` +
			`{"version":"3.12.0","lessThanOrEqual":"3.12.9","status":"affected","changes":[{"at":"3.12.10","status":"unaffected"}]},` +
			`{"version":"3.13.0","lessThanOrEqual":"3.13.4","status":"affected","changes":[{"at":"3.13.5","status":"unaffected"}]}]}`,
			[]row{{span{si: "3.12.0", ei: "3.12.9", fixed: "3.12.10", def: k}, false}, {span{si: "3.13.0", ei: "3.13.4", fixed: "3.13.5", def: k}, false}}},
		{"a change at the included end: nothing said of that release", `{"vendor":"Acme","product":"Gateway","versions":[{"version":"0","lessThanOrEqual":"1.7.7","status":"affected","changes":[{"at":"1.7.7","status":"unaffected"}]}]}`,
			[]row{{span{ee: "1.7.7", def: k}, true}}},
		{"two changes the leading numbers do not order: not read", `{"vendor":"Acme","product":"Gateway","versions":[` +
			ver("12.1.0", "12.1.9", `{"at":"12.1.4-h12","status":"unaffected"},{"at":"12.1.4-h20","status":"affected"}`) + `]}`, nil},
		{"a fix past the line the range is about", `{"vendor":"Acme","product":"Gateway","versions":[{"version":"6.4.0.0","lessThanOrEqual":"6.4.3.x","status":"affected","changes":[{"at":"6.6.2.0","status":"unaffected"}]}]}`,
			[]row{{span{si: "6.4.0.0", ee: "6.4.4", fixed: "6.6.2.0", def: k}, false}}},
		{"affected again past the end: not read", `{"vendor":"Acme","product":"Gateway","versions":[` + ver("1.0", "2.0", `{"at":"2.5","status":"affected"}`) + `]}`, nil},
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
