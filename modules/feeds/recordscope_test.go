package feeds

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"os"
	"slices"
	"testing"
)

// scopeRecords are real CVE records (testdata/cverecord/scope.json.gz, its _about says which and why), parsed.
func scopeRecords(t *testing.T) map[string]CVERecord {
	t.Helper()
	b, err := os.ReadFile("testdata/cverecord/scope.json.gz")
	if err != nil {
		t.Fatal(err)
	}
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	var s struct {
		Records map[string]json.RawMessage `json:"records"`
	}
	if err := json.NewDecoder(zr).Decode(&s); err != nil {
		t.Fatal(err)
	}
	out := map[string]CVERecord{}
	for cve, raw := range s.Records {
		r, err := ParseCVERecord(raw, cve)
		if err != nil {
			t.Fatalf("%s: %v", cve, err)
		}
		out[cve] = r
	}
	return out
}

// productRows are the generic or lost rows of one product of one origin.
func productRows(rs []Range, origin, vendor, product string) []Range {
	var out []Range
	for _, r := range rs {
		if r.Origin == origin && r.Vendor == vendor && r.Product == product && (r.Generic() || r.Lost()) {
			out = append(out, r)
		}
	}
	return out
}

// An entry the reader cannot keep makes "lost" (only ever "affected") the rows of what it speaks of, no more: the products its CPEs
// name (CPE 2.2 as Red Hat writes them, or two products in one entry), or, for a third party's entry naming no product the reader can
// tell, the rows of that third party's own container. An entry of the CNA naming no product stays a statement about any product of the
// record, an old placeholder ("n/a" for the product and every version) is no statement at all, and an unread statement about the
// product itself (a dropped "unspecified" version, a range a third party wrote in a form the reader refuses) still makes its rows lost.
func TestRecordRanges_ALostEntryMarksOnlyWhatItSpeaksOf(t *testing.T) {
	t.Parallel()
	recs := scopeRecords(t)
	for _, c := range []struct {
		cve, origin, vendor, product string
		lost                         bool
	}{
		{"CVE-2026-25243", OriginCNA, "redis", "redis", false},                             // Red Hat's ADP entries written with CPE 2.2
		{"CVE-2011-0611", OriginADP, "adobe", "flash_player", false},                       // the CNA's old "n/a" placeholder
		{"CVE-2021-1675", OriginCNA, "microsoft", "windows_server_2019", false},            // one entry's CPEs name 1909 and 1809
		{"CVE-2021-1675", OriginCNA, "microsoft", "windows_10_1809", true},                 // ... and those products' rows only
		{"CVE-2023-23752", OriginCNA, "joomlaproject", "joomlacms", false},                 // CISA's entry with an escaped CPE ("joomla\!")
		{"CVE-2022-46169", OriginCNA, "cacti", "cacti", false},                             // CISA's range of the same product, from "-" on
		{"CVE-2017-20233", OriginCNA, "belden", "hirschmannhilcosbat867", true},            // the CNA's own "unspecified" version
		{"CVE-2017-20233", OriginCNA, "belden", "hirschmannhilcosopenbatbat450wlc", false}, // ... of another product
	} {
		rows := productRows(recs[c.cve].Ranges, c.origin, c.vendor, c.product)
		if len(rows) == 0 {
			t.Errorf("%s %s/%s: no rows", c.cve, c.vendor, c.product)
			continue
		}
		for _, r := range rows {
			if r.Lost() != c.lost {
				t.Errorf("%s %s/%s %s..%s%s: lost %v, want %v", c.cve, c.vendor, c.product, r.StartIncl, r.EndExcl, r.EndIncl, r.Lost(), c.lost)
			}
		}
	}

	ios := `{"vendor":"Acme","product":"Meeting App","versions":[{"version":"0","lessThan":"7.0.0","status":"affected","versionType":"semver"}]}`
	withADPs := func(cna string, adps ...string) []byte {
		raw := `{"dataType":"CVE_RECORD","dataVersion":"5.1","cveMetadata":{"cveId":"CVE-2026-1000","state":"PUBLISHED","assignerShortName":"acme"},` +
			`"containers":{"cna":{"affected":[` + cna + `]},"adp":[`
		for i, a := range adps {
			if i > 0 {
				raw += ","
			}
			raw += `{"providerMetadata":{"shortName":"adp-` + string(rune('a'+i)) + `"},"affected":[` + a + `]}`
		}
		return []byte(raw + `]}}`)
	}
	unknown := `{"vendor":"n/a","product":"n/a","versions":[{"version":"1.2.3","status":"affected"}]}`
	sdk := `{"vendor":"Acme","product":"Meeting SDK","versions":[{"version":"0","lessThan":"2.0.0","status":"affected","versionType":"semver"}]}`
	server := `{"vendor":"Acme","product":"Meeting Server","versions":[{"version":"0","lessThan":"3.0.0","status":"affected","versionType":"semver"}]}`
	for _, c := range []struct {
		name string
		rec  []byte
		want map[string]bool // product -> lost, of the rows of that product
	}{
		{"a third party's entry naming no product: its own container's rows only", withADPs(ios, unknown+","+sdk, server),
			map[string]bool{"meetingapp": false, "meetingsdk": true, "meetingserver": false}},
		{"the CNA's entry naming no product: every row", withADPs(ios+","+unknown, server),
			map[string]bool{"meetingapp": true, "meetingserver": true}},
		{"the CNA's placeholder: no statement", withADPs(ios+`,{"vendor":"n/a","product":"n/a","versions":[{"version":"n/a","status":"affected"}]}`, server),
			map[string]bool{"meetingapp": false, "meetingserver": false}},
		{"every version of a product the CNA does not name: a statement", withADPs(ios+`,{"vendor":"n/a","product":"n/a","defaultStatus":"affected"}`, server),
			map[string]bool{"meetingapp": true, "meetingserver": true}},
		{"a CPE 2.2 name with an encoded character is no name: a third party's entry, its own rows", withADPs(ios,
			`{"vendor":"Acme","product":"Suite","cpes":["cpe:/a:acme:meeting%5fapp:7"],"versions":[{"version":"7","status":"affected"}]},`+sdk),
			map[string]bool{"meetingapp": false, "meetingsdk": true}},
		{"a third party's range of the CNA's product in words the reader refuses", withADPs(ios,
			`{"vendor":"Acme","product":"Meeting App","versions":[{"version":"the spring release","lessThan":"the fixed one","status":"affected"}]}`),
			map[string]bool{"meetingapp": true}},
	} {
		rec, err := ParseCVERecord(c.rec, "CVE-2026-1000")
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		for product, lost := range c.want {
			var n int
			for _, r := range rec.Ranges {
				if r.Product != product || !r.Generic() && !r.Lost() {
					continue
				}
				n++
				if r.Lost() != lost {
					t.Errorf("%s: %s %s row lost %v, want %v", c.name, r.Origin, product, r.Lost(), lost)
				}
			}
			if n == 0 {
				t.Errorf("%s: no %s row", c.name, product)
			}
		}
	}
}

func TestCPEProducts(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		cpes []string
		want [][2]string
	}{
		{[]string{"cpe:/o:redhat:enterprise_linux:9::baseos", "cpe:/a:redhat:enterprise_linux:9::appstream"}, [][2]string{{"redhat", "enterprise_linux"}}},
		{[]string{"cpe:/a:redhat:build_keycloak:26.2::el9"}, [][2]string{{"redhat", "build_keycloak"}}},
		{[]string{"cpe:2.3:o:microsoft:windows_10_1909:10.0.18363.1621:*:*:*:*:*:x86:*", "cpe:2.3:o:microsoft:windows_10_1809:10.0.18363.1621:*:*:*:*:*:x64:*"},
			[][2]string{{"microsoft", "windows_10_1909"}, {"microsoft", "windows_10_1809"}}},
		{[]string{"cpe:/A:RedHat:OpenShift:4"}, [][2]string{{"redhat", "openshift"}}},
		{[]string{"cpe:2.3:a:joomla:joomla\\!:*:*:*:*:*:*:*:*"}, nil}, // an escape: no name the catalogue keys
		{[]string{"cpe:/a:apache:http%5fserver:2.4"}, nil},
		{[]string{"cpe:/a:acme:widget~~~linux~~:1"}, nil},
		{[]string{"cpe:/a:redhat"}, nil},
		{[]string{"cpe:/x:redhat:thing:1"}, nil},
		{[]string{"cpe:/o:redhat:enterprise_linux:9", "not a cpe"}, nil},
		{nil, nil},
	} {
		if got := cpeProducts(c.cpes); !slices.Equal(got, c.want) {
			t.Errorf("%q: %v, want %v", c.cpes, got, c.want)
		}
	}
}

// "defaultStatus: affected" beside affected ranges that end at a version (HPE, Adobe, VulnCheck, PHP write it so; NVD reads the ranges):
// the ends are the CNA's word on where the flaw stops, so a version past them is not stated affected, and below the lowest start the
// CNA's "affected" stands (older lines). The rows then state nothing about the versions the list leaves out (unknown). An end that is
// no version ("latest"), a list that does not read whole as ranges, or affected versions with no end keep "every version affected".
func TestCVE5Status_DefaultAffectedBesideRangesThatEnd(t *testing.T) {
	t.Parallel()
	recs := scopeRecords(t)
	type span struct{ startIncl, endIncl, endExcl, def string }
	spans := func(rs []Range) []span {
		var out []span
		for _, r := range rs {
			out = append(out, span{r.StartIncl, r.EndIncl, r.EndExcl, r.DefaultStatus})
		}
		return out
	}
	for _, c := range []struct {
		name, cve, vendor, product string
		want                       []span
	}{
		{"Adobe: from 0 to the last affected release", "CVE-2025-64537", "adobe", "experiencemanager",
			[]span{{"", "6.5.23", "", DefaultUnknown}}},
		{"HPE: each line to its last affected build, and the lines older than every listed one", "CVE-2026-73768", "hewlettpackardenterprisehpe", "aoscx",
			[]span{{"10.18.0000", "10.18.0001", "", DefaultUnknown}, {"10.17.0000", "10.17.1021", "", DefaultUnknown}, {"10.16.0000", "10.16.1051", "", DefaultUnknown},
				{"10.13.0000", "10.13.1180", "", DefaultUnknown}, {"10.10.0000", "10.10.1180", "", DefaultUnknown}, {"", "10.10.0000", "", DefaultUnknown}}},
		{"PHP: each line written as a wildcard to its fix, and the lines before", "CVE-2025-14179", "phpgroup", "php",
			[]span{{"8.2", "", "8.2.31", DefaultUnknown}, {"8.3", "", "8.3.31", DefaultUnknown}, {"8.4", "", "8.4.21", DefaultUnknown}, {"8.5", "", "8.5.6", DefaultUnknown},
				{"", "8.2", "", DefaultUnknown}}},
		{"no NVD rows, before a fix", "CVE-2026-60105", "monstalimitedofnewzealand", "monstaftp", []span{{"", "", "2.14.5", DefaultUnknown}}},
		{"no NVD rows, up to a last affected release", "CVE-2026-58455", "notifiarr", "dockwatch", []span{{"", "0.6.567", "", DefaultUnknown}}},
		{"an end that names no version", "CVE-2026-127057", "danfoss", "aksm800", []span{{"", "", "", DefaultAffected}}},
		{"PAN-OS: each release to the hotfix that fixes it, and the lines before", "CVE-2026-0227", "palo_alto_networks", "pan-os",
			[]span{{"12.1.2", "", "12.1.3-h3", DefaultUnknown}, {"11.2.0", "", "11.2.4-h15", DefaultUnknown}, {"11.2.5", "", "11.2.7-h8", DefaultUnknown},
				{"11.2.8", "", "11.2.10-h2", DefaultUnknown}, {"11.1.0", "", "11.1.4-h27", DefaultUnknown}, {"11.1.5", "", "11.1.6-h23", DefaultUnknown},
				{"11.1.7", "", "11.1.10-h9", DefaultUnknown}, {"11.1.11", "", "11.1.13", DefaultUnknown}, {"10.2.0", "", "10.2.7-h32", DefaultUnknown},
				{"10.2.8", "", "10.2.10-h30", DefaultUnknown}, {"10.2.11", "", "10.2.13-h18", DefaultUnknown}, {"10.2.14", "", "10.2.16-h6", DefaultUnknown},
				{"10.2.17", "", "10.2.18-h1", DefaultUnknown}, {"10.1.0", "", "10.1.14-h20", DefaultUnknown}, {"", "10.1.0", "", DefaultUnknown}}},
	} {
		got := spans(productRows(recs[c.cve].Ranges, OriginCNA, c.vendor, c.product))
		if !sameSpans(got, c.want) {
			t.Errorf("%s (%s): rows %+v, want %+v", c.name, c.cve, got, c.want)
		}
	}

	ranged := `{"vendor":"Acme","product":"Box","defaultStatus":"affected","versions":[{"version":"4.0.0","lessThan":"4.0.1","status":"affected","versionType":"semver"}]}`
	rec, err := ParseCVERecord(record(ranged), "CVE-2026-1000")
	if err != nil {
		t.Fatal(err)
	}
	if got := spans(rec.Ranges); !sameSpans(got, []span{{"4.0.0", "", "4.0.1", DefaultUnknown}, {"", "4.0.0", "", DefaultUnknown}}) {
		t.Errorf("one range from 4.0.0: %+v", got)
	}
	for _, r := range asRead(rec).Ranges {
		row, ok := r.MatchRow()
		if !ok || row.StartIncl == "0" && row.EndExcl == "" && row.EndIncl == "" {
			t.Errorf("a row of the range reads as every version: %+v %v", row, ok)
		}
	}
	for _, c := range []struct {
		name, beside string
		want         []span
	}{
		{"a git range, which names no release", `{"version":"5d1a2b3","lessThan":"9f8e7d6","status":"affected","versionType":"git"}`, []span{{"", "", "4.0.1", DefaultUnknown}}},
		{"a letter-release range", `{"version":"4.1.1","lessThan":"4.1.1zc","status":"affected","versionType":"custom"}`,
			[]span{{"", "", "4.0.1", DefaultUnknown}, {"4.1.1", "", "4.1.1zc", DefaultUnknown}}},
		{"the fixed release", `{"version":"4.0.1","status":"unaffected"}`, []span{{"", "", "4.0.1", DefaultUnknown}}},
		{"all versions", `{"version":"all versions","status":"affected"}`, []span{{"", "", "", DefaultAffected}}},
		{"a version in no notation", `{"version":"4.2 with the reporting bundle","status":"affected"}`, []span{{"", "", "", DefaultAffected}}},
	} {
		entry := `{"vendor":"Acme","product":"Box","defaultStatus":"affected","versions":[{"version":"0","lessThan":"4.0.1","status":"affected","versionType":"semver"},` + c.beside + `]}`
		if rec, err := ParseCVERecord(record(entry), "CVE-2026-1000"); err != nil || !sameSpans(spans(genericRows(rec.Ranges)), c.want) {
			t.Errorf("beside %s: %+v %v, want %+v", c.name, rec.Ranges, err, c.want)
		}
	}

	// the older-lines row ends included: no reader takes it for a fix. The exploited-list view of another product keeps every range
	// (the row meets the lowest range at its start, it calls no fix inside it), and the vendor's excluded ends stay its fixes.
	lines := `{"vendor":"Acme","product":"Box","defaultStatus":"affected","versions":[{"version":"6.0","lessThan":"6.0.5","status":"affected","versionType":"semver"},` +
		`{"version":"6.5","lessThan":"6.5.23","status":"affected","versionType":"semver"}]}`
	rec, err = ParseCVERecord(record(lines), "CVE-2026-1000")
	if err != nil {
		t.Fatal(err)
	}
	read := asRead(rec).Ranges
	var starts []string
	for _, row := range otherRecordRows(read, "Acme", "Box Suite") {
		starts = append(starts, row.StartIncl+".."+row.EndExcl+row.EndIncl)
	}
	if !sameSpans(starts, []string{"6.0..6.0.5", "6.5..6.5.23", "..6.0"}) {
		t.Errorf("the exploited-list view of another product: %v", starts)
	}
	times := [2]string{"2026-12-01T00:00:00.000Z", "2026-12-01T00:00:00.000Z"}
	for _, r := range read {
		r.VendorCNA = true
		fix, _, ok := rowFix(r, times)
		if want := r.EndExcl; ok != (want != "") || fix != want {
			t.Errorf("row %s..%s%s: fix %q %v, want %q", r.StartIncl, r.EndExcl, r.EndIncl, fix, ok, want)
		}
	}
}

func sameSpans[T comparable](a, b []T) bool {
	if len(a) != len(b) {
		return false
	}
	for _, x := range a {
		if !slices.Contains(b, x) {
			return false
		}
	}
	return true
}

func TestWildcardLine(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{"8.2.*": "8.2", "8.18.x": "8.18", "3.X": "3", "11.3.0.xxx": "11.3.0", "8.2": "", "*": "", ".x": "", "8..2.*": "", "8.2a.*": "", "v8.2.*": "", "8.2.x1": "", "8.2.": ""} {
		got, ok := wildcardLine(in)
		if ok != (want != "") || got != want {
			t.Errorf("%q: %q %v, want %q", in, got, ok, want)
		}
	}
}
