package feeds

import (
	"slices"
	"strings"
	"testing"
)

// A product of the CNA's list the reader keeps no row of while it left a statement of it out gets one unread row per system its
// entries are limited to (every system when one is not), so findings reads which systems the vendor's left-out word was about
// (MatchRead.VendorUnread, the running-on rule). A product with a row kept, a scheme's product (its own unread row) and a third
// party's entry get none.
func TestParseCVERecord_ALeftOutProductKeepsItsSystems(t *testing.T) {
	t.Parallel()
	const words = `"versions":[{"version":"See advisory 2026.2 for the builds","status":"affected"}]`
	for _, c := range []struct {
		name, affected string
		want           []string // the systems of the product's unread rows ("" for every system); nil: no unread row
	}{
		{"one system", `{"vendor":"Acme","product":"PDF Reader","platforms":["MacOS"],` + words + `}`, []string{"macos"}},
		{"two entries, two systems", `{"vendor":"Acme","product":"PDF Reader","platforms":["MacOS"],` + words + `},` +
			`{"vendor":"Acme","product":"PDF Reader","platforms":["Windows"],` + words + `}`, []string{"macos", "windows"}},
		{"an entry limited to no system", `{"vendor":"Acme","product":"PDF Reader","platforms":["MacOS"],` + words + `},` +
			`{"vendor":"Acme","product":"PDF Reader",` + words + `}`, []string{""}},
		{"a platform the reader cannot tell", `{"vendor":"Acme","product":"PDF Reader","platforms":["Model 7"],` + words + `}`, []string{""}},
		{"an affected version that names none", `{"vendor":"Acme","product":"PDF Reader","platforms":["Windows"],"versions":[{"version":"unspecified","status":"affected"}]}`,
			[]string{"windows"}},
		{"a row of the product is kept", `{"vendor":"Acme","product":"PDF Reader","platforms":["MacOS"],"versions":[{"version":"unspecified","status":"affected"},` +
			`{"version":"0","lessThan":"2026.3","status":"affected"}]}`, nil},
		{"every version read", `{"vendor":"Acme","product":"PDF Reader","platforms":["MacOS"],"versions":[{"version":"0","lessThan":"2026.3","status":"affected"}]}`, nil},
	} {
		got, err := ParseCVERecord(record(c.affected), "CVE-2026-1000")
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		var systems []string
		for _, r := range got.Ranges {
			if !r.Unread() {
				continue
			}
			if r.Origin != OriginCNA || r.Vendor != "acme" {
				t.Errorf("%s: unread row %+v, want the CNA's", c.name, r)
			}
			systems = append(systems, strings.Join(r.Platforms, ","))
		}
		if !slices.Equal(systems, c.want) {
			t.Errorf("%s: unread rows of systems %q, want %q (rows %+v)", c.name, systems, c.want, got.Ranges)
		}
		if c.want != nil && c.want[0] != "" {
			for i := range got.Ranges {
				got.Ranges[i].VendorCNA = true // as the store sets it, the assigner being the vendor (ownCNA)
			}
			if rs := vendorUnread(got.Ranges, true); len(rs) == 0 || !strings.Contains(rs[0].CPE, ":"+c.want[0]+":") {
				t.Errorf("%s: the row reaches findings as %+v, want its system as target_sw", c.name, rs)
			}
		}
	}
	// an entry whose CPEs name its products (more than one, or CPE 2.2) but no product the reader can key: each named product's unread
	// row, on the entry's systems
	for name, cpes := range map[string]string{
		"two products": `"cpe:2.3:a:acme:pdf_reader:*:*:*:*:*:*:*:*","cpe:2.3:a:acme:pdf_editor:*:*:*:*:*:*:*:*"`,
		"CPE 2.2":      `"cpe:/a:acme:pdf_reader"`,
	} {
		got, err := ParseCVERecord(record(`{"cpes":[`+cpes+`],"platforms":["MacOS"],"versions":[{"version":"0","lessThan":"2026.3","status":"affected"}]}`), "CVE-2026-1000")
		var named []string
		for _, r := range got.Ranges {
			if r.Unread() && slices.Equal(r.Platforms, []string{"macos"}) {
				named = append(named, r.Product)
			}
		}
		if err != nil || !slices.Contains(named, "pdf_reader") || name == "two products" && !slices.Contains(named, "pdf_editor") {
			t.Errorf("%s: unread rows of %v (%+v) %v, want each product the CPEs name, on macOS", name, named, got.Ranges, err)
		}
	}
	// a third party's entry it leaves out says nothing of the vendor's word
	adp := `{"dataType":"CVE_RECORD","dataVersion":"5.1","cveMetadata":{"cveId":"CVE-2026-1000","state":"PUBLISHED","assignerShortName":"mitre",` +
		`"datePublished":"2026-11-01T10:00:00.000Z","dateUpdated":"2026-11-01T12:00:00.000Z"},"containers":{"cna":{"affected":[` +
		`{"vendor":"n/a","product":"n/a","versions":[{"version":"n/a","status":"affected"}]}]},"adp":[{"providerMetadata":{"shortName":"CISA-ADP"},` +
		`"affected":[{"vendor":"Acme","product":"PDF Reader","platforms":["MacOS"],` + words + `}]}]}}`
	got, err := ParseCVERecord([]byte(adp), "CVE-2026-1000")
	if err != nil || slices.ContainsFunc(got.Ranges, Range.Unread) {
		t.Errorf("a third party's left-out entry: %+v %v, want no unread row", got.Ranges, err)
	}
}
