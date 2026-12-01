package feeds

import (
	"strings"
	"testing"

	"github.com/knt048/vedette/core/productid"
)

// junosRecord is a CVE record of Juniper's own CNA with one Junos OS entry stating every unlisted version unaffected: a readable range,
// and the entries and versions given.
func junosRecord(entries string) []byte {
	return []byte(`{"dataType":"CVE_RECORD","dataVersion":"5.1","cveMetadata":{"cveId":"CVE-2026-1000","state":"PUBLISHED","assignerShortName":"juniper",` +
		`"datePublished":"2026-11-01T10:00:00.000Z","dateUpdated":"2026-11-01T12:00:00.000Z"},"containers":{"cna":{"affected":[` +
		`{"vendor":"Juniper Networks","product":"Junos OS","defaultStatus":"unaffected","versions":[` +
		`{"version":"21.4","lessThan":"21.4R3-S5","status":"affected","versionType":"semver"}]}` + entries + `]}}}`)
}

// A product kept in its vendor's notation (statedRows) whose record leaves out an affected entry or version the reader cannot keep
// (limited to more models than it keeps, or to names it cannot store; a bound with quotes or a semicolon; a version with both
// lessThan and lessThanOrEqual; more versions than it reads) is not the vendor's whole list: none of its rows states the
// unlisted versions unaffected, and an unread row says the list is incomplete, so no reader takes the rest of the list as the vendor's
// whole word. An entry kept whole, an unaffected version left out, or a git commit (it names no release; the record's releases are in
// the entries that name them) changes nothing.
func TestParseCVERecord_StatedRowsLeftOutMakeTheListIncomplete(t *testing.T) {
	t.Parallel()
	entry := func(platforms, versions string) string {
		p := ""
		if platforms != "" {
			p = `"platforms":[` + platforms + `],`
		}
		return `,{"vendor":"Juniper Networks","product":"Junos OS","defaultStatus":"unaffected",` + p + `"versions":[` + versions + `]}`
	}
	many := make([]string, 65)
	for i := range many {
		many[i] = `"QFX` + string(rune('A'+i%26)) + string(rune('A'+i/26)) + `00"`
	}
	versions := make([]string, recordMaxVersions+1)
	for i := range versions {
		versions[i] = `{"version":"22.` + string(rune('0'+i%10)) + `R1","status":"affected"}`
	}
	for _, c := range []struct {
		name, entries string
		partial       bool
	}{
		{"every entry kept", entry("", `{"version":"22.2","lessThan":"22.2R3-S3","status":"affected","versionType":"semver"}`), false},
		{"an unaffected git version", entry("", `{"version":"abc123","status":"unaffected","versionType":"git"}`), false},
		{"more models than kept", entry(strings.Join(many, ","), `{"version":"22.2","lessThan":"22.2R3-S3","status":"affected"}`), true},
		{"a model name with a quote", entry(`"QFX5100 'rev 2'"`, `{"version":"22.2","lessThan":"22.2R3-S3","status":"affected"}`), true},
		{"a bound with a semicolon", entry("", `{"version":"22.2","lessThan":"22.2R3-S3;","status":"affected"}`), true},
		{"both bounds", entry("", `{"version":"22.2","lessThan":"22.2R3-S3","lessThanOrEqual":"22.2R3-S2","status":"affected"}`), true},
		{"a git commit: commits name no release", entry("", `{"version":"abc123","lessThan":"def456","status":"affected","versionType":"git"}`), false},
		{"more versions than read", entry("", strings.Join(versions, ",")), true},
		{"a model-limited entry left out, every release affected except those listed", `,{"vendor":"Juniper Networks","product":"Junos OS","defaultStatus":"affected","platforms":[` +
			strings.Join(many, ",") + `],"versions":[{"version":"22.2R3-S3","status":"unaffected"}]}`, true},
		{"a version of unknown status", entry("", `{"version":"22.2","lessThan":"22.2R3-S3","status":"unknown"}`), true},
		{"an affected version that names none", entry("", `{"version":"unspecified","status":"affected"}`), true},
		{"an affected version of 0 alone", entry("", `{"version":"0","status":"affected"}`), true},
		{"an affected version left empty", entry("", `{"version":"","status":"affected"}`), true},
		{"a change to unknown inside a range", entry("", `{"version":"22.2","lessThan":"22.2R3-S5","status":"affected","changes":[{"at":"22.2R3-S3","status":"unknown"}]}`), true},
		{"a change to unknown after a fix", entry("", `{"version":"22.4","lessThan":"22.4R5","status":"affected","versionType":"custom","changes":[{"at":"22.4R3","status":"unaffected"},{"at":"22.4R4","status":"unknown"}]}`), true},
		{"an entry of an affected version that names none", entry("", `{"version":"n/a","status":"affected"}`), true},
		{"an entry that names no product", `,{"vendor":"n/a","product":"n/a","defaultStatus":"unaffected","versions":[{"version":"23.2","lessThan":"23.2R2","status":"affected","versionType":"custom"}]}`, true},
	} {
		got, err := ParseCVERecord(junosRecord(c.entries), "CVE-2026-1000")
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		told, unread := false, false
		for _, r := range got.Ranges {
			if r.Generic() || r.Unaffected() {
				continue
			}
			told = told || r.DefaultStatus == DefaultUnaffected
			unread = unread || r.Unread()
		}
		if told == c.partial || unread != c.partial {
			t.Errorf("%s: a row states the rest unaffected %v, an unread row %v; want %v, %v (%+v)", c.name, told, unread, !c.partial, c.partial,
				vendorSpans(got.Ranges))
		}
	}
}

// A record's versionType never names one of the reader's own marks: an affected range written with versionType "unaffected", "unread"
// or "record-text" stays an affected range in the vendor's words, not a statement of unaffected versions, the mark of a list left
// incomplete or VMware's text rows.
func TestParseCVERecord_AVersionTypeNeverNamesAMark(t *testing.T) {
	t.Parallel()
	for _, typ := range []string{"unaffected", "unread", "record-text", "Unaffected", " unread "} {
		got, err := ParseCVERecord(junosRecord(`,{"vendor":"Juniper Networks","product":"Junos OS","defaultStatus":"unaffected","versions":[`+
			`{"version":"22.2","lessThan":"22.2R3-S3","status":"affected","versionType":"`+typ+`"}]}`), "CVE-2026-1000")
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, r := range got.Ranges {
			if r.Unaffected() || r.Unread() || r.VersionType == RecordTextType {
				t.Errorf("versionType %q: row %+v reads as a mark", typ, r)
			}
			if r.EndExcl == "22.2R3-S3" {
				n++
			}
		}
		if n != 1 {
			t.Errorf("versionType %q: the affected range is kept %d times, want once (%+v)", typ, n, vendorSpans(got.Ranges))
		}
	}
}

// An entry the reader cannot tell the product of marks the vendor rows of its own container only: a third party's (an ADP's) entry,
// such as Red Hat's written with a CPE 2.2 name, does not make the CNA's list less than the vendor's whole word, as the vendor's own
// CNA's entry naming no product does.
func TestParseCVERecord_AnUntoldEntryMarksItsOwnContainer(t *testing.T) {
	t.Parallel()
	cna := `{"vendor":"Juniper Networks","product":"Junos OS","defaultStatus":"unaffected","versions":[{"version":"21.4","lessThan":"21.4R3-S5","status":"affected","versionType":"semver"}]}`
	adp := `,"adp":[{"providerMetadata":{"orgId":"00000000-0000-0000-0000-000000000001","shortName":"redhat"},"affected":[` +
		`{"vendor":"Red Hat","product":"Red Hat Enterprise Linux 8","cpes":["cpe:/o:redhat:enterprise_linux:8"],"packageName":"kernel","defaultStatus":"affected"}]}]`
	record := func(cnaEntries, extra string) []byte {
		return []byte(`{"dataType":"CVE_RECORD","dataVersion":"5.1","cveMetadata":{"cveId":"CVE-2026-1000","state":"PUBLISHED","assignerShortName":"juniper",` +
			`"datePublished":"2026-11-01T10:00:00.000Z","dateUpdated":"2026-11-01T12:00:00.000Z"},"containers":{"cna":{"affected":[` + cnaEntries + `]}` + extra + `}}`)
	}
	for _, c := range []struct {
		name   string
		data   []byte
		marked bool
	}{
		{"an ADP entry of a CPE 2.2 name", record(cna, adp), false},
		{"a CNA entry naming no product", record(cna+`,{"vendor":"n/a","product":"n/a","defaultStatus":"unaffected","versions":[{"version":"23.2","lessThan":"23.2R2","status":"affected"}]}`, ""), true},
	} {
		got, err := ParseCVERecord(c.data, "CVE-2026-1000")
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		told, unread := false, false
		for _, r := range got.Ranges {
			if r.Origin != OriginCNA || r.Generic() || r.Unaffected() {
				continue
			}
			told = told || r.DefaultStatus == DefaultUnaffected
			unread = unread || r.Unread()
		}
		if told == c.marked || unread != c.marked {
			t.Errorf("%s: the CNA's rows state the rest unaffected %v, an unread row %v; want %v, %v (%+v)", c.name, told, unread, !c.marked, c.marked, vendorSpans(got.Ranges))
		}
	}
}

// A record may write one product under two identities (Juniper's entry in words, "Junos OS", beside one named by its CPE,
// o:juniper:junos): an entry of either the reader leaves out marks the product, under that entry's own identity, even when the entry
// keeps no row at all. Otherwise the other identity's rows would still read as the vendor's whole list.
func TestParseCVERecord_ALeftOutEntryUnderAnotherIdentityMarksTheProduct(t *testing.T) {
	t.Parallel()
	base := `{"vendor":"Juniper Networks","product":"Junos OS","defaultStatus":"unaffected","versions":[{"version":"22.4","lessThan":"22.4R3","status":"affected","versionType":"custom"}]}`
	cpe := `"cpes":["cpe:2.3:o:juniper:junos:*:*:*:*:*:*:*:*"],`
	for _, c := range []struct {
		name, entry string
		marked      bool
	}{
		{"every entry kept", ``, false},
		{"a CPE-named entry of an affected version that names none", `,{"vendor":"Juniper Networks","product":"Junos OS",` + cpe + `"defaultStatus":"unaffected","versions":[{"version":"unspecified","status":"affected"}]}`, true},
		{"a CPE-named entry of unknown status", `,{"vendor":"Juniper Networks","product":"Junos OS",` + cpe + `"defaultStatus":"unaffected","versions":[{"version":"23.2","lessThan":"23.2R2","status":"unknown","versionType":"custom"}]}`, true},
		{"a CPE-named entry whose every version is left out", `,{"vendor":"Juniper Networks","product":"Junos OS",` + cpe + `"defaultStatus":"unaffected","versions":[{"version":"23.2","lessThan":"23.2R2","lessThanOrEqual":"23.2R1","status":"affected","versionType":"custom"}]}`, true},
		{"a CPE-named entry of more models than kept", `,{"vendor":"Juniper Networks","product":"Junos OS",` + cpe + `"defaultStatus":"affected","platforms":["` + strings.Repeat("X", 300) + `"],"versions":[{"version":"23.2R2","status":"unaffected","versionType":"custom"}]}`, true},
	} {
		got, err := ParseCVERecord(junosRecordWith(base+c.entry), "CVE-2026-1000")
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		unread := false
		for _, r := range got.Ranges {
			if p, ok := productid.ByRangeName(r.Part, r.Vendor, r.Product); ok && p.Key == productid.Key("Juniper", "Junos OS") && r.Unread() {
				unread = true
			}
		}
		if unread != c.marked {
			t.Errorf("%s: an unread row of Junos OS %v, want %v (%+v)", c.name, unread, c.marked, got.Ranges)
		}
	}
}

// junosRecordWith is a CVE record of Juniper's own CNA with the CNA's affected entries given.
func junosRecordWith(entries string) []byte {
	return []byte(`{"dataType":"CVE_RECORD","dataVersion":"5.1","cveMetadata":{"cveId":"CVE-2026-1000","state":"PUBLISHED","assignerShortName":"juniper",` +
		`"datePublished":"2026-11-01T10:00:00.000Z","dateUpdated":"2026-11-01T12:00:00.000Z"},"containers":{"cna":{"affected":[` + entries + `]}}}`)
}
