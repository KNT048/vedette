package feeds

import (
	"slices"
	"testing"

	"github.com/knt048/vedette/core/versionscheme"
)

// junosRow is a Juniper CVE record's row as the reader keeps it in the vendor's notation (the shape of the real rows of CVE-2020-1631 and
// CVE-2025-59961).
func junosRow(start, endExcl string) Range {
	return Range{CVE: "CVE-2026-1000", Origin: OriginCNA, Vendor: "juniper", Product: "junosos", StartIncl: start, EndExcl: endExcl, VersionType: "vendor:custom", VendorCNA: true}
}

// Juniper's records list the fixed release of each branch after lessThan, and with the record's "changes" (CVE-2020-1631's 18.4: affected
// again at 18.4R2) the reader keeps the list as one bound no scheme reads. The match reads it per branch (schemeRows), as the
// notation means: 18.4R3-S1 is still affected, 18.4R1-S9 is not, and a list the grammar does not read stays one row as written.
func TestSchemeRows_JunosFixListPerBranch(t *testing.T) {
	t.Parallel()
	type got struct{ start, end, fixed string }
	for _, tc := range []struct {
		name      string
		row       Range
		want      []got
		withFixed bool
	}{
		{"CVE-2020-1631 18.4", junosRow("18.4", "18.4R1-S7, 18.4R3-S2"), []got{{"18.4", "18.4R1-S7", ""}, {"18.4R2", "18.4R3-S2", ""}}, false},
		{"CVE-2020-1631 19.1", junosRow("19.1", "19.1R1-S5, 19.1R3-S1"), []got{{"19.1", "19.1R1-S5", ""}, {"19.1R2", "19.1R3-S1", ""}}, false},
		{"a record that states unaffected: each fix is the row's", junosRow("18.4", "18.4R1-S7, 18.4R3-S2"),
			[]got{{"18.4", "18.4R1-S7", "18.4R1-S7"}, {"18.4R2", "18.4R3-S2", "18.4R3-S2"}}, true},
		{"CVE-2020-1662 from a release", junosRow("18.3R2", "18.3R2-S4, 18.3R3-S2"), []got{{"18.3R2", "18.3R2-S4", ""}, {"18.3R3", "18.3R3-S2", ""}}, false},

		{"the critique's descending list", junosRow("13.3", "13.3R10, 13.3R4-S11"), []got{{"13.3", "13.3R10, 13.3R4-S11", ""}}, false},
		{"X-D list stays unread", junosRow("12.3X48", "12.3X48-D101, 12.3X48-D105"), []got{{"12.3X48", "12.3X48-D101, 12.3X48-D105", ""}}, false},
		{"X-D list of three", junosRow("15.1X53", "15.1X53-D66, 15.1X53-D233, 15.1X53-D471"), []got{{"15.1X53", "15.1X53-D66, 15.1X53-D233, 15.1X53-D471", ""}}, false},
		{"an item of another line", junosRow("18.3", "18.2R2-S6, 18.3R2"), []got{{"18.3", "18.2R2-S6, 18.3R2", ""}}, false},
		{"F and R", junosRow("15.1", "15.1F6-S13, 15.1R7-S4"), []got{{"15.1", "15.1F6-S13, 15.1R7-S4", ""}}, false},
		{"trailing comma", junosRow("18.4", "18.4R1-S7, 18.4R2,"), []got{{"18.4", "18.4R1-S7, 18.4R2,", ""}}, false},
	} {
		row := tc.row
		if tc.withFixed {
			row.Fixed = row.EndExcl
			row.DefaultStatus = DefaultUnaffected
		}
		out := schemeRows([]Range{row}, nil)
		var have []got
		for _, r := range out {
			have = append(have, got{r.StartIncl, r.EndExcl, r.Fixed})
			if r.Origin != row.Origin || r.Vendor != row.Vendor || r.Product != row.Product || r.VersionType != row.VersionType || r.DefaultStatus != row.DefaultStatus || !r.VendorCNA {
				t.Errorf("%s: the row's identity changed: %+v", tc.name, r)
			}
		}
		if !slices.Equal(have, tc.want) {
			t.Errorf("%s: rows %v, want %v", tc.name, have, tc.want)
			continue
		}
		read := 0
		for _, r := range out {
			if _, _, _, ok := RangeScheme(r); ok {
				read++
			}
		}
		if len(tc.want) > 1 && read != len(out) {
			t.Errorf("%s: the Junos scheme reads %d of %d rows", tc.name, read, len(out))
		}
	}
}

// The list is read for the vendor's rows of Junos only: an NVD row, another product's list and a model-limited row of another notation
// are left as they are.
func TestSchemeRows_JunosFixListOnlyForJunosRecordRows(t *testing.T) {
	t.Parallel()
	nvd := junosRow("18.4", "18.4R1-S7, 18.4R3-S2")
	nvd.Origin = OriginNVD
	other := junosRow("6.1", "6.1R1, 6.1R3")
	other.Vendor, other.Product = "vmware", "esxi"
	other2 := junosRow("18.4", "18.4R1-S7, 18.4R3-S2")
	other2.Vendor, other2.Product = "synology", "diskstationmanager"
	for _, r := range []Range{nvd, other, other2} {
		if out := schemeRows([]Range{r}, map[string]bool{"::" + r.Vendor + ":" + r.Product: true, ":" + r.Vendor + ":" + r.Product: true}); len(out) > 1 {
			t.Errorf("%s %s %s: %d rows", r.Origin, r.Vendor, r.Product, len(out))
		}
	}
}

// A range read from words (Junos's "22.2" lessThan "22.2*", "12.3 prior to 12.3R11", a bare line) is a row the scheme reads as affected
// only: no fixed release is named for it (the row's own Fixed is the wildcard text), and a row that only supports "not affected" (a
// model-limited row, an unaffected range) never reads from words.
func TestRangeScheme_WordsAreAffectedOnly(t *testing.T) {
	t.Parallel()
	star := junosRow("22.2", "22.2*")
	star.Fixed, star.DefaultStatus = "22.2*", DefaultUnaffected // the reader sets the fix of an unaffected-by-default entry to the end
	prose := junosRow("12.3 prior to 12.3R11", "")
	prose.EndIncl = prose.StartIncl
	for _, r := range []Range{star, prose} {
		_, sp, fixed, ok := RangeScheme(r)
		if !ok || !sp.Words {
			t.Fatalf("%q/%q: ok %v, words %v", r.StartIncl, r.EndExcl, ok, sp.Words)
		}
		if fixed != nil {
			t.Errorf("%q/%q names the fix %s", r.StartIncl, r.EndExcl, fixed.Label)
		}
		m := r
		m.Platforms = []string{"SRX Series"} // model-limited: only supports "not affected", never from words
		if _, _, _, ok := RangeScheme(m); ok {
			t.Errorf("model-limited row read as an affected range")
		}
		if _, _, _, ok := StatementScheme(m); ok {
			t.Errorf("%q/%q: a model-limited row supports 'not affected' from words", m.StartIncl, m.EndExcl)
		}
		u := r
		u.VersionType = UnaffectedNotation
		if _, _, _, ok := StatementScheme(u); ok {
			t.Errorf("an unaffected row reads from words")
		}
	}
	// the record reader's own question "does the product's scheme read this range" is not changed by words: what the reader stores
	// stays what it was, so no stored row needs a new reading
	reads := schemeReads("", "juniper", "junosos")
	if reads == nil {
		t.Fatal("no scheme for Junos OS")
	}
	if reads("23.4", "23.4", true) || reads("22.2", "22.2*", false) || reads("12.3 prior to 12.3R11", "12.3 prior to 12.3R11", true) {
		t.Errorf("the record reader reads words as a range")
	}
}

// End to end, the real shape of CVE-2020-1631's 18.4 entry (defaultStatus unset, a change at 18.4R2): the reader keeps the list as one
// row, the match reads it per branch.
func TestParseCVERecord_JunosListWithChangesReadsPerBranch(t *testing.T) {
	t.Parallel()
	got, err := ParseCVERecord(record(`{"vendor":"Juniper Networks","product":"Junos OS","versions":[`+
		`{"version":"18.4","lessThan":"18.4R1-S7, 18.4R3-S2","status":"affected","versionType":"custom","changes":[{"at":"18.4R2","status":"affected"}]},`+
		`{"version":"12.3X48","lessThan":"12.3X48-D101, 12.3X48-D105","status":"affected","versionType":"custom"}]}`), "CVE-2026-1000")
	if err != nil {
		t.Fatal(err)
	}
	rows := schemeRows(asRead(got).Ranges, nil)
	var sp []versionscheme.Span
	unread := 0
	for _, r := range rows {
		r.Vendor, r.Product = "juniper", "junosos"
		if _, s, _, ok := RangeScheme(r); ok {
			sp = append(sp, s)
		} else {
			unread++
		}
	}
	if len(sp) != 2 || unread != 1 {
		t.Fatalf("read %d rows and left %d unread, want 2 and 1 (the X-D list)", len(sp), unread)
	}
	for ver, want := range map[string]versionscheme.State{
		"18.4R1-S6": versionscheme.Affected, "18.4R1-S9": versionscheme.NotAffected, "18.4R2": versionscheme.Affected,
		"18.4R3-S1": versionscheme.Affected, "18.4R3-S2": versionscheme.NotAffected,
	} {
		in, _ := versionscheme.Junos.Installed(ver, "")
		if got := versionscheme.Judge(in, sp).State; got != want {
			t.Errorf("%s: %v, want %v", ver, got, want)
		}
	}
}
