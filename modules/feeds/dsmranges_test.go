package feeds

import (
	"slices"
	"strings"
	"testing"

	"github.com/knt048/vedette/core/versionscheme"
)

// DSM's ranges, whichever way they come: NVD writes Synology's notation (read in the DSM scheme beside the generic comparison), and a
// record that names "DiskStation Manager (DSM)" with no version states its fixed releases in its description. A record row without a
// version is never "every version" in a scheme: it stays the generic comparison's (a question), unless the description says more.
func TestDSMRanges(t *testing.T) {
	t.Parallel()
	installed, ok := versionscheme.SynologyDSM.Installed("7.2.1-69057-5", "")
	if !ok {
		t.Fatal("7.2.1-69057-5")
	}
	nvd := Range{CVE: "CVE-2024-10441", Origin: OriginNVD, Part: "o", Vendor: "synology", Product: "diskstation_manager",
		CPE: "cpe:2.3:o:synology:diskstation_manager:*:*:*:*:*:*:*:*", StartIncl: "7.2.1-69057", EndExcl: "7.2.1-69057-6"}
	_, sp, _, ok := RangeScheme(nvd)
	if !ok || versionscheme.Judge(installed, []versionscheme.Span{sp}).State != versionscheme.Affected {
		t.Fatalf("NVD's DSM row: ok %v", ok)
	}
	if !slices.Contains(nvdNotationCPEs(), "o:synology:diskstation_manager") || slices.Contains(nvdNotationCPEs(), "o:vmware:esxi") {
		t.Fatalf("NVD names read in a scheme: %v", nvdNotationCPEs())
	}
	silent := Range{CVE: "CVE-2026-4036", Origin: OriginCNA, Vendor: "synology", Product: "diskstationmanagerdsm", DefaultStatus: DefaultAffected}
	if _, _, _, ok := RangeScheme(silent); ok || recordSkipped(silent) {
		t.Fatalf("a record row with no version: read in the scheme %v, left out of the generic comparison %v", ok, recordSkipped(silent))
	}
	desc := "An improper neutralization of special elements used in an SQL command ('SQL injection') vulnerability in Sharing API in Synology " +
		"DiskStation Manager (DSM) before 7.2.1-69057-10, 7.2.2-72806-7 and 7.3.2-86009-2 allows remote authenticated users to obtain arbitrary sharing files."
	rows := describedRows(silent, desc)
	var got []string
	for _, r := range rows {
		got = append(got, r.StartIncl+" < "+r.EndExcl)
		if r.Generic() || r.Fixed != r.EndExcl || r.DefaultStatus != DefaultUnaffected {
			t.Errorf("described row %+v", r)
		}
	}
	if want := []string{"7.2.1 < 7.2.1-69057-10", "7.2.2 < 7.2.2-72806-7", "7.3.2 < 7.3.2-86009-2"}; !slices.Equal(got, want) {
		t.Fatalf("described rows %v, want %v", got, want)
	}
	var spans []versionscheme.Span
	for _, r := range rows {
		_, sp, _, ok := RangeScheme(r)
		if !ok {
			t.Fatalf("described row %+v does not read", r)
		}
		spans = append(spans, sp)
	}
	if v := versionscheme.Judge(installed, spans); v.State != versionscheme.Affected || v.Fix == nil || v.Fix.Label != "7.2.1-69057 Update 10" {
		t.Fatalf("7.2.1-69057-5 against the description: %+v", v)
	}
	// a line older than every line the description names gets no row (a question): the row of each named line starts at its line
	later := "An incorrect authorization vulnerability in Synology DiskStation Manager (DSM) before 7.4.1-90080-1 and 7.3.2-86009-5 allows remote attackers to read specific files."
	got = nil
	for _, r := range describedRows(silent, later) {
		got = append(got, r.StartIncl+" < "+r.EndExcl)
	}
	if want := []string{"7.4.1 < 7.4.1-90080-1", "7.3.2 < 7.3.2-86009-5"}; !slices.Equal(got, want) {
		t.Fatalf("described rows %v, want %v", got, want)
	}
	// the list ends at the first word that is no release; another product's "before" is not this one's
	rows = describedRows(silent, "Synology BeeStation OS (BSM) before 1.1-65374 and Synology DiskStation Manager (DSM) before 7.2.1-69057-2 and 7.2.2-72806 and Synology Unified Controller (DSMUC) before 3.1.4-23079 allows remote attackers to execute arbitrary code.")
	got = nil
	for _, r := range rows {
		got = append(got, r.EndExcl)
	}
	if want := []string{"7.2.1-69057-2", "7.2.2-72806"}; !slices.Equal(got, want) {
		t.Fatalf("described rows %v, want %v", got, want)
	}
	for _, d := range []string{"", "Synology DiskStation Manager (DSM) allows remote attackers to read files.", "Synology Photos before 1.7.0-0794 allows …"} {
		if rows := describedRows(silent, d); len(rows) != 0 {
			t.Errorf("%q: %+v", d, rows)
		}
	}
}

// Synology's records state "defaultStatus: affected" beside each line's affected builds ("7.2.1" lessThan "7.2.1-69057-12", read in the
// DSM scheme) and an "unknown" range below the oldest line. The ranges are the vendor's word on where the flaw stops: they are kept,
// read in the scheme, and a version they do not list is unknown, never every version (CVE-2026-13639's own entry).
func TestDSMRanges_DefaultAffectedBesideStatedBuildsKeepsThem(t *testing.T) {
	t.Parallel()
	entry := `{"defaultStatus":"affected","product":"DiskStation Manager (DSM)","vendor":"Synology","versions":[` +
		`{"lessThan":"7.4-90075","status":"affected","version":"7.4","versionType":"semver"},` +
		`{"lessThan":"7.3.2-86009-4","status":"affected","version":"7.3.2","versionType":"semver"},` +
		`{"lessThan":"7.2.2-72806-9","status":"affected","version":"7.2.2","versionType":"semver"},` +
		`{"lessThan":"7.2.1-69057-12","status":"affected","version":"7.2.1","versionType":"semver"},` +
		`{"lessThan":"7.2.1","status":"unknown","version":"0","versionType":"semver"}]}`
	rec, err := ParseCVERecord(record(entry), "CVE-2026-1000")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range rec.Ranges {
		if r.Unread() {
			continue
		}
		if r.DefaultStatus == DefaultAffected || r.StartIncl == "" && r.EndExcl == "" && r.EndIncl == "" {
			t.Fatalf("row %+v: the entry reads as every version", r)
		}
		got = append(got, r.StartIncl+" < "+r.EndExcl)
	}
	if want := []string{"7.4 < 7.4-90075", "7.3.2 < 7.3.2-86009-4", "7.2.2 < 7.2.2-72806-9", "7.2.1 < 7.2.1-69057-12"}; !slices.Equal(got, want) {
		t.Fatalf("rows %v, want %v", got, want)
	}
	installed, ok := versionscheme.SynologyDSM.Installed("7.2.2-72806-8", "")
	if !ok {
		t.Fatal("7.2.2-72806-8")
	}
	var spans []versionscheme.Span
	for _, r := range rec.Ranges {
		if _, sp, _, ok := RangeScheme(r); ok {
			spans = append(spans, sp)
		}
	}
	if v := versionscheme.Judge(installed, spans); v.State != versionscheme.Affected {
		t.Fatalf("7.2.2-72806-8 against the stated builds: %+v", v)
	}
}

// A gap the record leaves unlisted between its "unknown" range and its lowest affected line keeps the record's "defaultStatus:
// affected", as the older lines of a list read whole do (belowStarts): CVE-2024-10441's DSM entry lists "0" lessThan "7.0" unknown and
// affected lines from 7.1, so DSM 7.0.1 is affected. A list whose unknown range reaches its lowest line (CVE-2026-13639) gets no such row.
func TestDSMRanges_AnUnlistedGapBelowTheLinesStaysAffected(t *testing.T) {
	t.Parallel()
	entry := `{"vendor":"Synology","product":"DiskStation Manager (DSM)","defaultStatus":"affected","versions":[` +
		`{"version":"7.2.2","status":"affected","lessThan":"7.2.2-72806-1","versionType":"semver"},` +
		`{"version":"7.2.1","status":"affected","lessThan":"7.2.1-69057-6","versionType":"semver"},` +
		`{"version":"7.2","status":"affected","lessThan":"7.2-64570-4","versionType":"semver"},` +
		`{"version":"7.1","status":"affected","lessThan":"7.1.1-42962-7","versionType":"semver"},` +
		`{"version":"0","status":"unknown","lessThan":"7.0","versionType":"semver"}]}`
	raw := strings.Replace(string(record(entry)), `"assignerShortName":"acme"`, `"assignerShortName":"synology"`, 1) // the maker's own record
	rec, err := ParseCVERecord([]byte(raw), "CVE-2026-1000")
	if err != nil {
		t.Fatal(err)
	}
	judge := func(ver string) versionscheme.State {
		installed, ok := versionscheme.SynologyDSM.Installed(ver, "")
		if !ok {
			t.Fatalf("%s does not read", ver)
		}
		var spans []versionscheme.Span
		for _, r := range rec.Ranges {
			if _, sp, _, ok := RangeScheme(r); ok {
				spans = append(spans, sp)
			}
		}
		return versionscheme.Judge(installed, spans).State
	}
	for ver, want := range map[string]versionscheme.State{"7.0.1-42218": versionscheme.Affected, "7.1.1-42962-6": versionscheme.Affected,
		"7.1.1-42962-8": versionscheme.NotAffected, "7.2.2-72806-1": versionscheme.NotAffected} {
		if got := judge(ver); got != want {
			t.Errorf("DSM %s: %v, want %v (rows %+v)", ver, got, want, rec.Ranges)
		}
	}
}
