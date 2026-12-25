package feeds

import (
	"database/sql"
	"maps"
	"slices"
	"testing"
)

// The vendor's own word on a fix (its CNA tagged a reference patch, release notes or vendor advisory) outlives NVD's analysis: the
// stored references become NVD's, whose tags are an analyst's, yet the CVE still reads as fix-referenced, a patch or release notes as
// the fix shipped and an advisory alone as only that (it may give a workaround). A record whose fix tags are an ADP's or NVD's only, or
// whose CNA tagged no fix, reads as none; whoever assigned the record (the vendor or a third party) is findings' to weigh beside the
// rows. While NVD has no reference the CNA's stored ones read as before: the fix shipped. A later read of a record that no longer tags
// a fix, or of a rejected one, clears it.
func TestWriteRecords_KeepsTheCNAsFixTagOnceNVDHasReferences(t *testing.T) {
	t.Parallel()
	s, db := newStore(t)
	now := epoch0
	const (
		vendorTagged = "CVE-2026-0901" // the vendor's CNA tags its advisory; NVD analysed it and lists the same link as a patch
		thirdParty   = "CVE-2026-0902" // a third party's CNA tags a patch link; NVD analysed it
		adpOnly      = "CVE-2026-0903" // only an ADP tags a patch; the CNA's references are an exploit and a write-up
		nvdOnly      = "CVE-2026-0904" // the CNA tags nothing; NVD tags a patch
		noNVD        = "CVE-2026-0905" // NVD has not analysed it: the CNA's references are still the stored ones
		patched      = "CVE-2026-0906" // the vendor's CNA tags its advisory and its patch; NVD analysed it
		noNVDAdvice  = "CVE-2026-0907" // NVD has not analysed it; the CNA tags its advisory only
	)
	var nvd []NVDRecord
	for _, c := range []string{vendorTagged, thirdParty, adpOnly, nvdOnly, patched} {
		nvd = append(nvd, NVDRecord{CVE: c, Published: now.AddDate(0, -1, 0), LastModified: now, Status: "Analyzed",
			Refs: []RecordRef{{URL: "https://vendor.example.com/advisory/" + c, Tags: []string{"patch", "vendor-advisory"}, Source: RefsNVD}}})
	}
	for _, c := range []string{noNVD, noNVDAdvice} {
		nvd = append(nvd, NVDRecord{CVE: c, Published: now.AddDate(0, -1, 0), LastModified: now, Status: "Awaiting Analysis"})
	}
	write(t, db, func(tx *sql.Tx) error { return storeRecords(t.Context(), tx, nvd, now) })
	recs := []CVERecord{
		{CVE: vendorTagged, State: RecordPublished, Assigner: "acme", Refs: []RecordRef{
			{URL: "https://vendor.example.com/advisory/" + vendorTagged, Tags: []string{"Vendor Advisory"}, Source: OriginCNA}}},
		{CVE: thirdParty, State: RecordPublished, Assigner: "researcher", Refs: []RecordRef{
			{URL: "https://vendor.example.com/advisory/" + thirdParty, Tags: []string{"patch"}, Source: OriginCNA}}},
		{CVE: adpOnly, State: RecordPublished, Assigner: "acme", Refs: []RecordRef{
			{URL: "https://exploit.example.com/" + adpOnly, Tags: []string{"exploit", "third-party-advisory"}, Source: OriginCNA},
			{URL: "https://vendor.example.com/patch/" + adpOnly, Tags: []string{"patch"}, Source: OriginADP}}},
		{CVE: nvdOnly, State: RecordPublished, Assigner: "acme", Refs: []RecordRef{
			{URL: "https://vendor.example.com/advisory/" + nvdOnly, Source: OriginCNA}}},
		{CVE: noNVD, State: RecordPublished, Assigner: "acme", Refs: []RecordRef{
			{URL: "https://vendor.example.com/notes/" + noNVD, Tags: []string{"release-notes"}, Source: OriginCNA}}},
		{CVE: patched, State: RecordPublished, Assigner: "acme", Refs: []RecordRef{
			{URL: "https://vendor.example.com/advisory/" + patched, Tags: []string{"vendor-advisory"}, Source: OriginCNA},
			{URL: "https://vendor.example.com/commit/" + patched, Tags: []string{"Patch"}, Source: OriginCNA}}},
		{CVE: noNVDAdvice, State: RecordPublished, Assigner: "acme", Refs: []RecordRef{
			{URL: "https://vendor.example.com/advisory/" + noNVDAdvice, Tags: []string{"vendor-advisory"}, Source: OriginCNA}}},
	}
	read := func(recs []CVERecord) {
		t.Helper()
		write(t, db, func(tx *sql.Tx) error {
			k, err := recordKeepOf(t.Context(), tx, now, nil)
			if err != nil {
				return err
			}
			_, err = writeRecords(t.Context(), tx, recs, k, now)
			return err
		})
	}
	read(recs)
	if n := count(t, db, `SELECT count(*) FROM feeds_cve_ref WHERE source <> 'nvd' AND cve IN ('CVE-2026-0901', 'CVE-2026-0902', 'CVE-2026-0903', 'CVE-2026-0904', 'CVE-2026-0906')`); n != 0 {
		t.Fatalf("record references stored beside NVD's: %d, want 0 (NVD's tagged references stand)", n)
	}
	all := []string{vendorTagged, thirdParty, adpOnly, nvdOnly, noNVD, patched, noNVDAdvice}
	got, err := s.FixReferenced(t.Context(), all)
	if err != nil {
		t.Fatal(err)
	}
	if want := map[string]FixRef{vendorTagged: FixRefAdvisory, thirdParty: FixRefShipped, noNVD: FixRefShipped, patched: FixRefShipped,
		noNVDAdvice: FixRefShipped}; !maps.Equal(got, want) {
		t.Fatalf("fix referenced %v, want %v", got, want)
	}
	// the vendor's record is read again without its fix tag, and the third party's record is rejected
	recs[0].Refs[0].Tags = []string{"mitigation"}
	recs[1] = CVERecord{CVE: thirdParty, State: RecordRejected}
	read(recs[:2])
	if got, err = s.FixReferenced(t.Context(), all); err != nil {
		t.Fatal(err)
	}
	if want := map[string]FixRef{noNVD: FixRefShipped, patched: FixRefShipped, noNVDAdvice: FixRefShipped}; !maps.Equal(got, want) {
		t.Fatalf("fix referenced after the second read %v, want %v", got, want)
	}
}

// An exploited list and the CVE's record may file one product under two vendors: the record's versions are the list entry's all the same,
// so a fixed version is told from an affected one. A product of another name in that record stays another.
func TestKevAffected_ARecordNamesTheListedProductUnderAnotherVendor(t *testing.T) {
	t.Parallel()
	s, db := newStore(t)
	applyV(t, db, epoch0, "vulncheck-kev", []Vuln{vuln("CVE-2026-1001", "Quillgate", "Quillgate", "2026-11-01"), vuln("CVE-2026-1002", "Quillgate", "Quillgate", "2026-11-01"),
		vuln("CVE-2026-1003", "Quillgate", "Quillgate", "2026-11-01"), vuln("CVE-2026-1004", "Quillgate", "Quillgate", "2026-11-01")}, false)
	var recs []CVERecord
	for cve, vp := range map[string][2]string{"CVE-2026-1001": {"MarbleAI", "quillgate"}, "CVE-2026-1002": {"MarbleAI", "quillgate-form-plugin"}, "CVE-2026-1003": {"MarbleAI", "quillgate"},
		"CVE-2026-1004": {"quillgate", "platform"}} { // the list gives the product by its maker's name alone
		r, err := ParseCVERecord(wpRecord(cve, "github_m", `[{"vendor":"`+vp[0]+`","product":"`+vp[1]+`","versions":[{"version":"< 1.9.0","status":"affected"}]}]`), cve)
		if err != nil {
			t.Fatal(err)
		}
		recs = append(recs, r)
	}
	write(t, db, func(tx *sql.Tx) error { // NVD answered for the third
		_, err := applyAffected(t.Context(), tx, map[string][]AffectedRow{"CVE-2026-1003": {{CPE: "cpe:2.3:a:quillgate:quillgate:*:*:*:*:*:*:*:*", EndExcl: "1.8.0"}}}, false, epoch0)
		return err
	})
	write(t, db, func(tx *sql.Tx) error {
		k, err := recordKeepOf(t.Context(), tx, epoch0, nil)
		if err != nil {
			return err
		}
		_, err = writeRecords(t.Context(), tx, recs, k, epoch0)
		return err
	})
	aff, err := s.KevAffected(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if got := aff["CVE-2026-1001"]; len(got) != 1 || got[0].CPE != "cpe:2.3:*:quillgate:quillgate:*:*:*:*:*:*:*:*" || got[0].EndExcl != "1.9.0" || got[0].AffectedOnly {
		t.Errorf("the record's versions under another vendor's name: %+v, want the listed product before 1.9.0", got)
	}
	if got := aff["CVE-2026-1002"]; len(got) != 0 {
		t.Errorf("another product of the record is read as the listed one: %+v", got)
	}
	if got := aff["CVE-2026-1004"]; !slices.ContainsFunc(got, func(r AffectedRow) bool {
		return r.CPE == "cpe:2.3:*:quillgate:quillgate:*:*:*:*:*:*:*:*" && r.EndExcl == "1.9.0"
	}) {
		t.Errorf("the maker's one product of the record: %+v, want it under the list's name", got)
	}
	if got := aff["CVE-2026-1003"]; len(got) == 0 || got[0].EndExcl != "1.8.0" || slices.ContainsFunc(got[1:], func(r AffectedRow) bool { return !r.AffectedOnly }) {
		t.Errorf("with NVD's ranges: %+v, want NVD's and the record's beside them only ever affected", got)
	}
	src, err := s.RangesFromCVEOrg(t.Context())
	if err != nil || src["CVE-2026-1001"] != rangesCVEOrgPartial || src["CVE-2026-1002"] != "" || src["CVE-2026-1003"] != "" {
		t.Errorf("where the ranges come from: %v %v", src, err)
	}
}
