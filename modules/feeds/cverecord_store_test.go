package feeds

import (
	"database/sql"
	"maps"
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
