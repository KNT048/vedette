package findings

import (
	"strings"
	"testing"

	"github.com/knt048/vedette/core/communityfeed"
	"github.com/knt048/vedette/core/pagetext"
	"github.com/knt048/vedette/core/productid"
)

// Every line of the digest a model may copy: what stays of it as a quote is the record's own words, and only the description, the
// solution and the workaround leave the box as a claim on the record. A line added to the digest is covered with no edit here.
func TestDigestLines_OnlyTheRecordsOwnWordsLeaveAsAQuote(t *testing.T) {
	t.Parallel()
	const cve = "CVE-2026-82002"
	rec := CVERecordText{Read: true, Modified: quillModified, Description: "A flaw in the attachment viewer of Quillfeather Mail.",
		Solution: "Upgrade to versions 115.12, 128.4 or above.", Workaround: "Turn the attachment viewer off.",
		Rows: []RecordRow{{Vendor: "quillfeather", Product: "mail", Origin: "cna", VendorCNA: true, DefaultStatus: "unaffected",
			Text: "quillfeather mail: affected from 115.0 before 115.12 [cna]"}},
		Refs: []RefLink{{URL: "https://vendor.example.com/advisory", Tags: []string{"vendor-advisory"}}}}
	words := map[string]bool{rec.Description: true, rec.Solution: true, rec.Workaround: true}
	left := 0
	for line := range strings.SplitSeq(researchDigest(cve, rec, []string{rec.Rows[0].Text}), "\n") {
		quote := pagetext.DropLabels(line)
		if got := mayLeave(rec, communityfeed.RecordURL(cve), quote); got != words[quote] {
			t.Errorf("digest line %q: leaves %v as %q", line, got, quote)
		}
		if words[quote] {
			left++
		}
	}
	if left != len(words) {
		t.Errorf("%d of the record's %d texts are quoted without their label", left, len(words))
	}
}

// A reading an earlier version stored with the digest's labels is read without them: its row stays home, its solution leaves in the
// record's own words, it stands on a record that still says it, and a person's "no" still covers the fact of a row.
func TestStoredLabels_AreDroppedWhenAReadingIsRead(t *testing.T) {
	t.Parallel()
	const row, solution = "git git: affected from 2.50 before 2.50.2 [cna]", "Upgrade to versions 2.50.2, 2.51.3 or above."
	git := productid.Key("Git", "Git")
	rec := CVERecordText{Read: true, Modified: quillModified, Solution: solution, Rows: []RecordRow{{Vendor: "git", Product: "git", Text: row}}}
	scheme, _ := wireBounds(git)
	st := LineStatement{Key: "k", CVE: "CVE-2026-82002", Product: git, Line: "2.50", Status: StatementAffected, Basis: BasisStated, QuoteFound: true,
		Introduced: "2.50", FixedIn: "2.50.2", Quote: "Row: " + row, AskedAt: quillModified, SeenAt: quillModified,
		Research: &LineResearch{QuoteCheck: QuoteDigest, Detail: ResearchDetail{Claims: []ResearchClaim{{Status: communityfeed.StatusAffected,
			Scope: communityfeed.ScopeRange, Scheme: scheme, Introduced: "2.51", Fixed: "2.51.3", URL: communityfeed.RecordURL("CVE-2026-82002"),
			Quote: "Vendor's solution: " + solution, QuoteCheck: QuoteDigest}}}}}
	st.dropLabels()
	if c, ok := shareClaim(st, rec); ok {
		t.Errorf("a row of the record is shared: %+v", c)
	}
	if cs := productClaims(st, rec); len(cs) != 1 || cs[0].Quote != solution || cs[0].Fixed != "2.51.3" {
		t.Errorf("the solution's claim: %+v", cs)
	}
	if !stillQuoted(&st, nil, recordText(rec, []string{row}), nil) {
		t.Error("the reading does not stand on the record that still has its row")
	}
	f := refusals{byCVE: map[string][]LineStatement{st.CVE: {st}}}.facts(st.CVE, rec)
	if len(f.keys) != 2 {
		t.Errorf("a person's no covers %d facts, want the row's and the solution's", len(f.keys))
	}
}
