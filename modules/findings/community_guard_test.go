package findings

import (
	"testing"
	"time"

	"github.com/knt048/vedette/core/communityfeed"
)

// guardClaim is a valid affected range of Quillfeather Mail's 115 line, cited from url.
func guardClaim(url string) communityfeed.FeedClaim {
	return communityfeed.FeedClaim{Claim: communityfeed.Claim{Fact: communityfeed.Fact{CVE: cveQuill, Product: communityfeed.Product{CPE: "cpe:2.3:a:quillfeather:mail"},
		Scheme: communityfeed.SchemeDotted, Status: communityfeed.StatusAffected, Scope: communityfeed.ScopeRange, Introduced: "115", Fixed: "115.12"},
		URL: url, Quote: "the 115 line is fixed in Quillfeather Mail 115.12", QuoteCheck: communityfeed.QuoteDigest, Model: "claude-haiku",
		ResearchedAt: "2026-11-28", RecordModified: communityfeed.RecordTime(quillModified)}, Contributors: 2}
}

// A shared claim's cited page is fetched again only when its site is one the CVE record references; any other site is never contacted
// (a signed feed must not make every box call a host the sender chose), and the claim's own quote check stands.
func TestCommunity_OnlyAReferenceHostIsFetched(t *testing.T) {
	t.Parallel()
	claim := guardClaim("https://tracker.example.net/show?id=1")
	id := CheckID{Product: "quillfeather|mail", Line: "115.3.0", Version: "115.3.0", Record: recordHash("stamp-1")}
	var fetched []string
	fetch := func(u string) (FetchedPage, bool) {
		fetched = append(fetched, u)
		return FetchedPage{URL: u, Status: "ok", Text: quillSAText + " " + claim.Quote}, true
	}
	rec := CVERecordText{Refs: []RefLink{{URL: quillSA}}}
	sc, ok := sharedClaimOf(cveQuill, id, claim, rec, nil, "", fetch, nil, time.Now())
	if !ok || len(fetched) != 0 || sc.st.Research.QuoteCheck != communityfeed.QuoteDigest || sc.verified {
		t.Fatalf("ok %v fetched %v: a site the record does not reference was contacted, or the claim's check was not kept", ok, fetched)
	}
	claim.URL = "https://quillfeather.example/security/other-page"
	if sc, ok = sharedClaimOf(cveQuill, id, claim, rec, nil, "", fetch, nil, time.Now()); !ok || len(fetched) != 1 ||
		sc.st.Research.QuoteCheck != communityfeed.QuoteLive || !sc.verified {
		t.Fatalf("ok %v fetched %v: a page on a reference site was not checked again", ok, fetched)
	}
}

// A reading that is not affected (the later-line rule's included) speaks for this box's line, never for the product's versions: it
// is not shared.
func TestCommunity_ANotAffectedReadingIsNotShared(t *testing.T) {
	t.Parallel()
	rec := CVERecordText{Modified: quillModified, Rows: []RecordRow{{Vendor: "quillfeather", Product: "mail"}}}
	for _, basis := range []string{BasisStated, BasisInferred} {
		st := LineStatement{CVE: cveQuill, Product: "quillfeather|mail", Line: "9.2.1", Status: StatementNotAffected, Basis: basis,
			FixedIn: "7.7", Quote: "Quillfeather Mail 7.0 through 7.6 is affected; fixed in 7.7.", URL: quillSA, QuoteFound: true,
			Model: "claude-haiku-4-5", AskedAt: quillModified, SeenAt: quillModified,
			Research: &LineResearch{QuoteCheck: QuoteTool, Detail: ResearchDetail{ReleasedAfterFix: &ReleasedAfterFix{Line: "9", Fix: "7.7"}}}}
		if c, ok := shareClaim(st, rec); ok {
			t.Errorf("%s: shared %+v", basis, c)
		}
		st.Status = StatementFixed // the same quote as a fixed reading: one range, from "0" (the quote names the 7 train only)
		if c, ok := shareClaim(st, rec); ok != (basis == BasisStated) || ok && (c.Introduced != "0" || c.Fixed != "7.7") {
			t.Errorf("%s fixed: %+v %v", basis, c, ok)
		}
	}
}

// An affected range with no end decides nothing, nor does a page's default alone (no range of its page in the feed: the box cannot
// tell which versions the page lists): the line is researched as before. An unaffected range the version is in is read as a "not
// affected" proposal, and the same bounds affected open.
func TestCommunity_AnOpenRangeOrALoneDefaultIsNotRead(t *testing.T) {
	t.Parallel()
	id := CheckID{Product: "quillfeather|mail", Line: "115.3.0", Version: "115.3.0", Record: recordHash("stamp-1")}
	rec := CVERecordText{Modified: quillModified}
	reading := func(c communityfeed.FeedClaim) (string, bool) {
		idx := &communityIndex{version: "1", byCVE: map[string][]communityfeed.FeedClaim{cveQuill: {c}}, keys: map[string]bool{communityfeed.ClaimKey(c.Claim): true}}
		st, ok := communityReading(idx, cveQuill, id, []checkUnit{{id: id}}, rec, nil, "", nil, nil, time.Now())
		if !ok {
			return "", false
		}
		return st.Research.Detail.Verdict, true
	}
	read := func(c communityfeed.FeedClaim) bool { _, ok := reading(c); return ok }
	unaffected, def, open := guardClaim(quillSA), guardClaim(quillSA), guardClaim(quillSA)
	unaffected.Status = communityfeed.StatusUnaffected
	def.Scope, def.Introduced, def.Fixed = communityfeed.ScopeDefault, "", ""
	open.Fixed = ""
	for name, c := range map[string]communityfeed.FeedClaim{"unaffected range": unaffected, "default": def, "open range": open} {
		if !communityfeed.Sendable(c.Claim) {
			t.Fatalf("%s: not a valid claim", name)
		}
	}
	for name, c := range map[string]communityfeed.FeedClaim{"default": def, "open range": open} {
		if read(c) {
			t.Errorf("%s: read", name)
		}
	}
	if v, ok := reading(unaffected); !ok || v != VerdictNotAffected {
		t.Errorf("unaffected range: %q %v, want a not affected proposal", v, ok)
	}
	if !read(guardClaim(quillSA)) {
		t.Error("the affected range was not read")
	}
}
