package findings

import (
	"testing"
	"time"

	"github.com/knt048/vedette/core/communityfeed"
)

// A shared item's cited page is fetched again only when its site is one the CVE record references; any other site is never contacted
// (a signed feed must not make every box call a host the sender chose), and the item's own quote check stands.
func TestCommunity_OnlyAReferenceHostIsFetched(t *testing.T) {
	t.Parallel()
	item := communityfeed.FeedItem{Item: communityfeed.Item{CVE: cveQuill, Product: communityfeed.Product{CPE: "cpe:2.3:a:quillfeather:mail"},
		Verdict: communityfeed.VerdictFixed, URL: "https://tracker.example.net/show?id=1", Quote: "the 115 line is fixed in Quillfeather Mail 115.12",
		QuoteCheck: communityfeed.QuoteDigest, AppliesTo: communityfeed.AppliesRanges, Ranges: []communityfeed.Range{{Introduced: "0", Fixed: "115.12"}}}, Contributors: 2}
	id := CheckID{Product: "quillfeather|mail", Line: "115.3.0", Version: "115.3.0", Record: recordHash("stamp-1")}
	var fetched []string
	fetch := func(u string) (FetchedPage, bool) {
		fetched = append(fetched, u)
		return FetchedPage{URL: u, Status: "ok", Text: quillSAText + " " + item.Quote}, true
	}
	cand := communityCandidates(item, id)[0]
	rec := CVERecordText{Refs: []RefLink{{URL: quillSA}}}
	st, ok := communityStatement(cveQuill, id, []CheckID{id}, Question{}, item, cand, rec, nil, "", fetch, nil, time.Now())
	if !ok || len(fetched) != 0 || st.Research.QuoteCheck != communityfeed.QuoteDigest {
		t.Fatalf("ok %v fetched %v: a site the record does not reference was contacted, or the item's check was not kept", ok, fetched)
	}
	item.URL = "https://quillfeather.example/security/other-page"
	cand = communityCandidates(item, id)[0]
	if st, ok = communityStatement(cveQuill, id, []CheckID{id}, Question{}, item, cand, rec, nil, "", fetch, nil, time.Now()); !ok || len(fetched) != 1 ||
		st.Research.QuoteCheck != communityfeed.QuoteLive {
		t.Fatalf("ok %v fetched %v: a page on a reference site was not checked again", ok, fetched)
	}
}

// A reading the later-line rule decided (a line first released after every stated fix) is shared as that reason for its line, named as
// the release sentence names it, never as "other" and never as the installed version.
func TestCommunity_ALaterLineReadingIsSharedWithItsReason(t *testing.T) {
	t.Parallel()
	rec := CVERecordText{Modified: quillModified, Rows: []RecordRow{{Vendor: "quillfeather", Product: "mail"}}}
	for _, c := range []struct{ fixedIn, last, reason string }{
		{"7.7", "", communityfeed.ReasonReleasedAfterFix}, {"", "7.6", communityfeed.ReasonVendorListOmits},
	} {
		st := LineStatement{CVE: cveQuill, Product: "quillfeather|mail", Line: "9.2.1", Status: StatementNotAffected, Basis: BasisInferred,
			FixedIn: c.fixedIn, Last: c.last, Quote: "Quillfeather Mail 7.0 through 7.6 is affected; fixed in 7.7.", URL: quillSA, QuoteFound: true,
			Model: "claude-haiku-4-5", AskedAt: quillModified, SeenAt: quillModified,
			Research: &LineResearch{QuoteCheck: QuoteTool, Detail: ResearchDetail{ReleasedAfterFix: &ReleasedAfterFix{Line: "9", Fix: c.fixedIn + c.last}}}}
		it, ok := shareItem(st, rec, map[string]bool{"9.2.1": true})
		if !ok || it.Reason != c.reason || it.AppliesTo != communityfeed.AppliesLine || it.Line != "9" || it.Verdict != communityfeed.VerdictNotAffected {
			t.Errorf("%s: ok %v item %+v", c.reason, ok, it)
		}
	}
}

// A "not affected" item that carries ranges is never read as a fixed statement: inside its ranges it calls nothing affected.
func TestCommunity_ANotAffectedItemWithRangesIsNeverFixed(t *testing.T) {
	t.Parallel()
	item := communityfeed.FeedItem{Item: communityfeed.Item{Verdict: communityfeed.VerdictNotAffected, AppliesTo: communityfeed.AppliesRanges,
		Ranges: []communityfeed.Range{{Introduced: "0", Fixed: "115.12"}}}}
	for _, c := range communityCandidates(item, CheckID{Product: "quillfeather|mail", Line: "115.3.0", Version: "115.3.0"}) {
		if c.Status != StatementNotAffected {
			t.Fatalf("candidate %+v: the item's verdict was not kept", c)
		}
	}
}
