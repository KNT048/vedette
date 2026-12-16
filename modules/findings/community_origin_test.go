package findings

import (
	"testing"
	"time"

	"github.com/knt048/vedette/core/communityfeed"
)

// A finding opened by research other boxes shared says so in every list: its row is marked community (and still ai: every rule of a
// reading applies), the fix block and the fix card count it apart, and the finding's reading carries who shared it. A finding this box's
// own research opened is never marked community.

// communityFinding is box B of the shared feed: Quillfeather Mail 115.3.0 with the item box A shared, its finding open from the feed.
func communityFinding(t *testing.T) (*env, *fakeChecker) {
	t.Helper()
	a, _ := quillShared(t)
	item := quillFeedItem(t, a)
	b, fc := quillWorld(t, "115.3.0")
	rec := fc.records[cveQuill]
	rec.Stamp, rec.Modified = "stamp-1", quillModified
	rec.Refs = []RefLink{{URL: "https://quillfeather.example/security/"}}
	fc.records[cveQuill] = rec
	fc.pages["elsewhere"] = []FetchedPage{{URL: quillSA, Status: "ok", Text: quillSharedText}}
	b.svc.SetCommunityFeed(t.Context(), "1", []communityfeed.FeedClaim{item})
	runCheck(t, b)
	if len(fc.research) != 0 || quillFindings(t, b) != 1 {
		t.Fatalf("%d research calls, %d findings: want the feed's finding and no call", len(fc.research), quillFindings(t, b))
	}
	return b, fc
}

// quillListRow is the finding's row in By device and its block's counts, and its card's counts in By fix.
func quillListRow(t *testing.T, e *env) (row cveRowJS, block FixBlockJS, card FixCardJS) {
	t.Helper()
	dev, err := e.svc.ByDevice(t.Context(), ListFilter{}, Page{Limit: PageMax})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, c := range dev.Items {
		for _, b := range c.Blocks {
			for _, r := range b.Findings {
				if r.CVE == cveQuill {
					row, block, found = r, b, true
				}
			}
		}
	}
	if !found {
		t.Fatalf("no row of %s in By device: %+v", cveQuill, dev)
	}
	fx, err := e.svc.ByFix(t.Context(), ListFilter{}, Page{Limit: PageMax})
	if err != nil {
		t.Fatal(err)
	}
	if len(fx.Items) != 1 {
		t.Fatalf("%d fix cards, want 1", len(fx.Items))
	}
	return row, block, fx.Items[0]
}

func TestCommunity_FindingCarriesCommunityEvidence(t *testing.T) {
	t.Parallel()
	b, _ := communityFinding(t)
	if n := b.count(`SELECT count(*) FROM fnd_finding WHERE cve = '` + cveQuill + `' AND range_origin = 'ai_read' AND json_extract(evidence, '$.community') = 1`); n != 1 {
		t.Fatalf("%d community ai_read findings, want 1: the evidence carries the reading's origin", n)
	}
	row, block, card := quillListRow(t, b)
	if !row.AI || !row.Community {
		t.Errorf("row ai %v community %v: want both (a reading opened it, the feed's)", row.AI, row.Community)
	}
	if block.AIFound != 1 || block.CommunityFound != 1 || card.AIFound != 1 || card.CommunityFound != 1 {
		t.Errorf("block %d/%d card %d/%d (ai_found/community_found): want 1/1 each", block.AIFound, block.CommunityFound, card.AIFound, card.CommunityFound)
	}
	// the finding's page: the reading says who shared it; the API's evidence carries no stored-only mark
	v, err := b.svc.View(t.Context(), row.ID)
	if err != nil {
		t.Fatal(err)
	}
	if v.AICheck == nil || v.AICheck.Reading == nil || v.AICheck.Reading.Research == nil {
		t.Fatalf("view ai check %+v: want the feed's reading", v.AICheck)
	}
	c := v.AICheck.Reading.Research.Detail.Community
	if c == nil || c.Contributors != 2 || !c.VendorDomain {
		t.Errorf("detail.community %+v: want 2 contributors, the vendor's own site (its registrable domain is the vendor's)", c)
	}
	if d := apiEvidence(v.Finding.Evidence); d == nil || d.Community {
		t.Errorf("API evidence %+v: the mark is the row's, not the evidence's", d)
	}

	// the copy follows the reading the finding stands on: once that reading is no longer the feed's, the next match clears it
	b.exec(`UPDATE fnd_line_research SET detail = json_set(detail, '$.mode', 'balanced')`)
	if _, err := b.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	if quillFindings(t, b) != 1 {
		t.Fatal("the finding closed")
	}
	row, block, card = quillListRow(t, b)
	if !row.AI || row.Community || block.CommunityFound != 0 || card.CommunityFound != 0 {
		t.Errorf("after an own reading: row ai %v community %v, block %d card %d: want the AI's alone", row.AI, row.Community, block.CommunityFound, card.CommunityFound)
	}
}

// A finding this box's own research opened says "Found by your AI": never community, nor counted as such.
func TestCommunity_OwnAIFindingIsNotCommunity(t *testing.T) {
	t.Parallel()
	a, _ := quillShared(t)
	if quillFindings(t, a) != 1 {
		t.Fatal("the own research opened no finding")
	}
	row, block, card := quillListRow(t, a)
	if !row.AI || row.Community || block.AIFound != 1 || block.CommunityFound != 0 || card.CommunityFound != 0 {
		t.Errorf("row ai %v community %v, block %d/%d, card community %d: want the AI's finding alone", row.AI, row.Community, block.AIFound,
			block.CommunityFound, card.CommunityFound)
	}
	v, err := a.svc.View(t.Context(), row.ID)
	if err != nil {
		t.Fatal(err)
	}
	if v.AICheck == nil || v.AICheck.Reading == nil || v.AICheck.Reading.Research == nil || v.AICheck.Reading.Research.Detail.Community != nil {
		t.Errorf("view ai check %+v: an own reading carries no community detail", v.AICheck)
	}
}

// One fix block holding one finding of the box's own research, two of the shared feed and one the data decided: three found by a reading,
// two of them the community's, and each row says which.
func TestLists_CommunityCountedApart(t *testing.T) {
	t.Parallel()
	v := func(id, cve, origin string, community bool) View {
		f := Finding{ID: id, CVE: cve, AssetID: "a-1", SoftwareID: "s-1", FixKey: "acme|router_os|update|5.4.0", Urgency: 5, RangeOrigin: origin}
		if origin != "" {
			f.Evidence = &Evidence{Summary: "read", Community: community}
		}
		return View{Finding: f}
	}
	b := block("acme|router_os|update|5.4.0", Fix{Kind: FixUpdate, Version: "5.4.0"}, []View{
		v("own", "CVE-2026-1", RangeAIRead, false), v("c1", "CVE-2026-2", RangeAIRead, true), v("c2", "CVE-2026-3", RangeAIRead, true),
		v("data", "CVE-2026-4", "", false),
		v("stray", "CVE-2026-5", RangeNVD, true), // a mark on a finding no reading opened is not read
	}, blockOf{})
	if b.AIFound != 3 || b.CommunityFound != 2 {
		t.Errorf("ai_found %d community_found %d, want 3 and 2", b.AIFound, b.CommunityFound)
	}
	want := map[string][2]bool{"own": {true, false}, "c1": {true, true}, "c2": {true, true}, "data": {false, false}, "stray": {false, false}}
	for _, r := range b.Findings {
		if got := [2]bool{r.AI, r.Community}; got != want[r.ID] {
			t.Errorf("%s: ai/community %v, want %v", r.ID, got, want[r.ID])
		}
	}
}

// A newer reading of this box's own research that no longer calls the line affected waits for a person in Review AI answers, while the
// finding stays on the older reading it stands on: the community's, so the row still says "From the community".
func TestCommunity_AFindingOnTheOlderSharedReadingStaysCommunityWhileANewerOwnAnswerWaits(t *testing.T) {
	t.Parallel()
	b, fc := communityFinding(t)
	notAffected := quillResearch(StatementNotAffected, QuoteTool, "Quillfeather Mail 115.3.0 is not affected by this issue", "QSA-2026-17 (CVE-2026-991001): Quillfeather Mail 115.3.0 is not affected by this issue.")
	notAffected.Verdict.Introduced, notAffected.Verdict.FixedIn = "", ""
	fc.answers = map[string]ResearchAnswer{cveQuill + "|115.3.0": notAffected}
	fc.pages["elsewhere"][0].Text = "QSA-2026-17 was revised."
	rec := fc.records[cveQuill]
	rec.Stamp, rec.Modified = "stamp-2", quillModified.Add(time.Hour) // the record changed since the item was researched: not used
	fc.records[cveQuill] = rec
	b.feeds.vulns[0].Stamp = "revised"
	if _, err := b.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	runCheck(t, b)
	if len(fc.research) != 1 {
		t.Fatalf("%d research calls, want the line researched here once", len(fc.research))
	}
	if _, err := b.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	if quillFindings(t, b) != 1 {
		t.Fatal("the newer own answer closed the finding")
	}
	rev, err := b.svc.Review(t.Context(), ReviewFilter{}, Page{Limit: PageMax})
	if err != nil {
		t.Fatal(err)
	}
	if rev.Total != 1 || rev.Items[0].Finding == nil || rev.Items[0].Check == nil || rev.Items[0].Check.Verdict != VerdictNotAffected {
		t.Fatalf("review %+v: want the own not-affected answer beside the open finding", rev)
	}
	row, block, card := quillListRow(t, b)
	if !row.AI || !row.Community || block.CommunityFound != 1 || card.CommunityFound != 1 {
		t.Errorf("row ai %v community %v, block %d card %d: the finding still stands on the shared reading", row.AI, row.Community, block.CommunityFound, card.CommunityFound)
	}
}

// A community finding the match no longer detects, with nothing proving it gone, is held open by the closing gate: it keeps its mark.
func TestCommunity_AHeldCommunityFindingKeepsItsMark(t *testing.T) {
	t.Parallel()
	b, _ := communityFinding(t)
	b.exec(`DELETE FROM fnd_line_research`)
	b.exec(`DELETE FROM fnd_line_statement`)
	if _, err := b.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := b.count(`SELECT count(*) FROM fnd_finding WHERE cve = '` + cveQuill + `' AND state = 'open' AND ifnull(json_extract(evidence, '$.held'), '') <> ''`); n != 1 {
		t.Fatalf("%d held open findings, want the community finding held", n)
	}
	row, block, card := quillListRow(t, b)
	if !row.AI || !row.Community || row.Held == nil || block.CommunityFound != 1 || card.CommunityFound != 1 {
		t.Errorf("row ai %v community %v held %v, block %d card %d: a held community finding keeps its mark", row.AI, row.Community, row.Held, block.CommunityFound, card.CommunityFound)
	}
}
