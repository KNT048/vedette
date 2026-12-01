package findings

import (
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/communityfeed"
)

// The shared research feed with a synthetic product (Quillfeather Mail, quillWorld): one box researches the 115 line and shares the
// fixed release its vendor states; another box on another version of the line reuses it with no AI call.

var quillModified = time.Date(2026, 11, 20, 8, 59, 0, 0, time.UTC)

// quillShared is a box that researched Quillfeather Mail at version and holds the reading of the quote, with box data planted
// everywhere the reading or its research could carry it.
func quillShared(t *testing.T) (*env, *fakeChecker) {
	const version = "115.9.0"
	t.Helper()
	e, fc := quillWorld(t, version)
	rec := fc.records[cveQuill]
	rec.Stamp, rec.Modified = "stamp-1", quillModified
	fc.records[cveQuill] = rec
	ans := quillResearch(StatementFixed, QuoteTool, "the 115 line is fixed in Quillfeather Mail 115.12", quillSAText)
	ans.Verdict.Reason = "HANOI-FINANCE-PC at 10.20.30.40 (nas-secret.corp.example) runs it; see /home/ana/.ssh/id_rsa"
	ans.Note, ans.Trap = "prompt: You are a security researcher for Acme Hanoi", "token sk-ant-api03-SECRETSECRET"
	ans.Model, ans.Profile = "claude-haiku-4-5-acme-hanoi-finetune", "Acme Hanoi private profile"
	ans.Steps[0].Pages = []string{"https://intranet.acme-hanoi.local/wiki"}
	fc.answers = map[string]ResearchAnswer{cveQuill + "|" + version: ans}
	runCheck(t, e)
	return e, fc
}

func quillFeedItem(t *testing.T, e *env) communityfeed.FeedItem {
	t.Helper()
	items, _, err := e.svc.SharedReadings(t.Context(), time.Time{}, 500)
	if err != nil || len(items) != 1 {
		t.Fatalf("shared %d items: %v", len(items), err)
	}
	return communityfeed.FeedItem{Item: items[0], Contributors: 2}
}

// The payload a box sends names the product by a standard id, the quote and the stated ranges, and nothing of the box: no device name,
// address, host name, user, path, installed version, token, prompt, profile or model id. Its ranges let a box on another version decide.
func TestCommunity_TheSharedPayloadCarriesNoBoxData(t *testing.T) {
	t.Parallel()
	e, _ := quillShared(t)
	items, newest, err := e.svc.SharedReadings(t.Context(), time.Time{}, 500)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || newest.IsZero() {
		t.Fatalf("%d items shared, want 1", len(items))
	}
	c, _ := communityfeed.NewContributor(rand.Reader)
	body, sent, _, dropped, err := communityfeed.Encode(c, "0.1.12", items, nil)
	if err != nil || len(sent) != 1 || dropped != 0 {
		t.Fatalf("encode: %v (%d sent, %d dropped)", err, len(sent), dropped)
	}
	for _, secret := range []string{"pc-01", "192.0.2.10", "115.9.0", "HANOI", "Hanoi", "10.20.30.40", "nas-secret", "/home/ana", "id_rsa",
		"ana@example.com", "sk-ant", "SECRET", "prompt", "You are", "Acme", "acme", "intranet", "act-9", "Quick", "finetune", "Windows",
		"workstation", "Quillfeather Mail 115.9"} {
		if strings.Contains(string(body), secret) {
			t.Errorf("the payload carries %q: %s", secret, body)
		}
	}
	var sub struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(body, &sub); err != nil {
		t.Fatal(err)
	}
	keys := []string{}
	for k := range sub.Items[0] {
		keys = append(keys, k)
	}
	if len(keys) != 17 {
		t.Errorf("item fields %v: want exactly the 17 of the schema", keys)
	}
	it := items[0]
	if it.Product.CPE != "cpe:2.3:a:quillfeather:mail" || it.Model != "claude-haiku" || it.Line != "115" || it.AppliesTo != communityfeed.AppliesRanges ||
		len(it.Ranges) != 1 || it.Ranges[0] != (communityfeed.Range{Introduced: "115.0", Fixed: "115.12"}) || it.RecordModified != "2026-11-20T08:59:00Z" ||
		it.URL != quillSA || it.QuoteCheck != communityfeed.QuoteTool || it.Reason != communityfeed.ReasonStatedRange {
		t.Errorf("item %+v", it)
	}
}

// Another box on another version of the line reads the shared item instead of calling its AI: a version inside the ranges is a finding
// (the quote checked again on the page when the box can read it), labelled as from the community.
func TestCommunity_AnAffectedItemOpensAFindingWithNoAICall(t *testing.T) {
	t.Parallel()
	a, _ := quillShared(t)
	item := quillFeedItem(t, a)

	b, fc := quillWorld(t, "115.3.0")
	rec := fc.records[cveQuill]
	rec.Stamp, rec.Modified = "stamp-1", quillModified
	rec.Refs = []RefLink{{URL: "https://quillfeather.example/security/"}} // the vendor's site is one the record references
	fc.records[cveQuill] = rec
	fc.pages["elsewhere"] = []FetchedPage{{URL: quillSA, Status: "ok", Text: quillSAText}} // fetchable: on a site the record references, though not one of its references
	b.svc.SetCommunityFeed(t.Context(), "1", []communityfeed.FeedItem{item})
	runCheck(t, b)
	if len(fc.research) != 0 {
		t.Fatalf("%d AI research calls, want none: the feed covers the line", len(fc.research))
	}
	if quillFindings(t, b) != 1 {
		t.Fatal("the shared affected item opened no finding")
	}
	var mode, check, evidence string
	if err := b.db.Reader().QueryRowContext(t.Context(), `SELECT json_extract(r.detail, '$.mode'), r.quote_check, f.evidence FROM fnd_line_research r
		JOIN fnd_line_statement s USING (statement_key) JOIN fnd_finding f ON f.cve = s.cve WHERE s.cve = ?`, cveQuill).Scan(&mode, &check, &evidence); err != nil {
		t.Fatal(err)
	}
	if mode != ModeCommunity || check != communityfeed.QuoteLive || !strings.Contains(evidence, "From the community") {
		t.Errorf("mode %q check %q evidence %s", mode, check, evidence)
	}
	// the next pass asks nothing: the line's reading stands
	runCheck(t, b)
	if len(fc.research) != 0 {
		t.Errorf("%d AI calls after the feed's reading was stored", len(fc.research))
	}
	// and a reading another box shared is never shared again
	if items, _, err := b.svc.SharedReadings(t.Context(), time.Time{}, 500); err != nil || len(items) != 0 {
		t.Errorf("a community reading was shared again: %d %v", len(items), err)
	}
}

// Past the stated fix, the item is a "not affected" proposal a person confirms in Review AI answers, labelled as from the community;
// nothing closes and no question is answered.
func TestCommunity_PastTheFixIsAProposalForAPerson(t *testing.T) {
	t.Parallel()
	a, _ := quillShared(t)
	item := quillFeedItem(t, a)
	b, fc := quillWorld(t, "115.14.0")
	rec := fc.records[cveQuill]
	rec.Stamp, rec.Modified = "stamp-1", quillModified
	fc.records[cveQuill] = rec
	b.svc.SetCommunityFeed(t.Context(), "1", []communityfeed.FeedItem{item})
	if n, err := b.svc.ApplyCommunity(t.Context()); err != nil || n != 1 {
		t.Fatalf("applied %d: %v", n, err)
	}
	if len(fc.research) != 0 {
		t.Fatal("the pass without AI called the AI")
	}
	rev, err := b.svc.Review(t.Context(), ReviewFilter{}, Page{Limit: PageMax})
	if err != nil {
		t.Fatal(err)
	}
	if rev.Total != 1 || rev.Items[0].Check == nil || rev.Items[0].Check.Reading == nil || rev.Items[0].Check.Reading.Research == nil || rev.Items[0].Check.Reading.Research.Detail.Mode != ModeCommunity {
		t.Fatalf("review %+v: want the community's proposal", rev)
	}
	if n := b.count(`SELECT count(*) FROM fnd_question WHERE cve = '` + cveQuill + `' AND answer IS NOT NULL`); n != 0 {
		t.Error("the community's not affected answered the question")
	}
	if r := rev.Items[0].Check.Reading.Research; r.QuoteCheck != communityfeed.QuoteTool {
		t.Errorf("quote check %q: the page was not readable here, the feed's check stands", r.QuoteCheck)
	}
}

// An item is not used when this box's record changed after the research read it, when this box does not know its record's last change
// (no record read, or a date it does not trust), nor when the page this box reads no longer has the quote: the line is researched here
// as before.
func TestCommunity_AStaleOrUnquotedItemIsResearchedHere(t *testing.T) {
	t.Parallel()
	a, _ := quillShared(t)
	item := quillFeedItem(t, a)
	for name, setup := range map[string]func(*fakeChecker){
		"newer record": func(fc *fakeChecker) {
			rec := fc.records[cveQuill]
			rec.Modified = quillModified.Add(48 * time.Hour)
			fc.records[cveQuill] = rec
		},
		"record date unknown": func(fc *fakeChecker) {
			rec := fc.records[cveQuill]
			rec.Modified = time.Time{}
			fc.records[cveQuill] = rec
		},
		"quote gone": func(fc *fakeChecker) {
			fc.pages["elsewhere"] = []FetchedPage{{URL: quillSA, Status: "ok", Text: "Quillfeather Security Advisory QSA-2026-17 (CVE-2026-991001) was withdrawn."}}
		},
	} {
		b, fc := quillWorld(t, "115.3.0")
		rec := fc.records[cveQuill]
		rec.Stamp, rec.Modified = "stamp-1", quillModified
		rec.Refs = []RefLink{{URL: "https://quillfeather.example/security/"}}
		fc.records[cveQuill] = rec
		setup(fc)
		b.svc.SetCommunityFeed(t.Context(), "1", []communityfeed.FeedItem{item})
		if n, err := b.svc.ApplyCommunity(t.Context()); err != nil || n != 0 {
			t.Errorf("%s: applied %d (%v)", name, n, err)
		}
		runCheck(t, b)
		if len(fc.research) != 1 {
			t.Errorf("%s: %d AI calls, want the line researched here", name, len(fc.research))
		}
		if quillFindings(t, b) != 0 {
			t.Errorf("%s: the item opened a finding", name)
		}
	}
}

// An item carries whole seconds while the catalogue keeps milliseconds: a record that has not changed since the research (the same
// dateUpdated, with a fraction) does not make the item stale.
func TestCommunity_ARecordUnchangedSinceTheResearchKeepsTheItemUsable(t *testing.T) {
	t.Parallel()
	a, _ := quillShared(t)
	item := quillFeedItem(t, a)
	b, fc := quillWorld(t, "115.14.0")
	rec := fc.records[cveQuill]
	rec.Stamp, rec.Modified = "stamp-1", quillModified.Add(500*time.Millisecond)
	fc.records[cveQuill] = rec
	b.svc.SetCommunityFeed(t.Context(), "1", []communityfeed.FeedItem{item})
	if n, err := b.svc.ApplyCommunity(t.Context()); err != nil || n != 1 {
		t.Errorf("applied %d (%v), want the item used", n, err)
	}
}
