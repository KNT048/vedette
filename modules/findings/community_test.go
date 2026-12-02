package findings

import (
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/communityfeed"
	"github.com/knt048/vedette/core/productid"
)

// The shared research feed with a synthetic product (Quillfeather Mail, quillWorld): one box researches the 115 line and shares the
// fixed release its vendor states; another box on another version of the line reuses it with no AI call.

var quillModified = time.Date(2026, 11, 5, 8, 59, 0, 0, time.UTC) // before the tests' clock (t0): no record is newer than the box's own day

// quillSharedQuote is the vendor's sentence the sharing box's research quotes: every release it names follows the product's own name,
// so the box's reading is stated for the product (an unpaired reading is never shared); quillSharedText is the advisory with it.
const (
	quillSharedQuote = "Quillfeather Mail 115 is fixed in Quillfeather Mail 115.12."
	quillSharedText  = quillSAText + " " + quillSharedQuote
)

// quillShared is a box that researched Quillfeather Mail at version and holds the reading of the quote, with box data planted
// everywhere the reading or its research could carry it.
func quillShared(t *testing.T) (*env, *fakeChecker) {
	const version = "115.9.0"
	t.Helper()
	e, fc := quillWorld(t, version)
	rec := fc.records[cveQuill]
	rec.Stamp, rec.Modified = "stamp-1", quillModified
	fc.records[cveQuill] = rec
	ans := quillResearch(StatementFixed, QuoteTool, quillSharedQuote, quillSharedText)
	ans.Verdict.Reason = "HANOI-FINANCE-PC at 10.20.30.40 (nas-secret.corp.example) runs it; see /home/ana/.ssh/id_rsa"
	ans.Note, ans.Trap = "prompt: You are a security researcher for Acme Hanoi", "token sk-ant-api03-SECRETSECRET"
	ans.Model, ans.Profile = "claude-haiku-4-5-acme-hanoi-finetune", "Acme Hanoi private profile"
	ans.Steps[0].Pages = []string{"https://intranet.acme-hanoi.local/wiki"}
	fc.answers = map[string]ResearchAnswer{cveQuill + "|" + version: ans}
	runCheck(t, e)
	return e, fc
}

func quillFeedItem(t *testing.T, e *env) communityfeed.FeedClaim {
	t.Helper()
	claims, _, _, err := e.svc.SharedReadings(t.Context(), communityfeed.Mark{}, 500)
	if err != nil || len(claims) != 1 {
		t.Fatalf("shared %d claims: %v", len(claims), err)
	}
	return communityfeed.FeedClaim{Claim: claims[0], Contributors: 2}
}

// The payload a box sends names the product by a standard id, the quote and the range it states, and nothing of the box: no device name,
// address, host name, user, path, installed version, release line, verdict, token, prompt, profile or model id. Its range lets a box on
// another version decide.
func TestCommunity_TheSharedPayloadCarriesNoBoxData(t *testing.T) {
	t.Parallel()
	e, _ := quillShared(t)
	claims, _, newest, err := e.svc.SharedReadings(t.Context(), communityfeed.Mark{}, 500)
	if err != nil {
		t.Fatal(err)
	}
	if len(claims) != 1 || newest.At.IsZero() {
		t.Fatalf("%d claims shared, want 1", len(claims))
	}
	c, _ := communityfeed.NewContributor(rand.Reader)
	body, sent, dropped, err := communityfeed.Encode(c, "0.1.12", claims)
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
		Claims []map[string]any `json:"claims"`
	}
	if err := json.Unmarshal(body, &sub); err != nil {
		t.Fatal(err)
	}
	keys := []string{}
	for k := range sub.Claims[0] {
		keys = append(keys, k)
	}
	if len(keys) != 14 {
		t.Errorf("claim fields %v: want exactly the 14 of the schema", keys)
	}
	for _, k := range []string{"line", "verdict", "basis", "reason", "applies_to", "page_fetched", "line_rule"} {
		if _, ok := sub.Claims[0][k]; ok {
			t.Errorf("the claim carries %q", k)
		}
	}
	// the quote names the line ("Quillfeather Mail 115"): the range starts there, never at "0" nor at the reading's own introduced release
	want := communityfeed.Claim{Fact: communityfeed.Fact{CVE: cveQuill, Product: communityfeed.Product{CPE: "cpe:2.3:a:quillfeather:mail"},
		Scheme: communityfeed.SchemeDotted, Status: communityfeed.StatusAffected, Scope: communityfeed.ScopeRange, Introduced: "115", Fixed: "115.12"},
		URL: quillSA, Quote: quillSharedQuote, QuoteCheck: communityfeed.QuoteTool, Model: "claude-haiku",
		ResearchedAt: claims[0].ResearchedAt, RecordModified: "2026-11-05T08:59:00Z"}
	if claims[0] != want {
		t.Errorf("claim %+v, want %+v", claims[0], want)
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
	fc.pages["elsewhere"] = []FetchedPage{{URL: quillSA, Status: "ok", Text: quillSharedText}} // fetchable: on a site the record references, though not one of its references
	b.svc.SetCommunityFeed(t.Context(), "1", []communityfeed.FeedClaim{item})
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
	if items, _, _, err := b.svc.SharedReadings(t.Context(), communityfeed.Mark{}, 500); err != nil || len(items) != 0 {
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
	b.svc.SetCommunityFeed(t.Context(), "1", []communityfeed.FeedClaim{item})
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
	// the community's "not affected" never replaces the box's own research: the line is due, and the check researches it
	if items, err := b.svc.possibleItems(t.Context(), ""); err != nil || len(items) != 1 || !items[0].Due {
		t.Fatalf("the line with only a shared proposal is not due: %+v %v", items, err)
	}
	runCheck(t, b)
	if len(fc.research) != 1 {
		t.Errorf("%d AI calls, want the line researched beside the community's proposal", len(fc.research))
	}
}

// The box's own research is the line's answer beside a shared proposal, also when it stores the same answer again under a key it
// already has (that row keeps its place): the line is not due again, and the next check asks the AI nothing.
func TestCommunity_TheOwnResearchStaysNewerThanTheSharedProposal(t *testing.T) {
	t.Parallel()
	a, _ := quillShared(t)
	item := quillFeedItem(t, a) // two contributors: past its fix, a proposal
	b, fc := quillWorld(t, "115.14.0")
	rec := fc.records[cveQuill]
	rec.Stamp, rec.Modified = "stamp-1", quillModified
	fc.records[cveQuill] = rec
	b.feeds.vulns[0].Stamp = "stamp-1" // the record the match read is the one the research reads
	fc.answers = map[string]ResearchAnswer{cveQuill + "|115.14.0": quillResearch(StatementFixed, QuoteTool, quillSharedQuote, quillSharedText)}
	runCheck(t, b) // the box's own reading, before any feed
	if len(fc.research) != 1 {
		t.Fatalf("%d research calls, want 1", len(fc.research))
	}
	own, err := statementsOf(t.Context(), b.svc.rd(t.Context()), []string{cveQuill})
	if err != nil || len(own) != 1 {
		t.Fatalf("readings %d: %v", len(own), err)
	}
	// a shared proposal stored after it (a newer row) makes the line due for its research
	b.advance(time.Hour)
	b.svc.SetCommunityFeed(t.Context(), "1", []communityfeed.FeedClaim{item})
	shared := own[0]
	shared.Profile, shared.AskedAt, shared.SeenAt = communityProfile, *b.clock, *b.clock
	shared.Research = &LineResearch{Layer: "quick", QuoteCheck: QuoteTool, Detail: ResearchDetail{Mode: ModeCommunity, Verdict: VerdictNotAffected,
		Steps: []ResearchStep{}, Reader: researchReader, Community: &CommunityResearch{Contributors: 2, Feed: "1", Item: communityfeed.ClaimKey(item.Claim),
			CPE: item.Product.CPE}}}
	shared.Key = shared.identity()
	if err := b.svc.storeChecks(t.Context(), nil, []LineStatement{shared}, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	due := func() bool {
		items, err := b.svc.possibleItems(t.Context(), "")
		if err != nil || len(items) != 1 {
			t.Fatalf("items %+v: %v", items, err)
		}
		return items[0].Due
	}
	if !due() {
		t.Fatal("setup: the line with a newer shared proposal is not due")
	}
	// the research answers the same again: its reading's key exists, and it stays the newest reading
	b.advance(time.Hour)
	runCheck(t, b)
	if len(fc.research) != 2 {
		t.Fatalf("%d research calls, want 2", len(fc.research))
	}
	if due() {
		t.Error("the line is due again: the shared proposal is newer than the box's own research")
	}
	b.advance(time.Hour)
	runCheck(t, b)
	if len(fc.research) != 2 {
		t.Errorf("%d research calls, want no new one", len(fc.research))
	}
}

// One box's range only ever opens: past its fix it proposes nothing (two boxes, or the vendor's page this box read itself, may), and
// the line is researched here.
func TestCommunity_ASingleBoxsFixIsNoProposal(t *testing.T) {
	t.Parallel()
	a, _ := quillShared(t)
	item := quillFeedItem(t, a)
	item.Contributors = 1
	b, fc := quillWorld(t, "115.14.0")
	rec := fc.records[cveQuill]
	rec.Stamp, rec.Modified = "stamp-1", quillModified
	fc.records[cveQuill] = rec
	b.svc.SetCommunityFeed(t.Context(), "1", []communityfeed.FeedClaim{item})
	if n, err := b.svc.ApplyCommunity(t.Context()); err != nil || n != 0 {
		t.Fatalf("applied %d (%v), want nothing from one box past its fix", n, err)
	}
	runCheck(t, b)
	if len(fc.research) != 1 {
		t.Errorf("%d AI calls, want the line researched here", len(fc.research))
	}
	if n := b.count(`SELECT count(*) FROM fnd_line_research WHERE json_extract(detail, '$.mode') = 'community'`); n != 0 {
		t.Errorf("%d community readings stored", n)
	}
}

// One box's range past its fix is a proposal when this box found the quote itself on the vendor's own domain: the vendor's word read
// here, not the feed's.
func TestCommunity_OneBoxsFixReadOnTheVendorsSiteIsAProposal(t *testing.T) {
	t.Parallel()
	a, _ := quillShared(t)
	item := quillFeedItem(t, a)
	item.Contributors = 1
	b, fc := quillWorld(t, "115.14.0")
	rec := fc.records[cveQuill]
	rec.Stamp, rec.Modified = "stamp-1", quillModified
	rec.Refs = []RefLink{{URL: "https://quillfeather.example/security/"}} // the vendor's site is one the record references
	fc.records[cveQuill] = rec
	fc.pages["elsewhere"] = []FetchedPage{{URL: quillSA, Status: "ok", Text: quillSharedText}}
	b.svc.SetCommunityFeed(t.Context(), "1", []communityfeed.FeedClaim{item})
	if n, err := b.svc.ApplyCommunity(t.Context()); err != nil || n != 1 {
		t.Fatalf("applied %d (%v), want the proposal", n, err)
	}
	var verdict, check string
	var vendor bool
	if err := b.db.Reader().QueryRowContext(t.Context(), `SELECT json_extract(detail, '$.verdict'), quote_check, json_extract(detail, '$.community.vendor_domain')
		FROM fnd_line_research`).Scan(&verdict, &check, &vendor); err != nil {
		t.Fatal(err)
	}
	if verdict != VerdictNotAffected || check != QuoteLive || !vendor {
		t.Fatalf("verdict %s, quote check %s, vendor domain %v: want a not affected proposal read live on the vendor's site", verdict, check, vendor)
	}
	rev, err := b.svc.Review(t.Context(), ReviewFilter{}, Page{Limit: PageMax})
	if err != nil || rev.Total != 1 {
		t.Fatalf("review %+v %v: want the proposal for a person", rev, err)
	}
}

// A claim dated after tomorrow is no record any box has read yet: it is never read.
func TestCommunity_AClaimFromTheFutureIsNotRead(t *testing.T) {
	t.Parallel()
	a, _ := quillShared(t)
	item := quillFeedItem(t, a)
	item.RecordModified = "2099-01-01T00:00:00Z"
	b, fc := quillWorld(t, "115.3.0")
	rec := fc.records[cveQuill]
	rec.Stamp, rec.Modified = "stamp-1", quillModified
	fc.records[cveQuill] = rec
	b.svc.SetCommunityFeed(t.Context(), "1", []communityfeed.FeedClaim{item})
	if n, err := b.svc.ApplyCommunity(t.Context()); err != nil || n != 0 {
		t.Errorf("applied %d (%v), want the claim not read", n, err)
	}
}

// The affected ranges of a product are judged together, the ranges of the version's own train first: a range that ends on another
// train (a wrong pairing of two trains' releases) never calls a version past its own train's fix affected, and that fix from one box
// proposes nothing.
func TestCommunity_RangesAreJudgedTogetherByTrain(t *testing.T) {
	t.Parallel()
	a, _ := quillShared(t)
	base := quillFeedItem(t, a)
	wrong, right := base, base
	wrong.Introduced, wrong.Fixed, wrong.Quote = "115.0.1", "115.16.1", "Quillfeather Mail 115.0.1 through 115.16.1 lists the fixes of the 115 line."
	right.Introduced, right.Fixed, right.Quote = "115.14.0", "115.14.3", "Quillfeather Mail 115.14.0 is affected; 115.14.3 fixes it."
	wrong.Contributors, right.Contributors = 1, 1
	for _, c := range []communityfeed.FeedClaim{wrong, right} {
		if !communityfeed.Sendable(c.Claim) {
			t.Fatalf("test claim not valid: %+v", c)
		}
	}
	for name, c := range map[string]struct {
		claims  []communityfeed.FeedClaim
		applied int
	}{
		"the wrong range alone opens":     {[]communityfeed.FeedClaim{wrong}, 1},
		"the version's own train decides": {[]communityfeed.FeedClaim{wrong, right}, 0},
		"whatever the order of the feed":  {[]communityfeed.FeedClaim{right, wrong}, 0},
	} {
		b, fc := quillWorld(t, "115.14.4")
		rec := fc.records[cveQuill]
		rec.Stamp, rec.Modified = "stamp-1", quillModified
		fc.records[cveQuill] = rec
		b.svc.SetCommunityFeed(t.Context(), "1", c.claims)
		if n, err := b.svc.ApplyCommunity(t.Context()); err != nil || n != c.applied {
			t.Errorf("%s: applied %d (%v), want %d", name, n, err, c.applied)
		}
		if got := quillFindings(t, b); got != c.applied {
			t.Errorf("%s: %d findings, want %d", name, got, c.applied)
		}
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
		b.svc.SetCommunityFeed(t.Context(), "1", []communityfeed.FeedClaim{item})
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
	b.svc.SetCommunityFeed(t.Context(), "1", []communityfeed.FeedClaim{item})
	if n, err := b.svc.ApplyCommunity(t.Context()); err != nil || n != 1 {
		t.Errorf("applied %d (%v), want the item used", n, err)
	}
}

// An item whose bounds are written in a scheme this box does not read the product's versions by is never compared: the line is
// researched here.
func TestCommunity_AnItemInAnotherSchemeIsNotRead(t *testing.T) {
	t.Parallel()
	a, _ := quillShared(t)
	item := quillFeedItem(t, a)
	item.Scheme = "vmware-esxi/1"
	b, fc := quillWorld(t, "115.3.0")
	rec := fc.records[cveQuill]
	rec.Stamp, rec.Modified = "stamp-1", quillModified
	fc.records[cveQuill] = rec
	b.svc.SetCommunityFeed(t.Context(), "1", []communityfeed.FeedClaim{item})
	if n, err := b.svc.ApplyCommunity(t.Context()); err != nil || n != 0 {
		t.Errorf("applied %d (%v), want the item skipped", n, err)
	}
	runCheck(t, b)
	if len(fc.research) != 1 {
		t.Errorf("%d AI calls, want the line researched here", len(fc.research))
	}
}

// Every claim names the product's own version scheme when the wire format names it, its bounds in that scheme's canonical form; a bound
// that has no canonical form is never sent in a guessed one.
func TestCommunity_BoundsAreWrittenInTheProductsSchemeOrNotAtAll(t *testing.T) {
	t.Parallel()
	dsm := productid.Key("Synology", "DiskStation Manager")
	for _, c := range []struct{ product, v, scheme, want string }{
		{dsm, "7.2.1-69057-6", "synology-dsm/1", "7.2.1-69057-6"},
		{dsm, "DSM 7.2.1-69057-6 and later", "synology-dsm/1", ""},
		{productid.Key("Quillfeather", "Mail"), "115.12", communityfeed.SchemeDotted, "115.12"},
		{productid.Key("Quillfeather", "Mail"), "4.3 patch 30", communityfeed.SchemeDotted, "4.3p30"},
		{productid.Key("Quillfeather", "Mail"), "9.0.0.M1", communityfeed.SchemeDotted, ""},
	} {
		scheme, canon := wireBounds(c.product)
		if scheme != c.scheme || canon(c.v) != c.want {
			t.Errorf("%s %q: scheme %q bound %q, want %q %q", c.product, c.v, scheme, canon(c.v), c.scheme, c.want)
		}
	}
	// a reading whose fix has no canonical form is not shared
	st := LineStatement{CVE: "CVE-2026-82002", Product: dsm, Line: "7.2.1", Status: StatementFixed, FixedIn: "the next update", Quote: "Fixed in the next update.",
		Research: &LineResearch{QuoteCheck: communityfeed.QuoteTool}, AskedAt: quillModified, SeenAt: quillModified, Basis: BasisStated, QuoteFound: true}
	if c, ok := shareClaim(st, CVERecordText{Modified: quillModified}); ok {
		t.Errorf("a bound with no canonical form was shared: %+v", c)
	}
	st.FixedIn, st.Quote = "7.2.1-69057-6", "Fixed in DSM 7.2.1-69057-6."
	c, ok := shareClaim(st, CVERecordText{Modified: quillModified})
	if !ok || c.Scheme != "synology-dsm/1" || c.Fixed != "7.2.1-69057-6" || c.Introduced != "0" || c.Validate() != nil {
		t.Errorf("the DSM claim: %+v %v", c, ok)
	}
}

// The receiver decides only for a version its own comparison reads as the device states it.
func TestCommunity_TheFeedDecidesOnlyAVersionTheBoxReads(t *testing.T) {
	t.Parallel()
	dsm, quill := productid.Key("Synology", "DiskStation Manager"), productid.Key("Quillfeather", "Mail")
	for _, c := range []struct {
		id   CheckID
		want bool
	}{
		{CheckID{Product: quill, Version: "115.3.0"}, true},
		{CheckID{Product: quill, Version: "the latest build"}, false},
		{CheckID{Product: dsm, Version: "7.2.1-69057-5"}, true},
		{CheckID{Product: dsm, Version: "seven"}, false},
	} {
		if got := readsVersion(c.id); got != c.want {
			t.Errorf("%+v: %v, want %v", c.id, got, c.want)
		}
	}
}

// One CVE whose readings cannot be stored never holds back the others.
func TestCommunity_AStoreErrorHoldsNothingBack(t *testing.T) {
	t.Parallel()
	a, _ := quillShared(t)
	item := quillFeedItem(t, a)
	const other = "CVE-2026-991077"
	b, fc := quillWorld(t, "115.3.0")
	b.feeds.vulns = append(b.feeds.vulns, Vuln{CVE: other, NVDAnswered: true, Origin: RangeNVD, Affected: b.feeds.vulns[0].Affected})
	b.feeds.unlisted[other] = true
	if _, err := b.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, cve := range []string{cveQuill, other} {
		rec := fc.records[cveQuill]
		rec.Stamp, rec.Modified = "stamp-1", quillModified
		fc.records[cve] = rec
	}
	second := item
	second.CVE = other
	// the store refuses the readings of the first CVE (as a check it does not know refused them before)
	b.exec(`CREATE TRIGGER refuse_quill BEFORE INSERT ON fnd_line_statement WHEN NEW.cve = '` + cveQuill + `' BEGIN SELECT RAISE(ABORT, 'refused'); END`)
	b.svc.SetCommunityFeed(t.Context(), "1", []communityfeed.FeedClaim{item, second})
	n, err := b.svc.ApplyCommunity(t.Context())
	if err != nil || n != 1 {
		t.Fatalf("applied %d (%v), want the second CVE read though the first could not be stored", n, err)
	}
	b.exec(`DROP TRIGGER refuse_quill`)
	if n, err := b.svc.ApplyCommunity(t.Context()); err != nil || n != 1 {
		t.Fatalf("the next pass: applied %d (%v), want the first CVE read", n, err)
	}
	if quillFindings(t, b) != 1 {
		t.Error("the affected claim opened no finding")
	}
}

// Of a box's own reading, one affected range goes: from its stated end, starting where its quote says (the reading's introduced
// release it names, the end's line it names, "0" when the quote names no release of another train, else the end's line start); never
// a "not affected", an inferred or unpaired reading, a reading with no end, or a quote that is a row of the CVE record.
func TestCommunity_AReadingGivesOneRangeItsQuoteNames(t *testing.T) {
	t.Parallel()
	java, git, junos, bird := productid.Key("Oracle", "Java SE"), productid.Key("Git", "Git"), productid.Key("Juniper", "Junos OS"), productid.Key("Mozilla", "Thunderbird")
	birdRow := "Mozilla Thunderbird: affected from 0 before 148.0"
	rec := CVERecordText{Modified: quillModified, Rows: []RecordRow{{Vendor: "Mozilla", Product: "Thunderbird", Text: birdRow}}}
	reading := func(product, status, intro, fixed, last, quote string) LineStatement {
		return LineStatement{CVE: "CVE-2026-82002", Product: product, Line: "1", Status: status, Introduced: intro, FixedIn: fixed, Last: last, Quote: quote,
			URL: "https://vendor.example.com/advisory", Research: &LineResearch{QuoteCheck: communityfeed.QuoteTool}, AskedAt: quillModified,
			SeenAt: quillModified, Basis: BasisStated, QuoteFound: true}
	}
	gitTrains := "Fixed in Git 2.50.2, 2.51.2, 2.52.2, 2.53.1, 2.54.1, 2.55.4 and 2.56.1."
	for _, c := range []struct {
		name string
		st   LineStatement
		want string // introduced/fixed/last_affected, "" when nothing is shared
	}{
		{"java's three trains", reading(java, StatementAffected, "", "", "8u77", "Java SE: 6u113, 7u99, and 8u77; Java SE Embedded: 8u77."), "8//1.8.0_77"},
		{"git's seven trains", reading(git, StatementFixed, "2.50.1", "2.55.4", "", gitTrains), "2.55/2.55.4/"},
		{"one train", reading(git, StatementFixed, "", "2.55.4", "", "All versions of Git before 2.55.4 are affected."), "0/2.55.4/"},
		{"a named start", reading(git, StatementFixed, "2.55.0", "2.55.4", "", "Git from 2.55.0 before 2.55.4 is affected."), "2.55.0/2.55.4/"},
		{"no end", reading(git, StatementAffected, "2.55.0", "", "", "Git 2.55.0 and later is affected by this flaw."), ""},
		{"not affected", reading(junos, StatementNotAffected, "", "", "", "This issue affects SRX5800, SRX5600 and SRX4600 devices."), ""},
		{"a model list", reading(junos, StatementAffected, "", "", "SRX5800", "This issue affects SRX5800, SRX5600 and SRX4600 devices."), ""},
		{"a record row", reading(bird, StatementFixed, "", "148.0", "", "affected from 0 before 148.0"), ""},
		{"a bound the quote does not name", reading(git, StatementFixed, "", "2.55.5", "", gitTrains), ""},
	} {
		got := ""
		if cl, ok := shareClaim(c.st, rec); ok {
			got = cl.Introduced + "/" + cl.Fixed + "/" + cl.LastAffected
			if !communityfeed.Sendable(cl) || cl.Status != communityfeed.StatusAffected || cl.Scope != communityfeed.ScopeRange {
				t.Errorf("%s: %+v", c.name, cl)
			}
		}
		if got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
		for _, basis := range []string{BasisInferred, BasisUnpaired} {
			st := c.st
			st.Basis = basis
			if cl, ok := shareClaim(st, rec); ok {
				t.Errorf("%s %s: shared %+v", c.name, basis, cl)
			}
		}
	}
}

// The reading the feed gives is of the record as it is now, though the line's question was keyed by the record the last match read: it
// stands, and the next pass reads nothing again.
func TestCommunity_AReadingFromTheFeedIsOfTheRecordAsItIsNow(t *testing.T) {
	t.Parallel()
	a, _ := quillShared(t)
	item := quillFeedItem(t, a)
	b, fc := quillWorld(t, "115.3.0")
	rec := fc.records[cveQuill]
	rec.Stamp, rec.Modified = "stamp-after-the-match", quillModified // changed since the match keyed the question
	fc.records[cveQuill] = rec
	b.svc.SetCommunityFeed(t.Context(), "1", []communityfeed.FeedClaim{item})
	if n, err := b.svc.ApplyCommunity(t.Context()); err != nil || n != 1 {
		t.Fatalf("applied %d (%v)", n, err)
	}
	if n := b.count(`SELECT count(*) FROM fnd_line_statement WHERE cve = '` + cveQuill + `' AND record_hash = '` + recordHash("stamp-after-the-match") + `'`); n != 1 {
		t.Errorf("%d readings of the record as it is now", n)
	}
	if n, err := b.svc.ApplyCommunity(t.Context()); err != nil || n != 0 {
		t.Errorf("the next pass applied %d again (%v): the reading should stand", n, err)
	}
}
