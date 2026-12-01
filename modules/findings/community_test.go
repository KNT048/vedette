package findings

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/communityfeed"
	"github.com/knt048/vedette/core/productid"
	"github.com/knt048/vedette/core/store"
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
	items, _, _, err := e.svc.SharedReadings(t.Context(), communityfeed.Mark{}, 500)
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
	items, _, newest, err := e.svc.SharedReadings(t.Context(), communityfeed.Mark{}, 500)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || newest.At.IsZero() {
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
	if len(keys) != 18 {
		t.Errorf("item fields %v: want exactly the 18 of the schema", keys)
	}
	it := items[0]
	if it.Product.CPE != "cpe:2.3:a:quillfeather:mail" || it.Model != "claude-haiku" || it.Line != "115" || it.AppliesTo != communityfeed.AppliesRanges ||
		len(it.Ranges) != 1 || it.Ranges[0] != (communityfeed.Range{Introduced: "115.0", Fixed: "115.12"}) || it.RecordModified != "2026-11-20T08:59:00Z" ||
		it.URL != quillSA || it.QuoteCheck != communityfeed.QuoteTool || it.Reason != communityfeed.ReasonStatedRange || it.Scheme != communityfeed.SchemeDotted {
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
	b.svc.SetCommunityFeed(t.Context(), "1", []communityfeed.FeedItem{item})
	if n, err := b.svc.ApplyCommunity(t.Context()); err != nil || n != 0 {
		t.Errorf("applied %d (%v), want the item skipped", n, err)
	}
	runCheck(t, b)
	if len(fc.research) != 1 {
		t.Errorf("%d AI calls, want the line researched here", len(fc.research))
	}
}

// questionWorld is possibleWorld after one check, every record's dateUpdated known: ESXi 8.0 (two hosts) with two CVEs the AI could not
// settle, DSM 7.2.1 with one whose page could not be read and one a person decides (an AI "not affected").
func questionWorld(t *testing.T) (*env, *fakeChecker) {
	t.Helper()
	e, fc := possibleWorld(t)
	runCheck(t, e)
	fc.records = map[string]CVERecordText{}
	for _, c := range []string{"CVE-2026-81001", "CVE-2026-81002", "CVE-2026-81003", "CVE-2026-82001", "CVE-2026-82002", "CVE-2026-82003"} {
		fc.records[c] = CVERecordText{Description: "A flaw.", Modified: quillModified}
	}
	return e, fc
}

// A box shares the (CVE, product, line) it could not settle from public evidence, with the cause, one question per CVE, product and
// line, and nothing of itself: every possible CVE whose cause is about the evidence is asked, none whose cause is about the box or a
// person; no device, address, version or build is in the payload. A second call after the newest asks nothing more.
func TestCommunity_QuestionsCarryTheEvidenceCauseAndNothingOfTheBox(t *testing.T) {
	t.Parallel()
	e, _ := possibleWorld(t)
	if qs, _, _, err := e.svc.SharedQuestions(t.Context(), communityfeed.Mark{}, 500); err != nil || len(qs) != 0 {
		t.Fatalf("before any reading (the AI's reading still to come, about the box): %d questions %v", len(qs), err)
	}
	e, _ = questionWorld(t)
	qs, _, newest, err := e.svc.SharedQuestions(t.Context(), communityfeed.Mark{}, 500)
	if err != nil || newest.At.IsZero() {
		t.Fatalf("%v (newest %v)", err, newest)
	}
	// the class: every possible CVE with an evidence cause is asked once; no other is
	items, err := e.svc.possibleItems(t.Context(), "")
	if err != nil {
		t.Fatal(err)
	}
	rs := e.svc.ReadState(t.Context())
	want, other := map[string]bool{}, map[string]bool{}
	for _, it := range items {
		if c := PossibleCause(it, rs); wireCauses[c] != "" {
			want[it.CVE] = true
		} else {
			other[it.CVE] = true
		}
	}
	got := map[string]bool{}
	for _, q := range qs {
		if got[q.CVE] {
			t.Errorf("%s asked twice", q.CVE)
		}
		got[q.CVE] = true
		if !want[q.CVE] {
			t.Errorf("%s asked with cause %s, which is not about the evidence", q.CVE, q.Cause)
		}
		if q.Validate() != nil || q.RecordModified != "2026-11-20T08:59:00Z" || q.AskedAt != communityfeed.Day(newest.At) {
			t.Errorf("question %+v", q)
		}
	}
	for cve := range want {
		if !got[cve] {
			t.Errorf("%s has an evidence cause and was not asked", cve)
		}
	}
	if len(want) < 3 || !other["CVE-2026-82002"] || got["CVE-2026-82002"] {
		t.Fatalf("the world: asked %v, evidence causes %v, others %v", got, want, other)
	}
	dsm := qs[slices.IndexFunc(qs, func(q communityfeed.Question) bool { return q.CVE == "CVE-2026-82003" })]
	if dsm.Product.CPE != "cpe:2.3:o:synology:diskstation_manager" || dsm.Line != "7.2.1" || dsm.LineRule != communityfeed.LineRule ||
		dsm.Cause != communityfeed.CauseAIUnsure {
		t.Errorf("DSM question %+v", dsm)
	}
	for _, q := range qs { // ESXi's line 8.0 is the version a host states: never sent
		if q.Product.CPE == "cpe:2.3:o:vmware:esxi" && q.Line != "" {
			t.Errorf("ESXi question carries the installed version as its line: %+v", q)
		}
	}
	c, _ := communityfeed.NewContributor(rand.Reader)
	body, _, asked, dropped, err := communityfeed.Encode(c, "0.1.12", nil, qs)
	if err != nil || len(asked) != len(qs) || dropped != 0 {
		t.Fatalf("encode: %v (%d asked, %d dropped)", err, len(asked), dropped)
	}
	for _, secret := range []string{"nas-01", "esx-01", "esx-02", "fw-0", "192.0.2.", "7.2.1-69057-5", "24022510", "update_3", "DiskStation Manager",
		"ana@example.com", "dsm.example", "synology.com"} {
		if strings.Contains(string(body), secret) {
			t.Errorf("the payload carries %q: %s", secret, body)
		}
	}
	var sub struct {
		Questions []map[string]any `json:"questions"`
	}
	if err := json.Unmarshal(body, &sub); err != nil || len(sub.Questions) != len(qs) {
		t.Fatal(err)
	}
	for _, q := range sub.Questions {
		if len(q) != 7 {
			t.Errorf("question fields %v: want exactly the 7 of the schema", q)
		}
	}
	if more, _, _, err := e.svc.SharedQuestions(t.Context(), newest, 500); err != nil || len(more) != 0 {
		t.Errorf("asked again after the newest: %d %v", len(more), err)
	}
}

// A question is not asked when the box does not know its record's dateUpdated, or when what the box tried was an older record.
func TestCommunity_AQuestionNeedsTheRecordAsItIsNow(t *testing.T) {
	t.Parallel()
	e, fc := questionWorld(t)
	fc.records["CVE-2026-82003"] = CVERecordText{Description: "A flaw."}
	qs, _, _, err := e.svc.SharedQuestions(t.Context(), communityfeed.Mark{}, 500)
	if err != nil || slices.ContainsFunc(qs, func(q communityfeed.Question) bool { return q.CVE == "CVE-2026-82003" }) {
		t.Errorf("a record whose dateUpdated is unknown was asked about: %v", err)
	}
	e, fc = questionWorld(t)
	before, _, _, _ := e.svc.SharedQuestions(t.Context(), communityfeed.Mark{}, 500)
	for c, r := range fc.records { // a new record: each reading the box made is of an older one
		r.Stamp = "stamp-2"
		fc.records[c] = r
	}
	after, _, _, _ := e.svc.SharedQuestions(t.Context(), communityfeed.Mark{}, 500)
	if len(before) < 3 || len(after) != 0 {
		t.Errorf("asked %d questions on the record as it was and %d after it changed, want none until the box reads it again", len(before), len(after))
	}
}

// When more questions qualify than the limit, the oldest go first and the next call starts after them: nothing is skipped.
func TestCommunity_QuestionsOverTheLimitGoTheNextTime(t *testing.T) {
	t.Parallel()
	e, _ := questionWorld(t)
	all, _, _, err := e.svc.SharedQuestions(t.Context(), communityfeed.Mark{}, 500)
	if err != nil || len(all) < 3 {
		t.Fatalf("%d questions %v", len(all), err)
	}
	// the DSM check an hour later than the others
	later := store.FormatTS(e.clock.Add(time.Hour))
	e.exec(`UPDATE fnd_possible_check SET checked_at = '` + later + `' WHERE cve = 'CVE-2026-82003'`)
	e.exec(`UPDATE fnd_line_statement SET asked_at = '` + later + `' WHERE cve = 'CVE-2026-82003'`)
	first, _, newest, err := e.svc.SharedQuestions(t.Context(), communityfeed.Mark{}, len(all)-1)
	if err != nil || len(first) != len(all)-1 || slices.ContainsFunc(first, func(q communityfeed.Question) bool { return q.CVE == "CVE-2026-82003" }) {
		t.Fatalf("first call: %+v %v", first, err)
	}
	rest, _, _, err := e.svc.SharedQuestions(t.Context(), newest, len(all)-1)
	if err != nil || len(rest) != 1 || rest[0].CVE != "CVE-2026-82003" {
		t.Errorf("second call: %+v %v", rest, err)
	}
}

// The strict builder of a question: the line only when the product's scheme reads lines and it is no version installed here; a product
// with no standard id or a record whose dateUpdated is unknown is not asked about.
func TestCommunity_TheQuestionBuilder(t *testing.T) {
	t.Parallel()
	dsm := productid.Key("Synology", "DiskStation Manager")
	rec := CVERecordText{Modified: quillModified}
	at := time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		name, product, line string
		rec                 CVERecordText
		installed           map[string]bool
		ok                  bool
		wantLine            string
	}{
		{"a scheme's line", dsm, "7.2.1", rec, nil, true, "7.2.1"},
		{"a line that is an installed version", dsm, "7.2.1", rec, map[string]bool{"7.2.1": true}, true, ""},
		{"no standard id", productid.Key("Acme", "Thing"), "1.0", rec, nil, false, ""},
		{"record date unknown", dsm, "7.2.1", CVERecordText{}, nil, false, ""},
		{"no product", "", "", rec, nil, false, ""},
	} {
		q, ok := shareQuestion("CVE-2026-82003", c.product, c.line, communityfeed.CauseVendorSilent, at, c.rec, c.installed)
		if ok != c.ok || ok && (q.Line != c.wantLine || q.Validate() != nil || q.AskedAt != "2026-11-28" || q.Cause != communityfeed.CauseVendorSilent) {
			t.Errorf("%s: %+v %v", c.name, q, ok)
		}
	}
}

// A line is sent only when the product's scheme read it from the installed version (its line start): never the version itself, which
// is the line of a product with no scheme or of a version the scheme does not read.
func TestCommunity_ALineIsSentOnlyAsTheSchemeReadsIt(t *testing.T) {
	t.Parallel()
	dsm, esxi := productid.Key("Synology", "DiskStation Manager"), productid.Key("VMware", "ESXi")
	for _, c := range []struct {
		name, product, line, version, build, want string
	}{
		{"the scheme's line of the version", dsm, "7.2.1", "7.2.1-69057-5", "", "7.2.1"},
		{"a version the scheme does not read: its line is the version", dsm, "7.2.1-beta", "7.2.1-beta", "", ""},
		{"ESXi with its build", esxi, releaseLine(esxi, "8.0.3", "24022510"), "8.0.3", "24022510", releaseLine(esxi, "8.0.3", "24022510")},
		{"ESXi without a build: not placed", esxi, "8.0.3", "8.0.3", "", ""},
		{"no scheme", productid.Key("Quillfeather", "Mail"), "115.9.0", "115.9.0", "", ""},
	} {
		if got := schemeLine(c.product, c.line, c.version, c.build); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	for line, want := range map[string]string{"7.2.1": "7.2.1", "7.2.1-69057-5": "", "": ""} {
		if got := readingLine(dsm, line); got != want {
			t.Errorf("reading line %q: %q, want %q", line, got, want)
		}
	}
	if got := readingLine(productid.Key("Quillfeather", "Mail"), "115.9.0"); got != "" {
		t.Errorf("a product with no scheme: %q", got)
	}
}

// Every item names the product's own version scheme when the wire format names it, its bounds in that scheme's canonical form; a bound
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
		Research: &LineResearch{QuoteCheck: communityfeed.QuoteTool}, AskedAt: quillModified, SeenAt: quillModified, Basis: BasisStated}
	if it, ok := shareItem(st, CVERecordText{Modified: quillModified}, nil); ok {
		t.Errorf("a bound with no canonical form was shared: %+v", it)
	}
	st.FixedIn, st.Quote = "7.2.1-69057-6", "Fixed in DSM 7.2.1-69057-6."
	it, ok := shareItem(st, CVERecordText{Modified: quillModified}, nil)
	if !ok || it.Scheme != "synology-dsm/1" || len(it.Ranges) != 1 || it.Ranges[0].Fixed != "7.2.1-69057-6" || it.Validate() != nil {
		t.Errorf("the DSM item: %+v %v", it, ok)
	}
}

// Questions tried at one time are ordered by their key: a limit that falls inside that time leaves the rest for the next call, which
// starts right after the last one returned, so none is passed over.
func TestCommunity_QuestionsOfOneTimeOverTheLimitAreNotPassedOver(t *testing.T) {
	t.Parallel()
	e, _ := questionWorld(t)
	all, _, _, err := e.svc.SharedQuestions(t.Context(), communityfeed.Mark{}, 500)
	if err != nil || len(all) < 3 {
		t.Fatalf("%d questions %v", len(all), err)
	}
	var got []communityfeed.Question
	since := communityfeed.Mark{}
	for range len(all) + 1 {
		qs, marks, last, err := e.svc.SharedQuestions(t.Context(), since, 1)
		if err != nil || len(qs) > 1 || len(qs) != len(marks) {
			t.Fatalf("%d questions %v", len(qs), err)
		}
		got, since = append(got, qs...), last
	}
	if len(got) != len(all) {
		t.Errorf("one at a time: %d questions, want %d", len(got), len(all))
	}
}

// A question whose CVE record cannot be read now is asked the next time: the call holds back every question tried at or after it.
func TestCommunity_AQuestionWhoseRecordFailsIsAskedLater(t *testing.T) {
	t.Parallel()
	e, fc := questionWorld(t)
	fc.recordErr = map[string]error{"CVE-2026-82003": errors.New("the store is busy")}
	qs, _, last, err := e.svc.SharedQuestions(t.Context(), communityfeed.Mark{}, 500)
	if err != nil || len(qs) != 0 || !last.At.IsZero() {
		t.Fatalf("a record that cannot be read now: %d questions (every one tried at its time is held back), start %v, %v", len(qs), last, err)
	}
	fc.recordErr = nil
	qs, _, _, err = e.svc.SharedQuestions(t.Context(), last, 500)
	if err != nil || !slices.ContainsFunc(qs, func(q communityfeed.Question) bool { return q.CVE == "CVE-2026-82003" }) {
		t.Errorf("the held question was not asked once its record was read: %+v %v", qs, err)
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

// A shared item whose quote the feed's maintainer read on the page by eye (quote_check person, a page no program can read) is stored
// and used like any other: an affected item opens a finding, its research marked person; and one CVE whose readings cannot be stored
// never holds back the others.
func TestCommunity_AnItemAPersonCheckedIsAppliedAndAStoreErrorHoldsNothingBack(t *testing.T) {
	t.Parallel()
	a, _ := quillShared(t)
	item := quillFeedItem(t, a)
	item.QuoteCheck = communityfeed.QuotePerson
	if err := item.Validate(); err != nil {
		t.Fatal(err)
	}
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
	b.svc.SetCommunityFeed(t.Context(), "1", []communityfeed.FeedItem{item, second})
	n, err := b.svc.ApplyCommunity(t.Context())
	if err != nil || n != 1 {
		t.Fatalf("applied %d (%v), want the second CVE read though the first could not be stored", n, err)
	}
	b.exec(`DROP TRIGGER refuse_quill`)
	if n, err := b.svc.ApplyCommunity(t.Context()); err != nil || n != 1 {
		t.Fatalf("the next pass: applied %d (%v), want the first CVE read", n, err)
	}
	if n := b.count(`SELECT count(*) FROM fnd_line_research r JOIN fnd_line_statement s USING (statement_key) WHERE s.cve = '` + cveQuill +
		`' AND r.quote_check = 'person'`); n != 1 {
		t.Errorf("%d readings stored with the maintainer's check", n)
	}
	if quillFindings(t, b) != 1 {
		t.Error("the affected item a person checked opened no finding")
	}
}

// A reading's line goes with the item when the product's scheme names that line by the same label, a line start or not (Java 17, the
// kernel's 6.1); never a release (the kernel's 6.8.0-45-generic, ESXi's 8.0.3 read without its build).
func TestCommunity_AReadingsLineIsSentAsTheSchemeNamesIt(t *testing.T) {
	t.Parallel()
	java, kernel := productid.Key("Oracle", "Java SE"), productid.Key("Linux", "Kernel")
	for _, c := range []struct{ product, line, want string }{
		{java, "17", "17"},
		{kernel, "6.1", "6.1"},
		{productid.Key("Synology", "DiskStation Manager"), "7.2.1", "7.2.1"},
		{kernel, "6.8.0-45-generic", ""},
		{productid.Key("VMware", "ESXi"), "8.0.3", ""},
	} {
		if got := readingLine(c.product, c.line); got != c.want {
			t.Errorf("%s %q: %q, want %q", c.product, c.line, got, c.want)
		}
	}
	for _, c := range []struct{ product, line string }{{java, "17"}, {kernel, "6.1"}} {
		st := LineStatement{CVE: "CVE-2026-82002", Product: c.product, Line: c.line, Status: StatementNotAffected, Quote: "Release " + c.line + " is not affected.",
			Research: &LineResearch{QuoteCheck: communityfeed.QuoteTool}, AskedAt: quillModified, SeenAt: quillModified, Basis: BasisStated}
		it, ok := shareItem(st, CVERecordText{Modified: quillModified}, nil)
		if !ok || it.Line != c.line || it.AppliesTo != communityfeed.AppliesLine || it.Validate() != nil {
			t.Errorf("%s not affected on %s: %+v %v", c.product, c.line, it, ok)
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
	b.svc.SetCommunityFeed(t.Context(), "1", []communityfeed.FeedItem{item})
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

// A device reporting DSM 7.2.0-… is on the line 7.2 that a shared item names.
func TestCommunity_ADSMLineWrittenWithAZeroMeetsTheItemsLine(t *testing.T) {
	t.Parallel()
	dsm := productid.Key("Synology", "DiskStation Manager")
	id := CheckID{Product: dsm, Version: "7.2.0-64570-4", Line: releaseLine(dsm, "7.2.0-64570-4", "")}
	it := communityfeed.FeedItem{Item: communityfeed.Item{Verdict: communityfeed.VerdictNotAffected, Line: "7.2", AppliesTo: communityfeed.AppliesLine,
		LineRule: communityfeed.LineRule}, Contributors: 2}
	if id.Line != "7.2" || len(communityCandidates(it, id)) != 1 {
		t.Errorf("line %q: %d candidates, want the item's line 7.2", id.Line, len(communityCandidates(it, id)))
	}
}
