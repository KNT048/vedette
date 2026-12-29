package findings

import (
	"crypto/rand"
	"strings"
	"testing"

	"github.com/knt048/vedette/core/communityfeed"
	"github.com/knt048/vedette/core/productid"
)

// The product's claims of a research: what its sources state about the product on every release train, kept beside the verdict and
// shared with the reading's own claim; and how a receiving box reads unaffected ranges and a page's default.

// answerClaim is one range of a research answer, found on the vendor's page by the research's tools.
func answerClaim(status, fixed, last, quote string) AnswerClaim {
	return AnswerClaim{Status: status, Fixed: fixed, LastAffected: last, URL: "https://vendor.example.com/advisory", Quote: quote,
		QuoteCheck: QuoteTool}
}

func claimBounds(cs []ResearchClaim) []string {
	out := []string{}
	for _, c := range cs {
		out = append(out, c.Status+" "+c.Scope+" "+c.Introduced+"/"+c.Fixed+"/"+c.LastAffected)
	}
	return out
}

// Every train a quote lists is its own claim, each from the line start of its end where the quote names several trains; a claim whose
// quote the research did not find, whose bound the quote does not name, or with no bound at all is dropped alone; a page's default
// goes only with its page's ranges, and never without a quote the box found.
func TestProductClaims_EveryTrainItsOwnClaimAFailingOneDroppedAlone(t *testing.T) {
	t.Parallel()
	java, git := productid.Key("Oracle", "Java SE"), productid.Key("Git", "Git")
	rec := CVERecordText{Modified: quillModified}
	gitTrains := "Fixed in Git 2.50.2, 2.51.2, 2.52.2, 2.53.1, 2.54.1, 2.55.4 and 2.56.1."
	javaTrains := "Java SE: 6u113, 7u99, and 8u77; Java SE Embedded: 8u77."
	allOthers := "All other versions of Git are not affected by this issue."
	var gitAns ResearchAnswer
	for _, v := range []string{"2.50.2", "2.51.2", "2.52.2", "2.53.1", "2.54.1", "2.55.4", "2.56.1"} {
		gitAns.Claims = append(gitAns.Claims, answerClaim(communityfeed.StatusAffected, v, "", gitTrains))
	}
	gitAns.Model = "claude-haiku-4-5"
	got := researchClaims("CVE-2026-82002", git, rec, gitAns, t0)
	want := []string{"affected range 2.50/2.50.2/", "affected range 2.51/2.51.2/", "affected range 2.52/2.52.2/", "affected range 2.53/2.53.1/",
		"affected range 2.54/2.54.1/", "affected range 2.55/2.55.4/", "affected range 2.56/2.56.1/"}
	if g := claimBounds(got); strings.Join(g, ";") != strings.Join(want, ";") {
		t.Errorf("git's seven trains: %v, want %v", g, want)
	}

	javaAns := ResearchAnswer{Model: "claude-haiku-4-5", Claims: []AnswerClaim{
		answerClaim(communityfeed.StatusAffected, "", "6u113", javaTrains), answerClaim(communityfeed.StatusAffected, "", "7u99", javaTrains),
		answerClaim(communityfeed.StatusAffected, "", "8u77", javaTrains)}}
	if g := claimBounds(researchClaims("CVE-2026-82002", java, rec, javaAns, t0)); strings.Join(g, ";") !=
		"affected range 6//1.6.0_113;affected range 7//1.7.0_99;affected range 8//1.8.0_77" {
		t.Errorf("java's three trains: %v", g)
	}

	// one claim of each failing kind beside a good one: only the good one stays; the page of the dropped ones loses its default
	notRead := answerClaim(communityfeed.StatusAffected, "2.50.2", "", gitTrains)
	notRead.QuoteCheck = QuoteNotFound
	other := func(c AnswerClaim) AnswerClaim { c.URL = "https://other.example.org/notes"; return c }
	mixed := ResearchAnswer{Model: "gpt-5", Claims: []AnswerClaim{
		answerClaim(communityfeed.StatusAffected, "2.55.4", "", gitTrains),
		other(notRead), // a quote the research did not find
		other(answerClaim(communityfeed.StatusAffected, "2.55.5", "", gitTrains)),          // a bound the quote does not name
		other(answerClaim(communityfeed.StatusUnaffected, "", "", "Git is not affected.")), // no bound: a default, never a range
		answerClaim(communityfeed.StatusUnaffected, "", "2.49.9", "Git 2.49.9 and earlier releases are not affected."),
	}, Default: AnswerClaim{Status: communityfeed.StatusUnaffected, URL: "https://vendor.example.com/advisory", Quote: allOthers, QuoteCheck: QuoteTool}}
	got = researchClaims("CVE-2026-82002", git, rec, mixed, t0)
	if g := claimBounds(got); strings.Join(g, ";") != "affected range 2.55/2.55.4/;unaffected range 0//2.49.9;unaffected default //" {
		t.Errorf("mixed: %v", g)
	}
	// the default of a page one of whose ranges was dropped goes too: its list is no longer whole
	mixed.Default.URL = "https://other.example.org/notes"
	if g := claimBounds(researchClaims("CVE-2026-82002", git, rec, mixed, t0)); strings.Join(g, ";") != "affected range 2.55/2.55.4/;unaffected range 0//2.49.9" {
		t.Errorf("a page with a dropped range kept its default: %v", g)
	}
	// a default whose quote the box did not find stays unknown: not kept
	mixed.Default = AnswerClaim{Status: communityfeed.StatusAffected, URL: "https://vendor.example.com/advisory", Quote: allOthers, QuoteCheck: QuoteNone}
	for _, c := range researchClaims("CVE-2026-82002", git, rec, mixed, t0) {
		if c.Scope == communityfeed.ScopeDefault {
			t.Errorf("a default without a found quote was kept: %+v", c)
		}
	}
	// a page's default with no range of its page: nothing to read it with
	lone := ResearchAnswer{Model: "gpt-5", Default: AnswerClaim{Status: communityfeed.StatusAffected, URL: "https://vendor.example.com/advisory",
		Quote: allOthers, QuoteCheck: QuoteTool}}
	if got := researchClaims("CVE-2026-82002", git, rec, lone, t0); len(got) != 0 {
		t.Errorf("a lone default was kept: %v", claimBounds(got))
	}
	// a page's "not affected" line of one branch, answered as an affected range: the branch's own range, never every release before it;
	// answered as an open unaffected range it is not kept (it says nothing of later branches)
	branch := "Not affected versions: git >= 2.54.4 in the 2.54.X branch"
	perBranch := ResearchAnswer{Model: "gpt-5", Claims: []AnswerClaim{
		answerClaim(communityfeed.StatusAffected, "2.54.4", "", branch),
		{Status: communityfeed.StatusUnaffected, Introduced: "2.54.4", URL: "https://vendor.example.com/advisory", Quote: branch, QuoteCheck: QuoteTool},
	}}
	if g := claimBounds(researchClaims("CVE-2026-82002", git, rec, perBranch, t0)); strings.Join(g, ";") != "affected range 2.54/2.54.4/" {
		t.Errorf("a line of one branch: %v", g)
	}
	// a product with no standard id keeps nothing
	if got := researchClaims("CVE-2026-82002", productid.Key("Nobody", "Unknown Tool"), rec, gitAns, t0); len(got) != 0 {
		t.Errorf("an unknown product kept %v", claimBounds(got))
	}
}

// quillTrainsQuote names two trains of the mail client the vendor's page lists, beside the 115 line the research is about.
const (
	quillTrainsQuote = "Quillfeather Mail 115.12, 128.4 and 140.17 fix the issue."
	quillOthersQuote = "Other versions of Quillfeather Mail are not affected."
)

// A box whose research lists the product's trains shares them with the reading's own range, whatever the reading's verdict: never a
// quote that is a row of the CVE record, never a box's data, each fact once.
func TestProductClaims_SharedWithTheReadingsOwnRange(t *testing.T) {
	t.Parallel()
	for _, status := range []string{StatementFixed, StatementNotAffected} {
		const version = "115.9.0"
		e, fc := quillWorld(t, version)
		rec := fc.records[cveQuill]
		rec.Stamp, rec.Modified = "stamp-1", quillModified
		fc.records[cveQuill] = rec
		ans := quillResearch(status, QuoteTool, quillSharedQuote, quillSharedText+" "+quillTrainsQuote+" "+quillOthersQuote)
		ans.Note, ans.Trap = "HANOI-FINANCE-PC at 10.20.30.40", "token sk-ant-api03-SECRETSECRET"
		if status == StatementNotAffected { // no fix of its own: the reading stays "not affected"
			ans.Verdict.Introduced, ans.Verdict.FixedIn = "", ""
		}
		page := func(c AnswerClaim) AnswerClaim { c.URL = quillSA; return c }
		ans.Claims = []AnswerClaim{
			page(answerClaim(communityfeed.StatusAffected, "115.12", "", quillTrainsQuote)),
			page(answerClaim(communityfeed.StatusAffected, "128.4", "", quillTrainsQuote)),
			page(answerClaim(communityfeed.StatusAffected, "140.17", "", quillTrainsQuote)),
			{Status: communityfeed.StatusAffected, Introduced: "0", Fixed: "157.0", Quote: "quillfeather mail: affected before 157.0", QuoteCheck: QuoteDigest},
			// the same row as an earlier version stored it, with the label of the box's digest
			{Status: communityfeed.StatusAffected, Introduced: "0", Fixed: "157.0", Quote: "Row: quillfeather mail: affected before 157.0", QuoteCheck: QuoteDigest},
		}
		ans.Default = AnswerClaim{Status: communityfeed.StatusUnaffected, URL: quillSA, Quote: quillOthersQuote, QuoteCheck: QuoteTool}
		fc.answers = map[string]ResearchAnswer{cveQuill + "|" + version: ans}
		runCheck(t, e)
		claims, marks, _, err := shareRun(t, e, communityfeed.Mark{}, 500)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for i, c := range claims {
			if !communityfeed.Sendable(c) || marks[i].Compare(marks[0]) != 0 {
				t.Errorf("%s: claim %d %+v (mark %v)", status, i, c, marks[i])
			}
			got = append(got, c.Status+" "+c.Scope+" "+c.Introduced+"/"+c.Fixed+"/"+c.LastAffected)
		}
		want := "affected range 115/115.12/;affected range 115/115.12/;affected range 128/128.4/;affected range 140/140.17/;unaffected default //"
		if status == StatementNotAffected {
			want = strings.TrimPrefix(want, "affected range 115/115.12/;") // a "not affected" reading gives no range of its own
		}
		if strings.Join(got, ";") != want {
			t.Errorf("%s: shared %v, want %s", status, got, want)
		}
		c, _ := communityfeed.NewContributor(rand.Reader)
		body, sent, _, err := communityfeed.Encode(c, "0.1.12", claims)
		if err != nil || len(sent) != len(claims) {
			t.Fatalf("%s: encode %v", status, err)
		}
		for _, secret := range []string{version, "HANOI", "10.20.30.40", "sk-ant", "157.0", "quick-model", "pc-01"} {
			if strings.Contains(string(body), secret) {
				t.Errorf("%s: the payload carries %q", status, secret)
			}
		}
		if strings.Count(string(body), `"fixed":"115.12"`) != 1 {
			t.Errorf("%s: the reading's own range and the page's same fact are not sent once: %s", status, body)
		}
	}
}

// quillFact is a claim of the feed about Quillfeather Mail on the vendor's page (url "" for quillSA).
func quillFact(t *testing.T, status, scope, intro, fixed, last, url, quote string, contributors int) communityfeed.FeedClaim {
	t.Helper()
	if url == "" {
		url = quillSA
	}
	c := communityfeed.FeedClaim{Claim: communityfeed.Claim{Fact: communityfeed.Fact{CVE: cveQuill, Product: communityfeed.Product{CPE: "cpe:2.3:a:quillfeather:mail"},
		Scheme: communityfeed.SchemeDotted, Status: status, Scope: scope, Introduced: intro, Fixed: fixed, LastAffected: last}, URL: url, Quote: quote,
		QuoteCheck: communityfeed.QuoteTool, Model: "claude-haiku", ResearchedAt: "2026-11-06", RecordModified: "2026-11-05T08:59:00Z"}, Contributors: contributors}
	if !communityfeed.Sendable(c.Claim) {
		t.Fatalf("test claim not valid: %+v (%v)", c, c.Validate())
	}
	return c
}

// quillReceiver is a box on version that reads the feed claims with no AI (ApplyCommunity): the number of lines read, the verdict of
// the stored reading ("" when none), and the open findings.
func quillReceiver(t *testing.T, version string, claims ...communityfeed.FeedClaim) (applied int, verdict string, findings int, e *env) {
	t.Helper()
	e, fc := quillWorld(t, version)
	rec := fc.records[cveQuill]
	rec.Stamp, rec.Modified = "stamp-1", quillModified
	fc.records[cveQuill] = rec
	e.svc.SetCommunityFeed(t.Context(), "1", claims)
	n, err := e.svc.ApplyCommunity(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(fc.research) != 0 {
		t.Fatal("the pass without AI called the AI")
	}
	_ = e.db.Reader().QueryRowContext(t.Context(), `SELECT json_extract(detail, '$.verdict') FROM fnd_line_research`).Scan(&verdict)
	return n, verdict, quillFindings(t, e), e
}

// An unaffected range the version is inside is a "not affected" proposal for a person, whose proof names the range's own span (never
// the whole line); a version outside it gets nothing. An affected range of the same version wins over it.
func TestCommunity_AnUnaffectedRangeIsAProposalForItsOwnVersions(t *testing.T) {
	t.Parallel()
	unaffected := quillFact(t, communityfeed.StatusUnaffected, communityfeed.ScopeRange, "116.0", "", "116.4", "https://quillfeather.example/security/notes",
		"Quillfeather Mail 116.0 through 116.4 is not affected.", 2)
	n, verdict, open, e := quillReceiver(t, "116.2.0", unaffected)
	if n != 1 || verdict != VerdictNotAffected || open != 0 {
		t.Fatalf("inside: applied %d, verdict %q, %d findings: want a not affected proposal", n, verdict, open)
	}
	sts, err := statementsOf(t.Context(), e.svc.rd(t.Context()), []string{cveQuill})
	if err != nil || len(sts) != 1 {
		t.Fatalf("readings %d %v", len(sts), err)
	}
	id := CheckID{Product: sts[0].Product, Line: sts[0].Line, Version: "116.2.0", Record: sts[0].RecordHash}
	ps, _, _, _ := communityProofs(sts[0], id)
	if len(ps) != 1 || ps[0].Kind != ProofStatedUnaffected || ps[0].Scope.Versions.Every || len(ps[0].Scope.Versions.Ranges) != 1 ||
		ps[0].Scope.Versions.Ranges[0] != (Span{From: "116.0", To: "116.4", ToIncl: true}) {
		t.Errorf("proof %+v: want the range's own span", ps)
	}
	if out := sts[0]; out.verdictFor(CheckID{Product: out.Product, Line: out.Line, Version: "116.5.0"}) != "" {
		t.Error("the unaffected range speaks for a version outside it")
	}
	if n, _, _, _ := quillReceiver(t, "116.5.0", unaffected); n != 0 {
		t.Errorf("outside: applied %d, want nothing", n)
	}
	// an open range ("117.0 and later"): its proof starts at its start, never every version of the line
	openRange := quillFact(t, communityfeed.StatusUnaffected, communityfeed.ScopeRange, "117.0", "", "", "https://quillfeather.example/security/notes",
		"Quillfeather Mail 117.0 and later releases are not affected.", 2)
	n, verdict, _, e = quillReceiver(t, "117.2.0", openRange)
	if n != 1 || verdict != VerdictNotAffected {
		t.Fatalf("open range: applied %d, verdict %q", n, verdict)
	}
	if sts, err = statementsOf(t.Context(), e.svc.rd(t.Context()), []string{cveQuill}); err != nil || len(sts) != 1 {
		t.Fatalf("readings %d %v", len(sts), err)
	}
	id = CheckID{Product: sts[0].Product, Line: sts[0].Line, Version: "117.2.0", Record: sts[0].RecordHash}
	if ps, _, _, _ := communityProofs(sts[0], id); len(ps) != 1 || ps[0].Kind != ProofStatedUnaffected || ps[0].Scope.Versions.Every ||
		len(ps[0].Scope.Versions.Ranges) != 1 || ps[0].Scope.Versions.Ranges[0] != (Span{From: "117.0"}) {
		t.Errorf("open range proof %+v: want the span from 117.0", ps)
	}
	if n, _, _, _ := quillReceiver(t, "116.9.0", openRange); n != 0 {
		t.Errorf("before the open range: applied %d, want nothing", n)
	}
	affected := quillFact(t, communityfeed.StatusAffected, communityfeed.ScopeRange, "116.0", "116.5", "", "",
		"Quillfeather Mail 116.0 is affected; 116.5 fixes it.", 1)
	for _, order := range [][]communityfeed.FeedClaim{{unaffected, affected}, {affected, unaffected}} {
		if n, verdict, open, _ := quillReceiver(t, "116.2.0", order...); n != 1 || verdict != VerdictAffected || open != 1 {
			t.Errorf("affected and unaffected: applied %d, verdict %q, %d findings: want affected", n, verdict, open)
		}
	}
}

// A page's default speaks for a version its page lists no range for, read with that page's ranges, and only when no range of the
// product (of any page) ends on the version's train: an affected default opens a finding, an unaffected one is a proposal. A default
// whose page has no range in the feed is never read.
func TestCommunity_APagesDefaultAppliesWithItsRangesOffTheirTrains(t *testing.T) {
	t.Parallel()
	pageRange := quillFact(t, communityfeed.StatusAffected, communityfeed.ScopeRange, "115", "115.12", "", "", quillSharedQuote, 2)
	defUnaffected := quillFact(t, communityfeed.StatusUnaffected, communityfeed.ScopeDefault, "", "", "", "", quillOthersQuote, 1)
	defAffected := quillFact(t, communityfeed.StatusAffected, communityfeed.ScopeDefault, "", "", "",
		"", "Every other version of Quillfeather Mail is affected.", 1)
	otherTrain := quillFact(t, communityfeed.StatusAffected, communityfeed.ScopeRange, "120", "120.3", "", "https://quillfeather.example/security/notes",
		"Quillfeather Mail 120.3 fixes the issue.", 1)
	otherPage := defUnaffected
	otherPage.URL = "https://quillfeather.example/security/notes"
	for _, c := range []struct {
		name    string
		version string
		claims  []communityfeed.FeedClaim
		applied int
		verdict string
		open    int
	}{
		{"an unaffected default off the page's trains", "120.1.0", []communityfeed.FeedClaim{pageRange, defUnaffected}, 1, VerdictNotAffected, 0},
		{"an affected default off the page's trains", "120.1.0", []communityfeed.FeedClaim{pageRange, defAffected}, 1, VerdictAffected, 1},
		{"a range of another page ends on the version's train", "120.4.0", []communityfeed.FeedClaim{pageRange, defAffected, otherTrain}, 0, "", 0},
		{"the page's own range decides inside it", "115.3.0", []communityfeed.FeedClaim{pageRange, defUnaffected}, 1, VerdictAffected, 1},
		{"a default whose page has no range in the feed", "120.1.0", []communityfeed.FeedClaim{pageRange, otherPage}, 0, "", 0},
		{"affected wins over a default unaffected", "120.1.0", []communityfeed.FeedClaim{pageRange, defUnaffected,
			quillFact(t, communityfeed.StatusAffected, communityfeed.ScopeRange, "120.0", "120.2", "", "https://quillfeather.example/security/notes",
				"Quillfeather Mail 120.0 is affected; 120.2 fixes it.", 1)}, 1, VerdictAffected, 1},
	} {
		n, verdict, open, e := quillReceiver(t, c.version, c.claims...)
		if n != c.applied || verdict != c.verdict || open != c.open {
			t.Errorf("%s: applied %d, verdict %q, %d findings; want %d, %q, %d", c.name, n, verdict, open, c.applied, c.verdict, c.open)
			continue
		}
		if c.applied == 0 || !strings.Contains(c.name, "default off") {
			continue
		}
		// a default's reading speaks only for the version it was read for, and its proof is a proposal for the line
		sts, err := statementsOf(t.Context(), e.svc.rd(t.Context()), []string{cveQuill})
		if err != nil || len(sts) != 1 || sts[0].Research.Detail.Community == nil || !sts[0].Research.Detail.Community.Default {
			t.Fatalf("%s: readings %+v %v", c.name, sts, err)
		}
		st := sts[0]
		if st.verdictFor(CheckID{Product: st.Product, Line: st.Line, Version: "120.1.0"}) != c.verdict ||
			st.verdictFor(CheckID{Product: st.Product, Line: st.Line, Version: "120.9.0"}) != "" {
			t.Errorf("%s: the default's reading speaks for another version", c.name)
		}
	}
}

// A reading's own range goes only when the box found its quote: the query that picks readings with the product's claims also picks
// readings whose quote was not found, and those give no range of their own.
func TestCommunity_AReadingWhoseQuoteWasNotFoundGivesNoRange(t *testing.T) {
	t.Parallel()
	st := LineStatement{CVE: "CVE-2026-82002", Product: productid.Key("Git", "Git"), Line: "2", Status: StatementFixed, FixedIn: "2.55.4",
		Quote: "All versions of Git before 2.55.4 are affected.", URL: "https://vendor.example.com/advisory",
		Research: &LineResearch{QuoteCheck: communityfeed.QuoteTool}, AskedAt: quillModified, SeenAt: quillModified, Basis: BasisStated, QuoteFound: true}
	if _, ok := shareClaim(st, CVERecordText{Modified: quillModified}); !ok {
		t.Fatal("setup: the reading gives no range")
	}
	st.QuoteFound = false
	if c, ok := shareClaim(st, CVERecordText{Modified: quillModified}); ok {
		t.Errorf("a reading whose quote was not found gave %+v", c)
	}
	st.QuoteFound, st.Research.QuoteCheck = true, QuoteNotFound
	if c, ok := shareClaim(st, CVERecordText{Modified: quillModified}); ok {
		t.Errorf("a reading whose quote check failed gave %+v", c)
	}
}

// A default's reading stands on the product's ranges too: a later feed that adds a range (here of the same page, ending on the
// version's train) withdraws it, its finding goes, and the line is read again from the new feed; the same feed again changes nothing.
func TestCommunity_ADefaultsReadingIsWithdrawnWhenTheRangesChange(t *testing.T) {
	t.Parallel()
	pageRange := quillFact(t, communityfeed.StatusAffected, communityfeed.ScopeRange, "115", "115.12", "", "", quillSharedQuote, 2)
	def := quillFact(t, communityfeed.StatusAffected, communityfeed.ScopeDefault, "", "", "", "", "Every other version of Quillfeather Mail is affected.", 1)
	n, verdict, open, e := quillReceiver(t, "120.4.0", pageRange, def)
	if n != 1 || verdict != VerdictAffected || open != 1 {
		t.Fatalf("setup: applied %d, verdict %q, %d findings", n, verdict, open)
	}
	withdrawn := func() int {
		return e.count(`SELECT count(*) FROM fnd_line_research WHERE json_extract(detail, '$.community.withdrawn') IS NOT NULL`)
	}
	e.svc.SetCommunityFeed(t.Context(), "2", []communityfeed.FeedClaim{pageRange, def})
	if _, err := e.svc.ApplyCommunity(t.Context()); err != nil {
		t.Fatal(err)
	}
	if withdrawn() != 0 || quillFindings(t, e) != 1 {
		t.Fatalf("the same claims again: %d withdrawn, %d findings", withdrawn(), quillFindings(t, e))
	}
	sameTrain := quillFact(t, communityfeed.StatusAffected, communityfeed.ScopeRange, "120", "120.3", "", "", "Quillfeather Mail 120.3 fixes the issue.", 1)
	e.svc.SetCommunityFeed(t.Context(), "3", []communityfeed.FeedClaim{pageRange, def, sameTrain})
	if _, err := e.svc.ApplyCommunity(t.Context()); err != nil {
		t.Fatal(err)
	}
	if withdrawn() != 1 || quillFindings(t, e) != 0 {
		t.Errorf("a new range on the version's train: %d withdrawn, %d findings; want the default's reading withdrawn and its finding gone",
			withdrawn(), quillFindings(t, e))
	}
}

// A claim's page with a query (an address the model wrote, such as a vendor's search for the installed release) is kept only when that
// exact address is a reference of the CVE record.
func TestProductClaims_AnAddressWithAQueryOnlyWhenTheRecordCitesIt(t *testing.T) {
	t.Parallel()
	git := productid.Key("Git", "Git")
	quote := "All versions of Git before 2.55.4 are affected."
	search := "https://vendor.example.com/search?q=Git+2.55.3"
	ans := ResearchAnswer{Model: "gpt-5", Claims: []AnswerClaim{{Status: communityfeed.StatusAffected, Fixed: "2.55.4", URL: search, Quote: quote, QuoteCheck: QuoteTool}}}
	if got := researchClaims("CVE-2026-82002", git, CVERecordText{Modified: quillModified}, ans, t0); len(got) != 0 {
		t.Errorf("a search address was kept: %v", claimBounds(got))
	}
	rec := CVERecordText{Modified: quillModified, Refs: []RefLink{{URL: search}}}
	if got := researchClaims("CVE-2026-82002", git, rec, ans, t0); len(got) != 1 || got[0].URL != search {
		t.Errorf("an address the record cites was dropped: %v", claimBounds(got))
	}
}
