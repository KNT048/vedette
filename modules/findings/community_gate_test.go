package findings

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/communityfeed"
)

// Research other boxes shared, in the closing gate: a proof of its own format that never closes, alone or beside anything else. Its
// "not affected" names the cause community_only (a person decides), its "affected" is no statement to the gate, and only the vendor's
// own page, read by this box, saying the version is affected holds a close another source would make.

// sharedQuill is a stored reading of the shared feed for Quillfeather Mail: the 115 line fixed in 115.12, its quote found on the
// vendor's own site by this box, read for version (the line's id with the record as it is now).
func sharedQuill(version string) (LineStatement, CheckID) {
	st := LineStatement{Key: "shared-1", CVE: cveQuill, Product: "quillfeather|mail", Line: version, StatedLine: "115", RecordHash: recordHash("stamp-1"),
		Status: StatementFixed, Basis: BasisStated, Introduced: "115.0", FixedIn: "115.12", Quote: "Quillfeather Mail 115.0 through 115.11 is affected; the 115 line is fixed in Quillfeather Mail 115.12.",
		URL: quillSA, Host: "quillfeather.example", QuoteFound: true, Profile: communityProfile, AskedAt: quillModified,
		Research: &LineResearch{QuoteCheck: QuoteLive, Detail: ResearchDetail{Mode: ModeCommunity, Verdict: communityfeed.VerdictFixed,
			Community: &CommunityResearch{Contributors: 2, VendorDomain: true, Verified: true, Feed: "1", Item: "item-1",
				CPE: "cpe:2.3:a:quillfeather:mail"}}}}
	return st, CheckID{Product: "quillfeather|mail", Line: version, Version: version, Record: recordHash("stamp-1")}
}

// quillInstall is Quillfeather Mail at version as the gate reads a line no step stated anything about: its own names, upstream.
func quillInstall(version, line string) Installation {
	return Installation{Device: "pc-01", Line: "s-quill", InstallKey: "s-quill", Product: []ProductRef{{Vendor: "quillfeather", Product: "mail"}},
		Origin: Origin{Kind: OriginUpstream}, Version: VersionValue{Scheme: SchemeGeneric, Raw: version}, ReleaseLine: line}
}

// The scope a shared reading states: the item's product, the vendor's build, the versions as the item states them (past the fix on the
// line it names, or the affected span), every platform, no single installation; and the source names the item.
func TestCommunityProofs_TheScopeTheItemStates(t *testing.T) {
	t.Parallel()
	st, id := sharedQuill("115.14.0")
	ps, line, ver, scheme := communityProofs(st, id)
	if len(ps) != 1 || line != "115" || ver != "115.14.0" || scheme != "" {
		t.Fatalf("proofs %+v line %q ver %q scheme %q", ps, line, ver, scheme)
	}
	p := ps[0]
	want := Scope{Product: ProductRef{Vendor: "quillfeather", Product: "mail"}, Origin: OriginSet{Upstream: true}, Platform: PlatformSet{Any: true},
		Versions: VersionSet{Scheme: SchemeGeneric, Ranges: []Span{{From: "115.12"}}, Lines: []string{"115"}}}
	if p.Says != SaysNotAffected || p.Kind != ProofFixedAt || p.Src.Format != FormatCommunity || p.Src.Ref != quillSA || p.Scope.Install != "" ||
		p.Scope.Product != want.Product || p.Scope.Origin.Upstream != true || !p.Scope.Platform.Any || p.Scope.Versions.Ranges[0] != want.Versions.Ranges[0] ||
		p.Scope.Versions.Lines[0] != "115" {
		t.Errorf("past the fix: %+v", p)
	}
	if c := p.Src.Community; c == nil || c.Item != "item-1" || c.Feed != "1" || c.Contributors != 2 || !c.VendorDomain || c.QuoteCheck != QuoteLive {
		t.Errorf("source item %+v", c)
	}
	in, inID := sharedQuill("115.3.0")
	if ps, _, _, _ := communityProofs(in, inID); len(ps) != 1 || ps[0].Says != SaysAffected || ps[0].Scope.Versions.Ranges[0] != (Span{From: "115.0", To: "115.12"}) {
		t.Errorf("inside the affected span: %+v", ps)
	}
	un := st
	un.Status, un.Introduced, un.FixedIn, un.Quote = StatementNotAffected, "", "", "The Quillfeather Mail 115 line is not affected."
	if ps, line, _, _ := communityProofs(un, id); len(ps) != 1 || ps[0].Kind != ProofStatedUnaffected || ps[0].Says != SaysNotAffected || !ps[0].Scope.Versions.Every ||
		line != "115" || len(ps[0].Scope.Versions.Lines) != 1 {
		t.Errorf("the line stated not affected: %+v (line %q)", ps, line)
	}
}

// An inferred, stale, rejected or withdrawn reading states nothing to the gate; an unpaired one states what it says (it opens a finding
// and proposes "not affected" like a stated one, and its proof can only name that or hold).
func TestCommunityProofs_InferredStaleRejectedWithdrawnGiveNone(t *testing.T) {
	t.Parallel()
	st, id := sharedQuill("115.14.0")
	st.Basis = BasisUnpaired
	if ps, _, _, _ := communityProofs(st, id); len(ps) != 1 || ps[0].Says != SaysNotAffected || ps[0].Src.Community.Stated {
		t.Errorf("unpaired: %+v, want its not affected, marked not stated", ps)
	}
	for name, change := range map[string]func(*LineStatement, *CheckID){
		"inferred":           func(st *LineStatement, _ *CheckID) { st.Basis = BasisInferred },
		"of an older record": func(_ *LineStatement, id *CheckID) { id.Record = recordHash("stamp-2") },
		"rejected":           func(st *LineStatement, _ *CheckID) { st.RejectedBy, st.RejectedAt = "anna@example.com", quillModified },
		"withdrawn":          func(st *LineStatement, _ *CheckID) { st.Research.Detail.Community.Withdrawn = quillModified },
		"quote not found":    func(st *LineStatement, _ *CheckID) { st.QuoteFound = false },
		"this box's own":     func(st *LineStatement, _ *CheckID) { st.Research.Detail.Mode = "balanced" },
		"another line":       func(_ *LineStatement, id *CheckID) { id.Version, id.Line = "116.1.0", "116.1.0" },
	} {
		st, id := sharedQuill("115.14.0")
		c := *st.Research.Detail.Community
		r := *st.Research
		r.Detail.Community = &c
		st.Research = &r
		change(&st, &id)
		if ps, _, _, _ := communityProofs(st, id); len(ps) != 0 {
			t.Errorf("%s: %+v, want no proof", name, ps)
		}
	}
}

// Its "not affected" alone names the cause a person acts on, ahead of what any other statement leaves; a blocker still comes first.
func TestGate_CommunityOnlyNamesItsCause(t *testing.T) {
	t.Parallel()
	st, id := sharedQuill("115.14.0")
	ps, line, _, _ := communityProofs(st, id)
	in := quillInstall("115.14.0", line)
	for _, exploited := range []bool{false, true} {
		if d := Gate(cveQuill, in, ps, nil, exploited); d.State != GateUndecided || d.Cause != CauseCommunityOnly || d.By != nil || len(d.Considered) != 1 {
			t.Errorf("exploited %v: %s (%s), want undecided by %s with the proof considered", exploited, d.State, d.Cause, CauseCommunityOnly)
		}
	}
	other := Proof{Kind: ProofFixedAt, CVE: cveQuill, Says: SaysNotAffected, Src: ProofSource{Format: FormatCVE5},
		Scope: Scope{Product: ProductRef{Vendor: "quillfeather", Product: "mail"}, Origin: OriginSet{Upstream: true}, Platform: PlatformSet{Any: true},
			Versions: VersionSet{Scheme: SchemeGeneric, Ranges: []Span{{From: "114.9"}}, Lines: []string{"114"}}}}
	if d := Gate(cveQuill, in, append(ps, other), nil, false); d.State != GateUndecided || d.Cause != CauseCommunityOnly {
		t.Errorf("beside a fix on another line: %s (%s), want %s", d.State, d.Cause, CauseCommunityOnly)
	}
	if d := Gate(cveQuill, in, ps, []Blocker{{CVE: cveQuill, Cause: CauseLostRow}}, false); d.Cause != CauseLostRow {
		t.Errorf("with a blocker: %s (%s), want %s", d.State, d.Cause, CauseLostRow)
	}
	if !strings.Contains(HeldWords(CauseCommunityOnly), "only research other Vedette boxes shared") {
		t.Errorf("held words %q", HeldWords(CauseCommunityOnly))
	}
}

// Beside a source's own fix, the decision closes on that source: the shared research is only considered.
func TestGate_CommunityBesideAFixClosesByTheFix(t *testing.T) {
	t.Parallel()
	st, id := sharedQuill("115.14.0")
	ps, line, _, _ := communityProofs(st, id)
	fix := Proof{Kind: ProofFixedAt, CVE: cveQuill, Says: SaysNotAffected, Src: ProofSource{Format: FormatCVE5, Ref: "record"},
		Scope: Scope{Product: ProductRef{Vendor: "quillfeather", Product: "mail"}, Origin: OriginSet{Upstream: true}, Platform: PlatformSet{Any: true},
			Versions: VersionSet{Scheme: SchemeGeneric, Ranges: []Span{{From: "115.12"}}, Lines: []string{"115"}}}}
	d := Gate(cveQuill, quillInstall("115.14.0", line), append(ps, fix), nil, false)
	if d.State != GateNotAffected || d.By == nil || d.By.Src.Format != FormatCVE5 || len(d.Considered) != 2 {
		t.Fatalf("%s by %+v, want not affected by the record's fix", d.State, d.By)
	}
}

// Shared research reads the vendor's pages: it never speaks for a distribution's build of the product.
func TestGate_CommunityOnDistroBuildIsOtherBuild(t *testing.T) {
	t.Parallel()
	st, id := sharedQuill("115.14.0")
	ps, line, _, _ := communityProofs(st, id)
	in := quillInstall("115.14.0", line)
	in.Origin = Origin{Kind: OriginDistro, Distro: "debian", Release: "12"}
	if d := Gate(cveQuill, in, ps, nil, false); d.State != GateUndecided || d.Cause != CauseOriginOtherBuild {
		t.Errorf("%s (%s), want undecided by %s", d.State, d.Cause, CauseOriginOtherBuild)
	}
}

// For an exploited CVE, a version below where the affected statements say the flaw came in is not closed by the data's inference;
// research other boxes shared saying it was affected from the first release never moves that point, so it never unlocks a close.
func TestGate_CommunityNeverMovesTheIntroduction(t *testing.T) {
	t.Parallel()
	in := quillInstall("1.0", "")
	scope := func(vs VersionSet) Scope {
		return Scope{Product: ProductRef{Vendor: "quillfeather", Product: "mail"}, Origin: OriginSet{Upstream: true}, Versions: vs, Platform: PlatformSet{Any: true}}
	}
	ev := []Proof{
		{Kind: ProofFixedAt, CVE: cveQuill, Says: SaysAffected, Src: ProofSource{Format: FormatNVDCPE}, Scope: scope(VersionSet{Scheme: SchemeGeneric, Ranges: []Span{{From: "2.0", To: "3.0"}}})},
		{Kind: ProofStatedUnaffected, CVE: cveQuill, Says: SaysNotAffected, Src: ProofSource{Format: FormatCSAF}, Scope: scope(VersionSet{Every: true})},
	}
	if d := Gate(cveQuill, in, ev, nil, true); d.State != GateUndecided || d.Cause != CauseExploitedKind {
		t.Fatalf("setup: %s (%s)", d.State, d.Cause)
	}
	for _, vs := range []VersionSet{{Scheme: SchemeGeneric, Ranges: []Span{{To: "0.5"}}}, {Every: true}} {
		shared := asShared(Proof{Kind: ProofFixedAt, CVE: cveQuill, Says: SaysAffected, Scope: scope(vs)})
		if d := Gate(cveQuill, in, append(ev, shared), nil, true); d.State != GateUndecided || d.Cause != CauseExploitedKind {
			t.Errorf("with the community's affected %+v: %s (%s), want still held by %s", vs, d.State, d.Cause, CauseExploitedKind)
		}
	}
}

// The vendor's own page, its quote found there by this box, saying this version is affected holds a close another source would make
// (record_conflict): the vendor contradicts itself. The feed's word on the quote, a page on another site, or another build never holds.
func TestGate_CommunityVendorQuoteAffectedBlocks(t *testing.T) {
	t.Parallel()
	fix := Proof{Kind: ProofFixedAt, CVE: cveQuill, Says: SaysNotAffected, Src: ProofSource{Format: FormatCVE5, Ref: "record"},
		Scope: Scope{Product: ProductRef{Vendor: "quillfeather", Product: "mail"}, Origin: OriginSet{Upstream: true}, Platform: PlatformSet{Any: true},
			Versions: VersionSet{Scheme: SchemeGeneric, Ranges: []Span{{From: "115.2"}}}}}
	for _, c := range []struct {
		name   string
		change func(*LineStatement, *Installation)
		blocks bool
	}{
		{"the vendor's site, quote found here", func(*LineStatement, *Installation) {}, true},
		{"the feed says it found the quote on the page, this box did not read it", func(st *LineStatement, _ *Installation) {
			st.Research.Detail.Community.Verified = false
		}, false},
		{"an unpaired reading: its bounds are not paired with the product", func(st *LineStatement, _ *Installation) { st.Basis = BasisUnpaired }, false},
		{"the feed's tool found the quote", func(st *LineStatement, _ *Installation) {
			st.Research.QuoteCheck, st.Research.Detail.Community.Verified = QuoteTool, false
		}, false},
		{"the feed's maintainer read it", func(st *LineStatement, _ *Installation) {
			st.Research.QuoteCheck, st.Research.Detail.Community.Verified = QuotePerson, false
		}, false},
		{"another site", func(st *LineStatement, _ *Installation) { st.Research.Detail.Community.VendorDomain = false }, false},
		{"a distribution's build", func(_ *LineStatement, in *Installation) {
			in.Origin = Origin{Kind: OriginDistro, Distro: "debian", Release: "12"}
		}, false},
	} {
		st, id := sharedQuill("115.3.0")
		comm := *st.Research.Detail.Community
		r := *st.Research
		r.Detail.Community = &comm
		st.Research = &r
		in := quillInstall("115.3.0", "")
		c.change(&st, &in)
		ps, line, _, _ := communityProofs(st, id)
		if len(ps) != 1 || ps[0].Says != SaysAffected {
			t.Fatalf("%s: %+v", c.name, ps)
		}
		in.ReleaseLine = line
		bl := communityClash(cveQuill, in, ps)
		if (len(bl) == 1) != c.blocks {
			t.Errorf("%s: blockers %+v, want blocks %v", c.name, bl, c.blocks)
		}
		d := Gate(cveQuill, in, append(ps, fix), bl, false)
		switch {
		case c.blocks && (d.State != GateUndecided || d.Cause != CauseRecordClash):
			t.Errorf("%s: %s (%s), want held by %s", c.name, d.State, d.Cause, CauseRecordClash)
		case !c.blocks && in.Origin.Kind == OriginUpstream && d.State != GateNotAffected:
			t.Errorf("%s: %s (%s), want closed by the record's fix (the affected word is no statement to the gate)", c.name, d.State, d.Cause)
		}
	}
}

// The vendor's own site is the vendor's registrable domain as the CVE Program's list gives it, computed here: a host that only carries
// the vendor's name, a page anyone can write on there (a forum, a question site, a wiki, an attachment) or a project of a code host
// on it, or a list that could not be read, is not; a quote from the CVE record is not a site.
func TestCommunity_VendorDomainIsComputedNotTrusted(t *testing.T) {
	t.Parallel()
	id := CheckID{Product: "quillfeather|mail", Line: "115.3.0", Version: "115.3.0", Record: recordHash("stamp-1")}
	domains := func(string) []string { return []string{"quillfeather.example"} }
	for _, c := range []struct {
		url     string
		domains func(string) []string
		want    bool
	}{
		{quillSA, domains, true},
		{"https://security.quillfeather.example/qsa-2026-17", domains, true},
		{"https://quillfeather.example.net/qsa-2026-17", domains, false},
		{"https://quillfeather-security.example/qsa-2026-17", domains, false},
		{"https://community.quillfeather.example/t5/mail/115-is-fixed/m-p/1", domains, false},
		{"https://support.quillfeather.example/en-US/questions/1", domains, false},
		{"https://wiki.quillfeather.example/Mail/115", domains, false},
		{"https://bugzilla.quillfeather.example/attachment.cgi?id=1", domains, false},
		{"https://gitlab.quillfeather.example/someone/mail/-/blob/main/NEWS", domains, false},
		{quillSA, func(string) []string { return nil }, false},
		{quillSA, nil, false},
		{communityfeed.RecordURL(cveQuill), domains, false},
	} {
		item := communityfeed.FeedItem{Item: communityfeed.Item{CVE: cveQuill, Product: communityfeed.Product{CPE: "cpe:2.3:a:quillfeather:mail"},
			Verdict: communityfeed.VerdictFixed, URL: c.url, Quote: "the 115 line is fixed in Quillfeather Mail 115.12",
			QuoteCheck: communityfeed.QuoteTool, AppliesTo: communityfeed.AppliesRanges, Ranges: []communityfeed.Range{{Introduced: "0", Fixed: "115.12"}}}, Contributors: 2}
		cand := communityCandidates(item, id)[0]
		st, ok := communityStatement(cveQuill, id, []CheckID{id}, Question{}, item, cand, CVERecordText{Description: item.Quote}, nil, item.Quote, nil, c.domains, time.Now())
		if !ok {
			t.Fatalf("%s: not read", c.url)
		}
		if got := st.Research.Detail.Community.VendorDomain; got != c.want {
			t.Errorf("%s: vendor domain %v, want %v", c.url, got, c.want)
		}
	}
	// the page as this box read it: an address on the vendor's site that redirects to a page anyone writes there is not the vendor's
	for final, want := range map[string]bool{"": true, quillSA: true, "https://quillfeather.example/questions/1": false} {
		item := communityfeed.FeedItem{Item: communityfeed.Item{CVE: cveQuill, Product: communityfeed.Product{CPE: "cpe:2.3:a:quillfeather:mail"},
			Verdict: communityfeed.VerdictFixed, URL: quillSA, Quote: "the 115 line is fixed in Quillfeather Mail 115.12",
			QuoteCheck: communityfeed.QuoteTool, AppliesTo: communityfeed.AppliesRanges, Ranges: []communityfeed.Range{{Introduced: "0", Fixed: "115.12"}}}, Contributors: 2}
		pages := []FetchedPage{{URL: quillSA, Status: "ok", Text: cveQuill + "\n" + item.Quote, Final: final}}
		cand := communityCandidates(item, id)[0]
		st, ok := communityStatement(cveQuill, id, []CheckID{id}, Question{}, item, cand, CVERecordText{Description: item.Quote}, pages, item.Quote, nil, domains, time.Now())
		if !ok {
			t.Fatalf("read from %q: not read", final)
		}
		if got := st.Research.Detail.Community.VendorDomain; got != want {
			t.Errorf("read from %q: vendor domain %v, want %v", final, got, want)
		}
	}
}

// The census of the shared feed's marks: only goneVia ends a finding as shared_research_withdrawn, only community.go builds a proof of
// format community, and only the gate's table names a person's format (nothing builds a person's proof from a reading).
func TestCensus_SharedResearchMarksHaveOneWriter(t *testing.T) {
	t.Parallel()
	fset := token.NewFileSet()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	type rule struct {
		ident string
		// writer is the one place the value is written; vocab a list of every value of its type (the stored vocabulary), not a write
		writer, vocab func(file, fn string) bool
	}
	none := func(string, string) bool { return false }
	rules := []rule{
		{"ViaSharedWithdrawn", func(file, fn string) bool { return file == "reconcile.go" && fn == "goneVia" },
			func(file, fn string) bool { return file == "model.go" && fn == "" }},
		{"FormatCommunity", func(file, _ string) bool { return file == "community.go" }, none},
		{"FormatPerson", func(file, fn string) bool { return file == "gate.go" && fn == "" }, none},
	}
	written := map[string]int{}
	for _, e := range entries {
		if file := e.Name(); !e.IsDir() && strings.HasSuffix(file, ".go") && !strings.HasSuffix(file, "_test.go") {
			f, err := parser.ParseFile(fset, file, nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			for _, d := range f.Decls {
				fn := ""
				if fd, ok := d.(*ast.FuncDecl); ok {
					fn = fd.Name.Name
				}
				var stack []ast.Node
				ast.Inspect(d, func(n ast.Node) bool {
					if n == nil {
						stack = stack[:len(stack)-1]
						return true
					}
					defer func() { stack = append(stack, n) }()
					id, ok := n.(*ast.Ident)
					if !ok {
						return true
					}
					for _, r := range rules {
						switch {
						case id.Name != r.ident || !valueUse(stack) || r.vocab(file, fn):
						case r.writer(file, fn):
							written[r.ident]++
						default:
							t.Errorf("%s: %s is written here (%s); only its one writer may", fset.Position(id.Pos()), r.ident, cmpNonEmpty(fn, "package level"))
						}
					}
					return true
				})
			}
		}
	}
	for _, r := range rules {
		if written[r.ident] == 0 {
			t.Errorf("the census found no writer of %s: it reads nothing", r.ident)
		}
	}
}

// valueUse says the identifier on top of stack (its parents, outermost first) is used as a value (built, assigned, returned, listed),
// not compared, matched in a switch, converted for a query, or declared.
func valueUse(stack []ast.Node) bool {
	if len(stack) == 0 {
		return true
	}
	switch p := stack[len(stack)-1].(type) {
	case *ast.BinaryExpr:
		return p.Op != token.EQL && p.Op != token.NEQ && p.Op != token.LSS && p.Op != token.LEQ && p.Op != token.GTR && p.Op != token.GEQ
	case *ast.CaseClause, *ast.ValueSpec:
		return false
	case *ast.CallExpr:
		f, ok := p.Fun.(*ast.Ident)
		return !ok || f.Name != "string"
	}
	return true
}

// A finding of the data that the data no longer detects, whose only "not affected" is research other boxes shared, stays open and
// says so (held by community_only): the shared research is a proposal a person confirms, never a close. Exploited or not.
func TestCommunity_AFindingOnlySharedResearchCallsNotAffectedStaysHeld(t *testing.T) {
	t.Parallel()
	for _, exploited := range []bool{false, true} {
		item := quillFeedItem(t, mustShared(t))
		b, fc := quillWorld(t, "115.14.0")
		rec := fc.records[cveQuill]
		rec.Stamp, rec.Modified = "stamp-1", quillModified
		fc.records[cveQuill] = rec
		named := b.feeds.vulns[0]
		named.Stamp, named.Signalled = "stamp-1", exploited
		b.feeds.vulns = []Vuln{named}
		// the shared feed states the line fixed in 115.12: a proposal for a person
		b.svc.SetCommunityFeed(t.Context(), "1", []communityfeed.FeedItem{item})
		if n, err := b.svc.ApplyCommunity(t.Context()); err != nil || n != 1 {
			t.Fatalf("setup: applied %d: %v", n, err)
		}
		// NVD's rows then call the version affected: a finding of the data
		ranged := named
		ranged.Affected = []Affected{{CPE: "cpe:2.3:a:quillfeather:mail:*:*:*:*:*:*:*:*", Range: VersionRange{StartIncl: "115.0", EndExcl: "116.0"}}}
		b.feeds.vulns = []Vuln{ranged}
		if _, err := b.svc.Reconcile(t.Context()); err != nil {
			t.Fatal(err)
		}
		if f := quillOnly(t, b); f.State != StateOpen || f.RangeOrigin == RangeAIRead || f.held() != "" {
			t.Fatalf("setup: NVD's rows open the finding: %+v", f)
		}
		// and name the product with no versions again: nothing but the shared research says it is gone, so it is held with that cause
		b.feeds.vulns = []Vuln{named}
		if _, err := b.svc.Reconcile(t.Context()); err != nil {
			t.Fatal(err)
		}
		f := quillOnly(t, b)
		if f.State != StateOpen || f.held() != CauseCommunityOnly || b.heldEvents(t, f.ID) != 1 {
			t.Fatalf("exploited %v: %s held %q, %d held events: want held open by %s", exploited, f.State, f.held(), b.heldEvents(t, f.ID), CauseCommunityOnly)
		}
		if n := b.count(`SELECT count(*) FROM fnd_question WHERE cve = '` + cveQuill + `' AND answer IS NOT NULL`); n != 0 {
			t.Error("the shared research answered the question")
		}
		v, err := b.svc.View(t.Context(), f.ID)
		if err != nil {
			t.Fatal(err)
		}
		if h := v.JSON().Held; h == nil || h.Cause != string(CauseCommunityOnly) {
			t.Errorf("view held %+v, want %s", h, CauseCommunityOnly)
		}
	}
}

// The vendor's own page saying the installed version is affected, its quote found there by this box, holds a close the data would
// make (record_conflict); the feed's word on that quote alone does not, and the data's fix closes the finding as before.
func TestCommunity_TheVendorsOwnAffectedQuoteHoldsAClose(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		live  bool   // this box reads the page and finds the quote
		check string // the feed's own quote check
	}{
		"quote found on the vendor's site by this box":         {true, communityfeed.QuoteTool},
		"the feed's tool found the quote":                      {false, communityfeed.QuoteTool},
		"the feed says it found the quote live, not read here": {false, communityfeed.QuoteLive},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			live := c.live
			item := quillFeedItem(t, mustShared(t))
			item.QuoteCheck = c.check
			b, fc := quillWorld(t, "115.3.5")
			rec := fc.records[cveQuill]
			rec.Stamp, rec.Modified = "stamp-1", quillModified
			if live {
				rec.Refs = []RefLink{{URL: "https://quillfeather.example/security/"}}
				fc.pages["elsewhere"] = []FetchedPage{{URL: quillSA, Status: "ok", Text: quillSAText}}
			}
			fc.records[cveQuill] = rec
			b.feeds.vulns[0].Stamp = "stamp-1"
			b.svc.SetCommunityFeed(t.Context(), "1", []communityfeed.FeedItem{item})
			if _, err := b.svc.ApplyCommunity(t.Context()); err != nil {
				t.Fatal(err)
			}
			if quillFindings(t, b) != 1 {
				t.Fatal("setup: the shared affected item opened no finding")
			}
			// the reading stated for the product (this quote leaves the line's "115" unpaired, and an unpaired reading never blocks:
			// TestGate_CommunityVendorQuoteAffectedBlocks)
			b.exec(`UPDATE fnd_line_statement SET basis = 'stated'`)
			var check, basis string
			var vendor bool
			if err := b.db.Reader().QueryRowContext(t.Context(), `SELECT r.quote_check, json_extract(r.detail, '$.community.vendor_domain'), s.basis
				FROM fnd_line_research r JOIN fnd_line_statement s USING (statement_key)`).Scan(&check, &vendor, &basis); err != nil {
				t.Fatal(err)
			}
			if want := map[bool]string{true: QuoteLive, false: c.check}[live]; check != want || !vendor || basis != BasisStated {
				t.Fatalf("setup: quote check %s, vendor domain %v, basis %s", check, vendor, basis)
			}
			// NVD now states a fix on the 115.3 line the version is past: the data alone proves it gone
			v := b.feeds.vulns[0]
			v.Affected = []Affected{{CPE: "cpe:2.3:a:quillfeather:mail:*:*:*:*:*:*:*:*", Range: VersionRange{StartIncl: "115.3.0", EndExcl: "115.3.2"}}}
			b.feeds.vulns = []Vuln{v}
			if _, err := b.svc.Reconcile(t.Context()); err != nil {
				t.Fatal(err)
			}
			f := quillOnly(t, b)
			switch {
			case live && (f.State != StateOpen || f.held() != CauseRecordClash):
				t.Errorf("%s held %q via %s: want held open by %s", f.State, f.held(), f.Via, CauseRecordClash)
			case !live && (f.State != StateHandled || f.Via != ViaDataCorrected):
				t.Errorf("%s held %q via %s: want closed by the data's fix", f.State, f.held(), f.Via)
			}
		})
	}
}

// quillOnly is the one finding of the Quillfeather workstation.
func quillOnly(t *testing.T, e *env) Finding {
	t.Helper()
	fs, err := e.svc.Findings(t.Context(), "pc-01")
	if err != nil || len(fs) != 1 {
		t.Fatalf("findings %+v %v", fs, err)
	}
	return fs[0]
}

// Beside the matcher's steps, the shared reading never changes how a step's proof reads the installation: a step that states no
// version or line keeps reading the device's own, so a Java line a generic NVD range closes still closes, and a fix stated for a line
// the steps never placed the installation on still proves nothing, with or without a shared reading in Java's scheme or naming the
// line (I7 where the gate is asked: same state, same proof).
func TestGateAsk_SharedResearchNeverMovesTheSteps(t *testing.T) {
	t.Parallel()
	const cve = "CVE-2026-0101"
	s := Software{ID: "s-java", Display: "Java SE Development Kit 17.0.9", Vendor: "Oracle", Product: "Java SE", Version: "17.0.9", Source: "agent"}
	a := Asset{ID: "a-1", Name: "app-01", Software: []Software{s}}
	in := rowInfo(s, a)
	own := ownProduct(in)
	sc := productScheme(productKey(s))
	if sc == nil || own.zero() {
		t.Fatalf("setup: scheme %v product %+v", sc, own)
	}
	iv, ok := sc.Installed("17.0.9", "")
	javaText, ok2 := vendorText(sc, iv)
	if !ok || !ok2 {
		t.Fatal("setup: Java's scheme does not read 17.0.9")
	}
	proof := func(vs VersionSet, f Format, says Says) Proof {
		return Proof{Kind: ProofFixedAt, CVE: cve, Says: says, Src: ProofSource{Format: f, Ref: "row"}, Producer: prodRanges,
			Scope: Scope{Product: own, Origin: OriginSet{Upstream: true}, Versions: vs, Platform: PlatformSet{Any: true}}}
	}
	steps := map[string][]*gateShadow{
		"a generic range past its fix": {{producer: prodRanges, proofs: []Proof{proof(VersionSet{Scheme: SchemeGeneric, Ranges: []Span{{From: "17.0.8"}}}, FormatNVDCPE, SaysNotAffected)}}},
		"a fix on a line no step names": {{producer: prodRanges, proofs: []Proof{proof(VersionSet{Scheme: SchemeGeneric, Ranges: []Span{{From: "17.0.8"}},
			Lines: []string{"17"}}, FormatCVE5, SaysNotAffected)}}},
	}
	shared := map[string]*gateShadow{
		"in Java's scheme, not affected": {producer: prodCommunity, line: "17", ver: javaText, scheme: sc.Name,
			proofs: []Proof{asShared(proof(VersionSet{Scheme: sc.Name, Ranges: []Span{{From: "17.0.8"}}, Lines: []string{"17"}}, 0, SaysNotAffected))}},
		"in Java's scheme, affected": {producer: prodCommunity, line: "17", ver: javaText, scheme: sc.Name,
			proofs: []Proof{asShared(proof(VersionSet{Scheme: sc.Name, Every: true, Lines: []string{"17"}}, 0, SaysAffected))}},
	}
	v := Vuln{CVE: cve}
	for sn, gs := range steps {
		want, _, _ := gateAsk(a, s, in, v, gs, nil)
		for hn, sh := range shared {
			got, _, _ := gateAsk(a, s, in, v, gs, sh)
			if got.State != want.State || !reflect.DeepEqual(got.By, want.By) {
				t.Errorf("%s, with a shared reading %s: %s by %+v, want %s by %+v", sn, hn, got.State, got.By, want.State, want.By)
			}
		}
	}
	if d, _, _ := gateAsk(a, s, in, v, steps["a generic range past its fix"], nil); d.State != GateNotAffected {
		t.Fatalf("setup: the generic range does not close (%s, %s)", d.State, d.Cause)
	}
	// alone, the shared reading reads the installation in its own scheme and names its cause
	if d, _, _ := gateAsk(a, s, in, v, nil, shared["in Java's scheme, not affected"]); d.State != GateUndecided || d.Cause != CauseCommunityOnly {
		t.Errorf("shared reading alone: %s (%s), want undecided by %s", d.State, d.Cause, CauseCommunityOnly)
	}
}
