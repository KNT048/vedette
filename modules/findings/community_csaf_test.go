package findings

import (
	"slices"
	"strings"
	"testing"

	"github.com/knt048/vedette/core/communityfeed"
)

// An item of the shared feed that cites a vendor's CSAF document is only a pointer: the box reads the document itself and decides the
// version from it exactly as a document it found (the vendor's "affected" from any page, its "not affected" only from the vendor's own
// domain, through the closing gate). A document it cannot read leaves the item read as before.

const pyDocURL = "https://python.example/csaf/psf-2026-17.json"

// pyCSAF is a CSAF advisory published from host that states status for Python version.
func pyCSAF(host, version, status string) string {
	return `{"document":{"category":"csaf_vex","csaf_version":"2.0","publisher":{"name":"Python","category":"vendor","namespace":"` + host + `"}},
		"product_tree":{"branches":[{"category":"product_version","name":"` + version + `","product":{"product_id":"P1","name":"Python ` + version + `",
		"product_identification_helper":{"cpe":"cpe:2.3:a:python:python:` + version + `:*:*:*:*:*:*:*"}}}]},
		"vulnerabilities":[{"cve":"` + cveQuill + `","product_status":{"` + status + `":["P1"]}}]}`
}

// pyDocBox is a workstation running Python at version (a catalogue product: a vendor's document speaks only for one) whose shared feed
// has an item stating the 3.12 line fixed in 3.12.5 that cites the document at url, on a site the CVE record references; doc "" is a
// page this box cannot read.
func pyDocBox(t *testing.T, version, url, doc string) (*env, *fakeChecker) {
	t.Helper()
	var pages []FetchedPage
	if doc != "" {
		pages = []FetchedPage{{URL: url, Status: "ok", Text: doc, JSON: true}}
	}
	return pyBox(t, version, pages, func(it *communityfeed.FeedItem) { it.URL = url })
}

// pyBox is that workstation with the pages the box can fetch, and one item per change (each a valid shared item about Python's 3.12
// line, fixed in 3.12.5, changed so). The CVE record references a page of python.example and the document at pyDocURL, and one
// document each on python-security.example, security.python.example and python.example.evil.example.
func pyBox(t *testing.T, version string, pages []FetchedPage, changes ...func(*communityfeed.FeedItem)) (*env, *fakeChecker) {
	t.Helper()
	e := newEnv(t)
	sw := Software{ID: "s-py", Display: "Python " + version, Vendor: "Python", Product: "Python", Version: version, Source: "agent"}
	e.inv.assets = map[string]AssetView{"pc-01": {ID: "pc-01", Hostname: ptr("pc-01"), IP: "192.0.2.10", Kind: "workstation", Approved: true}}
	e.inv.match = map[string]Asset{"pc-01": {ID: "pc-01", Name: "pc-01", OS: "Microsoft Windows 11 Pro", Software: []Software{sw}}}
	e.feeds.vulns = []Vuln{{CVE: cveQuill, NVDAnswered: true, Origin: RangeNVD, Stamp: "stamp-1",
		Affected: []Affected{{CPE: "cpe:2.3:a:python:python:-:*:*:*:*:*:*:*"}}}}
	e.feeds.unlisted = map[string]bool{cveQuill: true}
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	fc := &fakeChecker{budget: ReadBudget{Auto: true}, pages: map[string][]FetchedPage{"elsewhere": pages},
		records: map[string]CVERecordText{cveQuill: {Description: "A flaw in the tarfile module of Python.", Stamp: "stamp-1", Modified: quillModified,
			Refs: []RefLink{{URL: "https://python.example/security/"}, {URL: pyDocURL}, {URL: "https://python-security.example/notes/psf-2026-17.json"},
				{URL: "https://security.python.example/advisories/psf-2026-17.json"}, {URL: "https://python.example.evil.example/mirror/psf-2026-17.json"}}}}}
	e.svc.SetChecker(fc)
	base := quillFeedItem(t, mustShared(t)) // a valid shared item, then made about Python
	base.Product.CPE, base.URL, base.Quote, base.Line = "cpe:2.3:a:python:python", pyDocURL, "Python 3.12.0 through 3.12.4 is affected; fixed in Python 3.12.5.", "3.12"
	base.QuoteCheck, base.Ranges = communityfeed.QuoteTool, []communityfeed.Range{{Introduced: "3.12.0", Fixed: "3.12.5"}}
	var items []communityfeed.FeedItem
	for _, change := range changes {
		it := base
		change(&it)
		if err := it.Validate(); err != nil {
			t.Fatal(err)
		}
		items = append(items, it)
	}
	e.svc.SetCommunityFeed(t.Context(), "1", items)
	return e, fc
}

// quillCheck is the stored check of the line: who decided it, its verdict and the page it cites; "" when none.
func quillCheck(t *testing.T, e *env) (decidedBy, verdict, sources string) {
	t.Helper()
	_ = e.db.Reader().QueryRowContext(t.Context(), `SELECT decided_by, verdict, sources FROM fnd_possible_check WHERE cve = ?`, cveQuill).
		Scan(&decidedBy, &verdict, &sources)
	return decidedBy, verdict, sources
}

func TestCommunity_ItemCitingVendorCSAFSettlesThroughTheDocument(t *testing.T) {
	t.Parallel()
	apply := func(t *testing.T, e *env) {
		t.Helper()
		if _, err := e.svc.ApplyCommunity(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("affected: a finding of the vendor's document", func(t *testing.T) {
		t.Parallel()
		for name, run := range map[string]func(*testing.T, *env){"the feed's own pass": apply, "a check": func(t *testing.T, e *env) { runCheck(t, e) }} {
			b, fc := pyDocBox(t, "3.12.3", pyDocURL, pyCSAF("https://python.example", "3.12.3", "known_affected"))
			run(t, b)
			if by, v, src := quillCheck(t, b); by != DecidedAdvisory || v != VerdictAffected || !strings.Contains(src, pyDocURL) {
				t.Fatalf("%s: check %s %s %s, want settled affected from the document", name, by, v, src)
			}
			if n := b.count(`SELECT count(*) FROM fnd_finding WHERE cve = '` + cveQuill + `' AND range_origin = 'advisory' AND state = 'open'`); n != 1 {
				t.Errorf("%s: %d findings of the vendor's advisory, want 1", name, n)
			}
			if n := b.count(`SELECT count(*) FROM fnd_line_statement`); n != 0 || len(fc.research) != 0 {
				t.Errorf("%s: %d readings, %d AI calls: the document decided, nothing else is read", name, n, len(fc.research))
			}
		}
	})
	for _, status := range []string{"known_not_affected", "fixed"} {
		t.Run("not affected on the vendor's own domain: "+status, func(t *testing.T) {
			t.Parallel()
			b, _ := pyDocBox(t, "3.12.7", pyDocURL, pyCSAF("https://python.example", "3.12.7", status))
			apply(t, b)
			if by, v, _ := quillCheck(t, b); by != DecidedAdvisory || v != VerdictNotAffected {
				t.Fatalf("check %s %s, want settled not affected by the vendor's document", by, v)
			}
			if it := quillItem(t, b); it.State != PossibleSettled {
				t.Errorf("possible %+v: want settled", it.State)
			}
			rev, err := b.svc.Review(t.Context(), ReviewFilter{}, Page{Limit: PageMax})
			if err != nil || rev.Total != 0 {
				t.Errorf("review %+v (%v): the vendor's word is no proposal", rev.Total, err)
			}
			// the next pass reads nothing again: the version is settled
			apply(t, b)
			if n := b.count(`SELECT count(*) FROM fnd_line_statement`); n != 0 {
				t.Errorf("%d readings after the document settled the line", n)
			}
		})
	}
	t.Run("not affected on a site that is not the vendor's: not settled", func(t *testing.T) {
		t.Parallel()
		const elsewhere = "https://python-security.example/notes/psf-2026-17.json" // a reference of the record, on another site
		b, _ := pyDocBox(t, "3.12.7", elsewhere, pyCSAF("https://python-security.example", "3.12.7", "known_not_affected"))
		apply(t, b)
		if by, v, _ := quillCheck(t, b); by == DecidedAdvisory {
			t.Errorf("check %s %s: another site's document settled not affected", by, v)
		}
		if it := quillItem(t, b); it.State == PossibleSettled {
			t.Error("settled from another site's document")
		}
	})
	t.Run("a document this box cannot read: the item is read as before", func(t *testing.T) {
		t.Parallel()
		b, _ := pyDocBox(t, "3.12.3", pyDocURL, "") // the page fails here
		apply(t, b)
		if by, _, _ := quillCheck(t, b); by != "" {
			t.Errorf("a check %s from a document nobody read", by)
		}
		if n := b.count(`SELECT count(*) FROM fnd_line_research WHERE json_extract(detail, '$.mode') = '` + ModeCommunity + `'`); n != 1 || quillFindings(t, b) != 1 {
			t.Errorf("%d shared readings, %d findings: want the item read as before, its affected a finding", n, quillFindings(t, b))
		}
		// a page that is not a document (or not JSON) settles nothing either
		b, _ = pyDocBox(t, "3.12.3", pyDocURL, `{"not":"a document"}`)
		apply(t, b)
		if by, _, _ := quillCheck(t, b); by != "" {
			t.Errorf("a check %s from a page that is no document", by)
		}
	})
}

// One CVE, three products, each an item of ranges with no release line: a box running one of them, at any version inside its range,
// reads exactly that product's item; a box running none of them reads nothing.
func TestCommunity_AnItemIsReadOnlyForItsOwnProduct(t *testing.T) {
	t.Parallel()
	base := quillFeedItem(t, mustShared(t))
	var items []communityfeed.FeedItem
	for _, p := range []string{"mail", "browser", "calendar"} {
		it := base
		it.Product.CPE, it.Line = "cpe:2.3:a:quillfeather:"+p, ""
		it.Ranges = []communityfeed.Range{{Introduced: "0", Fixed: "300.0"}}
		items = append(items, it)
	}
	for _, c := range []struct {
		product, version, cpe string
	}{
		{"Browser", "42.7.1", "cpe:2.3:a:quillfeather:browser"},
		{"Mail", "3.1", "cpe:2.3:a:quillfeather:mail"},
		{"Notes", "115.3.0", ""},
		{"Browser", "400.1", "outside"}, // past every range: no finding, and nothing read of another product
	} {
		b, fc := quillWorldOf(t, c.product, c.version)
		rec := fc.records[cveQuill]
		rec.Stamp, rec.Modified = "stamp-1", quillModified
		fc.records[cveQuill] = rec
		b.svc.SetCommunityFeed(t.Context(), "1", items)
		if _, err := b.svc.ApplyCommunity(t.Context()); err != nil {
			t.Fatal(err)
		}
		var cpes []string
		rows, err := b.db.Reader().QueryContext(t.Context(), `SELECT json_extract(detail, '$.community.cpe') FROM fnd_line_research`)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var s string
			if err := rows.Scan(&s); err != nil {
				t.Fatal(err)
			}
			cpes = append(cpes, s)
		}
		_ = rows.Close()
		switch {
		case c.cpe == "outside" && (quillFindings(t, b) != 0 || slices.ContainsFunc(cpes, func(x string) bool { return x != "cpe:2.3:a:quillfeather:browser" })):
			t.Errorf("%s %s: read %v (%d findings), want no finding and nothing of another product", c.product, c.version, cpes, quillFindings(t, b))
		case c.cpe == "outside":
		case c.cpe == "" && len(cpes) != 0:
			t.Errorf("%s %s: read %v, want nothing", c.product, c.version, cpes)
		case c.cpe != "" && (len(cpes) != 1 || cpes[0] != c.cpe || quillFindings(t, b) != 1):
			t.Errorf("%s %s: read %v (%d findings), want exactly %s and its finding", c.product, c.version, cpes, quillFindings(t, b), c.cpe)
		}
	}
}

// pyApply is one pass of the shared feed.
func pyApply(t *testing.T, e *env) {
	t.Helper()
	if _, err := e.svc.ApplyCommunity(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// The feed chooses the address, so the box reads it only on a site the CVE record references, and only when it stays there: a page
// on any other site is never fetched, and one that redirects to another site is not read, whatever document it serves.
func TestCommunity_APointedDocumentIsReadOnlyOnTheRecordsSites(t *testing.T) {
	t.Parallel()
	const evil = "https://evil.example/csaf/psf-2026-17.json"
	notAffected := pyCSAF("https://python.example", "3.12.7", "known_not_affected")
	b, fc := pyBox(t, "3.12.7", []FetchedPage{{URL: evil, Status: "ok", Text: notAffected, JSON: true}}, func(it *communityfeed.FeedItem) { it.URL = evil })
	pyApply(t, b)
	if slices.Contains(fc.fetched, evil) {
		t.Errorf("fetched %v: a site the record does not reference was contacted", fc.fetched)
	}
	if by, _, _ := quillCheck(t, b); by != "" {
		t.Errorf("a check %s from a site the record does not reference", by)
	}
	// an open redirect on the vendor's site to another one: the vendor's address, another site's document
	b, fc = pyBox(t, "3.12.7", []FetchedPage{{URL: pyDocURL, Final: evil, Status: "ok", Text: notAffected, JSON: true}}, func(*communityfeed.FeedItem) {})
	pyApply(t, b)
	if !slices.Contains(fc.fetched, pyDocURL) {
		t.Fatal("setup: the vendor's address was not fetched")
	}
	if by, v, _ := quillCheck(t, b); by != "" {
		t.Errorf("check %s %s: a page that redirected to another site was read", by, v)
	}
}

// A document is the vendor's own only when the address asked for and the one it was read from after redirects are both on the vendor's
// domain: the box's own reading of a record's reference holds to it too.
func TestDocument_TheVendorsOwnOnlyWhereItWasReadFrom(t *testing.T) {
	t.Parallel()
	id := CheckID{Product: "python|python", Line: "3.12.7", Version: "3.12.7"}
	doc := pyCSAF("https://python.example", "3.12.7", "known_not_affected")
	for final, own := range map[string]bool{"": true, "https://www.python.example/csaf/x.json": true, "https://evil.example/x.json": false} {
		v, ok := documentVerdict(FetchedPage{URL: pyDocURL, Final: final, Status: "ok", Text: doc, JSON: true}, id, cveQuill, []string{"python.example"})
		if ok != own || own && v.verdict != VerdictNotAffected {
			t.Errorf("read from %q: %+v %v, want the vendor's not affected %v", final, v, ok, own)
		}
	}
}

// Every page decides beside the others, whatever the feed's order: "affected" from any wins, "not affected" settles only when none
// says affected; the record's own reference pages count too, also in the feed's own pass.
func TestCommunity_PointedDocumentsDecideTogether(t *testing.T) {
	t.Parallel()
	const other = "https://security.python.example/advisories/psf-2026-17.json"
	pages := []FetchedPage{
		{URL: pyDocURL, Status: "ok", Text: pyCSAF("https://python.example", "3.12.7", "known_not_affected"), JSON: true},
		{URL: other, Status: "ok", Text: pyCSAF("https://security.python.example", "3.12.7", "known_affected"), JSON: true},
	}
	for _, first := range []int{1, 3} {
		b, _ := pyBox(t, "3.12.7", pages, func(it *communityfeed.FeedItem) { it.Contributors = first },
			func(it *communityfeed.FeedItem) { it.URL, it.Contributors = other, 4-first })
		pyApply(t, b)
		if by, v, src := quillCheck(t, b); by != DecidedAdvisory || v != VerdictAffected || !strings.Contains(src, other) {
			t.Errorf("%s first: check %s %s %s, want affected from the document that says so", map[int]string{1: "not affected", 3: "affected"}[4-first], by, v, src)
		}
	}
	// the record's own reference page says affected: the pointed "not affected" does not settle in the feed's pass either
	b, fc := pyBox(t, "3.12.7", pages[:1], func(*communityfeed.FeedItem) {})
	fc.pages[cveQuill] = []FetchedPage{{URL: "https://python.example/security/", Status: "ok", Text: pyCSAF("https://python.example", "3.12.7", "known_affected"), JSON: true}}
	pyApply(t, b)
	if by, v, _ := quillCheck(t, b); by != DecidedAdvisory || v != VerdictAffected {
		t.Errorf("with the record's page affected: check %s %s, want affected", by, v)
	}
}

// What the item says never decides beside the document: an item "not affected" with the document "affected" is affected, an item
// "affected" with the vendor's own "not affected" is not affected; a subdomain of the vendor's is the vendor's, a host that only
// carries its name is not.
func TestCommunity_TheDocumentNotTheItemDecides(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name, version, url, doc, want string
		item                          func(*communityfeed.FeedItem)
	}{
		{"item not affected, document affected", "3.12.7", pyDocURL, pyCSAF("https://python.example", "3.12.7", "known_affected"), VerdictAffected,
			func(it *communityfeed.FeedItem) { it.Verdict = communityfeed.VerdictNotAffected }},
		{"item affected, the vendor's document not affected", "3.12.3", pyDocURL, pyCSAF("https://python.example", "3.12.3", "known_not_affected"),
			VerdictNotAffected, func(*communityfeed.FeedItem) {}},
		{"the vendor's subdomain", "3.12.7", "https://security.python.example/advisories/psf-2026-17.json",
			pyCSAF("https://security.python.example", "3.12.7", "known_not_affected"), VerdictNotAffected, func(*communityfeed.FeedItem) {}},
		{"a host that only carries the vendor's name", "3.12.7", "https://python.example.evil.example/mirror/psf-2026-17.json",
			pyCSAF("https://python.example.evil.example", "3.12.7", "known_not_affected"), "", func(*communityfeed.FeedItem) {}},
	} {
		b, _ := pyBox(t, c.version, []FetchedPage{{URL: c.url, Status: "ok", Text: c.doc, JSON: true}}, func(it *communityfeed.FeedItem) {
			c.item(it)
			it.URL = c.url
		})
		pyApply(t, b)
		by, v, _ := quillCheck(t, b)
		switch {
		case c.want == "" && by == DecidedAdvisory:
			t.Errorf("%s: settled %s", c.name, v)
		case c.want != "" && (by != DecidedAdvisory || v != c.want):
			t.Errorf("%s: check %s %s, want settled %s", c.name, by, v, c.want)
		}
		if c.want == VerdictNotAffected && quillFindings(t, b) != 0 {
			t.Errorf("%s: the item's affected opened a finding beside the vendor's not affected", c.name)
		}
	}
}

// A person's answer is never asked again: a question answered before the feed keeps its answer, and a document the feed points to
// changes nothing on it.
func TestCommunity_APersonsAnswerIsNotAskedAgainByAPointedDocument(t *testing.T) {
	t.Parallel()
	b, _ := pyBox(t, "3.12.7", []FetchedPage{{URL: pyDocURL, Status: "ok", Text: pyCSAF("https://python.example", "3.12.7", "known_affected"), JSON: true}},
		func(*communityfeed.FeedItem) {})
	var id string
	if err := b.db.Reader().QueryRowContext(t.Context(), `SELECT id FROM fnd_question WHERE cve = ?`, cveQuill).Scan(&id); err != nil {
		t.Fatal(err)
	}
	if _, err := b.svc.AnswerQuestion(t.Context(), id, AnswerNotAffected, "checked the build", "anna@example.com"); err != nil {
		t.Fatal(err)
	}
	pyApply(t, b)
	if _, err := b.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	var answer, by string
	if err := b.db.Reader().QueryRowContext(t.Context(), `SELECT ifnull(answer, ''), ifnull(answered_by, '') FROM fnd_question WHERE id = ?`, id).Scan(&answer, &by); err != nil {
		t.Fatal(err)
	}
	if answer != AnswerNotAffected || by != "anna@example.com" {
		t.Errorf("answer %q by %q, want the person's not affected kept", answer, by)
	}
	if n := b.count(`SELECT count(*) FROM fnd_finding WHERE state = 'open'`); n != 0 {
		t.Errorf("%d open findings: the pointed document overrode the person's answer", n)
	}
}

// A host the record references can serve other paths whose content anyone writes (a code host's raw files, a forum's attachments): a
// document at a path the feed chose is never read as the vendor's, either way, and the item is read as before. Its "affected" stays a
// finding marked as the community's (withdrawn with the item), never one of the vendor's advisory; a "not affected" there settles
// nothing and the item's own affected finding stays open.
func TestCommunity_APathTheFeedChoseIsNoVendorDocument(t *testing.T) {
	t.Parallel()
	const upload = "https://python.example/uploads/someone/psf-2026-17.json" // the vendor's host, not a reference of the record
	for _, c := range []struct {
		name, version, status string
		finding               bool // the item's own reading opens a finding of the community's
	}{
		{"not affected at the feed's path, item affected", "3.12.3", "known_not_affected", true},
		{"affected at the feed's path", "3.12.3", "known_affected", true},
	} {
		// the page carries the item's quote too, so the item's own reading stands on it (a quote this box found there)
		doc := strings.Replace(pyCSAF("https://python.example", c.version, c.status), `"category":"csaf_vex",`,
			`"category":"csaf_vex","notes":[{"text":"Python 3.12.0 through 3.12.4 is affected; fixed in Python 3.12.5."}],`, 1)
		b, _ := pyBox(t, c.version, []FetchedPage{{URL: upload, Status: "ok", Text: doc, JSON: true}}, func(it *communityfeed.FeedItem) { it.URL = upload })
		pyApply(t, b)
		if by, v, _ := quillCheck(t, b); by != "" {
			t.Errorf("%s: check %s %s from a path the feed chose", c.name, by, v)
		}
		if n := b.count(`SELECT count(*) FROM fnd_finding WHERE range_origin = 'advisory'`); n != 0 {
			t.Errorf("%s: %d findings of the vendor's advisory", c.name, n)
		}
		open := b.count(`SELECT count(*) FROM fnd_finding WHERE state = 'open' AND range_origin = 'ai_read' AND json_extract(evidence, '$.community') = 1`)
		if c.finding && open != 1 {
			t.Errorf("%s: %d open community findings, want the item's own finding open", c.name, open)
		}
	}
}
