package findings

import (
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
	fc := &fakeChecker{budget: ReadBudget{Auto: true}, pages: map[string][]FetchedPage{},
		records: map[string]CVERecordText{cveQuill: {Description: "A flaw in the tarfile module of Python.", Stamp: "stamp-1", Modified: quillModified,
			Refs: []RefLink{{URL: "https://python.example/security/"}, {URL: "https://python-security.example/notes/"}}}}}
	if doc != "" {
		fc.pages["elsewhere"] = []FetchedPage{{URL: url, Status: "ok", Text: doc, JSON: true}}
	}
	e.svc.SetChecker(fc)
	item := quillFeedItem(t, mustShared(t)) // a valid shared item, then made about Python
	item.Product.CPE, item.URL, item.Quote, item.Line = "cpe:2.3:a:python:python", url, "Python 3.12.0 through 3.12.4 is affected; fixed in Python 3.12.5.", "3.12"
	item.QuoteCheck, item.Ranges = communityfeed.QuoteTool, []communityfeed.Range{{Introduced: "3.12.0", Fixed: "3.12.5"}}
	if err := item.Validate(); err != nil {
		t.Fatal(err)
	}
	e.svc.SetCommunityFeed(t.Context(), "1", []communityfeed.FeedItem{item})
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
		const elsewhere = "https://python-security.example/notes/psf-2026-17.json"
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
		case c.cpe == "" && len(cpes) != 0:
			t.Errorf("%s %s: read %v, want nothing", c.product, c.version, cpes)
		case c.cpe != "" && (len(cpes) != 1 || cpes[0] != c.cpe || quillFindings(t, b) != 1):
			t.Errorf("%s %s: read %v (%d findings), want exactly %s and its finding", c.product, c.version, cpes, quillFindings(t, b), c.cpe)
		}
	}
}
