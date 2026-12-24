package feeds

import (
	"bytes"
	"database/sql"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/advisoryfacts"
	"github.com/knt048/vedette/core/bulletinfacts"
)

const (
	iloKey      = "hp|integrated lights-out 4"
	advisoryCVE = "CVE-2022-0778"
	hpeBulletin = "https://support.hpe.com/hpesc/public/docDisplay?docId=hpesbhf04366en_us"
)

func afact(source, url, date, cve, product, from, fixed, last string) advisoryfacts.Fact {
	return advisoryfacts.Fact{Source: source, URL: url, Date: date, CVE: cve, Product: product, Introduced: from, Fixed: fixed, LastAffected: last}
}

// aFacts is a facts file of made-up statements: the iLO 4 fix, two sources' ranges of one product from the same first release, an
// exact version, and a second product.
func aFacts(version string) advisoryfacts.Facts {
	facts := []advisoryfacts.Fact{
		afact("hpe-bulletins", hpeBulletin, "2022-11-15", advisoryCVE, iloKey, "", "2.81", ""),
		afact("siemens-csaf", "https://cert-portal.siemens.com/productcert/html/ssa-1.html", "2026-10-01", "CVE-2026-31431", "siemens|scalance x204-2", "", "5.2.5", ""),
		afact("cisa-csaf-ot", "https://cert-portal.siemens.com/productcert/html/ssa-1.html", "2026-10-03", "CVE-2026-31431", "siemens|scalance x204-2", "", "5.2.6", ""),
		afact("siemens-csaf", "https://cert-portal.siemens.com/productcert/html/ssa-1.html", "2026-10-01", "CVE-2026-31431", "siemens|scalance x204-2", "4.0", "", "4.3"),
		afact("siemens-csaf", "https://cert-portal.siemens.com/productcert/html/ssa-1.html", "2026-10-01", "CVE-2026-31431", "siemens|scalance x204-2", "3.1.2", "", "3.1.2"),
		afact("paloalto-csaf", "https://security.paloaltonetworks.com/CVE-2026-31431", "2026-10-02", "CVE-2026-31431", "paloalto|pan-os", "11.1.0", "11.1.6", ""),
	}
	slices.SortFunc(facts, advisoryfacts.Compare)
	return advisoryfacts.Facts{Schema: advisoryfacts.Schema, Version: version, Facts: facts}
}

// Per product and CVE one statement linking its newest advisory; per range one explicit affected row keyed by its first release; of
// two ranges from the same first release the wider is kept; never a not-affected row.
func TestAdvisoryStatements(t *testing.T) {
	t.Parallel()
	tl := newTally()
	sts := advisoryStatements(aFacts("2026.12.19.1"), tl)
	if len(sts) != 3 || tl.Accepted != 3 {
		t.Fatalf("%d statements: %+v", len(sts), sts)
	}
	by := map[string]lineStatement{}
	for _, s := range sts {
		by[s.Product+" "+s.CVE] = s
		for _, r := range s.Rows {
			if r.Status != "affected" || !r.Explicit {
				t.Errorf("%s: row %+v, want only explicit affected rows", s.Product, r)
			}
		}
	}
	if s := by[iloKey+" "+advisoryCVE]; s.Ref != hpeBulletin || s.StatedAt != "2022-11-15" ||
		!slices.EqualFunc(s.Rows, []lineRow{{Line: "0", Status: "affected", Fixed: "2.81", Explicit: true}}, sameLineRow) {
		t.Errorf("iLO 4: %+v", s)
	}
	sc := by["siemens|scalance x204-2 CVE-2026-31431"]
	want := []lineRow{
		{Line: "0", Status: "affected", Fixed: "5.2.6", Explicit: true}, // two advisories from the first release: the wider end
		{Line: "3.1.2", Status: "affected", Introduced: "3.1.2", LastAffected: "3.1.2", Explicit: true},
		{Line: "4.0", Status: "affected", Introduced: "4.0", LastAffected: "4.3", Explicit: true},
	}
	slices.SortFunc(sc.Rows, func(a, b lineRow) int { return strings.Compare(a.Line, b.Line) })
	if !slices.EqualFunc(sc.Rows, want, sameLineRow) || sc.StatedAt != "2026-10-03" {
		t.Errorf("SCALANCE: %+v", sc)
	}
}

func aSigned(t *testing.T, sign func([]byte) []byte, f advisoryfacts.Facts) (data, sig []byte) {
	t.Helper()
	data, err := advisoryfacts.Encode(f)
	if err != nil {
		t.Fatal(err)
	}
	stmt, err := advisoryfacts.Statement(f.Version, data)
	if err != nil {
		t.Fatal(err)
	}
	return data, sign(stmt)
}

// The box reads the facts only with a signature of the release keys over their statement, refuses an older version, another facts
// file's statement and a changed byte, keeps what it stored whenever it refuses, and stores every product the file names (no device
// gate: the products are the makers' names) as a raise-only, by-name source listing ranges; only the catalogue's CVEs are kept.
func TestAdvisoryLinesPull(t *testing.T) {
	e, o := pullEnv(t)
	e.only(advisoriesFeedID)
	e.setURL(advisoriesFeedID, o.url("/advisories.json"))
	key, verify := ojSigner(t)
	e.svc.VerifyRelease = verify
	write(t, e.db, func(tx *sql.Tx) error {
		for _, c := range []string{advisoryCVE, "CVE-2026-31431"} {
			if _, err := tx.ExecContext(t.Context(), `INSERT INTO feeds_cve (cve, published, nvd_status, updated_at) VALUES (?, '2026-10-01T00:00:00.000Z', 'Analyzed', '2026-11-20T00:00:00.000Z')`, c); err != nil {
				return err
			}
		}
		return nil
	})
	var data, sig []byte
	o.serve("/advisories.json", func(w http.ResponseWriter, r *http.Request) {
		if data == nil {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(data)
	})
	o.serve("/advisories.json.minisig", func(w http.ResponseWriter, r *http.Request) {
		if sig == nil {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(sig)
	})
	pull := func() sourceRow {
		t.Helper()
		e.setNow(e.clock().Add(7 * time.Hour))
		_ = e.svc.Fetch(t.Context(), advisoriesFeedID)
		return e.feed(advisoriesFeedID)
	}
	if f := pull(); f.Status != "ok" || orEmpty(f.CatalogVersion) != "" || orEmpty(f.Error) != advisoriesUnpublished {
		t.Fatalf("no facts published yet: %+v %v", f, orEmpty(f.Error))
	}
	cur := aFacts("2026.12.19.2")
	cur.Facts = append(cur.Facts, afact("hpe-bulletins", hpeBulletin, "2022-11-15", "CVE-2019-0001", iloKey, "", "2.70", "")) // not in the catalogue yet: kept
	slices.SortFunc(cur.Facts, advisoryfacts.Compare)
	data, sig = aSigned(t, key.Sign, cur)
	if f := pull(); f.Status != "ok" || orEmpty(f.CatalogVersion) != "2026.12.19.2" {
		t.Fatalf("%+v %v", f, orEmpty(f.Error))
	}
	rows, covers, _, err := NewStore(e.db).LineData(t.Context(), []string{advisoryCVE, "CVE-2026-31431", "CVE-2019-0001"}, e.clock())
	if err != nil {
		t.Fatal(err)
	}
	if len(covers) != 4 {
		t.Fatalf("covers %+v", covers)
	}
	for _, c := range covers {
		if !c.RaiseOnly || !c.ByName || c.Listed != ListedRanges || c.Absent != AbsentUnknown || c.Rank != RankVendor || !strings.HasPrefix(c.Name, "The device's maker") {
			t.Errorf("cover %+v", c)
		}
	}
	if len(rows) != 6 {
		t.Errorf("rows %+v", rows)
	}
	stored := rowsOf(t, e.db, "feeds_line_status")
	refused := func(what, want string) {
		t.Helper()
		f := pull()
		if f.Status != "error" || !strings.Contains(orEmpty(f.Error), want) {
			t.Errorf("%s: status %s, error %q, want %q", what, f.Status, orEmpty(f.Error), want)
		}
		if n := rowsOf(t, e.db, "feeds_line_status"); n != stored {
			t.Errorf("%s: the stored rows changed (%d, were %d)", what, n, stored)
		}
	}
	newer := aFacts("2026.12.20.1")
	newer.Facts = newer.Facts[1:]
	good, goodSig := aSigned(t, key.Sign, newer)
	other, _ := ojSigner(t)
	_, sig = aSigned(t, other.Sign, newer)
	data = good
	refused("another key", "does not verify with the release keys")
	stmt, _ := bulletinfacts.Statement(newer.Version, good) // another facts file's header over the same bytes
	data, sig = good, key.Sign(stmt)
	refused("another statement header", "does not verify")
	data, sig = bytes.Replace(good, []byte("5.2.6"), []byte("5.2.7"), 1), goodSig
	refused("a byte changed after signing", "does not verify")
	data, sig = aSigned(t, key.Sign, aFacts("2026.12.18.9"))
	refused("an older version", "older than the ones already applied (2026.12.19.2)")
	data, sig = good, goodSig
	if f := pull(); f.Status != "ok" || orEmpty(f.CatalogVersion) != "2026.12.20.1" || rowsOf(t, e.db, "feeds_line_status") >= stored {
		t.Fatalf("the newer file: %+v, %d rows", f, rowsOf(t, e.db, "feeds_line_status"))
	}
}

func TestLineSources_ByNameRanges(t *testing.T) {
	t.Parallel()
	cat, err := lineCat()
	if err != nil {
		t.Fatal(err)
	}
	if s := cat.sources[advisoriesFeedID]; !s.ByName || !s.RaiseOnly || s.Listed != ListedRanges || s.Absent != AbsentUnknown || len(cat.keys[advisoriesFeedID]) != 0 {
		t.Errorf("advisories source %+v %v", s, cat.keys[advisoriesFeedID])
	}
	good := `{"sources":[{"source":"vendor-advisories","name":"X","products":[],"listed":"ranges","absent":"unknown","raise_only":true,"by_name":true}]}`
	if _, err := parseLineSources([]byte(good)); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		strings.Replace(good, `"raise_only":true,`, "", 1),                                   // ranges that close
		strings.Replace(good, `"absent":"unknown"`, `"absent":"unaffected_if_supported"`, 1), // a convention for what is not listed
		strings.Replace(good, `"listed":"ranges"`, `"listed":"semver_range"`, 1),             // by name, but release lines
		strings.Replace(good, `"products":[]`, `"products":["nodejs"]`, 1),                   // by name and catalogue products
		strings.Replace(good, `"by_name":true`, `"by_name":false`, 1),                        // no products, not by name
	} {
		if _, err := parseLineSources([]byte(bad)); err == nil {
			t.Errorf("%s was read", bad)
		}
	}
}

// A box that runs an iLO and nothing else naming CVE-2022-0778 holds no record of it: the advisory facts' statement is stored all the
// same, the window keeps the CVE as it keeps an exploited list's (Kept, not outside the window), NVD's and the CVE Program's by-ID
// paths ask for it (missingRecords), the catalogue's prune keeps the statement, and turning the feed off lets the CVE go. Another line
// source's statement of a CVE the catalogue does not hold is still dropped.
func TestAdvisoryLines_KeepTheirCVEsLikeAnExploitedList(t *testing.T) {
	e, o := pullEnv(t)
	e.only(advisoriesFeedID)
	e.setURL(advisoriesFeedID, o.url("/advisories.json"))
	key, verify := ojSigner(t)
	e.svc.VerifyRelease = verify
	f := advisoryfacts.Facts{Schema: advisoryfacts.Schema, Version: "2026.12.19.1",
		Facts: []advisoryfacts.Fact{afact("hpe-bulletins", hpeBulletin, "2022-11-15", advisoryCVE, iloKey, "", "2.81", "")}}
	data, sig := aSigned(t, key.Sign, f)
	o.serve("/advisories.json", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(data) })
	o.serve("/advisories.json.minisig", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(sig) })
	e.setNow(e.clock().Add(7 * time.Hour))
	_ = e.svc.Fetch(t.Context(), advisoriesFeedID)
	if src := e.feed(advisoriesFeedID); src.Status != "ok" {
		t.Fatalf("%+v %v", src, orEmpty(src.Error))
	}
	_, covers, _, err := NewStore(e.db).LineData(t.Context(), []string{advisoryCVE}, e.clock())
	if err != nil || len(covers) != 1 || covers[0].Product != iloKey {
		t.Fatalf("the statement of a CVE the box does not hold yet: %+v %v", covers, err)
	}
	st := e.svc.st
	w, err := st.Window(t.Context(), e.clock())
	if err != nil {
		t.Fatal(err)
	}
	kept, err := st.Kept(t.Context(), []string{advisoryCVE, "CVE-2022-0001"}, e.clock())
	if err != nil || !kept[advisoryCVE] || kept["CVE-2022-0001"] {
		t.Errorf("kept %v %v", kept, err)
	}
	missing, err := st.missingRecords(t.Context(), w, false, 100)
	if err != nil || !slices.Contains(missing, advisoryCVE) {
		t.Errorf("asked by ID: %v %v", missing, err)
	}
	write(t, e.db, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(t.Context(), `UPDATE feeds_source SET enabled = 0 WHERE id = ?`, advisoriesFeedID)
		return err
	})
	if kept, _ := st.Kept(t.Context(), []string{advisoryCVE}, e.clock()); kept[advisoryCVE] {
		t.Error("the feed is off: its CVEs are no longer kept")
	}
	write(t, e.db, func(tx *sql.Tx) error {
		_, err := applyLines(t.Context(), tx, e.clock(), nodeLineFeedID, []lineStatement{{CVE: "CVE-2022-0002", Product: "node.js|node.js", Rows: []lineRow{{Line: "22", Status: "affected", Fixed: "22.1.0", Explicit: true}}}})
		return err
	})
	// stored like every statement, and not kept by the window: its source's CVEs are not a public list
	if n := rowsOf(t, e.db, "feeds_line_cve"); n != 2 {
		t.Errorf("%d rows, want both statements", n)
	}
	if kept, _ := st.Kept(t.Context(), []string{"CVE-2022-0002"}, e.clock()); kept["CVE-2022-0002"] {
		t.Error("the window keeps a CVE only a vendor's line source names")
	}
}
