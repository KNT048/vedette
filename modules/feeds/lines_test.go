package feeds

import (
	"database/sql"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/store"
)

// Count test of the Node.js line source over its public index cut to facts (testdata/lines/node-index.json: 24 entries of
// nodejs/security-wg vuln/core/index.json, 27 Nov 2026, MIT): every entry is read into one row per release line or dropped whole with
// its reason, never in part.
func TestParseNodeLines_Count(t *testing.T) {
	t.Parallel()
	sts, st, err := parseNodeLines([]byte(testFile(t, "lines/node-index.json")), "node.js|node.js")
	if err != nil {
		t.Fatal(err)
	}
	// 24 entries: 2 dropped ("0.10.x" and "<= 10" name no one release line), 22 read; 3 limited to some platforms (7 rows)
	if st.Accepted != 22 || st.Rejected != 2 || len(sts) != 22 {
		t.Fatalf("accepted %d, rejected %d (%+v), statements %d", st.Accepted, st.Rejected, st.Reasons, len(sts))
	}
	by := map[string]lineStatement{}
	lines, platformRows := 0, 0
	for _, s := range sts {
		by[s.CVE] = s
		lines += len(s.Rows)
		for _, r := range s.Rows {
			if len(r.Platforms) > 0 {
				platformRows++
			}
		}
	}
	if lines != 53 || platformRows != 7 {
		t.Errorf("rows %d, platform-limited rows %d", lines, platformRows)
	}
	rowOf := func(cve, line string) lineRow {
		i := slices.IndexFunc(by[cve].Rows, func(r lineRow) bool { return r.Line == line })
		if i < 0 {
			return lineRow{}
		}
		return by[cve].Rows[i]
	}
	for _, tc := range []struct {
		cve, line string
		want      lineRow
	}{
		{"CVE-2026-105481", "22", lineRow{Line: "22", Status: "affected", Fixed: "22.23.4", Explicit: true}},
		{"CVE-2026-105481", "26", lineRow{Line: "26", Status: "affected", Fixed: "26.12.1", Explicit: true}},
		{"CVE-2026-105483", "22", lineRow{}}, // "24.x || 26.x": line 22 not listed
		{"CVE-2026-48936", "26", lineRow{Line: "26", Status: "affected", Fixed: "26.3.1", Explicit: true,
			Platforms: []string{"aix", "android", "darwin", "freebsd", "linux", "openbsd", "sunos"}}},
		{"CVE-2016-1669", "6", lineRow{Line: "6", Status: "affected", Introduced: "6.0.0", Fixed: "6.2.0", Explicit: true}},
		{"CVE-2017-14849", "8", lineRow{Line: "8", Status: "affected", Introduced: "8.5.0", LastAffected: "8.5.0", Fixed: "8.6.0", Explicit: true}},
	} {
		if got := rowOf(tc.cve, tc.line); !rowEqual(got, tc.want) {
			t.Errorf("%s line %s = %+v, want %+v", tc.cve, tc.line, got, tc.want)
		}
	}
	if r := by["CVE-2026-105481"].Ref; r != "https://nodejs.org/en/blog/vulnerability/october-2026-security-releases" {
		t.Errorf("ref = %q", r)
	}
}

func rowEqual(a, b lineRow) bool {
	return a.Line == b.Line && a.Status == b.Status && a.Introduced == b.Introduced && a.LastAffected == b.LastAffected && a.Fixed == b.Fixed &&
		a.Explicit == b.Explicit && slices.Equal(a.Platforms, b.Platforms)
}

// Hostile or odd entries never become rows: a range on two lines, two ranges on one line, a patched range Vedette does not read, a
// vulnerable and patched range that disagree.
func TestParseNodeLines_FailsClosed(t *testing.T) {
	t.Parallel()
	body := `{"1":{"cve":["CVE-2026-1001"],"vulnerable":">=4.0.0 <7.10.1","patched":"^7.10.1","affectedEnvironments":["all"]},
"2":{"cve":["CVE-2026-1002"],"vulnerable":"22.x || 22.x","patched":"^22.1.0","affectedEnvironments":["all"]},
"3":{"cve":["CVE-2026-1003"],"vulnerable":"22.x","patched":"~22.1.0","affectedEnvironments":["all"]},
"4":{"cve":["CVE-2026-1004"],"vulnerable":">=22.0.0 <22.3.0","patched":"^22.4.0","affectedEnvironments":["all"]},
"5":{"cve":["not-a-cve"],"vulnerable":"22.x","patched":"^22.4.0","affectedEnvironments":["all"]},
"6":{"cve":["CVE-2026-1006"],"vulnerable":"22.x","patched":"","affectedEnvironments":[]},
"7":"x"}`
	sts, st, err := parseNodeLines([]byte(body), "node.js|node.js")
	if err != nil {
		t.Fatal(err)
	}
	if len(sts) != 0 || st.Rejected != 6 {
		t.Fatalf("statements %+v, stats %+v", sts, st)
	}
	if _, _, err := parseNodeLines([]byte(`[]`), "node.js|node.js"); err == nil {
		t.Error("an array was read")
	}
}

// Count test of the support source over endoflife.date's products/full cut to Node.js and .NET (27 Nov 2026, MIT): only the
// catalogue products line-sources.json names are kept, every line with its release day and end of security support; a line past its
// end with no day is not stored.
func TestParseEOL_Count(t *testing.T) {
	t.Parallel()
	cat, err := lineCat()
	if err != nil {
		t.Fatal(err)
	}
	sup, _, st, err := parseEOL([]byte(testFile(t, "lines/eol-products-full.json")), cat.support[eolFeedID])
	if err != nil {
		t.Fatal(err)
	}
	// Node.js lists 26 lines; 1, 2 and 3 are past their end with no day
	if len(sup) != 23 || st.Rejected != 3 {
		t.Fatalf("lines %d, stats %+v", len(sup), st)
	}
	for _, l := range sup {
		if l.Product != "node.js|node.js" {
			t.Fatalf("a product line-sources.json does not name: %+v", l)
		}
		if l.Line == "22" && (l.Released != "2024-04-24" || l.AssessedUntil != "2027-04-30" || l.EOL != "2027-04-30" || l.Last != "2026-11-11") {
			t.Errorf("Node.js 22 = %+v", l)
		}
		if l.Line == "26" && l.AssessedUntil != "2029-04-30" {
			t.Errorf("Node.js 26 = %+v", l)
		}
	}
}

// A pull of the two sources stores the line statements of the catalogue's CVEs only (INV-34) and the line support; LineData reads
// them for findings with the source's convention, and nothing of a source switched off. A second pull of the same index changes
// nothing (no CVE named for findings, the day stated kept).
func TestLineSourcesPull(t *testing.T) {
	e, o := pullEnv(t)
	e.only(nodeLineFeedID, eolFeedID)
	e.setURL(nodeLineFeedID, o.url("/node/index.json"))
	e.setURL(eolFeedID, o.url("/eol/products/full"))
	o.body("/node/index.json", `"n1"`, testFile(t, "lines/node-index.json"))
	o.body("/eol/products/full", `"e1"`, testFile(t, "lines/eol-products-full.json"))
	write(t, e.db, func(tx *sql.Tx) error {
		for _, c := range []string{"CVE-2026-105481", "CVE-2026-105483", "CVE-2026-48936"} {
			if _, err := tx.ExecContext(t.Context(), `INSERT INTO feeds_cve (cve, published, nvd_status, updated_at) VALUES (?, '2026-10-14T00:00:00.000Z', 'Analyzed', '2026-11-01T00:00:00.000Z')`, c); err != nil {
				return err
			}
		}
		return nil
	})
	for _, id := range []string{nodeLineFeedID, eolFeedID} {
		if err := e.svc.Fetch(t.Context(), id); err != nil {
			t.Fatal(err)
		}
		if f := e.feed(id); f.Status != "ok" {
			t.Fatalf("%s: %+v", id, f)
		}
	}
	if n := catalogueCovers(t, e.db); n != 3 {
		t.Fatalf("covers %d, want the 3 catalogue CVEs", n)
	}
	st := NewStore(e.db)
	rows, covers, sup, err := st.LineData(t.Context(), []string{"CVE-2026-105483", "CVE-2026-48936"}, e.clock())
	if err != nil {
		t.Fatal(err)
	}
	if len(covers) != 2 || covers[0].Absent != AbsentUnaffectedIfSupported || covers[0].Stale || covers[0].Product != "node.js|node.js" || covers[0].Name != "The Node.js security team" {
		t.Errorf("covers %+v", covers)
	}
	if len(rows) != 3 || len(sup) != 23 {
		t.Errorf("rows %+v, support %d", rows, len(sup))
	}
	if got, err := st.LineCVEs(t.Context(), LineProducts()); err != nil || !slices.Equal(got, []string{"CVE-2026-105481", "CVE-2026-105483", "CVE-2026-48936"}) {
		t.Errorf("line CVEs %v %v", got, err)
	}
	var before string
	if err := e.db.Reader().QueryRowContext(t.Context(), `SELECT group_concat(stated_at) FROM feeds_line_cve`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	e.setNow(e.clock().Add(25 * time.Hour))
	write(t, e.db, func(tx *sql.Tx) error {
		changed, err := applyLines(t.Context(), tx, e.clock(), nodeLineFeedID, mustNode(t))
		if len(changed) != 0 {
			t.Errorf("an unchanged index changed %v", changed)
		}
		return err
	})
	var after string
	if err := e.db.Reader().QueryRowContext(t.Context(), `SELECT group_concat(stated_at) FROM feeds_line_cve`).Scan(&after); err != nil || after != before {
		t.Errorf("stated days %q, then %q", before, after)
	}
	// a few days without a pull change nothing; five days are stale: covers say so; switched off: nothing is read
	if _, c, _, _ := st.LineData(t.Context(), []string{"CVE-2026-105483"}, e.clock().Add(72*time.Hour)); len(c) != 1 || c[0].Stale {
		t.Errorf("three days: %+v", c)
	}
	_, covers, _, _ = st.LineData(t.Context(), []string{"CVE-2026-105483"}, e.clock().Add(DistroFreshAge+25*time.Hour))
	if len(covers) != 1 || !covers[0].Stale {
		t.Errorf("stale covers %+v", covers)
	}
	e.every(nodeLineFeedID, 168) // pulled once a week: fresh until a day past its turn
	if _, c, _, _ := st.LineData(t.Context(), []string{"CVE-2026-105483"}, e.clock().Add(DistroFreshAge+25*time.Hour)); len(c) != 1 || c[0].Stale {
		t.Errorf("a weekly source before its turn: %+v", c)
	}
	if _, c, _, _ := st.LineData(t.Context(), []string{"CVE-2026-105483"}, e.clock().Add(8*24*time.Hour)); len(c) != 1 || !c[0].Stale {
		t.Errorf("a weekly source past its turn: %+v", c)
	}
	if c, b := e.put(nodeLineFeedID, `{"enabled":false}`); c != 200 {
		t.Fatalf("%d %v", c, b)
	}
	if rows, covers, _, _ := st.LineData(t.Context(), []string{"CVE-2026-105483"}, e.clock()); len(rows)+len(covers) != 0 {
		t.Errorf("a source switched off still says %+v %+v", rows, covers)
	}
	if note := e.shown(eolFeedID).Error; note == nil || !strings.Contains(*note, "23 release lines") {
		t.Errorf("support note %v", note)
	}
}

func mustNode(t *testing.T) []lineStatement {
	t.Helper()
	sts, _, err := parseNodeLines([]byte(testFile(t, "lines/node-index.json")), "node.js|node.js")
	if err != nil {
		t.Fatal(err)
	}
	return sts
}

// line-sources.json reads: each source a built-in feed with a known convention and catalogue products.
func TestLineSources_Data(t *testing.T) {
	t.Parallel()
	cat, err := lineCat()
	if err != nil {
		t.Fatal(err)
	}
	if s := cat.sources[nodeLineFeedID]; s.Absent != AbsentUnaffectedIfSupported || !slices.Equal(cat.keys[nodeLineFeedID], []string{"node.js|node.js"}) {
		t.Errorf("node source %+v %v", s, cat.keys)
	}
	for _, rule := range []string{"major", "major.minor"} {
		good := `{"sources":[{"source":"nodejs-security-wg","name":"X","products":["nodejs"],"listed":"semver_range","absent":"unknown","raise_only":true,"line":"` + rule + `"}]}`
		if c, err := parseLineSources([]byte(good)); err != nil || c.sources[nodeLineFeedID].Line != rule {
			t.Errorf("line %q: %v", rule, err)
		}
		closing := strings.Replace(good, `"raise_only":true,`, "", 1)
		if _, err := parseLineSources([]byte(closing)); err == nil || !strings.Contains(err.Error(), "line rule only for a raise-only source") {
			t.Errorf("line %q without raise_only: %v", rule, err)
		}
	}
	if s := cat.sources[dotnetFeedID]; s.Listed != ListedFixedRelease || s.Absent != AbsentUnknown || !s.ConventionNeedsRanges || len(cat.keys[dotnetFeedID]) != 2 {
		t.Errorf(".NET source %+v %v", s, cat.keys[dotnetFeedID])
	}
	for _, bad := range []string{`{"sources":[{"source":"nope","name":"X","products":["nodejs"],"listed":"semver_range","absent":"unknown"}]}`,
		`{"sources":[{"source":"nodejs-security-wg","products":["nodejs"],"listed":"semver_range","absent":"unknown"}]}`,
		`{"sources":[{"source":"nodejs-security-wg","name":"X","products":["nodejs"],"listed":"semver_range","absent":"maybe"}]}`,
		`{"sources":[{"source":"nodejs-security-wg","name":"X","products":["no-such-product"],"listed":"semver_range","absent":"unknown"}]}`,
		`{"sources":[],"support":[{"source":"endoflife-date","products":{"no-such-product":"x"}}]}`,
		`{"sources":[{"source":"nodejs-security-wg","name":"X","products":["nodejs"],"listed":"semver_range","absent":"unknown","rank":"best"}]}`,
		`{"sources":[{"source":"osv-go","name":"X","products":["caddy"],"listed":"osv_ranges","absent":"unknown"}]}`,
		`{"sources":[{"source":"osv-go","name":"X","products":["caddy"],"listed":"osv_ranges","absent":"unaffected_if_supported","osv":{"caddy":["Go:github.com/caddyserver/caddy/v2"]}}]}`,
		`{"sources":[{"source":"osv-go","name":"X","products":["caddy"],"listed":"semver_range","absent":"unknown","osv":{"caddy":["Go:github.com/caddyserver/caddy/v2"]}}]}`,
		`{"sources":[{"source":"osv-go","name":"X","products":["caddy"],"listed":"osv_ranges","absent":"unknown","osv":{"caddy":["npm:caddy"]}}]}`,
		`{"sources":[{"source":"osv-go","name":"X","products":["caddy"],"listed":"osv_ranges","absent":"unknown","osv":{"caddy":["Go:github.com/caddyserver/caddy","Go:github.com/caddyserver/caddy/v2"]}}]}`,
		`{"sources":[{"source":"osv-go","name":"X","products":["caddy","nodejs"],"listed":"osv_ranges","absent":"unknown","osv":{"caddy":["Go:github.com/caddyserver/caddy/v2"]}}]}`,
		`{"sources":[{"source":"dotnet-releases","name":"X","products":["dotnet"],"listed":"fixed_release","absent":"unaffected_if_supported"}]}`,
		`{"sources":[{"source":"nodejs-security-wg","name":"X","products":["nodejs"],"listed":"semver_range","absent":"unknown","convention_needs_ranges":true}]}`,
		`{"sources":[{"source":"nodejs-security-wg","name":"X","products":["nodejs"],"listed":"semver_range","absent":"unknown","raise_only":true,"line":"minor"}]}`,
		`{"sources":[{"source":"nodejs-security-wg","name":"X","products":["nodejs"],"listed":"semver_range","absent":"unknown","raise_only":true,"line":"major.minor.patch"}]}`,
		`{"sources":[],"extra":1}`} {
		if _, err := parseLineSources([]byte(bad)); err == nil {
			t.Errorf("%s was read", bad)
		}
	}
}

// A CVE the index lists in more than one entry is read from all of them: lines of a later entry are never lost (a line missing from the
// statement reads "not affected" by the source's convention). Entries that state one line differently, or a CVE also in an entry
// that is not read, drop the CVE whole.
func TestParseNodeLines_CVEInSeveralEntries(t *testing.T) {
	t.Parallel()
	body := `{"1":{"cve":["CVE-2026-2001"],"vulnerable":"20.x","patched":"^20.18.2","affectedEnvironments":["all"]},
"2":{"cve":["CVE-2026-2001"],"vulnerable":"22.x","patched":"^22.12.0","affectedEnvironments":["win32"]},
"3":{"cve":["CVE-2026-2002"],"vulnerable":"22.x","patched":"^22.12.0","affectedEnvironments":["all"]},
"4":{"cve":["CVE-2026-2002"],"vulnerable":"22.x","patched":"^22.13.0","affectedEnvironments":["all"]},
"5":{"cve":["CVE-2026-2003"],"vulnerable":"20.x","patched":"^20.18.2","affectedEnvironments":["all"]},
"6":{"cve":["CVE-2026-2003"],"vulnerable":"22.x || 22.x","patched":"^22.12.0","affectedEnvironments":["all"]},
"7":{"cve":["CVE-2026-2004"],"vulnerable":"22.x","patched":"^22.12.0","affectedEnvironments":["all"]},
"8":{"cve":["CVE-2026-2004"],"vulnerable":"22.x","patched":"^22.12.0","affectedEnvironments":["all"]}}`
	sts, _, err := parseNodeLines([]byte(body), "node.js|node.js")
	if err != nil {
		t.Fatal(err)
	}
	by := map[string][]string{}
	for _, s := range sts {
		for _, r := range s.Rows {
			by[s.CVE] = append(by[s.CVE], r.Line)
		}
	}
	if got := by["CVE-2026-2001"]; !slices.Equal(got, []string{"20", "22"}) {
		t.Errorf("CVE-2026-2001 lines = %v, want 20 and 22", got)
	}
	if _, ok := by["CVE-2026-2002"]; ok {
		t.Errorf("CVE-2026-2002 kept although two entries fix line 22 in different releases: %v", by["CVE-2026-2002"])
	}
	if _, ok := by["CVE-2026-2003"]; ok {
		t.Errorf("CVE-2026-2003 kept from part of its entries: %v", by["CVE-2026-2003"])
	}
	if got := by["CVE-2026-2004"]; !slices.Equal(got, []string{"22"}) {
		t.Errorf("CVE-2026-2004 lines = %v, want 22 once", got)
	}
}

// A support day that is no calendar day (it would read as "no end", so a line past its end as still assessed) drops the line.
func TestParseEOL_NotADay(t *testing.T) {
	t.Parallel()
	body := `{"result":[{"name":"nodejs","releases":[
{"name":"18","releaseDate":"2022-04-19","isEol":true,"eolFrom":"2025-02-30"},
{"name":"20","releaseDate":"2023-13-18","isEol":true,"eolFrom":"2026-04-30"},
{"name":"22","releaseDate":"2024-04-24","isEol":false,"eolFrom":"2027-04-30","latest":{"date":"2026-11-31"}}]}]}`
	sup, _, st, err := parseEOL([]byte(body), map[string]string{"nodejs": "node.js|node.js"})
	if err != nil {
		t.Fatal(err)
	}
	if len(sup) != 1 || sup[0].Line != "22" || sup[0].Last != "" || st.Rejected != 2 {
		t.Errorf("lines %+v, stats %+v", sup, st)
	}
}

// The builds line-sources.json knows to ship none of a part are read only when every fact is one Vedette can name and cite: a part
// that is one of the source's own_components, with a name for sentences and a build; each build one the catalogue names for the product
// (no SapMachine: no pattern names it), not the source's own (Oracle speaks for Oracle's build), named once, with a release line of
// numbers it holds from or none, and an https page that states it. Anything else fails the whole file, as any other mistake in it does.
func TestLineSources_PartsFailClosed(t *testing.T) {
	t.Parallel()
	file := func(parts string) []byte {
		return []byte(`{"sources":[{"source":"oracle-cpu-csaf","name":"Oracle","products":["openjdk"],"listed":"last_affected","absent":"unaffected_if_assessed",` +
			`"builds":["Oracle"],"csaf":{"openjdk":{"cpe":["a:oracle:java_se"],"branch":"Oracle Java SE","own_components":["Install","JavaFX"],"parts":` + parts + `}}}]}`)
	}
	good := `{"JavaFX":{"name":"JavaFX","absent_from":[{"build":"Temurin","ref":"https://adoptium.net/docs/migration/"},{"build":"Corretto","from_line":"11","ref":"https://aws.amazon.com/corretto/faqs/"}]},` +
		`"Install":{"name":"Oracle's installer","ref":"https://openjdk.org/","absent_from":[{"build":"Temurin"},{"build":"Red Hat"}]}}`
	cat, err := parseLineSources(file(good))
	if err != nil {
		t.Fatal(err)
	}
	if p := cat.parts[oracleLineFeedID][javaKey]; len(p) != 2 || p["JavaFX"].AbsentFrom[1].FromLine != "11" {
		t.Errorf("parts %+v", p)
	}
	for name, bad := range map[string]string{
		"a part outside own_components":     `{"AWT":{"name":"AWT","ref":"https://openjdk.org/","absent_from":[{"build":"Temurin"}]}}`,
		"no name":                           `{"Install":{"ref":"https://openjdk.org/","absent_from":[{"build":"Temurin"}]}}`,
		"no build":                          `{"Install":{"name":"Oracle's installer","ref":"https://openjdk.org/","absent_from":[]}}`,
		"a build the catalogue cannot name": `{"Install":{"name":"Oracle's installer","ref":"https://openjdk.org/","absent_from":[{"build":"SapMachine"}]}}`,
		"the source's own build":            `{"Install":{"name":"Oracle's installer","ref":"https://openjdk.org/","absent_from":[{"build":"Oracle"}]}}`,
		"a build named twice":               `{"Install":{"name":"Oracle's installer","ref":"https://openjdk.org/","absent_from":[{"build":"Temurin"},{"build":"Temurin","from_line":"11"}]}}`,
		"a line that is not numbers":        `{"Install":{"name":"Oracle's installer","ref":"https://openjdk.org/","absent_from":[{"build":"Temurin","from_line":"eleven"}]}}`,
		"no page":                           `{"Install":{"name":"Oracle's installer","absent_from":[{"build":"Temurin"}]}}`,
		"a page not on https":               `{"Install":{"name":"Oracle's installer","ref":"http://openjdk.org/","absent_from":[{"build":"Temurin"}]}}`,
		"an unknown field":                  `{"Install":{"name":"Oracle's installer","ref":"https://openjdk.org/","absent_from":[{"build":"Temurin","until_line":"21"}]}}`,
	} {
		if _, err := parseLineSources(file(bad)); err == nil {
			t.Errorf("%s: read", name)
		}
	}
}

// catalogueCovers is how many stored line statements are of CVEs the catalogue holds: the ones a match reads.
func catalogueCovers(t *testing.T, db *store.DB) int {
	t.Helper()
	var n int
	if err := db.Reader().QueryRowContext(t.Context(), `SELECT count(*) FROM feeds_line_cve WHERE cve IN (SELECT cve FROM feeds_cve)`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// Every statement is stored, whether or not the catalogue holds its CVE: the CVE that enters the catalogue later finds it with no
// further pull of the source. Until then the match set and the Feeds page do not count it, and nothing says it changed.
func TestLineStatements_KeptForACVETheCatalogueGainsLater(t *testing.T) {
	t.Parallel()
	s, db := newStore(t)
	ctx := t.Context()
	stmts := []lineStatement{{CVE: "CVE-2026-100901", Product: "acme|widget", Rows: []lineRow{{Line: "2", Status: "affected", Fixed: "2.1", Explicit: true}}}}
	var changed []string
	write(t, db, func(tx *sql.Tx) (err error) {
		changed, err = applyLines(ctx, tx, envStart, nodeLineFeedID, stmts)
		return err
	})
	compared := func() []string {
		t.Helper()
		got, err := s.LineCVEs(ctx, []string{"acme|widget"})
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	if len(changed) != 0 || len(compared()) != 0 || rowsOf(t, db, "feeds_line_status") != 1 {
		t.Fatalf("changed %v, compared %v", changed, compared())
	}
	write(t, db, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO feeds_cve (cve, published, nvd_status, updated_at) VALUES ('CVE-2026-100901', '2026-10-14T00:00:00.000Z', 'Analyzed', '2026-11-01T00:00:00.000Z')`)
		return err
	})
	if got := compared(); !slices.Equal(got, []string{"CVE-2026-100901"}) {
		t.Errorf("compared %v", got)
	}
}
