package feeds

import (
	"database/sql"
	"slices"
	"testing"
	"time"
)

// The release lines come from the same products/full answer as the line support: every product it names by a CPE of an application or
// an operating system, under each CPE (2.3 name or 2.2 URI, read alike), each line with a name and a release day. A line two products
// name under one CPE keeps the earlier day; a hardware CPE, a line with no day and a product with no CPE give none.
func TestParseEOL_ReleaseLinesOfProductsNamedByCPE(t *testing.T) {
	t.Parallel()
	cat, err := lineCat()
	if err != nil {
		t.Fatal(err)
	}
	sup, rel, _, err := parseEOL([]byte(testFile(t, "lines/eol-products-full.json")), cat.support[eolFeedID])
	if err != nil {
		t.Fatal(err)
	}
	if len(sup) != 23 {
		t.Errorf("support lines %d, want the 23 of Node.js as before", len(sup))
	}
	want := []releaseLine{
		{Vendor: "acme", Product: "widget_server", Line: "160", Released: "2026-11-10"},
		{Vendor: "acme", Product: "widget_server", Line: "157", Released: "2026-08-11"},
		{Vendor: "acme", Product: "widget_server", Line: "17.5", Released: "2026-05-05"},
	}
	if !slices.Equal(rel, want) {
		t.Errorf("release lines\n got %+v\nwant %+v", rel, want)
	}
}

func TestCPEVendorProduct(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		id, vendor, product string
		ok                  bool
	}{
		{"cpe:2.3:a:mozilla:firefox", "mozilla", "firefox", true},
		{"cpe:/a:mozilla:firefox", "mozilla", "firefox", true},
		{"cpe:2.3:o:Example:Mail_OS:*:*:*:*:*:*:*:*", "example", "mail_os", true},
		{`cpe:2.3:a:example:mail\:gateway`, "example", "mail:gateway", true},
		{"cpe:2.3:h:acme:widget_appliance", "", "", false},
		{"cpe:2.3:a:*:firefox", "", "", false},
		{"cpe:2.3:a:mozilla", "", "", false},
		{"pkg:generic/acme/widget", "", "", false},
	} {
		v, p, ok := cpeVendorProduct(c.id)
		if v != c.vendor || p != c.product || ok != c.ok {
			t.Errorf("%s = %q %q %v, want %q %q %v", c.id, v, p, ok, c.vendor, c.product, c.ok)
		}
	}
}

// A pull of endoflife.date stores the release lines of the products it names by CPE from the one file it already reads (one request,
// no other), replaced whole by the next pull; ReleaseLines gives findings the lines of the products asked for, and nothing while the
// source is switched off.
func TestReleaseLinesPull(t *testing.T) {
	e, o := pullEnv(t)
	e.only(eolFeedID)
	e.setURL(eolFeedID, o.url("/eol/products/full"))
	o.body("/eol/products/full", `"e1"`, testFile(t, "lines/eol-products-full.json"))
	if err := e.svc.Fetch(t.Context(), eolFeedID); err != nil {
		t.Fatal(err)
	}
	if f := e.feed(eolFeedID); f.Status != "ok" {
		t.Fatalf("%+v", f)
	}
	if n := len(o.all()); n != 1 || o.count("/eol/products/full") != 1 {
		t.Errorf("%d requests, want the one products/full", n)
	}
	if n := rowsOf(t, e.db, "feeds_release_line"); n != 3 {
		t.Errorf("release lines %d, want 3", n)
	}
	if n := rowsOf(t, e.db, "feeds_line_support"); n != 23 {
		t.Errorf("support lines %d, want 23", n)
	}
	st := NewStore(e.db)
	widget, other := ProductKey{Vendor: "Acme", Product: "Widget_Server"}, ProductKey{Vendor: "example", Product: "mail_gateway"}
	got, err := st.ReleaseLines(t.Context(), []ProductKey{widget, other, widget})
	if err != nil {
		t.Fatal(err)
	}
	lines := got[ProductKey{Vendor: "acme", Product: "widget_server"}]
	day := func(s string) time.Time { d, _ := time.Parse(time.DateOnly, s); return d }
	want := []ReleaseLine{{"157", day("2026-08-11")}, {"160", day("2026-11-10")}, {"17.5", day("2026-05-05")}}
	if len(got) != 1 || !slices.Equal(lines, want) {
		t.Errorf("release lines %+v, want acme widget_server's %+v", got, want)
	}
	// the next answer drops a line: the table is replaced whole
	o.body("/eol/products/full", `"e2"`, `{"result":[{"name":"nodejs","releases":[{"name":"22","releaseDate":"2024-04-24","isEol":false,"eolFrom":"2027-04-30"}]},
{"name":"acme-widget-server","identifiers":[{"type":"cpe","id":"cpe:2.3:a:acme:widget_server"}],"releases":[{"name":"160","releaseDate":"2026-11-10","isEol":false}]}]}`)
	e.setNow(e.clock().Add(25 * time.Hour))
	if err := e.svc.Fetch(t.Context(), eolFeedID); err != nil {
		t.Fatal(err)
	}
	if got, _ := st.ReleaseLines(t.Context(), []ProductKey{widget}); len(got[ProductKey{Vendor: "acme", Product: "widget_server"}]) != 1 {
		t.Errorf("after the second pull: %+v, want line 160 alone", got)
	}
	if c, b := e.put(eolFeedID, `{"enabled":false}`); c != 200 {
		t.Fatalf("%d %v", c, b)
	}
	if got, err := st.ReleaseLines(t.Context(), []ProductKey{widget}); err != nil || len(got) != 0 {
		t.Errorf("a source switched off still dates %+v %v", got, err)
	}
	if n := rowsOf(t, e.db, "feeds_release_line"); n != 1 {
		t.Errorf("switched off: %d rows, want them kept", n)
	}
}

// FixBounds: per CVE and product, the earliest last update of a source whose rows of the product state a fix. NVD's rows are bounded
// by NVD's last modification, a CVE record's by the time the box's copy was current; a row with no fix, a record waiting for its next
// read and a CVE no row states a fix for bound nothing.
func TestFixBounds_EarliestSourceThatStatesAFix(t *testing.T) {
	t.Parallel()
	db := migratedDB(t)
	write(t, db, func(tx *sql.Tx) error {
		for _, q := range []string{
			`INSERT INTO feeds_cve (cve, modified, record_at, updated_at) VALUES ('CVE-2026-100758', '2026-10-13T08:00:00.000Z', '2026-10-20T00:00:00.000Z', '2026-11-01T00:00:00.000Z')`,
			`INSERT INTO feeds_cve (cve, modified, record_at, updated_at) VALUES ('CVE-2026-100759', '2026-10-13T08:00:00.000Z', '2026-09-01T00:00:00.000Z', '2026-11-01T00:00:00.000Z')`,
			`INSERT INTO feeds_cve (cve, modified, record_at, updated_at) VALUES ('CVE-2026-100760', '2026-10-13T08:00:00.000Z', '` + recordWaiting + `', '2026-11-01T00:00:00.000Z')`,
			`INSERT INTO feeds_cve (cve, modified, updated_at) VALUES ('CVE-2026-100761', '2026-10-13T08:00:00.000Z', '2026-11-01T00:00:00.000Z')`,
			// 100758: NVD states fixes of acme widget_server, and one row of another product with no end
			rangeSQL("CVE-2026-100758", "nvd", "acme", "widget_server", "cpe:2.3:a:acme:widget_server:*:*:*:*:*:*:*:*", "", "157.0.0", ""),
			rangeSQL("CVE-2026-100758", "nvd", "acme", "widget_server", "cpe:2.3:a:acme:widget_server:*:*:*:*:*:*:*:*", "", "153.4.0", ""),
			rangeSQL("CVE-2026-100758", "nvd", "example", "mail_gateway", "cpe:2.3:a:example:mail_gateway:*:*:*:*:*:*:*:*", "", "", ""),
			// 100759: the CNA's record states the fix too, read earlier than NVD's last change: its time is the bound
			rangeSQL("CVE-2026-100759", "nvd", "acme", "widget_server", "cpe:2.3:a:acme:widget_server:*:*:*:*:*:*:*:*", "", "157.0.0", ""),
			rangeSQL("CVE-2026-100759", "cna", "acme", "widget_server", "cpe:2.3:a:acme:widget_server:*:*:*:*:*:*:*:*", "", "", "157.0.0"),
			// 100760: a record waiting for its next read bounds nothing
			rangeSQL("CVE-2026-100760", "cna", "acme", "widget_server", "cpe:2.3:a:acme:widget_server:*:*:*:*:*:*:*:*", "", "157.0.0", ""),
			// 100761: no fix stated
			rangeSQL("CVE-2026-100761", "nvd", "acme", "widget_server", "cpe:2.3:a:acme:widget_server:*:*:*:*:*:*:*:*", "150", "", ""),
		} {
			if _, err := tx.ExecContext(t.Context(), q); err != nil {
				return err
			}
		}
		return nil
	})
	got, err := NewStore(db).FixBounds(t.Context(), []string{"CVE-2026-100758", "CVE-2026-100759", "CVE-2026-100760", "CVE-2026-100761"})
	if err != nil {
		t.Fatal(err)
	}
	ts := func(s string) time.Time { x, _ := parseTS(s); return x }
	want := map[string][]FixBound{
		"CVE-2026-100758": {{Vendor: "acme", Product: "widget_server", Origin: OriginNVD, At: ts("2026-10-13T08:00:00.000Z")}},
		"CVE-2026-100759": {{Vendor: "acme", Product: "widget_server", Origin: OriginCNA, At: ts("2026-09-01T00:00:00.000Z")}},
	}
	if len(got) != len(want) {
		t.Fatalf("bounds %+v, want %+v", got, want)
	}
	for cve, w := range want {
		if !slices.Equal(got[cve], w) {
			t.Errorf("%s: %+v, want %+v", cve, got[cve], w)
		}
	}
}

// rangeSQL is an insert of one affected row: a start, an excluded end and a fixed release ("" for none).
func rangeSQL(cve, origin, vendor, product, cpe, start, endExcl, fixed string) string {
	return `INSERT INTO feeds_cve_range (cve, origin, part, vendor, product, cpe, start_incl, start_excl, end_incl, end_excl, fixed) VALUES ('` +
		cve + `', '` + origin + `', 'a', '` + vendor + `', '` + product + `', '` + cpe + `', '` + start + `', '', '', '` + endExcl + `', '` + fixed + `')`
}
