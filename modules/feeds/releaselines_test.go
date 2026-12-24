package feeds

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/knt048/vedette/core/store"
)

// The release lines come from the same products/full answer as the line support: every product it names by a CPE of an application or
// an operating system, under each CPE (2.3 name or 2.2 URI, read alike), each line with a name and a release day. A CPE two products
// name (a core and its community package, numbered differently) is ambiguous and gives none; a hardware CPE, a line with no day and
// a product with no CPE give none either.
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
		{Vendor: "acme", Product: "widget_server", Line: "157", Released: "2026-08-18"},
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
	want := []ReleaseLine{{Line: "157", Released: day("2026-08-18")}, {Line: "160", Released: day("2026-11-10")}, {Line: "17.5", Released: day("2026-05-05")}}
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

// A line's end is stored only where the source says nobody maintains it: the later of its end of life and its end of extended support;
// a line given twice keeps the later end, and is maintained when either says so.
func TestEOLReleaseLines_Ends(t *testing.T) {
	t.Parallel()
	var f eolFile
	if err := json.Unmarshal([]byte(`{"result":[{"name":"acme","identifiers":[{"type":"cpe","id":"cpe:2.3:a:acme:widget"}],"releases":[
{"name":"1","releaseDate":"2019-01-01","isMaintained":false,"eolFrom":"2021-01-01"},
{"name":"2","releaseDate":"2020-01-01","isMaintained":false,"eolFrom":"2022-01-01","eoesFrom":"2024-01-01"},
{"name":"3","releaseDate":"2021-01-01","isMaintained":true,"eolFrom":"2023-01-01","eoesFrom":"2027-01-01"},
{"name":"4","releaseDate":"2022-01-01","eolFrom":"2023-01-01"},
{"name":"5","releaseDate":"2023-01-01","isMaintained":false,"eolFrom":null},
{"name":"6","releaseDate":"2024-01-01","isMaintained":false,"eolFrom":"2025-01-01"},
{"name":"6","releaseDate":"2024-02-01","isMaintained":false,"eolFrom":"2026-01-01"},
{"name":"7","releaseDate":"2024-01-01","isMaintained":false,"eolFrom":"2025-01-01"},
{"name":"7","releaseDate":"2024-02-01","isMaintained":true}]}]}`), &f); err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, l := range eolReleaseLines(f) {
		got[l.Line] = l.EOL
	}
	want := map[string]string{"1": "2021-01-01", "2": "2024-01-01", "3": "", "4": "", "5": "", "6": "2026-01-01", "7": ""}
	if !maps.Equal(got, want) {
		t.Errorf("ends %v, want %v", got, want)
	}
}

// A box whose release lines were stored before the end day existed asks one pull at its start: the release days did not change, and
// the rows are written again for their ends alone.
func TestReleaseLinesPull_StoredWithoutEndsAsksOneRead(t *testing.T) {
	t.Parallel()
	e, o := pullEnv(t)
	e.only(eolFeedID)
	e.setURL(eolFeedID, o.url("/eol/products/full"))
	o.body("/eol/products/full", `"w1"`, `{"result":[{"name":"nodejs","releases":[{"name":"22","releaseDate":"2024-04-24","isEol":false,"eolFrom":"2027-04-30"}]},
{"name":"acme","identifiers":[{"type":"cpe","id":"cpe:2.3:a:acme:widget"}],"releases":[{"name":"1","releaseDate":"2019-01-01","isEol":true,"isMaintained":false,"eolFrom":"2021-01-01"}]}]}`)
	if err := e.svc.Fetch(t.Context(), eolFeedID); err != nil {
		t.Fatal(err)
	}
	if got := e.feed(eolFeedID); got.Status != "ok" || rowsOf(t, e.db, "feeds_release_line") != 1 {
		t.Fatalf("first pull: %+v %v", got, orEmpty(got.Error))
	}
	owed := func() bool {
		e.svc.reqMu.Lock()
		e.svc.requests = nil
		e.svc.reqMu.Unlock()
		e.svc.askLineEnds(t.Context())
		_, asked := e.svc.requestFor(eolFeedID)
		return asked
	}
	if owed() {
		t.Error("rows stored with their ends ask for no read")
	}
	write(t, e.db, func(tx *sql.Tx) error { // as an older release left them, with one line source pulled and one never on
		if _, err := tx.ExecContext(t.Context(), `UPDATE feeds_source SET enabled = 1, last_success = ? WHERE id = ?`, store.FormatTS(e.clock()), nodeLineFeedID); err != nil {
			return err
		}
		_, err := tx.ExecContext(t.Context(), `UPDATE feeds_release_line SET eol = NULL`)
		return err
	})
	if !owed() {
		t.Fatal("rows without ends ask for no read")
	}
	if _, asked := e.svc.requestFor(nodeLineFeedID); !asked {
		t.Error("the line source that kept the catalogue's CVEs only is not read again")
	}
	if _, asked := e.svc.requestFor(dotnetFeedID); asked {
		t.Error("a line source that is off is asked")
	}
	e.only(eolFeedID)
	if err := e.runPull(t.Context()); err != nil {
		t.Fatal(err)
	}
	got, err := NewStore(e.db).ReleaseLines(t.Context(), []ProductKey{{Vendor: "acme", Product: "widget"}})
	if err != nil {
		t.Fatal(err)
	}
	ls := got[ProductKey{Vendor: "acme", Product: "widget"}]
	if len(ls) != 1 || ls[0].EOL.Format(time.DateOnly) != "2021-01-01" || owed() {
		t.Errorf("after the read: %+v", ls)
	}
}

// ReleaseLines matches a key by its normalised names: a product the catalogue spells two ways (apple ipad_os and ipados) gets the same
// lines whichever spelling is asked and whatever else is asked with it, every spelling the table holds under one key, each line once
// at its earliest day.
func TestReleaseLines_ByNormalisedNames(t *testing.T) {
	t.Parallel()
	s, db := newStore(t)
	ctx := t.Context()
	if err := db.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO feeds_release_line (vendor, product, line, source_id, released) VALUES
('apple', 'ipados', '17', ?, '2023-09-18'), ('apple', 'ipados', '18', ?, '2024-09-16'), ('apple', 'ipad_os', '18', ?, '2024-09-10'),
('acme', 'widget_server', '160', ?, '2026-11-10')`, eolFeedID, eolFeedID, eolFeedID, eolFeedID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	day := func(s string) time.Time { d, _ := time.Parse(time.DateOnly, s); return d }
	want := []ReleaseLine{{Line: "17", Released: day("2023-09-18")}, {Line: "18", Released: day("2024-09-10")}}
	ipad, widget := ProductKey{Vendor: "apple", Product: "ipad_os"}, ProductKey{Vendor: "acme", Product: "widget_server"}
	for _, c := range []struct {
		keys []ProductKey
		n    int // products answered
	}{
		{[]ProductKey{{Vendor: "apple", Product: "ipados"}}, 1},
		{[]ProductKey{{Vendor: "Apple", Product: "iPad_OS"}}, 1},
		{[]ProductKey{widget, {Vendor: "apple", Product: "ipados"}}, 2},
		{[]ProductKey{{Vendor: "apple", Product: "ipados"}, ipad}, 1},
	} {
		got, err := s.ReleaseLines(ctx, c.keys)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != c.n || !slices.Equal(got[ipad], want) || c.n == 2 && len(got[widget]) != 1 {
			t.Errorf("asked %v: %+v, want %v under %v", c.keys, got, want, ipad)
		}
	}
}

// FixBounds: per CVE and product, every fix its sources state and the latest update time of those sources (each row counts with its
// own source's time). NVD's rows are dated by NVD's last modification, the product's own CNA's by the time the box's copy of the record
// was current. A fix the vendor's CNA raised after NVD's last change is dated by the record, not by NVD's older time: line 159, first
// released between the two, came before the only fix that covers it. A record waiting for its next read and an open row bound nothing.
func TestFixBounds_LatestSourceOfAnyFixRead(t *testing.T) {
	t.Parallel()
	db := migratedDB(t)
	write(t, db, func(tx *sql.Tx) error {
		for _, q := range []string{
			`INSERT INTO feeds_cve (cve, modified, record_at, assigner, updated_at) VALUES ('CVE-2026-100758', '2026-10-13T08:00:00.000Z', '2026-10-20T00:00:00.000Z', 'acme', '2026-11-01T00:00:00.000Z')`,
			`INSERT INTO feeds_cve (cve, modified, record_at, assigner, updated_at) VALUES ('CVE-2026-100759', '2026-09-01T00:00:00.000Z', '2026-11-20T00:00:00.000Z', 'acme', '2026-11-01T00:00:00.000Z')`,
			`INSERT INTO feeds_cve (cve, modified, record_at, assigner, updated_at) VALUES ('CVE-2026-100760', '2026-10-13T08:00:00.000Z', '` + recordWaiting + `', 'acme', '2026-11-01T00:00:00.000Z')`,
			`INSERT INTO feeds_cve (cve, modified, updated_at) VALUES ('CVE-2026-100761', '2026-10-13T08:00:00.000Z', '2026-11-01T00:00:00.000Z')`,
			// 100758: NVD states fixes of acme widget_server, and one row of another product with no end (that product has no bound)
			rangeSQL("CVE-2026-100758", "nvd", "acme", "widget_server", widgetCPE, "", "157.0.0"),
			rangeSQL("CVE-2026-100758", "nvd", "acme", "widget_server", widgetCPE, "", "153.4.0"),
			rangeSQL("CVE-2026-100758", "nvd", "example", "mail_gateway", "cpe:2.3:a:example:mail_gateway:*:*:*:*:*:*:*:*", "", ""),
			// 100759: NVD's fix below 150.0 (last changed 1 Sep); the vendor's record raised the fix of 150 to 158.0.2 (read 20 Nov)
			rangeSQL("CVE-2026-100759", "nvd", "acme", "widget_server", widgetCPE, "", "150.0"),
			rangeSQL("CVE-2026-100759", "cna", "acme", "widget_server", widgetCPE, "150.0", "158.0.2"),
			// 100760: a record waiting for its next read dates nothing, so NVD's fix alone is no bound for the product either
			rangeSQL("CVE-2026-100760", "nvd", "acme", "widget_server", widgetCPE, "", "157.0.0"),
			rangeSQL("CVE-2026-100760", "cna", "acme", "widget_server", widgetCPE, "", "157.0.0"),
			// 100761: no fix stated
			rangeSQL("CVE-2026-100761", "nvd", "acme", "widget_server", widgetCPE, "150", ""),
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
		"CVE-2026-100758": {{Vendor: "acme", Product: "widget_server", Origin: OriginNVD, At: ts("2026-10-13T08:00:00.000Z"), Fixes: []string{"153.4.0", "157.0.0"}}},
		"CVE-2026-100759": {{Vendor: "acme", Product: "widget_server", Origin: OriginCNA, At: ts("2026-11-20T00:00:00.000Z"), Fixes: []string{"150.0", "158.0.2"}}},
	}
	if len(got) != len(want) {
		t.Fatalf("bounds %+v, want %+v", got, want)
	}
	for cve, w := range want {
		if !slices.EqualFunc(got[cve], w, func(a, b FixBound) bool {
			return a.Vendor == b.Vendor && a.Product == b.Product && a.Origin == b.Origin && a.At.Equal(b.At) && slices.Equal(a.Fixes, b.Fixes)
		}) {
			t.Errorf("%s: %+v, want %+v", cve, got[cve], w)
		}
	}
}

// When unsure, no bound: next to NVD's fixed row of the product, any row of it that states no fix, that the generic comparison does
// not read, that a source other than the vendor's states, or whose source has no time leaves the product with none. A CVE record's
// row counts for every product it may spell another way (same vendor or same product name), by its words or by a CPE of its own.
func TestFixBounds_NoBoundWhenARowIsUnsure(t *testing.T) {
	t.Parallel()
	db := migratedDB(t)
	type row struct{ origin, vendor, product, cpe, endExcl, fixed, versionType, defaultStatus string }
	cases := []struct {
		name, assigner, modified string
		extra                    row
		bounded                  bool
	}{
		{"the vendor's own record states the fix too", "acme", "2026-10-13T08:00:00.000Z", row{"cna", "acme", "widget_server", widgetCPE, "157.0.0", "", "", "unaffected"}, true},
		{"a third-party CNA's row", "examplesec", "2026-10-13T08:00:00.000Z", row{"cna", "acme", "widget_server", widgetCPE, "157.0.0", "", "", "unaffected"}, false},
		{"an ADP's row", "acme", "2026-10-13T08:00:00.000Z", row{"adp", "acme", "widget_server", widgetCPE, "157.0.0", "", "", ""}, false},
		{"the vendor's open row under its own spelling", "acmecorp", "2026-10-13T08:00:00.000Z", row{"cna", "AcmeCorp", "Widget Server", "", "", "", "", "unaffected"}, false},
		{"the vendor's fixed row under its own spelling", "acmecorp", "2026-10-13T08:00:00.000Z", row{"cna", "AcmeCorp", "Widget Server", "", "157.0.0", "", "", "unaffected"}, true},
		{"the vendor's open row under a CPE of its own spelling", "acmecorp", "2026-10-13T08:00:00.000Z", row{"cna", "acmecorp", "widget_server", "cpe:2.3:a:acmecorp:widget_server:*:*:*:*:*:*:*:*", "", "", "", "unaffected"}, false},
		{"the vendor's fixed row under a CPE of its own spelling", "acmecorp", "2026-10-13T08:00:00.000Z", row{"cna", "acmecorp", "widget_server", "cpe:2.3:a:acmecorp:widget_server:*:*:*:*:*:*:*:*", "157.0.0", "", "", "unaffected"}, true},
		{"an ADP's row under a CPE of another vendor spelling", "acme", "2026-10-13T08:00:00.000Z", row{"adp", "acme_inc", "widget_server", "cpe:2.3:a:acme_inc:widget_server:*:*:*:*:*:*:*:*", "157.0.0", "", "", ""}, false},
		{"a row kept in the vendor's notation", "acme", "2026-10-13T08:00:00.000Z", row{"cna", "acme", "widget_server", widgetCPE, "157.0.0", "", "vendor:custom", "unaffected"}, false},
		{"a row the record reader lost", "acme", "2026-10-13T08:00:00.000Z", row{"cna", "acme", "widget_server", widgetCPE, "157.0.0", "", LostNotation, "unaffected"}, false},
		{"an entry that calls every unlisted version affected", "acme", "2026-10-13T08:00:00.000Z", row{"cna", "acme", "widget_server", widgetCPE, "157.0.0", "", "", "affected"}, false},
		{"NVD gives no last modification", "acme", "", row{}, false},
	}
	var cves []string
	write(t, db, func(tx *sql.Tx) error {
		for i, c := range cases {
			cve := fmt.Sprintf("CVE-2026-1009%02d", i)
			cves = append(cves, cve)
			if _, err := tx.ExecContext(t.Context(), `INSERT INTO feeds_cve (cve, modified, record_at, assigner, updated_at) VALUES (?, nullif(?, ''), '2026-10-20T00:00:00.000Z', ?, '2026-11-01T00:00:00.000Z')`,
				cve, c.modified, c.assigner); err != nil {
				return err
			}
			if _, err := tx.ExecContext(t.Context(), rangeSQL(cve, "nvd", "acme", "widget_server", widgetCPE, "150.0", "157.0.0")); err != nil {
				return err
			}
			if r := c.extra; r.origin != "" {
				if _, err := tx.ExecContext(t.Context(), `INSERT INTO feeds_cve_range (cve, origin, part, vendor, product, cpe, start_incl, start_excl, end_incl, end_excl, fixed, version_type, default_status)
VALUES (?, ?, 'a', ?, ?, ?, '150.0', '', '', ?, ?, ?, ?)`, cve, r.origin, r.vendor, r.product, r.cpe, r.endExcl, r.fixed, r.versionType, r.defaultStatus); err != nil {
					return err
				}
			}
		}
		return nil
	})
	got, err := NewStore(db).FixBounds(t.Context(), cves)
	if err != nil {
		t.Fatal(err)
	}
	for i, c := range cases {
		var b *FixBound
		for _, x := range got[cves[i]] {
			if x.Vendor == "acme" && x.Product == "widget_server" {
				b = &x
			}
		}
		if (b != nil) != c.bounded {
			t.Errorf("%s: bound %+v, want one: %v", c.name, b, c.bounded)
		}
		if b != nil && (!b.At.Equal(time.Date(2026, 10, 20, 0, 0, 0, 0, time.UTC)) || b.Origin != OriginCNA) {
			t.Errorf("%s: bound %+v, want the record's later time", c.name, *b)
		}
	}
}

const widgetCPE = "cpe:2.3:a:acme:widget_server:*:*:*:*:*:*:*:*"

// rangeSQL is an insert of one affected row: a start and an excluded end, no fixed release.
func rangeSQL(cve, origin, vendor, product, cpe, start, endExcl string) string {
	return `INSERT INTO feeds_cve_range (cve, origin, part, vendor, product, cpe, start_incl, start_excl, end_incl, end_excl, fixed) VALUES ('` +
		cve + `', '` + origin + `', 'a', '` + vendor + `', '` + product + `', '` + cpe + `', '` + start + `', '', '', '` + endExcl + `', '')`
}
