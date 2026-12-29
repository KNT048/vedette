package feeds

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/cvereadings"
)

func readingsSigned(t *testing.T, sign func([]byte) []byte, version string, readings ...cvereadings.Reading) (data, sig []byte) {
	t.Helper()
	if readings == nil {
		readings = []cvereadings.Reading{}
	}
	data, err := json.Marshal(cvereadings.Readings{Schema: cvereadings.Schema, Version: version, Notice: "test", Readings: readings})
	if err != nil {
		t.Fatal(err)
	}
	stmt, err := cvereadings.Statement(version, data)
	if err != nil {
		t.Fatal(err)
	}
	return data, sign(stmt)
}

func aReading(cve, product string, versions ...cvereadings.Version) cvereadings.Reading {
	return cvereadings.Reading{CVE: cve, Model: "claude-haiku", Day: "2026-12-28",
		Affected: []cvereadings.Affected{{Vendor: "Quill", Product: product, Versions: versions}}}
}

func catalogueCVE(t *testing.T, e *env, cve string) {
	t.Helper()
	write(t, e.db, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(t.Context(), `INSERT INTO feeds_cve (cve, published, record_at, updated_at) VALUES (?, '2026-10-01T00:00:00.000Z',
'2026-11-01T00:00:00.000Z', '2026-11-20T00:00:00.000Z')`, cve)
		return err
	})
}

func addRow(t *testing.T, e *env, cve, origin, product, endExcl, versionType string) {
	t.Helper()
	write(t, e.db, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(t.Context(), `INSERT INTO feeds_cve_range (cve, origin, part, vendor, product, cpe, start_incl, start_excl, end_incl, end_excl,
version_type, default_status) VALUES (?, ?, '', 'quill', ?, '', '', '', '', ?, ?, 'unknown')`, cve, origin, product, endExcl, versionType)
		return err
	})
}

func readingOfCVE(t *testing.T, e *env, cve string) *ReadByAI {
	t.Helper()
	got, err := NewStore(e.db).MatchReads(t.Context(), []string{cve})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range got[cve].Ranges {
		if r.Origin == OriginReading {
			t.Errorf("%s: a reading is among the CVE's ranges: %+v", cve, r)
		}
	}
	return got[cve].Reading
}

// The file is read only with the release keys' signature over its statement, an older one is refused and whatever is stored stays; an
// unchanged file changes no row; a CVE the file no longer states loses its reading.
func TestReadingsPull(t *testing.T) {
	e, o := pullEnv(t)
	e.only(readingsFeedID)
	e.setURL(readingsFeedID, o.url("/cve-readings.json"))
	key, verify := ojSigner(t)
	e.svc.VerifyRelease = verify
	var data, sig []byte
	serve := func(b *[]byte) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if *b == nil {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write(*b)
		}
	}
	o.serve("/cve-readings.json", serve(&data))
	o.serve("/cve-readings.json.minisig", serve(&sig))
	pull := func() sourceRow {
		t.Helper()
		e.setNow(e.clock().Add(7 * time.Hour))
		_ = e.svc.Fetch(t.Context(), readingsFeedID)
		return e.feed(readingsFeedID)
	}
	if f := pull(); f.Status != "ok" || orEmpty(f.Error) != readingsUnpublished {
		t.Fatalf("not published yet: %+v %v", f, orEmpty(f.Error))
	}
	a := aReading("CVE-2026-2097", "Agent Flow", cvereadings.Version{Version: "0", LessThan: "4.0"})
	b := aReading("CVE-2026-73194", "Ledger", cvereadings.Version{Version: "1.5"})
	b.Page = "https://quill.example/security/2026-07"
	data, sig = readingsSigned(t, key.Sign, "2026.12.28.1", a, b)
	if f := pull(); f.Status != "ok" || orEmpty(f.CatalogVersion) != "2026.12.28.1" || rowsOf(t, e.db, "feeds_reading_range") != 2 {
		t.Fatalf("%+v %v", f, orEmpty(f.Error))
	}
	ids := func() (out string) {
		if err := e.db.Reader().QueryRowContext(t.Context(), `SELECT group_concat(id || ':' || cve) FROM feeds_reading_range`).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	catalogueCVE(t, e, b.CVE)
	if x := readingOfCVE(t, e, b.CVE); x == nil || x.Page != b.Page {
		t.Errorf("the page read: %+v", x)
	}
	if br, _, err := NewStore(e.db).Brief(t.Context(), b.CVE); err != nil || br.Reading == nil || toBriefDTO(br).ReadByAI.Page == nil || br.Reading.Page != b.Page {
		t.Errorf("the brief's page: %+v %v", br.Reading, err)
	}
	before := ids()
	refused := func(what, want string) {
		t.Helper()
		f := pull()
		if f.Status != "error" || !strings.Contains(orEmpty(f.Error), want) || ids() != before {
			t.Errorf("%s: status %s, error %q, rows %s", what, f.Status, orEmpty(f.Error), ids())
		}
	}
	other, _ := ojSigner(t)
	data, sig = readingsSigned(t, other.Sign, "2026.12.29.1", a)
	refused("another key", "does not verify with the release keys")
	data, sig = readingsSigned(t, key.Sign, "2026.12.27.1", a)
	refused("an older version", "older than the ones already applied")
	data, sig = readingsSigned(t, key.Sign, "2026.12.29.1", a, b)
	if f := pull(); f.Status != "ok" || ids() != before {
		t.Errorf("a file that states the same changed rows: %s, was %s", ids(), before)
	}
	a.Affected[0].Versions[0].LessThan = "4.1"
	data, sig = readingsSigned(t, key.Sign, "2026.12.29.2", a)
	if f := pull(); f.Status != "ok" || rowsOf(t, e.db, "feeds_reading_range") != 1 || rowsOf(t, e.db, "feeds_reading") != 1 {
		t.Fatalf("the newer file: %+v %v", f, orEmpty(f.Error))
	}
}

// applied stores the readings, as a pull does.
func applied(t *testing.T, e *env, readings ...cvereadings.Reading) (changed []string) {
	t.Helper()
	write(t, e.db, func(tx *sql.Tx) (err error) {
		changed, err = applyReadings(t.Context(), tx, cvereadings.Readings{Readings: readings})
		return err
	})
	return changed
}

// A reading counts only while NVD has no row for the CVE and no row of the record states a version; it is no part of the CVE's ranges,
// of their origin or of a complete list; a CVE that enters the catalogue later has it; a rejected record and a source turned off lose it.
func TestReadingCounts(t *testing.T) {
	e := newEnv(t)
	const cve = "CVE-2026-2097"
	r := aReading(cve, "Agent Flow", cvereadings.Version{Version: "0", LessThan: "4.0"})
	if got := applied(t, e, r); !slices.Equal(got, []string{cve}) {
		t.Fatalf("changed %v", got)
	}
	if got := applied(t, e, r); len(got) != 0 {
		t.Errorf("the same readings changed %v", got)
	}
	if x := readingOfCVE(t, e, cve); x != nil {
		t.Errorf("a CVE the catalogue does not hold: %+v", x)
	}
	catalogueCVE(t, e, cve)
	x := readingOfCVE(t, e, cve)
	if x == nil || x.Model != "claude-haiku" || len(x.Rows) != 1 || x.Rows[0].EndExcl != "4.0" || !x.Rows[0].AffectedOnly || x.Rows[0].VendorList || x.Rows[0].VendorCNA {
		t.Fatalf("a CVE that entered the catalogue later: %+v", x)
	}
	products, err := NewStore(e.db).RangeProducts(t.Context())
	if err != nil || !slices.Contains(products, RangeProduct{Vendor: "quill", Product: "agentflow", Record: true}) {
		t.Errorf("products %+v %v", products, err)
	}
	cves, err := NewStore(e.db).RangeCVEs(t.Context(), []ProductKey{{Vendor: "quill", Product: "agentflow"}})
	if err != nil || !slices.Equal(cves, []string{cve}) {
		t.Errorf("CVEs %v %v", cves, err)
	}
	cat, err := NewStore(e.db).Catalogue(t.Context(), []string{cve})
	if err != nil || cat[cve].RangesFrom != "" || cat[cve].RangesComplete {
		t.Errorf("the catalogue's ranges come from a reading: %+v %v", cat[cve], err)
	}
	b, _, err := NewStore(e.db).Brief(t.Context(), cve)
	if err != nil || b.Reading == nil || len(b.Ranges) != 0 || b.RangesFrom != "" || b.RangesComplete || b.Reading.Ranges[0].Versions != "before 4.0" {
		t.Errorf("brief %+v %+v %v", b.Reading, b.Ranges, err)
	}
	for _, c := range []struct {
		what, origin, end, versionType string
		counts                         bool
	}{
		{"NVD's row", "nvd", "3.0", "", false},
		{"NVD's row with no version", "nvd", "", "", false},
		{"a version of the record's", "cna", "3.0", "", false},
		{"a version of an ADP's", "adp", "3.0", "", false},
		{"a product of the record with no version", "cna", "", "", true},
		{"words kept as the record writes them", "cna", "", "vendor:custom", true},
	} {
		addRow(t, e, cve, c.origin, "other", c.end, c.versionType)
		if got := readingOfCVE(t, e, cve) != nil; got != c.counts {
			t.Errorf("beside %s: counts %v", c.what, got)
		}
		if b, _, err := NewStore(e.db).Brief(t.Context(), cve); err != nil || (b.Reading != nil) != c.counts {
			t.Errorf("the brief beside %s: %+v %v", c.what, b.Reading, err)
		}
		write(t, e.db, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(t.Context(), `DELETE FROM feeds_cve_range`)
			return err
		})
	}
	off := func(q string) {
		write(t, e.db, func(tx *sql.Tx) error { _, err := tx.ExecContext(t.Context(), q); return err })
	}
	off(`UPDATE feeds_source SET enabled = 0 WHERE id = 'cve-readings'`)
	if readingOfCVE(t, e, cve) != nil {
		t.Error("the source is off")
	}
	off(`UPDATE feeds_source SET enabled = 1 WHERE id = 'cve-readings'`)
	off(`UPDATE feeds_cve SET record_at = NULL`)
	if readingOfCVE(t, e, cve) != nil {
		t.Error("the record was not read")
	}
	off(`UPDATE feeds_cve SET record_at = '2026-11-01T00:00:00.000Z'`)
	record := func(state string) {
		t.Helper()
		write(t, e.db, func(tx *sql.Tx) error {
			_, err := writeRecords(context.Background(), tx, []CVERecord{{CVE: cve, State: state}}, recordKeep{have: map[string]bool{cve: true}}, e.clock())
			return err
		})
	}
	record(RecordRejected)
	applied(t, e, r)
	if readingOfCVE(t, e, cve) != nil {
		t.Error("a rejected record keeps its reading")
	}
	record(RecordPublished)
	if readingOfCVE(t, e, cve) == nil {
		t.Error("reading the record again lost the reading")
	}
	if got := applied(t, e); !slices.Equal(got, []string{cve}) || readingOfCVE(t, e, cve) != nil {
		t.Errorf("a CVE no longer in the file: %v", got)
	}
	record(RecordRejected) // read as rejected before its reading arrives
	applied(t, e, r)
	if readingOfCVE(t, e, cve) != nil {
		t.Error("a reading that arrives after its rejected record counts")
	}
}

// The systems an entry is limited to are kept with its ranges, handed to the matcher and named in the brief; a file that changes them
// changes the reading.
func TestReadingSystems(t *testing.T) {
	e := newEnv(t)
	const cve = "CVE-2026-2097"
	catalogueCVE(t, e, cve)
	r := aReading(cve, "Agent Flow", cvereadings.Version{Version: "0", LessThan: "14.7"})
	r.Affected[0].Systems = []string{cvereadings.SystemMacOS}
	applied(t, e, r)
	x := readingOfCVE(t, e, cve)
	if x == nil || len(x.Rows) != 1 || !slices.Equal(x.Rows[0].Systems, []string{"macos"}) || strings.Contains(x.Rows[0].CPE, "macos") {
		t.Fatalf("%+v", x)
	}
	if b, _, err := NewStore(e.db).Brief(t.Context(), cve); err != nil || b.Reading == nil || b.Reading.Ranges[0].Versions != "before 14.7 on macOS" {
		t.Errorf("brief %+v %v", b.Reading, err)
	}
	r.Affected[0].Systems = []string{cvereadings.SystemWindows}
	if got := applied(t, e, r); !slices.Equal(got, []string{cve}) {
		t.Errorf("another system changed %v", got)
	}
}

// A file that lost most of the readings in use is not applied by a scheduled pull, with or without findings on them; a few readings
// going is applied; "Fetch now" applies what was held.
func TestReadingsHeld(t *testing.T) {
	e, o := pullEnv(t)
	e.only(readingsFeedID)
	e.setURL(readingsFeedID, o.url("/cve-readings.json"))
	key, verify := ojSigner(t)
	e.svc.VerifyRelease = verify
	open := map[string]bool{}
	e.svc.OpenCVEs = func(context.Context) (map[string]bool, error) { return open, nil }
	var told []string
	e.svc.Alert = func(_ context.Context, _, _, body string, _ bool) error { told = append(told, body); return nil }
	var data, sig []byte
	o.serve("/cve-readings.json", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(data) })
	o.serve("/cve-readings.json.minisig", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(sig) })
	var all []cvereadings.Reading
	for i := range 40 {
		cve := fmt.Sprintf("CVE-2026-3%03d", i)
		catalogueCVE(t, e, cve)
		all = append(all, aReading(cve, "Agent Flow", cvereadings.Version{Version: "0", LessThan: "4.0"}))
	}
	release := func(version string, now bool, readings []cvereadings.Reading) sourceRow {
		data, sig = readingsSigned(t, key.Sign, version, readings...)
		e.setNow(e.clock().Add(7 * time.Hour))
		if now {
			if c, b := e.fetch(readingsFeedID); c != 200 {
				t.Fatalf("Fetch now: %d %v", c, b)
			}
		} else {
			_ = e.svc.Fetch(t.Context(), readingsFeedID)
		}
		return e.feed(readingsFeedID)
	}
	held := func() int { return rowsOf(t, e.db, "feeds_reading") }
	if got := release("2026.12.28.1", false, all); orEmpty(got.Error) != "" || held() != 40 {
		t.Fatalf("first release: %q, %d readings", orEmpty(got.Error), held())
	}
	if got := release("2026.12.28.2", false, all[:38]); orEmpty(got.Error) != "" || held() != 38 {
		t.Fatalf("two readings gone: %q, %d readings", orEmpty(got.Error), held())
	}
	got := release("2026.12.28.3", false, all[:5])
	if !strings.Contains(orEmpty(got.Error), "no longer reads 33 of the 38 CVE readings in use") || held() != 38 || len(told) != 1 {
		t.Fatalf("most readings gone: %q, %d readings, %d notices", orEmpty(got.Error), held(), len(told))
	}
	// with open findings on them, fewer going is enough
	for _, r := range all[:10] {
		open[r.CVE] = true
	}
	got = release("2026.12.28.4", false, all[3:38])
	if !strings.Contains(orEmpty(got.Error), "would close open findings of 3 CVEs") || held() != 38 {
		t.Fatalf("readings of open findings gone: %q, %d readings", orEmpty(got.Error), held())
	}
	if got = release("2026.12.28.5", true, all[:5]); orEmpty(got.Error) != "" || held() != 5 {
		t.Fatalf("Fetch now: %q, %d readings", orEmpty(got.Error), held())
	}
}

// A product only a reading names is among the catalogue's products, so a program can be tied to it by the box's AI, a person or the
// feed's names; a CVE is counted once on a product a range of it names already, and not at all when its reading is not in use.
func TestReadingProducts(t *testing.T) {
	e := newEnv(t)
	for _, cve := range []string{"CVE-2026-2097", "CVE-2026-2098", "CVE-2026-2099"} {
		catalogueCVE(t, e, cve)
	}
	below := cvereadings.Version{Version: "0", LessThan: "4.0"}
	applied(t, e, aReading("CVE-2026-2097", "Agent Flow", below), aReading("CVE-2026-2098", "Agent Flow", below),
		aReading("CVE-2026-2099", "Ledger", below))
	addRow(t, e, "CVE-2026-2098", "cna", "agentflow", "", "")
	addRow(t, e, "CVE-2026-2099", "nvd", "ledger", "2.0", "")
	ps, err := e.svc.st.CatalogueProducts(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	for _, p := range ps {
		counts[p.Product] += p.CVEs
	}
	if counts["agentflow"] != 2 || counts["ledger"] != 1 {
		t.Fatalf("counts %v of %+v", counts, ps)
	}
}

// MatchReads says whether NVD or the record answer for a CVE, with a stored reading or without one, and whether the readings' source
// is off.
func TestReadingAnswered(t *testing.T) {
	e := newEnv(t)
	const gone, named, quiet = "CVE-2026-2097", "CVE-2026-2098", "CVE-2026-2099"
	for _, cve := range []string{gone, named, quiet} {
		catalogueCVE(t, e, cve)
	}
	addRow(t, e, gone, "nvd", "agentflow", "4.0", "")
	addRow(t, e, named, "cna", "ledger", "", "")
	addRow(t, e, quiet, "cna", "agentflow", "", "")
	applied(t, e, aReading(named, "Agent Flow", cvereadings.Version{Version: "0", LessThan: "4.0"}))
	read := func() map[string]MatchRead {
		m, err := e.svc.st.MatchReads(t.Context(), []string{gone, named, quiet})
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	m := read()
	if !m[gone].Answered || m[quiet].Answered || m[named].Answered || m[named].Reading == nil || m[gone].ReadingOff {
		t.Fatalf("%+v", m)
	}
	write(t, e.db, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(t.Context(), `UPDATE feeds_source SET enabled = 0 WHERE id = 'cve-readings'`)
		return err
	})
	if m = read(); !m[gone].ReadingOff || !m[quiet].ReadingOff || m[named].Reading != nil {
		t.Fatalf("off: %+v", m)
	}
}
