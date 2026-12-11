package feeds

import (
	"archive/zip"
	"bytes"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// osvZip is a zip archive of the given files (name -> body), as OSV.dev serves its all.zip.
func osvZip(t *testing.T, files map[string]string) []byte {
	t.Helper()
	return osvZipAs(t, files, zip.Deflate)
}

// osvZipAs is osvZip with the files compressed by method (zip.Store: as written, so a test can damage one).
func osvZipAs(t *testing.T, files map[string]string, method uint16) []byte {
	t.Helper()
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for _, name := range slices.Sorted(func(yield func(string) bool) {
		for k := range files {
			if !yield(k) {
				return
			}
		}
	}) {
		f, err := w.CreateHeader(&zip.FileHeader{Name: name, Method: method})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write([]byte(files[name])); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// caddyRecords is the trimmed real records of testdata/osvgo (CC BY 4.0, README.md there), by file name.
func caddyRecords(t *testing.T) map[string]string {
	t.Helper()
	names, err := filepath.Glob("testdata/osvgo/G*.json")
	if err != nil || len(names) != 6 {
		t.Fatalf("fixtures %v %v", names, err)
	}
	out := map[string]string{}
	for _, n := range names {
		b, err := os.ReadFile(n) //nolint:gosec // a fixed test fixture
		if err != nil {
			t.Fatal(err)
		}
		out[filepath.Base(n)] = string(b)
	}
	return out
}

// osvAcme is a synthetic OSV record of the Go module example.com/acme (or a path under it): reviewed by its database or not,
// withdrawn or not, with one SEMVER range of the given events ("introduced=0", "fixed=v1.4.2").
func osvAcme(id, cve, module string, reviewed, withdrawn bool, rangeType string, events ...string) string {
	var ev []string
	for _, e := range events {
		k, v, _ := strings.Cut(e, "=")
		ev = append(ev, fmt.Sprintf(`{%q: %q}`, k, v))
	}
	ds := `{"review_status": "UNREVIEWED"}`
	switch {
	case strings.HasPrefix(id, "GHSA-"):
		ds = fmt.Sprintf(`{"github_reviewed": %v}`, reviewed)
	case reviewed:
		ds = `{"review_status": "REVIEWED"}`
	}
	wd := ""
	if withdrawn {
		wd = `"withdrawn": "2026-11-02T00:00:00Z",`
	}
	aliases := "[]"
	if cve != "" {
		aliases = fmt.Sprintf(`[%q]`, cve)
	}
	return fmt.Sprintf(`{"schema_version": "1.6.0", "id": %q, "published": "2026-11-01T10:00:00Z", %s "aliases": %s,
"affected": [{"package": {"ecosystem": "Go", "name": %q}, "ranges": [{"type": %q, "events": [%s]}]}], "database_specific": %s}`,
		id, wd, aliases, module, rangeType, strings.Join(ev, ", "), ds)
}

// The golden case, on the real records of Caddy: GHSA-j8px-rmrx-76h9 and GO-2026-6512 both state Caddy's module fixed in 2.11.4 for
// CVE-2026-92284 and CVE-2026-92700 (and CVE-2026-77281), which the CVE record states only "up to 2.11.3"; GHSA-m675-2p33-xv9g and
// GO-2026-5492 a range from 2.7.0; GHSA-f59h-q822-g45g also names Caddy's v1 module, which line-sources.json does not name (the v2
// module speaks for Caddy 2 only), and agrees with GO-2026-5346 on the v2 module. "introduced 0" of a /v2 module is 2.0.0.
func TestParseOSVGo_Caddy(t *testing.T) {
	t.Parallel()
	cat, err := lineCat()
	if err != nil {
		t.Fatal(err)
	}
	pkgs := cat.osv[osvGoFeedID]
	if pkgs["Go:github.com/caddyserver/caddy/v2"] != "caddyserver|caddy" || cat.sources[osvGoFeedID].Rank != RankReviewedDatabase {
		t.Fatalf("line-sources.json: %v %+v", pkgs, cat.sources[osvGoFeedID])
	}
	sts, st, err := parseOSVGo(bytes.NewReader(osvZip(t, caddyRecords(t))), pkgs)
	if err != nil {
		t.Fatal(err)
	}
	if st.Accepted != 6 || st.Rejected != 0 {
		t.Fatalf("stats %+v", st)
	}
	got := map[string]lineStatement{}
	for _, s := range sts {
		got[s.CVE] = s
	}
	fixed := []lineRow{{Line: "2.0.0", Status: "affected", Introduced: "2.0.0", Fixed: "2.11.4", Explicit: true}}
	for _, tc := range []struct {
		cve, ref, day string
		rows          []lineRow
	}{
		{"CVE-2026-92284", "https://github.com/advisories/GHSA-j8px-rmrx-76h9", "2026-09-18", fixed},
		{"CVE-2026-92700", "https://github.com/advisories/GHSA-j8px-rmrx-76h9", "2026-09-18", fixed},
		{"CVE-2026-77281", "https://github.com/advisories/GHSA-j8px-rmrx-76h9", "2026-09-18", fixed},
		{"CVE-2026-52845", "https://github.com/advisories/GHSA-f59h-q822-g45g", "2026-06-16", fixed},
		{"CVE-2026-45135", "https://github.com/advisories/GHSA-m675-2p33-xv9g", "2026-05-18",
			[]lineRow{{Line: "2.7.0", Status: "affected", Introduced: "2.7.0", Fixed: "2.11.3", Explicit: true}}},
	} {
		s, ok := got[tc.cve]
		if !ok || s.Product != "caddyserver|caddy" || s.Ref != tc.ref || s.StatedAt != tc.day || len(s.Rows) != len(tc.rows) {
			t.Errorf("%s: %+v", tc.cve, s)
			continue
		}
		for i := range tc.rows {
			if !rowEqual(s.Rows[i], tc.rows[i]) {
				t.Errorf("%s row %d = %+v, want %+v", tc.cve, i, s.Rows[i], tc.rows[i])
			}
		}
	}
	if len(sts) != 5 {
		t.Errorf("statements %d, want 5", len(sts))
	}
}

// Only what a database reviewed, of a CVE, and read whole: an unreviewed GitHub advisory or Go entry, a withdrawn record, a malicious
// package's record (MAL, never read) and a record with no CVE state nothing; GitHub and Go stating one package's ranges differently
// drop the CVE (fail closed), and so does a range Vedette does not read (ECOSYSTEM, a pre-release bound, a bound of another major than
// the module path's). Releases lose their "v" and "+incompatible"; a /v3 module's "introduced 0" is 3.0.0, and the product named by
// both modules takes the ranges of each.
func TestParseOSVGo_ReviewedAndWhole(t *testing.T) {
	t.Parallel()
	const acme, acme3 = "example.com/acme", "example.com/acme/v3"
	pkgs := map[string]string{"Go:" + acme: "acme|acme", "Go:" + acme3: "acme|acme"}
	files := map[string]string{
		// read: GitHub and Go agree, written differently ("v", two ranges)
		"GHSA-acme-test-0001.json": strings.Replace(osvAcme("GHSA-acme-test-0001", "CVE-2026-990001", acme, true, false, "SEMVER",
			"introduced=0", "fixed=1.4.2", "introduced=1.5.0", "last_affected=1.5.3"), `"CVE-2026-990001"`, `"CVE-2026-990001", "GO-2026-9901"`, 1),
		"GO-2026-9901.json": osvAcme("GO-2026-9901", "CVE-2026-990001", acme, true, false, "SEMVER",
			"introduced=0", "fixed=v1.4.2", "introduced=v1.5.0", "last_affected=v1.5.3"),
		"GHSA-acme-test-0002.json": osvAcme("GHSA-acme-test-0002", "CVE-2026-990002", acme, false, false, "SEMVER", "introduced=0", "fixed=1.0.1"),
		"GO-2026-9903.json":        osvAcme("GO-2026-9903", "CVE-2026-990003", acme, false, false, "SEMVER", "introduced=0", "fixed=1.0.1"),
		"GHSA-acme-test-0004.json": osvAcme("GHSA-acme-test-0004", "CVE-2026-990004", acme, true, true, "SEMVER", "introduced=0", "fixed=1.0.1"),
		"MAL-2026-9905.json":       osvAcme("MAL-2026-9905", "CVE-2026-990005", acme, true, false, "SEMVER", "introduced=0"),
		"GHSA-acme-test-0006.json": osvAcme("GHSA-acme-test-0006", "CVE-2026-990006", acme, true, false, "SEMVER", "introduced=0", "fixed=1.6.0"),
		"GO-2026-9906.json":        osvAcme("GO-2026-9906", "CVE-2026-990006", acme, true, false, "SEMVER", "introduced=0", "fixed=1.6.1"),
		"GHSA-acme-test-0007.json": osvAcme("GHSA-acme-test-0007", "CVE-2026-990007", acme, true, false, "SEMVER", "introduced=0", "fixed=v2.3.0+incompatible"),
		"GHSA-acme-test-0008.json": osvAcme("GHSA-acme-test-0008", "CVE-2026-990008", acme3, true, false, "SEMVER", "introduced=0", "fixed=v3.1.0"),
		"GO-2026-9908.json":        osvAcme("GO-2026-9908", "CVE-2026-990008", acme, true, false, "SEMVER", "introduced=0", "last_affected=1.9.9"),
		"GHSA-acme-test-0009.json": osvAcme("GHSA-acme-test-0009", "CVE-2026-990009", acme, true, false, "ECOSYSTEM", "introduced=0", "fixed=1.0.1"),
		"GHSA-acme-test-0010.json": osvAcme("GHSA-acme-test-0010", "CVE-2026-990010", acme, true, false, "SEMVER", "introduced=0", "fixed=1.7.0-rc.1"),
		"GHSA-acme-test-0011.json": osvAcme("GHSA-acme-test-0011", "CVE-2026-990011", acme3, true, false, "SEMVER", "introduced=0", "fixed=2.9.0"),
		"GHSA-acme-test-0012.json": osvAcme("GHSA-acme-test-0012", "", acme, true, false, "SEMVER", "introduced=0", "fixed=1.0.1"),
		"GHSA-acme-test-0013.json": osvAcme("GHSA-acme-test-0013", "CVE-2026-990013", "example.com/other", true, false, "SEMVER", "introduced=0", "fixed=1.0.1"),
		"GHSA-acme-test-0014.json": osvAcme("GHSA-acme-test-0014", "CVE-2026-990014", acme, true, false, "SEMVER", "introduced=1.2.0", "fixed=1.1.0"),
	}
	sts, st, err := parseOSVGo(bytes.NewReader(osvZip(t, files)), pkgs)
	if err != nil {
		t.Fatal(err)
	}
	var cves []string
	got := map[string]lineStatement{}
	for _, s := range sts {
		cves, got[s.CVE] = append(cves, s.CVE), s
	}
	if want := []string{"CVE-2026-990001", "CVE-2026-990007", "CVE-2026-990008"}; !slices.Equal(cves, want) {
		t.Fatalf("CVEs %v, want %v (stats %+v)", cves, want, st)
	}
	// read: 0001, 9901, 0006, 9906, 0007, 0008, 9908; rejected: CVE-2026-990006 (disagreement), 0009, 0010, 0011, 0014 (ranges not
	// read); the unreviewed, withdrawn, MAL, no-CVE and other-module records are not counted at all
	if st.Rejected != 5 || st.Accepted != 7 {
		t.Errorf("stats accepted %d rejected %d %+v", st.Accepted, st.Rejected, st.Reasons)
	}
	for _, tc := range []struct {
		cve  string
		rows []lineRow
	}{
		{"CVE-2026-990001", []lineRow{{Line: "0", Status: "affected", Fixed: "1.4.2", Explicit: true},
			{Line: "1.5.0", Status: "affected", Introduced: "1.5.0", LastAffected: "1.5.3", Explicit: true}}},
		{"CVE-2026-990007", []lineRow{{Line: "0", Status: "affected", Fixed: "2.3.0", Explicit: true}}},
		{"CVE-2026-990008", []lineRow{{Line: "0", Status: "affected", LastAffected: "1.9.9", Explicit: true},
			{Line: "3.0.0", Status: "affected", Introduced: "3.0.0", Fixed: "3.1.0", Explicit: true}}},
	} {
		s := got[tc.cve]
		if len(s.Rows) != len(tc.rows) {
			t.Errorf("%s: rows %+v", tc.cve, s.Rows)
			continue
		}
		for i := range tc.rows {
			if !rowEqual(s.Rows[i], tc.rows[i]) {
				t.Errorf("%s row %d = %+v, want %+v", tc.cve, i, s.Rows[i], tc.rows[i])
			}
		}
	}
	if got["CVE-2026-990008"].Ref != "https://github.com/advisories/GHSA-acme-test-0008" {
		t.Errorf("ref %q", got["CVE-2026-990008"].Ref)
	}
}

// The archive fails closed: a cut archive, or one with no GitHub or Go record (a format change), fails the pull; nothing is stored in
// part.
func TestParseOSVGo_ArchiveFailsClosed(t *testing.T) {
	t.Parallel()
	pkgs := map[string]string{"Go:github.com/caddyserver/caddy/v2": "caddyserver|caddy"}
	whole := osvZip(t, caddyRecords(t))
	for name, body := range map[string][]byte{
		"cut":           whole[:len(whole)/2],
		"no record":     osvZip(t, map[string]string{"MAL-2026-1.json": "{}", "notes.txt": "x"}),
		"not a zip":     []byte(`{"id": "GHSA-j8px-rmrx-76h9"}`),
		"damaged entry": bytes.Replace(osvZipAs(t, caddyRecords(t), zip.Store), []byte("caddyserver"), []byte("caddyservex"), 1),
	} {
		if sts, _, err := parseOSVGo(bytes.NewReader(body), pkgs); err == nil {
			t.Errorf("%s: read %d statements", name, len(sts))
		}
	}
}

// A pull stores the statements of the catalogue's CVEs only (INV-34); LineData gives findings the source's rank and how its rows read;
// a second pull of the unchanged archive is conditional (304) and keeps them.
func TestOSVGoPull(t *testing.T) {
	e, o := pullEnv(t)
	e.only(osvGoFeedID)
	e.setURL(osvGoFeedID, o.url("/Go/all.zip"))
	o.body("/Go/all.zip", `"g1"`, string(osvZip(t, caddyRecords(t))))
	write(t, e.db, func(tx *sql.Tx) error {
		for _, c := range []string{"CVE-2026-92284", "CVE-2026-92700", "CVE-2026-45135"} {
			if _, err := tx.ExecContext(t.Context(), `INSERT INTO feeds_cve (cve, published, nvd_status, updated_at) VALUES (?, '2026-09-17T00:00:00.000Z', 'Analyzed', '2026-11-01T00:00:00.000Z')`, c); err != nil {
				return err
			}
		}
		return nil
	})
	if err := e.svc.Fetch(t.Context(), osvGoFeedID); err != nil {
		t.Fatal(err)
	}
	if f := e.feed(osvGoFeedID); f.Status != "ok" {
		t.Fatalf("%+v", f)
	}
	if n := rowsOf(t, e.db, "feeds_line_cve"); n != 3 {
		t.Fatalf("covers %d, want the 3 catalogue CVEs", n)
	}
	rows, covers, _, err := NewStore(e.db).LineData(t.Context(), []string{"CVE-2026-92284"}, e.clock())
	if err != nil {
		t.Fatal(err)
	}
	if len(covers) != 1 || covers[0].Rank != RankReviewedDatabase || covers[0].Listed != ListedOSVRanges || covers[0].Absent != AbsentUnknown ||
		covers[0].Name != "The GitHub and Go advisory databases" || covers[0].Ref != "https://github.com/advisories/GHSA-j8px-rmrx-76h9" {
		t.Errorf("covers %+v", covers)
	}
	if len(rows) != 1 || rows[0].Fixed != "2.11.4" || rows[0].Introduced != "2.0.0" {
		t.Errorf("rows %+v", rows)
	}
	if note := e.shown(osvGoFeedID).Error; note == nil || !strings.Contains(*note, "Reviewed affected ranges of 3 catalogue CVEs") {
		t.Errorf("held note %v", note)
	}
	e.setNow(e.clock().Add(25 * time.Hour))
	if err := e.svc.Fetch(t.Context(), osvGoFeedID); err != nil {
		t.Fatal(err)
	}
	if n := rowsOf(t, e.db, "feeds_line_cve"); n != 3 || o.count("/Go/all.zip") != 2 {
		t.Errorf("after a 304: covers %d, requests %d", n, o.count("/Go/all.zip"))
	}
	if h := o.all(); len(h) != 2 || h[1].header.Get("If-None-Match") != `"g1"` {
		t.Errorf("the second pull is not conditional: %+v", h)
	}
}
