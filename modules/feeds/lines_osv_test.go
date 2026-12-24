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
	if err != nil || len(names) != 10 {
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
// GHSA-qpm3-vr34-h8w8 and GO-2023-1567 fix CVE-2022-28923 in the pre-release 2.5.0-beta.1: for a release, a fix in 2.5.0.
// GHSA-7r4p-vjf4-gxv4 names a package of the module (modules/caddyhttp/reverseproxy), GO-2026-4639 the module: one module, and they
// agree on CVE-2026-30851.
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
	if st.Accepted != 10 || st.Rejected != 0 {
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
		{"CVE-2022-28923", "https://github.com/advisories/GHSA-qpm3-vr34-h8w8", "2023-02-07",
			[]lineRow{{Line: "2.0.0", Status: "affected", Introduced: "2.0.0", Fixed: "2.5.0", Explicit: true}}},
		{"CVE-2026-30851", "https://github.com/advisories/GHSA-7r4p-vjf4-gxv4", "2026-03-06",
			[]lineRow{{Line: "2.10.0", Status: "affected", Introduced: "2.10.0", Fixed: "2.11.2", Explicit: true}}},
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
	if len(sts) != 7 {
		t.Errorf("statements %d, want 7", len(sts))
	}
}

// Only what a database reviewed, of a CVE, and read whole: an unreviewed GitHub advisory or Go entry, a withdrawn record, a malicious
// package's record (MAL, never read) and a record with no CVE state nothing. GitHub and Go stating the module's ranges differently
// (a package under the module's path is the module) leave the union of their ranges as affected-only rows (explicit false); a range
// Vedette does not read (ECOSYSTEM, a last affected pre-release, a bound of another major than the module path's, a range that ends
// before it starts) or a record that does not decode drops the CVE, whatever the other database states. Releases lose their "v",
// "+incompatible" and a pre-release ("fixed 1.7.0-rc.1" is a fix in 1.7.0); a /v3 module (another product here) has its own
// releases, "introduced 0" its 3.0.0.
func TestParseOSVGo_ReviewedAndWhole(t *testing.T) {
	t.Parallel()
	const acme, acme3 = "example.com/acme", "example.com/acme/v3"
	pkgs := map[string]string{"Go:" + acme: "acme|acme", "Go:" + acme3: "acme3|acme3"}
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
		// GitHub and Go disagree on the fix: what either calls affected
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
		// a package under the module (GitHub) against the module (Go): one module, and they disagree
		"GHSA-acme-test-0017.json": osvAcme("GHSA-acme-test-0017", "CVE-2026-990017", acme+"/internal/proxy", true, false, "SEMVER", "introduced=0", "fixed=1.8.1"),
		"GO-2026-9917.json":        osvAcme("GO-2026-9917", "CVE-2026-990017", acme, true, false, "SEMVER", "introduced=0", "fixed=1.8.0"),
		// a last affected pre-release: no release is named the last affected one
		"GHSA-acme-test-0018.json": osvAcme("GHSA-acme-test-0018", "CVE-2026-990018", acme, true, false, "SEMVER", "introduced=0", "last_affected=1.9.0-beta.2"),
		// a record that does not decode drops what the other database states of its CVE
		"GHSA-acme-test-0015.json": osvAcme("GHSA-acme-test-0015", "CVE-2026-990015", acme, true, false, "SEMVER", "introduced=0", "fixed=1.0.1"),
		"GO-2026-9915.json": `{"id": "GO-2026-9915", "aliases": ["CVE-2026-990015"], "affected": [{"package": {"ecosystem": "Go", "name": "example.com/acme"},
"ranges": "not a list"}], "database_specific": {"review_status": "REVIEWED"}}`,
		"GHSA-acme-test-0016.json": osvAcme("GHSA-acme-test-0016", "CVE-2026-990016", acme, true, false, "SEMVER", "introduced=0", "fixed=1.0.1"),
		"GO-2026-9916.json":        `{"id": "GO-2026-9916", "aliases": ["CVE-2026-990016"], "affected": [`,
	}
	sts, st, err := parseOSVGo(bytes.NewReader(osvZip(t, files)), pkgs)
	if err != nil {
		t.Fatal(err)
	}
	type key struct{ cve, product string }
	got := map[key]lineStatement{}
	var keys []key
	for _, s := range sts {
		k := key{s.CVE, s.Product}
		got[k], keys = s, append(keys, k)
	}
	want := []key{{"CVE-2026-990001", "acme|acme"}, {"CVE-2026-990006", "acme|acme"}, {"CVE-2026-990007", "acme|acme"},
		{"CVE-2026-990008", "acme|acme"}, {"CVE-2026-990008", "acme3|acme3"}, {"CVE-2026-990010", "acme|acme"}, {"CVE-2026-990017", "acme|acme"}}
	if !slices.Equal(keys, want) {
		t.Fatalf("statements %v, want %v (stats %+v)", keys, want, st)
	}
	// read: 0001, 9901, 0006, 9906, 0007, 0008, 9908, 0010, 0015, 0016, 0017, 9917; rejected: 0009, 0011, 0014, 0018 (ranges not read),
	// 9915 and 9916 (do not decode), and CVE-2026-990015 and CVE-2026-990016 (not whole); the unreviewed, withdrawn, MAL, no-CVE and
	// other-module records are not counted at all
	if st.Accepted != 12 || st.Rejected != 8 {
		t.Errorf("stats accepted %d rejected %d %+v", st.Accepted, st.Rejected, st.Reasons)
	}
	for _, tc := range []struct {
		k    key
		rows []lineRow
	}{
		{key{"CVE-2026-990001", "acme|acme"}, []lineRow{{Line: "0", Status: "affected", Fixed: "1.4.2", Explicit: true},
			{Line: "1.5.0", Status: "affected", Introduced: "1.5.0", LastAffected: "1.5.3", Explicit: true}}},
		{key{"CVE-2026-990006", "acme|acme"}, []lineRow{{Line: "0", Status: "affected", Fixed: "1.6.1"}}},
		{key{"CVE-2026-990007", "acme|acme"}, []lineRow{{Line: "0", Status: "affected", Fixed: "2.3.0", Explicit: true}}},
		{key{"CVE-2026-990008", "acme|acme"}, []lineRow{{Line: "0", Status: "affected", LastAffected: "1.9.9", Explicit: true}}},
		{key{"CVE-2026-990008", "acme3|acme3"}, []lineRow{{Line: "3.0.0", Status: "affected", Introduced: "3.0.0", Fixed: "3.1.0", Explicit: true}}},
		{key{"CVE-2026-990010", "acme|acme"}, []lineRow{{Line: "0", Status: "affected", Fixed: "1.7.0", Explicit: true}}},
		{key{"CVE-2026-990017", "acme|acme"}, []lineRow{{Line: "0", Status: "affected", Fixed: "1.8.1"}}},
	} {
		s := got[tc.k]
		if len(s.Rows) != len(tc.rows) {
			t.Errorf("%v: rows %+v", tc.k, s.Rows)
			continue
		}
		for i := range tc.rows {
			if !rowEqual(s.Rows[i], tc.rows[i]) {
				t.Errorf("%v row %d = %+v, want %+v", tc.k, i, s.Rows[i], tc.rows[i])
			}
		}
	}
	if r := got[key{"CVE-2026-990008", "acme3|acme3"}].Ref; r != "https://github.com/advisories/GHSA-acme-test-0008" {
		t.Errorf("ref %q", r)
	}
}

// The union of what GitHub and Go call affected (osvUnion): overlapping or touching ranges merge, the later end wins, an open range
// absorbs what follows, and at one end the included one wins.
func TestOSVUnion(t *testing.T) {
	t.Parallel()
	got := osvUnion([]osvSpan{{lo: "1.5.0", hi: "1.5.3", incl: true}, {hi: "1.4.2"}, {hi: "1.4.0"}, {lo: "1.5.3", hi: "1.5.3"},
		{lo: "2.0.0", hi: "2.1.0"}, {lo: "2.1.0"}, {lo: "3.0.0", hi: "3.2.0"}})
	want := []osvSpan{{hi: "1.4.2"}, {lo: "1.5.0", hi: "1.5.3", incl: true}, {lo: "2.0.0"}}
	if !slices.Equal(got, want) {
		t.Errorf("union %+v, want %+v", got, want)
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

// A pull stores the statements of the catalogue's CVEs only (INV-34); LineData gives findings the source's rank and how its rows read.
// The next pull of the unchanged archive is conditional (304) and applies what it read again, so a CVE that entered the catalogue
// since is stored. With no device running a product it is read for, nothing is fetched and the Feeds page says why.
func TestOSVGoPull(t *testing.T) {
	e, o := pullEnv(t)
	e.only(osvGoFeedID)
	e.setURL(osvGoFeedID, o.url("/Go/all.zip"))
	o.body("/Go/all.zip", `"g1"`, string(osvZip(t, caddyRecords(t))))
	e.inv.mu.Lock()
	e.inv.matches = map[string][]MatchedAsset{"caddyserver|caddy": {{ID: "web", IP: "10.0.0.8", Display: "Caddy", How: HaveYes}}}
	e.inv.mu.Unlock()
	catalogue := func(cves ...string) {
		write(t, e.db, func(tx *sql.Tx) error {
			for _, c := range cves {
				if _, err := tx.ExecContext(t.Context(), `INSERT INTO feeds_cve (cve, published, nvd_status, updated_at) VALUES (?, '2026-09-17T00:00:00.000Z', 'Analyzed', '2026-11-01T00:00:00.000Z')`, c); err != nil {
					return err
				}
			}
			return nil
		})
	}
	catalogue("CVE-2026-92284", "CVE-2026-92700", "CVE-2026-45135")
	if err := e.svc.Fetch(t.Context(), osvGoFeedID); err != nil {
		t.Fatal(err)
	}
	if f := e.feed(osvGoFeedID); f.Status != "ok" {
		t.Fatalf("%+v", f)
	}
	if n := catalogueCovers(t, e.db); n != 3 {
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
	stored := rowsOf(t, e.db, "feeds_line_cve")
	catalogue("CVE-2026-52845") // entered the catalogue since: its statement is stored already
	e.setNow(e.clock().Add(25 * time.Hour))
	if err := e.svc.Fetch(t.Context(), osvGoFeedID); err != nil {
		t.Fatal(err)
	}
	if n := catalogueCovers(t, e.db); n != 4 || rowsOf(t, e.db, "feeds_line_cve") != stored || o.count("/Go/all.zip") != 2 {
		t.Errorf("after a 304: covers %d, requests %d", n, o.count("/Go/all.zip"))
	}
	if h := o.all(); len(h) != 2 || h[1].header.Get("If-None-Match") != `"g1"` {
		t.Errorf("the second pull is not conditional: %+v", h)
	}
	// no device runs Caddy: nothing is fetched, the rows stay, the Feeds page says why
	e.inv.mu.Lock()
	e.inv.matches = map[string][]MatchedAsset{}
	e.inv.mu.Unlock()
	e.setNow(e.clock().Add(25 * time.Hour))
	if err := e.svc.Fetch(t.Context(), osvGoFeedID); err != nil {
		t.Fatal(err)
	}
	if note := e.shown(osvGoFeedID).Error; o.count("/Go/all.zip") != 2 || rowsOf(t, e.db, "feeds_line_cve") != stored || note == nil ||
		!strings.Contains(*note, "Not updated: no device runs Caddy now.") {
		t.Errorf("no Caddy device: %d requests, note %v", o.count("/Go/all.zip"), *note)
	}
}

// A record the reader would leave unread (two files of one name, a file past 1 MiB) may state a CVE the other database alone would then
// decide, and its CVEs are not known unread: the pull fails and keeps what is stored.
func TestParseOSVGo_UnreadFileFailsThePull(t *testing.T) {
	t.Parallel()
	pkgs := map[string]string{"Go:example.com/acme": "acme|acme"}
	rec := osvAcme("GHSA-acme-test-0001", "CVE-2026-990001", "example.com/acme", true, false, "SEMVER", "introduced=0", "fixed=1.4.2")
	var two bytes.Buffer
	w := zip.NewWriter(&two)
	for range 2 {
		f, err := w.Create("GHSA-acme-test-0001.json")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = f.Write([]byte(rec))
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	big := strings.Replace(rec, `"published"`, `"details": "`+strings.Repeat("x", 1<<20)+`", "published"`, 1)
	for name, body := range map[string][]byte{
		"two files of one name": two.Bytes(),
		"a file past 1 MiB":     osvZip(t, map[string]string{"GHSA-acme-test-0002.json": big, "GO-2026-9901.json": rec}),
	} {
		if sts, _, err := parseOSVGo(bytes.NewReader(body), pkgs); err == nil {
			t.Errorf("%s: read %d statements", name, len(sts))
		}
	}
}

// A package under a module's path is the module, never another major version's module; Go has no "/v1" suffix, so a "v1" directory
// is a package of the module.
func TestOSVModuleOf(t *testing.T) {
	t.Parallel()
	pkgs := map[string]string{"Go:example.com/acme": "acme|acme", "Go:example.com/acme/v3": "acme3|acme3"}
	for name, want := range map[string]string{
		"example.com/acme": "Go:example.com/acme", "example.com/acme/internal/proxy": "Go:example.com/acme",
		"example.com/acme/v1/api": "Go:example.com/acme", "example.com/acme/v2": "", "example.com/acme/v3/cmd": "Go:example.com/acme/v3",
		"example.com/acme/v12/x": "", "example.com/acmex": "",
	} {
		if got, _ := osvModuleOf(pkgs, "Go", name); got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
}
