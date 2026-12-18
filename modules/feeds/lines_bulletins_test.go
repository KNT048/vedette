package feeds

import (
	"bytes"
	"database/sql"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/bulletinfacts"
	"github.com/knt048/vedette/core/openjdkfacts"
)

const (
	routerOSKey  = "mikrotik|routeros" //nolint:misspell // RouterOS is the product name
	bulletinCVEA = "CVE-2026-31431"    // RouterOS 7.25's changelog fixes it; no page of another line names it
	bulletinCVEB = "CVE-2026-67276"    // fixed in 6.49.21, 7.23.4 and 7.24.2
)

func bfact(source, url, date, cve, product, fixed, from string) bulletinfacts.Fact {
	return bulletinfacts.Fact{Source: source, URL: url, Date: date, CVE: cve, Product: product, Fixed: fixed, From: from}
}

func changelog(v string) string { return "https://upgrade.mikrotik.com/routeros/" + v + "/CHANGELOG" }

// bFacts is a facts file of made-up statements about RouterOS (and one of another product), in the file's order.
func bFacts(version string) bulletinfacts.Facts {
	facts := []bulletinfacts.Fact{
		bfact("mikrotik-changelog", changelog("7.25"), "2026-11-02", bulletinCVEA, routerOSKey, "7.25", ""),
		bfact("mikrotik-changelog", changelog("6.49.21"), "2026-10-20", bulletinCVEB, routerOSKey, "6.49.21", ""),
		bfact("mikrotik-changelog", changelog("7.23.4"), "2026-10-21", bulletinCVEB, routerOSKey, "7.23.4", "7.23.1"),
		bfact("mikrotik-notices", "https://mikrotik.com/supportsec/cve-2026-67276", "2026-10-25", bulletinCVEB, routerOSKey, "7.24.2", ""),
		bfact("mikrotik-changelog", changelog("7.24.2"), "2026-10-22", bulletinCVEB, routerOSKey, "7.24.2", ""),
		bfact("example-notices", "https://example.com/advisory/1", "2026-10-01", bulletinCVEB, "example|other os", "1.2.3", ""),
	}
	slices.SortFunc(facts, bulletinfacts.Compare)
	return bulletinfacts.Facts{Schema: bulletinfacts.Schema, Version: version, Facts: facts}
}

func bulletinRowsByLine(s lineStatement) map[string]lineRow {
	out := map[string]lineRow{}
	for _, r := range s.Rows {
		out[r.Line] = r
	}
	return out
}

// Per CVE one statement linking its newest page; per fact one affected row on the release line of its fix, From only on that line
// and before the fix; no row on a line no fact names, never a not-affected row.
func TestBulletinStatements(t *testing.T) {
	t.Parallel()
	tl := newTally()
	sts := bulletinStatements(bFacts("2026.12.19.1"), routerOSKey, "major.minor", tl)
	if len(sts) != 2 || tl.Accepted != 2 || tl.Rejected != 0 {
		t.Fatalf("%d statements, tally %+v", len(sts), tl.Stats)
	}
	got := map[string]lineStatement{}
	for _, s := range sts {
		got[s.CVE] = s
		if s.Product != routerOSKey {
			t.Errorf("%s: product %q", s.CVE, s.Product)
		}
		for _, r := range s.Rows {
			if r.Status != "affected" || !r.Explicit || r.Fixed == "" || r.LastAffected != "" {
				t.Errorf("%s: row %+v, want only explicit affected rows with a fix", s.CVE, r)
			}
		}
	}
	a := got[bulletinCVEA]
	if want := []lineRow{{Line: "7.25", Status: "affected", Fixed: "7.25", Explicit: true}}; !slices.EqualFunc(a.Rows, want, sameLineRow) ||
		a.Ref != changelog("7.25") || a.StatedAt != "2026-11-02" {
		t.Errorf("fixed in 7.25 only: %+v, want one row of line 7.25 and none of 7.24 or older", a)
	}
	b := got[bulletinCVEB]
	if b.Ref != "https://mikrotik.com/supportsec/cve-2026-67276" || b.StatedAt != "2026-10-25" {
		t.Errorf("the statement links %s of %s, want the newest page", b.Ref, b.StatedAt)
	}
	want := map[string]lineRow{
		"6.49": {Line: "6.49", Status: "affected", Fixed: "6.49.21", Explicit: true},
		"7.23": {Line: "7.23", Status: "affected", Introduced: "7.23.1", Fixed: "7.23.4", Explicit: true},
		"7.24": {Line: "7.24", Status: "affected", Fixed: "7.24.2", Explicit: true}, // two pages state it: one row
	}
	if rl := bulletinRowsByLine(b); len(rl) != len(want) || len(b.Rows) != len(want) {
		t.Errorf("rows %+v, want %+v", b.Rows, want)
	} else {
		for l, w := range want {
			if !sameLineRow(rl[l], w) {
				t.Errorf("line %s: %+v, want %+v", l, rl[l], w)
			}
		}
	}
}

// A From that is not a release of the fix's line before the fix is not used; a Fixed that does not read as a release of the product is
// left out and counted; of two fixes on one line the lower is kept; a product with no line rule and no trains gets nothing.
func TestBulletinStatements_WhatIsLeftOut(t *testing.T) {
	t.Parallel()
	f := bulletinfacts.Facts{Schema: bulletinfacts.Schema, Version: "2026.12.19.1", Facts: []bulletinfacts.Fact{
		bfact("mikrotik-changelog", changelog("7.23.5"), "2026-10-30", bulletinCVEB, routerOSKey, "7.23.5", ""),
		bfact("mikrotik-changelog", changelog("7.23.4"), "2026-10-21", bulletinCVEB, routerOSKey, "7.23.4", "7.23.4.1"), // From past Fixed
		bfact("mikrotik-changelog", changelog("7.24.2"), "2026-10-22", bulletinCVEB, routerOSKey, "7.24.2", "7.23.1"),   // From on another line
		bfact("mikrotik-changelog", changelog("6.49.21"), "2026-10-20", bulletinCVEB, routerOSKey, "6.49.21", "6.49.21.1"),
		bfact("mikrotik-changelog", changelog("7.26beta5"), "2026-11-20", bulletinCVEB, routerOSKey, "7.26beta5", ""), // a pre-release
		bfact("mikrotik-changelog", changelog("7"), "2026-11-20", "CVE-2026-67277", routerOSKey, "7", ""),             // no line
	}}
	slices.SortFunc(f.Facts, bulletinfacts.Compare)
	tl := newTally()
	sts := bulletinStatements(f, routerOSKey, "major.minor", tl)
	if len(sts) != 1 || tl.Accepted != 1 || tl.Rejected != 2 {
		t.Fatalf("%+v, tally %+v", sts, tl.Stats)
	}
	rl := bulletinRowsByLine(sts[0])
	if r := rl["7.23"]; r.Fixed != "7.23.4" || r.Introduced != "" {
		t.Errorf("7.23: %+v, want the lower fix 7.23.4 and no From (7.23.4.1 is past it)", r)
	}
	if r := rl["7.24"]; r.Fixed != "7.24.2" || r.Introduced != "" {
		t.Errorf("7.24: %+v, want no From (7.23.1 is of another line)", r)
	}
	if r := rl["6.49"]; r.Fixed != "6.49.21" || r.Introduced != "" {
		t.Errorf("6.49: %+v", r)
	}
	if _, ok := rl["7.26"]; ok || len(rl) != 3 {
		t.Errorf("rows %+v: a pre-release is no fixed release", sts[0].Rows)
	}
	if sts := bulletinStatements(bFacts("2026.12.19.1"), routerOSKey, "", newTally()); len(sts) != 0 {
		t.Errorf("no line rule: %+v", sts)
	}
	if sts := bulletinStatements(bFacts("2026.12.19.1"), "no|such product", "major.minor", newTally()); len(sts) != 0 {
		t.Errorf("a product the catalogue does not know: %+v", sts)
	}
}

func bSigned(t *testing.T, sign func([]byte) []byte, f bulletinfacts.Facts) (data, sig []byte) {
	t.Helper()
	data, err := bulletinfacts.Encode(f)
	if err != nil {
		t.Fatal(err)
	}
	stmt, err := bulletinfacts.Statement(f.Version, data)
	if err != nil {
		t.Fatal(err)
	}
	return data, sign(stmt)
}

// The box reads the facts only with a signature of the release keys over their statement, refuses an older version than it applied,
// a file too large or not well formed, keeps what it stored whenever it refuses, and fetches nothing while no device runs RouterOS.
// What it stores is a raise-only source whose line rule is major.minor.
func TestBulletinLinesPull(t *testing.T) {
	e, o := pullEnv(t)
	e.only(bulletinsFeedID)
	e.setURL(bulletinsFeedID, o.url("/bulletins.json"))
	key, verify := ojSigner(t)
	e.svc.VerifyRelease = verify
	e.inv.mu.Lock()
	e.inv.matches = map[string][]MatchedAsset{routerOSKey: {{ID: "gw", IP: "10.0.0.1", Display: "MikroTik RouterOS", How: HaveYes}}}
	e.inv.mu.Unlock()
	write(t, e.db, func(tx *sql.Tx) error {
		for _, c := range []string{bulletinCVEA, bulletinCVEB} {
			if _, err := tx.ExecContext(t.Context(), `INSERT INTO feeds_cve (cve, published, nvd_status, updated_at) VALUES (?, '2026-10-01T00:00:00.000Z', 'Analyzed', '2026-11-20T00:00:00.000Z')`, c); err != nil {
				return err
			}
		}
		return nil
	})
	var data, sig []byte
	o.serve("/bulletins.json", func(w http.ResponseWriter, r *http.Request) {
		if data == nil {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(data)
	})
	o.serve("/bulletins.json.minisig", func(w http.ResponseWriter, r *http.Request) {
		if sig == nil {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(sig)
	})
	pull := func() sourceRow {
		t.Helper()
		e.setNow(e.clock().Add(7 * time.Hour))
		_ = e.svc.Fetch(t.Context(), bulletinsFeedID)
		return e.feed(bulletinsFeedID)
	}
	if f := pull(); f.Status != "ok" || orEmpty(f.CatalogVersion) != "" || orEmpty(f.Error) != bulletinsUnpublished {
		t.Fatalf("no facts published yet: %+v %v", f, orEmpty(f.Error))
	}
	data, sig = bSigned(t, key.Sign, bFacts("2026.12.19.2"))
	if f := pull(); f.Status != "ok" || orEmpty(f.CatalogVersion) != "2026.12.19.2" {
		t.Fatalf("%+v %v", f, orEmpty(f.Error))
	}
	rows, covers, _, err := NewStore(e.db).LineData(t.Context(), []string{bulletinCVEB}, e.clock())
	if err != nil {
		t.Fatal(err)
	}
	if len(covers) != 1 || !covers[0].RaiseOnly || covers[0].Line != "major.minor" || covers[0].Listed != ListedSemverRange || covers[0].Absent != AbsentUnknown ||
		covers[0].Rank != RankVendor || covers[0].Product != routerOSKey || covers[0].Ref != "https://mikrotik.com/supportsec/cve-2026-67276" ||
		covers[0].StatedAt.Format(time.DateOnly) != "2026-10-25" || !strings.HasPrefix(covers[0].Name, "The device's maker") {
		t.Errorf("covers %+v", covers)
	}
	if len(rows) != 3 {
		t.Errorf("rows %+v", rows)
	}
	for _, r := range rows {
		if r.Status != "affected" {
			t.Errorf("row %+v: only affected rows", r)
		}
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
		if v := orEmpty(e.feed(bulletinsFeedID).CatalogVersion); v != "2026.12.19.2" {
			t.Errorf("%s: the applied version moved to %s", what, v)
		}
	}
	newer := bFacts("2026.12.20.1")
	newer.Facts = slices.DeleteFunc(newer.Facts, func(x bulletinfacts.Fact) bool { return x.Fixed == "6.49.21" }) // fewer rows: a refused file would show
	good, goodSig := bSigned(t, key.Sign, newer)

	other, _ := ojSigner(t)
	_, sig = bSigned(t, other.Sign, newer)
	data = good
	refused("another key", "does not verify with the release keys")

	data, sig = good, nil
	refused("no signature", "have no signature")

	stmt, _ := openjdkfacts.Statement(newer.Version, good) // another facts file's header over the same bytes
	data, sig = good, key.Sign(stmt)
	refused("another statement header", "does not verify")

	data, sig = bytes.Replace(good, []byte("7.23.4"), []byte("7.23.5"), 1), goodSig
	refused("a byte changed after signing", "does not verify")

	data, sig = bSigned(t, key.Sign, bFacts("2026.12.18.9"))
	refused("an older version", "older than the ones already applied (2026.12.19.2)")

	data, sig = bSigned(t, key.Sign, bFacts("2026.12.20.2"))
	data = append(data[:len(data)-1], bytes.Repeat([]byte(" "), bulletinfacts.MaxBytes)...)
	refused("too large", "larger")

	unknown := bytes.Replace(good, []byte(`"schema"`), []byte(`"note": "x", "schema"`), 1)
	s2, _ := bulletinfacts.Statement(bulletinfacts.VersionOf(unknown), unknown)
	data, sig = unknown, key.Sign(s2)
	refused("an unknown field, signed", "not well formed")

	e.svc.VerifyRelease = nil
	data, sig = good, goodSig
	refused("no release keys", "no release keys")
	e.svc.VerifyRelease = verify

	data, sig = nil, nil // once facts were applied, a latest release without them is a fault, not "not published yet"
	if f := pull(); f.Status == "ok" || orEmpty(f.CatalogVersion) != "2026.12.19.2" {
		t.Fatalf("facts gone after a version was applied: %+v %v", f, orEmpty(f.Error))
	}
	data, sig = good, goodSig
	if f := pull(); f.Status != "ok" || orEmpty(f.CatalogVersion) != "2026.12.20.1" || rowsOf(t, e.db, "feeds_line_status") >= stored {
		t.Fatalf("the newer file: %+v, %d rows", f, rowsOf(t, e.db, "feeds_line_status"))
	}

	e.inv.mu.Lock()
	e.inv.matches = map[string][]MatchedAsset{}
	e.inv.mu.Unlock()
	before := o.count("/bulletins.json")
	pull()
	if note := e.shown(bulletinsFeedID).Error; o.count("/bulletins.json") != before || note == nil || !strings.Contains(*note, "Not updated: no device runs MikroTik RouterOS now.") {
		t.Errorf("no RouterOS device: %d requests, note %v", o.count("/bulletins.json")-before, note)
	}
}
