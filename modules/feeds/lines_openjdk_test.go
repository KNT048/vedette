package feeds

import (
	"bytes"
	"database/sql"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/communityfeed"
	"github.com/knt048/vedette/core/openjdkfacts"
	"github.com/knt048/vedette/internal/release"
	"github.com/knt048/vedette/internal/release/releasetest"
)

// ojFacts is a facts file of two made-up advisories: an old one of trains 8 and 11, and an out-of-band one with five-number releases.
func ojFacts(version string) openjdkfacts.Facts {
	return openjdkfacts.Facts{Schema: openjdkfacts.Schema, Version: version, Advisories: []openjdkfacts.Advisory{
		{Date: "2025-01-21", Trains: map[string]string{"8": "8u431", "11": "11.0.25"}, CVEs: []openjdkfacts.CVE{{CVE: "CVE-2025-91001", Affected: []string{"8"}}}},
		{Date: "2026-11-17", Trains: map[string]string{"8": "8u512", "17": "17.0.21.0.3", "21": "21.0.13.0.3"},
			CVEs: []openjdkfacts.CVE{{CVE: "CVE-2026-91001", Affected: []string{"8", "17"}}, {CVE: "CVE-2026-91002", Affected: []string{"21"}}}},
	}}
}

func TestOpenJDKStatements(t *testing.T) {
	t.Parallel()
	tl := newTally()
	sts := openjdkStatements(ojFacts("2026.12.14.1"), "oracle|java se", []string{"Temurin", "Zulu"}, tl)
	if len(sts) != 3 || tl.Accepted != 3 || tl.Rejected != 0 {
		t.Fatalf("%d statements, tally %+v", len(sts), tl.Stats)
	}
	got := map[string]lineStatement{}
	for _, s := range sts {
		got[s.CVE] = s
	}
	s := got["CVE-2026-91001"]
	if s.Ref != "https://openjdk.org/groups/vulnerability/advisories/2026-11-17" || s.StatedAt != "2026-11-17" || s.Product != "oracle|java se" ||
		!slices.Equal(s.OnlyBuilds, []string{"Temurin", "Zulu"}) {
		t.Errorf("statement %+v", s)
	}
	want := []lineRow{{Line: "8", Status: "affected", LastAffected: "1.8.0_512", Explicit: true}, {Line: "17", Status: "affected", LastAffected: "17.0.21.0.3", Explicit: true},
		{Line: "21", Status: "unaffected", Explicit: true}}
	if !slices.EqualFunc(s.Rows, want, sameLineRow) {
		t.Errorf("rows %+v, want %+v", s.Rows, want)
	}
	// 11 is named by the older advisory only: the newer one says nothing of it
	if old := got["CVE-2025-91001"]; len(old.Rows) != 2 || old.Rows[1].Line != "11" || old.Rows[1].Status != "unaffected" {
		t.Errorf("old rows %+v", old.Rows)
	}
	// a train whose release is of another line, or one the scheme does not read, gives no row
	bad := ojFacts("2026.12.14.1")
	bad.Advisories[1].Trains["17"] = "21.0.1"
	bad.Advisories[1].Trains["9"] = "9u1"
	bad.Advisories[1].CVEs[0].Affected = []string{"8", "9", "17"}
	tl = newTally()
	sts = openjdkStatements(bad, "oracle|java se", nil, tl)
	if tl.Rejected != 2 {
		t.Errorf("rejected %d, want 2", tl.Rejected)
	}
	for _, s := range sts {
		for _, r := range s.Rows {
			if r.Line == "17" || r.Line == "9" {
				t.Errorf("%s has a row of line %s", s.CVE, r.Line)
			}
		}
	}
}

// ojSigner is a throwaway pair of release keys and the verify function the box gets from wiring.
func ojSigner(t *testing.T) (*releasetest.Minisign, func(msg, sig []byte) error) {
	t.Helper()
	active, backup := releasetest.NewMinisign(t), releasetest.NewMinisign(t)
	trust, err := release.NewTrust(active.PubLine(), backup.PubLine(), releasetest.NewCosign(t).PubPEM(t))
	if err != nil {
		t.Fatal(err)
	}
	return active, func(msg, sig []byte) error { return release.VerifyContent(msg, sig, trust) }
}

func ojSigned(t *testing.T, k *releasetest.Minisign, f openjdkfacts.Facts) (data, sig []byte) {
	t.Helper()
	data, err := openjdkfacts.Encode(f)
	if err != nil {
		t.Fatal(err)
	}
	stmt, err := openjdkfacts.Statement(f.Version, data)
	if err != nil {
		t.Fatal(err)
	}
	return data, k.Sign(stmt)
}

// The box reads the facts only with a signature of the release keys over their statement, refuses an older version than it applied,
// a file too large or not well formed, and keeps what it stored whenever it refuses.
func TestOpenJDKLinesPull(t *testing.T) {
	e, o := pullEnv(t)
	e.only(openjdkFeedID)
	e.setURL(openjdkFeedID, o.url("/openjdk.json"))
	key, verify := ojSigner(t)
	e.svc.VerifyRelease = verify
	e.inv.mu.Lock()
	e.inv.matches = map[string][]MatchedAsset{"oracle|java se": {{ID: "app", IP: "10.0.0.9", Display: "Java", How: HaveYes}}}
	e.inv.mu.Unlock()
	write(t, e.db, func(tx *sql.Tx) error {
		for _, c := range []string{"CVE-2025-91001", "CVE-2026-91001", "CVE-2026-91002"} {
			if _, err := tx.ExecContext(t.Context(), `INSERT INTO feeds_cve (cve, published, nvd_status, updated_at) VALUES (?, '2026-10-01T00:00:00.000Z', 'Analyzed', '2026-11-20T00:00:00.000Z')`, c); err != nil {
				return err
			}
		}
		return nil
	})
	var data, sig []byte
	o.serve("/openjdk.json", func(w http.ResponseWriter, r *http.Request) {
		if data == nil {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(data)
	})
	o.serve("/openjdk.json.minisig", func(w http.ResponseWriter, r *http.Request) {
		if sig == nil {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(sig)
	})
	pull := func() sourceRow {
		t.Helper()
		e.setNow(e.clock().Add(7 * time.Hour))
		_ = e.svc.Fetch(t.Context(), openjdkFeedID)
		return e.feed(openjdkFeedID)
	}
	// before the first release that carries the facts: not a fault, nothing stored
	if f := pull(); f.Status != "ok" || orEmpty(f.CatalogVersion) != "" || orEmpty(f.Error) != openjdkUnpublished { // an ok pull's note
		t.Fatalf("no facts published yet: %+v %v", f, orEmpty(f.Error))
	}
	data, sig = ojSigned(t, key, ojFacts("2026.12.14.2"))
	if f := pull(); f.Status != "ok" || orEmpty(f.CatalogVersion) != "2026.12.14.2" {
		t.Fatalf("%+v %v", f, orEmpty(f.Error))
	}
	rows, covers, _, err := NewStore(e.db).LineData(t.Context(), []string{"CVE-2026-91001"}, e.clock())
	if err != nil {
		t.Fatal(err)
	}
	if len(covers) != 1 || covers[0].Name != "The OpenJDK Vulnerability Group" || covers[0].Rank != RankVendor || covers[0].Absent != AbsentUnknown ||
		covers[0].Listed != ListedLastAffected || covers[0].Ref != "https://openjdk.org/groups/vulnerability/advisories/2026-11-17" ||
		slices.Contains(covers[0].Builds, "Corretto") || !slices.Contains(covers[0].OnlyBuilds, "Corretto") || slices.Contains(covers[0].OnlyBuilds, "Oracle") ||
		!slices.Contains(covers[0].Builds, "Temurin") || covers[0].StatedAt.Format(time.DateOnly) != "2026-11-17" ||
		len(covers[0].Parts)+len(covers[0].AbsentFrom) != 0 { // limited to builds, in no part: never "in nothing any build ships"
		t.Errorf("covers %+v", covers)
	}
	if len(rows) != 3 {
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
		if v := orEmpty(e.feed(openjdkFeedID).CatalogVersion); v != "2026.12.14.2" {
			t.Errorf("%s: the applied version moved to %s", what, v)
		}
	}
	newer := ojFacts("2026.12.15.1")
	newer.Advisories[1].CVEs = newer.Advisories[1].CVEs[:1] // fewer rows: a refused file would show
	good, goodSig := ojSigned(t, key, newer)

	other, _ := ojSigner(t)
	_, sig = ojSigned(t, other, newer)
	data = good
	refused("another key", "does not verify with the release keys")

	data, sig = good, nil
	refused("no signature", "have no signature")

	stmt, _ := communityfeed.FeedStatement(newer.Version, good) // the research feed's header over the same bytes
	data, sig = good, key.Sign(stmt)
	refused("another statement header", "does not verify")

	data, sig = bytes.Replace(good, []byte("17.0.21.0.3"), []byte("17.0.21.0.4"), 1), goodSig
	refused("a byte changed after signing", "does not verify")

	data, sig = ojSigned(t, key, ojFacts("2026.12.13.9"))
	refused("an older version", "older than the ones already applied (2026.12.14.2)")

	big := ojFacts("2026.12.15.2")
	data, sig = ojSigned(t, key, big)
	data = append(data[:len(data)-1], bytes.Repeat([]byte(" "), openjdkfacts.MaxBytes)...)
	refused("too large", "larger")

	unknown := bytes.Replace(good, []byte(`"schema"`), []byte(`"note": "x", "schema"`), 1)
	data = unknown
	s2, _ := openjdkfacts.Statement(openjdkfacts.VersionOf(unknown), unknown)
	sig = key.Sign(s2)
	refused("an unknown field, signed", "not well formed")

	e.svc.VerifyRelease = nil
	data, sig = good, goodSig
	refused("no release keys", "no release keys")
	e.svc.VerifyRelease = verify

	// once facts were applied, a latest release without them is a fault, not "not published yet"
	data, sig = nil, nil
	if f := pull(); f.Status == "ok" || orEmpty(f.CatalogVersion) != "2026.12.14.2" {
		t.Fatalf("facts gone after a version was applied: %+v %v", f, orEmpty(f.Error))
	}
	data, sig = good, goodSig

	if f := pull(); f.Status != "ok" || orEmpty(f.CatalogVersion) != "2026.12.15.1" || rowsOf(t, e.db, "feeds_line_status") >= stored {
		t.Fatalf("the newer file: %+v, %d rows", f, rowsOf(t, e.db, "feeds_line_status"))
	}

	// no device runs Java: nothing is fetched, the rows stay, the Feeds page says why
	e.inv.mu.Lock()
	e.inv.matches = map[string][]MatchedAsset{}
	e.inv.mu.Unlock()
	before := o.count("/openjdk.json")
	pull()
	if note := e.shown(openjdkFeedID).Error; o.count("/openjdk.json") != before || note == nil || !strings.Contains(*note, "Not updated: no device runs Java now.") {
		t.Errorf("no Java device: %d requests, note %v", o.count("/openjdk.json")-before, note)
	}
}
