package feeds

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/cveset"
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/core/store/storetest"
	"github.com/knt048/vedette/modules/core"
)

// listedOf is what res lists, by release, as CVE ids.
func listedOf(t *testing.T, res DistroResult) map[string][]string {
	t.Helper()
	sets, err := res.Listed.sets()
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]string{}
	for r, set := range sets {
		for _, c := range []string{"CVE-2026-10001", "CVE-2026-10002", "CVE-2026-10003", "CVE-2026-55555", "CVE-2026-99999", "CVE-2026-88888",
			"CVE-2026-77771", "CVE-2026-77772", "CVE-2026-77773", "CVE-2026-77774", "CVE-2026-77775", "CVE-2026-44441", "CVE-2026-44442",
			"CVE-2026-44443", "CVE-2026-44444", "CVE-2026-44445", "CVE-2026-44446"} {
			if set.Has(c) {
				out[r] = append(out[r], c)
			}
		}
	}
	return out
}

// Each file that states rows of a release is read whole for what it lists, not only the CVEs the devices' packages need: every release an
// entry names, in any package (a binary, another source), any stream or pocket (Ubuntu Pro, FIPS, ESM) and any status (fixed, open,
// not affected, triage). An entry cut inside an Ubuntu ecosystem, one naming no release, or one naming a codename this Vedette does not
// know lists its CVE in every release ("*"), so it never looks unlisted.
func TestParse_EachFileListsEveryReleasesCVEsWhateverThePackage(t *testing.T) {
	t.Parallel()
	osv := xzTar(t,
		[2]string{"osv/cve/2026/UBUNTU-CVE-2026-10001.json", osvSudo},
		[2]string{"osv/cve/2026/UBUNTU-CVE-2026-99999.json", `{"affected":[{"package":{"ecosystem":"Ubuntu:22.04:LTS","name":"zlib"},"ranges":[{"events":[{"introduced":"0"}]}]},
 {"package":{"ecosystem":"Ubuntu:Pro:FIPS-updates:18.04:LTS","name":"zlib"}},{"package":{"ecosystem":"Debian:12","name":"zlib"}}]}`},
		[2]string{"osv/cve/2026/UBUNTU-CVE-2026-88888.json", `{"affected":[{"package":{"ecosystem":"Ubuntu:22`},                  // cut inside the string
		[2]string{"osv/cve/2026/UBUNTU-CVE-2026-10002.json", `{"affected":[{"package":{"ecosystem":"Ubuntu:Pro","name":"x"}}]}`}, // no release
	)
	res, err := ParseUbuntuOSV(bytes.NewReader(osv), wantKEV)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][]string{"20.04": {"CVE-2026-10001"}, "22.04": {"CVE-2026-10001", "CVE-2026-99999"}, "24.04": {"CVE-2026-10001"},
		"26.10": {"CVE-2026-10001"}, "18.04": {"CVE-2026-99999"}, DistroListedEvery: {"CVE-2026-10002", "CVE-2026-88888"}}
	if got := listedOf(t, res); !maps.EqualFunc(got, want, slices.Equal) {
		t.Errorf("ubuntu-osv lists %v, want %v", got, want)
	}

	vex := xzTar(t,
		[2]string{"vex/cve/2026/CVE-2026-10001.json", `{"statements":[{"status":"not_affected","products":[
 {"@id":"pkg:deb/ubuntu/openssh-server@1:10.2p1-2ubuntu3.8?arch=amd64&distro=resolute"},{"@id":"pkg:deb/ubuntu/openssh@1:8.2p1?arch=source&distro=esm-infra%2Ffocal"},
 {"@id":"pkg:deb/ubuntu/openssh@1:11.0p1-1?arch=source&distro=zealous"}]}]}`},
		[2]string{"vex/cve/2026/CVE-2026-99999.json", `{"statements":[{"status":"under_investigation","products":[{"@id":"pkg:deb/ubuntu/zlib@1?arch=source&distro=noble"}]},
 {"status":"fixed","products":[{"@id":"pkg:rpm/redhat/zlib@1?distro=noble"}]}]}`},
	)
	if res, err = ParseUbuntuVEX(bytes.NewReader(vex), wantKEV); err != nil {
		t.Fatal(err)
	}
	want = map[string][]string{"26.04": {"CVE-2026-10001"}, "20.04": {"CVE-2026-10001"}, "24.04": {"CVE-2026-99999"}, DistroListedEvery: {"CVE-2026-10001"}}
	if got := listedOf(t, res); !maps.EqualFunc(got, want, slices.Equal) {
		t.Errorf("ubuntu-vex lists %v, want %v", got, want)
	}

	if res, err = ParseDebianTracker(strings.NewReader(debianJSON), wantKEV); err != nil {
		t.Fatal(err)
	}
	// CVE-2026-55555 is on no list: never a row, listed all the same; sid has no number; TEMP-… is no CVE
	want = map[string][]string{"11": {"CVE-2026-10001"}, "12": {"CVE-2026-10001", "CVE-2026-10002", "CVE-2026-10003", "CVE-2026-55555"},
		"13": {"CVE-2026-10001", "CVE-2026-10003"}, "14": {"CVE-2026-10002"}}
	if got := listedOf(t, res); !maps.EqualFunc(got, want, slices.Equal) {
		t.Errorf("debian-tracker lists %v, want %v", got, want)
	}
}

// The scan reads a value's JSON escapes ("esm-apps\/noble", "\u0026") and percent-encoding as the decoder does; a value that does not
// read, an empty entry, an entry the decoder rejects and an Ubuntu product naming no release this Vedette knows (a codename it does not
// know, or, in a decoded entry, no distro qualifier) list their CVE in every release. A pocket after the codename ("trusty/esm") names
// the release. Each entry the devices need is decoded anyway: a release the decoder reads in it that its scan missed lists the CVE in
// every release and counts as drift (the pull then clears the listing); an id no listing holds is never drift. The newest date the
// decoded entries were last changed is kept for the content time; each release is listed once per entry.
func TestParse_WhatTheScanCannotReadIsListedEverywhere(t *testing.T) {
	t.Parallel()
	want := DistroWant{KEV: map[string]bool{"CVE-2026-44441": true, "CVE-2026-44442": true, "CVE-2026-44443": true, "CVE-2026-44444": true,
		"CVE-2026-44445": true, "CVE-2026-44446": true, "CVE-1998-0001": true}}
	fixed := `"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.0-1"}]}]`
	osv := xzTar(t,
		[2]string{"osv/cve/2026/UBUNTU-CVE-2026-77771.json", `{"affected":[{"package":{"ecosystem":"Ubuntu:24.04:\u004cTS","name":"a"}},
 {"package":{"ecosystem":"Ubuntu:22.04","name":"b"}},{"package":{"ecosystem":"Ubuntu:Pro:22.04:LTS","name":"c"}}]}`},
		[2]string{"osv/cve/2026/UBUNTU-CVE-2026-77772.json", ``},                                                                         // empty
		[2]string{"osv/cve/2026/UBUNTU-CVE-2026-77773.json", `{"affected":[{"package":{"ecosystem":"Ubuntu:24.04:\u004","name":"a"}}]}`}, // a broken escape
		[2]string{"osv/cve/2026/UBUNTU-CVE-2026-44441.json", `{"modified":"2026-11-01T00:00:00Z","affected":[{"package":{"ecosystem":"Ubuntu:24.04:LTS","name":"Not A Name"},` + fixed + `}]}`},
		[2]string{"osv/cve/2026/UBUNTU-CVE-2026-44442.json", `{"modified":"not a date","affected":[{"package":{"ecosystem":"\u0055buntu:22.04:LTS","name":"zlib"},` + fixed + `}]}`},
		[2]string{"osv/cve/2026/UBUNTU-CVE-2026-44443.json", `{"modified":"2026-11-03T08:00:00Z","affected":[{"package":{"ecosystem":"Ubuntu:26.04:LTS","name":"zlib"},` + fixed + `}]}`},
		[2]string{"osv/cve/1998/UBUNTU-CVE-1998-0001.json", `{"affected":[{"package":{"ecosystem":"Ubuntu:24.04:LTS","name":"zlib"},` + fixed + `}]}`}, // no listing holds it
	)
	res, err := ParseUbuntuOSV(bytes.NewReader(osv), want)
	if err != nil {
		t.Fatal(err)
	}
	wantListed := map[string][]string{"22.04": {"CVE-2026-77771"}, "24.04": {"CVE-2026-77771", "CVE-2026-44441"}, "26.04": {"CVE-2026-44443"},
		DistroListedEvery: {"CVE-2026-77772", "CVE-2026-77773", "CVE-2026-44441", "CVE-2026-44442"}}
	if got := listedOf(t, res); !maps.EqualFunc(got, wantListed, slices.Equal) {
		t.Errorf("ubuntu-osv lists %v, want %v", got, wantListed)
	}
	if k, _ := cveset.Key("CVE-2026-77771"); res.Listed.drift != 1 || !res.Listed.dated || !res.Listed.newest.Equal(time.Date(2026, 11, 3, 8, 0, 0, 0, time.UTC)) ||
		len(slices.DeleteFunc(slices.Clone(res.Listed.releases["22.04"]), func(x uint64) bool { return x != k })) != 1 {
		t.Errorf("ubuntu-osv: drift %d, dated %v, newest %s, 22.04 %v", res.Listed.drift, res.Listed.dated, res.Listed.newest, res.Listed.releases["22.04"])
	}

	src := func(q string) string { return `{"@id":"pkg:deb/ubuntu/zlib@1?arch=source&` + q + `"}` }
	vex := xzTar(t,
		[2]string{"vex/cve/2026/CVE-2026-77771.json", `{"statements":[{"status":"affected","products":[` + src(`distro=esm-apps\/noble`) +
			`,{"@id":"pkg:deb/ubuntu/zlib@1?distro=jammy\u0026arch=source"}]}]}`},
		[2]string{"vex/cve/2026/CVE-2026-77772.json", `{"statements":[{"status":"affected","products":[` + src(`distro=esm-apps%2noble`) + `]}]}`}, // broken percent
		[2]string{"vex/cve/2026/CVE-2026-77773.json", `{"statements":[{"status":"affected","products":[` + src(`distro=esm-apps%2Fplucky`) + `]}]}`},
		[2]string{"vex/cve/2026/CVE-2026-44441.json", `{"timestamp":"2026-11-01T00:00:00Z","statements":[{"status":"bogus","products":[` + src(`distro=noble`) + `]}]}`},
		[2]string{"vex/cve/2026/CVE-2026-44442.json", `{"statements":[{"status":"affected","products":[` + src(`distro\u003dnoble`) + `]}]}`},
		[2]string{"vex/cve/2026/CVE-2026-44443.json", `{"timestamp":"2026-11-02T00:00:00Z","last_updated":"2026-11-03T09:00:00Z","statements":[{"status":"affected","products":[` +
			src(`distro=resolute`) + `]}]}`},
		[2]string{"vex/cve/2026/CVE-2026-77774.json", `{"statements":[{"status":"affected","products":[` + src(`distro=noble-esm`) + `]}]}`}, // an unknown codename
		[2]string{"vex/cve/2026/CVE-2026-77775.json", `{"statements":[{"status":"affected","products":[` + src(`distro=trusty/esm`) + `]}]}`},
		// decoded: a product whose qualifier is renamed names no release, one with an unknown codename neither
		[2]string{"vex/cve/2026/CVE-2026-44444.json", `{"statements":[{"status":"affected","products":[` + src(`release=noble`) + `,` + src(`distro=jammy`) + `]}]}`},
		[2]string{"vex/cve/2026/CVE-2026-44445.json", `{"statements":[{"status":"affected","products":[` + src(`distro=noble-esm`) + `,` + src(`distro=jammy`) + `]}]}`},
		// an unknown codename only the decoder reads, of a binary (its "=" escaped: the scan sees no qualifier)
		[2]string{"vex/cve/2026/CVE-2026-44446.json", `{"statements":[{"status":"affected","products":[{"@id":"pkg:deb/ubuntu/zlib1g@1?arch=amd64&distro\u003dnoble-esm"},` +
			src(`distro=jammy`) + `]}]}`},
	)
	if res, err = ParseUbuntuVEX(bytes.NewReader(vex), want); err != nil {
		t.Fatal(err)
	}
	wantListed = map[string][]string{"22.04": {"CVE-2026-77771", "CVE-2026-44444", "CVE-2026-44445", "CVE-2026-44446"},
		"24.04": {"CVE-2026-77771", "CVE-2026-44441"}, "25.04": {"CVE-2026-77773"}, "26.04": {"CVE-2026-44443"}, "14.04": {"CVE-2026-77775"},
		DistroListedEvery: {"CVE-2026-77772", "CVE-2026-77774", "CVE-2026-44441", "CVE-2026-44442", "CVE-2026-44444", "CVE-2026-44445", "CVE-2026-44446"}}
	if got := listedOf(t, res); !maps.EqualFunc(got, wantListed, slices.Equal) {
		t.Errorf("ubuntu-vex lists %v, want %v", got, wantListed)
	}
	if res.Listed.drift != 1 || !res.Listed.dated || !res.Listed.newest.Equal(time.Date(2026, 11, 3, 9, 0, 0, 0, time.UTC)) {
		t.Errorf("ubuntu-vex: drift %d, dated %v, newest %s", res.Listed.drift, res.Listed.dated, res.Listed.newest)
	}

	if res, err = ParseDebianTracker(strings.NewReader(debianJSON), want); err != nil || res.Listed.dated {
		t.Errorf("debian-tracker: dated %v, %v (its entries carry no date)", res.Listed.dated, err)
	}
}

// storedListing is what feed id's stored listing holds (feeds_distro_listed): the CVE count by release, and the content time.
func storedListing(t *testing.T, db *store.DB, id string) (map[string]int, string) {
	t.Helper()
	rows, err := db.Reader().QueryContext(t.Context(), `SELECT release, cves, cve_count, content_at FROM feeds_distro_listed WHERE source_id = ?`, id)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	out, at := map[string]int{}, ""
	for rows.Next() {
		var r string
		var blob []byte
		var n int
		if err := rows.Scan(&r, &blob, &n, &at); err != nil {
			t.Fatal(err)
		}
		if set, err := cveset.Decode(blob, n); err != nil || set.Len() != n {
			t.Fatalf("%s: blob of %d: %v", r, n, err)
		}
		out[r] = n
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out, at
}

// A pull that parses a file stores what it lists in the pull's transaction, with the time of its content: the file's Last-Modified (one
// ahead of the download's start reads as the start), or the start of its download when it sends none at the feed's built-in address.
// Debian's entries carry no date, so its file at another address (a mirror can serve an old copy) with no Last-Modified gets the zero
// time: its silence rules nothing out. A pull answered "not modified" keeps both (the file did not change), and the next parse replaces
// them whole.
func TestDistroPull_StoresWhatTheFileListsAndKeepsItWhenNotModified(t *testing.T) {
	t.Parallel()
	e, o := pullEnv(t)
	e.only(debianTrackerFeedID)
	e.mirror(debianTrackerFeedID, o.url("/tracker.json"))
	e.loadKEV()
	lastModified, text, etag := "", debianJSON, `"v1"`
	o.serve("/tracker.json", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", etag)
		if lastModified != "" {
			w.Header().Set("Last-Modified", lastModified)
		}
		_, _ = w.Write([]byte(text))
	})
	listed := func() (map[string]int, string) { t.Helper(); return storedListing(t, e.db, debianTrackerFeedID) }
	fetch := func() {
		t.Helper()
		if err := e.svc.Fetch(t.Context(), debianTrackerFeedID); err != nil {
			t.Fatal(err)
		}
	}
	fetch()
	got, at := listed()
	if want := map[string]int{"11": 1, "12": 4, "13": 2, "14": 1}; !maps.Equal(got, want) || at != store.FormatTS(time.Time{}) {
		t.Fatalf("first parse at a mirror, no Last-Modified: %v at %s, want %v at the zero time", got, at, want)
	}
	e.setNow(e.clock().Add(time.Hour))
	if fetch(); o.count("/tracker.json") != 2 {
		t.Fatal("not fetched again")
	}
	if again, at2 := listed(); !maps.Equal(again, got) || at2 != at {
		t.Fatalf("after 304: %v at %s, want what the parse stored (%v at %s)", again, at2, got, at)
	}
	text, etag = strings.Replace(debianJSON, `"CVE-2026-55555": {"releases": {"bookworm"`, `"CVE-2026-55555": {"releases": {"trixie"`, 1), `"v2"`
	lastModified = e.clock().Add(-30 * time.Minute).UTC().Format(http.TimeFormat)
	fetch()
	got, at = listed()
	if want := map[string]int{"11": 1, "12": 3, "13": 3, "14": 1}; !maps.Equal(got, want) || at != store.FormatTS(e.clock().Add(-30*time.Minute).Truncate(time.Second)) {
		t.Fatalf("a changed file with a Last-Modified: %v at %s", got, at)
	}
	etag, lastModified = `"v3"`, e.clock().Add(time.Hour).UTC().Format(http.TimeFormat)
	if fetch(); func() string { _, at := listed(); return at }() != store.FormatTS(e.clock()) {
		t.Fatalf("a Last-Modified ahead of the download: %s, want its start %s", func() string { _, at := listed(); return at }(), store.FormatTS(e.clock()))
	}
	write(t, e.db, func(tx *sql.Tx) error { // the address is the feed's built-in one
		_, err := tx.ExecContext(t.Context(), `UPDATE feeds_source SET default_url = url WHERE id = ?`, debianTrackerFeedID)
		return err
	})
	e.setNow(e.clock().Add(time.Hour))
	etag, lastModified = `"v4"`, ""
	if fetch(); func() string { _, at := listed(); return at }() != store.FormatTS(e.clock()) {
		t.Fatalf("no Last-Modified at the built-in address: %s, want the download's start %s", func() string { _, at := listed(); return at }(), store.FormatTS(e.clock()))
	}
}

// Ubuntu's files date every entry: the listing's content time is no later than the newest date a decoded entry was last changed, even
// when the Last-Modified is later. A file past the listing's bounds, or cut short, fails the pull and writes nothing (rows nor listing).
func TestDistroPull_DatesTheListingByItsEntriesAndNeverWritesAPartOne(t *testing.T) {
	t.Parallel()
	e, o := pullEnv(t)
	e.only(ubuntuOSVFeedID)
	e.mirror(ubuntuOSVFeedID, o.url("/osv.tar.xz"))
	e.loadKEV()
	var logs bytes.Buffer
	e.svc.Log = slog.New(slog.NewJSONHandler(&logs, nil))
	srv := tarOrigin(t, e, o, "/osv.tar.xz")
	if err := srv.fetch(ubuntuOSVFeedID, osvSudoDated, osvOther); err != nil {
		t.Fatal(err)
	}
	listed, at := storedListing(t, e.db, ubuntuOSVFeedID)
	if want := map[string]int{"20.04": 1, "22.04": 2, "24.04": 1, "26.10": 1}; !maps.Equal(listed, want) || at != "2026-11-04T06:00:00.000Z" {
		t.Fatalf("listed %v at %s, want %v at the newest entry's date", listed, at, want)
	}
	rows := rowsOf(t, e.db, "feeds_distro_fix")
	failures := func() int {
		t.Helper()
		return count(t, e.db, `SELECT failures FROM feeds_source WHERE id = '`+ubuntuOSVFeedID+`'`)
	}
	var many strings.Builder // 65 releases: one past the bounds
	for n := 10; n < 75; n++ {
		fmt.Fprintf(&many, `{"package":{"ecosystem":"Ubuntu:%d.01","name":"zlib"}},`, n)
	}
	wide := [2]string{"osv/cve/2026/UBUNTU-CVE-2026-77772.json", `{"affected":[` + strings.TrimSuffix(many.String(), ",") + `]}`}
	if err := srv.fetch(ubuntuOSVFeedID, osvSudoDated, osvOther, wide); err != nil || failures() != 1 || !strings.Contains(logs.String(), "more than 64 releases") {
		t.Fatalf("a file past the listing's bounds: %v, %d failures", err, failures())
	}
	full := xzTar(t, osvSudoDated, osvOther)
	srv.etag++
	srv.body = full[:len(full)-40] // cut short
	if err := e.svc.Fetch(t.Context(), ubuntuOSVFeedID); err != nil || failures() != 2 {
		t.Fatalf("a file cut short: %v, %d failures", err, failures())
	}
	if again, at2 := storedListing(t, e.db, ubuntuOSVFeedID); !maps.Equal(again, listed) || at2 != at || rowsOf(t, e.db, "feeds_distro_fix") != rows {
		t.Fatalf("after failed pulls: listed %v at %s, rows %d (before %d), want nothing written", again, at2, rowsOf(t, e.db, "feeds_distro_fix"), rows)
	}
}

// A pull whose scan of what the file lists missed a release the decoder read (drift), in Ubuntu's OSV or VEX file, deletes that file's
// listing in its transaction and keeps the rows: the distribution's silence decides nothing (DistroFresh leaves it out) until a pull
// reads the file cleanly, and the feed's status line gives the count. A first pull with drift writes no listing at all.
func TestDistroPull_DriftClearsTheListingUntilACleanPull(t *testing.T) {
	t.Parallel()
	e, o := pullEnv(t)
	e.only(ubuntuOSVFeedID, ubuntuVEXFeedID)
	e.mirror(ubuntuOSVFeedID, o.url("/osv.tar.xz"))
	e.mirror(ubuntuVEXFeedID, o.url("/vex.tar.xz"))
	e.loadKEV()
	osv, vex := tarOrigin(t, e, o, "/osv.tar.xz"), tarOrigin(t, e, o, "/vex.tar.xz")
	vexSudo := [2]string{"vex/cve/2026/CVE-2026-10001.json", `{"timestamp":"2026-11-04T06:00:00Z","statements":[{"status":"affected","products":[
 {"@id":"pkg:deb/ubuntu/sudo@1.9.15p5-3ubuntu5?arch=source&distro=noble"}]}]}`}
	vexDrift := [2]string{"vex/cve/2026/CVE-2026-10002.json", `{"statements":[{"status":"affected","products":[
 {"@id":"pkg:deb/ubuntu/zlib@1?arch=source&distro\u003dnoble"}]}]}`}
	ubuntu := func() bool {
		t.Helper()
		got, err := e.svc.st.DistroFresh(t.Context(), e.clock())
		if err != nil {
			t.Fatal(err)
		}
		_, ok := got[DistroUbuntu]
		return ok
	}
	status := func(id string) string {
		t.Helper()
		var note sql.NullString
		if err := e.db.Reader().QueryRowContext(t.Context(), `SELECT error FROM feeds_source WHERE id = ?`, id).Scan(&note); err != nil {
			t.Fatal(err)
		}
		return note.String
	}
	if err := osv.fetch(ubuntuOSVFeedID, osvSudoDated); err != nil {
		t.Fatal(err)
	}
	if err := vex.fetch(ubuntuVEXFeedID, vexSudo); err != nil {
		t.Fatal(err)
	}
	if l, _ := storedListing(t, e.db, ubuntuVEXFeedID); !maps.Equal(l, map[string]int{"24.04": 1}) || !ubuntu() {
		t.Fatalf("clean pulls: ubuntu-vex lists %v, Ubuntu fresh %v", l, ubuntu())
	}
	rows := rowsOf(t, e.db, "feeds_distro_fix")
	if err := vex.fetch(ubuntuVEXFeedID, vexSudo, vexDrift); err != nil {
		t.Fatal(err)
	}
	if l, _ := storedListing(t, e.db, ubuntuVEXFeedID); len(l) != 0 || ubuntu() || rowsOf(t, e.db, "feeds_distro_fix") == rows {
		t.Fatalf("ubuntu-vex drifts: lists %v, Ubuntu fresh %v, rows %d (before %d): want no listing, Ubuntu's silence off and the rows replaced",
			l, ubuntu(), rowsOf(t, e.db, "feeds_distro_fix"), rows)
	}
	if n := status(ubuntuVEXFeedID); !strings.Contains(n, "1 entry names a release") {
		t.Errorf("status line: %q, want the drift's count", n)
	}
	if err := vex.fetch(ubuntuVEXFeedID, vexSudo); err != nil || !ubuntu() || strings.Contains(status(ubuntuVEXFeedID), "entry names") {
		t.Fatalf("a clean pull again: %v, Ubuntu fresh %v, status %q", err, ubuntu(), status(ubuntuVEXFeedID))
	}

	e2, o2 := pullEnv(t) // a first pull with drift
	e2.only(ubuntuOSVFeedID)
	e2.mirror(ubuntuOSVFeedID, o2.url("/osv.tar.xz"))
	e2.loadKEV()
	osvDrift := [2]string{"osv/cve/2026/UBUNTU-CVE-2026-10002.json", `{"affected":[{"package":{"ecosystem":"\u0055buntu:22.04:LTS","name":"zlib"},
 "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.0-1"}]}]}]}`}
	if err := tarOrigin(t, e2, o2, "/osv.tar.xz").fetch(ubuntuOSVFeedID, osvSudoDated, osvDrift); err != nil {
		t.Fatal(err)
	}
	if l, _ := storedListing(t, e2.db, ubuntuOSVFeedID); len(l) != 0 || rowsOf(t, e2.db, "feeds_distro_fix") == 0 {
		t.Fatalf("a first pull with drift: lists %v, %d rows: want no listing and the rows", l, rowsOf(t, e2.db, "feeds_distro_fix"))
	}
}

var (
	osvSudoDated = [2]string{"osv/cve/2026/UBUNTU-CVE-2026-10001.json", strings.Replace(osvSudo, `{"id":`, `{"modified":"2026-11-04T06:00:00Z","id":`, 1)}
	osvOther     = [2]string{"osv/cve/2026/UBUNTU-CVE-2026-77771.json", `{"affected":[{"package":{"ecosystem":"Ubuntu:22.04:LTS","name":"zlib"}}]}`}
)

// tarFeed serves an xz tar archive at one path of the origin: each fetch packs new files under a new ETag, with a Last-Modified an
// hour before the env's clock.
type tarFeed struct {
	t    *testing.T
	e    *env
	body []byte
	etag int
}

func tarOrigin(t *testing.T, e *env, o *origin, path string) *tarFeed {
	f := &tarFeed{t: t, e: e}
	o.serve(path, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("ETag", fmt.Sprintf(`"v%d"`, f.etag))
		w.Header().Set("Last-Modified", e.clock().Add(-time.Hour).UTC().Format(http.TimeFormat))
		_, _ = w.Write(f.body)
	})
	return f
}

func (f *tarFeed) fetch(id string, files ...[2]string) error {
	f.t.Helper()
	f.etag++
	f.body = xzTar(f.t, files...)
	return f.e.svc.Fetch(f.t.Context(), id)
}

// Migration 0017 clears the validators of the three feeds whose files the listing is read from, so the next pull of each downloads in
// full and writes the listing (a "not modified" answer never does); a feed never pulled, and every other feed, keep theirs. At its next
// start the feeds module asks for that pull of each such feed on, pulled before and with no listing (askListingParse), and the pull
// sends no validator.
func TestMigration0017_TheNextDistroPullParsesInFull(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	db := storetest.Migrated(t, storetest.Migration{Module: "core", FS: core.Migrations})
	if err := store.MigrateTo(ctx, db, "feeds", Migrations, 16); err != nil {
		t.Fatal(err)
	}
	st := NewStore(db)
	if err := st.SeedBuiltins(ctx, epoch0); err != nil {
		t.Fatal(err)
	}
	const lm = "Mon, 07 Dec 2026 03:29:32 GMT"
	pulled := []string{ubuntuOSVFeedID, ubuntuVEXFeedID, debianTrackerFeedID, "cisa-kev"}
	write(t, db, func(tx *sql.Tx) error {
		for _, id := range pulled {
			if _, err := tx.ExecContext(ctx, `UPDATE feeds_source SET enabled = 1, status = 'ok', last_success = ?, etag = '"e"', last_modified = ? WHERE id = ?`,
				store.FormatTS(epoch0), lm, id); err != nil {
				return err
			}
		}
		return nil
	})
	// migrates on purpose: the test stops the feeds migration at version 16 and runs 0017 onto the feeds it set
	if err := store.Migrate(ctx, db, "feeds", Migrations); err != nil {
		t.Fatal(err)
	}
	validators := func(id string) string {
		t.Helper()
		var e, l sql.NullString
		if err := db.Reader().QueryRowContext(ctx, `SELECT etag, last_modified FROM feeds_source WHERE id = ?`, id).Scan(&e, &l); err != nil {
			t.Fatal(err)
		}
		return e.String + "|" + l.String
	}
	for _, id := range pulled[:3] {
		if v := validators(id); v != "|" {
			t.Errorf("%s keeps its validators %s", id, v)
		}
	}
	if v := validators("cisa-kev"); v != `"e"|`+lm {
		t.Errorf("cisa-kev's validators: %s", v)
	}
	owed := func() []string {
		t.Helper()
		got, err := st.listingOwed(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	if got := owed(); !slices.Equal(got, []string{debianTrackerFeedID, ubuntuOSVFeedID, ubuntuVEXFeedID}) {
		t.Fatalf("owed %v", got)
	}
	write(t, db, func(tx *sql.Tx) error { // ubuntu-osv parsed since; debian-tracker never pulled
		if err := writeDistroListed(ctx, tx, ubuntuOSVFeedID, DistroUbuntu, map[string]cveset.Set{"24.04": cveset.Of([]uint64{2026<<40 | 10001})}, epoch0); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `UPDATE feeds_source SET last_success = NULL WHERE id = ?`, debianTrackerFeedID)
		return err
	})
	if got := owed(); !slices.Equal(got, []string{ubuntuVEXFeedID}) {
		t.Fatalf("owed %v, want ubuntu-vex only", got)
	}
	write(t, db, func(tx *sql.Tx) error { // pulled in full since, its listing cleared by drift: the schedule pulls it, no ask at each start
		_, err := tx.ExecContext(ctx, `UPDATE feeds_source SET etag = '"f"' WHERE id = ?`, ubuntuVEXFeedID)
		return err
	})
	if got := owed(); len(got) != 0 {
		t.Fatalf("owed %v after a full pull", got)
	}

	e, o := pullEnv(t) // the pull it asks for sends no validator and writes the listing
	e.only(ubuntuOSVFeedID)
	e.mirror(ubuntuOSVFeedID, o.url("/osv.tar.xz"))
	e.loadKEV()
	var conditional []bool
	body, etag := xzTar(t, osvSudoDated), 0
	o.serve("/osv.tar.xz", func(w http.ResponseWriter, r *http.Request) {
		conditional = append(conditional, r.Header.Get("If-None-Match") != "" || r.Header.Get("If-Modified-Since") != "")
		if r.Header.Get("If-None-Match") == fmt.Sprintf(`"v%d"`, etag) {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", fmt.Sprintf(`"v%d"`, etag))
		w.Header().Set("Last-Modified", lm)
		_, _ = w.Write(body)
	})
	if err := e.svc.Fetch(ctx, ubuntuOSVFeedID); err != nil {
		t.Fatal(err)
	}
	mig, err := fs.ReadFile(Migrations, "0017_feeds_distro_listed.sql")
	if err != nil {
		t.Fatal(err)
	}
	clearing := string(mig[strings.LastIndex(string(mig), "UPDATE feeds_source"):])
	write(t, e.db, func(tx *sql.Tx) error { // the box before the upgrade: pulled, no listing; then 0017's clearing
		if _, err := tx.ExecContext(ctx, `DELETE FROM feeds_distro_listed`); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, clearing)
		return err
	})
	e.svc.askListingParse(ctx)
	if _, asked := e.svc.requestFor(ubuntuOSVFeedID); !asked {
		t.Fatal("no pull asked for after the upgrade")
	}
	if err := e.svc.Fetch(ctx, ubuntuOSVFeedID); err != nil {
		t.Fatal(err)
	}
	if l, _ := storedListing(t, e.db, ubuntuOSVFeedID); len(l) == 0 || !slices.Equal(conditional, []bool{false, false}) {
		t.Fatalf("after the upgrade: listing %v, conditional requests %v: want a full download and a listing", l, conditional)
	}
}

// The stored listing names Ubuntu, Debian and Red Hat (for a Red Hat file to come: none writes it yet), and no other distribution.
func TestDistroListed_StoresTheKnownDistributionsOnly(t *testing.T) {
	t.Parallel()
	_, db := newStore(t)
	set := cveset.Of([]uint64{2026<<40 | 10001})
	for _, c := range []struct {
		distro string
		ok     bool
	}{{"ubuntu", true}, {"debian", true}, {"rhel", true}, {"alpine", false}, {"", false}} {
		err := writeDB(t.Context(), db, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(t.Context(), `INSERT INTO feeds_distro_listed (source_id, distro, release, cves, cve_count, content_at) VALUES (?, ?, '9', ?, 1, ?)`,
				ubuntuOSVFeedID, c.distro, set.Encode(), store.FormatTS(epoch0))
			return err
		})
		if (err == nil) != c.ok {
			t.Errorf("distro %q stored: %v, want stored %v", c.distro, err, c.ok)
		}
	}
}

// A file naming more releases than the listing's bound stops keeping them at the bound and fails its pull (sets): a hostile file
// cannot grow it.
func TestDistroListed_StopsAtTheReleaseBound(t *testing.T) {
	t.Parallel()
	l := newDistroListed()
	for n := range distroListedMaxReleases + 10 {
		l.add(fmt.Sprintf("%d.01", 10+n), "CVE-2026-10001")
	}
	l.add("10.01", "CVE-2026-10002") // a release already kept still takes ids
	if _, err := l.sets(); err == nil || len(l.releases) != distroListedMaxReleases || len(l.releases["10.01"]) != 2 {
		t.Fatalf("%d releases kept, 10.01 %v, %v: want %d and a failure", len(l.releases), l.releases["10.01"], err, distroListedMaxReleases)
	}
}

// DistroFresh reads what the files list: the releases every feed of a fresh distribution lists, the oldest content time of its files (the
// zero time of a file whose content time is not known included), and per release the CVEs any of them lists, an unread entry's CVE in
// every release. A feed off, given up, stale or never parsed since the box kept the lists leaves the distribution out. The stamp changes
// with every pull and switch of those feeds.
func TestDistroFresh_WhatEveryFreshFeedLists(t *testing.T) {
	t.Parallel()
	s, db := newStore(t)
	now := epoch0
	set := func(id, set string, args ...any) {
		t.Helper()
		write(t, db, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(t.Context(), `UPDATE feeds_source SET `+set+` WHERE id = ?`, append(args, id)...) //nolint:gosec // the test's own column list
			return err
		})
	}
	good := func(id string, ago time.Duration) {
		set(id, `enabled = 1, status = 'ok', failures = 0, last_success = ?`, store.FormatTS(now.Add(-ago)))
	}
	list := func(id, distro string, at time.Time, rel map[string][]string) {
		t.Helper()
		sets := map[string]cveset.Set{}
		for r, cves := range rel {
			var keys []uint64
			for _, c := range cves {
				k, _ := cveset.Key(c)
				keys = append(keys, k)
			}
			sets[r] = cveset.Of(keys)
		}
		write(t, db, func(tx *sql.Tx) error { return writeDistroListed(t.Context(), tx, id, distro, sets, at) })
	}
	fresh := func() map[string]FreshDistro {
		t.Helper()
		got, err := s.DistroFresh(context.Background(), now)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	stamp := func() string {
		t.Helper()
		st, err := s.DistroFreshStamp(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return st
	}
	for _, id := range []string{ubuntuOSVFeedID, ubuntuVEXFeedID, debianTrackerFeedID} {
		good(id, time.Hour)
	}
	if got := fresh(); len(got) != 0 {
		t.Fatalf("no file parsed since the box keeps what they list: %+v", got)
	}
	osvAt, vexAt := now.Add(-3*time.Hour), now.Add(-26*time.Hour)
	list(ubuntuOSVFeedID, DistroUbuntu, osvAt, map[string][]string{"24.04": {"CVE-2026-10001"}, "24.10": {"CVE-2026-10002"}, "26.04": {"CVE-2026-10003"},
		DistroListedEvery: {"CVE-2026-88888"}})
	list(ubuntuVEXFeedID, DistroUbuntu, vexAt, map[string][]string{"24.04": {"CVE-2026-99999"}, "26.04": {"CVE-2026-10001"}})
	list(debianTrackerFeedID, DistroDebian, now.Add(-time.Hour), map[string][]string{"13": {"CVE-2026-55555"}})
	got := fresh()
	u := got[DistroUbuntu]
	if !slices.Equal(u.Releases, []string{"24.04", "26.04"}) || !u.ContentAt.Equal(vexAt) || len(u.Listed) != 2 {
		t.Fatalf("ubuntu: %+v", u)
	}
	for _, c := range []struct {
		release, cve string
		want         bool
	}{
		{"24.04", "CVE-2026-10001", true}, {"24.04", "CVE-2026-99999", true}, {"24.04", "CVE-2026-88888", true}, // the unread entry: every release
		{"24.04", "CVE-2026-10003", false}, {"26.04", "CVE-2026-10003", true}, {"26.04", "CVE-2026-10001", true}, {"26.04", "CVE-2026-99999", false},
	} {
		if u.Listed[c.release].Has(c.cve) != c.want {
			t.Errorf("ubuntu %s %s: listed %v", c.release, c.cve, !c.want)
		}
	}
	if d := got[DistroDebian]; !slices.Equal(d.Releases, []string{"13"}) || !d.Listed["13"].Has("CVE-2026-55555") {
		t.Fatalf("debian: %+v", d)
	}
	list(ubuntuOSVFeedID, DistroUbuntu, time.Time{}, map[string][]string{"24.04": {"CVE-2026-10001"}, "26.04": {"CVE-2026-10003"}})
	if u := fresh()[DistroUbuntu]; !u.ContentAt.IsZero() || !slices.Equal(u.Releases, []string{"24.04", "26.04"}) {
		t.Fatalf("a file of no known content time (listedAt): %+v, want the zero time, the oldest", u)
	}
	before := stamp()
	good(ubuntuVEXFeedID, 6*24*time.Hour) // its last good pull six days ago: Ubuntu's statements may be stale
	if _, ok := fresh()[DistroUbuntu]; ok || stamp() == before {
		t.Fatalf("ubuntu-vex pulled six days ago: %+v", fresh())
	}
	good(ubuntuVEXFeedID, time.Hour)
	set(ubuntuVEXFeedID, `enabled = 0, rev = rev + 1`) // off: every triage reads as no row
	if _, ok := fresh()[DistroUbuntu]; ok {
		t.Fatalf("ubuntu-vex off")
	}
	set(ubuntuVEXFeedID, `enabled = 1, failures = 40`) // failing since its good pull an hour ago: age alone counts
	if _, ok := fresh()[DistroUbuntu]; !ok {
		t.Fatalf("ubuntu-vex failing with data an hour old is not fresh")
	}
	set(debianTrackerFeedID, `last_success = NULL`)
	if _, ok := fresh()[DistroDebian]; ok {
		t.Fatalf("debian-tracker never pulled")
	}
}

// An entry is scanned as it streams, in windows: what a scanner lists is the same whatever window cuts the entry, a value cut by one
// comes again with the next, and a value longer than any read (listCarry) leaves the entry listed in every release.
func TestScanEntry_TheWindowNeverChangesWhatIsListed(t *testing.T) {
	t.Parallel()
	pad := strings.Repeat("x", 37)
	osv := `{"id":"UBUNTU-CVE-2026-10001","details":"seen in Ubuntu:99.99 text` + pad + `","affected":[{"package":{"ecosystem":"Ubuntu:24.04:LTS"}},` + pad +
		`{"package":{"ecosystem":"Ubuntu:Pro:FIPS:22.04:LTS"}},` + pad + `{"package":{"ecosystem":"Ubuntu:26.10"}}]}`
	vex := `{"statements":[{"products":[{"@id":"pkg:deb/ubuntu/a@1?arch=source&distro=noble"},` + pad + `{"@id":"pkg:deb/ubuntu/b@1?arch=amd64&distro=esm-apps%2Fjammy"},` +
		pad + `{"@id":"pkg:deb/ubuntu/c@1?distro=resolute&arch=source"}]}]}`
	run := func(scan func(*distroListed) listScan, body string, size int) map[string][]string {
		l := newDistroListed()
		win := make([]byte, size)
		if err := scanEntry(strings.NewReader(body), win, scan(l), func() { l.addUnread("CVE-2026-10001") }); err != nil {
			t.Fatal(err)
		}
		return listedOf(t, DistroResult{Listed: l})
	}
	osvScanOf := func(l *distroListed) listScan { return osvScan(l, "CVE-2026-10001") }
	vexScanOf := func(l *distroListed) listScan { return vexScan(l, "CVE-2026-10001") }
	wantOSV := map[string][]string{"24.04": {"CVE-2026-10001"}, "22.04": {"CVE-2026-10001"}, "26.10": {"CVE-2026-10001"}}
	wantVEX := map[string][]string{"24.04": {"CVE-2026-10001"}, "22.04": {"CVE-2026-10001"}, "26.04": {"CVE-2026-10001"}}
	for size := listCarry + 1; size <= listCarry+len(osv)+1; size++ {
		if got := run(osvScanOf, strings.Repeat(" ", listCarry-1)+osv, size); !maps.EqualFunc(got, wantOSV, slices.Equal) {
			t.Fatalf("osv, window %d: %v", size, got)
		}
		if got := run(vexScanOf, strings.Repeat(" ", listCarry-1)+vex, size); !maps.EqualFunc(got, wantVEX, slices.Equal) {
			t.Fatalf("vex, window %d: %v", size, got)
		}
	}
	long := `{"affected":[{"package":{"ecosystem":"Ubuntu:` + strings.Repeat("9", 2*listCarry) + `"}}]}`
	if got := run(osvScanOf, long, listCarry+100); !maps.EqualFunc(got, map[string][]string{DistroListedEvery: {"CVE-2026-10001"}}, slices.Equal) {
		t.Fatalf("a value longer than any read: %v", got)
	}
}
