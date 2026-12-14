package feeds

import (
	"bytes"
	"context"
	"database/sql"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/cveset"
	"github.com/knt048/vedette/core/store"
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
		for _, c := range []string{"CVE-2026-10001", "CVE-2026-10002", "CVE-2026-10003", "CVE-2026-55555", "CVE-2026-99999", "CVE-2026-88888"} {
			if set.Has(c) {
				out[r] = append(out[r], c)
			}
		}
	}
	return out
}

// Each file that states rows of a release is read whole for what it lists, not only the CVEs the devices' packages need: every release an
// entry names, in any package (a binary, another source), any stream or pocket (Ubuntu Pro, FIPS, ESM) and any status (fixed, open,
// not affected, triage). An entry cut inside an Ubuntu ecosystem, or one naming no release, lists its CVE in every release ("*"), so it
// never looks unlisted; a codename this Vedette does not know names no release.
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
	want = map[string][]string{"26.04": {"CVE-2026-10001"}, "20.04": {"CVE-2026-10001"}, "24.04": {"CVE-2026-99999"}}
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

// A pull that parses a file stores what it lists in the pull's transaction, with the time of its content: the file's Last-Modified, or
// the start of its download when it sends none. A pull answered "not modified" keeps both (the file did not change), and the next parse
// replaces them whole.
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
	listed := func() (map[string]int, string) {
		t.Helper()
		rows, err := e.db.Reader().QueryContext(t.Context(), `SELECT release, cves, cve_count, content_at FROM feeds_distro_listed WHERE source_id = ? AND distro = 'debian'`, debianTrackerFeedID)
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
		return out, at
	}
	started := e.clock().UTC()
	if err := e.svc.Fetch(t.Context(), debianTrackerFeedID); err != nil {
		t.Fatal(err)
	}
	got, at := listed()
	if want := map[string]int{"11": 1, "12": 4, "13": 2, "14": 1}; !maps.Equal(got, want) || at != store.FormatTS(started) {
		t.Fatalf("first parse, no Last-Modified: %v at %s, want %v at %s", got, at, want, store.FormatTS(started))
	}
	e.setNow(e.clock().Add(time.Hour))
	if err := e.svc.Fetch(t.Context(), debianTrackerFeedID); err != nil || o.count("/tracker.json") != 2 {
		t.Fatal(err)
	}
	if again, at2 := listed(); !maps.Equal(again, got) || at2 != at {
		t.Fatalf("after 304: %v at %s, want what the parse stored (%v at %s)", again, at2, got, at)
	}
	text, etag = strings.Replace(debianJSON, `"CVE-2026-55555": {"releases": {"bookworm"`, `"CVE-2026-55555": {"releases": {"trixie"`, 1), `"v2"`
	lastModified = e.clock().Add(-30 * time.Minute).UTC().Format(http.TimeFormat)
	if err := e.svc.Fetch(t.Context(), debianTrackerFeedID); err != nil {
		t.Fatal(err)
	}
	got, at = listed()
	if want := map[string]int{"11": 1, "12": 3, "13": 3, "14": 1}; !maps.Equal(got, want) || at != store.FormatTS(e.clock().Add(-30*time.Minute).Truncate(time.Second)) {
		t.Fatalf("a changed file with a Last-Modified: %v at %s", got, at)
	}
}

// DistroFresh reads what the files list: the releases every feed of a fresh distribution lists, the oldest content time of its files,
// and per release the CVEs any of them lists, an unread entry's CVE in every release. A feed off, given up, stale or never parsed since
// the box kept the lists leaves the distribution out. The stamp changes with every pull and switch of those feeds.
func TestDistroFresh_WhatEveryFreshFeedLists(t *testing.T) {
	t.Parallel()
	s, db := newStore(t)
	now := epoch0
	set := func(id, set string, args ...any) {
		t.Helper()
		write(t, db, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(t.Context(), `UPDATE feeds_source SET `+set+` WHERE id = '`+id+`'`, args...)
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
	set(ubuntuVEXFeedID, `enabled = 1, failures = ?`, DistroGiveUpFailures)
	if _, ok := fresh()[DistroUbuntu]; ok {
		t.Fatalf("ubuntu-vex given up")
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
