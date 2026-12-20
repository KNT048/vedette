package feeds

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ulikunitz/xz"
)

// A fake of NVD's copy on GitHub (CVE-all.json.xz and CVE-all.meta) and of NVD's API (one CVE by ID, windows of changes) for the
// tests of the load of a new box from the copy.

// mirrorRec is one record of the copy (the cve object itself, as the repository lists it).
func mirrorRec(id string, pub, mod time.Time, endExcl string) string {
	return fmt.Sprintf(`{"id":%q,"published":%q,"lastModified":%q,"vulnStatus":"Analyzed","descriptions":[{"lang":"en","value":"Record %s"}],`+
		`"configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:acme:box:*:*:*:*:*:*:*:*","versionEndExcluding":%q}]}]}]}`,
		id, pub.UTC().Format("2006-01-02T15:04:05.000"), mod.UTC().Format("2006-01-02T15:04:05.000"), id, endExcl)
}

// mirrorModRE is the lastModified of a record of the copy.
var mirrorModRE = regexp.MustCompile(`"lastModified":"[^"]*"`)

// mirrorFixture is the files GitHub would serve.
type mirrorFixture struct {
	t        *testing.T
	modified time.Time // T
	items    []string
	count    int // cve_count; -1: the number of items
	jsonBody []byte
	xzBody   []byte
	meta     string

	badSum  bool // the meta file carries another checksum
	badSize int64
	stamp   string    // the file's own "timestamp": "" is T, "none" leaves it out
	newest  time.Time // the lastModified build gives the first record (the meta file's time is the newest record's); zero: T
}

// newMirror makes n records CVE-2026-<i>, published a month before now (inside the window), unchanged for ten days before T.
func newMirror(t *testing.T, now time.Time, n int) *mirrorFixture {
	t.Helper()
	f := &mirrorFixture{t: t, modified: now.Add(-5 * time.Hour), count: -1}
	for i := range n {
		f.items = append(f.items, mirrorRec(fmt.Sprintf("CVE-2026-%04d", 1000+i), now.AddDate(0, 0, -30), f.modified.AddDate(0, 0, -10), "2.0"))
	}
	return f
}

// build renders the files from the current items.
func (f *mirrorFixture) build() *mirrorFixture {
	f.t.Helper()
	count := f.count
	if count < 0 {
		count = len(f.items)
	}
	stamp := fmt.Sprintf(`"timestamp":%q,`, f.modified.UTC().Format("2006-01-02T15:04:05"))
	switch f.stamp {
	case "":
	case "none":
		stamp = ""
	default:
		stamp = fmt.Sprintf(`"timestamp":%q,`, f.stamp)
	}
	items := slices.Clone(f.items)
	if len(items) > 0 { // the newest record is of the meta file's time, as in the real copy
		newest := f.newest
		if newest.IsZero() {
			newest = f.modified
		}
		items[0] = mirrorModRE.ReplaceAllString(items[0], `"lastModified":"`+newest.UTC().Format("2006-01-02T15:04:05.000")+`"`)
	}
	f.jsonBody = []byte(fmt.Sprintf(`{%s"cve_count":%d,"feed_name":"CVE-all","source":"x","cve_items":[%s]}`, stamp, count, strings.Join(items, ",")))
	f.pack()
	return f
}

// pack compresses jsonBody and writes the meta file.
func (f *mirrorFixture) pack() {
	f.t.Helper()
	var b bytes.Buffer
	w, err := xz.NewWriter(&b)
	if err != nil {
		f.t.Fatal(err)
	}
	if _, err := w.Write(f.jsonBody); err != nil {
		f.t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		f.t.Fatal(err)
	}
	f.xzBody = b.Bytes()
	sum := sha256.Sum256(f.jsonBody)
	hexSum := hex.EncodeToString(sum[:])
	if f.badSum {
		hexSum = strings.Repeat("0", 64)
	}
	size := int64(len(f.jsonBody))
	if f.badSize > 0 {
		size = f.badSize
	}
	f.meta = fmt.Sprintf("lastModifiedDate:%s\r\nsize:%d\r\nzsize:%d\r\ngzsize:0\r\nsha256:%s\r\n", f.modified.UTC().Format(time.RFC3339), size, len(f.xzBody), hexSum)
}

// github is the fake: it serves the fixture under /gh/ and counts the requests; code answers the xz file with an error status.
type github struct {
	mu       sync.Mutex
	fix      *mirrorFixture
	metaCode int
	xzCode   int
	cutAfter int // the first answer for the file stops after this many bytes (a broken connection); 0: never
	ranges   []string
}

func (g *github) serve(o *origin) {
	o.serve("/gh/CVE-all.meta", func(w http.ResponseWriter, _ *http.Request) {
		g.mu.Lock()
		fix, code := g.fix, g.metaCode
		g.mu.Unlock()
		if code != 0 {
			w.WriteHeader(code)
			return
		}
		_, _ = w.Write([]byte(fix.meta))
	})
	o.serve("/gh/CVE-all.json.xz", func(w http.ResponseWriter, r *http.Request) {
		g.mu.Lock()
		fix, code, cut := g.fix, g.xzCode, g.cutAfter
		g.ranges = append(g.ranges, r.Header.Get("Range"))
		if r.Header.Get("Range") == "" {
			g.cutAfter = 0
		}
		g.mu.Unlock()
		if code != 0 {
			w.WriteHeader(code)
			return
		}
		if cut > 0 && r.Header.Get("Range") == "" {
			w.Header().Set("Content-Length", fmt.Sprint(len(fix.xzBody)))
			_, _ = w.Write(fix.xzBody[:cut])
			w.(http.Flusher).Flush()
			panic(http.ErrAbortHandler)
		}
		http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(fix.xzBody))
	})
}

func (g *github) rangeHeaders() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.Clone(g.ranges)
}

// nvdAPI answers NVD's API for the mirror tests: one CVE by ID (the records map, API-shaped; ids it has not get an empty answer),
// every other request an empty answer; it keeps what was asked.
type nvdAPI struct {
	mu      sync.Mutex
	records map[string]string // id -> the cve object as the API would give it
	asked   []string
	code    int // answers every request of one CVE with this status
}

func (n *nvdAPI) serve(o *origin) {
	o.serve("/nvd", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		n.mu.Lock()
		defer n.mu.Unlock()
		switch {
		case q.Get("cveId") != "":
			n.asked = append(n.asked, "id "+q.Get("cveId"))
			if n.code != 0 {
				w.WriteHeader(n.code)
				return
			}
			if rec, ok := n.records[q.Get("cveId")]; ok {
				_, _ = fmt.Fprintf(w, `{"totalResults":1,"vulnerabilities":[{"cve":%s}]}`, rec)
				return
			}
		case q.Get("pubStartDate") != "":
			n.asked = append(n.asked, "pub "+q.Get("pubStartDate"))
		case q.Get("lastModStartDate") != "":
			n.asked = append(n.asked, "mod "+q.Get("lastModStartDate"))
		default:
			n.asked = append(n.asked, "walk "+q.Get("startIndex"))
		}
		_, _ = fmt.Fprint(w, `{"totalResults":0,"vulnerabilities":[]}`)
	})
}

func (n *nvdAPI) requests() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.Clone(n.asked)
}

func (n *nvdAPI) kinds(kind string) int {
	c := 0
	for _, a := range n.requests() {
		if strings.HasPrefix(a, kind+" ") {
			c++
		}
	}
	return c
}

// mirrorEnv is a box whose nvd-recent is the only feed on, pointed at the fakes, with the copy's address as the default.
func mirrorEnv(t *testing.T, fix *mirrorFixture) (*env, *origin, *github, *nvdAPI) {
	t.Helper()
	e, o := pullEnv(t)
	e.only(recentFeedID)
	e.mirror(recentFeedID, o.url("/nvd"))
	e.svc.DataDir = t.TempDir()
	e.svc.mirror = &mirrorSeam{feedURL: o.url("/nvd"), base: o.url("/gh/")}
	g := &github{fix: fix}
	g.serve(o)
	n := &nvdAPI{records: map[string]string{}}
	n.serve(o)
	return e, o, g, n
}

// agree makes NVD's API answer for every record of the fixture as the copy has it.
func (n *nvdAPI) agree(fix *mirrorFixture) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, it := range fix.items {
		id := it[strings.Index(it, `"id":"`)+6:]
		id = id[:strings.Index(id, `"`)]
		n.records[id] = it
	}
}

func nvdRowCount(t *testing.T, e *env) int {
	return count(t, e.db, `SELECT count(*) FROM feeds_cve WHERE nvd_at IS NOT NULL`)
}

// A new box reads the copy: its records are stored without one request of the window's fill, the cursor says the data is complete
// from T on, the update asks only for what changed since T minus a day, and the feed says where the data came from.
func TestMirror_NewBoxLoadsFromTheCopy(t *testing.T) {
	t.Parallel()
	fix := newMirror(t, envStart, 60).build()
	e, o, _, n := mirrorEnv(t, fix)
	n.agree(fix)
	if err := e.svc.Fetch(t.Context(), recentFeedID); err != nil {
		t.Fatal(err)
	}
	if got := nvdRowCount(t, e); got != 60 || rowsOf(t, e.db, "feeds_cve_range") != 60 {
		t.Fatalf("stored %d NVD rows, %d ranges", got, rowsOf(t, e.db, "feeds_cve_range"))
	}
	if n.kinds("pub") != 0 || n.kinds("walk") != 0 {
		t.Fatalf("the window was filled from NVD's API: %v", n.requests())
	}
	wantFrom := fix.modified.Add(-24 * time.Hour).Format("2006-01-02T15:04:05.000Z")
	if !slices.Contains(n.requests(), "mod "+wantFrom) {
		t.Fatalf("the update did not start one day before the copy's time %s: %v", wantFrom, n.requests())
	}
	f := e.feed(recentFeedID)
	if f.Status != "ok" || f.Error == nil || !strings.Contains(*f.Error, "Loaded from NVD's copy on GitHub (fkie-cad/nvd-json-data-feeds), as of 5 Nov 2026, 07:00 UTC") {
		t.Fatalf("feed %+v %v", f, f.Error)
	}
	if m, _, err := e.svc.st.mirrorCursor(t.Context(), e.feed(recentFeedID).URL); err != nil || m == nil || m.Mode != mirrorDone || m.NextIndex != 60 {
		t.Fatalf("mirror cursor %+v %v", m, err)
	}
	if c, err := e.svc.st.recentCursor(t.Context()); err != nil || c == nil || c.Mode != modeDone {
		t.Fatalf("recent cursor %+v %v", c, err)
	}
	if o.count("/gh/CVE-all.meta") != 1 || o.count("/gh/CVE-all.json.xz") != 1 {
		t.Fatalf("GitHub was asked %d and %d times", o.count("/gh/CVE-all.meta"), o.count("/gh/CVE-all.json.xz"))
	}
}

// A new box has the exploited lists' NVD records inside the window before nvd-recent runs (nvd-kev comes first): it still loads the
// window from the copy, and those records stay as NVD's API gave them.
func TestMirror_NewBoxWithTheExploitedListsRecordsLoadsFromTheCopy(t *testing.T) {
	t.Parallel()
	fix := newMirror(t, envStart, 40).build()
	e, _, _, n := mirrorEnv(t, fix)
	n.agree(fix)
	err := writeDB(t.Context(), e.svc.DB, func(tx *sql.Tx) error {
		_, err := writeNVDRecords(t.Context(), tx, []NVDRecord{{CVE: "CVE-2026-1003", Published: envStart.AddDate(0, 0, -30), LastModified: fix.modified.AddDate(0, 0, -2), Status: "Analyzed", // inside the window
			Affected: []AffectedRow{{CPE: "cpe:2.3:a:acme:box:*:*:*:*:*:*:*:*", EndExcl: "9.9"}}}}, retention{all: true}, envStart.Add(-time.Hour))
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if have, _, err := e.svc.st.recentCount(t.Context(), e.clock()); err != nil || have == 0 {
		t.Fatalf("the box should hold a CVE of the window before the pull: %d %v", have, err)
	}
	if err := e.svc.Fetch(t.Context(), recentFeedID); err != nil {
		t.Fatal(err)
	}
	if n.kinds("pub") != 0 {
		t.Fatalf("the window was filled from NVD's API: %v", n.requests())
	}
	if got := nvdRowCount(t, e); got != 40 {
		t.Fatalf("stored %d", got)
	}
	if count(t, e.db, `SELECT count(*) FROM feeds_cve_range WHERE cve = 'CVE-2026-1003' AND end_excl = '9.9'`) != 1 {
		t.Fatal("the copy replaced a record NVD's API had given")
	}
}

// A copy that cannot be trusted is not used, and the window is filled by NVD's API as before: nothing of the copy is stored, the feed
// is not an error, and its note says why.
func TestMirror_UntrustedCopyFallsBackToTheAPI(t *testing.T) {
	t.Parallel()
	huge := strings.Repeat("x", 5<<20)
	cases := []struct {
		name  string
		build func(f *mirrorFixture)
		why   string
	}{
		{"checksum", func(f *mirrorFixture) { f.badSum = true; f.build() }, "the checksum does not match (twice)"},
		{"count", func(f *mirrorFixture) { f.count = 59; f.build() }, "says it holds 59 records and lists 60"},
		{"oversized record", func(f *mirrorFixture) {
			f.items[7] = strings.Replace(f.items[7], `"Record`, `"`+huge+` Record`, 1)
			f.build()
		}, "a record larger than 4 MB"},
		{"truncated JSON", func(f *mirrorFixture) {
			f.build()
			f.jsonBody = f.jsonBody[:len(f.jsonBody)/2]
			f.pack()
		}, "ends before its last record"},
		{"more than the meta file says", func(f *mirrorFixture) { f.build(); f.badSize = 1000; f.pack() }, "decompresses to more than its meta file says"},
		{"not xz", func(f *mirrorFixture) { f.build(); f.xzBody = []byte("not an xz file") }, "not a readable xz file"},
		{"too few records to compare", func(f *mirrorFixture) { f.items = f.items[:10]; f.build() }, "only 9 of its records could be compared"}, // the newest is too recent to ask
		{"file built before its newest record", func(f *mirrorFixture) {
			f.stamp = f.modified.AddDate(0, 0, -2).Format("2006-01-02T15:04:05")
			f.build()
		}, "its file was built (3 Nov 2026, 07:00 UTC) before the newest record its meta file names (5 Nov 2026, 07:00 UTC)"},
		{"file built long after its newest record", func(f *mirrorFixture) {
			f.modified = envStart.Add(-6*24*time.Hour - 23*time.Hour)   // the newest record 6 days 23 hours old
			f.stamp = envStart.Add(12 * time.Hour).Format(time.RFC3339) // built 7 days 11 hours after it (a box clock half a day behind)
			f.build()
		}, "more than 7 days after the newest record"},
		{"file built in the future", func(f *mirrorFixture) {
			f.stamp = envStart.AddDate(0, 0, 2).Format(time.RFC3339)
			f.build()
		}, "built in the future (7 Nov 2026, 12:00 UTC)"},
		{"meta file newer than its records", func(f *mirrorFixture) {
			f.newest = f.modified.AddDate(0, 0, -1) // the content stops a day before what the meta file says: the update would skip that day
			f.build()
		}, "its meta file says its newest record is of 5 Nov 2026, 07:00 UTC, and the newest record in its file is of 4 Nov 2026, 07:00 UTC"},
		{"no timestamp", func(f *mirrorFixture) { f.stamp = "none"; f.build() }, "no readable timestamp"},
		{"timestamp not a time", func(f *mirrorFixture) { f.stamp = "yesterday"; f.build() }, "no readable timestamp"},
		{"older than a week", func(f *mirrorFixture) { f.modified = envStart.AddDate(0, 0, -8); f.build() }, "older than 7 days"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			fix := newMirror(t, envStart, 60)
			c.build(fix)
			e, _, _, n := mirrorEnv(t, fix)
			n.agree(newMirror(t, envStart, 60))
			if err := e.svc.Fetch(t.Context(), recentFeedID); err != nil {
				t.Fatal(err)
			}
			if got := nvdRowCount(t, e); got != 0 {
				t.Fatalf("%d records of the copy were stored", got)
			}
			if n.kinds("pub") == 0 {
				t.Fatalf("NVD's API was not asked for the window: %v", n.requests())
			}
			f := e.feed(recentFeedID)
			if f.Status != "ok" || f.Error == nil || !strings.Contains(*f.Error, c.why) || !strings.Contains(*f.Error, "Vedette read NVD's API instead") {
				t.Fatalf("feed %q %v", f.Status, f.Error)
			}
			if m, _, err := e.svc.st.mirrorCursor(t.Context(), e.feed(recentFeedID).URL); err != nil || m == nil || m.Mode != mirrorFailed {
				t.Fatalf("mirror cursor %+v %v", m, err)
			}
		})
	}
}

// The release of 20 Dec 2026 as GitHub served it: the file was built at 01:00:15 UTC, and NVD's newest change in it was 08:38:36 UTC the
// day before (a Saturday: NVD changed nothing in between). The file's timestamp is a build time, the meta file's the newest record's, so a
// gap of a day is how the copy always looks after a quiet spell: the copy is used.
func TestMirror_QuietDayBeforeTheBuildIsUsed(t *testing.T) {
	t.Parallel()
	fix := newMirror(t, envStart, 60)
	fix.modified = time.Date(2026, 11, 4, 15, 38, 36, 0, time.UTC) // envStart is 5 Nov 12:00: the newest record 20 h 21 min before
	fix.newest = fix.modified.Add(990 * time.Millisecond)          // the meta file drops the fraction: 08:38:36 for 08:38:36.990
	fix.stamp = "2026-11-05T08:00:15+00:00"                        // built 16 h 22 min after it, as on 20 Dec
	fix.build()
	e, _, _, n := mirrorEnv(t, fix)
	n.agree(fix)
	if err := e.svc.Fetch(t.Context(), recentFeedID); err != nil {
		t.Fatal(err)
	}
	if got := nvdRowCount(t, e); got != 60 || n.kinds("pub") != 0 {
		t.Fatalf("stored %d from the copy; NVD's API asked: %v", got, n.requests())
	}
	if m, _, err := e.svc.st.mirrorCursor(t.Context(), e.feed(recentFeedID).URL); err != nil || m == nil || m.Mode != mirrorDone {
		t.Fatalf("mirror cursor %+v %v", m, err)
	}
}

// The bounds of the build timestamp: up to an hour before the newest record (two machines' clocks), up to 7 days after it, and up to a
// day after the box's clock.
func TestMirrorStampWhy_Bounds(t *testing.T) {
	t.Parallel()
	T := time.Date(2026, 12, 19, 8, 38, 36, 0, time.UTC)
	now := T.AddDate(0, 0, 7).Add(2 * time.Hour)
	for _, c := range []struct {
		at   time.Time
		want string // "" accepted, else a part of the reason
	}{
		{time.Date(2026, 12, 20, 1, 0, 15, 0, time.UTC), ""}, // the release of 20 Dec 2026
		{T, ""},
		{T.Add(-10 * time.Minute), ""},
		{T.Add(-time.Hour), ""},
		{T.Add(-time.Hour - time.Second), "before the newest record"},
		{T.AddDate(0, 0, 7), ""},
		{T.AddDate(0, 0, 7).Add(time.Second), "more than 7 days after"},
	} {
		got := mirrorStampWhy(c.at, T, now)
		if c.want == "" && got != "" || c.want != "" && !strings.Contains(got, c.want) {
			t.Errorf("built %s: %q, want %q", c.at, got, c.want)
		}
	}
	future := T.Add(time.Hour) // a box clock behind by up to a day still takes the copy
	if got := mirrorStampWhy(T.Add(time.Hour+24*time.Hour), T, future); got != "" {
		t.Errorf("a day ahead of the box's clock: %q", got)
	}
	if got := mirrorStampWhy(T.Add(time.Hour+24*time.Hour+time.Second), T, future); !strings.Contains(got, "in the future") {
		t.Errorf("more than a day ahead of the box's clock: %q", got)
	}
}

// A checksum that does not match is tried once more (the file and its meta file are separate requests and "latest" may move), and a
// copy that is right the second time is used.
func TestMirror_ChecksumMismatchIsFetchedOnce(t *testing.T) {
	t.Parallel()
	fix := newMirror(t, envStart, 40).build()
	good := fix.meta
	fix.badSum = true
	fix.pack()
	e, o, g, n := mirrorEnv(t, fix)
	n.agree(fix)
	o.serve("/gh/CVE-all.meta", func(w http.ResponseWriter, _ *http.Request) {
		g.mu.Lock()
		meta := fix.meta
		fix.meta = good // the first answer is the wrong one, the next request finds the meta file that matches
		g.mu.Unlock()
		_, _ = w.Write([]byte(meta))
	})
	if err := e.svc.Fetch(t.Context(), recentFeedID); err != nil {
		t.Fatal(err)
	}
	if got := nvdRowCount(t, e); got != 40 || n.kinds("pub") != 0 {
		t.Fatalf("stored %d, requests %v", got, n.requests())
	}
	if o.count("/gh/CVE-all.meta") != 2 || o.count("/gh/CVE-all.json.xz") != 2 {
		t.Fatalf("both files should be fetched twice: %d, %d", o.count("/gh/CVE-all.meta"), o.count("/gh/CVE-all.json.xz"))
	}
}

// Another address than NVD's own (a customer's proxy) never reads the copy.
func TestMirror_OtherAddressGetsNoCopy(t *testing.T) {
	t.Parallel()
	fix := newMirror(t, envStart, 40).build()
	e, o, _, n := mirrorEnv(t, fix)
	e.svc.mirror = &mirrorSeam{feedURL: "https://services.nvd.nist.gov/rest/json/cves/2.0", base: o.url("/gh/")}
	if err := e.svc.Fetch(t.Context(), recentFeedID); err != nil {
		t.Fatal(err)
	}
	if o.count("/gh/CVE-all.meta") != 0 || o.count("/gh/CVE-all.json.xz") != 0 || n.kinds("pub") == 0 {
		t.Fatalf("copy asked %d times, API %v", o.count("/gh/CVE-all.meta"), n.requests())
	}
}

// A box that has data never reloads from the copy: its next pull is the update from NVD's API alone.
func TestMirror_BoxWithDataNeverReloads(t *testing.T) {
	t.Parallel()
	fix := newMirror(t, envStart, 40).build()
	e, o, _, n := mirrorEnv(t, fix)
	n.agree(fix)
	if err := e.svc.Fetch(t.Context(), recentFeedID); err != nil {
		t.Fatal(err)
	}
	if got := nvdRowCount(t, e); got != 40 {
		t.Fatalf("first load stored %d", got)
	}
	e.setNow(envStart.Add(30 * time.Hour))
	for range 2 {
		before := o.count("/gh/CVE-all.meta") + o.count("/gh/CVE-all.json.xz")
		if err := e.svc.Fetch(t.Context(), recentFeedID); err != nil {
			t.Fatal(err)
		}
		if after := o.count("/gh/CVE-all.meta") + o.count("/gh/CVE-all.json.xz"); after != before {
			t.Fatalf("a box with data asked GitHub again")
		}
		e.setNow(e.clock().Add(30 * time.Hour))
	}
	// the same for a box whose cursor says done and whose catalogue holds data from NVD's API
	e2, o2, _, n2 := mirrorEnv(t, fix)
	n2.agree(fix)
	err := writeDB(t.Context(), e2.svc.DB, func(tx *sql.Tx) error {
		if _, err := writeNVDRecords(t.Context(), tx, []NVDRecord{{CVE: "CVE-2026-0001", Published: envStart.AddDate(0, 0, -3), LastModified: envStart.AddDate(0, 0, -2), Status: "Analyzed",
			Affected: []AffectedRow{{CPE: "cpe:2.3:a:acme:box:*:*:*:*:*:*:*:*", EndExcl: "1.0"}}}}, retention{all: true}, envStart); err != nil {
			return err
		}
		return saveNVDCursor(t.Context(), tx, selectorRecent, recentCursor{URL: o2.url("/nvd"), Mode: modeDone, From: envStart.Add(-time.Hour), To: envStart.Add(-time.Hour), Until: envStart.Add(-time.Hour)})
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := e2.svc.Fetch(t.Context(), recentFeedID); err != nil {
		t.Fatal(err)
	}
	if o2.count("/gh/CVE-all.meta") != 0 || n2.kinds("mod") != 1 {
		t.Fatalf("copy asked %d times, API %v", o2.count("/gh/CVE-all.meta"), n2.requests())
	}
}

// The copy fills gaps only: a CVE that already has an NVD record keeps it, whatever the copy says.
func TestMirror_NeverReplacesARecordOfNVD(t *testing.T) {
	t.Parallel()
	fix := newMirror(t, envStart, 40).build()
	e, _, _, n := mirrorEnv(t, fix)
	n.agree(fix)
	err := writeDB(t.Context(), e.svc.DB, func(tx *sql.Tx) error {
		_, err := writeNVDRecords(t.Context(), tx, []NVDRecord{{CVE: "CVE-2026-1003", Published: envStart.AddDate(0, 0, -500), LastModified: envStart.AddDate(0, 0, -40), Status: "Analyzed", // outside the window: the box has no data in it
			Affected: []AffectedRow{{CPE: "cpe:2.3:a:acme:box:*:*:*:*:*:*:*:*", EndExcl: "9.9"}}}}, retention{all: true}, envStart.Add(-time.Hour))
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	e.svc.Pins = func(context.Context) ([]string, error) { return []string{"CVE-2026-1003"}, nil } // a finding holds it: it stays
	if err := e.svc.Fetch(t.Context(), recentFeedID); err != nil {
		t.Fatal(err)
	}
	if got := nvdRowCount(t, e); got != 40 {
		t.Fatalf("stored %d", got)
	}
	if end := count(t, e.db, `SELECT count(*) FROM feeds_cve_range WHERE cve = 'CVE-2026-1003' AND end_excl = '9.9'`); end != 1 ||
		count(t, e.db, `SELECT count(*) FROM feeds_cve_range WHERE cve = 'CVE-2026-1003' AND end_excl = '2.0'`) != 0 {
		t.Fatal("the copy replaced a record NVD's API had given")
	}
	if count(t, e.db, `SELECT count(*) FROM feeds_cve_range WHERE cve = 'CVE-2026-1004' AND end_excl = '2.0'`) != 1 {
		t.Fatal("the copy did not fill a gap")
	}
}

// The records of the exploited lists the box asked NVD's API for are compared with the copy's: a copy that disagrees is not used.
func TestMirror_ExploitedListRecordsCrossCheck(t *testing.T) {
	t.Parallel()
	for _, disagree := range []bool{false, true} {
		t.Run(fmt.Sprint("disagree=", disagree), func(t *testing.T) {
			t.Parallel()
			fix := newMirror(t, envStart, 60)
			fix.items = fix.items[:30] // too few random samples to decide on their own
			fix.build()
			e, _, _, n := mirrorEnv(t, fix)
			n.mu.Lock()
			n.code = http.StatusNotFound // NVD answers no random sample: only the exploited list's records are compared
			n.mu.Unlock()
			end := "2.0"
			if disagree {
				end = "9.9"
			}
			err := writeDB(t.Context(), e.svc.DB, func(tx *sql.Tx) error {
				var recs []NVDRecord
				var ids []string
				for i := range 25 {
					id := fmt.Sprintf("CVE-2025-%04d", 5000+i)
					ids = append(ids, id)
					recs = append(recs, NVDRecord{CVE: id, Published: envStart.AddDate(0, 0, -500), LastModified: fix.modified.AddDate(0, 0, -10), Status: "Analyzed",
						Affected: []AffectedRow{{CPE: "cpe:2.3:a:acme:box:*:*:*:*:*:*:*:*", EndExcl: end}}})
					fix.items = append(fix.items, mirrorRec(id, envStart.AddDate(0, 0, -500), fix.modified.AddDate(0, 0, -10), "2.0"))
				}
				if _, err := writeNVDRecords(t.Context(), tx, recs, retention{all: true}, envStart.Add(-48*time.Hour)); err != nil {
					return err
				}
				for _, id := range ids {
					if _, err := tx.ExecContext(t.Context(), `INSERT INTO feeds_kev (cve, list, source_id, vendor, product, name, date_added, updated_at)
VALUES (?, 'cisa', 'cisa-kev', 'Acme', 'Box', 'x', '2026-11-01', '2026-11-01T00:00:00.000Z')`, id); err != nil {
						return err
					}
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			fix.build()
			if err := e.svc.Fetch(t.Context(), recentFeedID); err != nil {
				t.Fatal(err)
			}
			used := nvdRowCount(t, e) > 25
			if used == disagree {
				t.Fatalf("copy used: %v (disagree %v); feed note %v", used, disagree, e.feed(recentFeedID).Error)
			}
			if disagree {
				if note := e.feed(recentFeedID).Error; note == nil || !strings.Contains(*note, "25 of 25 of its records differ from NVD's") {
					t.Fatalf("note %v", note)
				}
			}
		})
	}
}

// Random older CVEs are asked of NVD by ID, and a copy that differs from NVD on them is not used.
func TestMirror_RandomSamplesDecide(t *testing.T) {
	t.Parallel()
	fix := newMirror(t, envStart, 60).build()
	e, _, _, n := mirrorEnv(t, fix)
	n.agree(fix)
	n.mu.Lock()
	for id := range n.records { // NVD's own answer differs
		n.records[id] = strings.Replace(n.records[id], `"versionEndExcluding":"2.0"`, `"versionEndExcluding":"3.0"`, 1)
	}
	n.mu.Unlock()
	if err := e.svc.Fetch(t.Context(), recentFeedID); err != nil {
		t.Fatal(err)
	}
	if got := nvdRowCount(t, e); got != 0 {
		t.Fatalf("stored %d", got)
	}
	if asked := n.kinds("id"); asked != mirrorSamples {
		t.Fatalf("NVD was asked for %d random CVEs: %v", asked, n.requests())
	}
	if note := e.feed(recentFeedID).Error; note == nil || !strings.Contains(*note, "of its records differ from NVD's") {
		t.Fatalf("note %v", note)
	}
}

// GitHub not answering is no failure of the feed: NVD's API loads the window, and the copy is tried again only after a day.
func TestMirror_GitHubDownTriesAgainAfterADay(t *testing.T) {
	t.Parallel()
	fix := newMirror(t, envStart, 40).build()
	e, o, g, n := mirrorEnv(t, fix)
	n.agree(fix)
	g.metaCode = http.StatusNotFound
	rp := func() *recentPull { return &recentPull{src: e.feed(recentFeedID), run: &nvdRun{}} }
	wait := func() bool { return true }
	show := func(string) {}
	r, err := e.svc.loadMirror(t.Context(), rp(), envStart, false, wait, show)
	if err != nil || r.kind != mirrorFallback || o.count("/gh/CVE-all.meta") != 1 {
		t.Fatalf("%+v %v, meta asked %d", r, err, o.count("/gh/CVE-all.meta"))
	}
	g.mu.Lock()
	g.metaCode = 0
	g.mu.Unlock()
	r, err = e.svc.loadMirror(t.Context(), rp(), envStart.Add(23*time.Hour), false, wait, show)
	if err != nil || r.kind != mirrorFallback || o.count("/gh/CVE-all.meta") != 1 {
		t.Fatalf("within the day: %+v %v, meta asked %d", r, err, o.count("/gh/CVE-all.meta"))
	}
	e.setNow(envStart.Add(25 * time.Hour))
	fix.modified = e.clock().Add(-2 * time.Hour)
	fix.build()
	r, err = e.svc.loadMirror(t.Context(), rp(), e.clock(), false, wait, show)
	if err != nil || r.kind != mirrorApplied || o.count("/gh/CVE-all.meta") != 2 {
		t.Fatalf("after the day: %+v %v, meta asked %d", r, err, o.count("/gh/CVE-all.meta"))
	}
}

// A download that breaks goes on from the byte it reached at the next pull (Range), and the feed says where it stands meanwhile.
func TestMirror_DownloadResumes(t *testing.T) {
	t.Parallel()
	fix := newMirror(t, envStart, 60).build()
	e, _, g, n := mirrorEnv(t, fix)
	n.agree(fix)
	g.cutAfter = len(fix.xzBody) / 2
	if err := e.svc.Fetch(t.Context(), recentFeedID); err != nil {
		t.Fatal(err)
	}
	if got := nvdRowCount(t, e); got != 0 || n.kinds("pub") != 0 {
		t.Fatalf("the first pull stored %d and asked %v", got, n.requests())
	}
	if shown := e.shown(recentFeedID); shown.Error == nil || !strings.Contains(*shown.Error, "Loading NVD's records from its copy on GitHub (fkie-cad/nvd-json-data-feeds): downloading, ") {
		t.Fatalf("progress %q", orEmpty(shown.Error))
	}
	if err := e.svc.Fetch(t.Context(), recentFeedID); err != nil {
		t.Fatal(err)
	}
	if got := nvdRowCount(t, e); got != 60 || n.kinds("pub") != 0 {
		t.Fatalf("stored %d, asked %v", got, n.requests())
	}
	if rs := g.rangeHeaders(); len(rs) != 2 || rs[0] != "" || rs[1] != fmt.Sprintf("bytes=%d-", len(fix.xzBody)/2) {
		t.Fatalf("the second request did not go on from the byte reached: %q", rs)
	}
}

// Writing goes on from the record it reached: a pull that ends after a batch leaves the cursor there, the next one stores the rest
// (every write is idempotent).
func TestMirror_WriteResumes(t *testing.T) {
	t.Parallel()
	fix := newMirror(t, envStart, 2500).build()
	e, _, _, n := mirrorEnv(t, fix)
	n.agree(fix)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	e.svc.afterMirrorBatch = func(next int) {
		if next == 1000 {
			cancel()
		}
	}
	rp := &recentPull{src: e.feed(recentFeedID), run: &nvdRun{}}
	r, err := e.svc.loadMirror(ctx, rp, envStart, false, func() bool { return true }, func(string) {})
	if err != nil || r.kind != mirrorLater {
		t.Fatalf("%+v %v", r, err)
	}
	m, _, err := e.svc.st.mirrorCursor(t.Context(), e.feed(recentFeedID).URL)
	if err != nil || m == nil || m.Mode != mirrorWrite || m.NextIndex != 1000 || m.Total != 2500 {
		t.Fatalf("cursor %+v %v", m, err)
	}
	if got := nvdRowCount(t, e); got != 1000 {
		t.Fatalf("stored %d", got)
	}
	e.svc.afterMirrorBatch = nil
	rp = &recentPull{src: e.feed(recentFeedID), run: &nvdRun{}}
	r, err = e.svc.loadMirror(t.Context(), rp, envStart, false, func() bool { return true }, func(string) {})
	if err != nil || r.kind != mirrorApplied || r.count != 2500 {
		t.Fatalf("%+v %v", r, err)
	}
	if got := nvdRowCount(t, e); got != 2500 {
		t.Fatalf("stored %d", got)
	}
	if c, _ := e.svc.st.recentCursor(t.Context()); c == nil || c.Mode != modeDone || !c.Until.Equal(fix.modified) {
		t.Fatalf("the window is complete up to the copy's time: %+v", c)
	}
}

// The pass over NVD's whole set, owed because a signal source named hundreds of older CVEs, reads the copy that is still on the disk
// (gaps only) instead of walking 200 pages of NVD's API, and ends like a walk that finished.
func TestMirror_WalkReadsTheKeptCopy(t *testing.T) {
	t.Parallel()
	fix := newMirror(t, envStart, 20)
	var old []string
	for i := range 320 { // published long ago: outside the window, so the fill does not keep them
		id := fmt.Sprintf("CVE-2019-%04d", 1000+i)
		old = append(old, id)
		fix.items = append(fix.items, mirrorRec(id, envStart.AddDate(-5, 0, 0), fix.modified.AddDate(0, 0, -400), "1.5"))
	}
	fix.build()
	e, o, _, n := mirrorEnv(t, fix)
	n.agree(fix)
	if err := e.svc.Fetch(t.Context(), recentFeedID); err != nil {
		t.Fatal(err)
	}
	if got := nvdRowCount(t, e); got != 20 {
		t.Fatalf("the fill kept %d", got)
	}
	err := writeDB(t.Context(), e.svc.DB, func(tx *sql.Tx) error {
		for _, id := range old { // a public signal now says they are exploited
			if err := ensureCVE(t.Context(), tx, id, "2026-11-05T00:00:00.000Z"); err != nil {
				return err
			}
			if _, err := tx.ExecContext(t.Context(), `INSERT INTO feeds_signal (cve, kind, source, first_seen, stored_at, last_seen, qualifies)
VALUES (?, 'exploited', ?, '2026-11-05T00:00:00.000Z', '2026-11-05T00:00:00.000Z', '2026-11-05T00:00:00.000Z', 1)`, id, nucleiFeedID); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Fetch(t.Context(), recentFeedID); err != nil {
		t.Fatal(err)
	}
	if got := nvdRowCount(t, e); got != 340 {
		t.Fatalf("the pass stored %d NVD records, want 340", got)
	}
	if n.kinds("walk") != 0 || o.count("/gh/CVE-all.json.xz") != 1 {
		t.Fatalf("API %v, file asked %d times", n.requests(), o.count("/gh/CVE-all.json.xz"))
	}
	if w, err := e.svc.st.nvdCursor(t.Context(), selectorWalk); err != nil || w == nil || w.Mode != modeDone || w.Total != 340 {
		t.Fatalf("walk cursor %+v %v", w, err)
	}
}

// Fix history: while CVEs wait for their history the feed is pulled again at the next check, not an hour later, unless NVD said 429
// within 15 minutes.
func TestFixHistory_BacklogIsOwedAtTheNextCheck(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.only(fixHistoryFeedID)
	ctx := t.Context()
	if err := writeDB(ctx, e.svc.DB, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE feeds_source SET status = 'ok', failures = 0, last_success = ?, last_fetch = ? WHERE id = ?`,
			envStart.Format("2006-01-02T15:04:05.000Z"), envStart.Format("2006-01-02T15:04:05.000Z"), fixHistoryFeedID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	now := envStart.Add(6 * time.Minute)
	due := func() bool {
		r, err := e.svc.st.source(ctx, fixHistoryFeedID)
		if err != nil {
			t.Fatal(err)
		}
		return e.svc.dueNow(ctx, r, now, nil, nil).due
	}
	if due() {
		t.Fatal("due with no backlog")
	}
	e.svc.nvdMu.Lock()
	e.svc.historyBacklog = true
	e.svc.nvd429At = now.Add(-10 * time.Minute)
	e.svc.nvdMu.Unlock()
	if due() {
		t.Fatal("due 10 minutes after NVD said 429")
	}
	e.svc.nvdMu.Lock()
	e.svc.nvd429At = now.Add(-16 * time.Minute)
	e.svc.nvdMu.Unlock()
	if !due() {
		t.Fatal("a backlog is not owed at the next check")
	}
}

// A copy whose meta file says a time after now (a box clock that is behind, or a file that claims what is not so yet) counts as of now:
// the update then asks from one day before now, and the window is complete up to no later than now.
func TestMirror_FutureTimeIsClamped(t *testing.T) {
	t.Parallel()
	fix := newMirror(t, envStart, 40)
	fix.modified = envStart.Add(3 * time.Hour)
	fix.build()
	e, _, _, n := mirrorEnv(t, fix)
	n.agree(fix)
	rp := &recentPull{src: e.feed(recentFeedID), run: &nvdRun{}}
	r, err := e.svc.loadMirror(t.Context(), rp, envStart, false, func() bool { return true }, func(string) {})
	if err != nil || r.kind != mirrorApplied || !r.modified.Equal(envStart) {
		t.Fatalf("%+v %v", r, err)
	}
	if c, _ := e.svc.st.recentCursor(t.Context()); c == nil || c.Mode != modeDone || !c.Until.Equal(envStart) {
		t.Fatalf("the window is complete up to now, not later: %+v", c)
	}
}

// The exploited lists' records always come from NVD's API: the copy writes none of their CVEs, and a record that says "Rejected" is
// never written from the copy, so a copy cannot turn an exploited CVE into a rejected one.
func TestMirror_ExploitedAndRejectedRecordsAreNotWritten(t *testing.T) {
	t.Parallel()
	fix := newMirror(t, envStart, 60)
	fix.items[5] = strings.Replace(fix.items[5], `"vulnStatus":"Analyzed"`, `"vulnStatus":"Rejected"`, 1)           // CVE-2026-1005: rejected
	fix.items[9] = strings.Replace(fix.items[9], `"vulnStatus":"Analyzed"`, `"vulnStatus":"Rejected"`, 1)           // CVE-2026-1009: on the CISA list too
	fix.items[11] = strings.Replace(fix.items[11], `"versionEndExcluding":"2.0"`, `"versionEndExcluding":"7.7"`, 1) // CVE-2026-1011: on the VulnCheck list
	fix.build()
	e, _, _, n := mirrorEnv(t, fix)
	n.agree(fix)
	for _, id := range []string{"CVE-2026-1009", "CVE-2026-1011", "CVE-2026-1012"} { // NVD's own records of them say 8.8
		n.mu.Lock()
		n.records[id] = mirrorRec(id, envStart.AddDate(0, 0, -30), fix.modified.AddDate(0, 0, -10), "8.8")
		n.mu.Unlock()
	}
	err := writeDB(t.Context(), e.svc.DB, func(tx *sql.Tx) error {
		for id, src := range map[string]string{"CVE-2026-1009": "cisa-kev", "CVE-2026-1011": "vulncheck-kev", "CVE-2026-1012": "cisa-kev"} {
			if err := ensureCVE(t.Context(), tx, id, "2026-11-05T00:00:00.000Z"); err != nil {
				return err
			}
			if _, err := tx.ExecContext(t.Context(), `INSERT INTO feeds_kev (cve, list, source_id, vendor, product, name, date_added, updated_at)
VALUES (?, ?, ?, 'Acme', 'Box', 'x', '2026-11-01', '2026-11-01T00:00:00.000Z')`, id, strings.TrimSuffix(src, "-kev"), src); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Fetch(t.Context(), recentFeedID); err != nil {
		t.Fatal(err)
	}
	if got := nvdRowCount(t, e); got != 59 { // 60 less the rejected one; the three on the lists came from NVD's API
		t.Fatalf("stored %d NVD records", got)
	}
	for _, id := range []string{"CVE-2026-1009", "CVE-2026-1011", "CVE-2026-1012"} {
		if count(t, e.db, `SELECT count(*) FROM feeds_cve_range WHERE cve = ? AND end_excl = '8.8'`, id) != 1 ||
			count(t, e.db, `SELECT count(*) FROM feeds_cve_range WHERE cve = ? AND end_excl <> '8.8'`, id) != 0 ||
			count(t, e.db, `SELECT count(*) FROM feeds_cve WHERE cve = ? AND nvd_status = 'Analyzed'`, id) != 1 {
			t.Fatalf("%s: its record is not the one NVD's API gave", id)
		}
	}
	if count(t, e.db, `SELECT count(*) FROM feeds_cve WHERE cve = 'CVE-2026-1005'`) != 0 {
		t.Fatal("a rejected record was written from the copy")
	}
}

// A box with data that was off for more than 60 days refills the window from NVD's API, which replaces what NVD changed meanwhile;
// the copy only fills gaps and would leave those rows as they were.
func TestMirror_BoxWithDataOffForMonthsRefillsFromTheAPI(t *testing.T) {
	t.Parallel()
	fix := newMirror(t, envStart, 40).build()
	e, o, _, n := mirrorEnv(t, fix)
	n.agree(fix)
	err := writeDB(t.Context(), e.svc.DB, func(tx *sql.Tx) error {
		if _, err := writeNVDRecords(t.Context(), tx, []NVDRecord{{CVE: "CVE-2026-0001", Published: envStart.AddDate(0, 0, -100), LastModified: envStart.AddDate(0, 0, -95), Status: "Analyzed",
			Affected: []AffectedRow{{CPE: "cpe:2.3:a:acme:box:*:*:*:*:*:*:*:*", EndExcl: "1.0"}}}}, retention{all: true}, envStart.AddDate(0, 0, -90)); err != nil {
			return err
		}
		old := envStart.AddDate(0, 0, -90)
		return saveNVDCursor(t.Context(), tx, selectorRecent, recentCursor{URL: o.url("/nvd"), Mode: modeDone, From: old, To: old, Until: old})
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Fetch(t.Context(), recentFeedID); err != nil {
		t.Fatal(err)
	}
	if o.count("/gh/CVE-all.meta") != 0 || o.count("/gh/CVE-all.json.xz") != 0 {
		t.Fatal("a box with data read the copy")
	}
	if n.kinds("pub") == 0 {
		t.Fatalf("the window was not refilled from NVD's API: %v", n.requests())
	}
}

// A load from the copy that a pull left half written goes on at the next pull, from where it stopped, though the box now holds CVEs
// of the window (through the whole pull: no fall back to NVD's API, no second download).
func TestMirror_InterruptedLoadGoesOnThroughThePull(t *testing.T) {
	t.Parallel()
	fix := newMirror(t, envStart, 2500).build()
	e, o, _, n := mirrorEnv(t, fix)
	n.agree(fix)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	e.svc.afterMirrorBatch = func(next int) {
		if next == 1000 {
			cancel()
		}
	}
	_ = e.svc.Fetch(ctx, recentFeedID)
	if got := nvdRowCount(t, e); got != 1000 {
		t.Fatalf("the first pull stored %d", got)
	}
	e.svc.afterMirrorBatch = nil
	if err := e.svc.Fetch(t.Context(), recentFeedID); err != nil {
		t.Fatal(err)
	}
	if got := nvdRowCount(t, e); got != 2500 {
		t.Fatalf("stored %d after the second pull", got)
	}
	if n.kinds("pub") != 0 || o.count("/gh/CVE-all.json.xz") != 1 {
		t.Fatalf("API %v, file asked %d times", n.requests(), o.count("/gh/CVE-all.json.xz"))
	}
	if m, _, err := e.svc.st.mirrorCursor(t.Context(), e.feed(recentFeedID).URL); err != nil || m == nil || m.Mode != mirrorDone || m.NextIndex != 2500 {
		t.Fatalf("mirror cursor %+v %v", m, err)
	}
	if c, _ := e.svc.st.recentCursor(t.Context()); c == nil || c.Mode != modeDone {
		t.Fatalf("recent cursor %+v", c)
	}
}

// The copy is not read before the CISA exploited list is on the box (it leaves that list's CVEs to NVD's API): the pull waits for the
// next check, with nothing asked of GitHub or NVD; a list whose pulls fail ends in NVD's API; a box with the list off does not wait.
func TestMirror_WaitsForTheExploitedList(t *testing.T) {
	t.Parallel()
	fix := newMirror(t, envStart, 40).build()
	e, o, _, n := mirrorEnv(t, fix)
	n.agree(fix)
	e.only(recentFeedID, kevFeedID)
	if err := e.svc.Fetch(t.Context(), recentFeedID); err != nil {
		t.Fatal(err)
	}
	if o.count("/gh/CVE-all.meta") != 0 || len(n.requests()) != 0 || nvdRowCount(t, e) != 0 {
		t.Fatalf("a pull went on before the list loaded: %v", n.requests())
	}
	if shown := e.shown(recentFeedID); shown.Error == nil || !strings.Contains(*shown.Error, "waiting for the CISA exploited list") {
		t.Fatalf("progress %q", orEmpty(shown.Error))
	}
	if f := e.feed(recentFeedID); f.Status == "error" {
		t.Fatalf("waiting is no error: %+v", f)
	}
	// its pulls fail: NVD's API fills the window
	if err := writeDB(t.Context(), e.svc.DB, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(t.Context(), `UPDATE feeds_source SET status = 'error', failures = 3 WHERE id = 'cisa-kev'`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Fetch(t.Context(), recentFeedID); err != nil {
		t.Fatal(err)
	}
	if o.count("/gh/CVE-all.meta") != 0 || n.kinds("pub") == 0 {
		t.Fatalf("failing list: copy asked %d, API %v", o.count("/gh/CVE-all.meta"), n.requests())
	}
}

func TestMirror_LoadsOnceTheExploitedListHasLoaded(t *testing.T) {
	t.Parallel()
	fix := newMirror(t, envStart, 40).build()
	e, o, _, n := mirrorEnv(t, fix)
	n.agree(fix)
	e.only(recentFeedID, kevFeedID)
	if err := e.svc.Fetch(t.Context(), recentFeedID); err != nil {
		t.Fatal(err)
	}
	if o.count("/gh/CVE-all.meta") != 0 {
		t.Fatal("read the copy before the list loaded")
	}
	if err := writeDB(t.Context(), e.svc.DB, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(t.Context(), `UPDATE feeds_source SET status = 'ok', last_success = ?, failures = 0 WHERE id = 'cisa-kev'`, envStart.Format("2006-01-02T15:04:05.000Z"))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Fetch(t.Context(), recentFeedID); err != nil {
		t.Fatal(err)
	}
	if got := nvdRowCount(t, e); got != 40 || n.kinds("pub") != 0 {
		t.Fatalf("stored %d, API %v", got, n.requests())
	}
}
