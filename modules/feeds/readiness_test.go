package feeds

import (
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/knt048/vedette/core/store"
)

// Fetch all asks for the feeds that are on and not up to date, says why it skipped the others, starts both lanes, and a viewer
// cannot press it.
func TestFetchAll_AsksForWhatIsNotUpToDate(t *testing.T) {
	t.Parallel()
	e, o := pullEnv(t)
	e.only("et-open", "abusech-feodo", dropFeedID)
	e.mirror("et-open", o.url("/et.txt"))
	e.mirror("abusech-feodo", o.url("/feodo.txt"))
	e.mirror(dropFeedID, o.url("/drop_v4.json"))
	o.body("/et.txt", `"e1"`, "185.220.101.47\n")
	o.body("/feodo.txt", `"f1"`, "45.33.32.156\n")
	o.body("/drop_v4.json", `"d1"`, dropBody)
	if c, b := e.fetch("abusech-feodo"); c != 200 || at(b, "status") != "ok" || at(b, "state") != StateOK {
		t.Fatalf("Fetch now: %d %v", c, b)
	}
	w := &wakes{}
	e.svc.Wake = w.wake

	if c, _, _ := e.do("POST", "/feeds/fetch-all", "viewer", ""); c != http.StatusForbidden {
		t.Fatalf("viewer: %d", c)
	}
	c, b, _ := e.do("POST", "/feeds/fetch-all", "admin", "")
	if c != http.StatusAccepted || at(b, "requested") != 1.0 {
		t.Fatalf("fetch all: %d %v", c, b)
	}
	reasons := map[string]string{}
	for _, k := range b["skipped"].([]any) {
		reasons[at(k, "id").(string)] = at(k, "reason").(string)
	}
	if len(reasons) != 2 || reasons["abusech-feodo"] != SkipRecent || reasons[dropFeedID] != SkipSetup {
		t.Fatalf("skipped: %v", reasons)
	}
	if _, asked := e.svc.requestFor("et-open"); !asked {
		t.Fatal("et-open was not asked for")
	}
	if got := w.all(); !slices.Equal(got, []string{JobPull, JobPullHeavy}) {
		t.Fatalf("woke %v", got)
	}
	if err := e.runPull(t.Context()); err != nil {
		t.Fatal(err)
	}
	if o.count("/et.txt") != 1 || o.count("/feodo.txt") != 1 || o.count("/drop_v4.json") != 0 {
		t.Fatalf("pulled: et-open %d, feodo %d, DROP %d", o.count("/et.txt"), o.count("/feodo.txt"), o.count("/drop_v4.json"))
	}
	if n := countRows(t, e, `SELECT count(*) FROM core_audit WHERE action = 'feeds.fetch_all'`); n != 1 {
		t.Fatalf("%d audit rows", n)
	}
}

// The first load waits for the exploited list's first good pull, and for one finished pull of every other vulnerability feed (a
// failure settles it); once complete, it stays complete.
func TestReadiness_FirstLoad(t *testing.T) {
	t.Parallel()
	e, o := pullEnv(t)
	e.only(kevFeedID, nodeLineFeedID)
	e.mirror(kevFeedID, o.url("/kev.json"))
	e.mirror(nodeLineFeedID, o.url("/node.json"))
	o.serve("/kev.json", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) })
	o.serve("/node.json", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) })
	read := func() map[string]any {
		t.Helper()
		c, b, _ := e.do("GET", "/feeds/readiness", "viewer", "")
		if c != 200 {
			t.Fatalf("readiness: %d %v", c, b)
		}
		return b
	}
	waiting := func(b map[string]any) []string {
		var ids []string
		for _, f := range b["waiting"].([]any) {
			ids = append(ids, at(f, "id").(string))
		}
		slices.Sort(ids)
		return ids
	}
	ids := func(list any) []string {
		var out []string
		for _, f := range list.([]any) {
			out = append(out, at(f, "id").(string))
		}
		slices.Sort(out)
		return out
	}
	b := read()
	if b["ready"] != false || at(b, "total") != 2.0 || at(b, "settled") != 0.0 || !slices.Equal(waiting(b), []string{kevFeedID, nodeLineFeedID}) {
		t.Fatalf("before any pull: %v", b)
	}
	// both fail: the line feed settles (tried), the CISA list does not (findings need it)
	if err := e.runPull(t.Context()); err != nil {
		t.Fatal(err)
	}
	b = read()
	if b["ready"] != false || at(b, "settled") != 1.0 || !slices.Equal(waiting(b), []string{kevFeedID}) || len(b["recent"].([]any)) != 2 {
		t.Fatalf("after failures: %v", b)
	}
	if at(b, "waiting", 0, "state") != StateRetry || at(b, "waiting", 0, "next_at") == nil {
		t.Fatalf("the CISA list's wait: %v", at(b, "waiting", 0))
	}
	o.body("/kev.json", `"v1"`, testFile(t, "kev.json"))
	if c, _ := e.fetch(kevFeedID); c != 200 {
		t.Fatal(c)
	}
	b = read()
	if b["ready"] != true || b["ready_at"] == nil || at(b, "settled") != 2.0 || len(waiting(b)) != 0 {
		t.Fatalf("loaded: %v", b)
	}
	// a feed turned on later does not make the box "loading" again: the devices do not wait for it either, so it loads in the background
	if c, _ := e.put(nvdFeedID, `{"enabled":true}`); c != 200 {
		t.Fatal(c)
	}
	if b2 := read(); b2["ready"] != true || b2["ready_at"] != b["ready_at"] || len(waiting(b2)) != 0 || !slices.Equal(ids(b2["background"]), []string{nvdFeedID}) {
		t.Fatalf("after turning NVD on: %v", b2)
	}
}

// countRows runs a count query on the env's database.
func countRows(t *testing.T, e *env, q string) int {
	t.Helper()
	var n int
	if err := e.db.Reader().QueryRowContext(t.Context(), q).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// A distribution feed no device needs is not waited for (a new box still pulls it once).
func TestReadiness_SkipsADistributionNoDeviceNeeds(t *testing.T) {
	t.Parallel()
	e, _ := pullEnv(t)
	e.only(kevFeedID, debianTrackerFeedID, ubuntuOSVFeedID)
	e.svc.Inventory = &distroInv{got: map[string]map[string]bool{DistroUbuntu: {"sudo": true}}}
	r, err := e.svc.Readiness(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, f := range r.Waiting {
		ids = append(ids, f.ID)
	}
	slices.Sort(ids)
	if !slices.Equal(ids, []string{kevFeedID, ubuntuOSVFeedID}) || r.Total != 2 {
		t.Fatalf("waiting %v of %d", ids, r.Total)
	}
}

// The mark that ends the first load is for good, so it is decided from the devices as they are now, never from the distributions kept
// for a minute: a device added since is waited for.
func TestReadiness_TheFirstLoadMarkSeesADeviceAddedJustNow(t *testing.T) {
	t.Parallel()
	e, _ := pullEnv(t)
	e.only(kevFeedID, ubuntuOSVFeedID)
	e.svc.Inventory = &distroInv{}
	if _, err := e.svc.Readiness(t.Context()); err != nil {
		t.Fatal(err)
	}
	e.svc.Inventory = &distroInv{got: map[string]map[string]bool{DistroUbuntu: {"sudo": true}}}
	e.loadKEV()
	sqlDo(t, e.db, `UPDATE feeds_source SET last_fetch = ?1, last_success = ?1 WHERE id = 'cisa-kev'`, store.FormatTS(e.clock()))
	r, err := e.svc.Readiness(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if r.Ready || len(r.Waiting) != 1 || r.Waiting[0].ID != ubuntuOSVFeedID {
		t.Fatalf("ready %v, waiting %+v: want the added device's distribution waited for", r.Ready, r.Waiting)
	}
}

// The readiness answer and the devices' check state read one truth (DataLoadState): on a new box whose NVD catalogue of the last 12
// months is still loading, the devices wait, so readiness is not ready and names it; once the box gives up on it, both move on and the
// source loads in the background; a ready mark an earlier release stored while the devices still waited does not make it ready.
func TestReadiness_FollowsTheDevicesDataWait(t *testing.T) {
	t.Parallel()
	e, _ := pullEnv(t)
	e.only(kevFeedID, nvdFeedID, recentFeedID, cveOrgFeedID)
	at := store.FormatTS(e.clock())
	sqlDo(t, e.db, `UPDATE feeds_source SET last_fetch = ?1, last_success = ?1 WHERE id IN ('cisa-kev', 'nvd-kev', 'cve-org')`, at)
	sqlDo(t, e.db, `INSERT INTO core_setting (key, value, updated_at, updated_by) VALUES ('`+firstLoadKey+`', ?, ?, 'system')`, `"`+at+`"`, at)
	read := func() Readiness {
		t.Helper()
		r, err := e.svc.Readiness(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	ids := func(fs []ReadinessFeed) []string {
		var out []string
		for _, f := range fs {
			out = append(out, f.ID)
		}
		return out
	}
	dl := loadState(t, e.svc.st, e.clock())
	r := read()
	if !slices.Equal(dl.Waiting, []string{recentFeedID}) || r.Ready || r.ReadyAt != nil || !slices.Equal(ids(r.Waiting), []string{recentFeedID}) ||
		slices.Contains(ids(r.Background), recentFeedID) {
		t.Fatalf("while the devices wait for nvd-recent (%+v): ready %v, waiting %v, background %v", dl, r.Ready, ids(r.Waiting), ids(r.Background))
	}
	// five failed pulls: the devices stop waiting and name it as missing; readiness is ready and lists it as loading on
	sqlDo(t, e.db, `UPDATE feeds_source SET failures = 5, status = 'error', last_fetch = ?1 WHERE id = 'nvd-recent'`, at)
	r = read()
	if dl := loadState(t, e.svc.st, e.clock()); !dl.Ready() || !slices.Equal(dl.GaveUp, []string{recentFeedID}) {
		t.Fatalf("data load %+v", dl)
	}
	if !r.Ready || len(r.Waiting) != 0 || !slices.Contains(ids(r.Background), recentFeedID) { // (cve-org's whole list loads there too)
		t.Fatalf("after giving up: ready %v, waiting %v, background %v", r.Ready, ids(r.Waiting), ids(r.Background))
	}
	// the early mark is earlier than the moment the devices stopped waiting: ready_at says the latter
	sqlDo(t, e.db, `UPDATE feeds_data_loaded SET at = ?1`, store.FormatTS(e.clock().Add(time.Hour)))
	if r = read(); r.ReadyAt == nil || !r.ReadyAt.Equal(e.clock().Add(time.Hour)) {
		t.Fatalf("ready_at %v, want when the data load ended", r.ReadyAt)
	}
}
