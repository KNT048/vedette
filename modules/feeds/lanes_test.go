package feeds

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/knt048/vedette/core/store"
)

// markSetupDone records first-run setup as complete, as the setup wizard's last step does.
func (e *env) markSetupDone() {
	e.t.Helper()
	err := e.db.Write(e.t.Context(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(e.t.Context(), `INSERT INTO core_org (id, name, timezone, setup_complete, data_mode, install_id) VALUES (1, 'Acme', 'UTC', 1, 'clean', 'ins-test')
ON CONFLICT(id) DO UPDATE SET setup_complete = 1`)
		return err
	})
	if err != nil {
		e.t.Fatal(err)
	}
}

// waiters is how many pulls hold or wait for the lock of feed id.
func (s *Service) waiters(id string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if g := s.locks[id]; g != nil {
		return g.refs
	}
	return 0
}

// wakes records the pull jobs the module asks the scheduler to start.
type wakes struct {
	mu   sync.Mutex
	jobs []string
}

func (w *wakes) wake(job string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.jobs = append(w.jobs, job)
}

func (w *wakes) all() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.jobs)
}

func TestHeavyRank(t *testing.T) {
	t.Parallel()
	order := []struct {
		id     string
		urgent bool
	}{{nvdFeedID, false}, {cveOrgFeedID, true}, {recentFeedID, false}, {fixHistoryFeedID, false}, {cveOrgFeedID, false}}
	prev := 0
	for _, o := range order {
		r, ok := heavyRank(o.id, o.urgent)
		if !ok || r <= prev {
			t.Fatalf("%s (by ID %v): rank %d after %d, heavy %v", o.id, o.urgent, r, prev, ok)
		}
		prev = r
	}
	for _, id := range []string{kevFeedID, vulnCheckFeedID, ubuntuOSVFeedID, epssAllFeedID, "ipsum", dropFeedID} {
		if isHeavy(id) {
			t.Errorf("%s is in the heavy lane", id)
		}
	}
}

// A feed someone fetched while the lane was busy elsewhere is not pulled again when the lane reaches it: each turn reads the feed's
// row and the clock then, not when the lane started.
func TestLanes_AFeedFetchedDuringARunIsNotPulledAgain(t *testing.T) {
	t.Parallel()
	e, o := pullEnv(t)
	e.only("et-open", "abusech-feodo")
	e.mirror("et-open", o.url("/et.txt"))
	e.mirror("abusech-feodo", o.url("/feodo.txt"))
	o.body("/feodo.txt", `"f1"`, "45.33.32.156\n")
	o.serve("/et.txt", func(w http.ResponseWriter, r *http.Request) {
		e.setNow(e.clock().Add(20 * time.Minute)) // the list takes a while; meanwhile someone presses Fetch now on another feed
		if err := e.svc.Fetch(store.Detach(r.Context()), "abusech-feodo"); err != nil {
			t.Error(err)
		}
		_, _ = fmt.Fprint(w, "185.220.101.47\n")
	})
	if err := e.runPull(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := o.count("/feodo.txt"); n != 1 {
		t.Fatalf("abusech-feodo asked %d times, want 1 (the Fetch now only)", n)
	}
	if n := o.count("/et.txt"); n != 1 {
		t.Fatalf("et-open asked %d times", n)
	}
}

// The first load of the CISA list (a baseline: no alert per CVE) leaves the NVD records of its entries to the heavy lane, so the
// light lane goes on at once; a later load with a new entry still pulls them itself before its events go out (pull's contract).
func TestLanes_TheFirstCISALoadHandsTheNVDRecordsToTheHeavyLane(t *testing.T) {
	t.Parallel()
	e, o := pullEnv(t)
	e.only(kevFeedID, nvdFeedID)
	e.mirror(kevFeedID, o.url("/kev.json"))
	e.mirror(nvdFeedID, o.url("/nvd"))
	kev := testFile(t, "kev.json")
	o.body("/kev.json", `"v1"`, kev)
	n := &nvdScript{total: 3, plan: map[int][]int{}, asked: map[int]int{}}
	n.serve(o)
	w := &wakes{}
	e.svc.Wake = w.wake

	if err := e.svc.RunPull(t.Context()); err != nil {
		t.Fatal(err)
	}
	if e.feed(kevFeedID).Status != "ok" || n.count(0) != 0 || !slices.Equal(w.all(), []string{JobPullHeavy}) {
		t.Fatalf("light lane: CISA %s, NVD asked %d, woke %v", e.feed(kevFeedID).Status, n.count(0), w.all())
	}
	if _, asked := e.svc.requestFor(nvdFeedID); !asked {
		t.Fatal("the NVD records were not asked of the heavy lane")
	}
	if err := e.svc.RunPullHeavy(t.Context()); err != nil {
		t.Fatal(err)
	}
	heavy := n.count(0)
	if heavy == 0 || e.feed(nvdFeedID).Status != "ok" {
		t.Fatalf("heavy lane: NVD asked %d, status %s", heavy, e.feed(nvdFeedID).Status)
	}
	if _, asked := e.svc.requestFor(nvdFeedID); asked {
		t.Fatal("the request outlived the pull")
	}

	// a new entry later: the light lane's own load brings its NVD records before the list's events (no hand-off)
	var doc map[string]any
	if err := json.Unmarshal([]byte(kev), &doc); err != nil {
		t.Fatal(err)
	}
	vulns := doc["vulnerabilities"].([]any)
	added := map[string]any{}
	for k, v := range vulns[0].(map[string]any) {
		added[k] = v
	}
	added["cveID"] = "CVE-2026-55555"
	doc["vulnerabilities"] = append(vulns, added)
	b, _ := json.Marshal(doc)
	o.body("/kev.json", `"v2"`, string(b))
	e.setNow(e.clock().Add(2 * time.Hour))
	if _, err := e.sched.Tick(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.RunPull(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n.count(0) <= heavy || len(w.all()) != 1 {
		t.Fatalf("a new entry: NVD asked %d, woke %v", n.count(0), w.all())
	}
}

// dueNow: a request lifts the schedule and the back-off, never a source's floor, a wait NVD asked for or the setup gate.
func TestDueNow_RequestsAndHolds(t *testing.T) {
	t.Parallel()
	e, o := pullEnv(t)
	e.only("et-open", dropFeedID)
	e.mirror("et-open", o.url("/et.txt"))
	e.mirror(dropFeedID, o.url("/drop_v4.json"))
	o.serve("/et.txt", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) })
	o.body("/drop_v4.json", `"d1"`, dropBody)
	ctx := t.Context()
	turnOf := func(id string) turn {
		t.Helper()
		r, err := e.svc.st.source(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return e.svc.dueNow(ctx, r, e.clock(), nil, nil)
	}

	// Spamhaus waits for first-run setup, the other feed is due at once
	if tr := turnOf(dropFeedID); tr.due || tr.wait != waitSetup {
		t.Fatalf("before setup: %+v", tr)
	}
	if err := e.runPull(ctx); err != nil {
		t.Fatal(err)
	}
	if o.count("/drop_v4.json") != 0 || o.count("/et.txt") != 1 {
		t.Fatalf("before setup: DROP asked %d, et-open %d", o.count("/drop_v4.json"), o.count("/et.txt"))
	}
	// et-open failed: its back-off holds it, a request lifts it
	if tr := turnOf("et-open"); tr.due || tr.wait != waitBackoff || !tr.at.Equal(e.clock().Add(BackoffBase)) {
		t.Fatalf("after a failure: %+v", tr)
	}
	e.svc.request("et-open", false)
	if tr := turnOf("et-open"); !tr.due {
		t.Fatalf("asked for: %+v", tr)
	}
	// after setup, DROP pulls once; a request does not lift its 24-hour floor
	e.markSetupDone()
	if tr := turnOf(dropFeedID); !tr.due {
		t.Fatalf("after setup: %+v", tr)
	}
	if err := e.runPull(ctx); err != nil {
		t.Fatal(err)
	}
	if o.count("/drop_v4.json") != 1 || o.count("/et.txt") != 2 {
		t.Fatalf("after setup: DROP asked %d, et-open %d", o.count("/drop_v4.json"), o.count("/et.txt"))
	}
	if _, asked := e.svc.requestFor("et-open"); asked {
		t.Fatal("the request outlived the pull")
	}
	e.svc.request(dropFeedID, false)
	if tr := turnOf(dropFeedID); tr.due || tr.wait != waitFloor {
		t.Fatalf("asked within the floor: %+v", tr)
	}
	// within its floor after a good pull the feed is up to date, not waiting: OK, and when the source allows the next download
	r, err := e.svc.st.source(ctx, dropFeedID)
	if err != nil {
		t.Fatal(err)
	}
	if st, next := e.svc.feedState(ctx, r, e.clock(), nil); st != StateOK || next == nil || !next.Equal(turnOf(dropFeedID).at) {
		t.Fatalf("state within the floor after a good pull: %s %v", st, next)
	}
}

// A source with a floor that never had a good pull waits (the setup gate, the floor after a failure): it is not shown as OK.
func TestFeedState_AFloorWithoutAGoodPullIsWaiting(t *testing.T) {
	t.Parallel()
	e, o := pullEnv(t)
	e.only(dropFeedID)
	e.mirror(dropFeedID, o.url("/drop_v4.json"))
	ctx := t.Context()
	r, err := e.svc.st.source(ctx, dropFeedID)
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := e.svc.feedState(ctx, r, e.clock(), nil); st != StateWaiting {
		t.Fatalf("before setup: %s", st)
	}
}

// A request made while a pull of the feed runs stays for the next pull; one made before it is answered by it.
func TestClearRequest_KeepsALaterRequest(t *testing.T) {
	t.Parallel()
	e, _ := pullEnv(t)
	start := e.clock()
	e.svc.request("ipsum", false)
	e.svc.clearRequest("ipsum", start, false)
	if _, asked := e.svc.requestFor("ipsum"); asked {
		t.Fatal("a request made before the pull started survived it")
	}
	e.setNow(start.Add(time.Minute))
	e.svc.request("ipsum", false)
	e.svc.clearRequest("ipsum", start, false)
	if _, asked := e.svc.requestFor("ipsum"); !asked {
		t.Fatal("a request made during the pull was dropped")
	}
	// cve-org's records by ID keep their own request (and their place right after nvd-kev) beside a request for the whole pull; a pull
	// of the records by ID answers only theirs, a whole pull both
	e.svc.request(cveOrgFeedID, false)
	e.svc.request(cveOrgFeedID, true)
	if tr := e.svc.dueNow(t.Context(), e.feed(cveOrgFeedID), e.clock(), nil, nil); !tr.urgentOnly {
		t.Fatalf("the records by ID lost their place: %+v", tr)
	}
	e.setNow(start.Add(2 * time.Minute))
	e.svc.clearRequest(cveOrgFeedID, e.clock(), true)
	if _, whole := e.svc.requestFor(cveOrgFeedID); !whole {
		t.Fatal("a pull of the records by ID answered the request for the whole pull")
	}
	if _, byID := e.svc.requestFor(cveOrgFeedID + byIDSuffix); byID {
		t.Fatal("the request for the records by ID survived their pull")
	}
	e.svc.request(cveOrgFeedID, true)
	e.setNow(start.Add(3 * time.Minute))
	e.svc.clearRequest(cveOrgFeedID, e.clock(), false)
	if _, whole := e.svc.requestFor(cveOrgFeedID); whole {
		t.Fatal("a whole pull left its request")
	}
	if _, byID := e.svc.requestFor(cveOrgFeedID + byIDSuffix); byID {
		t.Fatal("a whole pull left the request for the records by ID")
	}
}

// A later CISA load whose NVD dependency is being pulled by the heavy lane waits for that pull and asks again, so its events still
// follow their versions (the running pull may have read NVD before the new entry was committed).
func TestLanes_ALaterCISALoadWaitsForABusyDependency(t *testing.T) {
	t.Parallel()
	e, o := pullEnv(t)
	e.only(kevFeedID, nvdFeedID)
	e.mirror(kevFeedID, o.url("/kev.json"))
	e.mirror(nvdFeedID, o.url("/nvd"))
	kev := testFile(t, "kev.json")
	o.body("/kev.json", `"v1"`, kev)
	n := &nvdScript{total: 3, plan: map[int][]int{}, asked: map[int]int{}}
	n.serve(o)
	if err := runLanes(t.Context(), e.svc); err != nil { // the first load, its NVD records inline (no Wake)
		t.Fatal(err)
	}
	before := n.count(0)
	var doc map[string]any
	if err := json.Unmarshal([]byte(kev), &doc); err != nil {
		t.Fatal(err)
	}
	vulns := doc["vulnerabilities"].([]any)
	added := map[string]any{}
	for k, v := range vulns[0].(map[string]any) {
		added[k] = v
	}
	added["cveID"] = "CVE-2026-55556"
	doc["vulnerabilities"] = append(vulns, added)
	b, _ := json.Marshal(doc)
	o.body("/kev.json", `"v2"`, string(b))

	release, joined, err := e.svc.lockFeed(t.Context(), nvdFeedID) // the heavy lane's pull of nvd-kev, running
	if err != nil || joined {
		t.Fatal(err, joined)
	}
	got := make(chan error, 1)
	go func() { got <- e.svc.Fetch(store.Detach(t.Context()), kevFeedID) }()
	for e.svc.waiters(nvdFeedID) < 2 { // the load reached its dependency and waits on it
		select {
		case err := <-got:
			t.Fatalf("the load did not wait for the busy NVD pull: %v", err)
		default:
			runtime.Gosched()
		}
	}
	release()
	if err := <-got; err != nil {
		t.Fatal(err)
	}
	if n.count(0) <= before {
		t.Fatalf("NVD asked %d times, %d before: the busy pull was taken as the answer", n.count(0), before)
	}
}

// A feed with something new to fetch is pulled at its lane's next turn, not five minutes later: saving VulnCheck's key (which turns
// it on) asks for it and wakes the light lane, turning a heavy feed on wakes the heavy lane, and a feed that was on already (its
// schedule decides) asks for nothing.
func TestLanes_AFeedTurnedOnOrGivenAKeyIsPulledAtOnce(t *testing.T) {
	t.Parallel()
	e, o := pullEnv(t)
	e.only(kevFeedID) // every other feed off
	e.setURL("vulncheck-kev", o.url("/vc"))
	w := &wakes{}
	e.svc.Wake = w.wake

	if c, b := e.put(kevFeedID, `{"enabled":true}`); c != 200 {
		t.Fatalf("CISA, on already: %d %v", c, b)
	}
	if _, asked := e.svc.requestFor(kevFeedID); asked || len(w.all()) != 0 {
		t.Fatalf("a feed that was on already was asked for (woke %v)", w.all())
	}
	if c, b := e.put("vulncheck-kev", `{"api_key":"vulncheck_ABCDEF0123456789abcdef3456"}`); c != 200 || at(b, "enabled") != true {
		t.Fatalf("save key: %d %v", c, b)
	}
	if _, asked := e.svc.requestFor("vulncheck-kev"); !asked || !slices.Equal(w.all(), []string{JobPull}) {
		t.Fatalf("saving the key: asked %v, woke %v", asked, w.all())
	}
	if c, b := e.put(nvdFeedID, `{"enabled":true}`); c != 200 {
		t.Fatalf("NVD on: %d %v", c, b)
	}
	if _, asked := e.svc.requestFor(nvdFeedID); !asked || !slices.Equal(w.all(), []string{JobPull, JobPullHeavy}) {
		t.Fatalf("turning NVD on: asked %v, woke %v", asked, w.all())
	}
	// a new key on a feed that is on already is pulled too (the old key may have been refused); removing the key asks for nothing
	e.svc.clearRequest("vulncheck-kev", e.clock(), false)
	if c, b := e.put("vulncheck-kev", `{"enabled":true,"api_key":"vulncheck_ZYXWVU9876543210fedcba7654"}`); c != 200 {
		t.Fatalf("a new key: %d %v", c, b)
	}
	if _, asked := e.svc.requestFor("vulncheck-kev"); !asked || len(w.all()) != 3 {
		t.Fatalf("a new key on a feed that is on: asked %v, woke %v", asked, w.all())
	}
	e.svc.clearRequest("vulncheck-kev", e.clock(), false)
	if c, b := e.put("vulncheck-kev", `{"api_key":""}`); c != 200 || at(b, "enabled") != false {
		t.Fatalf("key removed: %d %v", c, b)
	}
	if _, asked := e.svc.requestFor("vulncheck-kev"); asked || len(w.all()) != 3 {
		t.Fatalf("removing the key asked for a pull (woke %v)", w.all())
	}
}

// loadedNow marks feeds as having ended a good pull at the env's clock.
func (e *env) loadedNow(ids ...string) {
	e.t.Helper()
	for _, id := range ids {
		write(e.t, e.db, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(e.t.Context(), `UPDATE feeds_source SET last_success = ?, last_fetch = ?, status = 'ok', failures = 0 WHERE id = ?`,
				store.FormatTS(e.clock()), store.FormatTS(e.clock()), id)
			return err
		})
	}
}

// heavyPick is the feed the heavy lane pulls next in run.
func (e *env) heavyPick(run *laneRun) candidate {
	e.t.Helper()
	c, ok, err := e.svc.nextPull(e.t.Context(), true, run)
	if err != nil || !ok {
		e.t.Fatalf("no heavy pull: %v", err)
	}
	return c
}

// A source the first load still waits for goes first in the heavy lane, and when its pull paused it goes on at once, not after
// nvd-fix-history and the CVE Program's whole list (on a new box those took about 20 minutes while the devices waited); a pull that
// ended within resumeAfter goes on resumeAfter after its end, still first, at most maxQuickResumes times a run; a feed someone asked
// for goes before a resume; and the feeds nobody waits for get their turn after waitedHold.
func TestLanes_AWaitedSourceGoesOnBeforeTheOtherHeavyFeeds(t *testing.T) {
	t.Parallel()
	e, _ := pullEnv(t)
	e.only(nvdFeedID, recentFeedID, fixHistoryFeedID, cveOrgFeedID)
	e.loadedNow(nvdFeedID, cveOrgFeedID) // the CVE Program's records by ID are in; its whole list still loads (due, nobody waits)
	t0 := e.clock()

	run := newLaneRun()
	if c := e.heavyPick(run); c.row.ID != recentFeedID || c.resume {
		t.Fatalf("first pick %s (resume %v)", c.row.ID, c.resume)
	}
	run.done[recentFeedID] = laneTurn{start: t0, end: t0.Add(pullBudget)} // NVD's copy took the whole budget: paused
	e.setNow(t0.Add(pullBudget))
	if c := e.heavyPick(run); c.row.ID != recentFeedID || !c.resume {
		t.Fatalf("after the pause: %s (resume %v), want nvd-recent at once", c.row.ID, c.resume)
	}

	// a pull that ended within resumeAfter waited for something (nvd-kev pulled by the other lane): spaced, still before the others
	quick := newLaneRun()
	quick.done[recentFeedID] = laneTurn{start: t0, end: t0.Add(resumeAfter - time.Second)}
	if c := e.heavyPick(quick); c.row.ID != recentFeedID || !c.resume || !c.after.Equal(t0.Add(2*resumeAfter-time.Second)) {
		t.Fatalf("after a quick pull: %s (resume %v, after %v)", c.row.ID, c.resume, c.after)
	}
	quick.quick = maxQuickResumes // a run that went on at once that often: whatever the clock, the next feed goes
	if c := e.heavyPick(quick); c.row.ID != fixHistoryFeedID {
		t.Fatalf("after %d quick pulls: %s, want %s", maxQuickResumes, c.row.ID, fixHistoryFeedID)
	}

	// a feed a person asked for (Fetch all) goes before a resume
	e.svc.personRequest(fixHistoryFeedID)
	if c := e.heavyPick(run); c.row.ID != fixHistoryFeedID || c.resume {
		t.Fatalf("asked for: %s (resume %v), want %s", c.row.ID, c.resume, fixHistoryFeedID)
	}
	e.svc.clearRequest(fixHistoryFeedID, e.clock(), false)

	// no starvation: the waited-for source goes on until the run has resumed it for waitedHold, then the others get their turn
	held := run.resumingSince
	if !held.Equal(t0.Add(pullBudget)) {
		t.Fatalf("held since %v", held)
	}
	e.setNow(held.Add(waitedHold - time.Second))
	run.done[recentFeedID] = laneTurn{start: e.clock().Add(-pullBudget), end: e.clock()}
	if c := e.heavyPick(run); c.row.ID != recentFeedID {
		t.Fatalf("within the hold: %s", c.row.ID)
	}
	e.setNow(held.Add(waitedHold))
	run.done[recentFeedID] = laneTurn{start: e.clock().Add(-pullBudget), end: e.clock()}
	if c := e.heavyPick(run); c.row.ID != fixHistoryFeedID {
		t.Fatalf("past the hold: %s, want %s", c.row.ID, fixHistoryFeedID)
	}
	run.done[fixHistoryFeedID] = laneTurn{start: e.clock(), end: e.clock().Add(pullBudget)}
	if c := e.heavyPick(run); c.row.ID != cveOrgFeedID {
		t.Fatalf("then: %s, want %s", c.row.ID, cveOrgFeedID)
	}
	run.done[cveOrgFeedID] = laneTurn{start: e.clock(), end: e.clock().Add(pullBudget)}
	if c, ok, err := e.svc.nextPull(t.Context(), true, run); err != nil || ok {
		t.Fatalf("the run goes on with %s (%v): each feed had its turn", c.row.ID, err)
	}
	// the next run puts the waited-for source first again
	if c := e.heavyPick(newLaneRun()); c.row.ID != recentFeedID {
		t.Fatalf("the next run starts with %s", c.row.ID)
	}

	// loaded: nvd-recent is waited for no more, so a pull of it in this run is its last
	e.loadedNow(recentFeedID)
	done := newLaneRun()
	done.done[recentFeedID] = laneTurn{start: e.clock().Add(-pullBudget), end: e.clock()}
	if c := e.heavyPick(done); c.row.ID != fixHistoryFeedID {
		t.Fatalf("after the first load: %s, want %s", c.row.ID, fixHistoryFeedID)
	}
}

// While the older-CVE fill is owed, the CVE Program's pull that reads it (its record read first) goes before nvd-fix-history and
// goes on at once after a pull that stopped on its budget: on an updated box each of its pulls waited 6 to 10 minutes behind it.
func TestLanes_AnOwedFillGoesBeforeTheFixHistory(t *testing.T) {
	t.Parallel()
	e, _ := pullEnv(t)
	e.only(recentFeedID, fixHistoryFeedID, cveOrgFeedID)
	e.loadedNow(recentFeedID, cveOrgFeedID) // the first load is over; nvd-fix-history has its changes to read (due)
	ctx := t.Context()
	records := recordCursorURL(e.feed(cveOrgFeedID).URL)
	write(t, e.db, func(tx *sql.Tx) error { // the whole list read once with this reader: only the fill makes the records owed
		now := e.clock()
		return saveNVDCursor(ctx, tx, selectorRecord, recentCursor{URL: records, Mode: modeDone,
			From: now.Add(-24 * time.Hour), To: now, Until: now})
	})
	pick := func(run *laneRun) string { t.Helper(); return e.heavyPick(run).row.ID }

	run := newLaneRun()
	run.done[recentFeedID] = laneTurn{start: e.clock(), end: e.clock()}
	if got := pick(run); got != fixHistoryFeedID { // no pass has counted the devices: no fill is owed, the plain order
		t.Fatalf("without a fill owed: %s", got)
	}
	e.svc.Reach = func(context.Context) (Reach, bool, error) {
		return Reach{Keep: acmeOnly, Products: []string{"acme:box"}}, true, nil
	}
	if got := pick(run); got != cveOrgFeedID {
		t.Fatalf("a fill owed: %s, want %s first", got, cveOrgFeedID)
	}
	run.done[cveOrgFeedID] = laneTurn{start: e.clock(), end: e.clock().Add(pullBudget)}
	e.setNow(e.clock().Add(pullBudget))
	write(t, e.db, func(tx *sql.Tx) error { // the pull started the fill (recordsOldTier): it reads the list, half way when it stopped
		now := e.clock()
		day := now.UTC().Truncate(24*time.Hour).AddDate(0, 0, -1)
		if err := saveNVDCursor(ctx, tx, selectorRecord, recentCursor{URL: records, Mode: modeFill,
			From: day, To: day, Until: day}); err != nil {
			return err
		}
		return saveNVDCursor(ctx, tx, selectorOldTier, recentCursor{URL: "old", Mode: modeFill, From: now, To: now, Until: now})
	})
	if c := e.heavyPick(run); c.row.ID != cveOrgFeedID || !c.resume {
		t.Fatalf("the fill's read paused: %s (resume %v), want %s at once", c.row.ID, c.resume, cveOrgFeedID)
	}
	write(t, e.db, func(tx *sql.Tx) error { // the list is read: the fill reads NVD's copy, cve-org's pull waits its schedule again
		now := e.clock()
		return saveNVDCursor(ctx, tx, selectorOldTier, recentCursor{URL: "old", Mode: modeWalk, From: now, To: now, Until: now})
	})
	if waited := e.svc.waitedFor(ctx, e.clock()); !waited[recentFeedID] || waited[cveOrgFeedID] {
		t.Fatalf("the fill at NVD's copy: waited for %v", waited)
	}
}

// Each turn of a lane records when its pull started and ended: the resume of a waited-for feed reads how long its pull ran.
func TestLanes_ATurnRecordsWhenItsPullEnded(t *testing.T) {
	t.Parallel()
	e, o := pullEnv(t)
	e.only("et-open")
	e.mirror("et-open", o.url("/et.txt"))
	o.serve("/et.txt", func(w http.ResponseWriter, _ *http.Request) {
		e.setNow(e.clock().Add(3 * time.Minute)) // the list takes a while
		_, _ = fmt.Fprint(w, "185.220.101.47\n")
	})
	start := e.clock()
	run := newLaneRun()
	if err := e.svc.runTurns(t.Context(), false, run); err != nil {
		t.Fatal(err)
	}
	if got := run.done["et-open"]; !got.start.Equal(start) || !got.end.Equal(start.Add(3*time.Minute)) {
		t.Fatalf("turn %+v, want %v to %v", got, start, start.Add(3*time.Minute))
	}
}

// On a new box the older-CVE fill asks for the CVE Program's whole list (ReachMoved) minutes before NVD's copy is loaded. That request is
// the box's own: when nvd-recent's pull pauses after the copy, its catch-up goes on first (the devices wait for it), and the whole list
// after it. A person's request for the same feed (Fetch all) still goes first.
func TestLanes_TheBoxsOwnRequestWaitsBehindAWaitedResume(t *testing.T) {
	t.Parallel()
	e, _ := pullEnv(t)
	e.only(nvdFeedID, recentFeedID, fixHistoryFeedID, cveOrgFeedID)
	e.loadedNow(nvdFeedID, cveOrgFeedID) // the CISA list's NVD records and the CVE records by ID are in
	e.svc.Reach = func(context.Context) (Reach, bool, error) {
		return Reach{Keep: acmeOnly, Products: []string{"acme:box"}}, true, nil
	}
	e.svc.request(cveOrgFeedID, false) // the first pass handed what the devices run: the fill asks for the whole list
	t0 := e.clock()

	run := newLaneRun()
	if c := e.heavyPick(run); c.row.ID != recentFeedID {
		t.Fatalf("first pick %s, want %s (NVD's copy)", c.row.ID, recentFeedID)
	}
	run.done[recentFeedID] = laneTurn{start: t0, end: t0.Add(pullBudget)} // the copy took the whole budget: paused
	e.setNow(t0.Add(pullBudget))
	if c := e.heavyPick(run); c.row.ID != recentFeedID || !c.resume {
		t.Fatalf("after the pause: %s (resume %v), want the catch-up before the fill's whole list", c.row.ID, c.resume)
	}
	e.svc.personRequest(cveOrgFeedID) // Fetch all
	if c := e.heavyPick(run); c.row.ID != cveOrgFeedID || c.resume {
		t.Fatalf("a person asked: %s (resume %v), want %s", c.row.ID, c.resume, cveOrgFeedID)
	}
	e.svc.request(cveOrgFeedID, false) // the box asking again keeps the person's request
	if r, _ := e.svc.requestFor(cveOrgFeedID); !r.byPerson() {
		t.Fatal("the box's request replaced a person's")
	}

	// the pull answering the person starts; the box asks again while it runs: that request stays for the next pull as the box's own,
	// so it does not jump the waited-for resume
	started := e.clock()
	e.setNow(started.Add(time.Minute))
	e.svc.request(cveOrgFeedID, false)
	e.svc.clearRequest(cveOrgFeedID, started, false)
	r, asked := e.svc.requestFor(cveOrgFeedID)
	if !asked || r.byPerson() {
		t.Fatalf("the box's ask during the person's pull: asked %v, a person's %v", asked, r.byPerson())
	}
	run.done[cveOrgFeedID] = laneTurn{start: started, end: e.clock()}
	if c := e.heavyPick(run); c.row.ID != recentFeedID || !c.resume {
		t.Fatalf("after the person's pull: %s (resume %v), want the catch-up first", c.row.ID, c.resume)
	}
	// a person asking during a pull keeps the next pull a person's
	e.setNow(started.Add(2 * time.Minute))
	e.svc.personRequest(cveOrgFeedID)
	e.svc.clearRequest(cveOrgFeedID, started, false)
	if r, _ := e.svc.requestFor(cveOrgFeedID); !r.byPerson() {
		t.Fatal("a person's ask made during the pull was not kept as one")
	}
}
