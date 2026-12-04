package findings

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/jobs"
)

// The bus is best-effort, so findings catches up on its own. These tests drop the event (they never call the
// handler) and expect the periodic Reconcile to end in the state the event would have produced.

func TestContract_INV9_ReconcileCreatesTheFindingALostMatchEventLeft(t *testing.T) {
	t.Parallel()
	e := newEnv(t) // device a-1 matches, but inventory.match.changed was dropped: nothing called OnMatchChanged
	res, err := e.svc.Reconcile(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if res.Devices != 1 || res.Created != 1 || res.Orphans != 0 {
		t.Fatalf("result = %+v", res)
	}
	if e.count(`SELECT count(*) FROM fnd_finding WHERE asset_id = 'a-1' AND cve = 'CVE-2022-27593'`) != 1 {
		t.Fatal("the finding was not created")
	}
	if ev := e.pub.take(); len(ev) != 1 || ev[0].Name != EventCreated {
		t.Fatalf("events = %+v, want one %s", ev, EventCreated)
	}
}

func TestContract_INV9_ReconcileRemovesTheFindingsOfADeviceWhoseDeleteEventWasLost(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.seed()
	e.inv.mu.Lock() // the device is deleted and inventory.asset.deleted is dropped
	delete(e.inv.assets, "a-1")
	delete(e.inv.match, "a-1")
	e.inv.mu.Unlock()
	res, err := e.svc.Reconcile(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if res.Orphans != 1 || res.Devices != 0 {
		t.Fatalf("result = %+v", res)
	}
	if e.count(`SELECT count(*) FROM fnd_finding`) != 0 || e.count(`SELECT count(*) FROM fnd_finding_event`) != 0 {
		t.Fatal("the findings of the deleted device are still there")
	}
	if got := e.auditActions(); got[len(got)-1] != "findings.deleted_with_asset" {
		t.Fatalf("audit = %v", got)
	}
}

func TestContract_INV9_ReconcileTwiceChangesNothing(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	other := Asset{ID: "a-2", Name: "nas02", Software: nas("6.1.1").Software}
	e.inv.match["a-2"] = other
	e.inv.assets["a-2"] = AssetView{ID: "a-2", IP: "192.168.10.22", Kind: "nas", Display: "Photo Station"}
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	e.pub.take()
	counts := func() [4]int {
		return [4]int{e.count(`SELECT count(*) FROM fnd_finding`), e.count(`SELECT count(*) FROM fnd_finding_event`), e.count(`SELECT count(*) FROM core_audit`), len(e.pub.take())}
	}
	before := counts()
	res, err := e.svc.Reconcile(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if res.Created != 0 || res.Orphans != 0 || res.Devices != 2 {
		t.Fatalf("second run = %+v", res)
	}
	after := counts()
	after[3] = len(e.pub.take())
	if before[0] != 2 || after[0] != before[0] || after[1] != before[1] || after[2] != before[2] || after[3] != 0 {
		t.Fatalf("findings, history, audit, events: before %v after %v; the second run must change none", before, after)
	}
}

func TestReconcileNeverReopensOrRecreatesWhatAPersonClosed(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := e.seed()
	if _, err := e.svc.mark(t.Context(), id, "patched", "updated", "it@example.test"); err != nil {
		t.Fatal(err)
	}
	e.pub.take()
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	r, err := e.svc.Get(t.Context(), id)
	if err != nil || r.Status != StatusPatched || e.count(`SELECT count(*) FROM fnd_finding`) != 1 || len(e.pub.take()) != 0 {
		t.Fatalf("status %v err %v: a closed finding must stay closed and not be created again", r.Status, err)
	}
}

func TestReconcileRemovesNothingWhenTheDeviceListCannotBeRead(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.seed()
	e.inv.mu.Lock()
	e.inv.idsErr = errors.New("inventory is busy")
	e.inv.mu.Unlock()
	if _, err := e.svc.Reconcile(t.Context()); err == nil {
		t.Fatal("a failed device list must be an error, not an empty list")
	}
	if e.count(`SELECT count(*) FROM fnd_finding`) != 1 {
		t.Fatal("a finding was removed on a failed read")
	}
}

func TestReconcileKeepsTheFindingsOfADeviceInventoryStillKnows(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	// a-2 is created after the device list was read: the list lacks it, Assets knows it
	other := Asset{ID: "a-2", Name: "nas02", Software: nas("6.1.1").Software}
	if _, err := e.svc.UpsertFromMatch(t.Context(), other, e.feeds.vulns); err != nil {
		t.Fatal(err)
	}
	e.inv.mu.Lock()
	e.inv.assets["a-2"] = AssetView{ID: "a-2", IP: "192.168.10.22", Kind: "nas", Display: "Photo Station"}
	e.inv.mu.Unlock()
	res, err := e.svc.Reconcile(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if res.Orphans != 0 || e.count(`SELECT count(*) FROM fnd_finding WHERE asset_id = 'a-2'`) != 1 {
		t.Fatalf("result %+v: the finding of a device inventory still knows was removed", res)
	}
}

func TestReconcileStopsWhenItsContextIsCancelled(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := e.svc.Reconcile(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if e.count(`SELECT count(*) FROM fnd_finding`) != 0 {
		t.Fatal("it wrote after being cancelled")
	}
}

type testGate struct {
	mu sync.Mutex
	on bool
}

func (g *testGate) Enabled(string) bool { g.mu.Lock(); defer g.mu.Unlock(); return g.on }
func (g *testGate) set(v bool)          { g.mu.Lock(); g.on = v; g.mu.Unlock() }

func TestContract_INV9_ReconcileJobRunsOnlyWhileFindingsIsOn(t *testing.T) {
	jb := Jobs(nil)
	if len(jb) != 3 || jb[0].Module != "findings" || jb[0].Name != "reconcile" || jb[0].Every != time.Hour ||
		jb[1].Module != "findings" || jb[1].Name != UrgencyJob || jb[1].Every != UrgencyEvery || jb[2].Module != "findings" || jb[2].Name != ResearchJob {
		t.Fatalf("jobs = %+v", jb)
	}
	synctest.Test(t, func(t *testing.T) {
		var runs atomic.Int32
		j := jb[0]
		j.Run = func(context.Context) error { runs.Add(1); return nil } // the schedule is what is tested here
		g := &testGate{}
		s := jobs.New(slog.New(slog.DiscardHandler), g, nil)
		if err := s.Add(j); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		go s.Run(ctx)
		synctest.Wait()
		if runs.Load() != 0 {
			t.Fatal("the job ran while the module was off")
		}
		g.set(true)
		s.ModuleChanged("findings", true)
		synctest.Wait()
		if runs.Load() != 1 {
			t.Fatalf("runs after the module came on = %d, want 1 (at once)", runs.Load())
		}
		<-time.After(time.Hour) // the bubble's fake clock
		synctest.Wait()
		if runs.Load() != 2 {
			t.Fatalf("runs after an hour = %d, want 2", runs.Load())
		}
		g.set(false)
		s.ModuleChanged("findings", false)
		<-time.After(3 * time.Hour)
		synctest.Wait()
		if runs.Load() != 2 {
			t.Fatalf("the job ran %d times, it must not run while the module is off", runs.Load())
		}
		cancel()
		synctest.Wait()
	})
}

// ---- review of #170: backlog is silent, news is announced, one bad device does not stop the run ----

type baselineKey struct{}

// markPub records, for every findings.finding.created, whether its context carried the backlog mark.
type markPub struct {
	mu     sync.Mutex
	marked map[string]bool // cve -> marked
}

func (p *markPub) AddTx(ctx context.Context, _ *sql.Tx, name string, payload any) error {
	if name != EventCreated {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.marked == nil {
		p.marked = map[string]bool{}
	}
	p.marked[payload.(CreatedEvent).CVE] = ctx.Value(baselineKey{}) != nil
	return nil
}

// reconciler is the env's database with a service that has the Backlog hook and the marking publisher.
func (e *env) reconciler(pub Publisher, inv Inventory) *Service {
	e.t.Helper()
	svc, err := NewService(ServiceConfig{DB: e.db, Audit: audit.New(func() time.Time { return *e.clock }), Publisher: pub, Inventory: inv, Feeds: e.feeds,
		Log: slog.New(slog.DiscardHandler), Clock: func() time.Time { return *e.clock },
		Backlog: func(ctx context.Context) context.Context { return context.WithValue(ctx, baselineKey{}, true) }})
	if err != nil {
		e.t.Fatal(err)
	}
	return svc
}

func kevVuln(cve string, added time.Time) Vuln {
	v := qnapScanned()
	v.CVE, v.DateAdded = cve, added
	return v
}

func TestContract_INV9_ReconcileKeepsBacklogSilentAndAnnouncesRecentNews(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.feeds.vulns = []Vuln{
		kevVuln("CVE-2022-0001", t0.AddDate(-4, 0, 0)),  // old: backlog, even though the device only now has the finding
		kevVuln("CVE-2026-0002", t0.Add(-48*time.Hour)), // added to KEV two days ago: real news that a lost new_kev event should still announce
		kevVuln("CVE-2022-0003", time.Time{}),           // unknown date: treated as backlog, never as news
	}
	pub := &markPub{}
	res, err := e.reconciler(pub, e.inv).Reconcile(t.Context())
	if err != nil || res.Created != 3 {
		t.Fatalf("%+v %v", res, err)
	}
	want := map[string]bool{"CVE-2022-0001": true, "CVE-2026-0002": false, "CVE-2022-0003": true}
	for cve, marked := range want {
		got, seen := pub.marked[cve]
		if !seen || got != marked {
			t.Errorf("%s: published=%t marked as backlog=%t, want marked=%t", cve, seen, got, marked)
		}
	}
}

func TestContract_INV9_ReconcileAfterALostBaselinePublishesOnlyBacklogMarkedEvents(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.feeds.vulns = nil
	for i := range 40 { // a PC that matches many old KEV entries: nothing may be announced
		e.feeds.vulns = append(e.feeds.vulns, kevVuln("CVE-2019-"+strconv.Itoa(1000+i), t0.AddDate(-3, 0, 0)))
	}
	pub := &markPub{}
	if _, err := e.reconciler(pub, e.inv).Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(pub.marked) != 40 {
		t.Fatalf("published %d created events, want 40", len(pub.marked))
	}
	for cve, marked := range pub.marked {
		if !marked {
			t.Errorf("%s would be announced", cve)
		}
	}
}

func TestReconcileOneBadDeviceDoesNotStopTheRun(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.inv.match["a-2"] = Asset{ID: "a-2", Name: "nas02", Software: nas("6.1.1").Software}
	e.inv.assets["a-2"] = AssetView{ID: "a-2", IP: "192.168.10.22", Kind: "nas", Display: "Photo Station"}
	// an orphan: findings for a device inventory no longer has
	if _, err := e.svc.UpsertFromMatch(t.Context(), Asset{ID: "a-gone", Name: "old", Software: nas("6.1.1").Software}, e.feeds.vulns); err != nil {
		t.Fatal(err)
	}
	inv := failingInv{fakeInv: e.inv, matchErr: map[string]error{"a-1": errors.New("inventory hiccup")}}
	res, err := e.reconciler(&fakePub{}, inv).Reconcile(t.Context())
	if err == nil {
		t.Fatal("a device that failed must show in the returned error")
	}
	if res.Devices != 1 || res.Orphans != 1 {
		t.Fatalf("result %+v: the good device must be matched and the orphan removed after the bad one", res)
	}
	if e.count(`SELECT count(*) FROM fnd_finding WHERE asset_id = 'a-2'`) != 1 || e.count(`SELECT count(*) FROM fnd_finding WHERE asset_id = 'a-gone'`) != 0 {
		t.Fatal("the run stopped at the bad device")
	}
}

func TestReconcileRemovesNothingWhenAskingInventoryAboutADeviceFails(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.seed()
	e.inv.mu.Lock()
	delete(e.inv.assets, "a-1")
	delete(e.inv.match, "a-1") // looks like an orphan, but inventory cannot confirm it
	e.inv.mu.Unlock()
	inv := failingInv{fakeInv: e.inv, assetsErr: errors.New("inventory is busy")}
	if _, err := e.reconciler(&fakePub{}, inv).Reconcile(t.Context()); err == nil {
		t.Fatal("expected the Assets error")
	}
	if e.count(`SELECT count(*) FROM fnd_finding`) != 1 {
		t.Fatal("a finding was removed without a confirmation from inventory")
	}
}

// Reconcile writes the backlog and the recent entries in two writes, and each one replaced the "add the version"
// items with its own list: on a test box the recent write (one Office entry CISA added this week) left "adding it checks 1
// exploited CVE" for a Microsoft Office without a version, of 30. The item counts the whole list.
func TestReconcileVersionNeededCountsBacklogAndRecentTogether(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.feeds.vulns = loadGolden(t, "testdata/kev-nvd-office-n22.json")
	*e.clock = time.Date(2026, 11, 13, 16, 21, 0, 0, time.UTC) // CVE-2026-124194 (added 2026-11-10) is recent, the other 29 backlog
	sw := Software{ID: "s-office", Display: "Microsoft Office", Vendor: "Microsoft", Product: "Office", KevKeys: []string{"microsoft|office"}}
	e.inv.match = map[string]Asset{"a-office": {ID: "a-office", Name: "Microsoft Office", Software: []Software{sw}}}
	e.inv.assets = map[string]AssetView{"a-office": {ID: "a-office", IP: "—", Kind: "pc", Display: "Microsoft Office"}}
	svc := e.reconciler(&markPub{}, e.inv)
	for range 2 { // the second run must not change it either
		if _, err := svc.Reconcile(t.Context()); err != nil {
			t.Fatal(err)
		}
		qs, err := svc.Questions(t.Context(), "a-office")
		if err != nil {
			t.Fatal(err)
		}
		var items []Question
		for _, q := range qs {
			if q.Kind == QuestionVersionNeeded {
				items = append(items, q)
			}
		}
		if len(items) != 1 || items[0].SoftwareID != "s-office" || items[0].Cves != 27 { // 30 less the 3 no version decides (M3 of #939)
			t.Fatalf("items = %+v, want one item of 27 CVEs", items)
		}
	}
	if n := e.count(`SELECT count(*) FROM fnd_finding`); n != 0 {
		t.Fatalf("%d findings, want none (no version, no finding)", n)
	}
}

// A pass splits every device's entries into backlog and recent news at one time: an entry that ages out of RecentKEV while the pass
// runs is in the same part for the device's two writes and for the CVEs each write judges. Otherwise the recent write judges a CVE
// whose entry the device's split already moved to the backlog write, finds no match for it and closes a finding the data still
// detects.
func TestReconcile_AnEntryAgingDuringThePassStaysInOnePart(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	second := nas("6.1.1")
	second.ID = "a-2"
	e.inv.match["a-2"] = second
	e.inv.assets["a-2"] = AssetView{ID: "a-2", IP: "192.0.2.22", Kind: "nas", Display: "Photo Station"}
	news := kevVuln("CVE-2026-0002", t0.Add(-RecentKEV+time.Hour)) // recent at t0, backlog two hours later
	e.feeds.vulns = []Vuln{kevVuln("CVE-2022-0001", t0.AddDate(-4, 0, 0)), news}
	if _, err := e.reconciler(&markPub{}, e.inv).Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM fnd_finding WHERE cve = 'CVE-2026-0002' AND detected = 1 AND state = 'open'`); n != 2 {
		t.Fatalf("%d open findings of the recent entry after the first pass, want 2", n)
	}
	// The next pass runs slowly: two hours pass during the first device's backlog write, so the entry ages out of RecentKEV between
	// the first device and the second.
	var once sync.Once
	svc, err := NewService(ServiceConfig{DB: e.db, Audit: audit.New(func() time.Time { return *e.clock }), Publisher: &markPub{}, Inventory: e.inv,
		Feeds: e.feeds, Log: slog.New(slog.DiscardHandler), Clock: func() time.Time { return *e.clock },
		Backlog: func(ctx context.Context) context.Context {
			once.Do(func() { e.advance(2 * time.Hour) })
			return context.WithValue(ctx, baselineKey{}, true)
		}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM fnd_finding WHERE cve = 'CVE-2026-0002' AND detected = 1 AND state = 'open'`); n != 2 {
		t.Fatalf("%d open findings of the entry that aged during the pass, want 2 (the data still detects it on both devices)", n)
	}
}

// A device none of whose entries is in the backlog still gets an empty backlog write when the catalogue's backlog is all elsewhere
// (a catalogue CVE on no list naming another vendor): that write must match nothing, not the device's whole list. Otherwise this
// week's exploited entry is created by the silent backlog write and never announced.
func TestReconcile_AnEmptyBacklogPartMatchesNothing(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	news := kevVuln("CVE-2026-0002", t0.Add(-48*time.Hour))
	elsewhere := Vuln{CVE: "CVE-2025-0003", Affected: []Affected{{CPE: "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*"}}, NVDAnswered: true}
	e.feeds.vulns = []Vuln{news, elsewhere}
	pub := &markPub{}
	res, err := e.reconciler(pub, e.inv).Reconcile(t.Context())
	if err != nil || res.Created != 1 {
		t.Fatalf("%+v %v", res, err)
	}
	if marked, ok := pub.marked["CVE-2026-0002"]; !ok || marked {
		t.Fatalf("this week's entry was announced: %v, marked as backlog: %v; want it announced as news", ok, marked)
	}
}
