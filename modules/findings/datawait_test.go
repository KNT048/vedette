package findings

import (
	"context"
	"log/slog"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/knt048/vedette/core/productid"
)

// fortiKEV is an exploited-list entry CISA names FortiOS for, with NVD's affected versions given (or none yet: ranges nil).
func fortiKEV(cve string, ranges ...VersionRange) Vuln {
	v := Vuln{CVE: cve, Vendor: "Fortinet", Product: "FortiOS", DateAdded: t0.AddDate(-1, 0, 0), HasTemplate: true}
	for _, r := range ranges {
		v.Affected = append(v.Affected, Affected{CPE: "cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*", Range: r})
	}
	v.NVDAnswered = len(ranges) > 0
	return v
}

// The first data load has not ended (the exploited list is in, NVD's affected versions are not): no match path opens a finding, not
// even on the product's name, and the device waits for the data. Feeds still learns what the device runs. Once the load ended, the pass
// opens exactly the findings the versions decide: the entry NVD's ranges leave 7.2.5 out of never opened, so nothing is left for the
// closing gate to hold for good.
func TestDataWait_NoFindingOpensBeforeTheFirstLoadEnds(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.approvedDevice("a-1", fortigate())
	var mu sync.Mutex
	waiting := []string{"nvd-kev", "nvd-recent"}
	e.svc.cfg.DataLoad = func(context.Context) ([]string, []string, error) {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(waiting), nil, nil
	}
	var reached []Reach
	e.svc.cfg.Reached = func(r Reach) { reached = append(reached, r) }
	const out, in = "CVE-2019-5591", "CVE-2024-21762"
	e.feeds.vulns = []Vuln{fortiKEV(out), fortiKEV(in)} // NVD has given no versions yet
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.OnMatchChanged(t.Context(), "a-1"); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM fnd_finding`); n != 0 {
		t.Fatalf("%d findings opened while the data loads, want none", n)
	}
	if ck := e.checks()["a-1"]; ck.State != CheckWaitingData || !slices.Equal(ck.MissingData, []string{"nvd-kev", "nvd-recent"}) {
		t.Fatalf("while the data loads: %+v, want waiting_data naming the sources", ck)
	}
	if len(reached) != 1 || !slices.Contains(reached[0].Products, productid.NormKey("fortinet", "fortios")) {
		t.Fatalf("feeds was not told what the devices run while the data loads: %+v", reached)
	}

	mu.Lock()
	waiting = nil
	mu.Unlock()
	e.feeds.vulns = []Vuln{
		fortiKEV(out, VersionRange{EndIncl: "6.2.0"}),                    // NVD: up to 6.2.0
		fortiKEV(in, VersionRange{StartIncl: "7.2.0", EndExcl: "7.2.7"}), // NVD: 7.2.0 to before 7.2.7
	}
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	fs, err := e.svc.Findings(t.Context(), "a-1")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range fs {
		got = append(got, f.CVE)
	}
	if !slices.Equal(got, []string{in}) {
		t.Fatalf("findings after the load %v, want only %s", got, in)
	}
	if ck := e.checks()["a-1"]; ck.State != CheckChecked {
		t.Fatalf("after the load and the pass: %+v, want checked", ck)
	}
}

// A match held for the first load starts one watch; the end of the load asks for the pass at once (NoteNews), not at the next hour.
func TestDataWait_TheEndOfTheLoadRunsThePass(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var mu sync.Mutex
		loading := true
		wakes := 0
		s := &Service{cfg: ServiceConfig{Log: slog.New(slog.DiscardHandler), Life: t.Context(),
			DataLoad: func(context.Context) ([]string, []string, error) {
				mu.Lock()
				defer mu.Unlock()
				if loading {
					return []string{"cve-org"}, nil, nil
				}
				return nil, nil, nil
			},
			Wake: func() { mu.Lock(); wakes++; mu.Unlock() }}}
		first := s.holdForData(t.Context())
		second := s.holdForData(t.Context()) // a second held match starts no second watch
		if !first || !second {
			t.Fatal("the match was not held while the data loads")
		}
		<-time.After(10 * dataPoll) // the bubble's clock: the watch asks and finds the load still running
		synctest.Wait()
		mu.Lock()
		if wakes != 0 {
			t.Fatalf("%d wakes while the data loads, want none", wakes)
		}
		loading = false
		mu.Unlock()
		<-time.After(dataPoll)
		synctest.Wait()
		mu.Lock()
		n := wakes
		mu.Unlock()
		if n != 1 || !s.news.Load() || s.dataWatch.Load() {
			t.Fatalf("after the load: %d wakes, news %v, watching %v; want one wake, the news mark, the watch ended", n, s.news.Load(), s.dataWatch.Load())
		}
		if s.holdForData(t.Context()) {
			t.Fatal("a match after the load was held")
		}
	})
}

// holdEnv is the FortiGate on a box whose first data load has not ended (waiting is what DataLoad answers; nil: loaded).
func holdEnv(t *testing.T, svc func(e *env) *Service) (*env, *Service, func(waiting ...string)) {
	t.Helper()
	e := newEnv(t)
	e.approvedDevice("a-1", fortigate())
	s := e.svc
	if svc != nil {
		s = svc(e)
	}
	var mu sync.Mutex
	waiting := []string{"nvd-recent"}
	life, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel) // the watch a held match starts ends with the test
	s.cfg.Life = life
	s.cfg.DataLoad = func(context.Context) ([]string, []string, error) {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(waiting), nil, nil
	}
	return e, s, func(w ...string) { mu.Lock(); waiting = w; mu.Unlock() }
}

// A person's change during the first load is saved, and its outcome says the device is matched when the load ends: never "matched
// again, nothing changed", which reads as a clean device.
func TestDataWait_AChangeDuringTheLoadSaysTheDeviceWaits(t *testing.T) {
	t.Parallel()
	e, _, set := holdEnv(t, nil)
	e.feeds.vulns = []Vuln{fortiKEV("CVE-2024-21762", VersionRange{StartIncl: "7.2.0", EndExcl: "7.2.7"})}
	write := func(context.Context) ([]string, error) { return []string{"a-1"}, nil }
	o, err := e.svc.Settle(t.Context(), []string{"a-1"}, outcomeUser, write)
	if err != nil {
		t.Fatal(err)
	}
	if o.Changed() || o.UnchangedWhy != heldWhy {
		t.Fatalf("outcome during the load %+v, want unchanged saying the device waits for the data", o)
	}
	set()
	if o, err = e.svc.Settle(t.Context(), []string{"a-1"}, outcomeUser, write); err != nil || o.Opened.Count != 1 {
		t.Fatalf("outcome after the load %+v %v, want the finding opened", o, err)
	}
}

// The findings of the first load are old news: the pass after the load's end writes them under the baseline mark, a KEV entry CISA
// added two days ago too (one first-run summary, not one alert each), as the first CISA load's rematch does. The first complete pass
// clears the mark: a later entry is news again.
func TestDataWait_TheLoadsFindingsAreOldNews(t *testing.T) {
	t.Parallel()
	pub := &markPub{}
	e, s, set := holdEnv(t, func(e *env) *Service { return e.reconciler(pub, e.inv) })
	recent := fortiKEV("CVE-2026-2001", VersionRange{StartIncl: "7.2.0", EndExcl: "7.2.7"})
	recent.DateAdded = t0.Add(-48 * time.Hour)
	e.feeds.vulns = []Vuln{recent}
	if _, err := s.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	set()
	if _, err := s.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	later := fortiKEV("CVE-2026-2002", VersionRange{StartIncl: "7.2.0", EndExcl: "7.2.7"})
	later.DateAdded = t0.Add(-time.Hour)
	e.feeds.vulns = []Vuln{recent, later}
	if _, err := s.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	pub.mu.Lock()
	defer pub.mu.Unlock()
	if marked, ok := pub.marked["CVE-2026-2001"]; !ok || !marked {
		t.Fatalf("the load's finding of an entry added two days ago: created %v, marked %v; want it old news", ok, marked)
	}
	if marked, ok := pub.marked["CVE-2026-2002"]; !ok || marked {
		t.Fatalf("an entry after the first complete pass: created %v, marked %v; want news", ok, marked)
	}
}

// "Rematch now" during the first load says it waits for the data and starts nothing; the load's end runs it as the person's pass.
func TestDataWait_RematchDuringTheLoadRunsAfterIt(t *testing.T) {
	t.Parallel()
	e, _, set := holdEnv(t, nil)
	wakes := 0
	var mu sync.Mutex
	e.svc.cfg.Wake = func() { mu.Lock(); wakes++; mu.Unlock() }
	r, err := e.svc.RequestRematch(t.Context(), outcomeUser)
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	n := wakes
	mu.Unlock()
	if !r.WaitingData || r.Queued || n != 0 || e.svc.MatchRunning() {
		t.Fatalf("during the load: %+v, %d wakes, running %v; want waiting for the data, nothing started", r, n, e.svc.MatchRunning())
	}
	set()
	e.svc.loadEnded(t.Context())
	if by, end := e.svc.pass.begin(); by != outcomeUser {
		end()
		t.Fatalf("the pass after the load ran for %q, want the person who asked", by)
	} else {
		end()
	}
}
