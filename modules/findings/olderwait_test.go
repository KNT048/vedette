package findings

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	oc "github.com/knt048/vedette/core/outcome"
	"github.com/knt048/vedette/core/productid"
)

// olderPack is what feeds answers about the older CVEs (ServiceConfig.OlderAwaited).
type olderPack struct {
	mu      sync.Mutex
	loading bool
	err     error
	asks    [][]string // the products of each ask
}

func (p *olderPack) awaited(_ context.Context, r Reach) (bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.asks = append(p.asks, r.Products)
	return p.loading, p.err
}

func (p *olderPack) set(loading bool) { p.mu.Lock(); p.loading = loading; p.mu.Unlock() }

const olderCVE = "CVE-2022-90001"

// olderFortiOS is a CVE of FortiOS from before the reporting window whose range holds the FortiGate's version.
func olderFortiOS() Vuln {
	v := fortiKEV(olderCVE, VersionRange{StartIncl: "7.2.0", EndExcl: "7.2.7"})
	v.Vendor, v.Product, v.DateAdded, v.HasTemplate = "", "", time.Time{}, false
	v.Published, v.OutsideWindow, v.Origin = t0.AddDate(-3, 0, 0), true, RangeNVD
	return v
}

// olderEnv is a box whose data is in and whose feeds loads the older CVEs of a new product; woken gets a value each time findings asks for
// its pass.
func olderEnv(t *testing.T) (e *env, p *olderPack, woken chan struct{}) {
	t.Helper()
	e = newEnv(t)
	e.feeds.vulns = []Vuln{fortiKEV("CVE-2024-21762", VersionRange{StartIncl: "7.2.0", EndExcl: "7.2.7"})}
	p = &olderPack{loading: true}
	woken = make(chan struct{}, 16)
	olderWire(t, e.svc, p, woken)
	return e, p, woken
}

func olderWire(t *testing.T, s *Service, p *olderPack, woken chan struct{}) {
	t.Helper()
	life, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel) // the watch ends with the test
	s.cfg.Life, s.cfg.OlderAwaited = life, p.awaited
	s.cfg.Wake = func() { woken <- struct{}{} }
}

func (e *env) openCVEs(id string) []string {
	e.t.Helper()
	fs, err := e.svc.Findings(e.t.Context(), id)
	if err != nil {
		e.t.Fatal(err)
	}
	var out []string
	for _, f := range fs {
		if f.Open() {
			out = append(out, f.CVE)
		}
	}
	slices.Sort(out)
	return out
}

// A device a person adds while the older CVEs of its software load: nothing is written, its state says what it waits for, the person's
// outcome is still to come, and a pass leaves it out. When the load ends it is matched before the pass is asked for, with its full list.
func TestOlderWait_ANewDevicesFirstListIsTheFullOne(t *testing.T) {
	t.Parallel()
	e, p, woken := olderEnv(t)
	e.approvedDevice("a-1", fortigate())
	reached := 0
	e.svc.cfg.Reached = func(Reach) { reached++ }
	o, err := e.svc.Settle(t.Context(), []string{"a-1"}, outcomeUser, func(context.Context) ([]string, error) { return []string{"a-1"}, nil })
	if err != nil || o.State != oc.Pending || o.Follow == nil {
		t.Fatalf("the person's outcome while the older CVEs load: %+v %v, want pending", o, err)
	}
	r, err := e.svc.Reconcile(t.Context())
	if err != nil || r.Waiting != 1 || r.Devices != 0 || reached != 0 {
		t.Fatalf("the pass: %+v %v, reached %d; want the device left out and the pass not counted", r, err, reached)
	}
	if n := e.count(`SELECT (SELECT count(*) FROM fnd_finding) + (SELECT count(*) FROM fnd_question) + (SELECT count(*) FROM fnd_device_check)`); n != 0 {
		t.Fatalf("%d rows written while the device waits, want none", n)
	}
	if ck := e.checks()["a-1"]; ck.State != CheckWaitingData || !slices.Equal(ck.MissingData, []string{olderCVEs}) || ck.CheckedAt != nil {
		t.Fatalf("the device's state %+v, want waiting_data naming the older CVEs", ck)
	}
	if later, err := e.svc.OutcomeSince(t.Context(), "a-1", o.Since.Time, o.Follow.After, false, outcomeUser); err != nil || later.State != oc.Pending {
		t.Fatalf("the outcome read later, still loading: %+v %v, want pending", later, err)
	}

	e.feeds.vulns = append(e.feeds.vulns, olderFortiOS())
	p.set(false)
	e.svc.OlderLoaded()
	<-woken // asked for only once the device was matched
	if got := e.openCVEs("a-1"); !slices.Equal(got, []string{olderCVE, "CVE-2024-21762"}) {
		t.Fatalf("findings once the load ended: %v, want the older CVE too, before any pass", got)
	}
	if ck := e.checks()["a-1"]; ck.State != CheckChecked || len(ck.MissingData) != 0 {
		t.Fatalf("the state after the match %+v, want checked", ck)
	}
	later, err := e.svc.OutcomeSince(t.Context(), "a-1", o.Since.Time, o.Follow.After, false, outcomeUser)
	if err != nil || later.State != oc.Settled || later.Opened.Count != 2 {
		t.Fatalf("the outcome read later: %+v %v, want settled with both findings", later, err)
	}
	if r, err := e.svc.Reconcile(t.Context()); err != nil || r.Waiting != 0 || r.Created != 0 || reached != 1 {
		t.Fatalf("the pass that follows: %+v %v, reached %d; want nothing new and the pass counted", r, err, reached)
	}
}

// A device matched before gains a product: it is matched at once and stays checked while the product's older CVEs load, and the pass the
// load's end asks for brings them.
func TestOlderWait_ADeviceMatchedBeforeNeverWaits(t *testing.T) {
	t.Parallel()
	e, p, woken := olderEnv(t)
	p.set(false)
	e.approvedDevice("a-1", nas("6.1.1"))
	e.feeds.vulns = append(e.feeds.vulns, qnapVuln(Affected{CPE: qnapCPE, Range: VersionRange{EndExcl: "6.1.2"}}))
	if _, err := e.svc.OnMatchChanged(t.Context(), "a-1"); err != nil {
		t.Fatal(err)
	}
	p.set(true)
	two := nas("6.1.1")
	two.Software = append(two.Software, fortigate().Software...)
	e.approvedDevice("a-1", two)
	if _, err := e.svc.OnMatchChanged(t.Context(), "a-1"); err != nil {
		t.Fatal(err)
	}
	if got := e.openCVEs("a-1"); !slices.Equal(got, []string{"CVE-2022-27593", "CVE-2024-21762"}) {
		t.Fatalf("findings while the older CVEs load: %v, want both products matched now", got)
	}
	if ck := e.checks()["a-1"]; ck.State != CheckChecked {
		t.Fatalf("state %+v, want checked", ck)
	}
	if last := p.asks[len(p.asks)-1]; !slices.Contains(last, productid.NormKey("fortinet", "fortios")) {
		t.Fatalf("the load was not asked for with the new product: %v", last)
	}
	if r, err := e.svc.Reconcile(t.Context()); err != nil || r.Waiting != 0 || r.Devices != 1 {
		t.Fatalf("a pass meanwhile: %+v %v, want the device matched", r, err)
	}
	e.feeds.vulns = append(e.feeds.vulns, olderFortiOS())
	p.set(false)
	e.svc.OlderLoaded()
	<-woken
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := e.openCVEs("a-1"); !slices.Contains(got, olderCVE) {
		t.Fatalf("findings after the load: %v, want %s too", got, olderCVE)
	}
}

// The older CVEs cannot be brought, or feeds cannot say: a new device is matched now, by its event and by the pass.
func TestOlderWait_UnavailableMatchesNow(t *testing.T) {
	t.Parallel()
	for name, set := range map[string]func(p *olderPack){
		"unavailable": func(p *olderPack) { p.loading = false },
		"an error":    func(p *olderPack) { p.loading, p.err = true, errors.New("no such table") },
	} {
		for _, pass := range []bool{false, true} {
			e, p, _ := olderEnv(t)
			set(p)
			e.approvedDevice("a-1", fortigate())
			var err error
			if pass {
				_, err = e.svc.Reconcile(t.Context())
			} else {
				_, err = e.svc.OnMatchChanged(t.Context(), "a-1")
			}
			if ck := e.checks()["a-1"]; err != nil || len(e.openCVEs("a-1")) != 1 || ck.State != CheckChecked {
				t.Errorf("%s, pass %t: %v, findings %v, state %+v; want matched now", name, pass, err, e.openCVEs("a-1"), ck)
			}
		}
	}
}

// The box restarts while the CVEs load: the outcome a page still reads is not called settled, and the first pass has the device wait again.
func TestOlderWait_ARestartWhileLoading(t *testing.T) {
	t.Parallel()
	e, p, _ := olderEnv(t)
	e.approvedDevice("a-1", fortigate())
	since := e.svc.now()
	if _, err := e.svc.OnMatchChanged(t.Context(), "a-1"); err != nil {
		t.Fatal(err)
	}
	s, woken := e.reconciler(e.pub, e.inv), make(chan struct{}, 16)
	olderWire(t, s, p, woken)
	s.cfg.MatchPast = func(int64) bool { return true } // the reader handled the device's event before the restart
	e.svc = s
	if o, err := s.OutcomeSince(t.Context(), "a-1", since, 7, false, outcomeUser); err != nil || o.State != oc.Pending {
		t.Fatalf("the outcome after the restart: %+v %v, want pending", o, err)
	}
	if ck := e.checks()["a-1"]; ck.State != CheckChecking {
		t.Fatalf("before the first pass: %+v, want checking", ck)
	}
	if r, err := s.Reconcile(t.Context()); err != nil || r.Waiting != 1 {
		t.Fatalf("the first pass: %+v %v, want the device left out", r, err)
	}
	if ck := e.checks()["a-1"]; ck.State != CheckWaitingData {
		t.Fatalf("after the first pass: %+v, want waiting_data", ck)
	}
	e.feeds.vulns = append(e.feeds.vulns, olderFortiOS())
	p.set(false)
	s.OlderLoaded()
	<-woken
	if got := e.openCVEs("a-1"); len(got) != 2 {
		t.Fatalf("findings after the load: %v, want both", got)
	}
}

// A waiting device that is ignored or deleted meanwhile leaves the list; nothing is written for it.
func TestOlderWait_ADeviceGoneMeanwhile(t *testing.T) {
	t.Parallel()
	e, p, woken := olderEnv(t)
	e.approvedDevice("a-1", fortigate())
	if _, err := e.svc.OnMatchChanged(t.Context(), "a-1"); err != nil {
		t.Fatal(err)
	}
	e.inv.mu.Lock()
	delete(e.inv.match, "a-1")
	e.inv.mu.Unlock()
	p.set(false)
	e.svc.OlderLoaded()
	<-woken
	if n := e.count(`SELECT (SELECT count(*) FROM fnd_finding) + (SELECT count(*) FROM fnd_device_check)`); n != 0 || e.svc.olderWait.waits("a-1") {
		t.Fatalf("%d rows, still waiting %v; want nothing left of the wait", n, e.svc.olderWait.waits("a-1"))
	}
}

// No call says the load ended (it failed, or took longer than feeds says loading): the watch's next look matches the device.
func TestOlderWait_TheWatchEndsAWaitNoCallEnds(t *testing.T) {
	t.Parallel()
	e, p, woken := olderEnv(t)
	e.approvedDevice("a-1", fortigate())
	if _, err := e.svc.OnMatchChanged(t.Context(), "a-1"); err != nil {
		t.Fatal(err)
	}
	e.svc.endOlderWaits(t.Context(), false)
	if len(woken) != 0 || len(e.openCVEs("a-1")) != 0 {
		t.Fatal("a look while the CVEs load matched the device or asked for a pass")
	}
	p.set(false)
	e.svc.endOlderWaits(t.Context(), false)
	if len(woken) != 1 || len(e.openCVEs("a-1")) != 1 {
		t.Fatalf("after the wait's bound: %d passes asked for, findings %v; want the device matched, then a pass", len(woken), e.openCVEs("a-1"))
	}
}

// A device discovered before anything was known of it (its match read nothing) waits like a new one once its software is known; its
// "cannot check" gives way to the wait.
func TestOlderWait_ADeviceNothingWasReadOfWaits(t *testing.T) {
	t.Parallel()
	e, _, _ := olderEnv(t)
	e.approvedDevice("a-1", Asset{Name: "fw01"})
	if _, err := e.svc.OnMatchChanged(t.Context(), "a-1"); err != nil {
		t.Fatal(err)
	}
	if ck := e.checks()["a-1"]; ck.State != CheckCannotCheck {
		t.Fatalf("with nothing known: %+v, want cannot_check", ck)
	}
	e.approvedDevice("a-1", fortigate())
	if _, err := e.svc.OnMatchChanged(t.Context(), "a-1"); err != nil {
		t.Fatal(err)
	}
	if ck := e.checks()["a-1"]; ck.State != CheckWaitingData || len(e.openCVEs("a-1")) != 0 {
		t.Fatalf("its software known, the older CVEs loading: %+v, findings %v; want it to wait", ck, e.openCVEs("a-1"))
	}
}

// Many new devices: the pass asks once for the products of all of them, and at the load's end they are left to the pass, which matches
// them all.
func TestOlderWait_ManyNewDevicesAreThePasss(t *testing.T) {
	t.Parallel()
	e, p, woken := olderEnv(t)
	delete(e.inv.assets, "a-1")
	delete(e.inv.match, "a-1")
	ids := []string{"d-0", "d-1", "d-2", "d-3", "d-4", "d-5", "d-6", "d-7", "d-8"}
	for _, id := range ids {
		a := fortigate()
		a.Software = slices.Clone(a.Software)
		a.Software[0].ID = "sw-" + id
		e.approvedDevice(id, a)
	}
	if r, err := e.svc.Reconcile(t.Context()); err != nil || r.Waiting != len(ids) || len(p.asks) != 1+len(ids) {
		t.Fatalf("the pass: %+v %v, %d asks; want every device left out, one ask for all and one each", r, err, len(p.asks))
	}
	p.set(false)
	e.svc.OlderLoaded()
	<-woken
	if n := e.count(`SELECT count(*) FROM fnd_finding`); n != 0 {
		t.Fatalf("%d findings before the pass, want the %d devices left to it", n, len(ids))
	}
	if r, err := e.svc.Reconcile(t.Context()); err != nil || r.Devices != len(ids) || r.Created != len(ids) {
		t.Fatalf("the pass after the load: %+v %v", r, err)
	}
	for id, ck := range e.checks() {
		if ck.State != CheckChecked {
			t.Errorf("%s: %+v, want checked", id, ck)
		}
	}
}

// A box with no device, or whose devices name no product, asks feeds for nothing.
func TestOlderWait_NoProductAsksNothing(t *testing.T) {
	t.Parallel()
	e, p, _ := olderEnv(t)
	e.approvedDevice("a-1", Asset{Name: "printer"})
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.OnMatchChanged(t.Context(), "a-1"); err != nil {
		t.Fatal(err)
	}
	delete(e.inv.assets, "a-1")
	delete(e.inv.match, "a-1")
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(p.asks) != 0 {
		t.Fatalf("feeds was asked for %v, want nothing", p.asks)
	}
}

// What a load brings is told as one first-run summary also when a fill of the whole lists has not ended, so feeds names no fill's end.
func TestOlderWait_ALoadsEndIsAFirstLoad(t *testing.T) {
	t.Parallel()
	e, _, _ := olderEnv(t)
	e.svc.cfg.Urgency = UrgencySources{Facts: func(context.Context, []string) (map[string]CVEFacts, error) { return nil, nil },
		Loads: func(context.Context) (Loads, error) { return Loads{}, nil }}
	e.svc.OlderLoaded()
	in, err := e.svc.urgencyInputs(t.Context(), nil, t0)
	if err != nil || !in.loads.OldTier.Equal(t0) {
		t.Fatalf("the load's end: %v %v, want %v", in.loads.OldTier, err, t0)
	}
}

// The first load of the data ends while a pass reads the catalogue: what the pass read is not all of it, so it matches nothing and another
// follows at once.
func TestDataWait_ALoadThatEndsDuringThePass(t *testing.T) {
	t.Parallel()
	e, p, woken := olderEnv(t)
	p.set(false)
	e.approvedDevice("a-1", fortigate())
	asked := 0
	e.svc.cfg.DataLoad = func(context.Context) ([]string, []string, error) {
		if asked++; asked == 1 {
			return []string{"nvd-recent"}, nil, nil
		}
		return nil, nil, nil
	}
	if r, err := e.svc.Reconcile(t.Context()); err != nil || !r.Held || len(woken) != 1 || len(e.openCVEs("a-1")) != 0 {
		t.Fatalf("the pass: %+v %v, %d passes asked for; want it held and another asked for", r, err, len(woken))
	}
	if r, err := e.svc.Reconcile(t.Context()); err != nil || r.Created != 1 {
		t.Fatalf("the next pass: %+v %v, want the finding", r, err)
	}
}
