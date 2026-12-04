package findings

import (
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/knt048/vedette/core/audit"
)

var errTestRead = errors.New("inventory hiccup")

// restart is a new service on the same database, as after the process starts again: the match stamps and the per-device coverage
// counts kept in memory are gone, what the database holds stays.
func (e *env) restart() {
	e.t.Helper()
	svc, err := NewService(ServiceConfig{DB: e.db, Audit: audit.New(func() time.Time { return *e.clock }), Publisher: e.pub, Inventory: e.inv, Feeds: e.feeds,
		Log: slog.New(slog.DiscardHandler), Clock: func() time.Time { return *e.clock }})
	if err != nil {
		e.t.Fatal(err)
	}
	e.svc = svc
}

// twoDevices is a firewall and a NAS, each with one finding: the inventory of a pass that must count both.
func twoDevices(e *env) {
	nasDev := nas("6.1.1")
	nasDev.ID = "a-2"
	e.inv.match = map[string]Asset{"a-1": fortigate(), "a-2": nasDev}
	e.inv.assets["a-2"] = AssetView{ID: "a-2", Name: "nas01", IP: "192.0.2.2", Kind: "nas"}
	e.feeds.vulns = []Vuln{catalogueOnly("CVE-2026-100001", "cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*", "7.2.0", "7.2.9"), qnapScanned()}
}

// reread makes the NAS read differently every time the pass reads it (n > 0 times, then it settles): its source stamps a new time on
// its row, as the box's own read of its packages, an agent reporting back after the restart or the catalogue's identification of the
// lines after an update do while the first pass runs.
func reread(e *env, n int) {
	reads := 0
	e.inv.onMatch = func(id string) {
		if id != "a-2" {
			return
		}
		e.inv.mu.Lock()
		defer e.inv.mu.Unlock()
		if reads >= n {
			return
		}
		reads++
		a := e.inv.match[id]
		a.Software = append([]Software(nil), a.Software...)
		a.Software[0].SeenAt = t0.Add(time.Duration(reads) * time.Minute)
		e.inv.match[id] = a
	}
}

// closesAndReopens counts the steps that took a finding away or brought it back.
func closesAndReopens(e *env) int {
	return e.count(`SELECT count(*) FROM fnd_finding_event WHERE kind IN ('handled', 'reopened', 'no_longer_detected', 'redetected')`)
}

// The first pass after a start matches every device in full, which takes long; a device whose reading moves while it runs (its write
// matches the newer reading) is still counted by that pass, so the coverage it records is of the whole inventory.
func TestCoverage_TheFirstPassAfterAStartCountsADeviceThatReadsAgainDuringIt(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	twoDevices(e)
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	full, _, err := e.svc.Coverage(t.Context())
	if err != nil || full.Devices != 2 || full.Lines != 2 {
		t.Fatalf("the pass before the start counted %d devices and %d lines (%v), want 2 and 2", full.Devices, full.Lines, err)
	}
	before := closesAndReopens(e)

	e.restart()
	e.advance(time.Hour)
	reread(e, 2) // the read at the start of the pass, then the one inside its write: the next read is settled
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	got, ok, err := e.svc.Coverage(t.Context())
	if err != nil || !ok || got.Devices != 2 || got.Lines != 2 || got.Pairs != full.Pairs {
		t.Errorf("the first pass after the start counted %d devices, %d lines, %d pairs (%v), want 2, 2, %d", got.Devices, got.Lines, got.Pairs, err, full.Pairs)
	}
	if n := e.count(`SELECT count(*) FROM fnd_coverage_run`); n != 2 {
		t.Errorf("%d coverage rows, want one per pass", n)
	}
	if n := closesAndReopens(e); n != before {
		t.Errorf("the pass closed or reopened %d findings", n-before)
	}
}

// A pass that cannot count every device it must (one keeps reading differently) records no coverage: the last complete one stands, in
// the database and in what the service serves, and no finding is closed or reopened. The next pass that counts every device records again.
func TestCoverage_APassThatMissesADeviceKeepsTheLastCompleteCoverage(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	twoDevices(e)
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	full, _, err := e.svc.Coverage(t.Context())
	if err != nil || full.Devices != 2 {
		t.Fatalf("the complete pass counted %d devices (%v)", full.Devices, err)
	}
	fs, err := allFindings(t.Context(), e.db.Reader())
	if err != nil || len(fs) != 2 {
		t.Fatalf("findings %v %v", fs, err)
	}
	before := closesAndReopens(e)

	e.restart()
	e.advance(time.Hour)
	reread(e, 1000) // it never settles during the pass
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM fnd_coverage_run`); n != 1 {
		t.Errorf("%d coverage rows, want the complete one alone: a pass that missed a device records nothing", n)
	}
	got, ok, err := e.svc.Coverage(t.Context())
	if err != nil || !ok || got.Devices != 2 || got.Lines != full.Lines || got.Pairs != full.Pairs {
		t.Errorf("after the partial pass the coverage is %d devices, %d lines, %d pairs (%v), want the complete pass's %d, %d, %d",
			got.Devices, got.Lines, got.Pairs, err, full.Devices, full.Lines, full.Pairs)
	}
	if n := closesAndReopens(e); n != before {
		t.Errorf("the partial pass closed or reopened %d findings", n-before)
	}
	after, err := allFindings(t.Context(), e.db.Reader())
	if err != nil || len(after) != 2 {
		t.Fatalf("findings after the partial pass %v %v", after, err)
	}
	for _, f := range after {
		if !f.Open() {
			t.Errorf("finding %s on %s is %s after the partial pass, want open", f.CVE, f.AssetID, f.State)
		}
	}

	e.inv.mu.Lock()
	e.inv.onMatch = nil
	e.inv.mu.Unlock()
	e.advance(time.Hour)
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM fnd_coverage_run`); n != 2 {
		t.Errorf("%d coverage rows, want the complete pass recorded again", n)
	}
	if got, _, _ := e.svc.Coverage(t.Context()); got.Devices != 2 || got.Lines != full.Lines {
		t.Errorf("the next complete pass counted %d devices and %d lines, want 2 and %d", got.Devices, got.Lines, full.Lines)
	}
}

// A device the pass cannot read at all is still part of the inventory: a pass without it records no coverage, while a device a person
// ignored or deleted during the pass leaves it and the pass is complete without it.
func TestCoverage_ADeviceThePassCannotReadMakesItPartial(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	twoDevices(e)
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	e.restart()
	e.advance(time.Hour)
	e.inv.mu.Lock()
	e.inv.matchErr = map[string]error{"a-2": errTestRead}
	e.inv.mu.Unlock()
	_, _ = e.svc.Reconcile(t.Context()) // the device's error comes back with the pass's
	if n := e.count(`SELECT count(*) FROM fnd_coverage_run`); n != 1 {
		t.Errorf("%d coverage rows, want the complete one alone", n)
	}
	if got, _, _ := e.svc.Coverage(t.Context()); got.Devices != 2 {
		t.Errorf("the coverage after a pass that could not read a device counts %d devices, want the complete pass's 2", got.Devices)
	}

	e.inv.mu.Lock()
	e.inv.matchErr = nil
	delete(e.inv.match, "a-2") // deleted: the inventory has one device
	e.inv.mu.Unlock()
	e.advance(time.Hour)
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got, _, _ := e.svc.Coverage(t.Context()); got.Devices != 1 || got.Lines != 1 {
		t.Errorf("after the device was deleted the coverage counts %d devices and %d lines, want 1 and 1", got.Devices, got.Lines)
	}
}
