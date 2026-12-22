package findings

import (
	"context"
	"database/sql"
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/knt048/vedette/core/store"
)

func (e *env) approvedDevice(id string, a Asset) {
	e.inv.mu.Lock()
	defer e.inv.mu.Unlock()
	v := e.inv.assets[id]
	v.ID, v.Approved = id, true
	e.inv.assets[id] = v
	a.ID = id
	e.inv.match[id] = a
}

func (e *env) checks() map[string]DeviceCheck {
	e.t.Helper()
	m, err := e.svc.DeviceChecks(e.t.Context())
	if err != nil {
		e.t.Fatal(err)
	}
	return m
}

// Every path that matches a device writes the time it was checked, in the match's own write.
func TestDeviceCheck_EveryMatchPathWritesTheCheckTime(t *testing.T) {
	e := newEnv(t)
	e.approvedDevice("a-1", nas("6.1.1"))
	if _, err := e.svc.OnMatchChanged(t.Context(), "a-1"); err != nil {
		t.Fatal(err)
	}
	first := e.checks()["a-1"]
	if first.CheckedAt == nil {
		t.Fatalf("after OnMatchChanged: %+v, want a check time", first)
	}
	e.advance(time.Hour)
	if _, err := e.svc.Reconcile(t.Context()); err != nil { // the pass
		t.Fatal(err)
	}
	second := e.checks()["a-1"]
	if second.CheckedAt == nil || *second.CheckedAt == *first.CheckedAt {
		t.Fatalf("after Reconcile: %+v, want a later check time than %v", second, *first.CheckedAt)
	}
	if n := e.count(`SELECT count(*) FROM fnd_device_check`); n != 1 {
		t.Fatalf("%d rows, want one per device", n)
	}
}

// A device that is deleted takes its check time with it.
func TestDeviceCheck_DeletedWithTheDevice(t *testing.T) {
	e := newEnv(t)
	e.approvedDevice("a-1", nas("6.1.1"))
	if _, err := e.svc.OnMatchChanged(t.Context(), "a-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.deleteAsset(t.Context(), "a-1"); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM fnd_device_check`); n != 0 {
		t.Fatalf("%d rows after the device went", n)
	}
}

func TestDeviceCheck_State(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	row := func(readable bool, known int, muted bool) *checkRow {
		return &checkRow{at: now.Add(-time.Minute), readable: readable, known: known, muted: muted}
	}
	for _, c := range []struct {
		name    string
		row     *checkRow
		waiting time.Time
		passes  int
		state   string
		late    bool
		reason  string
		muted   bool
	}{
		{name: "never matched, pass not yet run", state: CheckChecking},
		{name: "never matched after two passes is late", passes: 2, state: CheckChecking, late: true},
		{name: "event waiting", row: row(true, knownSome, false), waiting: now.Add(-time.Minute), state: CheckChecking},
		{name: "event waiting past two passes is late", row: row(true, knownSome, false), waiting: now.Add(-CheckLateAfter - time.Minute), state: CheckChecking, late: true},
		{name: "checked", row: row(true, knownSome, false), state: CheckChecked},
		{name: "version unknown", row: row(false, knownSome, false), state: CheckCannotCheck, reason: ReasonVersionUnknown},
		{name: "a version no data names", row: row(false, knownVersioned, false), state: CheckCannotCheck, reason: ReasonNotMatched},
		{name: "nothing known", row: row(false, knownNothing, false), state: CheckCannotCheck, reason: ReasonNothingKnown},
		{name: "muted", row: row(false, knownSome, true), state: CheckCannotCheck, reason: ReasonVersionUnknown, muted: true},
	} {
		got := checkOf(c.row, c.waiting, c.passes, true, false, now)
		reason := ""
		if got.Reason != nil {
			reason = *got.Reason
		}
		if got.State != c.state || got.Late != c.late || reason != c.reason || got.Muted != c.muted {
			t.Errorf("%s: %+v, want state %s late %v reason %q muted %v", c.name, got, c.state, c.late, c.reason, c.muted)
		}
	}
}

func TestDeviceStatusOf_Order(t *testing.T) {
	exploited := DeviceCounts{}
	exploited.Findings[UrgencyExploited] = 2
	for _, c := range []struct {
		name string
		in   DeviceCounts
		want string
	}{
		{"findings beat checking: a device that re-matches keeps its badge", DeviceCounts{Findings: exploited.Findings, Checking: true, CannotCheck: true}, "exploited"},
		{"findings beat possible and cannot check", DeviceCounts{Findings: exploited.Findings, Possible: 3, CannotCheck: true}, "exploited"},
		{"checking beats possible", DeviceCounts{Possible: 1, Checking: true}, CodeChecking},
		{"checking beats cannot check", DeviceCounts{Checking: true, CannotCheck: true}, CodeChecking},
		{"possible beats cannot check", DeviceCounts{Possible: 1, CannotCheck: true}, CodePossible},
		{"cannot check", DeviceCounts{CannotCheck: true}, CodeCannotCheck},
		{"clean", DeviceCounts{}, ""},
	} {
		got := ""
		if st := DeviceStatusOf(c.in); st != nil {
			got = st.Code
		}
		if got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// A device with no version to match is can't-check, not clean; its marker can be hidden, and a version or another line brings it back.
func TestDeviceCheck_CannotCheckAndMute(t *testing.T) {
	e := newEnv(t)
	bare := Asset{Model: "DS-2CD2143"}
	e.approvedDevice("a-1", bare)
	if _, err := e.svc.OnMatchChanged(t.Context(), "a-1"); err != nil {
		t.Fatal(err)
	}
	ck := e.checks()["a-1"]
	if ck.State != CheckCannotCheck || ck.Reason == nil || *ck.Reason != ReasonVersionUnknown || ck.Muted {
		t.Fatalf("check = %+v", ck)
	}
	badge := func() string {
		m, err := e.svc.DeviceStatuses(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return m["a-1"].Code
	}
	if got := badge(); got != CodeCannotCheck {
		t.Fatalf("badge = %q", got)
	}
	if err := e.svc.MuteCheck(t.Context(), "ana@example.com", "a-1", true); err != nil {
		t.Fatal(err)
	}
	if got := badge(); got != "" || !e.checks()["a-1"].Muted {
		t.Fatalf("muted: badge %q, check %+v", got, e.checks()["a-1"])
	}
	// the same device matched again stays muted
	if _, err := e.svc.OnMatchChanged(t.Context(), "a-1"); err != nil {
		t.Fatal(err)
	}
	if !e.checks()["a-1"].Muted {
		t.Fatal("a match with nothing new cleared the mute")
	}
	// a software line arrives (no version yet): the mute clears itself
	withLine := Asset{Model: "DS-2CD2143", Software: []Software{{ID: "s-9", Display: "Web UI"}}}
	e.approvedDevice("a-1", withLine)
	if _, err := e.svc.OnMatchChanged(t.Context(), "a-1"); err != nil {
		t.Fatal(err)
	}
	if ck := e.checks()["a-1"]; ck.Muted || ck.State != CheckCannotCheck {
		t.Fatalf("after a line arrived: %+v", ck)
	}
	// muted again, then a version arrives: checked, never muted
	if err := e.svc.MuteCheck(t.Context(), "ana@example.com", "a-1", true); err != nil {
		t.Fatal(err)
	}
	e.approvedDevice("a-1", nas("6.1.1"))
	if _, err := e.svc.OnMatchChanged(t.Context(), "a-1"); err != nil {
		t.Fatal(err)
	}
	if ck := e.checks()["a-1"]; ck.Muted || ck.State != CheckChecked {
		t.Fatalf("after a version arrived: %+v", ck)
	}
	if err := e.svc.MuteCheck(t.Context(), "ana@example.com", "a-1", true); err == nil {
		t.Fatal("a checked device was muted")
	}
}

// Checking comes from the match queue; states add up to the approved devices; the overview counts them.
func TestDeviceCheck_CheckingAndTheCounts(t *testing.T) {
	h := newHTTPEnv(t)
	e := h.env
	e.approvedDevice("a-1", nas("6.1.1"))
	e.approvedDevice("a-2", Asset{Model: "X1"})
	e.approvedDevice("a-3", Asset{Name: "bare"})
	for _, id := range []string{"a-1", "a-2"} {
		if _, err := e.svc.OnMatchChanged(t.Context(), id); err != nil {
			t.Fatal(err)
		}
	}
	// a-3 was never matched and a-1 has a new event waiting
	e.svc.cfg.WaitingSince = func(_ context.Context, _ []string) (map[string]time.Time, error) {
		return map[string]time.Time{"a-1": e.clock.Add(-time.Minute)}, nil
	}
	got := e.checks()
	if got["a-1"].State != CheckChecking || got["a-2"].State != CheckCannotCheck || got["a-3"].State != CheckChecking {
		t.Fatalf("checks = %+v", got)
	}
	if got["a-1"].Late || got["a-3"].Late {
		t.Fatalf("late too soon: %+v", got)
	}
	o := overviewJSON(t, h).Devices
	if n := o.Check.Checked + o.Check.Checking + o.Check.CannotCheck + o.Check.Muted; n != len(got) || o.Check.Checking != 2 || o.Check.CannotCheck != 1 {
		t.Fatalf("check counts = %+v for %d devices", o.Check, len(got))
	}
	// a-1 re-matches but keeps its finding's badge: only the device with nothing to show is counted as Checking
	if o.ByStatus.Checking != 1 || o.ByStatus.CannotCheck != 1 {
		t.Fatalf("by_status = %+v", o.ByStatus)
	}
}

// The first pass after a start waits for the gate (the catalogue's identification of the lines) before it matches, and a gate that
// gives up does not stop the pass.
func TestRunPass_WaitsForTheStartGate(t *testing.T) {
	e := newEnv(t)
	e.approvedDevice("a-1", nas("6.1.1"))
	var order []string
	e.svc.cfg.StartGate = func(context.Context) error {
		order = append(order, "gate")
		return context.DeadlineExceeded
	}
	e.inv.onMatch = func(string) {
		if len(order) == 1 {
			order = append(order, "match")
		}
	}
	if _, err := e.svc.runPass(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(order) != 2 || order[0] != "gate" || order[1] != "match" {
		t.Fatalf("order = %v, want the gate before the first match", order)
	}
	if e.checks()["a-1"].CheckedAt == nil {
		t.Fatal("a gate that gave up stopped the pass")
	}
}

func TestDeviceCheck_MuteThroughTheAPI(t *testing.T) {
	h := newHTTPEnv(t)
	h.approvedDevice("a-1", Asset{Model: "X1"})
	if _, err := h.svc.OnMatchChanged(t.Context(), "a-1"); err != nil {
		t.Fatal(err)
	}
	if code, b := h.call("POST", "/findings/devices/a-1/check-mute", "viewer", `{"muted":true}`); code != 403 {
		t.Fatalf("a viewer: %d %v", code, b)
	}
	if code, b := h.call("POST", "/findings/devices/a-1/check-mute", "operator", `{"muted":true}`); code != 200 || b["muted"] != true {
		t.Fatalf("mute: %d %v", code, b)
	}
	if !h.checks()["a-1"].Muted {
		t.Fatal("not muted")
	}
	if code, b := h.call("POST", "/findings/devices/a-9/check-mute", "operator", `{"muted":true}`); code != 409 || errCode(b) != "not_applicable" {
		t.Fatalf("an unchecked device: %d %v", code, b)
	}
}

// H1: a device with findings keeps its findings badge when it has no check row (an upgraded box) or a match is waiting (a slow or stuck
// reader); its check state still says checking.
func TestDeviceCheck_FindingsBadgeIsNeverHiddenByChecking(t *testing.T) {
	e := newEnv(t)
	e.approvedDevice("a-1", nas("6.1.1"))
	e.seed()
	e.exec(`DELETE FROM fnd_device_check`)
	badge := func() string {
		m, err := e.svc.DeviceStatuses(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return m["a-1"].Code
	}
	if got, ck := badge(), e.checks()["a-1"]; got == "" || got == CodeChecking || ck.State != CheckChecking {
		t.Fatalf("no check row: badge %q, check %+v; want the finding's badge and state checking", got, ck)
	}
	if _, err := e.svc.OnMatchChanged(t.Context(), "a-1"); err != nil {
		t.Fatal(err)
	}
	e.svc.cfg.WaitingSince = func(context.Context, []string) (map[string]time.Time, error) {
		return map[string]time.Time{"a-1": e.clock.Add(-5 * CheckLateAfter)}, nil // a reader that is stuck
	}
	if got, ck := badge(), e.checks()["a-1"]; got == "" || got == CodeChecking || ck.State != CheckChecking || !ck.Late {
		t.Fatalf("stuck reader: badge %q, check %+v", got, ck)
	}
}

// M1: a device the pass skips because nothing it reads moved is still checked by the pass: its check time is the pass's.
func TestDeviceCheck_ASkippedDeviceKeepsItsCheckTimeCurrent(t *testing.T) {
	e := newEnv(t)
	e.approvedDevice("a-1", nas("6.1.1"))
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	first := *e.checks()["a-1"].CheckedAt
	e.advance(time.Hour)
	res, err := e.svc.Reconcile(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if res.Unchanged != 1 {
		t.Fatalf("pass 2: %+v, want the device skipped as unchanged", res)
	}
	if got := *e.checks()["a-1"].CheckedAt; got == first {
		t.Fatalf("a skipped device's check time stayed %s after a pass an hour later", got)
	}
}

// M2: a match that fails is not a check. The device is not "checked" any more, and a pass that matched nothing is not a pass toward late.
func TestDeviceCheck_AFailedMatchIsNotChecked(t *testing.T) {
	e := newEnv(t)
	e.approvedDevice("a-1", nas("6.1.1"))
	if _, err := e.svc.OnMatchChanged(t.Context(), "a-1"); err != nil {
		t.Fatal(err)
	}
	e.advance(time.Hour)
	e.inv.matchErr = map[string]error{"a-1": errors.New("the inventory is busy")}
	if _, err := e.svc.Reconcile(t.Context()); err == nil {
		t.Fatal("the pass hid a device that could not be read")
	}
	ck := e.checks()["a-1"]
	if ck.State != CheckChecking {
		t.Fatalf("after a failed match: %+v, want checking, not checked", ck)
	}
	e.advance(CheckLateAfter)
	if ck := e.checks()["a-1"]; !ck.Late {
		t.Fatalf("a device that kept failing for two passes is not late: %+v", ck)
	}
	// a match that works again is checked
	e.inv.matchErr = nil
	if _, err := e.svc.OnMatchChanged(t.Context(), "a-1"); err != nil {
		t.Fatal(err)
	}
	if ck := e.checks()["a-1"]; ck.State != CheckChecked || ck.Late {
		t.Fatalf("after a match that worked: %+v", ck)
	}
}

func TestRunPass_OnlyAPassThatMatchedCountsTowardLate(t *testing.T) {
	e := newEnv(t)
	e.approvedDevice("a-1", nas("6.1.1"))
	e.feeds.vulns = nil // no catalogue loaded yet: nothing can match
	for range 3 {
		if _, err := e.svc.runPass(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if ck := e.checks()["a-1"]; ck.Late {
		t.Fatalf("three passes that matched nothing made the device late: %+v", ck)
	}
}

// countingInv counts how much of the inventory a read of the badges asks for.
type countingInv struct {
	Inventory
	assets, ids int
	asked       [][]string
}

func (c *countingInv) Assets(ctx context.Context, ids []string) (map[string]AssetView, error) {
	c.assets++
	c.asked = append(c.asked, ids)
	return c.Inventory.Assets(ctx, ids)
}

func (c *countingInv) AssetIDs(ctx context.Context) ([]string, error) {
	c.ids++
	return c.Inventory.AssetIDs(ctx)
}

// M3: the badges and the check states of the Devices list come from one read of the devices, and the device page reads its own device
// alone, never every device's state.
func TestDeviceCheck_OneReadForTheListAndOneDeviceForThePage(t *testing.T) {
	e := newEnv(t)
	e.approvedDevice("a-1", nas("6.1.1"))
	e.approvedDevice("a-2", Asset{Model: "X1"})
	inv := &countingInv{Inventory: e.inv}
	e.svc.cfg.Inventory = inv
	risks, checks, err := e.svc.DeviceBadges(t.Context(), nil)
	if err != nil || len(checks) != 2 || len(risks) != 2 {
		t.Fatalf("badges %v, checks %v, %v", risks, checks, err)
	}
	if inv.assets != 1 || inv.ids != 1 {
		t.Fatalf("the list read the devices %d times (ids %d), want once", inv.assets, inv.ids)
	}
	inv.assets, inv.ids, inv.asked = 0, 0, nil
	_, checks, err = e.svc.DeviceBadges(t.Context(), []string{"a-2"})
	if err != nil || len(checks) != 1 || checks["a-2"].State == "" {
		t.Fatalf("one device: %v %v", checks, err)
	}
	if inv.ids != 0 || len(inv.asked) != 1 || len(inv.asked[0]) != 1 || inv.asked[0][0] != "a-2" {
		t.Fatalf("the device page read ids %d times and asked for %v, want only its own device", inv.ids, inv.asked)
	}
}

// M4: feed news that a hint could not hand to the matcher while the pass runs is not lost: the job runs once more right after it.
func TestRunPass_NewsDuringAPassRunsOneMoreRightAfter(t *testing.T) {
	e := newEnv(t)
	e.approvedDevice("a-1", nas("6.1.1"))
	wakes := 0
	e.svc.cfg.Wake = func() { wakes++ }
	passes := 0
	e.svc.cfg.StartGate = func(context.Context) error {
		passes++
		if passes == 1 {
			e.svc.NoteNews() // the hint failed while the first pass runs: a wake-up now would be dropped
		}
		return nil
	}
	if err := reconcileJob(t, e)(t.Context()); err != nil {
		t.Fatal(err)
	}
	if passes != 2 {
		t.Fatalf("%d passes, want the pass and one more for the news that came during it", passes)
	}
	if err := reconcileJob(t, e)(t.Context()); err != nil || passes != 3 {
		t.Fatalf("a later run: %d passes, %v; want just its own pass (the news was handled)", passes, err)
	}
}

// Before the first load of the vulnerability data every device that was not checked yet waits for it; after, it is checking.
func TestDeviceCheck_WaitingForTheFirstFeedLoad(t *testing.T) {
	e := newEnv(t)
	e.approvedDevice("a-1", nas("6.1.1"))
	ready := false
	e.svc.cfg.DataReady = func(context.Context) (bool, error) { return ready, nil }
	if ck := e.checks()["a-1"]; ck.State != CheckWaitingData {
		t.Fatalf("before the first load: %+v, want waiting_data", ck)
	}
	badge := func() string {
		m, err := e.svc.DeviceStatuses(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return m["a-1"].Code
	}
	if got := badge(); got != CodeChecking {
		t.Fatalf("badge while waiting = %q, want checking", got)
	}
	ready = true
	if ck := e.checks()["a-1"]; ck.State != CheckChecking {
		t.Fatalf("after the load, before the match: %+v, want checking", ck)
	}
}

// A device whose match came while the vulnerability data was still loading is not checked and clean: the match waits for the data
// (datawait.go) and writes nothing, the device waits, and it is checked once matched after the data loaded once. Data that loaded once
// stays loaded when a later pull fails (checkOf is not given dataReady=false again).
func TestDeviceCheck_MatchedBeforeTheDataLoadedIsNotChecked(t *testing.T) {
	e := newEnv(t)
	e.approvedDevice("a-1", nas("6.1.1"))
	ready := false
	e.svc.cfg.DataReady = func(context.Context) (bool, error) { return ready, nil }
	if _, err := e.svc.OnMatchChanged(t.Context(), "a-1"); err != nil {
		t.Fatal(err)
	}
	if ck := e.checks()["a-1"]; ck.State != CheckWaitingData || e.count(`SELECT count(*) FROM fnd_finding`) != 0 {
		t.Fatalf("matched before the data loaded: %+v, want waiting_data and no finding", ck)
	}
	ready = true
	if _, err := e.svc.OnMatchChanged(t.Context(), "a-1"); err != nil {
		t.Fatal(err)
	}
	if ck := e.checks()["a-1"]; ck.State != CheckChecked {
		t.Fatalf("after the data loaded: %+v, want checked", ck)
	}
}

// A device waiting for data names the sources it waits for; once the box gave up on one, the device is checked and names it.
func TestDeviceCheck_NamesTheMissingSource(t *testing.T) {
	e := newEnv(t)
	e.approvedDevice("a-1", nas("6.1.1"))
	waiting, gave := []string{"nvd-recent"}, []string(nil)
	e.svc.cfg.DataLoad = func(context.Context) ([]string, []string, error) { return waiting, gave, nil }
	if _, err := e.svc.OnMatchChanged(t.Context(), "a-1"); err != nil {
		t.Fatal(err)
	}
	if ck := e.checks()["a-1"]; ck.State != CheckWaitingData || len(ck.MissingData) != 1 || ck.MissingData[0] != "nvd-recent" {
		t.Fatalf("waiting: %+v, want waiting_data naming nvd-recent", ck)
	}
	waiting, gave = nil, []string{"nvd-recent"}
	if _, err := e.svc.OnMatchChanged(t.Context(), "a-1"); err != nil { // the match the end of the wait asks for
		t.Fatal(err)
	}
	if ck := e.checks()["a-1"]; ck.State != CheckChecked || len(ck.MissingData) != 1 || ck.MissingData[0] != "nvd-recent" {
		t.Fatalf("gave up: %+v, want checked naming nvd-recent", ck)
	}
}

// M5: "checked" needs a versioned line that reached the catalogue. A line with a version whose product no catalogue entry names cannot
// be compared with anything: the device is cannot_check, never "checked, clean". A line of a product the catalogue names is checked, a
// version outside every range included.
func TestDeviceCheck_CheckedNeedsAVersionedLineThatReachedTheCatalogue(t *testing.T) {
	e := newEnv(t)
	state := func(id string, a Asset) DeviceCheck {
		t.Helper()
		e.approvedDevice(id, a)
		if _, err := e.svc.OnMatchChanged(t.Context(), id); err != nil {
			t.Fatal(err)
		}
		return e.checks()[id]
	}
	unknown := Asset{Software: []Software{{ID: "s-zork", Display: "Zork Pro", Vendor: "zorkco", Product: "zork pro", Version: "3.1"}}}
	// its version is known: what is missing is a product the data names, never "the version" (the list, the page and Home read this)
	if ck := state("a-unknown", unknown); ck.State != CheckCannotCheck || ck.Reason == nil || *ck.Reason != ReasonNotMatched {
		t.Fatalf("a versioned line of a product no catalogue names: %+v, want cannot_check, not_matched", ck)
	}
	// one line without a version: the version is what is missing
	half := Asset{Software: append(slices.Clone(unknown.Software), Software{ID: "s-gizmo", Display: "Gizmo", Vendor: "zorkco", Product: "gizmo"})}
	if ck := state("a-half", half); ck.Reason == nil || *ck.Reason != ReasonVersionUnknown {
		t.Fatalf("a line with no version beside a versioned one: %+v, want version_unknown", ck)
	}
	// no line: an OS the device states with its version counts; a fingerprint's guess (Asset.OS alone) does not
	if ck := state("a-stated", Asset{StatedOS: []Announcement{{OS: "UniFi AP firmware 6.7.57.15670"}}}); ck.Reason == nil || *ck.Reason != ReasonNotMatched {
		t.Fatalf("a stated firmware with its version: %+v, want not_matched", ck)
	}
	if ck := state("a-guess", Asset{OS: "Linux 4.15"}); ck.Reason == nil || *ck.Reason != ReasonVersionUnknown {
		t.Fatalf("a fingerprint guess: %+v, want version_unknown", ck)
	}
	if ck := state("a-known", nas("6.1.1")); ck.State != CheckChecked {
		t.Fatalf("a line of a catalogue product: %+v, want checked", ck)
	}
	if ck := state("a-fixed", nas("9.9.9")); ck.State != CheckChecked {
		t.Fatalf("a line of a catalogue product whose version is outside every range: %+v, want checked", ck)
	}
	// one line that reached the catalogue is enough
	both := nas("9.9.9")
	both.Software = append(both.Software, unknown.Software...)
	if ck := state("a-both", both); ck.State != CheckChecked {
		t.Fatalf("one known line beside an unknown one: %+v, want checked", ck)
	}
}

// A device whose versioned line reached the data and one of whose lines has no version, which a CVE on no exploited list names (an
// unchecked no_version row, not an "add the version" item): the device was checked, since its other software was matched; the line
// is one item to review on its badge, and there is no "can't check" marker to hide. A version on the line ends the wait.
func TestDeviceCheck_AReadableDeviceWithAWaitingLineIsChecked(t *testing.T) {
	e := newEnv(t)
	now := *e.clock
	resolver := Vuln{CVE: "CVE-2026-61011", NVDAnswered: true, Origin: RangeNVD, Published: now.AddDate(0, -2, 0),
		Affected: []Affected{{CPE: "cpe:2.3:a:acmesoft:resolver:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: "1.20"}}}}
	gateway := Vuln{CVE: "CVE-2026-61010", NVDAnswered: true, Origin: RangeNVD, Published: now.AddDate(0, -2, 0),
		Affected: []Affected{{CPE: "cpe:2.3:a:acmesoft:gateway:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: "3.0"}}}}
	e.feeds.vulns = []Vuln{resolver, gateway}
	desk := func(resolverVersion string) Asset {
		return Asset{Name: "desk-04", OS: "Windows 11", Software: []Software{
			{ID: "s-gw", Display: "Acmesoft Gateway", Vendor: "Acmesoft", Product: "Gateway", Version: "3.1", Source: "agent", CPE: "cpe:2.3:a:acmesoft:gateway:3.1:*:*:*:*:*:*:*"},
			{ID: "s-nov", Display: "Acmesoft Resolver", Vendor: "Acmesoft", Product: "Resolver", Version: resolverVersion, Source: "agent", CPE: "cpe:2.3:a:acmesoft:resolver:*:*:*:*:*:*:*:*"},
		}}
	}
	e.approvedDevice("w-4", desk(""))
	match := func() {
		t.Helper()
		if _, err := e.svc.OnMatchChanged(t.Context(), "w-4"); err != nil {
			t.Fatal(err)
		}
	}
	match()
	if n := e.count(`SELECT count(*) FROM fnd_device_check WHERE device_id = 'w-4' AND readable = 1`); n != 1 {
		t.Fatal("the device is not readable: its versioned line must reach the data")
	}
	if n := e.count(`SELECT count(*) FROM fnd_question WHERE asset_id = 'w-4' AND software_id = 's-nov' AND kind <> 'version_needed'
		AND json_extract(detail, '$.undecided.reason') = 'no_version'`); n != 1 {
		t.Fatalf("%d no_version questions on the versionless line, want 1 (no add-the-version item)", n)
	}
	if ck := e.checks()["w-4"]; ck.State != CheckChecked || ck.Reason != nil {
		t.Fatalf("check %+v: want checked", ck)
	}
	badges, _, err := e.svc.DeviceBadges(t.Context(), []string{"w-4"})
	if err != nil || badges["w-4"].Code != CodePossible || badges["w-4"].Count != 1 {
		t.Fatalf("badge %+v %v, want possible with the one waiting line", badges["w-4"], err)
	}
	if err := e.svc.MuteCheck(t.Context(), "ana@example.com", "w-4", true); !errors.Is(err, ErrCheckNotMutable) {
		t.Fatalf("hiding the marker of a checked device: %v, want ErrCheckNotMutable", err)
	}
	e.approvedDevice("w-4", desk("1.21"))
	match()
	if ck := e.checks()["w-4"]; ck.Muted || ck.State != CheckChecked {
		t.Fatalf("after a version on the line: %+v, want checked, not muted", ck)
	}
	if badges, _, err := e.svc.DeviceBadges(t.Context(), []string{"w-4"}); err != nil || badges["w-4"].Code != "" {
		t.Fatalf("badge after a version on the line: %+v %v, want none", badges["w-4"], err)
	}
}

// A printer whose stated firmware the data names (a third party's list of the model's firmware) and that no entry reached: its pair is
// stored undecided, so the device was checked, never "can't match yet".
func TestDeviceCheck_ADeviceTheDataNamesIsChecked(t *testing.T) {
	t.Parallel()
	e := thirdPartyPrinter(t)
	if _, err := e.svc.OnMatchChanged(t.Context(), "a-1"); err != nil {
		t.Fatal(err)
	}
	if ck := e.checks()["a-1"]; ck.State != CheckChecked {
		t.Fatalf("check %+v, want checked", ck)
	}
}

// A line without a version stays version_unknown whatever the data relates to it: only a version could be compared.
func TestDeviceCheck_AVersionlessLineStaysVersionUnknown(t *testing.T) {
	t.Parallel()
	e := thirdPartyPrinter(t)
	a := askDevice("", "")
	a.AskedOS = nil
	e.approvedDevice("a-1", a)
	if _, err := e.svc.OnMatchChanged(t.Context(), "a-1"); err != nil {
		t.Fatal(err)
	}
	if ck := e.checks()["a-1"]; ck.State != CheckCannotCheck || ck.Reason == nil || *ck.Reason != ReasonVersionUnknown {
		t.Fatalf("check %+v, want cannot_check, version_unknown", ck)
	}
}

// A versioned line no entry of the data names stays not_matched: nothing relates it to any CVE.
func TestDeviceCheck_NoDataNamesItStaysNotMatched(t *testing.T) {
	t.Parallel()
	e := thirdPartyPrinter(t)
	e.approvedDevice("a-1", Asset{Name: "box", Software: []Software{{ID: "s-zork", Display: "Zork Pro", Vendor: "zorkco", Product: "zork pro", Version: "3.1"}}})
	if _, err := e.svc.OnMatchChanged(t.Context(), "a-1"); err != nil {
		t.Fatal(err)
	}
	if ck := e.checks()["a-1"]; ck.State != CheckCannotCheck || ck.Reason == nil || *ck.Reason != ReasonNotMatched {
		t.Fatalf("check %+v, want cannot_check, not_matched", ck)
	}
}

// The device page reads the device's stored pairs by CVE: the CVEs the data relates to its software, those with an undecided line (a
// matcher's "not affected" the closing gate does not prove included), those older than the reporting window on every line, the three
// most frequent causes, and when the last full pass counted the device: a later pass that changed no row moves that time on. The
// lists read none.
func TestDeviceCheck_PairsAreTheStoredPairStates(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.approvedDevice("a-1", nas("6.1.1"))
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	exec := func(q string) {
		t.Helper()
		if err := e.db.Write(t.Context(), func(tx *sql.Tx) error { _, err := tx.ExecContext(t.Context(), q); return err }); err != nil {
			t.Fatal(err)
		}
	}
	e.advance(ReconcileEvery) // a second pass: the device's rows do not change, so none is written
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	cov, ok, cerr := e.svc.Coverage(t.Context())
	if cerr != nil || !ok {
		t.Fatalf("no coverage: %v", cerr)
	}
	exec(`INSERT INTO fnd_verdict (asset_id, software_id, cve, decided_by, affected, cause, gate, exploited, updated_at) VALUES
('a-1', 's-x', 'CVE-2026-70001', '', 0, 'rows_name_other_release', '', 1, '2026-11-01T08:00:00.000Z'),
('a-1', 's-y', 'CVE-2026-70001', 'nvd', 0, '', 'not_affected', 0, '2026-11-01T08:00:00.000Z'),
('a-1', 's-x', 'CVE-2026-70002', '', 0, 'version_not_comparable', '', 0, '2026-11-01T08:00:00.000Z'),
('a-1', 's-x', 'CVE-2026-70003', '', 0, 'outside_window', '', 1, '2026-11-01T08:00:00.000Z'),
('a-1', 's-y', 'CVE-2026-70003', '', 0, 'outside_window', '', 0, '2026-11-02T09:30:00.000Z'),
('a-1', 's-x', 'CVE-2026-70004', 'nvd', 0, '', '', 0, '2026-11-01T08:00:00.000Z')`)
	t.Cleanup(func() { // the pass's own rows stay its counts (checkVerdicts); the test's context is gone by now
		ctx := context.Background()
		if err := e.db.Write(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `DELETE FROM fnd_verdict WHERE cve LIKE 'CVE-2026-7000_'`)
			return err
		}); err != nil {
			t.Error(err)
		}
	})
	_, checks, err := e.svc.DeviceBadges(t.Context(), []string{"a-1"})
	if err != nil {
		t.Fatal(err)
	}
	got := checks["a-1"].Pairs
	want := &PairCounts{Named: 5, Undecided: 3, OutsideWindow: 1, AsOf: store.FormatTS(cov.At),
		Causes: []CauseCount{{"rows_name_other_release", 1}, {CoverageUnproved, 1}, {"version_not_comparable", 1}}}
	if got == nil || !reflect.DeepEqual(*got, *want) {
		t.Errorf("pairs %+v, want %+v", got, want)
	}
	if all, err := e.svc.DeviceChecks(t.Context()); err != nil || all["a-1"].Pairs != nil {
		t.Errorf("the list read the pairs: %+v (%v)", all["a-1"], err)
	}
}

// Every system a person can pick for a computer: its name alone, with no software line, is a version still missing, never a product
// the data does not name. A network or appliance system with its release stays not_matched.
func TestDeviceCheck_AComputersSystemNameIsNoVersion(t *testing.T) {
	for _, os := range []string{"Microsoft Windows", "Microsoft Windows 11", "Microsoft Windows 10", "Microsoft Windows Server 2022", "Ubuntu 24.04 LTS",
		"Debian GNU/Linux 13 (trixie)", "Alpine Linux 3.22", "Red Hat Enterprise Linux 9", "SUSE Linux Enterprise Server 15 SP7", "macOS 26 Tahoe", "FreeBSD 14.3"} {
		for _, a := range []Asset{{ID: "d", ManualOS: os}, {ID: "d", SNMPOS: os}, {ID: "d", StatedOS: []Announcement{{OS: os}}}} {
			if _, known := checkReading(a, MatchResult{}); known != knownSome {
				t.Errorf("%q: known %d, want knownSome", os, known)
			}
		}
	}
	for _, os := range []string{"FortiOS 7.4.8", "PAN-OS 11.1.6", "Synology DSM 7.2.2", "VMware ESXi 8.0 U3", "Ubiquiti UniFi AP firmware 6.7.57.15670"} {
		if _, known := checkReading(Asset{ID: "d", ManualOS: os}, MatchResult{}); known != knownVersioned {
			t.Errorf("%q: known %d, want knownVersioned", os, known)
		}
	}
}
