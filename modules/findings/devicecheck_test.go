package findings

import (
	"context"
	"testing"
	"time"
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
	row := func(readable, known, muted bool) *checkRow {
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
		{name: "event waiting", row: row(true, true, false), waiting: now.Add(-time.Minute), state: CheckChecking},
		{name: "event waiting past two passes is late", row: row(true, true, false), waiting: now.Add(-CheckLateAfter - time.Minute), state: CheckChecking, late: true},
		{name: "checked", row: row(true, true, false), state: CheckChecked},
		{name: "version unknown", row: row(false, true, false), state: CheckCannotCheck, reason: ReasonVersionUnknown},
		{name: "nothing known", row: row(false, false, false), state: CheckCannotCheck, reason: ReasonNothingKnown},
		{name: "muted", row: row(false, true, true), state: CheckCannotCheck, reason: ReasonVersionUnknown, muted: true},
	} {
		got := checkOf(c.row, c.waiting, c.passes, now)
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
		{"checking beats findings", DeviceCounts{Findings: exploited.Findings, Checking: true, CannotCheck: true}, CodeChecking},
		{"findings beat possible and cannot check", DeviceCounts{Findings: exploited.Findings, Possible: 3, CannotCheck: true}, "exploited"},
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
	e.svc.cfg.WaitingSince = func(_ context.Context, ids []string) (map[string]time.Time, error) {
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
	if o.ByStatus.Checking != 2 || o.ByStatus.CannotCheck != 1 {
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
