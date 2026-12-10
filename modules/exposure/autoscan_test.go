package exposure

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	corerun "github.com/knt048/vedette/core/run"
	"github.com/knt048/vedette/core/schedule"
	"github.com/knt048/vedette/core/store"
)

// admin2FA is an administrator with two-step sign-in (the env's TwoStep answers for u-admin when a test sets twoStep("u-admin")).
var admin2FA = Actor{ID: "u-admin", Email: "admin@acme.example", Admin: true}

// safeAuto is the automatic scans an administrator sets up by default: weekly, the safe checks and OpenVAS.
func safeAuto() AutoScanEdit {
	return AutoScanEdit{Enabled: true, Rule: DefaultSchedule(), Checks: AutoChecks{OpenVAS: true}}
}

// autoRow stores the checks of target id's automatic scans as the table holds them, OpenVAS on; ack "" stores no confirmation.
func (e *env) autoRow(id string, dos, logins, web, change bool, ack string) {
	e.t.Helper()
	var ver, text, by, at any
	if ack != "" {
		ver, text, by, at = ack, "the sentence", "admin@acme.example", "2026-11-01T00:00:00.000Z"
	}
	e.exec(`INSERT INTO exp_schedule_setting (target_id, dos, logins, web_active, data_change, openvas, risk_ack_version, risk_ack_text, risk_ack_by, risk_ack_at, updated_at, updated_by)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '2026-11-01T00:00:00.000Z', 'admin@acme.example')
		ON CONFLICT (target_id) DO UPDATE SET dos = excluded.dos, logins = excluded.logins, web_active = excluded.web_active, data_change = excluded.data_change,
		openvas = excluded.openvas, risk_ack_version = excluded.risk_ack_version, risk_ack_text = excluded.risk_ack_text, risk_ack_by = excluded.risk_ack_by,
		risk_ack_at = excluded.risk_ack_at`,
		id, boolInt(dos), boolInt(logins), boolInt(web), boolInt(change), 1, ver, text, by, at)
}

// scanAutoNow runs target id's scan the way its schedule does: Run once now of its saved schedule (saved here with the default rule
// when it has none), a run of the schedule that uses the automatic checks. It returns the run once it ended.
func (e *env) scanAutoNow(id string) string {
	e.t.Helper()
	sch, key := e.svc.cfg.Schedules, ScheduleKey(id)
	if _, ok, err := schedule.Lookup(e.ctx(), e.db.Reader(), key); err != nil || !ok {
		if _, err := sch.Save(e.ctx(), key, schedule.Setting{Enabled: true, Rule: DefaultSchedule()}, "admin@acme.example"); err != nil {
			e.t.Fatal(err)
		}
	}
	runID, err := sch.RunNow(e.ctx(), key, "admin@acme.example")
	if err != nil || runID == "" {
		e.t.Fatalf("run once now: %q %v", runID, err)
	}
	e.waitScan(runID)
	return runID
}

// notCheckedOf are the "Not checked" lines run id kept.
func (e *env) notCheckedOf(runID string) []string {
	e.t.Helper()
	var doc string
	if err := e.db.Reader().QueryRowContext(e.ctx(), `SELECT summary FROM exp_scan WHERE run_id = ?`, runID).Scan(&doc); err != nil {
		e.t.Fatal(err)
	}
	var sum scanSummary
	if err := json.Unmarshal([]byte(doc), &sum); err != nil {
		e.t.Fatal(err)
	}
	return notChecked(ScanResult{Content: Content{NotChecked: sum.NotChecked}})
}

// scanAuto runs the matrix target's scan the way its schedule does (scanAutoNow) and returns what each engine was sent.
func (m *matrixEnv) scanAuto() matrixRun {
	m.t.Helper()
	return m.scanBy(func() ScanResult {
		id := m.scanAutoNow(m.id)
		var r ScanResult
		r.RunID = id
		for _, l := range m.notCheckedOf(id) {
			r.NotChecked = append(r.NotChecked, NotCheckedRow{Text: l})
		}
		return r
	})
}

// summarySettings is the settings run id recorded.
func (e *env) summarySettings(id string) settingsSummary {
	e.t.Helper()
	var doc string
	if err := e.db.Reader().QueryRowContext(e.ctx(), `SELECT summary FROM exp_scan WHERE run_id = ?`, id).Scan(&doc); err != nil {
		e.t.Fatal(err)
	}
	var sum scanSummary
	if err := json.Unmarshal([]byte(doc), &sum); err != nil || sum.Settings == nil {
		e.t.Fatalf("the summary of %s: %s %v", id, doc, err)
	}
	return *sum.Settings
}

// ---- the mode of a run by its set ----

// The set of a run decides what it may send, and nothing else does: a person's scan its deep-scan settings, an automatic scan its own
// checks, with dos, logins and data_change only under a confirmation of the current version (they are kept out of Off: they were
// turned on, not off).
func TestAutoScan_RunModeBySet(t *testing.T) {
	t.Parallel()
	all := DeepSettings{DoS: true, Logins: true, WebActive: true, DataChange: true, OpenVAS: true, Speed: SpeedNormal}
	current, old := &RiskAck{Version: RiskAckVersion, Text: "x", By: "a", At: "b"}, &RiskAck{Version: "2026-01-01", Text: "x", By: "a", At: "b"}
	risky := AutoSettings{Has: true, DoS: true, Logins: true, WebActive: true, DataChange: true, OpenVAS: true}
	withAck := func(a AutoSettings, k *RiskAck) AutoSettings { a.Ack = k; return a }
	for _, tc := range []struct {
		name        string
		auto        AutoSettings
		want        Groups
		unconfirmed Groups
	}{
		{"no row: the safe checks only, OpenVAS off too", AutoSettings{}, 0, 0},
		{"the safe checks and OpenVAS", AutoSettings{Has: true, OpenVAS: true}, GroupOpenVAS, 0},
		{"the active web scan needs no confirmation", AutoSettings{Has: true, WebActive: true}, GroupWebActive, 0},
		{"every group, confirmed", withAck(risky, current), GroupDoS | GroupLogins | GroupChange | GroupWebActive | GroupOpenVAS, 0},
		{"every group, never confirmed", risky, GroupWebActive | GroupOpenVAS, GroupDoS | GroupLogins | GroupChange},
		{"every group, confirmed in an older version", withAck(risky, old), GroupWebActive | GroupOpenVAS, GroupDoS | GroupLogins | GroupChange},
		{"logins only, confirmed", withAck(AutoSettings{Has: true, Logins: true}, current), GroupLogins, 0},
	} {
		tg := Target{Deep: all, Auto: tc.auto}
		m := runMode(tg, SetAutomatic)
		if got := modeGroups(m); got != tc.want || m.Disruptive != (tc.want&ackGroups != 0) || m.Off&tc.unconfirmed != 0 || !m.Full {
			t.Errorf("%s: mode %+v, want groups %v", tc.name, m, tc.want.Names())
		}
		if _, un := tg.settingsFor(SetAutomatic); un != tc.unconfirmed {
			t.Errorf("%s: unconfirmed %v, want %v", tc.name, un.Names(), tc.unconfirmed.Names())
		}
		if got := runMode(tg, SetManual); got != modeAll { // a person's scan takes its deep-scan settings only
			t.Errorf("%s: a person's scan %+v", tc.name, got)
		}
	}
}

// An automatic run of a domain that reaches an address that is also an IP target takes that target's automatic checks when it has
// them, else its deep-scan settings without the groups that need a confirmation; a person's run takes its deep-scan settings.
func TestAutoScan_AnotherTargetsAddressTakesItsSetOfTheSameKind(t *testing.T) {
	t.Parallel()
	deep := DeepSettings{DoS: true, Logins: true, WebActive: true, DataChange: true, OpenVAS: true, Speed: SpeedGentle, SkipPorts: []int{8443}}
	noRow := Target{Deep: deep}
	if got := noRow.settingsAs(SetAutomatic); got.Groups() != GroupWebActive|GroupOpenVAS || !got.Gentle() || !slices.Equal(got.SkipPorts, []int{8443}) {
		t.Fatalf("no automatic checks: %+v", got)
	}
	row := Target{Deep: deep, Auto: AutoSettings{Has: true, Logins: true, OpenVAS: true}}
	if got := row.settingsAs(SetAutomatic); got.Groups() != GroupOpenVAS { // logins not confirmed
		t.Fatalf("automatic checks: %+v", got.Groups().Names())
	}
	if got := row.settingsAs(SetManual); got.Groups() != deep.Groups() {
		t.Fatalf("a person's run: %+v", got.Groups().Names())
	}
}

// An automatic scan with no automatic checks (a target set up through the shared schedule API only): no disruptive step, no active web
// scan, no OpenVAS, and nmap's full sweep without any script group; the check step and the summary say the automatic settings ran.
// The same target scanned by a person keeps its deep-scan settings.
func TestAutoScan_WithoutChecksAnAutomaticScanRunsTheSafeChecksOnly(t *testing.T) {
	t.Parallel()
	m := newMatrixEnv(t) // every deep-scan group on
	got := m.scanAuto()
	if len(got.nmapDis) != 0 || len(got.zapActive) != 0 || got.gbConfig != "" {
		t.Fatalf("an automatic scan without checks: nmap %v, ZAP active %d, OpenVAS %q", got.nmapDis, len(got.zapActive), got.gbConfig)
	}
	if !strings.Contains(got.steps[stepNameCheck], "This target's automatic scan settings: turned off:") || !strings.HasPrefix(got.steps[stepNameDisruptive], "skipped") {
		t.Fatalf("steps: %q / %q", got.steps[stepNameCheck], got.steps[stepNameDisruptive])
	}
	for _, c := range m.svc.calls {
		if c.Groups != 0 || c.Set != SetAutomatic {
			t.Fatalf("nmap's full sweep of an automatic scan: groups %v, set %v", c.Groups.Names(), c.Set)
		}
	}
	if sum := m.summarySettings(got.r.RunID); sum.Set != "automatic" || len(sum.Groups) != 0 {
		t.Fatalf("the summary: %+v", sum)
	}
	m.svc.calls = nil
	person := m.scan()
	if len(person.nmapDis) == 0 || len(person.zapActive) == 0 || person.gbConfig == "" || m.summarySettings(person.r.RunID).Set != "manual" {
		t.Fatalf("a person's scan: nmap %v, ZAP active %d, OpenVAS %q", person.nmapDis, len(person.zapActive), person.gbConfig)
	}
	if c := m.svc.calls; len(c) == 0 || c[0].Groups != modeGroups(modeAll) || c[0].Set != SetManual {
		t.Fatalf("nmap's full sweep of a person's scan: %+v", c)
	}
}

// The checks a target had in its automatic scans before this release (the migration's row: no risky group, OpenVAS as the deep-scan
// settings said) send nothing more than before: OpenVAS with its safe config, no disruptive step, no active web scan.
func TestAutoScan_AnUpgradedTargetSendsNoMoreThanBefore(t *testing.T) {
	t.Parallel()
	m := newMatrixEnv(t)
	m.autoRow(m.id, false, false, false, false, "")
	got := m.scanAuto()
	if len(got.nmapDis) != 0 || len(got.zapActive) != 0 || got.gbConfig != gbDeep.name {
		t.Fatalf("an upgraded target: nmap %v, ZAP active %d, OpenVAS %q", got.nmapDis, len(got.zapActive), got.gbConfig)
	}
	if strings.Contains(got.steps[stepNameCheck], notUnconfirmed) {
		t.Fatalf("the check step names a confirmation nobody asked for: %q", got.steps[stepNameCheck])
	}
}

// Risky checks turned on for automatic scans run in them only with a stored confirmation of the current version, checked when the run
// starts: confirmed, nmap's disruptive scripts and ZAP's active scan with its disruptive rules run; with an older confirmation (or
// none) the groups that need one are dropped, the run says so, and the active web scan (which needs none) still runs.
func TestAutoScan_RiskyChecksRunOnlyWithACurrentConfirmation(t *testing.T) {
	t.Parallel()
	m := newMatrixEnv(t)
	m.autoRow(m.id, true, true, true, true, RiskAckVersion)
	got := m.scanAuto()
	if len(got.nmapDis) == 0 || len(got.zapActive) == 0 || !got.zapActive[0].Mode.WebDisruptive() || got.gbConfig != gbDisruptive.name {
		t.Fatalf("confirmed: nmap %v, ZAP active %+v, OpenVAS %q", got.nmapDis, got.zapActive, got.gbConfig)
	}
	if sum := m.summarySettings(got.r.RunID); sum.Set != "automatic" || len(sum.Groups) != 5 {
		t.Fatalf("the summary: %+v", sum)
	}
	m.autoRow(m.id, true, true, true, true, "2026-01-01")
	got = m.scanAuto()
	if len(got.nmapDis) != 0 || len(got.zapActive) == 0 || got.zapActive[0].Mode.Disruptive || got.gbConfig != gbDeep.name {
		t.Fatalf("an older confirmation: nmap %v, ZAP active %+v, OpenVAS %q", got.nmapDis, got.zapActive, got.gbConfig)
	}
	if !strings.Contains(got.steps[stepNameCheck], notUnconfirmed) || got.steps[stepNameDisruptive] != "skipped "+notUnconfirmed {
		t.Fatalf("steps: %q / %q", got.steps[stepNameCheck], got.steps[stepNameDisruptive])
	}
	if strings.Contains(got.steps[stepNameCheck], "denial-of-service") { // turned on, not off: not listed as turned off
		t.Fatalf("the check step lists the unconfirmed groups as turned off: %q", got.steps[stepNameCheck])
	}
	m.exec(`UPDATE exp_schedule_setting SET risk_ack_version = NULL, risk_ack_text = NULL, risk_ack_by = NULL, risk_ack_at = NULL WHERE target_id = ?`, m.id)
	if got = m.scanAuto(); len(got.nmapDis) != 0 {
		t.Fatalf("no confirmation: nmap %v", got.nmapDis)
	}
}

// ---- the status ----

// Every branch of the status of a target's automatic scans, in its order.
func TestAutoScan_StatusEveryBranch(t *testing.T) {
	t.Parallel()
	now := t0
	next := now.Add(48 * time.Hour)
	ok := Target{Value: ipA, Enabled: true, VerifiedAt: now.Add(-time.Hour), Auto: AutoSettings{Has: true, OpenVAS: true}}
	view := func(f func(*schedule.View)) *schedule.View {
		v := &schedule.View{Saved: true, Enabled: true, Upcoming: []time.Time{next}}
		if f != nil {
			f(v)
		}
		return v
	}
	failed := &AutoRunView{ID: "r1", Status: string(corerun.Failed), Error: new("The box was offline."), queued: store.FormatTS(now.Add(-time.Hour))}
	skipBefore, skipAfter := now.Add(-2*time.Hour), now.Add(-time.Minute)
	expiring := ok
	expiring.VerifiedAt = now.Add(-(ValidDays*24 - 24) * time.Hour) // runs out in a day, before the next start
	expiring.LastCheck = &Check{OK: false}
	renewed := expiring
	renewed.LastCheck = &Check{OK: true}
	riskyOld := ok
	riskyOld.Auto = AutoSettings{Has: true, DoS: true, Ack: &RiskAck{Version: "2026-01-01"}}
	riskyNow := ok
	riskyNow.Auto = AutoSettings{Has: true, Logins: true, Ack: &RiskAck{Version: RiskAckVersion, Text: "t", By: "a", At: "b"}}
	webOnly := ok
	webOnly.Auto = AutoSettings{Has: true, WebActive: true}
	stamp := func(t time.Time) string { return t.Format("2 Jan 15:04") }
	for _, tc := range []struct {
		name         string
		in           autoInput
		state, light string
		reason       string
		risky        bool
		ack          bool
	}{
		{name: "none: no schedule", in: autoInput{t: ok}, state: AutoNone},
		{name: "none: a schedule nobody saved", in: autoInput{t: ok, view: &schedule.View{Upcoming: []time.Time{next}}}, state: AutoNone},
		{name: "off", in: autoInput{t: ok, view: view(func(v *schedule.View) { v.Enabled = false }), block: "x"}, state: AutoOff, light: LightOff},
		{name: "failed", in: autoInput{t: ok, view: view(func(v *schedule.View) { v.LastSkipAt = &skipBefore }), lastRun: failed}, state: AutoOn, light: LightFailed, reason: "The box was offline."},
		{name: "a skip after the failed run", in: autoInput{t: ok, view: view(func(v *schedule.View) { v.LastSkipAt = &skipAfter }), lastRun: failed}, state: AutoOn, light: LightOK},
		{name: "warn: no confirmation of the target", in: autoInput{t: ok, view: view(nil), block: "refused", noCommitment: true}, state: AutoOn, light: LightWarn, reason: autoNoCommitment},
		{name: "warn: the reason the next start is skipped", in: autoInput{t: ok, view: view(nil), block: "Its module is off."}, state: AutoOn, light: LightWarn, reason: "Its module is off."},
		{name: "warn: paused", in: autoInput{t: ok, view: view(func(v *schedule.View) { v.PausedUntil = &next })}, state: AutoOn, light: LightWarn, reason: "Paused until " + stamp(next) + "."},
		{name: "warn: no next start", in: autoInput{t: ok, view: view(func(v *schedule.View) { v.Upcoming = nil })}, state: AutoOn, light: LightWarn, reason: autoNoNext},
		{name: "warn: the proof runs out first and its check failed", in: autoInput{t: expiring, view: view(nil)}, state: AutoOn, light: LightWarn, reason: "The ownership proof of " + ipA + " runs out before the next automatic scan"},
		{name: "ok: the proof runs out first and is being renewed", in: autoInput{t: renewed, view: view(nil)}, state: AutoOn, light: LightOK},
		{name: "warn: a risky group of an older confirmation", in: autoInput{t: riskyOld, view: view(nil)}, state: AutoOn, light: LightWarn, reason: autoAckChanged},
		{name: "ok: a risky group confirmed", in: autoInput{t: riskyNow, view: view(nil)}, state: AutoOn, light: LightOK, risky: true, ack: true},
		{name: "ok: the active web scan is risky without a confirmation", in: autoInput{t: webOnly, view: view(nil)}, state: AutoOn, light: LightOK, risky: true},
		{name: "ok", in: autoInput{t: ok, view: view(nil)}, state: AutoOn, light: LightOK},
	} {
		tc.in.now, tc.in.stamp = now, stamp
		got := autoStatus(tc.in)
		if got.State != tc.state || str(got.Light) != map[bool]string{true: tc.light, false: "<nil>"}[tc.light != ""] ||
			!strings.HasPrefix(str(got.Reason), tc.reason) || (tc.reason == "") != (got.Reason == nil) || got.Risky != tc.risky || (got.RiskAck != nil) != tc.ack {
			t.Errorf("%s: %+v (reason %q)", tc.name, got, str(got.Reason))
		}
		if tc.state == AutoOn && (got.Checks == nil || str(got.NextAt) == "<nil>") && tc.name != "warn: no next start" {
			t.Errorf("%s: checks %+v, next %q", tc.name, got.Checks, str(got.NextAt))
		}
	}
	if got := autoStatus(autoInput{t: riskyOld, view: view(nil), now: now, stamp: stamp}); got.Risky || got.RiskAck != nil {
		t.Fatalf("a risky group that will not run is not risky: %+v", got)
	}
}

// The status reads the same checks startScheduled skips with: a target without the scan confirmation shows the warn, and its due
// time is skipped with the gate's reason.
func TestAutoScan_StatusAndTheDueTimeShareTheirChecks(t *testing.T) {
	t.Parallel()
	e, sch := scheduleEnv(t)
	e.svc.SetRunner(&fakeRunner{})
	d := e.addVerifiedDomain()
	e.svc.cfg.TwoStep = twoStep("u-admin")
	if err := e.svc.PutAutoScan(e.ctx(), admin2FA, d.ID, safeAuto()); err != nil {
		t.Fatal(err)
	}
	a := e.node(d.ID).AutoScan
	if a.State != AutoOn || str(a.Light) != LightWarn || str(a.Reason) != autoNoCommitment || a.Checks == nil || !a.Checks.OpenVAS || a.NextAt == nil {
		t.Fatalf("before the first scan: %+v", a)
	}
	if _, err := sch.RunNow(e.ctx(), ScheduleKey(d.ID), "admin@acme.example"); err == nil || !strings.Contains(err.Error(), "has not been confirmed yet") {
		t.Fatalf("run once now without the confirmation: %v", err)
	}
	if _, err := e.commit(d.ID); err != nil {
		t.Fatal(err)
	}
	if a := e.node(d.ID).AutoScan; str(a.Light) != LightOK || a.Reason != nil {
		t.Fatalf("confirmed: %+v", a)
	}
	off := false
	if _, err := e.svc.EditNode(e.ctx(), "admin@acme.example", d.ID, NodeEdit{Enabled: &off}); err != nil {
		t.Fatal(err)
	}
	if a := e.node(d.ID).AutoScan; str(a.Light) != LightWarn || !strings.Contains(str(a.Reason), "switched off") {
		t.Fatalf("switched off: %+v", a)
	}
}

// A schedule nobody saved has no automatic scans to run: Run once now of it is skipped with why (it would otherwise run as a
// person's scan through the shared schedules).
func TestAutoScan_RunOnceOfAScheduleNobodySavedIsSkipped(t *testing.T) {
	t.Parallel()
	e, sch := scheduleEnv(t)
	e.svc.SetRunner(&fakeRunner{})
	ip := e.committedIP(ipA)
	if _, err := sch.RunNow(e.ctx(), ScheduleKey(ip.ID), "admin@acme.example"); err == nil || !strings.Contains(err.Error(), "are not set up") {
		t.Fatalf("run once now of no automatic scans: %v", err)
	}
	if n := e.count(`SELECT count(*) FROM exp_scan`); n != 0 {
		t.Fatalf("%d scans", n)
	}
}

// ---- saving ----

// PUT /exposure/tree/{id}/auto-scan: an administrator's; dos, logins and data_change need the confirmation of the current version and
// two-step sign-in, stored as shown with an audit row; keeping them on with a current one needs nothing more; with all three off the
// confirmation goes. A rule the schedule refuses is its RuleError, and nothing is saved.
func TestContract_AutoScan_RiskyChecksNeedTheConfirmation(t *testing.T) {
	t.Parallel()
	e, sch := scheduleEnv(t)
	d := e.addVerifiedDomain()
	risky := safeAuto()
	risky.Checks.DataChange = true
	wantAPI(t, e.svc.PutAutoScan(e.ctx(), Actor{ID: "u-op", Email: "op@acme.example"}, d.ID, safeAuto()), 403, "forbidden")
	wantAPI(t, e.svc.PutAutoScan(e.ctx(), admin2FA, d.ID, risky), 400, "risk_ack_required")
	risky.RiskAckVersion = "2026-01-01"
	wantAPI(t, e.svc.PutAutoScan(e.ctx(), admin2FA, d.ID, risky), 400, "risk_ack_required")
	risky.RiskAckVersion = RiskAckVersion
	wantAPI(t, e.svc.PutAutoScan(e.ctx(), admin2FA, d.ID, risky), 403, "twofa_required") // no two-step sign-in wired
	e.svc.cfg.TwoStep = twoStep("u-admin")
	wantAPI(t, e.svc.PutAutoScan(e.ctx(), Actor{ID: "u-other", Email: "other@acme.example", Admin: true}, d.ID, risky), 403, "twofa_required")
	if n := e.count(`SELECT count(*) FROM core_schedule WHERE owner_key = ?`, ScheduleKey(d.ID)) + e.count(`SELECT count(*) FROM exp_schedule_setting`); n != 0 {
		t.Fatalf("a refused save wrote %d rows", n)
	}
	if err := e.svc.PutAutoScan(e.ctx(), admin2FA, d.ID, risky); err != nil {
		t.Fatal(err)
	}
	n := e.node(d.ID)
	a := n.AutoScan
	if a.State != AutoOn || a.RiskAck == nil || a.RiskAck.Text != n.RiskAckNotice.Text || !a.Risky || !a.Checks.DataChange ||
		!strings.Contains(n.RiskAckNotice.Text, "acme.example") || !strings.Contains(n.RiskAckNotice.Text, "Cloudflare") || n.RiskAckNotice.Version != RiskAckVersion {
		t.Fatalf("saved: %+v notice %+v", a, n.RiskAckNotice)
	}
	if v, err := sch.Get(e.ctx(), ScheduleKey(d.ID)); err != nil || !v.Saved || !v.Enabled || v.Rule.Freq != schedule.Weekly || v.UpdatedBy == nil || *v.UpdatedBy != "admin@acme.example" {
		t.Fatalf("the schedule: %+v %v", v, err)
	}
	au := e.audits()
	last := au[len(au)-1]
	if last.Action != "exposure.auto_scan" || last.Target != "acme.example" || !strings.Contains(last.Detail, "set up: on, weekly") || !strings.Contains(last.Detail, "data change on") ||
		!strings.Contains(last.Detail, "two-step sign-in: app") || !strings.Contains(last.Detail, "In one test, a data-changing check deleted") {
		t.Fatalf("the audit row: %+v", last)
	}
	// kept on with the current confirmation: no confirmation and no two-step sign-in needed
	keep := risky
	keep.RiskAckVersion, keep.Checks.OpenVAS = "", false
	if err := e.svc.PutAutoScan(e.ctx(), Actor{ID: "u-other", Email: "other@acme.example", Admin: true}, d.ID, keep); err != nil {
		t.Fatal(err)
	}
	if a := e.node(d.ID).AutoScan; a.RiskAck == nil || a.RiskAck.By != "admin@acme.example" {
		t.Fatalf("kept: %+v", a)
	}
	if last := e.audits()[len(e.audits())-1]; !strings.Contains(last.Detail, "before: on, weekly") || !strings.Contains(last.Detail, "OpenVAS off") {
		t.Fatalf("the audit of a change: %+v", last)
	}
	// a new group on needs it again
	more := keep
	more.Checks.Logins = true
	wantAPI(t, e.svc.PutAutoScan(e.ctx(), admin2FA, d.ID, more), 400, "risk_ack_required")
	// turning the automatic scans off never needs the confirmation, nor two-step sign-in; on again with that group needs it
	off := more
	off.Enabled = false
	if err := e.svc.PutAutoScan(e.ctx(), Actor{ID: "u-other", Email: "other@acme.example", Admin: true}, d.ID, off); err != nil {
		t.Fatalf("turning off with a risky group on: %v", err)
	}
	if a := e.node(d.ID).AutoScan; a.State != AutoOff || a.RiskAck != nil || !a.Checks.Logins {
		t.Fatalf("turned off: %+v", a)
	}
	wantAPI(t, e.svc.PutAutoScan(e.ctx(), admin2FA, d.ID, more), 400, "risk_ack_required")
	// every group that needs it off: the confirmation goes
	if err := e.svc.PutAutoScan(e.ctx(), admin2FA, d.ID, safeAuto()); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM exp_schedule_setting WHERE target_id = ? AND risk_ack_version IS NULL`, d.ID); n != 1 {
		t.Fatalf("the confirmation stayed: %d", n)
	}
	// a rule the schedule refuses
	short := safeAuto()
	short.Rule = schedule.Every(60)
	var re *schedule.RuleError
	if err := e.svc.PutAutoScan(e.ctx(), admin2FA, d.ID, short); !errors.As(err, &re) || !strings.Contains(re.Message, "6 hours") {
		t.Fatalf("an hourly rule: %v", err)
	}
	// removed: the schedule and the checks go, with an audit row; removing again is no error
	if err := e.svc.DeleteAutoScan(e.ctx(), admin2FA, d.ID); err != nil {
		t.Fatal(err)
	}
	if a := e.node(d.ID).AutoScan; a.State != AutoNone {
		t.Fatalf("removed: %+v", a)
	}
	if n := e.count(`SELECT count(*) FROM core_schedule WHERE owner_key = ?`, ScheduleKey(d.ID)) + e.count(`SELECT count(*) FROM exp_schedule_setting`); n != 0 {
		t.Fatalf("removed: %d rows", n)
	}
	if last := e.audits()[len(e.audits())-1]; last.Action != "exposure.auto_scan" || !strings.HasPrefix(last.Detail, "removed; before: on, weekly") {
		t.Fatalf("the audit of the removal: %+v", last)
	}
	before := len(e.audits())
	if err := e.svc.DeleteAutoScan(e.ctx(), admin2FA, d.ID); err != nil || len(e.audits()) != before {
		t.Fatalf("removing none: %v, %d audit rows", err, len(e.audits())-before)
	}
	wantAPI(t, e.svc.DeleteAutoScan(e.ctx(), Actor{ID: "u-op", Email: "op@acme.example"}, d.ID), 403, "forbidden")
}

// ---- the box's IP changes ----

// When the box's public IP changes, the new IP target takes over the automatic scans of the box's earlier IP target: the same rule,
// on or off as it was, its OpenVAS, and no risky group or confirmation; audited. A box whose IP had no automatic scans sets none up.
func TestAutoScan_ANewBoxIPKeepsTheAutomaticScansOfTheEarlierOne(t *testing.T) {
	t.Parallel()
	e, sch := scheduleEnv(t)
	e.svc.cfg.TwoStep = twoStep("u-admin")
	first := e.detect(ipA)[0]
	second := e.detect(ipB)[0]
	if n := e.count(`SELECT count(*) FROM core_schedule WHERE owner_key IN (?, ?)`, ScheduleKey(first.ID), ScheduleKey(second.ID)); n != 0 {
		t.Fatalf("a new box IP without earlier automatic scans got %d", n)
	}
	edit := AutoScanEdit{Enabled: true, Rule: schedule.DailyAt("03:15"), Checks: AutoChecks{DoS: true, WebActive: true, OpenVAS: true}, RiskAckVersion: RiskAckVersion}
	if err := e.svc.PutAutoScan(e.ctx(), admin2FA, second.ID, edit); err != nil {
		t.Fatal(err)
	}
	third := e.detect(ipC)[0]
	v, err := sch.Get(e.ctx(), ScheduleKey(third.ID))
	if err != nil || !v.Saved || !v.Enabled || v.Rule.Freq != schedule.Daily || str(v.Rule.At) != "03:15" {
		t.Fatalf("the carried schedule: %+v %v", v, err)
	}
	a := e.node(third.ID).AutoScan
	if a.Checks == nil || *a.Checks != (AutoChecks{OpenVAS: true}) || a.RiskAck != nil || a.Risky || str(a.UpdatedBy) != SystemUser {
		t.Fatalf("the carried checks: %+v", a)
	}
	au := e.audits()
	if !slices.ContainsFunc(au, func(r auditRow) bool {
		return r.Action == "exposure.auto_scan" && r.Target == ipC && r.User == SystemUser && strings.HasPrefix(r.Detail, "carried over from "+ipB)
	}) {
		t.Fatalf("no audit row of the carry-over: %+v", au)
	}
	// the earlier address may go to someone else while its proof holds: its risky checks are off and its confirmation gone
	old := e.node(second.ID).AutoScan
	if old.State != AutoOn || old.Checks == nil || *old.Checks != (AutoChecks{OpenVAS: true}) || old.RiskAck != nil || old.Risky {
		t.Fatalf("the earlier address keeps its risky checks: %+v", old)
	}
	if n := e.count(`SELECT count(*) FROM exp_schedule_setting WHERE target_id = ? AND risk_ack_version IS NULL`, second.ID); n != 1 {
		t.Fatalf("the earlier address keeps its confirmation: %d", n)
	}
	if !slices.ContainsFunc(e.audits(), func(r auditRow) bool {
		return r.Action == "exposure.auto_scan" && r.Target == ipB && r.User == SystemUser &&
			strings.HasPrefix(r.Detail, "risky checks turned off: the box no longer goes out through "+ipB)
	}) {
		t.Fatalf("no audit row of the risky checks turned off: %+v", e.audits())
	}
}

// An earlier IP the box still goes out through (a second line) keeps its risky checks when a new IP takes over its automatic scans.
func TestAutoScan_AnIPTheBoxStillUsesKeepsItsRiskyChecks(t *testing.T) {
	t.Parallel()
	e, _ := scheduleEnv(t)
	e.svc.cfg.TwoStep = twoStep("u-admin")
	first := e.detect(ipA)[0]
	edit := AutoScanEdit{Enabled: true, Rule: DefaultSchedule(), Checks: AutoChecks{Logins: true, OpenVAS: true}, RiskAckVersion: RiskAckVersion}
	if err := e.svc.PutAutoScan(e.ctx(), admin2FA, first.ID, edit); err != nil {
		t.Fatal(err)
	}
	e.detect(ipA, ipB)
	if a := e.node(first.ID).AutoScan; a.RiskAck == nil || !a.Checks.Logins {
		t.Fatalf("an address the box still uses lost its risky checks: %+v", a)
	}
}

// The API of the automatic scans: an administrator's (an operator is refused by the pipeline), the answer is the node with its new
// status (the generated schema checks its shape), a rule the schedule refuses is 400 with its field, a missing confirmation 400.
func TestHandlers_AutoScan(t *testing.T) {
	t.Parallel()
	e := newHTTPEnv(t)
	d := e.addVerifiedDomain()
	e.svc.cfg.TwoStep = func(context.Context, string) (string, error) { return "app", nil }
	path := "/exposure/tree/" + d.ID + "/auto-scan"
	body := func(checks, extra string) string {
		return `{"enabled":true,"paused_until":null,"rule":{"freq":"weekly","every_minutes":null,"at_time":"02:30","weekdays":[1],"month_day":null,"once_at":null,"tz":"org","window":"global","window_days":null,"window_from":null,"window_to":null},"checks":` + checks + extra + `}`
	}
	safe := `{"dos":false,"logins":false,"web_active":false,"data_change":false,"openvas":true}`
	risky := `{"dos":true,"logins":false,"web_active":true,"data_change":false,"openvas":true}`
	if code, _ := e.call("PUT", path, "operator", body(safe, "")); code != 403 {
		t.Fatalf("an operator: %d", code)
	}
	if code, b := e.call("PUT", path, "admin", body(risky, "")); code != 400 || errCode(b) != "risk_ack_required" {
		t.Fatalf("risky without the confirmation: %d %v", code, b)
	}
	hourly := `{"enabled":true,"paused_until":null,"rule":{"freq":"interval","every_minutes":60,"at_time":null,"weekdays":null,"month_day":null,"once_at":null,"tz":"org","window":"none","window_days":null,"window_from":null,"window_to":null},"checks":` + safe + `}`
	if code, b := e.call("PUT", path, "admin", hourly); code != 400 || b["error"].(map[string]any)["field"] == nil {
		t.Fatalf("an hourly rule: %d %v", code, b)
	}
	code, b := e.call("PUT", path, "admin", body(risky, `,"risk_ack_version":"`+RiskAckVersion+`"`))
	a, _ := b["auto_scan"].(map[string]any)
	if code != 200 || a["state"] != "on" || a["light"] != "warn" || a["risky"] != true || a["risk_ack"] == nil || a["next_at"] == nil {
		t.Fatalf("saved: %d %v", code, b)
	}
	if n, _ := b["risk_ack_notice"].(map[string]any); n["version"] != RiskAckVersion {
		t.Fatalf("the notice: %v", b["risk_ack_notice"])
	}
	code, tree := e.call("GET", "/exposure/tree", "viewer", "")
	items := list(tree, "items")
	if code != 200 || len(items) != 1 || items[0].(map[string]any)["auto_scan"].(map[string]any)["state"] != "on" {
		t.Fatalf("the tree: %d %v", code, tree)
	}
	if code, b = e.call("DELETE", path, "admin", ""); code != 200 || b["auto_scan"].(map[string]any)["state"] != "none" {
		t.Fatalf("removed: %d %v", code, b)
	}
}

// holdRunner holds the scans of one address until release is closed and records what every scan was given.
type holdRunner struct {
	mu      sync.Mutex
	held    string
	in      chan struct{}
	release chan struct{}
	got     []ScanTarget
}

func (r *holdRunner) Scan(_ context.Context, st ScanTarget) (Content, error) {
	r.mu.Lock()
	r.got = append(r.got, st)
	r.mu.Unlock()
	if st.Value == r.held {
		close(r.in)
		<-r.release
	}
	return Content{}, nil
}

// A run its schedule queued keeps the automatic set whatever happens to the schedule before it starts: removing the automatic scans
// stops it, and were it to start it would still never take the person's checks (the schedule's id on the run is cleared when the
// schedule goes).
func TestAutoScan_AQueuedAutomaticRunNeverTakesThePersonsChecks(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.svc.cfg.TwoStep = twoStep("u-admin")
	ips := e.detect(ipA, ipB)
	busy, target := ips[0], ips[1]
	for _, ip := range ips {
		e.acceptTerms(ip.ID, true) // every deep-scan group on: a person's scan would send them all
	}
	risky := AutoScanEdit{Enabled: true, Rule: DefaultSchedule(), Checks: AutoChecks{DoS: true, Logins: true, WebActive: true, DataChange: true}, RiskAckVersion: RiskAckVersion}
	if err := e.svc.PutAutoScan(e.ctx(), admin2FA, target.ID, risky); err != nil {
		t.Fatal(err)
	}
	r := &holdRunner{held: busy.Value, in: make(chan struct{}), release: make(chan struct{})}
	e.svc.SetRunner(r)
	first, err := e.svc.StartScan(e.ctx(), admin2FA, busy.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	<-r.in // the lane is busy: the automatic run waits in the queue
	runID, err := e.svc.cfg.Schedules.RunNow(e.ctx(), ScheduleKey(target.ID), "admin@acme.example")
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := e.runStatus(runID); st != string(corerun.Queued) {
		t.Fatalf("the automatic run is %s, want queued", st)
	}
	if n := e.count(`SELECT count(*) FROM exp_scan WHERE (run_id = ? AND auto = 1) OR (run_id = ? AND auto = 0)`, runID, first.ID); n != 2 {
		t.Fatalf("the runs keep their set: %d of 2", n)
	}
	if err := e.svc.DeleteAutoScan(e.ctx(), admin2FA, target.ID); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM core_run WHERE id = ? AND schedule_id IS NULL`, runID); n != 1 { // why the set is not read from there
		t.Fatalf("the run still names the removed schedule: %d", n)
	}
	close(r.release)
	e.waitScan(first.ID)
	e.waitScan(runID)
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, st := range r.got {
		if st.Value == target.Value && (st.Mode.Disruptive || st.Mode.WebActive || st.Set != SetAutomatic) {
			t.Fatalf("the queued automatic run started with the person's checks: %+v", st)
		}
	}
	if st, _ := e.runStatus(runID); st != string(corerun.Stopped) {
		t.Fatalf("the queued automatic run is %s, want stopped", st)
	}
	if last := e.audits(); !slices.ContainsFunc(last, func(a auditRow) bool {
		return a.Action == "exposure.auto_scan" && strings.Contains(a.Detail, "queued automatic scan stopped")
	}) {
		t.Fatalf("the removal does not say it stopped the queued run: %+v", last)
	}
}
