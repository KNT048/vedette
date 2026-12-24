package core_test

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/health"
	"github.com/knt048/vedette/core/schedule"
	"github.com/knt048/vedette/core/secrets"
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/host/api"
	hostclient "github.com/knt048/vedette/host/client"
	"github.com/knt048/vedette/host/ops/opstest"
	"github.com/knt048/vedette/modules/core"
)

func runCheck(t *testing.T, cfg core.HealthConfig, name string) []health.Problem {
	t.Helper()
	reg := health.NewRegistry()
	for _, c := range core.HealthChecks(cfg) {
		if err := reg.Add(c); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range reg.Checks() {
		if c.Name == name {
			p, known, err := c.Run(t.Context())
			if err != nil || !known {
				t.Fatal(name, known, err)
			}
			return p
		}
	}
	t.Fatal("no check " + name)
	return nil
}

func TestDiskIsJudgedAgainstTheSpaceKeptFree(t *testing.T) {
	t.Parallel()
	const gb = 1_000_000_000
	for _, c := range []struct {
		free, total int64
		want        health.Level
	}{
		{100 * gb, 1000 * gb, ""}, {11 * gb, 1000 * gb, ""}, // 10% free of a large disk is no problem: the floor is 20 GB
		{9 * gb, 1000 * gb, health.High}, {4 * gb, 1000 * gb, health.Critical},
		{3 * gb, 40 * gb, ""}, {2 * gb, 40 * gb, health.High}, {gb / 2, 40 * gb, health.Critical},
	} {
		p := runCheck(t, core.HealthConfig{Disk: func(string) (int64, int64, error) { return c.free, c.total, nil }}, "core/disk")
		got := health.Level("")
		if len(p) == 1 {
			got = p[0].Level
		}
		if got != c.want {
			t.Fatalf("%d free of %d: %q, want %q", c.free, c.total, got, c.want)
		}
	}
}

// Free space that hovers on a line does not swing between two levels, or between a problem and none.
func TestDiskOnALineDoesNotSwing(t *testing.T) {
	t.Parallel()
	const gb = 1_000_000_000
	var free int64
	reg := health.NewRegistry()
	for _, c := range core.HealthChecks(core.HealthConfig{Disk: func(string) (int64, int64, error) { return free, 1000 * gb, nil }}) {
		if err := reg.Add(c); err != nil {
			t.Fatal(err)
		}
	}
	var disk health.Check
	for _, c := range reg.Checks() {
		if c.Name == "core/disk" {
			disk = c
		}
	}
	// The floor of this disk is 20 GB: High below 10 GB, Critical below 5 GB.
	for i, step := range []struct {
		free int64
		want health.Level
	}{
		{4 * gb, health.Critical}, {5*gb + gb/5, health.Critical}, {6 * gb, health.High}, {4 * gb, health.Critical},
		{10*gb + gb/2, health.High}, {10*gb + gb/2, health.High}, {12 * gb, ""}, {10*gb + gb/2, ""},
	} {
		free = step.free
		p, known, err := disk.Run(t.Context())
		if err != nil || !known {
			t.Fatal(known, err)
		}
		got := health.Level("")
		if len(p) == 1 {
			got = p[0].Level
		}
		if got != step.want {
			t.Fatalf("step %d, %d free: %q, want %q", i, step.free, got, step.want)
		}
	}
}

func TestSecretsThatCannotBeOpenedAreOneProblem(t *testing.T) {
	t.Parallel()
	e := newOSEnv(t, osOpts{})
	cfg := core.HealthConfig{DB: e.env.DB, Secrets: e.env.Secrets}
	if err := e.env.DB.Write(t.Context(), func(tx *sql.Tx) error {
		for _, p := range []string{"ai_profile.api_key", "ai_profile.api_key", "sample.token"} {
			if _, _, err := e.env.Secrets.Seal(context.Background(), tx, p, []byte("value"), false); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if p := runCheck(t, cfg, "core/secrets"); len(p) != 0 {
		t.Fatalf("all open: %+v", p)
	}
	other, err := secrets.New([]byte(strings.Repeat("z", secrets.KeySize)))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Secrets = other
	p := runCheck(t, cfg, "core/secrets")
	if len(p) != 1 || !strings.Contains(p[0].Detail, "AI model key") || !strings.Contains(p[0].Detail, "sample token") || strings.Contains(p[0].Detail, "value") {
		t.Fatalf("%+v", p)
	}
}

// A box that has had no update, restore or release index reports none of them; a failed update and a restore that could not
// be undone are reported.
func TestUpdateRestoreAndReleaseChecks(t *testing.T) {
	t.Parallel()
	e := newOSEnv(t, osOpts{})
	cfg := core.HealthConfig{DB: e.env.DB, Secrets: e.env.Secrets, OS: e.handler}
	for _, name := range []string{"core/update", "core/restore", "core/release", "core/host"} {
		if p := runCheck(t, cfg, name); len(p) != 0 {
			t.Fatalf("%s on a fresh box: %+v", name, p)
		}
	}
	put := func(key, value string) {
		t.Helper()
		if err := e.env.DB.Write(t.Context(), func(tx *sql.Tx) error {
			_, err := tx.ExecContext(t.Context(), `INSERT INTO core_setting (key, value, updated_at, updated_by) VALUES (?, ?, ?, 'system') ON CONFLICT (key) DO UPDATE SET value = excluded.value`,
				key, value, store.FormatTS(e.clock.Now()))
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	put("core_update_run", `{"id":"ur_1","to":"9.9.9","status":"reverted","error":"it did not become healthy."}`)
	if p := runCheck(t, cfg, "core/update"); len(p) != 1 || p[0].Code != "update.failed" {
		t.Fatalf("%+v", p)
	}
	put("core_update_run", `{"id":"ur_2","to":"9.9.9","status":"failed","error":"it failed: putting the running version back failed too. Check."}`)
	if p := runCheck(t, cfg, "core/update"); len(p) != 1 || p[0].Code != "update.not_restored" {
		t.Fatalf("%+v", p)
	}
	put("data.restore", `{"run_id":"rn_1","status":"reverted","error":"The restored data did not start correctly, so the box put back the data it had before."}`)
	if p := runCheck(t, cfg, "core/restore"); len(p) != 0 {
		t.Fatalf("a restore that was undone: %+v", p)
	}
	put("data.restore", `{"run_id":"rn_2","status":"failed","error":"The restored data did not start and the box could not put back the data it had before. See."}`)
	if p := runCheck(t, cfg, "core/restore"); len(p) != 1 {
		t.Fatalf("%+v", p)
	}
}

// Only a weakness the running release still has is a problem: the index keeps the advisories of old releases for good. The
// problem has no version as its object, so an update that does not fix it is not told as solved and then as new.
func TestOnlyAnAdvisoryThatHitsTheRunningReleaseIsAProblem(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name, fixedIn, detail string
	}{
		{"fixed long ago", "1.2.0", ""},
		{"fixed in the running release", runningVersion, ""},
		{"not fixed yet", "1.4.0", "This box runs Vedette " + runningVersion + ". Fixed in 1.4.0: Session fixation."},
	} {
		e := newUpdEnv(t, osOpts{noHost: true})
		m := e.srv.manifest(t, "1.4.0", nil)
		e.srv.index(t, 5, m, 100, func(d opstest.Doc) {
			d["advisories"] = []any{
				opstest.Doc{"id": "VSA-1", "severity": "high", "title": "Session fixation", "affects": "<" + c.fixedIn, "fixed_in": c.fixedIn, "url": "https://example.org/a"},
				opstest.Doc{"id": "VSA-2", "severity": "low", "title": "Old bug", "affects": "<1.0.0", "fixed_in": "1.0.0", "url": "https://example.org/b"},
			}
		})
		wantOK(t, e.oper.post("/core/updates/check", nil), 200)
		p := runCheck(t, core.HealthConfig{DB: e.env.DB, Secrets: e.env.Secrets, OS: e.upd}, "core/release")
		if c.detail == "" {
			if len(p) != 0 {
				t.Errorf("%s: %+v", c.name, p)
			}
			continue
		}
		if len(p) != 1 || p[0].Code != "release.advisory" || p[0].ObjectID != "" || p[0].Object != "" || p[0].Detail != c.detail {
			t.Errorf("%s: %+v", c.name, p)
		}
	}
}

// A box that never checked for system updates says so, and says nothing about what waits.
func TestAnOldSystemCheckIsNotUpToDate(t *testing.T) {
	t.Parallel()
	e := newOSEnv(t, osOpts{})
	cfg := core.HealthConfig{DB: e.env.DB, Secrets: e.env.Secrets, OS: e.handler}
	p := runCheck(t, cfg, "core/os")
	if len(p) != 2 || p[0].Code != "os.check_stale" || !p[1].Unknown {
		t.Fatalf("%+v", p)
	}
	e.clock.Advance(11 * time.Minute) // not in the first minutes after a start
	if err := e.handler.OSCheckTick(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, p := range runCheck(t, cfg, "core/os") {
		if p.Code == "os.check_stale" {
			t.Fatalf("after the box checked by itself: %+v", p)
		}
	}
	if e.auditCount("os.check") != 1 {
		t.Fatalf("audit rows %d", e.auditCount("os.check"))
	}
	if err := e.handler.OSCheckTick(t.Context()); err != nil || e.auditCount("os.check") != 1 {
		t.Fatalf("checked again at once: %v, %d rows", err, e.auditCount("os.check"))
	}
}

type dailyBackup struct{}

func (dailyBackup) Get(context.Context, string) (schedule.View, error) {
	return schedule.View{Enabled: true, Rule: schedule.Rule{Freq: schedule.Daily}}, nil
}

// Just after a start the run that catches up has not had its turn: a late backup is not known to be made.
func TestALateBackupIsNotJudgedRightAfterAStart(t *testing.T) {
	t.Parallel()
	e := newOSEnv(t, osOpts{scheduled: true})
	cfg := core.HealthConfig{DB: e.env.DB, OS: e.handler, Schedules: dailyBackup{}}
	if p := runCheck(t, cfg, "core/backup"); len(p) != 1 || p[0].Code != "backup.late" || !p[0].Unknown {
		t.Fatalf("%+v", p)
	}
}

type noBackup struct{}

func (noBackup) Get(context.Context, string) (schedule.View, error) { return schedule.View{}, nil }

// A scheduled backup that was turned off did not start to work again.
func TestAScheduledBackupTurnedOffIsNotARecovery(t *testing.T) {
	t.Parallel()
	e := newOSEnv(t, osOpts{scheduled: true})
	for _, c := range core.HealthChecks(core.HealthConfig{DB: e.env.DB, OS: e.handler, Schedules: noBackup{}}) {
		if c.Name != "core/backup" {
			continue
		}
		if c.Ended == nil {
			t.Fatal("it ends as recovered")
		}
		if r, err := c.Ended(t.Context(), "backup.failed", ""); err != nil || r != health.EndTurnedOff {
			t.Fatal(r, err)
		}
	}
}

// A host that is busy starting the modules has not failed a check: no line, and it is asked again within minutes. A check
// that does fail waits a day.
func TestTheOwnSystemCheckWaitsForABusyHost(t *testing.T) {
	t.Parallel()
	e, hh := newHookEnv(t)
	var calls int
	var answer error
	hh.onOSCheck = func(ctx context.Context, id, actor string) (api.Run, error) {
		calls++
		if answer != nil {
			return api.Run{}, answer
		}
		return hh.h().OSCheck(ctx, id, actor)
	}
	tick := func(after time.Duration) error {
		e.clock.Advance(after)
		return e.handler.OSCheckTick(t.Context())
	}
	answer = &hostclient.Error{Status: 409, Code: api.CodeBusy, Message: "The box is busy with another task."}
	if err := tick(time.Minute); err != nil || calls != 0 {
		t.Fatalf("right after a start: %v, %d calls", err, calls)
	}
	if err := tick(10 * time.Minute); err != nil || calls != 1 {
		t.Fatalf("a busy host: %v, %d calls", err, calls)
	}
	if n, f := e.auditCount("os.check"), e.auditCount("os.check_failed"); n != 0 || f != 0 {
		t.Fatalf("a busy host left %d and %d lines", n, f)
	}
	for range 8 { // busy for long: the box stops asking for a while
		if err := tick(core.OSCheckTickEvery); err != nil {
			t.Fatal(err)
		}
	}
	if calls != 6 {
		t.Fatalf("calls in a row = %d", calls)
	}
	answer = &hostclient.Error{Status: 500, Code: "internal", Message: "broken"}
	if err := tick(time.Hour); err == nil || e.auditCount("os.check_failed") != 1 {
		t.Fatalf("a failed check: %v", err)
	}
	answer = nil
	before := calls
	if err := tick(time.Hour); err != nil || calls != before {
		t.Fatalf("a failed check is tried again the next day: %v", err)
	}
	if err := tick(24 * time.Hour); err != nil || calls != before+1 || e.auditCount("os.check") != 2 {
		t.Fatalf("the next day: %v, %d calls, %d lines", err, calls-before, e.auditCount("os.check"))
	}
}
