package host_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/knt048/vedette/host/api"
	"github.com/knt048/vedette/host/client"
	"github.com/knt048/vedette/host/ops"
	"github.com/knt048/vedette/host/ops/opstest"
)

// cutter stops the host at one step boundary (Deps.Step): the n-th step panics, which ends the run where it is, as a
// host that dies there would leave it (the server turns the panic of a run into a failed run; nothing after the cut
// runs). With n = 0 it only records the steps of a whole run. Once it fired it stays quiet, so the host that starts
// again on the same state runs its recovery to the end.
type cutter struct {
	mu    sync.Mutex
	n     int
	seen  []string
	fired bool
	at    map[string]func() // a look taken at a named step (the discovery run)
}

var errCut = errors.New("the host was cut here")

func (c *cutter) step(name string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.fired {
		return
	}
	c.seen = append(c.seen, name)
	if f := c.at[name]; f != nil {
		f()
	}
	if c.n > 0 && len(c.seen) == c.n {
		c.fired = true
		panic(errCut)
	}
}

func (c *cutter) steps() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.seen)
}

// crashCase is one operation the class test cuts at every step: setup makes the state before it, act runs it (it may
// end in any status), and the state after recovery must be wholly one of the two the operation may leave.
type crashCase struct {
	setup func(t *testing.T, e *updEnv) func(t *testing.T, e *updEnv) // returns act
	// newOK says whether the new state is an acceptable end (false for an operation that fails by design).
	newOK  bool
	digest string // the release core runs in the new state (d1 when the operation does not change it)
	newDB  string
}

const (
	oldDB  = "db: old, as core was stopped"
	oldWAL = "the log of the old database"
)

func crashCases() map[string]crashCase {
	restore := func(failStart bool) func(t *testing.T, e *updEnv) func(t *testing.T, e *updEnv) {
		return func(t *testing.T, e *updEnv) func(t *testing.T, e *updEnv) {
			newDB := "db: the backup's"
			b := result[api.BackupResult](t, e.ok(t, api.CmdBackupCreate, api.BackupCreateArgs{Kind: "manual", IncludeSecrets: true,
				Snapshot: e.m.Snapshot(e.clock.Now(), func(o *opstest.SnapOpts) { o.DB = &newDB })}))
			e.m.WriteDB(oldDB)
			writeCore(t, e, "vedette.db-wal", oldWAL)
			snap := e.snap()
			if failStart { // the restored database does not start: the restore is undone
				e.m.RuleText("systemctl", "start vedette-core", "", 1, "!failedonce", "failedonce")
			}
			return func(t *testing.T, e *updEnv) {
				_, _ = e.call(t, api.CmdBackupRestore, api.BackupRestoreArgs{BackupID: b.BackupID, Snapshot: snap})
			}
		}
	}
	update := func(bad bool) func(t *testing.T, e *updEnv) func(t *testing.T, e *updEnv) {
		return func(t *testing.T, e *updEnv) func(t *testing.T, e *updEnv) {
			e.pullRel(t, "core", relSpec{version: v2, core: d2, sensor: d2, unsafe: true})
			e.m.MigratesDatabaseOn(d2)
			if bad {
				e.m.BadImage(d2)
			}
			e.m.WriteDB(oldDB)
			writeCore(t, e, "vedette.db-wal", oldWAL)
			args := e.startArgs("core", v2)
			return func(t *testing.T, e *updEnv) { _, _ = e.call(t, api.CmdContainerStart, args) }
		}
	}
	return map[string]crashCase{
		"a restore that works":                  {setup: restore(false), newOK: true, digest: d1, newDB: "db: the backup's"},
		"a restore whose database does not run": {setup: restore(true)},
		"a core switch that may migrate":        {setup: update(false), newOK: true, digest: d2, newDB: "db: migrated"},
		"a core switch whose release is bad":    {setup: update(true)},
	}
}

func writeCore(t *testing.T, e *updEnv, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(e.m.CoreData, name), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func readCore(e *updEnv, name string) (string, bool) {
	b, err := os.ReadFile(filepath.Join(e.m.CoreData, name)) //nolint:gosec // test: a fixed name in the fake core directory
	return string(b), err == nil
}

func coreLeftovers(t *testing.T, e *updEnv, suffix string) []string {
	t.Helper()
	ents, err := os.ReadDir(e.m.CoreData)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, x := range ents {
		if strings.HasSuffix(x.Name(), suffix) || strings.HasPrefix(x.Name(), ".vedette-restore-") {
			out = append(out, x.Name())
		}
	}
	return out
}

// The class guard of the restore and the core switch: the host is cut at every step boundary of each (every rename,
// copy and marker of core's files included), starts again and recovers. Afterwards core runs on a database that is
// wholly the old state (the database with its own log, nothing left aside) or wholly the new one, never a mix; and
// while a restore marker or core's journal is on disk, no other change can start.
func TestCrash_RestoreAndCoreSwitchLeaveTheOldOrTheNewStateAtEveryStep(t *testing.T) {
	t.Parallel()
	for name, c := range crashCases() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			// Discover the steps of a whole run.
			disc := &cutter{at: map[string]func(){}}
			e := startUpd(t, func(_ *ops.Config, d *ops.Deps) { d.Step = disc.step })
			e.adopt(t, "core", rel1(d1, d1))
			act := c.setup(t, e)
			tmpEmpty := true
			disc.at["restore started core"] = func() { // the unpacked backup is gone before the pre_restore backup is packed
				if ents, _ := os.ReadDir(filepath.Join(e.m.State, "tmp")); len(ents) != 0 {
					tmpEmpty = false
				}
			}
			act(t, e)
			steps := disc.steps()
			if len(steps) < 4 {
				t.Fatalf("too few steps seen: %v", steps)
			}
			if !tmpEmpty {
				t.Error("the unpacked backup was still in the temp directory when core ran again")
			}
			for i := range steps {
				t.Run(fmt.Sprintf("cut after %02d %s", i+1, steps[i]), func(t *testing.T) {
					t.Parallel()
					cut := &cutter{n: i + 1}
					e := startUpd(t, func(_ *ops.Config, d *ops.Deps) { d.Step = cut.step })
					e.adopt(t, "core", rel1(d1, d1))
					act := c.setup(t, e)
					act(t, e)
					if !cut.fired {
						t.Fatalf("the run did not reach step %d (%s): %v", i+1, steps[i], cut.steps())
					}
					e.m.Mark("failedonce", true) // the bad start was the restore's; the host that starts again starts core normally
					if _, err := os.Stat(filepath.Join(e.m.State, "restore.json")); err == nil || e.journal("core") {
						noChangeStarts(t, e)
					}
					e.reboot(t)
					checkWhole(t, e, c)
				})
			}
		})
	}
}

// noChangeStarts: with a restore marker or core's journal on disk, a backup and a core switch are refused.
func noChangeStarts(t *testing.T, e *updEnv) {
	t.Helper()
	// Core's files may be set aside: a snapshot without the key, which core's data may not have now.
	snap := func() string { return e.m.Snapshot(e.clock.Now(), func(o *opstest.SnapOpts) { o.NoKey = true }) }
	for _, cmd := range []struct {
		name string
		args any
	}{
		{api.CmdBackupCreate, api.BackupCreateArgs{Kind: "manual", Snapshot: snap()}},
		{api.CmdContainerStart, api.ContainerStartArgs{Service: api.ServiceCore, Version: v1, Snapshot: snap()}},
		{api.CmdBackupRestore, api.BackupRestoreArgs{BackupID: strings.Repeat("a", 32), Snapshot: snap()}},
	} {
		_, err := e.call(t, cmd.name, cmd.args)
		var ce *client.Error
		if !errors.As(err, &ce) || ce.Code != api.CodeTransitionPending {
			t.Errorf("%s started while a restore or a switch of core waits to be finished: %v", cmd.name, err)
		}
	}
}

func checkWhole(t *testing.T, e *updEnv, c crashCase) {
	t.Helper()
	if _, err := os.Stat(filepath.Join(e.m.State, "restore.json")); err == nil {
		t.Fatal("the restore marker is still there after the recovery")
	}
	if e.journal("core") {
		t.Fatal("core's journal is still there after the recovery")
	}
	if !e.m.IsRunning("core") {
		t.Fatal("core does not run after the recovery")
	}
	st := e.state(t)["core"]
	if st.Digest == nil {
		t.Fatalf("core: %+v", st)
	}
	db, _ := readCore(e, "vedette.db")
	wal, hasWAL := readCore(e, "vedette.db-wal")
	isOld := *st.Digest == d1 && db == oldDB && hasWAL && wal == oldWAL
	isNew := c.newOK && *st.Digest == c.digest && db == c.newDB && (c.digest == d2 || !hasWAL)
	switch {
	case isOld:
		if l := coreLeftovers(t, e, ".rollback"); len(l) != 0 {
			t.Errorf("the old state is back but copies are left: %v", l)
		}
		if l := coreLeftovers(t, e, ".pre-restore"); len(l) != 0 {
			t.Errorf("the old state is back but files set aside are left: %v", l)
		}
	case isNew:
		if l := coreLeftovers(t, e, ".rollback"); len(l) != 0 {
			t.Errorf("copies are left: %v", l)
		}
	default:
		t.Fatalf("core runs %s on a database that is neither the old state nor the new: db %q, wal %q (present %t)", *st.Digest, db, wal, hasWAL)
	}
}

// A restore whose database does not run, and whose put-back cannot stop core at first: the files stay set aside, every
// change is refused meanwhile, and the retry loop after READY puts them back and starts core (no host restart needed).
func TestCrash_AFailedPutBackIsRetriedUntilTheFilesAreBack(t *testing.T) {
	t.Parallel()
	stopFails := &cutter{at: map[string]func(){}}
	e := startUpd(t, func(_ *ops.Config, d *ops.Deps) { d.Step = stopFails.step })
	e.adopt(t, "core", rel1(d1, d1))
	act := crashCases()["a restore whose database does not run"].setup(t, e)
	e.m.RuleText("systemctl", "stop vedette-core", "", 1, "stopfails", "")
	stopFails.at["restore swapped"] = func() { e.m.Mark("stopfails", true) } // the run's own stop is done; the put-back's fails
	act(t, e)
	if _, err := os.Stat(filepath.Join(e.m.State, "restore.json")); err != nil {
		t.Fatal("the marker of a restore whose files are not back is gone")
	}
	if l := coreLeftovers(t, e, ".pre-restore"); len(l) == 0 {
		t.Fatal("the files set aside are gone")
	}
	noChangeStarts(t, e)
	e.m.Mark("stopfails", false)
	e.m.Mark("failedonce", true)
	e.o.AfterReady(context.Background(), e.h.Server)
	checkWhole(t, e, crashCase{})
}

// A refusal of the volume units a core switch needs comes before core is stopped and its database copied.
func TestCrash_ACoreSwitchIsRefusedForItsVolumeUnitsBeforeCoreStops(t *testing.T) {
	t.Parallel()
	e := startUpd(t)
	e.adopt(t, "core", rel1(d1, d1))
	e.pullRel(t, "core", relSpec{version: v2, core: d2, sensor: d2, unsafe: true})
	// A link where a volume unit belongs: Check does not look at the volume units' files, the run does.
	p := filepath.Join(e.m.UnitsDir(), "vedette-creds-passive.volume")
	_ = os.Remove(p)
	if err := os.Symlink(filepath.Join(t.TempDir(), "elsewhere"), p); err != nil {
		t.Fatal(err)
	}
	r, err := e.call(t, api.CmdContainerStart, e.startArgs("core", v2))
	var ce *client.Error
	if !errors.As(err, &ce) && (r.Error == nil || r.Error.Code != api.CodeUnitUnsafe) {
		t.Fatalf("the switch was not refused: %v %+v", err, r)
	}
	if slices.Contains(e.ctl(), "stop vedette-core.service") || len(coreLeftovers(t, e, ".rollback")) != 0 || e.journal("core") {
		t.Fatalf("core was stopped or copied before the refusal: %v", e.ctl())
	}
}

// A core that dies at once (a restored database it refuses, a new release that crashes) is restarted by systemd until
// the unit hits its start rate limit; every start is then refused for the rest of the interval. The host clears that
// limit before it starts core on the state it puts back, so the put-back starts core instead of leaving it failed.
func TestCrash_ThePutBackStartsCoreAfterACrashLoopHitTheStartLimit(t *testing.T) {
	t.Parallel()
	t.Run("restore", func(t *testing.T) {
		t.Parallel()
		hook := &cutter{at: map[string]func(){}}
		e := startUpd(t, func(_ *ops.Config, d *ops.Deps) { d.Step = hook.step })
		e.adopt(t, "core", rel1(d1, d1))
		act := crashCases()["a restore whose database does not run"].setup(t, e)
		hook.at["put-back stopped core"] = func() { e.m.Mark("start-limit-hit", true) }
		act(t, e)
		checkWhole(t, e, crashCase{})
		everyStartClearsTheLimit(t, e)
	})
	t.Run("core switch", func(t *testing.T) {
		t.Parallel()
		hook := &cutter{at: map[string]func(){}}
		e := startUpd(t, func(_ *ops.Config, d *ops.Deps) { d.Step = hook.step })
		e.adopt(t, "core", rel1(d1, d1))
		act := crashCases()["a core switch whose release is bad"].setup(t, e)
		hook.at["switch restarted"] = func() { e.m.Mark("start-limit-hit", true) }
		act(t, e)
		checkWhole(t, e, crashCase{})
		everyStartClearsTheLimit(t, e)
	})
}

// everyStartClearsTheLimit: each start or restart the host ran came right after a reset-failed of the same unit.
func everyStartClearsTheLimit(t *testing.T, e *updEnv) {
	t.Helper()
	calls := e.m.Calls("systemctl")
	for i, c := range calls {
		if len(c) == 2 && (c[0] == "start" || c[0] == "restart") {
			if i == 0 || !slices.Equal(calls[i-1], []string{"reset-failed", c[1]}) {
				t.Errorf("call %d %v is not preceded by reset-failed of its unit", i, c)
			}
		}
	}
}
