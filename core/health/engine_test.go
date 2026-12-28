package health_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/health"
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/core/store/storetest"
)

// sink is a fake Sink that records what it was asked.
type sink struct {
	opened    []health.Alert
	summaries int
	calls     []string
	delivery  map[string]health.Delivery
	err       error
	// directFails is how many direct sends find no channel taking them.
	directFails int
}

func (s *sink) Open(_ context.Context, alerts []health.Alert, summary bool) ([]string, error) {
	if s.err != nil {
		return nil, s.err
	}
	if summary {
		s.summaries++
	}
	var ids []string
	for _, a := range alerts {
		s.opened = append(s.opened, a)
		ids = append(ids, "in-"+a.EpisodeID)
		s.calls = append(s.calls, fmt.Sprintf("open %s %s %s", a.Code, a.ObjectID, a.Level))
	}
	return ids, nil
}

func (s *sink) Raise(_ context.Context, _ string, a health.Alert) error {
	s.calls = append(s.calls, fmt.Sprintf("raise %s %s %s", a.Code, a.ObjectID, a.Level))
	return s.err
}

func (s *sink) End(_ context.Context, _ string, r health.EndReason) error {
	s.calls = append(s.calls, "end "+string(r))
	return s.err
}

func (s *sink) Delivery(_ context.Context, id string) (health.Delivery, error) {
	if d, ok := s.delivery[id]; ok {
		return d, nil
	}
	if d, ok := s.delivery["*"]; ok {
		return d, nil
	}
	return health.Delivery{State: health.SendDelivered}, nil
}

func (s *sink) Resend(_ context.Context, ids []string) error {
	s.calls = append(s.calls, fmt.Sprintf("resend %d", len(ids)))
	return s.err
}

func (s *sink) SendDirect(_ context.Context, a health.Alert) error {
	if s.directFails > 0 {
		s.directFails--
		s.calls = append(s.calls, "direct failed")
		return errors.New("no channel took it")
	}
	s.calls = append(s.calls, "direct "+string(a.Code))
	return nil
}

// took returns the calls since it was last called.
func (s *sink) took() string {
	out := strings.Join(s.calls, "; ")
	s.calls = nil
	return out
}

// box is the fake installation and the state its check reads.
type box struct {
	t        *testing.T
	db       *store.DB
	now      time.Time
	sink     *sink
	off      map[string]bool
	problems []health.Problem
	unknown  bool
	version  string
	engine   *health.Engine
	reg      *health.Registry
}

func (b *box) Enabled(m string) bool      { return !b.off[m] }
func (b *box) Installed(health.Need) bool { return !b.off["part"] }

var codes = []health.Code{"sensor.offline", "disk.low", "feed.failing", "internet.down", "mirror.silent", "events.dropped",
	"signin.new_address", "backup.failed", "cert.renew_failed", "scan.worker_down"}

func newBox(t *testing.T, setup bool) *box {
	t.Helper()
	b := &box{t: t, db: storetest.NewMigrated(t, "core", "../../modules/core/migrations/sqlite"),
		now: time.Date(2026, 11, 9, 8, 0, 0, 0, time.UTC), sink: &sink{delivery: map[string]health.Delivery{}}, off: map[string]bool{},
		version: "1.0.0", reg: health.NewRegistry()}
	done := 0
	if setup {
		done = 1
	}
	b.exec(`INSERT INTO core_org (id, name, timezone, setup_complete, data_mode, install_id) VALUES (1, 'Example', 'UTC', ?, 'clean', 'ins-test')`, done)
	err := b.reg.Add(health.Check{Name: "logs/all", Area: health.AreaLogs, Module: "logs", Needs: []health.Need{health.NeedSensor}, Codes: codes,
		Run: func(context.Context) ([]health.Problem, bool, error) {
			return slices.Clone(b.problems), !b.unknown, nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	b.start()
	return b
}

// start is a start of the process.
func (b *box) start() {
	b.t.Helper()
	e, err := health.New(health.Config{DB: b.db, Registry: b.reg, Box: b, Sink: b.sink, Version: b.version, Clock: func() time.Time { return b.now }})
	if err != nil {
		b.t.Fatal(err)
	}
	b.engine = e
}

func (b *box) exec(query string, args ...any) {
	b.t.Helper()
	if err := b.db.Write(b.t.Context(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(b.t.Context(), query, args...)
		return err
	}); err != nil {
		b.t.Fatal(err)
	}
}

func (b *box) pass() {
	b.t.Helper()
	if err := b.engine.Pass(b.t.Context()); err != nil {
		b.t.Fatal(err)
	}
	if err := b.engine.Reconcile(b.t.Context()); err != nil {
		b.t.Fatal(err)
	}
}

// minutes makes one pass a minute for n minutes.
func (b *box) minutes(n int) {
	b.t.Helper()
	for range n {
		b.now = b.now.Add(time.Minute)
		b.pass()
	}
}

func (b *box) open() string {
	b.t.Helper()
	list, _, err := health.List(b.t.Context(), b.db, health.Filter{State: "open"}, 0, 50)
	if err != nil {
		b.t.Fatal(err)
	}
	var out []string
	for _, e := range list {
		out = append(out, fmt.Sprintf("%s %s %s", e.Entry.Code, e.ObjectID, e.Level))
	}
	slices.Sort(out)
	return strings.Join(out, ", ")
}

func (b *box) rows() int {
	b.t.Helper()
	var n int
	if err := b.db.Reader().QueryRowContext(b.t.Context(), `SELECT COUNT(*) FROM core_health_episode`).Scan(&n); err != nil {
		b.t.Fatal(err)
	}
	return n
}

func want(t *testing.T, what, got, expected string) {
	t.Helper()
	if got != expected {
		t.Errorf("%s = %q, want %q", what, got, expected)
	}
}

func sensor(id string) health.Problem {
	return health.Problem{Code: "sensor.offline", ObjectID: id, Object: "Sensor " + id}
}

func TestNothingBeforeSetupIsComplete(t *testing.T) {
	b := newBox(t, false)
	b.problems = []health.Problem{sensor("a")}
	b.minutes(60)
	if b.rows() != 0 {
		t.Fatalf("rows = %d before setup", b.rows())
	}
	b.exec(`UPDATE core_org SET setup_complete = 1`)
	b.minutes(12)
	want(t, "open", b.open(), "sensor.offline a critical")
}

func TestGraceThenOneAlertThenTheRecovery(t *testing.T) {
	b := ready(t)
	b.problems = []health.Problem{sensor("a")}
	b.minutes(5)
	b.problems = nil // back within the grace: nothing happened
	b.minutes(3)
	if b.rows() != 0 {
		t.Fatalf("a blip left %d rows", b.rows())
	}
	b.problems = []health.Problem{sensor("a")}
	b.minutes(10)
	want(t, "calls before the grace ended", b.sink.took(), "")
	b.minutes(5)
	want(t, "calls", b.sink.took(), "open sensor.offline a critical")
	b.problems = nil
	b.minutes(1)
	b.problems = []health.Problem{sensor("a")} // one pass without it is a flap
	b.minutes(1)
	want(t, "calls after a flap", b.sink.took(), "")
	b.problems = nil
	b.minutes(3)
	want(t, "calls", b.sink.took(), "end recovered")
	want(t, "open", b.open(), "")
	b.problems = []health.Problem{sensor("a")}
	b.minutes(12)
	want(t, "the same again is a new alert", b.sink.took(), "open sensor.offline a critical")
}

func TestGraceIsKeptOverARestartAndStartsAgainAfterAGap(t *testing.T) {
	for name, c := range map[string]struct {
		away    time.Duration
		restart bool
		opens   bool // at the first pass after it
	}{
		"quick restart":      {away: 3 * time.Minute, restart: true, opens: true},
		"box off over night": {away: 10 * time.Hour, restart: true},
		"asleep":             {away: time.Hour},
	} {
		t.Run(name, func(t *testing.T) {
			b := ready(t)
			b.problems = []health.Problem{sensor("a")}
			b.minutes(9)
			b.now = b.now.Add(c.away)
			if c.restart {
				b.start()
			}
			b.pass()
			if got := b.open() != ""; got != c.opens {
				t.Fatalf("open after = %v, want %v", got, c.opens)
			}
			b.minutes(11)
			want(t, "open later", b.open(), "sensor.offline a critical")
		})
	}
}

func TestQuietAfterAnUpdateThenOneSummary(t *testing.T) {
	b := newBox(t, true)
	b.minutes(1)
	b.version = "1.1.0"
	b.start()
	b.problems = []health.Problem{sensor("a"), {Code: "backup.failed"}}
	b.minutes(29)
	if b.rows() != 0 {
		t.Fatalf("rows = %d during the quiet", b.rows())
	}
	b.minutes(12)
	want(t, "open", b.open(), "backup.failed  high, sensor.offline a critical")
	want(t, "calls while what is wrong is gathered", b.sink.took(), "")
	b.minutes(10)
	want(t, "calls", b.sink.took(), "open backup.failed  high; open sensor.offline a critical")
	if b.sink.summaries != 1 {
		t.Fatalf("summaries = %d, want 1", b.sink.summaries)
	}
}

// Right after an update a check may not yet see what it saw before: that is not a recovery.
func TestNothingRecoversDuringTheQuiet(t *testing.T) {
	b := ready(t)
	b.problems = []health.Problem{sensor("a")}
	b.minutes(12)
	b.sink.took()
	b.version, b.problems = "1.1.0", nil
	b.start()
	b.minutes(28)
	want(t, "open", b.open(), "sensor.offline a critical")
	want(t, "calls", b.sink.took(), "")
	b.minutes(5)
	want(t, "calls", b.sink.took(), "end recovered")
}

func TestAUpgradeFromABuildWithoutChecksIsQuietAndANewBoxIsNot(t *testing.T) {
	old := newBox(t, true) // set up, and no version stored: an upgrade
	old.problems = []health.Problem{sensor("a")}
	old.pass()
	old.minutes(20)
	want(t, "open after an upgrade", old.open(), "")
	fresh := newBox(t, false)
	fresh.pass()
	fresh.exec(`UPDATE core_org SET setup_complete = 1`)
	fresh.problems = []health.Problem{sensor("a")}
	fresh.minutes(12)
	want(t, "open on a new box", fresh.open(), "sensor.offline a critical")
}

func TestThreeStartsInAnHourAreARestartLoop(t *testing.T) {
	b := newBox(t, false)
	b.pass()
	b.exec(`UPDATE core_org SET setup_complete = 1`)
	b.now = b.now.Add(2 * time.Hour)
	for i := range 3 {
		b.start()
		b.pass()
		if got := b.open(); (got != "") != (i == 2) {
			t.Fatalf("after start %d: %q", i+1, got)
		}
		b.now = b.now.Add(10 * time.Minute)
	}
	want(t, "open", b.open(), "box.restarting  high")
	b.minutes(61)
	want(t, "after an hour of running", b.open(), "")
	b.version = "1.1.0"
	for range 3 {
		b.start()
		b.version += "x" // each start is another update
		b.pass()
	}
	b.minutes(40)
	want(t, "starts that updates ask for", b.open(), "")
}

// A process that dies before its first pass, again and again, is still counted and told: the start is recorded at once, and
// a box that started too often does not wait to check. Also right after an update, whose quiet time it never survives.
func TestABoxThatDiesBeforeItsFirstPassIsTold(t *testing.T) {
	for _, updated := range []bool{false, true} {
		b := newBox(t, true)
		b.pass()
		b.minutes(46)
		b.sink.took()
		b.now = b.now.Add(2 * time.Hour)
		if updated {
			b.version = "1.1.0"
		}
		for range 5 {
			b.start()
			if wait := b.engine.Begin(t.Context()); wait < 90*time.Second {
				b.now = b.now.Add(wait)
				b.pass()
				b.now = b.now.Add(90*time.Second - wait)
			} else {
				b.now = b.now.Add(90 * time.Second) // it dies before its first pass
			}
		}
		want(t, "open", b.open(), "box.restarting  high")
		want(t, "calls", b.sink.took(), "open box.restarting  high")
	}
}

func TestARestoreEndsEverythingSilently(t *testing.T) {
	b := newBox(t, true)
	b.pass()
	b.minutes(46) // past the quiet of the first start
	b.problems = []health.Problem{sensor("a")}
	b.minutes(12)
	b.sink.took()
	b.exec(`INSERT INTO core_audit (id, prev_hash, hash, ts, user, action, target) VALUES ('au1', ?, ?, ?, 'system', 'data.restore_done', 'b1')`,
		strings.Repeat("0", 64), strings.Repeat("1", 64), store.FormatTS(b.now))
	b.minutes(2)
	want(t, "calls", b.sink.took(), "end restored")
	want(t, "open", b.open(), "")
}

func ready(t *testing.T) *box {
	t.Helper()
	b := newBox(t, true)
	b.pass()
	b.minutes(46)
	return b
}

func TestAModuleOrPartThatIsOffSaysNothing(t *testing.T) {
	for _, off := range []string{"logs", "part"} {
		b := ready(t)
		b.problems = []health.Problem{sensor("a")}
		b.minutes(12)
		b.sink.took()
		b.off[off] = true
		b.minutes(1)
		reason := map[string]string{"logs": "turned_off", "part": "removed"}[off]
		want(t, off+": calls", b.sink.took(), "end "+reason)
		b.minutes(30)
		want(t, off+": open", b.open(), "")
		want(t, off+": later calls", b.sink.took(), "")
	}
}

func TestACheckThatCannotReadKeepsWhatIsOpenAndIsItselfTold(t *testing.T) {
	b := ready(t)
	b.problems = []health.Problem{sensor("a")}
	b.minutes(12)
	b.unknown, b.problems = true, nil
	b.minutes(29)
	want(t, "open", b.open(), "sensor.offline a critical")
	b.minutes(3)
	want(t, "open", b.open(), "check.unknown logs/all medium, sensor.offline a critical")
	b.unknown = false
	b.problems = []health.Problem{{Code: "sensor.offline", ObjectID: "a", Unknown: true}}
	b.minutes(3)
	want(t, "an object that cannot be read stays", b.open(), "sensor.offline a critical")
}

func TestARiseInLevelIsToldAgain(t *testing.T) {
	b := ready(t)
	disk := health.Problem{Code: "disk.low", Level: health.High}
	b.problems = []health.Problem{disk, {Code: "mirror.silent", ObjectID: "eth1", Level: health.Medium}}
	b.minutes(5 * 60)
	b.sink.took()
	disk.Level = health.Critical
	b.problems[0] = disk
	b.minutes(1)
	want(t, "calls", b.sink.took(), "raise disk.low  critical")
	b.minutes(24 * 60)
	want(t, "calls after a day of silence", b.sink.took(), "raise mirror.silent eth1 high")
}

func TestAnIncidentAPersonClosedStaysClosedUntilTheProblemEnds(t *testing.T) {
	b := ready(t)
	b.problems = []health.Problem{sensor("a")}
	b.minutes(12)
	b.sink.took()
	b.sink.delivery["*"] = health.Delivery{State: health.SendDelivered, Closed: true}
	b.minutes(24 * 60)
	want(t, "calls", b.sink.took(), "")
	delete(b.sink.delivery, "*")
	b.problems = nil
	b.minutes(3)
	want(t, "a closed incident is not ended again", b.sink.took(), "")
	b.problems = []health.Problem{sensor("a")}
	b.minutes(12)
	want(t, "calls", b.sink.took(), "open sensor.offline a critical")
}

func TestWhatNoChannelHasIsTriedAgainTogether(t *testing.T) {
	b := ready(t)
	b.sink.delivery["*"] = health.Delivery{State: health.SendFailed}
	b.problems = []health.Problem{sensor("a"), sensor("b")}
	b.minutes(12)
	b.sink.took()
	b.minutes(24 * 60)
	calls := strings.Split(b.sink.took(), "; ")
	if len(calls) < 24 || len(calls) > 30 {
		t.Fatalf("%d attempts in a day, want about one an hour", len(calls))
	}
	if i := slices.IndexFunc(calls, func(c string) bool { return c != "resend 2" }); i >= 0 {
		t.Fatalf("call %d = %q, want both together", i, calls[i])
	}
	b.engine.Retry() // a channel came on
	b.minutes(1)
	want(t, "calls", b.sink.took(), "resend 2")
	delete(b.sink.delivery, "*")
	b.minutes(120)
	want(t, "calls once delivered", b.sink.took(), "")
}

func TestAlertsWaitWhileNotificationsAreOff(t *testing.T) {
	b := ready(t)
	b.sink.err = health.ErrSinkOff
	b.problems = []health.Problem{sensor("a")}
	b.minutes(120)
	b.sink.err = nil
	b.minutes(10)
	want(t, "calls", b.sink.took(), "open sensor.offline a critical")
}

func TestAnEndThatFailsIsTriedAgain(t *testing.T) {
	b := ready(t)
	b.problems = []health.Problem{sensor("a")}
	b.minutes(12)
	b.sink.took()
	b.sink.err, b.problems = errors.New("busy"), nil
	b.minutes(2)
	b.sink.took()
	b.sink.err = nil
	b.minutes(1)
	want(t, "calls", b.sink.took(), "end recovered")
	b.minutes(5)
	want(t, "calls", b.sink.took(), "")
}

func TestAParentSilencesItsSymptoms(t *testing.T) {
	b := ready(t)
	feed := health.Problem{Code: "feed.failing", ObjectID: "epss", Level: health.Low}
	b.problems = []health.Problem{{Code: "internet.down"}, feed}
	b.minutes(45)
	want(t, "open", b.open(), "internet.down  high")
	b.problems = []health.Problem{feed}
	b.minutes(3)
	want(t, "once the internet is back", b.open(), "feed.failing epss low")
}

// One object a check cannot read is not a check that cannot read: sources that are merely quiet are never "cannot be checked".
func TestAnUnknownObjectDoesNotCountAsAnUnknownCheck(t *testing.T) {
	b := ready(t)
	b.problems = []health.Problem{{Code: "sensor.offline", ObjectID: "a", Unknown: true}}
	b.minutes(120)
	if b.rows() != 0 {
		t.Fatalf("rows = %d", b.rows())
	}
}

func TestOneOffConditions(t *testing.T) {
	b := ready(t)
	note := health.Problem{Code: "signin.new_address", ObjectID: "u1@192.0.2.9"}
	b.problems = []health.Problem{note}
	b.minutes(60)
	if n := b.rows(); n != 1 {
		t.Fatalf("a note was written %d times", n)
	}
	want(t, "a note is not open", b.open(), "")
	want(t, "a note alerts nobody", b.sink.took(), "")
	b.problems = []health.Problem{{Code: "events.dropped", ObjectID: "findings"}}
	b.minutes(1)
	b.problems = nil
	b.minutes(60)
	want(t, "stays until a person closes it", b.open(), "events.dropped findings high")
	b.sink.delivery["*"] = health.Delivery{State: health.SendDelivered, Closed: true}
	b.minutes(5)
	want(t, "open", b.open(), "")
}

func TestAWrongProblemIsNotStored(t *testing.T) {
	b := ready(t)
	b.problems = []health.Problem{{Code: "sensor.offline", Level: health.Low}, {Code: "ai.failing"}, {Code: "nothing.here"}}
	b.minutes(15)
	if b.rows() != 0 {
		t.Fatalf("rows = %d", b.rows())
	}
}

func TestStalledChecksAreSentDirectly(t *testing.T) {
	b := ready(t)
	b.sink.took()
	b.engine.Watch(t.Context(), 10)
	want(t, "calls while passes run", b.sink.took(), "")
	b.engine.Watch(t.Context(), 30) // no pass between the looks
	want(t, "calls", b.sink.took(), "direct checks.stalled")
}

func TestADatabaseThatCannotBeWrittenIsSentDirectly(t *testing.T) {
	b := ready(t)
	b.sink.took()
	b.exec(`CREATE TRIGGER broken BEFORE UPDATE ON core_health_state BEGIN SELECT RAISE(ABORT, 'disk I/O error'); END`)
	b.exec(`CREATE TRIGGER broken_insert BEFORE INSERT ON core_health_state BEGIN SELECT RAISE(ABORT, 'disk I/O error'); END`)
	for range 20 {
		b.now = b.now.Add(time.Minute)
		_ = b.engine.Pass(t.Context())
	}
	want(t, "calls", b.sink.took(), "direct storage.failing")
}

func TestOldEntriesArePruned(t *testing.T) {
	b := ready(t)
	b.problems = []health.Problem{sensor("a"), sensor("b")}
	b.minutes(12)
	b.problems = []health.Problem{sensor("b")}
	b.minutes(3)
	b.now = b.now.AddDate(0, 0, 366)
	if err := b.engine.Prune(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := b.rows(); n != 1 {
		t.Fatalf("rows = %d, want the open one", n)
	}
}

// The conditions that are only written in the log are exactly these.
func TestOnlyTheseConditionsAreNotAlerted(t *testing.T) {
	var got []string
	for _, e := range health.Catalogue() {
		if !e.Alert {
			got = append(got, string(e.Code))
		}
	}
	slices.Sort(got)
	want(t, "log only", strings.Join(got, " "), "ai.watch_held response.breaker scan.truncated signin.new_address")
}

// Whatever the catalogue says of a condition, a check that keeps reporting it writes it once, never on every pass.
func TestAConditionIsWrittenOncePerOccurrence(t *testing.T) {
	for _, e := range health.Catalogue() {
		t.Run(string(e.Code), func(t *testing.T) {
			b := ready(t)
			reg := health.NewRegistry()
			err := reg.Add(health.Check{Name: "logs/one", Area: e.Area, Module: "logs", Codes: []health.Code{e.Code},
				Run: func(context.Context) ([]health.Problem, bool, error) {
					return []health.Problem{{Code: e.Code, ObjectID: "x"}}, true, nil
				}})
			if err != nil {
				t.Fatal(err)
			}
			b.reg = reg
			b.start()
			b.pass()
			b.minutes(10 * 24 * 60 / 60) // long enough to pass any grace below four hours
			b.now = b.now.Add(8 * 24 * time.Hour)
			for range 4 { // and, a minute apart again, past the longer ones
				b.pass()
				b.now = b.now.Add(4 * time.Minute)
			}
			b.minutes(5)
			if n := b.rows(); n > 1 {
				t.Fatalf("%d rows for one occurrence", n)
			}
		})
	}
}

func TestACriticalDirectAlertIsRetriedUntilAChannelTakesIt(t *testing.T) {
	b := ready(t)
	b.sink.took()
	b.sink.directFails = 3
	b.exec(`CREATE TRIGGER broken BEFORE UPDATE ON core_health_state BEGIN SELECT RAISE(ABORT, 'disk I/O error'); END`)
	b.exec(`CREATE TRIGGER broken_insert BEFORE INSERT ON core_health_state BEGIN SELECT RAISE(ABORT, 'disk I/O error'); END`)
	for range 30 {
		b.now = b.now.Add(time.Minute)
		_ = b.engine.Pass(t.Context())
	}
	want(t, "calls", b.sink.took(), "direct failed; direct failed; direct failed; direct storage.failing")
}

func TestStalledChecksAreToldOnceAChannelTakesIt(t *testing.T) {
	b := ready(t)
	b.sink.took()
	b.sink.directFails = 2
	b.engine.Watch(t.Context(), 30)
	want(t, "calls", b.sink.took(), "direct failed; direct failed; direct checks.stalled")
}

// A database that refuses writes is told as that, not also as checks that stopped.
func TestABrokenDatabaseIsNotAlsoAStall(t *testing.T) {
	b := ready(t)
	b.sink.took()
	b.exec(`CREATE TRIGGER broken BEFORE UPDATE ON core_health_state BEGIN SELECT RAISE(ABORT, 'disk I/O error'); END`)
	var w health.Watching
	for range 30 {
		b.now = b.now.Add(time.Minute)
		_ = b.engine.Pass(t.Context())
		b.engine.Look(t.Context(), &w)
	}
	want(t, "calls", b.sink.took(), "direct storage.failing")
}

func TestALevelThatRisesAfterAPersonClosedItIsANewAlert(t *testing.T) {
	b := ready(t)
	b.problems = []health.Problem{{Code: "disk.low", Level: health.High}}
	b.minutes(12)
	b.sink.delivery["*"] = health.Delivery{State: health.SendDelivered, Closed: true}
	b.minutes(3)
	delete(b.sink.delivery, "*")
	b.sink.took()
	b.problems[0].Level = health.Critical
	b.minutes(3)
	want(t, "calls", b.sink.took(), "open disk.low  critical")
	want(t, "open", b.open(), "disk.low  critical")
}

// A level that swings after a person closed the alert is not news again: only a level above the highest one told is.
func TestAClosedAlertIsNotToldAgainWhenItsLevelSwings(t *testing.T) {
	b := ready(t)
	b.problems = []health.Problem{{Code: "disk.low", Level: health.Critical}}
	b.minutes(12)
	b.sink.delivery["*"] = health.Delivery{State: health.SendDelivered, Closed: true}
	b.minutes(3)
	delete(b.sink.delivery, "*")
	b.sink.took()
	for range 3 {
		b.problems[0].Level = health.High
		b.minutes(12)
		b.problems[0].Level = health.Critical
		b.minutes(3)
	}
	want(t, "calls", b.sink.took(), "")
	if b.rows() != 1 {
		t.Fatalf("rows = %d", b.rows())
	}
}

// A parent that is open and cannot be judged at the moment still explains its symptoms.
func TestAnOpenParentThatIsUnknownStillSilences(t *testing.T) {
	b := ready(t)
	feed := health.Problem{Code: "feed.failing", ObjectID: "epss", Level: health.Low}
	b.problems = []health.Problem{{Code: "internet.down"}}
	b.minutes(45)
	b.problems = []health.Problem{{Code: "internet.down", Unknown: true}, feed}
	b.minutes(45)
	want(t, "open", b.open(), "internet.down  high")
}

// A check that cannot read because of a failure that is already told, or because its module is off, is not told as well.
func TestACheckBehindABrokenParentIsNotAlsoUnknown(t *testing.T) {
	for _, parent := range []string{"host.unreachable", "module.start_failed"} {
		b := ready(t)
		silent := health.Check{Name: "logs/blind", Area: health.AreaLogs, Module: "logs", Codes: []health.Code{"backup.failed"},
			Needs: []health.Need{health.NeedHost},
			Run:   func(context.Context) ([]health.Problem, bool, error) { return nil, false, nil }}
		if err := b.reg.Add(silent); err != nil {
			t.Fatal(err)
		}
		if err := b.reg.Add(health.Check{Name: "core/parent", Area: health.AreaBox, Module: "core", Codes: []health.Code{health.Code(parent)},
			Run: func(context.Context) ([]health.Problem, bool, error) {
				return []health.Problem{{Code: health.Code(parent), ObjectID: "logs"}}, true, nil
			}}); err != nil {
			t.Fatal(err)
		}
		b.minutes(45)
		if got := b.open(); strings.Contains(got, "check.unknown") {
			t.Errorf("%s: open = %q", parent, got)
		}
	}
}

func TestACheckThatCannotReadHasAReadableName(t *testing.T) {
	b := ready(t)
	b.unknown = true
	b.minutes(32)
	list, _, err := health.List(t.Context(), b.db, health.Filter{State: "open"}, 0, 5)
	if err != nil || len(list) != 1 {
		t.Fatal(list, err)
	}
	want(t, "object", list[0].Object, "Logs: all")
}
