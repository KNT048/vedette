package logs

import (
	"context"
	"database/sql"
	"log/slog"
	"net"
	"runtime"
	"testing"
	"time"

	"github.com/knt048/vedette/core/health"
	"github.com/knt048/vedette/modules/logs/listen"
)

// listening pretends the listener has been up since upFor ago, with its sockets not opened (no error either).
func (e *env) listening(upFor time.Duration) {
	e.t.Helper()
	srv, err := listen.New(listen.Config{Ports: []int{5514}, Sink: e.svc.sink, Log: slog.New(slog.DiscardHandler), Now: e.svc.now})
	if err != nil {
		e.t.Fatal(err)
	}
	e.svc.listening.Store(srv)
	e.svc.listenSince.Store(e.clock.Add(-upFor).UnixNano())
}

// found are the problems of a check by code; "?" marks one left unknown.
func found(t *testing.T, run func(context.Context) ([]health.Problem, bool, error)) map[string]health.Level {
	t.Helper()
	problems, known, err := run(t.Context())
	if err != nil || !known {
		t.Fatalf("known %v, err %v", known, err)
	}
	out := map[string]health.Level{}
	for _, p := range problems {
		key := string(p.Code) + " " + p.ObjectID
		if p.Unknown {
			key = "?" + key
		}
		out[key] = p.Level
	}
	return out
}

func (e *env) age(source string, d time.Duration) {
	e.t.Helper()
	if err := e.cfg.Write(e.t.Context(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(e.t.Context(), `UPDATE logs_sources SET created_at = ? WHERE id = ?`, e.clock.Add(-d).UTC().Format("2006-01-02T15:04:05.000Z"), source)
		return err
	}); err != nil {
		e.t.Fatal(err)
	}
}

// hourly ingests one line an hour for the source over the last hours, ending at the clock's time.
func (e *env) hourly(source string, hours int) {
	e.t.Helper()
	end := *e.clock
	for i := hours - 1; i >= 0; i-- {
		*e.clock = end.Add(-time.Duration(i) * time.Hour)
		if _, err := e.svc.Ingest(e.t.Context(), []Line{{SourceID: source, At: *e.clock, Text: "a line"}}); err != nil {
			e.t.Fatal(err)
		}
	}
}

func TestASteadySourceGoesSilent(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	fw := e.add("FW", "192.168.10.1")
	e.age(fw.ID, 30*24*time.Hour)
	e.hourly(fw.ID, 48)
	e.listening(30 * 24 * time.Hour)
	key := "logs.source_silent " + fw.ID
	e.advance(59 * time.Minute)
	if got := found(t, e.svc.checkSources); len(got) != 0 {
		t.Fatalf("within the hour: %v", got)
	}
	e.advance(2 * time.Minute)
	if got := found(t, e.svc.checkSources); got[key] != health.High {
		t.Fatalf("an hour silent: %v, want high", got)
	}
	// Still the same problem hours and days later: the history before the last line is what says it was steady.
	for _, d := range []time.Duration{10 * time.Hour, 40 * time.Hour, 60 * time.Hour} {
		e.advance(d)
		if _, err := e.svc.Purge(t.Context()); err != nil {
			t.Fatal(err)
		}
		if got := found(t, e.svc.checkSources); got[key] != health.High {
			t.Fatalf("after %s more: %v", d, got)
		}
	}
}

// A source that is not steady (PCs off at night, a switch that rarely logs) is told after three days, not after a night.
func TestAQuietNightIsNotSilence(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	src := e.add("FW", "192.168.10.1")
	e.age(src.ID, 30*24*time.Hour)
	e.hourly(src.ID, 8) // one working day
	e.listening(30 * 24 * time.Hour)
	e.advance(14 * time.Hour)
	if got := found(t, e.svc.checkSources); len(got) != 0 {
		t.Fatalf("overnight: %v", got)
	}
	e.advance(59 * time.Hour)
	if got := found(t, e.svc.checkSources); len(got) != 1 {
		t.Fatalf("after 73 hours: %v", got)
	}
}

// A box that was off has heard nobody: until it listened for a while the silence is not known.
func TestSilenceAfterARestartWaits(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	fw := e.add("FW", "192.168.10.1")
	e.age(fw.ID, 30*24*time.Hour)
	e.hourly(fw.ID, 48)
	e.advance(10 * time.Hour)
	e.listening(5 * time.Minute)
	if got := found(t, e.svc.checkSources); len(got) != 1 || got["?logs.source_silent "+fw.ID] != "" {
		t.Fatalf("just started: %v, want unknown", got)
	}
	e.svc.listening.Store(nil)
	if _, known, _ := e.svc.checkSources(t.Context()); known {
		t.Fatal("known with no listener")
	}
}

func TestANewSourceThatNeverSent(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	src := e.add("FW", "192.168.10.1")
	e.listening(30 * 24 * time.Hour)
	e.advance(23 * time.Hour)
	if got := found(t, e.svc.checkSources); len(got) != 0 {
		t.Fatalf("first day: %v", got)
	}
	e.advance(2 * time.Hour)
	if got := found(t, e.svc.checkSources); got["logs.source_never_sent "+src.ID] != "" || len(got) != 1 {
		t.Fatalf("after a day: %v", got)
	}
	if r, err := e.svc.sourceEnded(t.Context(), "logs.source_never_sent", src.ID); err != nil || r != health.EndRecovered {
		t.Fatal(r, err)
	}
	if err := e.svc.DeleteSource(t.Context(), "admin@acme.example", src.ID); err != nil {
		t.Fatal(err)
	}
	if r, err := e.svc.sourceEnded(t.Context(), "logs.source_never_sent", src.ID); err != nil || r != health.EndRemoved {
		t.Fatal(r, err)
	}
}

func TestAPortThatCannotBeOpenedIsReported(t *testing.T) {
	t.Parallel()
	taken, err := (&net.ListenConfig{}).ListenPacket(t.Context(), "udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = taken.Close() }()
	port := taken.LocalAddr().(*net.UDPAddr).Port
	srv, err := listen.New(listen.Config{Host: "127.0.0.1", Log: slog.New(slog.DiscardHandler), Ports: []int{port}, Sink: func(context.Context, []listen.Line) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	done := make(chan error, 1)
	go func() { done <- srv.Run(ctx) }()
	for srv.Status().UDPErr == "" && ctx.Err() == nil {
		runtime.Gosched()
	}
	s := &Service{}
	s.listening.Store(srv)
	got := found(t, s.checkListener)
	cancel()
	if err := <-done; err != nil {
		t.Log(err) // the end of a cancelled run
	}
	if _, ok := got["logs.listener_down udp"]; !ok || len(got) != 1 {
		t.Fatalf("%v, want the UDP port", got)
	}
}

func TestDroppedThreatAndSiemChecks(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	feeds := &fakeFeeds{}
	e.svc.cfg.Feeds = feeds
	e.svc.iocWorked.Store(true)
	if got := found(t, e.svc.checkThreatMatch); len(got) != 0 {
		t.Fatal(got)
	}
	e.svc.noteLookupFailure(t.Context(), context.DeadlineExceeded)
	if got := found(t, e.svc.checkThreatMatch); len(got) != 1 {
		t.Fatal(got)
	}
	// No line since: the check asks the lists itself, and what it finds is the answer.
	e.advance(2 * time.Hour)
	feeds.err = context.DeadlineExceeded
	if got := found(t, e.svc.checkThreatMatch); len(got) != 1 || got["logs.threat_match_off "] != "" {
		t.Fatalf("still failing: %v", got)
	}
	feeds.err = nil
	e.advance(2 * time.Hour)
	if got := found(t, e.svc.checkThreatMatch); len(got) != 0 {
		t.Fatalf("it answers again: %v", got)
	}
	e.listening(time.Hour)
	if got := found(t, e.svc.checkDropped); len(got) != 0 {
		t.Fatal(got)
	}
	// SIEM off is nothing; on and failing is told; a delivery ends it.
	if got := found(t, e.svc.checkSiem); len(got) != 0 {
		t.Fatal(got)
	}
	if err := e.cfg.Write(t.Context(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(t.Context(), `UPDATE logs_siem SET enabled = 1, host = 'siem.acme.example' WHERE id = 1`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if got := found(t, e.svc.checkSiem); got["?siem.not_delivering "] != "" || len(got) != 1 {
		t.Fatalf("nothing sent since the start: %v", got)
	}
	e.svc.noteSiem("Could not connect.")
	if got := found(t, e.svc.checkSiem); len(got) != 1 || got["siem.not_delivering "] != "" {
		t.Fatal(got)
	}
	e.svc.noteSiem("")
	if got := found(t, e.svc.checkSiem); len(got) != 0 {
		t.Fatal(got)
	}
}

func TestLogsChecksRegister(t *testing.T) {
	t.Parallel()
	reg := health.NewRegistry()
	for _, c := range newEnv(t).svc.HealthChecks() {
		if err := reg.Add(c); err != nil {
			t.Fatal(err)
		}
	}
}

// A listener that just started has seen no drop and no lookup: that says nothing yet.
func TestDropsAndThreatMatchingAreNotJudgedRightAfterAStart(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.svc.cfg.Feeds = &fakeFeeds{err: ErrFeedsOff} // no answer either way
	e.listening(time.Second)
	if got := found(t, e.svc.checkDropped); len(got) != 1 || got["?logs.lines_dropped "] != "" {
		t.Fatalf("dropped: %v", got)
	}
	if got := found(t, e.svc.checkThreatMatch); len(got) != 0 {
		t.Fatalf("threat feeds off is not a failure: %v", got)
	}
}

// A gap in the history (the box was off) does not make a chatty source one that is waited on for three days.
func TestAGapDoesNotHideASteadySource(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	fw := e.add("FW", "192.168.10.1")
	e.age(fw.ID, 30*24*time.Hour)
	e.hourly(fw.ID, 48)
	e.advance(10 * time.Hour) // off
	e.hourly(fw.ID, 1)
	e.advance(2 * time.Hour)
	e.hourly(fw.ID, 3)
	e.listening(30 * 24 * time.Hour)
	e.advance(2 * time.Hour)
	if got := found(t, e.svc.checkSources); got["logs.source_silent "+fw.ID] != health.High {
		t.Fatalf("silent after a gap: %v", got)
	}
}

// A source added today that sent every hour since is already a steady one.
func TestANewSourceThatSendsAllTheTimeIsSteady(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	fw := e.add("FW", "192.168.10.1")
	e.age(fw.ID, 30*time.Hour)
	e.hourly(fw.ID, 21)
	e.listening(30 * 24 * time.Hour)
	e.advance(2 * time.Hour)
	if got := found(t, e.svc.checkSources); got["logs.source_silent "+fw.ID] != health.High {
		t.Fatalf("a new source gone silent: %v", got)
	}
}

// Pruning the counters does not take back that a source was steady: a silent firewall stays reported.
func TestPruningDoesNotEndTheReportOfASilentSource(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	fw := e.add("FW", "192.168.10.1")
	e.age(fw.ID, 30*24*time.Hour)
	e.hourly(fw.ID, 48)
	e.advance(10 * time.Hour) // off
	e.hourly(fw.ID, 1)
	e.advance(2 * time.Hour)
	e.hourly(fw.ID, 3)
	e.listening(30 * 24 * time.Hour)
	key := "logs.source_silent " + fw.ID
	for h := 2; h <= 90; h += 2 {
		e.advance(2 * time.Hour)
		if _, err := e.svc.Purge(t.Context()); err != nil {
			t.Fatal(err)
		}
		if got := found(t, e.svc.checkSources); got[key] != health.High {
			t.Fatalf("%d hours silent: %v", h, got)
		}
	}
}

// A new office server that is switched off every night is never called steady.
func TestANewSourceThatIsOffAtNightIsNotSteady(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	src := e.add("FW", "192.168.10.1")
	e.age(src.ID, 14*time.Hour)
	e.hourly(src.ID, 13)
	e.listening(30 * 24 * time.Hour)
	e.advance(8 * time.Hour)
	if got := found(t, e.svc.checkSources); len(got) != 0 {
		t.Fatalf("the first night: %v", got)
	}
}

// After a restart a quiet box sends the SIEM nothing: one record after an hour says whether it takes them.
func TestAQuietBoxAsksTheSIEMOnce(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	if err := e.cfg.Write(t.Context(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(t.Context(), `UPDATE logs_siem SET enabled = 1, host = 'siem.acme.example' WHERE id = 1`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	cfg := siemRow{SiemView: SiemView{Enabled: true, Format: "cef", Host: "127.0.0.1", Port: 1, Proto: "tcp"}} // nothing listens
	began := e.svc.now()
	e.svc.proveSiem(t.Context(), cfg, began)
	if got := found(t, e.svc.checkSiem); got["?siem.not_delivering "] != "" || len(got) != 1 {
		t.Fatalf("before the hour: %v", got)
	}
	e.advance(siemProveAfter)
	e.svc.proveSiem(t.Context(), cfg, began)
	got := found(t, e.svc.checkSiem)
	if _, told := got["siem.not_delivering "]; !told || len(got) != 1 {
		t.Fatalf("after it: %v", got)
	}
}

// Lines deleted early lead to the retention settings, where the limit is lowered.
func TestLinesDeletedEarlyLeadToRetention(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	if err := e.vol.Write(t.Context(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(t.Context(), `UPDATE logs_volume SET disk_alerted_at = '2026-12-01T00:00:00.000Z' WHERE id = 1`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	p, _, err := e.svc.checkStorage(t.Context())
	if err != nil || len(p) != 1 || p[0].Code != "logs.deleted_early" || p[0].Link != RetentionLink {
		t.Fatalf("%+v, %v", p, err)
	}
}
