package logs

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"testing"
	"time"
)

// setPolicy saves how a source keeps its lines, past the validation (a test needs limits of kilobytes; 0 = no limit).
func (e *env) setPolicy(id string, save bool, hours int, limit int64) {
	e.t.Helper()
	var v any
	if limit > 0 {
		v = limit
	}
	if err := e.cfg.Write(e.t.Context(), func(tx *sql.Tx) error {
		for _, q := range []string{
			`UPDATE logs_sources SET save_lines = ?, keep_hours = ?, max_bytes = ? WHERE id = ?`,
			`UPDATE logs_other_sources SET save_lines = ?, keep_hours = ?, max_bytes = ? WHERE id = ?`,
		} {
			if _, err := tx.ExecContext(e.t.Context(), q, save, hours, v, id); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		e.t.Fatal(err)
	}
}

// kept is what the shared limit counts.
func (e *env) kept() int64 {
	e.t.Helper()
	n, err := keptBytes(e.t.Context(), e.vol.Reader())
	if err != nil {
		e.t.Fatal(err)
	}
	return n
}

func (e *env) linesOf(id string) int {
	e.t.Helper()
	return count(e.t, e.vol, `SELECT count(*) FROM logs_events WHERE source_id = ?`, id)
}

func (e *env) store(l []Line) IngestResult {
	e.t.Helper()
	r, err := e.svc.Ingest(e.t.Context(), l)
	if err != nil {
		e.t.Fatal(err)
	}
	return r
}

func (e *env) purge() PurgeResult {
	e.t.Helper()
	r, err := e.svc.Purge(e.t.Context())
	if err != nil {
		e.t.Fatal(err)
	}
	return r
}

// sizesAgree checks the counters of logs_source_size against the lines themselves.
func (e *env) sizesAgree() {
	e.t.Helper()
	if n := count(e.t, e.vol, `SELECT count(*) FROM (SELECT source_id, sum(octet_length(line)) b, count(*) n FROM logs_events GROUP BY 1) r
		LEFT JOIN logs_source_size z USING (source_id) WHERE z.bytes IS NOT r.b OR z.lines IS NOT r.n`); n != 0 {
		e.t.Fatalf("%d sources have a wrong size", n)
	}
}

// INV-4: each source has its own time.
func TestContract_INV4_EachSourceKeepsItsOwnTime(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	a, b := e.add("A", "192.168.10.1"), e.add("B", "192.168.10.2")
	e.setPolicy(a.ID, true, 24, 0)
	old := e.clock.Add(-20 * time.Hour)
	e.store(append(lines(a.ID, old, "a"), lines(b.ID, old, "b")...))
	e.advance(5 * time.Hour)
	if r := e.purge(); r.Expired != 1 || e.linesOf(a.ID) != 0 || e.linesOf(b.ID) != 1 {
		t.Fatalf("%+v, %d and %d lines", r, e.linesOf(a.ID), e.linesOf(b.ID))
	}
	e.sizesAgree()
}

// INV-4: a source over its own limit loses its own oldest lines, down to 90% of it; another source loses none, and Ingest wakes the purge.
func TestContract_INV4_ASourceOverItsLimitLosesItsOwnOldest(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	loud, quiet := e.add("LOUD", "192.168.10.1"), e.add("QUIET", "192.168.10.2")
	e.setPolicy(loud.ID, true, 720, 120_000) // 100 lines of 1,000 bytes and rowOverhead
	e.store(lines(quiet.ID, e.clock.Add(-time.Hour), "older than every loud line"))
	e.store(kb(loud.ID, e.clock.Add(-30*time.Minute), 90))
	if len(e.svc.kick) != 0 {
		t.Fatal("woken under the limit")
	}
	e.store(kb(loud.ID, *e.clock, 60))
	if len(e.svc.kick) != 1 {
		t.Fatal("a source over its limit did not wake the purge")
	}
	r := e.purge()
	if r.Full != 60 || r.Over != 0 || e.linesOf(loud.ID) != 90 || e.linesOf(quiet.ID) != 1 {
		t.Fatalf("%+v, %d and %d lines, want 90 (90%% of 100) and 1", r, e.linesOf(loud.ID), e.linesOf(quiet.ID))
	}
	if n := count(t, e.vol, `SELECT count(*) FROM logs_events WHERE source_id = ? AND ts = ?`, loud.ID, e.clock.UTC().Format("2006-01-02T15:04:05.000Z")); n != 60 {
		t.Fatalf("%d of the newest 60 lines are left", n)
	}
	e.sizesAgree()
}

// INV-4: past the shared limit the source that keeps the most pays, not the one with the oldest lines.
func TestContract_INV4_TheSharedLimitCutsTheLargestSource(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.svc.chunk = 50
	loud, quiet := e.add("LOUD", "192.168.10.1"), e.add("QUIET", "192.168.10.2")
	e.store(kb(quiet.ID, e.clock.Add(-10*24*time.Hour), 40))
	for range 4 {
		e.store(kb(loud.ID, *e.clock, 400))
	}
	e.limit(e.kept() * 3 / 4) // 1,640 lines of 1,200 bytes: down to 90% of 75% of them
	if r := e.purge(); r.Over != 533 || e.linesOf(quiet.ID) != 40 || e.linesOf(loud.ID) != 1067 {
		t.Fatalf("%+v, %d loud and %d quiet lines", r, e.linesOf(loud.ID), e.linesOf(quiet.ID))
	}
	e.sizesAgree()
}

// INV-4: however the lines of the sources are mixed in the file, the shared limit takes from the largest no more than what is over.
func TestContract_INV4_TheSharedLimitDoesNotOverCutMixedSources(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.svc.chunk = 500
	var ids []string
	for i := range 13 {
		ids = append(ids, e.add(fmt.Sprintf("S%d", i), fmt.Sprintf("192.168.10.%d", i+1)).ID)
	}
	text := strings.Repeat("x", 250)
	for range 12 {
		var batch []Line
		for i := range 500 { // the first source sends 40% of the lines, the others share the rest
			id := ids[0]
			if i%5 > 1 {
				id = ids[1+i%12]
			}
			batch = append(batch, Line{SourceID: id, At: *e.clock, Text: text})
		}
		e.store(batch)
	}
	before, all := e.linesOf(ids[0]), count(t, e.vol, `SELECT count(*) FROM logs_events`)
	e.limit(e.kept() * 99 / 100)
	r := e.purge()
	if want := all * 11 / 100; r.Over < want-20 || r.Over > want+20 || e.linesOf(ids[0]) != before-r.Over {
		t.Fatalf("%d of %d lines cut, want about %d, all of the largest source (%d of %d left)", r.Over, all, want, e.linesOf(ids[0]), before)
	}
	if r := e.purge(); r.Over != 0 {
		t.Fatalf("cut again: %+v", r)
	}
	e.sizesAgree()
}

// Lines of a source deleted before the update have no rules of their own: they keep the time the box had chosen.
func TestLinesOfASourceDeletedBeforeTheUpdateKeepTheOldRetention(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	if err := e.cfg.Write(t.Context(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(t.Context(), `UPDATE logs_retention SET days = 180`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	e.bulk("ls-gone", 1, e.clock.Add(-100*24*time.Hour))
	e.bulk("ls-gone", 1, e.clock.Add(-181*24*time.Hour))
	if r := e.purge(); r.Expired != 1 || e.linesOf("ls-gone") != 1 {
		t.Fatalf("%+v, %d lines left, want the 100-day-old one", r, e.linesOf("ls-gone"))
	}
}

// A source that does not save its lines keeps no copy of one either: no example of a new kind of line, and none from before.
func TestASourceThatDoesNotSaveKeepsNoSample(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	s := e.add("SRV", "192.168.10.1")
	samples := func() int {
		return count(t, e.vol, `SELECT count(*) FROM logs_signature_daily WHERE sample <> ''`)
	}
	e.store(lines(s.ID, *e.clock, "user alice opened report.docx"))
	if samples() != 1 {
		t.Fatal("no sample of a saved line")
	}
	e.setPolicy(s.ID, false, 720, 0)
	e.store(lines(s.ID, *e.clock, "disk 4 failed"))
	if samples() != 1 || count(t, e.vol, `SELECT count(*) FROM logs_signature_daily`) != 2 {
		t.Fatal("the text of a line that is not saved was kept")
	}
	e.advance(time.Minute)
	e.purge()
	if samples() != 0 {
		t.Fatal("the sample from before saving was turned off stays")
	}
}

// A source that does not save its lines is still read: counted, matched, handed on. Its stored lines stay until their time is up.
func TestASourceThatDoesNotSaveIsStillRead(t *testing.T) {
	t.Parallel()
	e, src, _, p := iocEnv(t)
	var handed int
	e.svc.cfg.Received = func(_ context.Context, l []StoredLine) { handed += len(l) }
	e.store(lines(src.ID, *e.clock, "stored before"))
	e.setPolicy(src.ID, false, 720, 0)
	r := e.store(lines(src.ID, *e.clock, traffic(lanDevice, badIP)))
	if r.Stored != 0 || r.Unsaved != 1 || r.Dropped != 0 || e.linesOf(src.ID) != 1 {
		t.Fatalf("%+v, %d lines", r, e.linesOf(src.ID))
	}
	if h, _ := p.counts(); h != 1 || handed != 2 || hitCount(t, e) != 1 {
		t.Fatalf("%d hits announced, %d stored, %d lines handed on", h, hitCount(t, e), handed)
	}
	if n := count(t, e.vol, `SELECT sum(lines) FROM logs_source_buckets WHERE source_id = ?`, src.ID); n != 2 {
		t.Fatalf("%d lines counted, want 2", n)
	}
	e.purge()
	if e.linesOf(src.ID) != 1 {
		t.Fatal("turning saving off deleted a line whose time is not up")
	}
}

// After the migration, or lines written by an older binary, the sizes are empty or wrong: the purge puts them right.
func TestThePurgeSettlesTheSizesOfTheSources(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	a, b := e.add("A", "192.168.10.1"), e.add("B", "192.168.10.2")
	e.store(append(kb(a.ID, *e.clock, 30), kb(b.ID, *e.clock, 10)...))
	if err := e.vol.Write(t.Context(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(t.Context(), `DELETE FROM logs_source_size`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	e.svc.afterCount = func() { // a batch that arrives while the lines are counted is not lost and not counted twice
		e.svc.afterCount = nil
		e.store(lines(b.ID, *e.clock, "arrived meanwhile"))
	}
	e.purge()
	if n := count(t, e.vol, `SELECT sum(bytes) FROM logs_source_size`); n != count(t, e.vol, `SELECT sum(octet_length(line)) FROM logs_events`) || n != count(t, e.vol, `SELECT line_bytes FROM logs_volume`) {
		t.Fatalf("%d bytes counted", n)
	}
	if n := count(t, e.vol, `SELECT lines FROM logs_source_size WHERE source_id = ?`, b.ID); n != 11 {
		t.Fatalf("%d lines of B, want 11", n)
	}
	e.svc.afterCount = func() { t.Error("counted again though the sizes agree") }
	e.purge()
}

// The rules of a deleted source go with its last line.
func TestADeletedSourceKeepsItsRulesWhileItHasLines(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	s := e.add("FW", "192.168.10.1")
	e.setPolicy(s.ID, true, 24, 0)
	e.store(lines(s.ID, *e.clock, "x"))
	if err := e.svc.DeleteSource(t.Context(), "a@x", s.ID); err != nil {
		t.Fatal(err)
	}
	e.purge()
	if e.linesOf(s.ID) != 1 || count(t, e.cfg, `SELECT count(*) FROM logs_other_sources WHERE id = ?`, s.ID) != 1 {
		t.Fatal("the line or its rules went too early")
	}
	if _, err := e.svc.SetPolicy(t.Context(), "a@x", s.ID, Policy{SaveLines: true, KeepHours: 24}); code(err) != "not_found" {
		t.Fatalf("a deleted source can be changed: %v", err)
	}
	e.advance(25 * time.Hour)
	e.purge()
	if e.linesOf(s.ID) != 0 || count(t, e.cfg, `SELECT count(*) FROM logs_other_sources WHERE id = ?`, s.ID) != 0 {
		t.Fatal("the line or its rules stayed after 24 hours")
	}
}

// INV-2: the mirror port's metadata is stored only once an administrator turned that on, as lines anyone can search, once each even when
// the batch comes again.
func TestContract_INV2_MirrorLinesAreSavedOnlyWhenTurnedOn(t *testing.T) {
	t.Parallel()
	e, f, _ := mirrorEnv(t)
	batch := []MirrorItem{mi("dns", lanDevice, "example.com"), mi("sni", lanDevice, "example.com"), mi("http", lanDevice, "example.org"), mi("flow", lanDevice, "1.1.1.1"), mi("dns", lanDevice, "example.com")}
	for i := range batch {
		batch[i].At = *e.clock
	}
	if err := e.svc.MatchMirror(t.Context(), batch); err != nil {
		t.Fatal(err)
	}
	if e.linesOf(MirrorSourceID) != 0 {
		t.Fatal("stored while saving is off")
	}
	if _, err := e.svc.SetPolicy(t.Context(), "a@x", MirrorSourceID, Policy{SaveLines: true, KeepHours: 24}); err != nil {
		t.Fatal(err)
	}
	f.err = fmt.Errorf("busy")
	for range 2 { // not matched in full: the sensor sends the batch again
		if err := e.svc.MatchMirror(t.Context(), batch); err != ErrMirrorIncomplete { //nolint:errorlint // the sentinel itself
			t.Fatalf("err = %v", err)
		}
	}
	f.err = nil
	if err := e.svc.MatchMirror(t.Context(), batch); err != nil {
		t.Fatal(err)
	}
	v, err := e.svc.Events(t.Context(), EventQuery{Window: "1h", Source: MirrorSourceID})
	if err != nil || v.Total != 4 {
		t.Fatalf("%d lines %v, want 4", v.Total, err)
	}
	var got []string
	for _, ev := range v.Events {
		got = append(got, ev.Message)
		if ev.SourceName != "Mirror port (SPAN)" || ev.Message != ev.Line {
			t.Fatalf("%+v", ev)
		}
	}
	all := strings.Join(got, "\n")
	for _, want := range []string{" looked up example.com", " opened a TLS connection to example.com", " sent a web request to example.org", " connected to 1.1.1.1"} {
		if !strings.Contains(all, lanDevice+want) {
			t.Fatalf("no %q in\n%s", want, all)
		}
	}
	e.sizesAgree()
	e.advance(25 * time.Hour)
	if r := e.purge(); r.Expired != 4 {
		t.Fatalf("%+v, want the 4 lines past 24 hours", r)
	}
}

// The automatic shared limit is 70% of what the logs use and what is free, unless the disk floor allows less or a lower one is chosen.
func TestTheAutomaticSharedLimit(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	at := func(free, total int64) SourcesView {
		t.Helper()
		e.svc.disk = func(string) (int64, int64, error) { return free, total, nil }
		e.limit(0)
		v, err := e.svc.Sources(t.Context())
		if err != nil || v.SharedBytes == nil || v.AutoBytes == nil {
			t.Fatalf("%+v %v", v, err)
		}
		return v
	}
	near := func(got, want int64) bool { return got >= want-1_000_000 && got <= want+1_000_000 } // the small file itself
	if v := at(80e9, 124e9); !near(*v.SharedBytes, 56e9) || *v.SharedBytes != *v.AutoBytes {
		t.Fatalf("shared %d, want 70%% of 80 GB", *v.SharedBytes)
	}
	if v := at(8e9, 50e9); !near(*v.SharedBytes, 3e9) { // the floor of 5 GB leaves 3 GB, less than 5.6
		t.Fatalf("shared %d, want 3 GB", *v.SharedBytes)
	}
	at(80e9, 124e9)
	two := int64(2e9)
	if _, err := e.svc.SetStorageLimit(t.Context(), "a@x", &two); err != nil {
		t.Fatal(err)
	}
	if v, err := e.svc.Sources(t.Context()); err != nil || *v.SharedBytes != two || !near(*v.AutoBytes, 56e9) {
		t.Fatalf("shared %d auto %d %v", *v.SharedBytes, *v.AutoBytes, err)
	}
	more := int64(90e9) // a limit over the automatic one does not raise it
	if _, err := e.svc.SetStorageLimit(t.Context(), "a@x", &more); err != nil {
		t.Fatal(err)
	}
	if v, err := e.svc.Sources(t.Context()); err != nil || !near(*v.SharedBytes, 56e9) {
		t.Fatalf("shared %d %v", *v.SharedBytes, err)
	}
}

// The mirror port is in the sources answer with its settings when a card is set as one.
func TestSourcesCarryTheMirrorPort(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	if v, err := e.svc.Sources(t.Context()); err != nil || v.Mirror != nil {
		t.Fatalf("%+v %v", v.Mirror, err)
	}
	e.svc.cfg.Mirror = func(context.Context) (*MirrorPort, error) {
		return &MirrorPort{Iface: "enp1s0", Receiving: true, PacketsPS: 900, LastPacket: *e.clock}, nil
	}
	v, err := e.svc.Sources(t.Context())
	if err != nil || v.Mirror == nil || v.Mirror.State != "receiving" || v.Mirror.SaveLines || v.Mirror.KeepHours != 168 || v.Mirror.PacketsPerS != 900 {
		t.Fatalf("%+v %v", v.Mirror, err)
	}
}
