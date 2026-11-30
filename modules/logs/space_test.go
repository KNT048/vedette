package logs

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/core/store/storetest"
	"github.com/knt048/vedette/modules/core"
)

// fakeDisk is a filesystem of 50 GB (floor 5 GB) on which logs.db may take room bytes before the floor: the free space follows the
// file, as on a real disk.
type fakeDisk struct {
	mu    sync.Mutex
	vol   *store.DB
	room  int64
	reads int
}

func (d *fakeDisk) set(room int64) { d.mu.Lock(); d.room = room; d.mu.Unlock() }

func (d *fakeDisk) read(string) (free, total int64, err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.reads++
	p, err := measure(context.Background(), d.vol.Reader())
	if err != nil {
		return 0, 0, err
	}
	return floorMin + d.room - p.file, 50_000_000_000, nil
}

// alerts counts the notices a service sends.
type alerts struct {
	mu    sync.Mutex
	texts []string
}

func (a *alerts) send(_ context.Context, id, title, text string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.texts = append(a.texts, id+"|"+title+"|"+text)
	return nil
}

func (a *alerts) n() int { a.mu.Lock(); defer a.mu.Unlock(); return len(a.texts) }

// Lowering the storage limit deletes the oldest lines until the pages logs.db uses are at most 90% of it, keeps the newest, and
// records that the limit cut them.
func TestLoweringTheLimitPurgesToNinetyPercentAndKeepsTheNewest(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	s := e.add("FW", "192.168.10.1")
	for i := range 4 {
		if _, err := e.svc.Ingest(t.Context(), kb(s.ID, e.clock.Add(time.Duration(i)*time.Minute), 200)); err != nil {
			t.Fatal(err)
		}
	}
	newest := count(t, e.vol, `SELECT max(id) FROM logs_events`)
	limit := e.used() / 2
	e.limit(limit)
	e.svc.chunk = 50
	res, err := e.svc.Purge(t.Context())
	if err != nil || res.Over == 0 || res.Expired != 0 {
		t.Fatalf("%+v %v", res, err)
	}
	if used := e.used(); used > limit-limit/10 {
		t.Fatalf("%d bytes used, want at most %d", used, limit-limit/10)
	}
	if got := count(t, e.vol, `SELECT max(id) FROM logs_events`); got != newest {
		t.Fatalf("the newest line %d is gone (max id %d)", newest, got)
	}
	if count(t, e.vol, `SELECT count(*) FROM logs_events`) != newest-res.Over {
		t.Fatal("lines other than the oldest were deleted")
	}
	v, err := e.svc.Sources(t.Context())
	if err != nil || v.SpaceCut == nil || v.SpaceCut.By != "limit" || !v.SpaceCut.At.Equal(e.clock.UTC()) {
		t.Fatalf("space_cut = %+v %v, want by the limit now", v.SpaceCut, err)
	}
	var detail string
	if err := e.cfg.Reader().QueryRowContext(t.Context(), `SELECT detail FROM core_audit WHERE action = 'logs.purge'`).Scan(&detail); err != nil || !strings.Contains(detail, "by the storage limit") {
		t.Fatalf("the purge's audit must say the storage limit bounded it: %q %v", detail, err)
	}
}

// With no limit, the disk floor still holds: past the room the disk leaves, the oldest lines go, and the administrators get one alert
// for the shortage, not one per pass and not one more after a restart. Once a pass finds the floor no longer holding the logs down, the
// mark is cleared and the next shortage is told again.
func TestNoLimitPurgesToTheDiskFloorAndAlertsOnce(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	s := e.add("FW", "192.168.10.1")
	if _, err := e.svc.SetStorageLimit(t.Context(), "admin@acme.example", nil); err != nil {
		t.Fatal(err)
	}
	disk := &fakeDisk{vol: e.vol}
	sent := &alerts{}
	e.svc.disk, e.svc.cfg.Alert = disk.read, sent.send
	fill := func(svc *Service) {
		t.Helper()
		for range 3 {
			if _, err := svc.Ingest(t.Context(), kb(s.ID, *e.clock, 200)); err != nil {
				t.Fatal(err)
			}
		}
	}
	fill(e.svc)
	room := e.used() * 7 / 10
	disk.set(room)
	res, err := e.svc.Purge(t.Context())
	if err != nil || res.Over == 0 {
		t.Fatalf("%+v %v, want lines deleted for the disk", res, err)
	}
	if used := e.used(); used > room-room/10 {
		t.Fatalf("%d bytes used, want at most %d (90%% of the room)", used, room-room/10)
	}
	if sent.n() != 1 || !strings.Contains(sent.texts[0], "to keep 5 GB free") || !strings.Contains(sent.texts[0], "Logs, Retention") {
		t.Fatalf("alerts %q, want one that says the floor and where to change the limit", sent.texts)
	}
	v, _ := e.svc.Sources(t.Context())
	if v.SpaceCut == nil || v.SpaceCut.By != "disk" {
		t.Fatalf("space_cut = %+v, want by the disk", v.SpaceCut)
	}

	fill(e.svc) // a second pass, still short of disk
	if res, err := e.svc.Purge(t.Context()); err != nil || res.Over == 0 || sent.n() != 1 {
		t.Fatalf("%+v %v; %d alerts, want still 1", res, err, sent.n())
	}
	// A restart: a new service on the same databases knows the administrators were told.
	again, err := NewService(Config{Config: e.cfg, Volume: e.vol, Audit: audit.New(func() time.Time { return *e.clock }), Log: slog.New(slog.DiscardHandler), Clock: func() time.Time { return *e.clock }, Alert: sent.send})
	if err != nil {
		t.Fatal(err)
	}
	again.disk = disk.read
	fill(again)
	if res, err := again.Purge(t.Context()); err != nil || res.Over == 0 || sent.n() != 1 {
		t.Fatalf("after a restart: %+v %v; %d alerts, want still 1", res, err, sent.n())
	}

	disk.set(room * 10) // space was freed: the floor no longer holds the logs down
	if res, err := again.Purge(t.Context()); err != nil || res.Over != 0 {
		t.Fatalf("%+v %v", res, err)
	}
	if count(t, e.vol, `SELECT count(*) FROM logs_volume WHERE disk_alerted_at IS NULL`) != 1 {
		t.Fatal("the alert mark was not cleared once the disk had room")
	}
	disk.set(room)
	fill(again)
	if res, err := again.Purge(t.Context()); err != nil || res.Over == 0 || sent.n() != 2 {
		t.Fatalf("a new shortage: %+v %v; %d alerts, want 2", res, err, sent.n())
	}
}

// A storage limit the disk room is under does not stop the floor: the bound is the lower of the two, and the audit says which.
func TestTheDiskFloorBoundsALimitTheDiskCannotHold(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	s := e.add("FW", "192.168.10.1")
	if _, err := e.svc.Ingest(t.Context(), kb(s.ID, *e.clock, 300)); err != nil {
		t.Fatal(err)
	}
	disk := &fakeDisk{vol: e.vol}
	e.svc.disk = disk.read
	disk.set(e.used() / 2) // the default limit, 4 GB, is far above
	if res, err := e.svc.Purge(t.Context()); err != nil || res.Over == 0 {
		t.Fatalf("%+v %v", res, err)
	}
	var detail string
	if err := e.cfg.Reader().QueryRowContext(t.Context(), `SELECT detail FROM core_audit WHERE action = 'logs.purge_started'`).Scan(&detail); err != nil || !strings.Contains(detail, "by the disk floor (5000000000 bytes left free)") {
		t.Fatalf("started row %q %v, want the disk floor named", detail, err)
	}
}

// After a batch, Ingest checks the pages against the cached bound and reads the disk at most every 30 seconds; it wakes the purge
// when the disk room is passed, with no limit set.
func TestIngestKicksOnTheDiskRoomAndReadsTheDiskSparingly(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	s := e.add("FW", "192.168.10.1")
	e.limit(0)
	disk := &fakeDisk{vol: e.vol}
	e.svc.disk = disk.read
	disk.set(e.used() + 1_000_000)
	for range 3 {
		if _, err := e.svc.Ingest(t.Context(), kb(s.ID, *e.clock, 10)); err != nil {
			t.Fatal(err)
		}
	}
	if len(e.svc.kick) != 0 || disk.reads != 1 {
		t.Fatalf("%d kicks, %d disk reads; want none and one", len(e.svc.kick), disk.reads)
	}
	disk.set(0) // the disk filled up: seen at the next reading, 30 seconds on
	if _, err := e.svc.Ingest(t.Context(), kb(s.ID, *e.clock, 10)); err != nil {
		t.Fatal(err)
	}
	if len(e.svc.kick) != 0 {
		t.Fatal("the disk was read again before 30 seconds")
	}
	e.advance(diskReadEvery)
	if _, err := e.svc.Ingest(t.Context(), kb(s.ID, *e.clock, 10)); err != nil {
		t.Fatal(err)
	}
	if len(e.svc.kick) != 1 || disk.reads != 2 {
		t.Fatalf("%d kicks, %d disk reads; want one kick after the second reading", len(e.svc.kick), disk.reads)
	}
}

// The storage limit is null or 1 GB to 100,000 GB, saved with its audit row in the same transaction; a save wakes the purge.
func TestStorageLimitIsValidatedAndAudited(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	if m, err := e.svc.StorageLimit(t.Context()); err != nil || m == nil || *m != DefaultMaxBytes {
		t.Fatalf("default %v %v, want 4 GB", m, err)
	}
	for _, n := range []int64{0, -1, 999_999_999, 100_000_000_000_001} {
		if _, err := e.svc.SetStorageLimit(t.Context(), "admin@acme.example", &n); code(err) != "bad_storage_limit" {
			t.Fatalf("%d: %v, want bad_storage_limit", n, err)
		}
	}
	if count(t, e.cfg, `SELECT count(*) FROM core_audit WHERE action = 'logs.storage_limit'`) != 0 || len(e.svc.kick) != 0 {
		t.Fatal("a refused limit was saved or woke the purge")
	}
	two := int64(2_000_000_000)
	if got, err := e.svc.SetStorageLimit(t.Context(), "admin@acme.example", &two); err != nil || got == nil || *got != two {
		t.Fatalf("2 GB: %v %v", got, err)
	}
	if len(e.svc.kick) != 1 {
		t.Fatal("a new limit did not wake the purge")
	}
	if got, err := e.svc.SetStorageLimit(t.Context(), "admin@acme.example", nil); err != nil || got != nil {
		t.Fatalf("no limit: %v %v", got, err)
	}
	if m, err := e.svc.StorageLimit(t.Context()); err != nil || m != nil {
		t.Fatalf("read back %v %v, want no limit", m, err)
	}
	rows, err := e.cfg.Reader().QueryContext(t.Context(), `SELECT user, detail FROM core_audit WHERE action = 'logs.storage_limit' ORDER BY rowid`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var got []string
	for rows.Next() {
		var u, d string
		if err := rows.Scan(&u, &d); err != nil {
			t.Fatal(err)
		}
		got = append(got, u+": "+d)
	}
	if strings.Join(got, "; ") != "admin@acme.example: 2 GB; admin@acme.example: no limit" {
		t.Fatalf("audit rows %q", got)
	}
}

// Over HTTP the limits of contract.ts are refused by the generated validator (400 invalid), null and a size are saved, and only an
// admin may change it.
func TestStorageLimitOverHTTP(t *testing.T) {
	t.Parallel()
	e := newHTTPEnv(t)
	e.gate.Set("logs", true)
	for _, body := range []string{`{"max_bytes":0}`, `{"max_bytes":999999999}`, `{"max_bytes":100000000000001}`, `{"max_bytes":-1}`, `{}`} {
		if code, b := e.call("PUT", "/logs/storage-limit", "admin", body); code != 400 {
			t.Fatalf("%s: %d %v, want 400", body, code, b)
		}
	}
	if code, b := e.call("PUT", "/logs/storage-limit", "admin", `{"max_bytes":8000000000}`); code != 200 || b["max_bytes"] != float64(8e9) {
		t.Fatalf("8 GB: %d %v", code, b)
	}
	if code, b := e.call("PUT", "/logs/storage-limit", "admin", `{"max_bytes":null}`); code != 200 || b["max_bytes"] != nil {
		t.Fatalf("no limit: %d %v", code, b)
	}
	if code, _ := e.call("PUT", "/logs/storage-limit", "operator", `{"max_bytes":null}`); code != 403 {
		t.Fatalf("an operator: %d, want 403", code)
	}
	code, b := e.call("GET", "/logs/sources", "viewer", "")
	if _, ok := b["max_bytes"]; code != 200 || !ok || b["max_bytes"] != nil {
		t.Fatalf("sources: %d max_bytes=%v", code, b["max_bytes"])
	}
}

// A box made before the setting existed gets 4 GB when it migrates.
func TestTheConfigMigrationGivesAnExistingBox4GB(t *testing.T) {
	t.Parallel()
	db := storetest.New(t)
	if err := store.Migrate(t.Context(), db, "core", core.Migrations); err != nil {
		t.Fatal(err)
	}
	if err := store.MigrateTo(t.Context(), db, "logs", ConfigMigrations, 1); err != nil {
		t.Fatal(err)
	}
	if err := db.Write(t.Context(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(t.Context(), `UPDATE logs_retention SET days = 90`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.Migrate(t.Context(), db, "logs", ConfigMigrations); err != nil {
		t.Fatal(err)
	}
	if got := count(t, db, `SELECT max_bytes FROM logs_retention WHERE days = 90`); got != DefaultMaxBytes {
		t.Fatalf("max_bytes = %d, want 4,000,000,000", got)
	}
}

// newIncrementalEnv is newEnv on a logs.db file made by OpenIncremental, as cmd/vedette opens it.
func newIncrementalEnv(t *testing.T) *env {
	t.Helper()
	cfg := storetest.Migrated(t, storetest.Migration{Module: "core", FS: core.Migrations}, storetest.Migration{Module: "logs", FS: ConfigMigrations})
	vol, err := store.OpenIncremental(t.Context(), filepath.Join(t.TempDir(), "logs.db"), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = vol.Close() })
	if err := store.Migrate(t.Context(), vol, "logs", VolumeMigrations); err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, cfg: cfg, vol: vol, clock: new(time.Time)}
	*e.clock = t0
	if e.svc, err = NewService(Config{Config: cfg, Volume: vol, Audit: audit.New(func() time.Time { return *e.clock }), Log: slog.New(slog.DiscardHandler), Clock: func() time.Time { return *e.clock }}); err != nil {
		t.Fatal(err)
	}
	return e
}

// fileBytes is the size of logs.db in pages (in use or free), in bytes.
func (e *env) fileBytes() int64 {
	e.t.Helper()
	p, err := measure(e.t.Context(), e.vol.Reader())
	if err != nil {
		e.t.Fatal(err)
	}
	return p.file
}

// A new logs.db is incremental, and a purge hands the pages of the deleted lines back: the file gets smaller.
func TestAFreshLogsDBIsIncrementalAndShrinks(t *testing.T) {
	t.Parallel()
	e := newIncrementalEnv(t)
	if got := count(t, e.vol, `PRAGMA auto_vacuum`); got != 2 {
		t.Fatalf("auto_vacuum = %d, want 2 (incremental)", got)
	}
	s := e.add("FW", "192.168.10.1")
	e.bulkSized(s.ID, 3000, 1000, e.clock.Add(-60*24*time.Hour)) // past the retention
	e.bulkSized(s.ID, 300, 1000, *e.clock)
	before := e.fileBytes()
	if res, err := e.svc.Purge(t.Context()); err != nil || res.Expired != 3000 {
		t.Fatalf("%+v %v", res, err)
	}
	if after := e.fileBytes(); after > before/4 || count(t, e.vol, `PRAGMA freelist_count`) != 0 {
		t.Fatalf("file %d bytes after the purge (was %d), freelist %d: it did not shrink", after, before, count(t, e.vol, `PRAGMA freelist_count`))
	}
	if count(t, e.vol, `SELECT count(*) FROM logs_events`) != 300 {
		t.Fatal("fresh lines were deleted")
	}
}

// The file is shrunk only when its free pages are at least 10% of it: a purge that frees a little leaves them for the next lines (no
// vacuum transactions for a few pages after every purge).
func TestTheFileShrinksOnlyWhenATenthIsFree(t *testing.T) {
	t.Parallel()
	e := newIncrementalEnv(t)
	s := e.add("FW", "192.168.10.1")
	e.bulkSized(s.ID, 100, 1000, e.clock.Add(-60*24*time.Hour)) // about 3% of the file, past the retention
	e.bulkSized(s.ID, 3000, 1000, e.clock.Add(-20*24*time.Hour))
	before := e.fileBytes()
	if res, err := e.svc.Purge(t.Context()); err != nil || res.Expired != 100 {
		t.Fatalf("%+v %v", res, err)
	}
	if free := count(t, e.vol, `PRAGMA freelist_count`); free == 0 || e.fileBytes() != before {
		t.Fatalf("a purge that freed about 3%% shrank the file (%d -> %d bytes, %d free pages)", before, e.fileBytes(), free)
	}
	e.advance(15 * 24 * time.Hour) // the 3,000 lines pass the retention too
	if res, err := e.svc.Purge(t.Context()); err != nil || res.Expired != 3000 {
		t.Fatalf("%+v %v", res, err)
	}
	if free := count(t, e.vol, `PRAGMA freelist_count`); free != 0 || e.fileBytes() > before/4 {
		t.Fatalf("a purge that freed most of the file left %d free pages, %d bytes (was %d)", free, e.fileBytes(), before)
	}
}

// GET /logs/sources carries what the Retention tab needs to say how many days are kept and why: the limit, the pages used, the disk's
// size and floor, the oldest line and the last space cut. Each is null when it cannot be read or there is none.
func TestSourcesCarryTheStorageFields(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	s := e.add("FW", "192.168.10.1")
	v, err := e.svc.Sources(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if v.MaxBytes == nil || *v.MaxBytes != DefaultMaxBytes || v.LogsUsedBytes == nil || *v.LogsUsedBytes <= 0 || v.OldestLineAt != nil || v.SpaceCut != nil {
		t.Fatalf("an empty box: %+v", v)
	}
	if v.DiskTotalBytes != nil || v.DiskFloorBytes != nil || v.DiskFreeBytes != nil {
		t.Fatal("no data directory: the disk fields must be null")
	}
	body, _ := json.Marshal(v)
	for _, f := range []string{`"max_bytes":4000000000`, `"logs_used_bytes":`, `"disk_total_bytes":null`, `"disk_floor_bytes":null`, `"oldest_line_at":null`, `"space_cut":null`} {
		if !strings.Contains(string(body), f) {
			t.Fatalf("%s is not in %s", f, body)
		}
	}
	old := e.clock.Add(-3 * 24 * time.Hour)
	e.bulk(s.ID, 2, old)
	e.bulk(s.ID, 2, *e.clock)
	e.svc.cfg.DataDir = t.TempDir()
	if v, err = e.svc.Sources(t.Context()); err != nil {
		t.Fatal(err)
	}
	if v.OldestLineAt == nil || !v.OldestLineAt.Equal(old.Truncate(time.Millisecond)) {
		t.Fatalf("oldest_line_at = %v, want %v", v.OldestLineAt, old)
	}
	if v.DiskTotalBytes == nil || v.DiskFloorBytes == nil || v.DiskFreeBytes == nil || *v.DiskFloorBytes != diskFloor(*v.DiskTotalBytes) {
		t.Fatalf("disk fields %v %v %v", v.DiskTotalBytes, v.DiskFloorBytes, v.DiskFreeBytes)
	}
}

// The disk floor is 10% of the filesystem, at least 5 GB and at most 20 GB.
func TestDiskFloor(t *testing.T) {
	t.Parallel()
	for total, want := range map[int64]int64{32e9: 5e9, 100e9: 10e9, 120e9: 12e9, 1e12: 20e9} {
		if got := diskFloor(total); got != want {
			t.Errorf("floor of %d = %d, want %d", total, got, want)
		}
	}
}

// A read of the storage limit that started before an administrator saved a new one never keeps its older value: the next check uses
// the new limit.
func TestAStaleReadNeverOverwritesANewerLimit(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	eight := int64(8_000_000_000)
	e.svc.afterMaxRead = func() {
		e.svc.afterMaxRead = nil
		if _, err := e.svc.SetStorageLimit(t.Context(), "admin@acme.example", &eight); err != nil {
			t.Error(err)
		}
	}
	if l, err := e.svc.limitsFor(t.Context(), 0, true); err != nil || l.max != eight {
		t.Fatalf("the read that started first: %+v %v, want the limit saved during it, not the 4 GB it read", l, err)
	}
	l, err := e.svc.limitsFor(t.Context(), 0, false)
	if err != nil || l.max != eight {
		t.Fatalf("after the save: max %d %v, want %d (a stale read overwrote the new limit)", l.max, err, eight)
	}
}

// Free disk space that cannot be read is no reason to have no bound: the last good reading still bounds the logs, and before any
// reading in this process, with no storage limit, the default limit does. One warning per run of failed readings.
func TestAnUnreadableDiskStillBoundsTheLogs(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	s := e.add("FW", "192.168.10.1")
	e.limit(0)
	logs := &lockedBuf{}
	e.svc.cfg.Log = slog.New(slog.NewTextHandler(logs, nil))
	broken := func(string) (int64, int64, error) { return 0, 0, errors.New("statfs: input/output error") }
	e.svc.disk = broken
	if l, err := e.svc.limitsFor(t.Context(), 0, true); err != nil || l.effective() != DefaultMaxBytes {
		t.Fatalf("never read and no limit: bound %d %v, want the default %d", l.effective(), err, DefaultMaxBytes)
	}
	ingest := func(n int) {
		t.Helper()
		if _, err := e.svc.Ingest(t.Context(), kb(s.ID, *e.clock, n)); err != nil {
			t.Fatal(err)
		}
	}
	ingest(200)
	disk := &fakeDisk{vol: e.vol}
	disk.set(e.used() * 2)
	e.svc.disk = disk.read
	e.advance(diskReadEvery)
	ingest(10)
	if len(e.svc.kick) != 0 {
		t.Fatal("under the room the disk leaves: no purge")
	}
	e.svc.disk = broken
	for range 3 {
		e.advance(diskReadEvery)
		ingest(200)
	}
	if len(e.svc.kick) != 1 {
		t.Fatal("past the room of the last good reading, with the disk unreadable now: the purge must be woken")
	}
	if res, err := e.svc.Purge(t.Context()); err != nil || res.Over == 0 {
		t.Fatalf("%+v %v, want the oldest lines deleted under the last good reading", res, err)
	}
	if n := strings.Count(logs.String(), "free disk space cannot be read"); n != 2 {
		t.Fatalf("%d warnings for two runs of failed readings (before the first good one, after it), want 2:\n%s", n, logs)
	}
	e.svc.disk = disk.read
	if _, err := e.svc.Purge(t.Context()); err != nil {
		t.Fatal(err)
	}
	e.svc.disk = broken
	if _, err := e.svc.Purge(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(logs.String(), "free disk space cannot be read"); n != 3 {
		t.Fatalf("%d warnings after a third run of failed readings, want 3", n)
	}
}
