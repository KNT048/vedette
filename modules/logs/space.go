package logs

import (
	"context"
	"database/sql"
	"fmt"
	"math"
	"strconv"
	"time"

	"github.com/knt048/vedette/core/apierr"
	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/store"
)

// The space the kept logs may take (INV-4b, the Cleanup of CONTRACT): what counts is the disk space of logs.db, the pages in use
// (page_count - freelist_count, times page_size: two PRAGMAs, no scan), for every sender together.
const (
	// DefaultMaxBytes is the storage limit of a box that never chose one: 4 GB, decimal like the sizes the page prints.
	DefaultMaxBytes = 4_000_000_000
	// MinMaxBytes and MaxMaxBytes bound the storage limit an administrator chooses (1 GB to 100,000 GB); NULL is no limit.
	MinMaxBytes = 1_000_000_000
	MaxMaxBytes = 100_000_000_000_000
	// The disk floor: whatever the storage limit (no limit too), the logs leave this much of the data directory's filesystem free,
	// 10% of its size, at least 5 GB and at most 20 GB (Elasticsearch's flood stage, Splunk's minFreeSpace).
	floorShare = 10
	floorMin   = 5_000_000_000
	floorMax   = 20_000_000_000
	// diskReadEvery is how often Ingest reads the filesystem (statfs) for its check; a purge pass and a change of the limit read it at once.
	diskReadEvery = 30 * time.Second
	// vacuumPages is how many free pages one incremental_vacuum transaction hands back: the writer is free between two steps.
	vacuumPages = 4096
	// shrinkShare: the file is shrunk once its free pages are at least 1/shrinkShare of it.
	shrinkShare = 10
)

// diskFloor is how much of a filesystem of total bytes the logs always leave free.
func diskFloor(total int64) int64 { return min(max(total/floorShare, floorMin), floorMax) }

// pages is the measure of logs.db: used is the pages in use, file all its pages (in use or free), in bytes.
type pages struct{ used, file int64 }

type rowQuerier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func measure(ctx context.Context, q rowQuerier) (pages, error) {
	var count, free, size int64
	if err := q.QueryRowContext(ctx, `SELECT c.page_count, f.freelist_count, s.page_size FROM pragma_page_count() c, pragma_freelist_count() f, pragma_page_size() s`).Scan(&count, &free, &size); err != nil {
		return pages{}, fmt.Errorf("logs: measuring the log database: %w", err)
	}
	return pages{used: (count - free) * size, file: count * size}, nil
}

// limits is what bounds the logs at one moment. max is the storage limit (0: none). disk is true when the filesystem was read in this
// process, this time or before (a reading that fails keeps the last good one): room is what logs.db may take before the disk has only
// floor bytes left, its own file counted as room (deleting lines frees pages of the file, not of the filesystem, so leaving them out
// would make every purge delete more).
type limits struct {
	max   int64
	disk  bool
	room  int64
	floor int64
	total int64
}

// effective is the bound the purge holds the pages in use under: the storage limit or the disk room, whichever is lower. With no limit
// and no disk reading yet in this process (statfs failing since the start), the default limit bounds the logs: never no bound at all.
func (l limits) effective() int64 {
	e := int64(math.MaxInt64)
	if l.max > 0 {
		e = l.max
	}
	switch {
	case l.disk && l.room < e:
		e = max(l.room, 0)
	case !l.disk && l.max == 0:
		e = DefaultMaxBytes
	}
	return e
}

// byDisk says the disk, not the storage limit, is the bound: the disk floor, or the default limit that stands in for an unreadable disk.
func (l limits) byDisk() bool { return l.max == 0 || (l.disk && l.room < l.max) }

// spaceCache keeps the storage limit and the last disk reading, so that Ingest checks the bound without a write and with at most one
// statfs every diskReadEvery. room stays right while the file grows: what the file takes, the filesystem loses. gen counts the saves
// of the limit: a read of the limit that started before a save does not replace what the save put here.
type spaceCache struct {
	gen      uint64
	maxKnown bool
	max      int64
	diskAt   time.Time
	disk     bool
	room     int64
	floor    int64
	total    int64
	// diskFailing is true from a failed disk reading to the next good one: one warning per run of failures.
	diskFailing bool
}

// readMax reads the storage limit from the main database (0: none).
func (s *Service) readMax(ctx context.Context) (int64, error) {
	var v sql.NullInt64
	if err := s.cfg.Config.Reader().QueryRowContext(ctx, `SELECT max_bytes FROM logs_retention WHERE id = 1`).Scan(&v); err != nil {
		return 0, fmt.Errorf("logs: reading the storage limit: %w", err)
	}
	if !v.Valid {
		return 0, nil
	}
	return v.Int64, nil
}

// limitsFor returns the bounds for a logs.db of file bytes. fresh reads the limit and the disk now (a purge pass); otherwise the cached
// ones are used, the limit read once and the disk at most every diskReadEvery (Ingest: no write, never the main database's writer).
// Only what was read is put back in the cache, under the lock, and a limit read before a save of the limit is not kept.
func (s *Service) limitsFor(ctx context.Context, file int64, fresh bool) (limits, error) {
	now := s.now()
	s.spaceMu.Lock()
	gen, readLimit := s.space.gen, fresh || !s.space.maxKnown
	readDisk := fresh || s.space.diskAt.IsZero() || now.Sub(s.space.diskAt) >= diskReadEvery || now.Before(s.space.diskAt)
	s.spaceMu.Unlock()
	var m int64
	if readLimit {
		var err error
		if m, err = s.readMax(ctx); err != nil {
			return limits{}, err
		}
		if s.afterMaxRead != nil {
			s.afterMaxRead()
		}
	}
	var free, total int64
	var diskErr error
	if readDisk {
		free, total, diskErr = s.disk(s.cfg.DataDir)
	}
	s.spaceMu.Lock()
	defer s.spaceMu.Unlock()
	c := &s.space
	if readLimit && c.gen == gen {
		c.max, c.maxKnown = m, true
	}
	if readDisk {
		c.diskAt = now
		switch ok := diskErr == nil && total > 0; {
		case ok:
			c.disk, c.diskFailing = true, false
			c.floor = diskFloor(total)
			c.room, c.total = file+free-c.floor, total
		case !c.diskFailing:
			c.diskFailing = true
			if diskErr == nil {
				diskErr = fmt.Errorf("a filesystem of %d bytes", total)
			}
			if c.disk {
				s.cfg.Log.WarnContext(ctx, "logs: the free disk space cannot be read; the last reading bounds the logs until it can", "error", diskErr, "room", c.room)
			} else {
				s.cfg.Log.WarnContext(ctx, "logs: the free disk space cannot be read; with no storage limit the default limit bounds the logs until it can", "error", diskErr, "bound", DefaultMaxBytes)
			}
		}
	}
	return limits{max: c.max, disk: c.disk, room: c.room, floor: c.floor, total: c.total}, nil
}

// overBound is Ingest's check after a batch: the pages in use are over the bound, so the purge job is woken. A limit that cannot be
// read is not a reason to fail a batch: the hourly purge still runs.
func (s *Service) overBound(ctx context.Context, p pages) bool {
	l, err := s.limitsFor(ctx, p.file, false)
	return err == nil && p.used > l.effective()
}

// StorageLimit is the storage limit in bytes; nil is no limit.
func (s *Service) StorageLimit(ctx context.Context) (*int64, error) {
	m, err := s.readMax(ctx)
	if err != nil || m == 0 {
		return nil, err
	}
	return &m, nil
}

// SetStorageLimit changes the storage limit (PUT /logs/storage-limit): nil is no limit, otherwise MinMaxBytes to MaxMaxBytes. It is
// audited in the same transaction, and the purge job is woken, so a lower limit deletes the oldest lines without waiting an hour.
func (s *Service) SetStorageLimit(ctx context.Context, user string, maxBytes *int64) (*int64, error) {
	if maxBytes != nil && (*maxBytes < MinMaxBytes || *maxBytes > MaxMaxBytes) {
		return nil, apierr.New(400, "bad_storage_limit", "The storage limit must be from 1 GB to 100,000 GB, or no limit.")
	}
	detail := "no limit"
	var v any
	if maxBytes != nil {
		detail, v = exactGB(*maxBytes), *maxBytes
	}
	err := s.cfg.Config.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE logs_retention SET max_bytes = ? WHERE id = 1`, v); err != nil {
			return fmt.Errorf("logs: saving the storage limit: %w", err)
		}
		return s.cfg.Audit.Append(ctx, tx, audit.Entry{User: user, Action: "logs.storage_limit", Target: "retention", Detail: detail})
	})
	if err != nil {
		return nil, err
	}
	s.spaceMu.Lock()
	s.space.gen++ // a read of the limit under way keeps its older value out of the cache
	s.space.max, s.space.maxKnown = 0, true
	if maxBytes != nil {
		s.space.max = *maxBytes
	}
	s.space.diskAt = time.Time{} // read again with the next check
	s.spaceMu.Unlock()
	s.startPurge()
	if maxBytes == nil {
		return nil, nil
	}
	out := *maxBytes
	return &out, nil
}

// exactGB writes bytes as decimal gigabytes with every digit that is not zero ("4 GB", "2.5 GB"): the audit says what was saved.
func exactGB(n int64) string {
	return strconv.FormatFloat(float64(n)/1e9, 'f', -1, 64) + " GB"
}

// roundGB writes bytes as decimal gigabytes to one decimal ("5 GB", "12.5 GB"), for people.
func roundGB(n int64) string {
	return strconv.FormatFloat(math.Round(float64(n)/1e8)/10, 'f', -1, 64) + " GB"
}

// SpaceCut is the last time the purge deleted lines for space (SourcesView.SpaceCut).
type SpaceCut struct {
	By string    `json:"by"`
	At time.Time `json:"at"`
}

// storageView fills the storage fields of GET /logs/sources: each is null when it cannot be read, and the page still answers.
func (s *Service) storageView(ctx context.Context, out *SourcesView) error {
	m, err := s.readMax(ctx)
	if err != nil {
		return err
	}
	if m > 0 {
		out.MaxBytes = &m
	}
	if p, err := measure(ctx, s.cfg.Volume.Reader()); err == nil {
		out.LogsUsedBytes = &p.used
	}
	if free, total, err := s.disk(s.cfg.DataDir); err == nil && total > 0 {
		floor := diskFloor(total)
		out.DiskFreeBytes, out.DiskTotalBytes, out.DiskFloorBytes = &free, &total, &floor
	}
	var oldest, by, at sql.NullString
	if err := s.cfg.Volume.Reader().QueryRowContext(ctx, `SELECT (SELECT min(ts) FROM logs_events), space_cut_by, space_cut_at FROM logs_volume WHERE id = 1`).Scan(&oldest, &by, &at); err != nil {
		return fmt.Errorf("logs: reading what is kept: %w", err)
	}
	if oldest.Valid {
		if t, err := time.Parse("2006-01-02T15:04:05.000Z", oldest.String); err == nil {
			out.OldestLineAt = &t
		}
	}
	if by.Valid && at.Valid {
		if t, err := time.Parse("2006-01-02T15:04:05.000Z", at.String); err == nil {
			out.SpaceCut = &SpaceCut{By: by.String, At: t}
		}
	}
	return nil
}

// noteSpaceCut records that lines were just deleted for space, and why.
func (s *Service) noteSpaceCut(ctx context.Context, byDisk bool) error {
	by := "limit"
	if byDisk {
		by = "disk"
	}
	return s.cfg.Volume.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE logs_volume SET space_cut_by = ?, space_cut_at = ? WHERE id = 1`, by, store.FormatTS(s.ts())); err != nil {
			return fmt.Errorf("logs: noting the space cut: %w", err)
		}
		return nil
	})
}

// tellDisk keeps the one alert of a disk shortage. A pass that deleted lines because of the disk floor tells the administrators, unless
// they were told already (the mark is in logs.db, so a restart does not tell them again). A pass that finds the disk floor no longer
// holding the logs down (the storage limit is under the disk room, or the pages in use are at most 80% of it: below where a cut
// leaves them, 90%) clears the mark, so the next shortage is told again. The mark is set before the alert is sent: at most one.
func (s *Service) tellDisk(ctx context.Context, l limits, used int64, cutByDisk bool) error {
	if !l.disk {
		return nil
	}
	var marked bool
	if err := s.cfg.Volume.Reader().QueryRowContext(ctx, `SELECT disk_alerted_at IS NOT NULL FROM logs_volume WHERE id = 1`).Scan(&marked); err != nil {
		return fmt.Errorf("logs: reading the disk alert: %w", err)
	}
	switch {
	case cutByDisk && !marked:
		if err := s.cfg.Volume.Write(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `UPDATE logs_volume SET disk_alerted_at = ? WHERE id = 1`, store.FormatTS(s.ts()))
			return err
		}); err != nil {
			return fmt.Errorf("logs: noting the disk alert: %w", err)
		}
		s.cfg.Log.WarnContext(ctx, "logs: the disk is nearly full; the oldest logs were deleted to keep the disk floor free", "floor", l.floor)
		if s.cfg.Alert == nil {
			return nil
		}
		text := "The disk of the box was nearly full, so Vedette deleted the oldest logs to keep " + roundGB(l.floor) + " free. " +
			"Free some disk space, or set a lower storage limit for logs (Logs, Retention)."
		if err := s.cfg.Alert(context.WithoutCancel(ctx), "logs-disk-floor-"+strconv.FormatInt(s.now().Unix(), 10), "Old logs were deleted: the disk is nearly full", text); err != nil {
			s.cfg.Log.WarnContext(ctx, "logs: the alert about the full disk was not sent", "error", err)
		}
	case marked && !cutByDisk && ((l.max > 0 && l.max <= l.room) || used <= l.room/10*8):
		if err := s.cfg.Volume.Write(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `UPDATE logs_volume SET disk_alerted_at = NULL WHERE id = 1`)
			return err
		}); err != nil {
			return fmt.Errorf("logs: clearing the disk alert: %w", err)
		}
	}
	return nil
}

// shrink hands the free pages of logs.db back to the filesystem, vacuumPages at a time, one transaction each (the writer is free between
// two), once they are at least a tenth of the file (shrinkShare): fewer free pages stay for the next lines, with no vacuum transaction
// after every small purge. Only a logs.db made incremental shrinks (OpenIncremental); on another file
// it does nothing.
func (s *Service) shrink(ctx context.Context) error {
	var mode int
	if err := s.cfg.Volume.Reader().QueryRowContext(ctx, `PRAGMA auto_vacuum`).Scan(&mode); err != nil {
		return fmt.Errorf("logs: reading auto_vacuum: %w", err)
	}
	if mode != 2 {
		return nil
	}
	var count, free int64
	if err := s.cfg.Volume.Reader().QueryRowContext(ctx, `SELECT c.page_count, f.freelist_count FROM pragma_page_count() c, pragma_freelist_count() f`).Scan(&count, &free); err != nil {
		return fmt.Errorf("logs: reading the free pages: %w", err)
	}
	if free == 0 || free*shrinkShare < count {
		return nil
	}
	last := int64(-1)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		var free int64
		err := s.cfg.Volume.Write(ctx, func(tx *sql.Tx) error {
			if err := tx.QueryRowContext(ctx, `SELECT freelist_count FROM pragma_freelist_count()`).Scan(&free); err != nil || free == 0 {
				return err
			}
			if _, err := tx.ExecContext(ctx, fmt.Sprintf(`PRAGMA incremental_vacuum(%d)`, vacuumPages)); err != nil {
				return err
			}
			return tx.QueryRowContext(ctx, `SELECT freelist_count FROM pragma_freelist_count()`).Scan(&free)
		})
		if err != nil {
			return fmt.Errorf("logs: shrinking the log database: %w", err)
		}
		if free == 0 || free == last { // done, or nothing more moves: never a loop that does not progress
			return nil
		}
		last = free
	}
}
