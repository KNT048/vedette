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
	// DefaultMaxBytes bounds the logs while the disk cannot be read and no shared limit is chosen: 4 GB, decimal like the sizes the page prints.
	DefaultMaxBytes = 4_000_000_000
	// MinMaxBytes and MaxMaxBytes bound the storage limit an administrator chooses (1 GB to 100,000 GB); NULL is no limit.
	MinMaxBytes = 1_000_000_000
	MaxMaxBytes = 100_000_000_000_000
	// The disk floor: whatever the storage limit (no limit too), the logs leave this much of the data directory's filesystem free,
	// 10% of its size, at least 5 GB and at most 20 GB (Elasticsearch's flood stage, Splunk's minFreeSpace).
	floorShare = 10
	floorMin   = 5_000_000_000
	floorMax   = 20_000_000_000
	// freeShare is the automatic shared limit: the logs of every source together take at most this percentage of the space there is for
	// them (what they use plus what is free), so the rest stays for updates, backups and the vulnerability data. It is taken of the sum
	// and not of the free space alone, which shrinks as the logs grow.
	freeShare = 70
	// diskReadEvery is how often Ingest reads the filesystem (statfs) for its check; a purge pass and a change of the limit read it at once.
	diskReadEvery = 30 * time.Second
	// vacuumPages is how many free pages one incremental_vacuum transaction hands back: the writer is free between two steps.
	vacuumPages = 4096
	// diskKeepMin is the newest logs kept whatever the disk room (pages in use): under it storing new lines pauses.
	diskKeepMin = 500_000_000
	// resumeMargin is how far past diskKeepMin the disk room must come back before storing resumes (at least 10% of diskKeepMin).
	resumeMargin = 1_000_000_000
	// pauseAlertEvery is the least time between two alerts about a pause: a room that swings at the edge is audited, not alerted, each time.
	pauseAlertEvery = 6 * time.Hour
	// shrinkShare: the file is shrunk once its free pages are at least 1/shrinkShare of it.
	shrinkShare = 10
)

// RetentionLink is where the alerts about the space of the logs send the administrators: the shared limit on the Log settings page.
const RetentionLink = "/logs?tab=retention"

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

// limits is what bounds the logs at one moment, every source together. max is the shared limit an administrator chose (0: automatic) and
// share the automatic one (freeShare, known once the disk was read). disk is true when the filesystem was read in this
// process, this time or before (a reading that fails keeps the last good one): room is what logs.db may take before the disk has only
// floor bytes left, its own file counted as room (deleting lines frees pages of the file, not of the filesystem, so leaving them out
// would make every purge delete more). keepMin is the newest logs kept whatever the room (diskKeepMin); paused is the pause of storing
// new lines (settlePause).
type limits struct {
	max     int64
	disk    bool
	share   int64
	room    int64
	floor   int64
	total   int64
	keepMin int64
	paused  bool
}

// cap is the shared limit: the chosen one or the automatic one, whichever is lower. With none chosen and no disk reading yet in this
// process (statfs failing since the start) it is the default limit: never no bound at all. It holds what the sources keep by their own
// counters (sourceSize.disk): the pages of logs.db do not say it, because a page holds lines of several sources and is freed only once
// all of them are gone.
func (l limits) cap() int64 {
	switch {
	case !l.disk && l.max > 0:
		return l.max
	case !l.disk:
		return DefaultMaxBytes
	case l.max > 0:
		return min(l.max, max(l.share, l.keepMin))
	}
	return max(l.share, l.keepMin)
}

// diskRoom is what the pages in use may take before the disk floor, never under keepMin (a disk short for reasons other than the logs
// pauses storing instead of deleting every line).
func (l limits) diskRoom() int64 {
	if !l.disk {
		return math.MaxInt64
	}
	return max(l.room, l.keepMin)
}

// effective is what the logs may take now: the shared limit or the disk room, whichever is lower.
func (l limits) effective() int64 { return min(l.cap(), l.diskRoom()) }

// byDisk says the disk floor, not the shared limit, is the lower bound.
func (l limits) byDisk() bool { return l.diskRoom() < l.cap() }

// over says that what the sources keep is over the shared limit, or the pages in use over the disk room.
func (l limits) over(kept, used int64) bool { return kept > l.cap() || used > l.diskRoom() }

// cutTo is what a purge over a bound deletes down to: 90% of it, so that not every batch wakes it, but never under keepMin when the
// bound comes from the disk and not from a choice.
func (l limits) cutTo(bound int64) int64 {
	t := bound - bound/10
	if bound != l.max {
		t = max(t, min(bound, l.keepMin))
	}
	return t
}

// spaceCache keeps the storage limit and the last disk reading, so that Ingest checks the bound without a write and with at most one
// statfs every diskReadEvery. room stays right while the file grows: what the file takes, the filesystem loses. gen counts the saves
// of the limit: a read of the limit that started before a save does not replace what the save put here. paused, pausedAt and dropped
// are the pause of storing (settlePause) and the lines Ingest dropped since it started.
type spaceCache struct {
	gen      uint64
	maxKnown bool
	max      int64
	diskAt   time.Time
	disk     bool
	share    int64
	room     int64
	floor    int64
	total    int64
	// diskFailing is true from a failed disk reading to the next good one: one warning per run of failures.
	diskFailing bool
	paused      bool
	pausedAt    time.Time
	dropped     int64
}

// settlePause is the one place that decides the pause of storing, from the disk reading: storing new lines pauses when the room the disk
// leaves the logs is under keepMin (the disk is nearly full for reasons other than the logs: deleting more would not help), and resumes
// once the room is keepMin and resumeMargin more (at least 10% of keepMin), so that other files swinging at the edge do not make it
// flap. With no disk reading there is no pause. It reports a change.
func (c *spaceCache) settlePause(keepMin int64, now time.Time) bool {
	switch {
	case !c.paused && c.disk && c.room < keepMin:
		c.paused, c.pausedAt, c.dropped = true, now, 0
		return true
	case c.paused && c.room >= keepMin+max(keepMin/10, resumeMargin):
		c.paused = false
		return true
	}
	return false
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

// limitsFor returns the bounds, file being the size of logs.db (asked only when the disk is read). fresh reads the limit and the disk
// now (a purge pass); otherwise the cached ones are used, the limit read once and the disk at most every diskReadEvery (Ingest: no
// write, never the main database's writer). Only what was read is put back in the cache, under the lock, and a limit read before a save
// of the limit is not kept. changed reports that the pause of storing started or ended (settlePause).
func (s *Service) limitsFor(ctx context.Context, file func() (int64, error), fresh bool) (l limits, changed bool, err error) {
	now := s.now()
	s.spaceMu.Lock()
	gen, readLimit := s.space.gen, fresh || !s.space.maxKnown
	readDisk := fresh || s.space.diskAt.IsZero() || now.Sub(s.space.diskAt) >= diskReadEvery || now.Before(s.space.diskAt)
	s.spaceMu.Unlock()
	var m int64
	if readLimit {
		if m, err = s.readMax(ctx); err != nil {
			return limits{}, false, err
		}
		if s.afterMaxRead != nil {
			s.afterMaxRead()
		}
	}
	var size, free, total int64
	var diskErr error
	if readDisk {
		if size, diskErr = file(); diskErr == nil {
			free, total, diskErr = s.disk(s.cfg.DataDir)
		}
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
			c.room, c.total = size+free-c.floor, total
			c.share = (size + free) / 100 * freeShare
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
	changed = c.settlePause(s.keepMin, now)
	return limits{max: c.max, disk: c.disk, share: c.share, room: c.room, floor: c.floor, total: c.total, keepMin: s.keepMin, paused: c.paused}, changed, nil
}

// spaceNow is the bounds as Ingest and the sources page see them: from the cache, the size of logs.db read (two PRAGMAs on a reader)
// only when the disk is. A pause that starts or ends wakes the purge job once, which records it (tellPause): no write here.
func (s *Service) spaceNow(ctx context.Context) (limits, error) {
	l, changed, err := s.limitsFor(ctx, func() (int64, error) {
		p, err := measure(ctx, s.cfg.Volume.Reader())
		return p.file, err
	}, false)
	if changed {
		s.startPurge()
	}
	return l, err
}

// drop counts the lines of a batch Ingest did not store because storing is paused.
func (s *Service) drop(n int) {
	s.spaceMu.Lock()
	s.space.dropped += int64(n)
	s.spaceMu.Unlock()
}

// StorageLimit is the shared limit an administrator chose, in bytes; nil is automatic.
func (s *Service) StorageLimit(ctx context.Context) (*int64, error) {
	m, err := s.readMax(ctx)
	if err != nil || m == 0 {
		return nil, err
	}
	return &m, nil
}

// SetStorageLimit changes the shared limit (PUT /logs/storage-limit): nil is automatic (freeShare), otherwise MinMaxBytes to MaxMaxBytes,
// which lowers the automatic one and never raises it. It is
// audited in the same transaction, and the purge job is woken, so a lower limit deletes the oldest lines without waiting an hour.
func (s *Service) SetStorageLimit(ctx context.Context, user string, maxBytes *int64) (*int64, error) {
	if maxBytes != nil && (*maxBytes < MinMaxBytes || *maxBytes > MaxMaxBytes) {
		return nil, apierr.New(400, "bad_storage_limit", "The shared limit must be from 1 GB to 100,000 GB, or automatic.")
	}
	detail := "automatic"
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
	if l, err := s.spaceNow(ctx); err == nil {
		b := l.effective()
		out.SharedBytes = &b
		if l.disk {
			auto := l
			auto.max = 0
			a := auto.effective()
			out.AutoBytes = &a
		}
	}
	if n, err := keptBytes(ctx, s.cfg.Volume.Reader()); err == nil {
		out.LogsUsedBytes = &n
	}
	if free, total, err := s.disk(s.cfg.DataDir); err == nil && total > 0 {
		floor := diskFloor(total)
		out.DiskFreeBytes, out.DiskTotalBytes, out.DiskFloorBytes = &free, &total, &floor
	}
	var oldest, by, at, pausedAt sql.NullString
	if err := s.cfg.Volume.Reader().QueryRowContext(ctx, `SELECT (SELECT min(ts) FROM logs_events), space_cut_by, space_cut_at, disk_paused_at FROM logs_volume WHERE id = 1`).Scan(&oldest, &by, &at, &pausedAt); err != nil {
		return fmt.Errorf("logs: reading what is kept: %w", err)
	}
	if l, err := s.spaceNow(ctx); err == nil && l.paused {
		s.spaceMu.Lock()
		p := Paused{Since: s.space.pausedAt.UTC(), LinesDropped: s.space.dropped}
		s.spaceMu.Unlock()
		if t, err := time.Parse("2006-01-02T15:04:05.000Z", pausedAt.String); pausedAt.Valid && err == nil && t.Before(p.Since) {
			p.Since = t // paused before a restart: the mark says since when
		}
		out.Paused = &p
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
// holding the logs down (the pages in use are at most 80% of the disk room: below where a cut leaves them, 90%; a shared limit
// under the room does not say so, because it counts lines and not pages) clears the mark, so the next shortage is told again. The mark is set before the alert is sent: at most one.
func (s *Service) tellDisk(ctx context.Context, l limits, used int64, cutByDisk, quiet bool) error {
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
		if s.cfg.Alert == nil || quiet {
			return nil
		}
		text := "The disk of the box was nearly full, so Vedette deleted the oldest logs to keep " + roundGB(l.floor) + " free. " +
			"Free some disk space, or keep less from a log source (Logs, Settings)."
		if err := s.cfg.Alert(store.Detach(ctx), "logs-disk-floor-"+strconv.FormatInt(s.now().Unix(), 10), "Old logs were deleted: the disk is nearly full", text, RetentionLink); err != nil {
			s.cfg.Log.WarnContext(ctx, "logs: the alert about the full disk was not sent", "error", err)
		}
	case marked && !cutByDisk && used <= l.room/10*8:
		if err := s.cfg.Volume.Write(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `UPDATE logs_volume SET disk_alerted_at = NULL WHERE id = 1`)
			return err
		}); err != nil {
			return fmt.Errorf("logs: clearing the disk alert: %w", err)
		}
	}
	return nil
}

// tellPause records the pause of storing that settlePause decided, once per pause: when it starts, an audit row (main database) and the
// mark disk_paused_at in logs.db, and an alert to the administrators unless one was sent less than pauseAlertEvery ago (the time of the
// last one is disk_pause_alerted_at, also in logs.db: a room swinging at the edge is audited each time, alerted once); when it ends, an
// audit row and the mark cleared. A restart that pauses again records and tells nothing again. The audit row comes first: a mark that
// cannot be written leaves the next pass to try again (the row twice at worst, never an alert with no row); the alert only once its
// time is written (at most one). started says this pass recorded the start of a pause (its alert stands for the whole event).
func (s *Service) tellPause(ctx context.Context, l limits) (started bool, err error) {
	var mark, alerted sql.NullString
	if err := s.cfg.Volume.Reader().QueryRowContext(ctx, `SELECT disk_paused_at, disk_pause_alerted_at FROM logs_volume WHERE id = 1`).Scan(&mark, &alerted); err != nil {
		return false, fmt.Errorf("logs: reading the pause mark: %w", err)
	}
	var detail, action string
	var value any
	switch {
	case l.paused && !mark.Valid:
		action, value = "logs.store_paused", store.FormatTS(s.ts())
		detail = fmt.Sprintf("the disk is nearly full for reasons other than the logs (%d bytes of room for them before the disk floor of %d bytes); the newest %d bytes of logs are kept and new lines are not stored", l.room, l.floor, l.keepMin)
	case !l.paused && mark.Valid:
		s.spaceMu.Lock()
		dropped := s.space.dropped
		s.spaceMu.Unlock()
		action = "logs.store_resumed"
		detail = fmt.Sprintf("disk space is back (%d bytes of room for the logs); new lines are stored again; %d lines were not stored during the pause", l.room, dropped)
	default:
		return false, nil
	}
	if err := s.cfg.Config.Write(ctx, func(tx *sql.Tx) error {
		return s.cfg.Audit.Append(ctx, tx, audit.Entry{User: "system", Action: action, Target: "logs", Detail: detail})
	}); err != nil {
		return false, err
	}
	tell := false
	if value != nil {
		last, err := time.Parse("2006-01-02T15:04:05.000Z", alerted.String)
		tell = !alerted.Valid || err != nil || s.now().Sub(last) >= pauseAlertEvery || s.now().Before(last)
	}
	if err := s.cfg.Volume.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE logs_volume SET disk_paused_at = ? WHERE id = 1`, value); err != nil {
			return err
		}
		if !tell {
			return nil
		}
		_, err := tx.ExecContext(ctx, `UPDATE logs_volume SET disk_pause_alerted_at = ? WHERE id = 1`, value)
		return err
	}); err != nil {
		return false, fmt.Errorf("logs: writing the pause mark: %w", err)
	}
	if value == nil {
		s.cfg.Log.InfoContext(ctx, "logs: disk space is back; new log lines are stored again", "room", l.room)
		return false, nil
	}
	s.cfg.Log.WarnContext(ctx, "logs: the disk is nearly full for reasons other than the logs; new log lines are not stored until disk space is freed", "room", l.room, "floor", l.floor, "kept", l.keepMin)
	if s.cfg.Alert == nil || !tell {
		return true, nil
	}
	text := "The disk of the box is nearly full for reasons other than logs. Vedette keeps the newest " + roundGB(l.keepMin) + " of logs and stopped storing new log lines until disk space is freed; detection from the logs goes on. " +
		"Free some disk space on the box: storing starts again by itself."
	if err := s.cfg.Alert(store.Detach(ctx), "logs-store-paused-"+strconv.FormatInt(s.now().Unix(), 10), "New logs are not stored: the disk is nearly full", text, RetentionLink); err != nil {
		s.cfg.Log.WarnContext(ctx, "logs: the alert about the paused logs was not sent", "error", err)
	}
	return true, nil
}

// shrink hands the free pages of logs.db back to the filesystem, vacuumPages at a time, one transaction each (the writer is free between
// two), once they are at least a tenth of the file (shrinkShare): fewer free pages stay for the next lines, with no vacuum transaction
// after every small purge. Only an incremental logs.db shrinks (OpenIncremental, or one converted at the start: MakeIncremental); on
// another file it does nothing.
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
