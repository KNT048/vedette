package logs

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"runtime/debug"
	"strings"
	"time"

	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/jobs"
	"github.com/knt048/vedette/core/store"
)

// PurgeEvery is the pause between two purge runs (the job also runs when the module starts).
const PurgeEvery = time.Hour

// PurgeResult says what a purge removed.
type PurgeResult struct {
	Expired int // lines older than their source keeps them
	Full    int // oldest lines of a source over its own limit
	Over    int // oldest lines removed because logs.db took more than the shared limit or the disk room
}

// Purge deletes the lines older than their source keeps them, then the oldest lines of each source that is over its own limit, down to
// 90% of it (INV-4). After that, while the sources together keep more than the shared limit (limits.cap), it deletes the oldest lines of
// whichever keeps the most, down to 90% of the limit: a source that floods pays for its flood, not the quiet ones. Last, while the pages
// logs.db uses are over the room that leaves the disk floor free (limits.diskRoom), it deletes the oldest lines of all: those are next
// to each other in the file, so their pages come free, which the lines of one source among others do not do. It never goes under the
// newest keepMin bytes when the bound comes from the disk (limits.cutTo). It deletes in chunks of s.chunk rows, one transaction each, so the writer of logs.db is free between two chunks and
// ctx is honoured between them; after deleting, it hands the free pages back to the filesystem (shrink). It also drops counters older
// than two days and the marks of sources that no longer exist. With nothing to delete it runs no delete of lines and writes no audit
// row. A cut for the shared bound is recorded in logs_volume, and a cut by the disk floor is marked for the system log (markDisk); a
// pause of storing that started or ended is recorded and marked (markPause).
// notice.
//
// Audit (SYS-3): the two databases cannot share a transaction, so a purge that has something to delete first writes
// "logs.purge_started" (what is past its time or over its limit) to the main database, and nothing is deleted if that fails; whatever
// the purge then does, on every way out (done, an error, a cancelled context, even before the first chunk), it writes "logs.purge"
// with the counts (possibly 0), under a context that outlives the cancellation. A crash between the two leaves the
// started row and no end row, which says a purge was under way.
func (s *Service) Purge(ctx context.Context) (res PurgeResult, err error) {
	if err := s.settleSizes(ctx); err != nil {
		return res, err
	}
	pol, err := s.policies(ctx)
	if err != nil {
		return res, err
	}
	sizes, err := sourceSizes(ctx, s.cfg.Volume.Reader())
	if err != nil {
		return res, err
	}
	var oldDays int
	if err := s.cfg.Config.Reader().QueryRowContext(ctx, `SELECT days FROM logs_retention WHERE id = 1`).Scan(&oldDays); err != nil {
		return res, fmt.Errorf("logs: reading the old retention: %w", err)
	}
	type job struct {
		id, cutoff string
		limit      int64
	}
	var expired, full []job
	for _, z := range sizes {
		p, ok := pol[z.id]
		if !ok { // deleted before the box kept the rules of deleted sources: the time the box had chosen for every source
			p.KeepHours = oldDays * 24
		}
		cutoff := store.FormatTS(s.now().Add(-p.keep()))
		var some bool
		if err := s.cfg.Volume.Reader().QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM logs_events WHERE source_id = ? AND ts < ?)`, z.id, cutoff).Scan(&some); err != nil {
			return res, fmt.Errorf("logs: looking for expired lines: %w", err)
		}
		if some {
			expired = append(expired, job{id: z.id, cutoff: cutoff})
		}
		if p.MaxBytes != nil && z.disk() > *p.MaxBytes {
			full = append(full, job{id: z.id, limit: *p.MaxBytes})
		}
	}
	p, err := measure(ctx, s.cfg.Volume.Reader())
	if err != nil {
		return res, err
	}
	lim, _, err := s.limitsFor(ctx, func() (int64, error) { return p.file, nil }, true)
	if err != nil {
		return res, err
	}
	kept, err := keptBytes(ctx, s.cfg.Volume.Reader())
	if err != nil {
		return res, err
	}
	over, cutByDisk := lim.over(kept, p.used), false
	if len(expired) > 0 || len(full) > 0 || over {
		why := boundText(lim)
		err = s.cfg.Config.Write(ctx, func(tx *sql.Tx) error {
			return s.cfg.Audit.Append(ctx, tx, audit.Entry{User: "system", Action: "logs.purge_started", Target: "logs",
				Detail: fmt.Sprintf("%d sources with lines past their time, %d over their own limit; %s", len(expired), len(full), why)})
		})
		if err != nil {
			return res, err // nothing is deleted without a trace
		}
		if s.afterStart != nil {
			s.afterStart()
		}
		defer func() {
			actx, cancel := context.WithTimeout(store.Detach(ctx), 10*time.Second)
			defer cancel()
			aerr := s.cfg.Config.Write(actx, func(tx *sql.Tx) error {
				return s.cfg.Audit.Append(actx, tx, audit.Entry{User: "system", Action: "logs.purge", Target: "logs",
					Detail: fmt.Sprintf("%d lines past their time, %d over the limit of their source, %d over the shared bound; %s", res.Expired, res.Full, res.Over, why)})
			})
			if aerr != nil {
				err = errors.Join(err, aerr)
			}
		}()
		for _, j := range expired {
			n, err := s.deleteChunks(ctx, func(context.Context, *sql.Tx) (cut, error) {
				return cut{source: j.id, before: j.cutoff, rows: s.chunk}, nil
			})
			if res.Expired += n; err != nil {
				return res, err
			}
		}
		for _, j := range full {
			n, err := s.deleteChunks(ctx, s.underOwnLimit(j.id, j.limit-j.limit/10))
			if res.Full += n; err != nil {
				return res, err
			}
		}
		if over {
			// Read again: the cuts above may have been enough.
			if kept, err = keptBytes(ctx, s.cfg.Volume.Reader()); err != nil {
				return res, err
			}
			if kept > lim.cap() {
				n, err := s.deleteChunks(ctx, s.underSharedLimit(lim.cutTo(lim.cap())))
				if res.Over += n; err != nil {
					return res, err
				}
			}
			if p, err = measure(ctx, s.cfg.Volume.Reader()); err != nil {
				return res, err
			}
			if p.used > lim.diskRoom() {
				n, err := s.deleteChunks(ctx, s.underDiskRoom(lim.cutTo(lim.diskRoom())))
				if res.Over += n; err != nil {
					return res, err
				}
				cutByDisk = n > 0
			}
			if res.Over > 0 {
				if err = s.noteSpaceCut(ctx, cutByDisk); err != nil {
					return res, err
				}
			}
		}
	}
	if err := s.dropStale(ctx, pol); err != nil {
		return res, err
	}
	if err := s.purgeEvents(ctx, pol); err != nil {
		return res, err
	}
	if err := s.shrink(ctx); err != nil {
		return res, err
	}
	if p, err = measure(ctx, s.cfg.Volume.Reader()); err != nil {
		return res, err
	}
	if err := s.markPause(ctx, lim); err != nil {
		return res, err
	}
	return res, s.markDisk(ctx, lim, p.used, cutByDisk)
}

// boundText says, for the audit, what bounds the space of the logs at this purge.
func boundText(l limits) string {
	switch b := l.effective(); {
	case !l.disk && l.max == 0:
		return fmt.Sprintf("logs kept under %d bytes on disk by the default limit (no shared limit chosen, the free disk space not known)", b)
	case l.byDisk():
		return fmt.Sprintf("logs kept under %d bytes on disk by the disk floor (%d bytes left free)", b, l.floor)
	default:
		return fmt.Sprintf("logs kept under %d bytes on disk by the shared limit", b)
	}
}

// rowBytesMax is more than the pages one row of logs_events and its index entries take (a line is at most MaxLineBytes): a chunk of
// (bytes over the target / rowBytesMax) rows frees no more than those bytes.
const rowBytesMax = 2 * MaxLineBytes

// cut is what one purge transaction deletes: the oldest rows of a source, those before a time only when before is set. rows 0: nothing
// is left to delete. An empty source is every source, the oldest first.
type cut struct {
	source, before string
	rows           int
}

// underOwnLimit cuts the oldest lines of a source until they take at most keep bytes (sourceSize.disk).
func (s *Service) underOwnLimit(id string, keep int64) func(context.Context, *sql.Tx) (cut, error) {
	return func(ctx context.Context, tx *sql.Tx) (cut, error) {
		z := sourceSize{id: id}
		err := tx.QueryRowContext(ctx, `SELECT bytes, lines FROM logs_source_size WHERE source_id = ?`, id).Scan(&z.bytes, &z.lines)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return cut{}, fmt.Errorf("logs: reading the size of a source: %w", err)
		}
		over := z.disk() - keep
		if over <= 0 || z.lines == 0 {
			return cut{}, nil
		}
		return cut{source: id, rows: int(min(int64(s.chunk), max(1, over/(z.disk()/z.lines))))}, nil
	}
}

// underSharedLimit cuts the oldest lines of the source that keeps the most, chosen again for every chunk, until the sources together keep
// at most keep bytes by their own counters: exactly what is over, however the lines of the sources are mixed in the file.
func (s *Service) underSharedLimit(keep int64) func(context.Context, *sql.Tx) (cut, error) {
	return func(ctx context.Context, tx *sql.Tx) (cut, error) {
		sizes, err := sourceSizes(ctx, tx)
		if err != nil || len(sizes) == 0 {
			return cut{}, err
		}
		over := -keep
		for _, z := range sizes {
			over += z.disk()
		}
		if over <= 0 {
			return cut{}, nil
		}
		top := sizes[0]
		return cut{source: top.id, rows: int(min(int64(s.chunk), max(1, over/(top.disk()/top.lines))))}, nil
	}
}

// underDiskRoom cuts the oldest lines of all until the pages logs.db uses are at most keep; no more rows than the bytes over keep could
// hold (rowBytesMax each), so that the last chunks do not cut far under it.
func (s *Service) underDiskRoom(keep int64) func(context.Context, *sql.Tx) (cut, error) {
	return func(ctx context.Context, tx *sql.Tx) (cut, error) {
		p, err := measure(ctx, tx)
		if err != nil || p.used <= keep {
			return cut{}, err
		}
		return cut{rows: int(min(int64(s.chunk), max(1, (p.used-keep+rowBytesMax-1)/rowBytesMax)))}, nil
	}
}

// deleteChunks deletes what next says, one transaction a chunk, until next says nothing is left or a chunk of all sources, or with a time
// bound, finds fewer rows than asked. The size of the source and logs_volume.line_bytes (an older binary reads that counter) go down in the same
// transaction; a source with no row left counts as empty, whatever its counter said. It returns the rows deleted.
func (s *Service) deleteChunks(ctx context.Context, next func(context.Context, *sql.Tx) (cut, error)) (total int, err error) {
	for {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		n := 0
		var c cut
		err = s.cfg.Volume.Write(ctx, func(tx *sql.Tx) error {
			n = 0
			var err error
			if c, err = next(ctx, tx); err != nil || c.rows == 0 {
				return err
			}
			where, args := `WHERE source_id = ? ORDER BY ts, id`, []any{c.source}
			switch {
			case c.source == "":
				where, args = `ORDER BY id`, nil
			case c.before != "":
				where, args = `WHERE source_id = ? AND ts < ? ORDER BY ts, id`, append(args, c.before)
			}
			rows, err := tx.QueryContext(ctx, `DELETE FROM logs_events WHERE id IN (SELECT id FROM logs_events `+where+` LIMIT ?) RETURNING source_id, octet_length(line)`, append(args, c.rows)...) //nolint:gosec // where is one of three constants; every value is bound
			if err != nil {
				return fmt.Errorf("logs: purging lines: %w", err)
			}
			var freed int64
			per := map[string]sourceSize{}
			for rows.Next() {
				var b int64
				var id string
				if err := rows.Scan(&id, &b); err != nil {
					_ = rows.Close()
					return fmt.Errorf("logs: purging lines: %w", err)
				}
				freed += b
				n++
				z := per[id]
				z.bytes, z.lines = z.bytes+b, z.lines+1
				per[id] = z
			}
			if err := errors.Join(rows.Err(), rows.Close()); err != nil {
				return fmt.Errorf("logs: purging lines: %w", err)
			}
			for id, z := range per {
				if _, err := tx.ExecContext(ctx, `UPDATE logs_source_size SET bytes = max(0, bytes - ?), lines = max(0, lines - ?) WHERE source_id = ?`, z.bytes, z.lines, id); err != nil {
					return fmt.Errorf("logs: counting bytes: %w", err)
				}
			}
			if c.source != "" && c.before == "" && n < c.rows { // no line of it is left, whatever its counter says
				if _, err := tx.ExecContext(ctx, `UPDATE logs_source_size SET bytes = 0, lines = 0 WHERE source_id = ?`, c.source); err != nil {
					return fmt.Errorf("logs: counting bytes: %w", err)
				}
			}
			if _, err := tx.ExecContext(ctx, `UPDATE logs_volume SET line_bytes = max(0, line_bytes - ?) WHERE id = 1`, freed); err != nil {
				return fmt.Errorf("logs: counting bytes: %w", err)
			}
			return nil
		})
		if err != nil {
			return total, err
		}
		if c.rows == 0 {
			return total, nil
		}
		total += n
		if s.afterChunk != nil {
			s.afterChunk()
		}
		if n < c.rows && (c.before != "" || c.source == "") {
			return total, nil
		}
	}
}

func (s *Service) dropStale(ctx context.Context, pol map[string]namedPolicy) error {
	ids, err := s.sourceIDs(ctx)
	if err != nil {
		return err
	}
	err = s.cfg.Volume.Write(ctx, func(tx *sql.Tx) error {
		// The signature counters are kept for exactly BaselineDays+2 days whatever the sources keep (the baseline reads them and
		// nothing else does; with the caps they are bounded, see MaxMinedPerDay). The sample is a copy of a line, so it goes when the
		// line would: the sample of a row older than its source keeps its lines is blanked (every sample of a source that saves none), by a range of the key and not by a scan.
		now := s.now().UTC()
		if _, err := tx.ExecContext(ctx, `DELETE FROM logs_signature_daily WHERE day < ?`, now.Add(-(BaselineDays+2)*24*time.Hour).Format("2006-01-02")); err != nil {
			return fmt.Errorf("logs: dropping old signature counters: %w", err)
		}
		for id, p := range pol {
			cut := now.Add(-p.keep())
			if !p.SaveLines {
				cut = now // no copy of a line is kept of a source that does not save them, nor of a deleted one
			} else if p.KeepHours >= (BaselineDays+2)*24 {
				continue
			}
			if _, err := tx.ExecContext(ctx, blankSamplesSQL, cut.Format("2006-01-02"), store.FormatTS(cut), id); err != nil {
				return fmt.Errorf("logs: dropping old samples: %w", err)
			}
		}
		// The 5-minute counters are read for 24 hours at most (Counts): the bucket that holds now-24h is the oldest one kept.
		if _, err := tx.ExecContext(ctx, `DELETE FROM logs_signature_buckets WHERE bucket < ?`, now.Add(-CountsMaxWindow).Unix()/bucketSeconds); err != nil {
			return fmt.Errorf("logs: dropping old signature counters: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM logs_signature_addrs WHERE bucket < ?`, now.Add(-CountsMaxWindow).Unix()/bucketSeconds); err != nil {
			return fmt.Errorf("logs: dropping old address counters: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM logs_ioc_hits WHERE ts < ?`, store.FormatTS(now.Add(-IocKeep))); err != nil {
			return fmt.Errorf("logs: dropping old bad connections: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM logs_anomaly_sent WHERE sent_at < ?`, store.FormatTS(now.Add(-72*time.Hour))); err != nil {
			return fmt.Errorf("logs: dropping old announcements: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM logs_source_buckets WHERE bucket < ?`, s.now().Add(-bucketKeep).Unix()/bucketSeconds); err != nil {
			return fmt.Errorf("logs: dropping old counters: %w", err)
		}
		q, args := `DELETE FROM logs_source_seen`, []any(nil)
		if len(ids) > 0 {
			q += ` WHERE source_id NOT IN (?` + strings.Repeat(", ?", len(ids)-1) + `)` //nolint:gosec // the placeholders are generated; the ids are bound arguments
			for id := range ids {
				args = append(args, id)
			}
		}
		if _, err := tx.ExecContext(ctx, q, args...); err != nil {
			return fmt.Errorf("logs: dropping old source marks: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM logs_source_size WHERE lines = 0`); err != nil {
			return fmt.Errorf("logs: dropping empty sizes: %w", err)
		}
		return nil
	})
	if err != nil {
		return err
	}
	return s.forgetDeleted(ctx, pol)
}

// forgetDeleted drops the rules of the deleted sources that have no line left.
func (s *Service) forgetDeleted(ctx context.Context, pol map[string]namedPolicy) error {
	for id, p := range pol {
		if !p.other || id == MirrorSourceID {
			continue
		}
		var some bool
		if err := s.cfg.Volume.Reader().QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM logs_events WHERE source_id = ?)`, id).Scan(&some); err != nil {
			return fmt.Errorf("logs: looking for the lines of a deleted source: %w", err)
		}
		if some {
			continue
		}
		if err := s.cfg.Config.Write(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `DELETE FROM logs_other_sources WHERE id = ?`, id)
			return err
		}); err != nil {
			return fmt.Errorf("logs: dropping the rules of a deleted source: %w", err)
		}
	}
	return nil
}

// Jobs returns the jobs of the module (a Housekeeping job: core runs it whether the module is on or off). The purge job's Run is long-lived: it
// lives until its context ends, which is when the process shuts down (the job is Housekeeping: it keeps purging past
// the retention while the module is off, and a module toggle does not cancel it), so core/jobs cancels a purge in the middle
// at shutdown and its panic recovery covers it. It purges on entry, then waits for the next kick (Ingest over the bound, a new
// storage limit; skipped when the last purge started less than purgeGap ago) or PurgeEvery.
// Core records one history row when Run ends, so the history shows one long run per process, not one per hour.
func Jobs(svc *Service) []jobs.Job {
	return []jobs.Job{
		{Module: ModuleID, Name: "purge", Every: PurgeEvery, Housekeeping: true, Run: svc.purgeLoop, LongLived: "waits for the next purge until the box stops"},
		// The syslog listener is NOT housekeeping: it opens ports, so it runs only while the module is on (SYS-5).
		{Module: ModuleID, Name: "syslog", Every: SyslogRetry, Run: svc.runSyslog, LongLived: "holds the syslog ports while the module is on"},
		// Not housekeeping either: it announces, so it runs only while the module is on (SYS-5).
		anomalyJob(svc),
		// Not housekeeping: it announces (SYS-5). The one writer of the stories (stories.go).
		{Module: ModuleID, Name: "stories", Every: SyslogRetry, Run: svc.runStories, LongLived: "reads new events as they come while the module is on"},
		// Not housekeeping: it sends data out, so it runs only while the module is on (SYS-5, FORBID-3).
		{Module: ModuleID, Name: "siem", Every: SyslogRetry, Run: svc.runSiem, LongLived: "forwards records as they come while the module is on"},
	}
}

// purgeLoop ends only when ctx does: nothing that goes wrong in a pass may stop it, or nobody would read kick until the
// scheduler ran the job again (an hour later) and the flood guard would be off, on a full disk most of all.
func (s *Service) purgeLoop(ctx context.Context) error {
	for {
		s.pass(ctx)
		s.passed(true)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		timer := time.NewTimer(PurgeEvery)
	wait:
		for {
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
				break wait
			case <-s.kick:
				since := s.now().Sub(s.lastStart)
				if since >= purgeGap {
					timer.Stop()
					break wait
				}
				timer.Reset(purgeGap - since) // too early: deferred to the end of the gap, not dropped
				s.passed(false)
			}
		}
	}
}

// pass is one turn of the loop: one purge. A failure is logged and costs this pass only, and so does a panic.
func (s *Service) pass(ctx context.Context) {
	defer func() {
		if r := recover(); r != nil {
			s.cfg.Log.ErrorContext(ctx, "logs: the purge panicked", "panic", fmt.Sprint(r), "stack", string(debug.Stack()))
		}
	}()
	s.lastStart = s.now() // a failed pass counts too: a failing disk is not retried more than once a purgeGap
	if _, err := s.Purge(ctx); err != nil && ctx.Err() == nil {
		s.cfg.Log.WarnContext(ctx, "logs: the purge failed", "err", err)
	}
	if s.cfg.Events != nil {
		s.relayKept(ctx) // announcements that failed, when no new batch came to carry them
	}
}

func (s *Service) passed(ran bool) {
	if s.afterPass != nil {
		s.afterPass(ran)
	}
}
