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
	Expired int // lines older than the retention
	Over    int // oldest lines removed because logs.db took more than the storage limit or the disk room
}

// Purge deletes the lines older than the retention (INV-4) and, whatever the retention, the oldest ones while the pages logs.db uses
// are over the bound (the storage limit, or the disk room that leaves the disk floor free, whichever is lower: limits), down to 90% of
// it and never under the newest keepMin bytes when the disk is the bound (limits.cutTo). It deletes in chunks of s.chunk rows, one transaction each, so the writer of logs.db is free between two chunks and ctx is
// honoured between them; after deleting, it hands the free pages back to the filesystem (shrink). It also drops counters older than two
// days and the "last received" of sources that no longer exist. With nothing expired and nothing over, it runs no delete of lines and
// writes no audit row. A cut for space is recorded in logs_volume (the page says what limits the days kept), and a cut by the disk
// floor tells the administrators once (tellDisk); a pause of storing that started or ended is recorded and told once (tellPause), and
// a pass that starts a pause sends only the pause's notice.
//
// Audit (SYS-3): the two databases cannot share a transaction, so a purge that has something to delete first writes
// "logs.purge_started" (cutoff and bound) to the main database, and nothing is deleted if that fails; whatever the purge
// then does, on every way out (done, an error, a cancelled context, even before the first chunk), it writes "logs.purge"
// with the counts (possibly 0), under a context that outlives the cancellation. A crash between the two leaves the
// started row and no end row, which says a purge was under way.
func (s *Service) Purge(ctx context.Context) (res PurgeResult, err error) {
	days, err := s.Retention(ctx)
	if err != nil {
		return res, err
	}
	cutoff := store.FormatTS(s.now().Add(-time.Duration(days) * 24 * time.Hour))
	var expired int
	if err := s.cfg.Volume.Reader().QueryRowContext(ctx, `SELECT count(*) FROM (SELECT 1 FROM logs_events WHERE ts < ? LIMIT 1)`, cutoff).Scan(&expired); err != nil {
		return res, fmt.Errorf("logs: looking for expired lines: %w", err)
	}
	p, err := measure(ctx, s.cfg.Volume.Reader())
	if err != nil {
		return res, err
	}
	lim, _, err := s.limitsFor(ctx, func() (int64, error) { return p.file, nil }, true)
	if err != nil {
		return res, err
	}
	bound, byDisk := lim.effective(), lim.byDisk()
	over := p.used > bound
	if expired > 0 || over {
		why := boundText(lim)
		err = s.cfg.Config.Write(ctx, func(tx *sql.Tx) error {
			return s.cfg.Audit.Append(ctx, tx, audit.Entry{User: "system", Action: "logs.purge_started", Target: "logs",
				Detail: fmt.Sprintf("lines older than %s (%d days); %s", cutoff, days, why)})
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
					Detail: fmt.Sprintf("%d lines older than %d days, %d over the bound; %s", res.Expired, days, res.Over, why)})
			})
			if aerr != nil {
				err = errors.Join(err, aerr)
			}
		}()
		if expired > 0 {
			if res.Expired, err = s.deleteChunks(ctx, `DELETE FROM logs_events WHERE id IN (SELECT id FROM logs_events WHERE ts < ? ORDER BY ts, id LIMIT ?) RETURNING length(CAST(line AS BLOB))`, cutoff, 0); err != nil {
				return res, err
			}
		}
		if over {
			if res.Over, err = s.deleteChunks(ctx, `DELETE FROM logs_events WHERE id IN (SELECT id FROM logs_events ORDER BY id LIMIT ?) RETURNING length(CAST(line AS BLOB))`, nil, lim.cutTo()); err != nil {
				return res, err
			}
			if res.Over > 0 {
				if err = s.noteSpaceCut(ctx, byDisk); err != nil {
					return res, err
				}
			}
		}
	}
	if err := s.dropStale(ctx); err != nil {
		return res, err
	}
	if err := s.shrink(ctx); err != nil {
		return res, err
	}
	if p, err = measure(ctx, s.cfg.Volume.Reader()); err != nil {
		return res, err
	}
	paused, err := s.tellPause(ctx, lim)
	if err != nil {
		return res, err
	}
	return res, s.tellDisk(ctx, lim, p.used, res.Over > 0 && byDisk, paused) // one notice for one event: the pause's
}

// boundText says, for the audit, what bounds the space of the logs at this purge.
func boundText(l limits) string {
	switch b := l.effective(); {
	case !l.disk && l.max == 0:
		return fmt.Sprintf("logs kept under %d bytes on disk by the default limit (no storage limit, the free disk space not known)", b)
	case l.byDisk():
		return fmt.Sprintf("logs kept under %d bytes on disk by the disk floor (%d bytes left free)", b, l.floor)
	default:
		return fmt.Sprintf("logs kept under %d bytes on disk by the storage limit", b)
	}
}

// rowBytesMax is more than the pages one row of logs_events and its index entries take (a line is at most MaxLineBytes): a chunk of
// (bytes over the target / rowBytesMax) rows frees no more than those bytes.
const rowBytesMax = 2 * MaxLineBytes

// deleteChunks runs a "delete up to N rows, returning the bytes of each" statement until it deletes fewer rows than asked, or, when
// keep > 0, until the pages logs.db uses are at most keep (measured inside each chunk's transaction, before and after it deletes; the
// statement then takes only the chunk size). N is s.chunk, and when keep > 0 no more than the rows that the bytes over keep could hold
// (rowBytesMax each), so that the last chunks do not cut far under keep. arg is the statement's first argument when it is not nil; the
// chunk size is the last. It subtracts the deleted line bytes from logs_volume.line_bytes in the same transaction (an older binary reads
// that counter) and returns the rows deleted.
func (s *Service) deleteChunks(ctx context.Context, stmt string, arg any, keep int64) (total int, err error) {
	for {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		n, want := 0, s.chunk
		var left pages
		skip := false
		err = s.cfg.Volume.Write(ctx, func(tx *sql.Tx) error {
			if keep > 0 { // under the target already (another purge, or the expired lines just deleted): delete nothing more
				p, err := measure(ctx, tx)
				if err != nil {
					return err
				}
				if skip = p.used <= keep; skip {
					return nil
				}
				want = int(min(int64(s.chunk), max(1, (p.used-keep+rowBytesMax-1)/rowBytesMax)))
			}
			args := []any{want}
			if arg != nil {
				args = []any{arg, want}
			}
			rows, err := tx.QueryContext(ctx, stmt, args...)
			if err != nil {
				return fmt.Errorf("logs: purging lines: %w", err)
			}
			var freed int64
			n = 0
			for rows.Next() {
				var b int64
				if err := rows.Scan(&b); err != nil {
					_ = rows.Close()
					return fmt.Errorf("logs: purging lines: %w", err)
				}
				freed += b
				n++
			}
			if err := errors.Join(rows.Err(), rows.Close()); err != nil {
				return fmt.Errorf("logs: purging lines: %w", err)
			}
			if _, err := tx.ExecContext(ctx, `UPDATE logs_volume SET line_bytes = max(0, line_bytes - ?) WHERE id = 1`, freed); err != nil {
				return fmt.Errorf("logs: counting bytes: %w", err)
			}
			if keep > 0 {
				left, err = measure(ctx, tx)
			}
			return err
		})
		if err != nil {
			return total, err
		}
		if skip {
			return total, nil
		}
		total += n
		if s.afterChunk != nil {
			s.afterChunk()
		}
		if n < want || (keep > 0 && left.used <= keep) {
			return total, nil
		}
	}
}

func (s *Service) dropStale(ctx context.Context) error {
	ids, err := s.sourceIDs(ctx)
	if err != nil {
		return err
	}
	days, err := s.Retention(ctx)
	if err != nil {
		return err
	}
	return s.cfg.Volume.Write(ctx, func(tx *sql.Tx) error {
		// The signature counters are kept for exactly BaselineDays+2 days whatever the retention (the baseline reads them and nothing
		// else does, and a longer retention must not grow them: with the caps they are bounded, see MaxMinedPerDay). The sample is a
		// copy of a line, so it goes when the line would: a sample whose row is older than the retention is blanked (only with a
		// retention of 7 days, the one shorter than the days kept), by a range of the key and not by a scan.
		now := s.now().UTC()
		if _, err := tx.ExecContext(ctx, `DELETE FROM logs_signature_daily WHERE day < ?`, now.Add(-(BaselineDays+2)*24*time.Hour).Format("2006-01-02")); err != nil {
			return fmt.Errorf("logs: dropping old signature counters: %w", err)
		}
		if days < BaselineDays+2 {
			cut := now.Add(-time.Duration(days) * 24 * time.Hour)
			if _, err := tx.ExecContext(ctx, blankSamplesSQL, cut.Format("2006-01-02"), store.FormatTS(cut)); err != nil {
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
		if _, err := tx.ExecContext(ctx, `DELETE FROM logs_ioc_hits WHERE ts < ?`, store.FormatTS(now.Add(-time.Duration(days)*24*time.Hour))); err != nil { // kept as long as the lines (INV-4)
			return fmt.Errorf("logs: dropping old bad connections: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM logs_anomaly_sent WHERE sent_at < ?`, store.FormatTS(now.Add(-72*time.Hour))); err != nil {
			return fmt.Errorf("logs: dropping old announcements: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM logs_source_buckets WHERE bucket < ?`, s.now().Add(-48*time.Hour).Unix()/bucketSeconds); err != nil {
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
		return nil
	})
}

// Jobs returns the jobs of the module (a Housekeeping job: core runs it whether the module is on or off). The purge job's Run is long-lived: it
// lives until its context ends, which is when the process shuts down (the job is Housekeeping: it keeps purging past
// the retention while the module is off, and a module toggle does not cancel it), so core/jobs cancels a purge in the middle
// at shutdown and its panic recovery covers it. It purges on entry, then waits for the next kick (Ingest over the bound, a new
// storage limit; skipped when the last purge started less than purgeGap ago) or PurgeEvery.
// Core records one history row when Run ends, so the history shows one long run per process, not one per hour.
func Jobs(svc *Service) []jobs.Job {
	return []jobs.Job{
		{Module: ModuleID, Name: "purge", Every: PurgeEvery, Housekeeping: true, Run: svc.purgeLoop},
		// The syslog listener is NOT housekeeping: it opens ports, so it runs only while the module is on (SYS-5).
		{Module: ModuleID, Name: "syslog", Every: SyslogRetry, Run: svc.runSyslog},
		// Not housekeeping either: it announces, so it runs only while the module is on (SYS-5).
		anomalyJob(svc),
		// Not housekeeping: it sends data out, so it runs only while the module is on (SYS-5, FORBID-3).
		{Module: ModuleID, Name: "siem", Every: SyslogRetry, Run: svc.runSiem},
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
		s.retryIOC(ctx) // bad connections whose announcement failed, when no new batch came to carry them
	}
}

func (s *Service) passed(ran bool) {
	if s.afterPass != nil {
		s.afterPass(ran)
	}
}
