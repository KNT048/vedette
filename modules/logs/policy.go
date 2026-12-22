package logs

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/knt048/vedette/core/apierr"
	"github.com/knt048/vedette/core/audit"
)

// How each source keeps its lines (INV-4): saved or only read, for how long, and in how much space. The mirror port is a source like
// the others here (MirrorSourceID); so is a deleted source whose lines are still kept.
const (
	// MinSourceBytes is the least storage limit of one source (0.1 GB); the most is MaxMaxBytes.
	MinSourceBytes = 100_000_000
	// rowOverhead is about what one stored line takes on disk besides its text: the row's other columns and its entries in the two
	// indexes (measured on a box with 2.4 million firewall lines: 237 bytes; a short mirror line takes about 170).
	rowOverhead = 200
	// IocKeep is how long a connection to a listed destination is kept, whatever the sources keep of their lines (MaxIocRows bounds it too).
	IocKeep = 180 * 24 * time.Hour
)

// KeepChoices are the hours a source may keep its lines; the default is 30 days (7 for the mirror port).
var KeepChoices = []int{24, 7 * 24, 30 * 24, 90 * 24, 180 * 24}

// Policy is how a source keeps its lines (SourceStorage of contract.ts).
type Policy struct {
	SaveLines bool   `json:"save_lines"`
	KeepHours int    `json:"keep_hours"`
	MaxBytes  *int64 `json:"max_bytes"` // nil: no limit of its own, the shared limit holds
}

func (p Policy) keep() time.Duration { return time.Duration(p.KeepHours) * time.Hour }

func (p Policy) describe() string {
	if !p.SaveLines {
		return "lines not saved"
	}
	limit := "no limit of its own"
	if p.MaxBytes != nil {
		limit = "at most " + exactGB(*p.MaxBytes)
	}
	if p.KeepHours == 24 {
		return "lines saved for 24 hours, " + limit
	}
	return fmt.Sprintf("lines saved for %d days, %s", p.KeepHours/24, limit)
}

// Kept is what a source keeps now: about how many bytes of disk space (line text and rowOverhead) and since when.
type Kept struct {
	KeptBytes  int64      `json:"kept_bytes"`
	OldestLine *time.Time `json:"oldest_line_at"`
}

type namedPolicy struct {
	Policy
	name string
	// other: not in logs_sources (the mirror port, or a deleted source).
	other bool
}

// policies reads the rules of every source, the mirror port and the deleted sources that still have lines (one small read of the main
// database).
func (s *Service) policies(ctx context.Context) (map[string]namedPolicy, error) {
	rows, err := s.cfg.Config.Reader().QueryContext(ctx, `SELECT id, name, save_lines, keep_hours, max_bytes, 0 FROM logs_sources
		UNION ALL SELECT id, name, save_lines, keep_hours, max_bytes, 1 FROM logs_other_sources`)
	if err != nil {
		return nil, fmt.Errorf("logs: reading what the sources keep: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]namedPolicy{}
	for rows.Next() {
		var id string
		var p namedPolicy
		var limit sql.NullInt64
		if err := rows.Scan(&id, &p.name, &p.SaveLines, &p.KeepHours, &limit, &p.other); err != nil {
			return nil, fmt.Errorf("logs: reading what the sources keep: %w", err)
		}
		if limit.Valid {
			p.MaxBytes = &limit.Int64
		}
		out[id] = p
	}
	return out, rows.Err()
}

// otherNames names the lines of the mirror port and of deleted sources.
func otherNames(pol map[string]namedPolicy, names map[string]string) {
	for id, p := range pol {
		switch {
		case !p.other:
		case id == MirrorSourceID:
			names[id] = p.name
		default:
			names[id] = p.name + " (deleted)"
		}
	}
}

// SetPolicy changes how a source keeps its lines (PUT /logs/sources/{id}/storage; id "span" is the mirror port). The purge is woken, so
// a shorter time or a lower limit deletes the oldest lines now. Lines already kept stay when saving is turned off, until their time is up.
func (s *Service) SetPolicy(ctx context.Context, user, id string, in Policy) (Policy, error) {
	if !slices.Contains(KeepChoices, in.KeepHours) {
		return Policy{}, apierr.New(400, "bad_keep", "Lines can be kept for 24 hours, or 7, 30, 90 or 180 days.")
	}
	var limit any
	if in.MaxBytes != nil {
		if *in.MaxBytes < MinSourceBytes || *in.MaxBytes > MaxMaxBytes {
			return Policy{}, apierr.New(400, "bad_storage_limit", "The storage limit of a source must be from 0.1 GB to 100,000 GB, or no limit.")
		}
		limit = *in.MaxBytes
	}
	table := "logs_sources"
	if id == MirrorSourceID {
		table = "logs_other_sources"
	}
	err := s.cfg.Config.Write(ctx, func(tx *sql.Tx) error {
		var name string
		err := tx.QueryRowContext(ctx, `UPDATE `+table+` SET save_lines = ?, keep_hours = ?, max_bytes = ? WHERE id = ? RETURNING name`, in.SaveLines, in.KeepHours, limit, id).Scan(&name)
		if errors.Is(err, sql.ErrNoRows) {
			return notFound()
		}
		if err != nil {
			return fmt.Errorf("logs: saving what a source keeps: %w", err)
		}
		return s.cfg.Audit.Append(ctx, tx, audit.Entry{User: user, Action: "logs.source_storage", Target: name, Detail: in.describe()})
	})
	if err != nil {
		return Policy{}, err
	}
	s.startPurge()
	return in, nil
}

// sourceSize is a row of logs_source_size.
type sourceSize struct {
	id           string
	bytes, lines int64
}

// disk is about the disk space the lines take.
func (z sourceSize) disk() int64 { return z.bytes + z.lines*rowOverhead }

type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// sourceSizes reads what every source keeps, the largest first.
func sourceSizes(ctx context.Context, q querier) ([]sourceSize, error) {
	rows, err := q.QueryContext(ctx, `SELECT source_id, bytes, lines FROM logs_source_size WHERE lines > 0`)
	if err != nil {
		return nil, fmt.Errorf("logs: reading the size of the sources: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []sourceSize
	for rows.Next() {
		var z sourceSize
		if err := rows.Scan(&z.id, &z.bytes, &z.lines); err != nil {
			return nil, fmt.Errorf("logs: reading the size of the sources: %w", err)
		}
		out = append(out, z)
	}
	slices.SortFunc(out, func(a, b sourceSize) int {
		if d := b.disk() - a.disk(); d != 0 {
			return int(max(-1, min(1, d)))
		}
		if a.id < b.id {
			return -1
		}
		return 1
	})
	return out, rows.Err()
}

// keptBytes is about what every source together keeps on disk (the sum of sourceSize.disk): what the shared limit counts.
func keptBytes(ctx context.Context, q rowQuerier) (n int64, err error) {
	if err = q.QueryRowContext(ctx, `SELECT coalesce(sum(bytes + lines * ?), 0) FROM logs_source_size`, rowOverhead).Scan(&n); err != nil {
		return 0, fmt.Errorf("logs: reading the size of the sources: %w", err)
	}
	return n, nil
}

// kept is what each source keeps now, for the sources page.
func (s *Service) kept(ctx context.Context) (map[string]Kept, error) {
	sizes, err := sourceSizes(ctx, s.cfg.Volume.Reader())
	if err != nil {
		return nil, err
	}
	out := map[string]Kept{}
	for _, z := range sizes {
		k := Kept{KeptBytes: z.disk()}
		var ts sql.NullString
		if err := s.cfg.Volume.Reader().QueryRowContext(ctx, `SELECT min(ts) FROM logs_events WHERE source_id = ?`, z.id).Scan(&ts); err != nil {
			return nil, fmt.Errorf("logs: reading the oldest line of a source: %w", err)
		}
		if t, err := time.Parse("2006-01-02T15:04:05.000Z", ts.String); ts.Valid && err == nil {
			k.OldestLine = &t
		}
		out[z.id] = k
	}
	return out, nil
}

// addSize counts n lines of text bytes for a source, in the transaction that stores them.
func addSize(ctx context.Context, tx *sql.Tx, id string, bytes, n int64) error {
	if _, err := tx.ExecContext(ctx, `INSERT INTO logs_source_size (source_id, bytes, lines) VALUES (?, ?, ?) ON CONFLICT (source_id) DO UPDATE SET bytes = bytes + excluded.bytes, lines = lines + excluded.lines`, id, bytes, n); err != nil {
		return fmt.Errorf("logs: counting the size of a source: %w", err)
	}
	return nil
}

// settleSizes makes logs_source_size agree with logs_volume.line_bytes when it does not: after the migration that created the table, and
// after an older binary stored or deleted lines. It counts the lines of each source (an index scan, no line is read) and shares the
// bytes out by them: exact with one source, about right with more. The count is made on a reader (20 seconds for 2.5 million lines on a
// cold disk, measured) and the writer only adds the lines that arrived meanwhile, so no batch waits for it. Only the purge deletes
// lines, and it is the caller.
func (s *Service) settleSizes(ctx context.Context) error {
	var off bool
	if err := s.cfg.Volume.Reader().QueryRowContext(ctx, `SELECT line_bytes <> (SELECT coalesce(sum(bytes), 0) FROM logs_source_size) FROM logs_volume WHERE id = 1`).Scan(&off); err != nil {
		return fmt.Errorf("logs: checking the size of the sources: %w", err)
	}
	if !off {
		return nil
	}
	old, last, err := countSources(ctx, s.cfg.Volume.Reader(), `SELECT source_id, count(*), 0, max(id) FROM logs_events GROUP BY source_id`)
	if err != nil {
		return err
	}
	if s.afterCount != nil {
		s.afterCount()
	}
	return s.cfg.Volume.Write(ctx, func(tx *sql.Tx) error {
		late, _, err := countSources(ctx, tx, `SELECT source_id, count(*), sum(octet_length(line)), max(id) FROM logs_events WHERE id > ? GROUP BY source_id`, last)
		if err != nil {
			return err
		}
		var total int64
		if err := tx.QueryRowContext(ctx, `SELECT line_bytes FROM logs_volume WHERE id = 1`).Scan(&total); err != nil {
			return fmt.Errorf("logs: checking the size of the sources: %w", err)
		}
		p, err := measure(ctx, tx)
		if err != nil {
			return err
		}
		total = min(total, p.used) // the text of the lines is inside the pages: more is a wrong counter
		if _, err := tx.ExecContext(ctx, `DELETE FROM logs_source_size`); err != nil {
			return fmt.Errorf("logs: counting the size of a source: %w", err)
		}
		left, lines := total, int64(0)
		for _, z := range late {
			left -= z.bytes
			if err := addSize(ctx, tx, z.id, z.bytes, z.lines); err != nil {
				return err
			}
		}
		for _, z := range old {
			lines += z.lines
		}
		if left < 0 || lines == 0 { // the counter was too low, or nothing but the late lines is there
			total, left = total-left, 0
		}
		share := left
		for i, z := range old {
			z.bytes = min(left, int64(float64(share)/float64(lines)*float64(z.lines)))
			if i == len(old)-1 {
				z.bytes = left
			}
			left -= z.bytes
			if err := addSize(ctx, tx, z.id, z.bytes, z.lines); err != nil {
				return err
			}
		}
		_, err = tx.ExecContext(ctx, `UPDATE logs_volume SET line_bytes = ? WHERE id = 1`, total)
		return err
	})
}

// countSources runs a "source, lines, bytes, newest id" query and returns the rows and the newest id of all.
func countSources(ctx context.Context, q querier, query string, args ...any) (out []sourceSize, last int64, err error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, 0, fmt.Errorf("logs: counting the lines of the sources: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var z sourceSize
		var id int64
		if err := rows.Scan(&z.id, &z.lines, &z.bytes, &id); err != nil {
			return nil, 0, fmt.Errorf("logs: counting the lines of the sources: %w", err)
		}
		out, last = append(out, z), max(last, id)
	}
	return out, last, rows.Err()
}
