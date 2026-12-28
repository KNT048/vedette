package logs

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/modules/logs/signature"
	"github.com/knt048/vedette/modules/logs/story"
)

// The stored events (logs_sec_events): what the lines say happened. Ingest adds them in the batch's own transaction, the loop of the
// stories reads them in the order of seq, and the Activity page shows them.

// secDetail is the detail column: what only the rules read.
type secDetail struct {
	Group          string         `json:"group,omitempty"`
	Assigned       netip.Addr     `json:"assigned,omitzero"`
	Copy           bool           `json:"copy,omitempty"`
	General        bool           `json:"general,omitempty"`
	Taught         bool           `json:"taught,omitempty"`
	Form           string         `json:"form,omitempty"`
	Weight         int            `json:"weight,omitempty"`
	Unsure         uint8          `json:"unsure,omitempty"`
	Tried          []string       `json:"tried,omitempty"`
	TriedN         []int          `json:"tried_n,omitempty"`
	MoreTried      bool           `json:"more_tried,omitempty"`
	RefusedAddr    int            `json:"refused_addr,omitempty"`
	RefusedWho     int            `json:"refused_who,omitempty"`
	RefusedAddrDay int            `json:"refused_addr_day,omitempty"`
	RefusedWhoDay  int            `json:"refused_who_day,omitempty"`
	Targets        int            `json:"targets,omitempty"`
	Listed         *story.Listed  `json:"listed,omitempty"`
	Report         int64          `json:"report,omitempty"`
	Answer         *story.Answer  `json:"answer,omitempty"`
	Noticed        *story.Noticed `json:"noticed,omitempty"`
}

func detailOfRow(r story.Row) (string, error) {
	raw, err := json.Marshal(secDetail{Group: r.Group, Assigned: r.Assigned, Copy: r.Copy, General: r.General, Taught: r.Taught, Form: r.Form, Weight: r.Weight, Unsure: r.Unsure,
		Tried: r.Tried, TriedN: r.TriedN, MoreTried: r.MoreTried, RefusedAddr: r.RefusedAddr, RefusedWho: r.RefusedWho, RefusedAddrDay: r.RefusedAddrDay, RefusedWhoDay: r.RefusedWhoDay,
		Targets: r.Targets, Listed: r.Listed, Report: r.Report, Answer: r.Answer, Noticed: r.Noticed})
	if err != nil {
		return "", fmt.Errorf("logs: encoding an event: %w", err)
	}
	return string(raw), nil
}

// addrText is an address as a column holds it: "" for none.
func addrText(a netip.Addr) string {
	if !a.IsValid() {
		return ""
	}
	return a.String()
}

// nextSeq hands out n change counters in tx and returns the first.
func nextSeq(ctx context.Context, tx *sql.Tx, n int) (first int64, err error) {
	var last int64
	if err := tx.QueryRowContext(ctx, `UPDATE logs_sec_state SET seq = seq + ? WHERE id = 1 RETURNING seq`, n).Scan(&last); err != nil {
		return 0, fmt.Errorf("logs: numbering events: %w", err)
	}
	return last - int64(n) + 1, nil
}

// insertSecRow adds one row that no other line joins, with the next change counter: an event the box notes itself (a scan, a listed
// destination, a report, an answer). It returns the id and the counter.
func insertSecRow(ctx context.Context, tx *sql.Tx, r story.Row) (id, seq int64, err error) {
	if seq, err = nextSeq(ctx, tx, 1); err != nil {
		return 0, 0, err
	}
	ps := newPrepared(tx)
	defer ps.close()
	if err := insertSec(ctx, ps, r, seq, ""); err != nil {
		return 0, 0, err
	}
	if err := tx.QueryRowContext(ctx, `SELECT id FROM logs_sec_events WHERE seq = ?`, seq).Scan(&id); err != nil {
		return 0, 0, fmt.Errorf("logs: storing an event: %w", err)
	}
	return id, seq, nil
}

func lineAtText(r story.Row) string {
	if r.LineAt.IsZero() {
		return ""
	}
	return store.FormatTS(r.LineAt)
}

// insertSec writes a new row with the change counter seq; fold "" for one that no other line joins.
func insertSec(ctx context.Context, ps *prepared, r story.Row, seq int64, fold string) error {
	detail, err := detailOfRow(r)
	if err != nil {
		return err
	}
	var key any
	if fold != "" {
		key = fold
	}
	_, err = ps.exec(ctx, `INSERT INTO logs_sec_events (seq, first_at, at, source_id, type, ok, class, action, admin, account, who, from_ip, object, detail, count, line_first, line_last, line_at, fold)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, seq, store.FormatTS(r.FirstAt), store.FormatTS(r.At), r.SourceID, r.Type, r.OK, r.Class, r.Action, r.Admin,
		r.Account, r.Who, addrText(r.From), r.Object, detail, max(r.Count, 1), r.LineFirst, r.LineLast, lineAtText(r), key)
	if err != nil {
		return fmt.Errorf("logs: storing an event: %w", err)
	}
	return nil
}

const secColumns = `id, seq, first_at, at, source_id, type, ok, class, action, admin, account, who, from_ip, object, detail, count, line_first, line_last, line_at`

// secRows reads rows: q starts with "SELECT "+secColumns.
func secRows(ctx context.Context, db querier, q string, args ...any) ([]story.Row, error) {
	rows, err := db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("logs: reading events: %w", err)
	}
	return scanSec(rows)
}

// scanSec reads and closes the rows of a query of secColumns.
func scanSec(rows *sql.Rows) ([]story.Row, error) {
	defer func() { _ = rows.Close() }()
	var out []story.Row
	for rows.Next() {
		var r story.Row
		var first, at, from, detail, lineAt string
		if err := rows.Scan(&r.ID, &r.Seq, &first, &at, &r.SourceID, &r.Type, &r.OK, &r.Class, &r.Action, &r.Admin, &r.Account, &r.Who, &from, &r.Object, &detail, &r.Count, &r.LineFirst, &r.LineLast, &lineAt); err != nil {
			return nil, fmt.Errorf("logs: reading events: %w", err)
		}
		if err := fillRow(&r, first, at, from, detail, lineAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("logs: reading events: %w", err)
	}
	return out, nil
}

func fillRow(r *story.Row, first, at, from, detail, lineAt string) error {
	var d secDetail
	errs := []error{json.Unmarshal([]byte(detail), &d)}
	parse := func(s string) time.Time {
		if s == "" {
			return time.Time{}
		}
		t, err := time.Parse(time.RFC3339Nano, s)
		errs = append(errs, err)
		return t
	}
	r.FirstAt, r.At, r.LineAt = parse(first), parse(at), parse(lineAt)
	if from != "" {
		a, err := netip.ParseAddr(from)
		errs = append(errs, err)
		r.From = a
	}
	r.Group, r.Assigned, r.Copy, r.General, r.Taught, r.Form, r.Weight, r.Unsure = d.Group, d.Assigned, d.Copy, d.General, d.Taught, d.Form, d.Weight, d.Unsure
	r.Tried, r.TriedN, r.MoreTried, r.RefusedAddr, r.RefusedWho, r.RefusedAddrDay, r.RefusedWhoDay = d.Tried, d.TriedN, d.MoreTried, d.RefusedAddr, d.RefusedWho, d.RefusedAddrDay, d.RefusedWhoDay
	r.Targets, r.Listed, r.Report, r.Answer, r.Noticed = d.Targets, d.Listed, d.Report, d.Answer, d.Noticed
	if err := errors.Join(errs...); err != nil {
		return fmt.Errorf("logs: reading the event %d: %w", r.ID, err)
	}
	return nil
}

// secAfter reads the rows the rules have not seen, in the order of their lines, at most limit.
func secAfter(ctx context.Context, db querier, cursor int64, limit int) ([]story.Row, error) {
	return secRows(ctx, db, `SELECT `+secColumns+` FROM logs_sec_events WHERE seq > ? ORDER BY seq LIMIT ?`, cursor, limit)
}

// secUpTo reads the rows of the time since since that the rules have seen (up to the cursor), in the order of their lines.
func secUpTo(ctx context.Context, db querier, cursor int64, since time.Time) ([]story.Row, error) {
	return secRows(ctx, db, `SELECT `+secColumns+` FROM logs_sec_events WHERE at >= ? AND seq <= ? ORDER BY seq`, store.FormatTS(since), cursor)
}

// volumeExec runs one statement in a transaction of logs.db.
func (s *Service) volumeExec(ctx context.Context, q string, args ...any) error {
	if err := s.cfg.Volume.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, q, args...)
		return err
	}); err != nil {
		return fmt.Errorf("logs: writing events: %w", err)
	}
	return nil
}

// Coverage is what the box reads from a source besides connections, and when it last did (SourceCoverage of contract.ts).
type Coverage struct {
	Reads     signature.Reads `json:"reads"`
	SigninAt  *time.Time      `json:"signin_at"`
	RefusedAt *time.Time      `json:"refused_at"`
	ChangeAt  *time.Time      `json:"change_at"`
	Events24h int             `json:"events_24h"`
	Over24h   int             `json:"over_24h"`
	Learned   string          `json:"learned"` // Learned…: what the box learned about its lines
}
