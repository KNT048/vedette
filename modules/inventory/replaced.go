package inventory

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/knt048/vedette/core/apierr"
	"github.com/knt048/vedette/core/store"
)

// A person's value that a newer reading replaced (INV-73): when a person's version of a line or their OS of the device lapses (INV-52,
// INV-41), the lapse writes one inv_replaced row in its own transaction, and the device page says it once, where the person looks (the
// line's row, or the device's OS), for replacedDays: "Your version 7.2.5 (set by …, 2 Dec) was replaced on 18 Dec: the agent reports
// 7.2.7." Nothing else writes a row: a source that reads the line again, or a line no person gave a value, never makes one. A note
// ends for good when a person hides it (DismissReplaced) or gives a value there again (endReplacedLine, endReplacedOS); a later lapse
// of that new value is a new row, a new note.

// replacedDays is how long a note shows after its lapse.
const replacedDays = 30

// The fields a note is about.
const (
	replacedSoftware = "software"
	replacedOS       = "os"
)

// Replaced is a person's value a newer reading replaced, as the device page shows it (contract.ts Replaced).
type Replaced struct {
	ID        string `json:"id"`         // the key of Dismiss (POST /inventory/devices/{id}/replaced/{rid}/dismiss)
	Entered   string `json:"entered"`    // what the person gave: "7.2.5", "Alpine Linux 3.20"
	EnteredBy string `json:"entered_by"` // who gave it; "" when not known
	EnteredAt string `json:"entered_at"`
	Reads     string `json:"reads"`  // the newer release that replaced it: "7.2.7", "Alpine Linux 3.23"
	Source    string `json:"source"` // the class of the source that reads it: agent, snmp, nmap, scan, passive
	At        string `json:"at"`     // when it was replaced
}

// replacedRow is one lapse to record.
type replacedRow struct {
	assetID, softwareID, field, display, entered, enteredBy, enteredAt, reads, source, at string
}

// recordReplaced writes one note of a lapse, in the lapse's transaction.
func recordReplaced(ctx context.Context, tx *sql.Tx, r replacedRow) error {
	if strings.TrimSpace(r.entered) == "" || strings.TrimSpace(r.reads) == "" {
		return nil // nothing a person can read: no note
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO inv_replaced (asset_id, software_id, field, display, entered, entered_by, entered_at, reads, source, ts)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, r.assetID, nullStr(r.softwareID), r.field, clip(cmpOr(r.display, r.entered), 253), clip(r.entered, 253),
		nullStr(clip(r.enteredBy, 320)), r.enteredAt, clip(r.reads, 253), clip(r.source, 40), r.at); err != nil {
		return fmt.Errorf("inventory: record a replaced value: %w", err)
	}
	return nil
}

// endReplacedLine ends the open notes of a line made before a person's value given at (an entry or a "not installed" mark): they
// answered it. dismissed_by stays NULL (the person did not hide it; their new value is in the line's history and audit).
func endReplacedLine(ctx context.Context, tx *sql.Tx, lineID, at, now string) error {
	if _, err := tx.ExecContext(ctx, `UPDATE inv_replaced SET dismissed_at = ? WHERE software_id = ? AND dismissed_at IS NULL AND ts <= ?`, now, lineID, at); err != nil {
		return fmt.Errorf("inventory: end a replaced note: %w", err)
	}
	return nil
}

// endReplacedOS ends the open notes of the device's OS: a person set an OS again.
func endReplacedOS(ctx context.Context, tx *sql.Tx, assetID, now string) error {
	if _, err := tx.ExecContext(ctx, `UPDATE inv_replaced SET dismissed_at = ? WHERE asset_id = ? AND field = 'os' AND dismissed_at IS NULL`, now, assetID); err != nil {
		return fmt.Errorf("inventory: end a replaced note: %w", err)
	}
	return nil
}

// replacedNotes reads the notes a device shows now: of each line (by its id) and of the OS, the newest note made within replacedDays of
// now that no one hid or answered. A line whose value is a person's again, or is marked not installed, shows none (lines: the device's
// software lines, read with softwareLines); neither does an OS a person set again.
func replacedNotes(ctx context.Context, q querier, assetID string, now time.Time, lines []SoftwareLine, manualOS bool) (map[string]*Replaced, *Replaced, error) {
	since := store.FormatTS(now.Add(-replacedDays * 24 * time.Hour))
	rows, err := q.QueryContext(ctx, `SELECT id, ifnull(software_id, ''), field, entered, ifnull(entered_by, ''), entered_at, reads, source, ts FROM inv_replaced
		WHERE asset_id = ? AND dismissed_at IS NULL AND ts >= ? ORDER BY ts DESC, id DESC`, assetID, since)
	if err != nil {
		return nil, nil, fmt.Errorf("inventory: read replaced values: %w", err)
	}
	defer func() { _ = rows.Close() }()
	persons := map[string]bool{} // the lines whose value a person gives now: a note there is answered
	for _, l := range lines {
		persons[l.ID] = l.Source == sourceManual || l.NotInstalled
	}
	byLine := map[string]*Replaced{}
	var os *Replaced
	for rows.Next() {
		var id int64
		var line, field string
		var r Replaced
		if err := rows.Scan(&id, &line, &field, &r.Entered, &r.EnteredBy, &r.EnteredAt, &r.Reads, &r.Source, &r.At); err != nil {
			return nil, nil, fmt.Errorf("inventory: read replaced values: %w", err)
		}
		r.ID = strconv.FormatInt(id, 10)
		switch {
		case field == replacedOS:
			if os == nil && !manualOS {
				os = &r
			}
		case line != "":
			if _, ok := byLine[line]; !ok && !persons[line] {
				byLine[line] = &r
			}
		}
	}
	return byLine, os, rows.Err()
}

// lineReplaced is, for the matcher (MatchSoftware.Replaced), the newest note of each line made within replacedDays of now that a
// person's new value did not end; hidden notes count (hiding a note on the page changes nothing of what happened).
func lineReplaced(ctx context.Context, q querier, assetID string, now time.Time) (map[string]*Replaced, error) {
	since := store.FormatTS(now.Add(-replacedDays * 24 * time.Hour))
	rows, err := q.QueryContext(ctx, `SELECT id, software_id, entered, ifnull(entered_by, ''), entered_at, reads, source, ts FROM inv_replaced
		WHERE asset_id = ? AND software_id IS NOT NULL AND (dismissed_at IS NULL OR dismissed_by IS NOT NULL) AND ts >= ? ORDER BY ts DESC, id DESC`, assetID, since)
	if err != nil {
		return nil, fmt.Errorf("inventory: read replaced values: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]*Replaced{}
	for rows.Next() {
		var id int64
		var line string
		var r Replaced
		if err := rows.Scan(&id, &line, &r.Entered, &r.EnteredBy, &r.EnteredAt, &r.Reads, &r.Source, &r.At); err != nil {
			return nil, fmt.Errorf("inventory: read replaced values: %w", err)
		}
		r.ID = strconv.FormatInt(id, 10)
		if _, ok := out[line]; !ok {
			out[line] = &r
		}
	}
	return out, rows.Err()
}

// DismissReplaced hides one note of a replaced value for good (INV-73). Hiding a hidden note again changes nothing and writes nothing.
// 404 not_found when the device or the note on it does not exist.
func (s *Service) DismissReplaced(ctx context.Context, actor, assetID, noteID string) error {
	id, err := strconv.ParseInt(noteID, 10, 64)
	if err != nil || id <= 0 {
		return noReplaced()
	}
	return s.write(ctx, func(tx *sql.Tx, _ *outbox) error {
		var display, entered, reads string
		var dismissed sql.NullString
		err := tx.QueryRowContext(ctx, `SELECT display, entered, reads, dismissed_at FROM inv_replaced WHERE id = ? AND asset_id = ?`, id, assetID).
			Scan(&display, &entered, &reads, &dismissed)
		if errors.Is(err, sql.ErrNoRows) {
			return noReplaced()
		}
		if err != nil {
			return fmt.Errorf("inventory: read a replaced value: %w", err)
		}
		if dismissed.Valid {
			return nil
		}
		if _, err := tx.ExecContext(ctx, `UPDATE inv_replaced SET dismissed_at = ?, dismissed_by = ? WHERE id = ?`, s.now(), nullStr(clip(actor, 320)), id); err != nil {
			return fmt.Errorf("inventory: hide a replaced value: %w", err)
		}
		return s.auditTx(ctx, tx, actor, "inventory.replaced_note_dismissed", deviceName(ctx, tx, assetID)+": "+display, entered+" → "+reads)
	})
}

// noReplaced is the 404 of a note the device does not have.
func noReplaced() *apierr.Error {
	return apierr.New(404, apierr.CodeNotFound, "No such note on this device.")
}

// ReplacedSince counts, for the daily summary (notify SummarySources.Replaced), the values people entered that a newer reading replaced
// in [from, to) and that no one has answered or hidden yet (INV-73): each lapse falls in exactly one span, so each is counted once.
// device is the device they are all on when there is one, "" otherwise.
func (s *Service) ReplacedSince(ctx context.Context, from, to time.Time) (n int, device string, err error) {
	var devices int
	var one sql.NullString
	// a note the page cannot show is not counted: an ignored device's, or one of a line no longer shown (removed, or gone)
	if err := s.db.Reader().QueryRowContext(ctx, `SELECT count(*), count(DISTINCT r.asset_id), min(r.asset_id) FROM inv_replaced r JOIN inv_asset a ON a.id = r.asset_id
		WHERE r.dismissed_at IS NULL AND r.ts >= ? AND r.ts < ? AND a.ignored_at IS NULL
		AND (r.field = 'os' OR EXISTS (SELECT 1 FROM inv_software w WHERE w.id = r.software_id AND w.asset_id = r.asset_id AND w.state <> 'removed'))`,
		store.FormatTS(from), store.FormatTS(to)).Scan(&n, &devices, &one); err != nil {
		return 0, "", fmt.Errorf("inventory: count replaced values: %w", err)
	}
	if devices == 1 {
		device = one.String
	}
	return n, device, nil
}
