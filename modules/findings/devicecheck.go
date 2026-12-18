package findings

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"

	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/store"
)

// ErrCheckNotMutable answers hiding the "can't check" marker of a device that is not in that state.
var ErrCheckNotMutable = &APIError{"not_applicable", 409, "Only a device that cannot be checked yet can have this marker hidden."}

// A device's check state is derived when it is read, never stored as an outcome: fnd_device_check keeps only when the device was last
// matched and what that match could read of it; the match queue says whether another match of it is still to come.
//
// Order of the badge (DeviceStatusOf): checking, then findings, then possible, then cannot_check; a device matched with nothing to
// say about it is checked and clean.

// Device check states (contract.ts DeviceCheck.state).
const (
	CheckChecking    = "checking"
	CheckChecked     = "checked"
	CheckCannotCheck = "cannot_check"
	CheckWaitingData = "waiting_data"
)

// Why a device cannot be checked (DeviceCheck.reason).
const (
	ReasonVersionUnknown = "version_unknown" // a model, software or OS is known and only its version is missing
	ReasonNothingKnown   = "nothing_known"
)

// CheckLateAfter is how long a device may wait for its match before its state says the check is late: two passes.
const CheckLateAfter = 2 * ReconcileEvery

// DeviceCheck is where one device stands (contract.ts DeviceCheck).
type DeviceCheck struct {
	State     string  `json:"state"`
	CheckedAt *string `json:"checked_at"`
	Late      bool    `json:"late"`
	Muted     bool    `json:"muted"`
	Reason    *string `json:"reason"`
}

// hasVersion says a string names a release: it carries a digit ("Ubuntu 26.04", "JUNOS 15.1R7.9"; "Linux" does not).
func hasVersion(s string) bool { return strings.IndexFunc(s, unicode.IsDigit) >= 0 }

// checkReading is what a match could read of a device: readable says something has a version to compare, known that something at all
// names what it runs or is.
func checkReading(a Asset) (readable, known bool) {
	for _, sw := range a.Software {
		known = true
		if strings.TrimSpace(sw.Version) != "" {
			readable = true
		}
	}
	for _, os := range []string{a.OS, a.AgentOS, a.SNMPOS, a.ManualOS} {
		if strings.TrimSpace(os) != "" {
			known = true
			readable = readable || hasVersion(os)
		}
	}
	for _, st := range a.StatedOS {
		known = true
		readable = readable || hasVersion(st.OS)
	}
	if strings.TrimSpace(a.Model) != "" || strings.TrimSpace(a.SNMPModel) != "" {
		known = true
	}
	return readable, known
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// noteChecked records that the device was matched now, in the match's own transaction (every path that matches a device writes
// through it), with what the match read of it. A person's hiding of the "can't check" marker ends here when the device now has a
// version or another software line.
func noteChecked(ctx context.Context, tx *sql.Tx, a Asset, now time.Time) error {
	readable, known := checkReading(a)
	_, err := tx.ExecContext(ctx, `INSERT INTO fnd_device_check (device_id, checked_at, readable, known, lines) VALUES (?1, ?2, ?3, ?4, ?5)
		ON CONFLICT (device_id) DO UPDATE SET checked_at = excluded.checked_at, readable = excluded.readable, known = excluded.known,
		lines = excluded.lines,
		muted_lines = CASE WHEN excluded.readable = 1 OR excluded.lines > ifnull(muted_lines, excluded.lines) THEN NULL ELSE muted_lines END`,
		a.ID, store.FormatTS(now), b2i(readable), b2i(known), len(a.Software))
	if err != nil {
		return fmt.Errorf("findings: recording when a device was checked: %w", err)
	}
	return nil
}

// checkRow is one fnd_device_check row.
type checkRow struct {
	at              time.Time
	readable, known bool
	muted           bool
}

// checkOf is the one rule of a device's check state. row is nil for a device never matched; waiting is when the oldest match still
// asked of it was queued (zero when none is); passes is how many passes ended since the service started.
func checkOf(row *checkRow, waiting time.Time, passes int, now time.Time) DeviceCheck {
	c := DeviceCheck{State: CheckChecked}
	if row != nil {
		at := store.FormatTS(row.at)
		c.CheckedAt = &at
	}
	switch {
	case !waiting.IsZero():
		c.State = CheckChecking
		c.Late = now.Sub(waiting) > CheckLateAfter
	case row == nil:
		c.State = CheckChecking
		c.Late = passes >= 2 // the passes match every device: a device still unmatched after two of them is late
	case !row.readable:
		c.State = CheckCannotCheck
		r := ReasonNothingKnown
		if row.known {
			r = ReasonVersionUnknown
		}
		c.Reason = &r
		c.Muted = row.muted
	}
	return c
}

// DeviceChecks is the check state of every device a person added and did not ignore (the Vedette box and the public targets have
// none): the one rule the Devices list, the device page and Home read.
func (s *Service) DeviceChecks(ctx context.Context) (map[string]DeviceCheck, error) {
	ids, err := s.cfg.Inventory.AssetIDs(ctx)
	if err != nil {
		return nil, fmt.Errorf("findings: reading the devices for their check state: %w", err)
	}
	views, err := s.cfg.Inventory.Assets(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("findings: reading the devices for their check state: %w", err)
	}
	var mine []string
	for _, id := range ids {
		if v, ok := views[id]; ok && v.Approved && !v.Ignored && !v.Box && v.Public == nil {
			mine = append(mine, id)
		}
	}
	rows, err := s.cfg.DB.Reader().QueryContext(ctx, `SELECT device_id, checked_at, readable, known, muted_lines IS NOT NULL FROM fnd_device_check`)
	if err != nil {
		return nil, fmt.Errorf("findings: reading when devices were checked: %w", err)
	}
	defer func() { _ = rows.Close() }()
	have := map[string]*checkRow{}
	for rows.Next() {
		var id, at string
		var r checkRow
		if err := rows.Scan(&id, &at, &r.readable, &r.known, &r.muted); err != nil {
			return nil, fmt.Errorf("findings: reading when devices were checked: %w", err)
		}
		r.at, _ = time.Parse(time.RFC3339Nano, at)
		have[id] = &r
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("findings: reading when devices were checked: %w", err)
	}
	var waiting map[string]time.Time
	if s.cfg.WaitingSince != nil && len(mine) > 0 {
		if waiting, err = s.cfg.WaitingSince(ctx, mine); err != nil {
			return nil, fmt.Errorf("findings: reading the devices waiting for a match: %w", err)
		}
	}
	now, passes := s.now(), int(s.passes.Load())
	out := make(map[string]DeviceCheck, len(mine))
	for _, id := range mine {
		out[id] = checkOf(have[id], waiting[id], passes, now)
	}
	return out, nil
}

// MuteCheck hides (muted) or shows again the "can't check" marker of a device, and its count on Home. It is a light mute: matching
// is untouched (it is never "ignore"), and the next match clears it by itself once a version or another software line is there.
func (s *Service) MuteCheck(ctx context.Context, actor, deviceID string, muted bool) error {
	if err := ValidUser(actor); err != nil {
		return err
	}
	return s.write(ctx, func(tx *sql.Tx, _ time.Time, _ func(string, any)) error {
		var readable int
		if err := tx.QueryRowContext(ctx, `SELECT readable FROM fnd_device_check WHERE device_id = ?`, deviceID).Scan(&readable); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrCheckNotMutable
			}
			return fmt.Errorf("findings: reading when a device was checked: %w", err)
		}
		if readable == 1 {
			return ErrCheckNotMutable
		}
		set, action := `muted_lines = NULL`, "findings.check_unmuted"
		if muted {
			set, action = `muted_lines = lines`, "findings.check_muted"
		}
		if _, err := tx.ExecContext(ctx, `UPDATE fnd_device_check SET `+set+` WHERE device_id = ?`, deviceID); err != nil {
			return fmt.Errorf("findings: hiding the can't-check marker: %w", err)
		}
		return s.cfg.Audit.Append(ctx, tx, audit.Entry{User: actor, Action: action, Target: deviceID, Detail: "the can't-check marker of the device"})
	})
}
