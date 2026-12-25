package notify

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"
)

// What a repeat does to an open incident besides counting: it adds the devices, raises and retells.

// joinsDevices says whether a repeat of the kind adds its devices here: a trap session adds them as it is told (tellSession), a
// discovery summary and a system alert keep their own lists.
func joinsDevices(k IncidentKind) bool {
	return k == IncidentBadAddress || k == IncidentIntrusion || k == IncidentLogAnomaly
}

// addDevices adds the devices the incident does not hold until it holds maxNoticeItems (the most one message can name), and returns
// those it added.
func addDevices(ctx context.Context, tx *sql.Tx, incidentID string, devs []Device) (added []Device, err error) {
	if len(devs) == 0 {
		return nil, nil
	}
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM notify_incident_device WHERE incident_id = ?`, incidentID).Scan(&n); err != nil {
		return nil, fmt.Errorf("notify: count incident devices: %w", err)
	}
	for _, d := range devs {
		if n >= maxNoticeItems {
			break
		}
		r, err := tx.ExecContext(ctx, `INSERT INTO notify_incident_device (incident_id, asset_id, name) VALUES (?, ?, ?) ON CONFLICT DO NOTHING`, incidentID, d.ID, d.Name)
		if err != nil {
			return nil, fmt.Errorf("notify: save incident device: %w", err)
		}
		if c, _ := r.RowsAffected(); c == 1 {
			added, n = append(added, d), n+1
		}
	}
	return added, nil
}

// incidentDevices reads devices of the incident in the order they joined; with untold, only those no queued notice has named.
func incidentDevices(ctx context.Context, q dbtx, incidentID string, untold bool) ([]Device, error) {
	rows, err := q.QueryContext(ctx, `SELECT asset_id, name FROM notify_incident_device WHERE incident_id = ? AND (NOT ? OR told_at IS NULL) ORDER BY rowid`, incidentID, untold)
	if err != nil {
		return nil, fmt.Errorf("notify: read incident devices: %w", err)
	}
	var out []Device
	for rows.Next() {
		var d Device
		if err := rows.Scan(&d.ID, &d.Name); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("notify: read incident devices: %w", err)
		}
		out = append(out, d)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, fmt.Errorf("notify: read incident devices: %w", err)
	}
	return out, nil
}

// splitDevices is the names and the ids of devs, as a notice carries them.
func splitDevices(devs []Device) (names, ids []string) {
	names, ids = make([]string, 0, len(devs)), make([]string, 0, len(devs))
	for _, d := range devs {
		names, ids = append(names, d.Name), append(ids, d.ID)
	}
	return names, ids
}

// alsoFrom starts the line a repeat without a known device adds to the description: the address it came from.
const alsoFrom = "Also from "

// mentions says whether text names the address ip as a whole (192.0.2.1 is not named by a text about 192.0.2.15).
func mentions(text, ip string) bool {
	words := strings.FieldsFunc(text, func(r rune) bool {
		return !strings.ContainsRune("0123456789abcdefABCDEF.:", r)
	})
	return slices.ContainsFunc(words, func(w string) bool { return strings.TrimRight(w, ".:") == ip })
}

// appendLine is what with line added, unless the description would no longer fit.
func appendLine(what, line string) string {
	next := line
	if what != "" {
		next = what + "\n" + line
	}
	if utf8.RuneCountInString(next) > maxIncidentText {
		return what
	}
	return next
}

// keepAlsoFrom is the new description of an incident with the "Also from" lines of the old one that it does not name itself.
func keepAlsoFrom(old, next string) string {
	for _, l := range strings.Split(old, "\n") {
		if ip, ok := strings.CutPrefix(l, alsoFrom); ok && !mentions(next, strings.TrimSuffix(ip, ".")) {
			next = appendLine(next, l)
		}
	}
	return next
}

// addFrom adds the address of a repeat that names no device to the description, once.
func addFrom(ctx context.Context, tx *sql.Tx, incidentID, ip string) error {
	var title, what string
	if err := tx.QueryRowContext(ctx, `SELECT title, what FROM notify_incident WHERE id = ?`, incidentID).Scan(&title, &what); err != nil {
		return fmt.Errorf("notify: read an incident: %w", err)
	}
	if mentions(title, ip) || mentions(what, ip) {
		return nil
	}
	if _, err := tx.ExecContext(ctx, `UPDATE notify_incident SET what = ? WHERE id = ?`, appendLine(what, alsoFrom+ip+"."), incidentID); err != nil {
		return fmt.Errorf("notify: add the address of a repeat: %w", err)
	}
	return nil
}
