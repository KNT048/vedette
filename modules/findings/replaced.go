package findings

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Replaced is a value a person had given a software line (a version, or the OS they set when the line is the OS the device states)
// that a newer reading replaced (inventory INV-73).
type Replaced struct {
	Entered, EnteredBy string    // what the person gave, and who ("" when not known)
	Reads, Source      string    // the newer release, and the class of the source that reads it (agent, snmp, nmap, scan, passive)
	At                 time.Time // when it was replaced
}

// replacedNote is the history note of a finding of line sw that this match opens or closes because a newer reading replaced the
// person's value of the line (INV-6d): "The agent reports 7.2.7, replacing 7.2.5 entered by it@example.test." Only the first match of
// the device after the lapse says it (the lapse is newer than the device's match before, Asset.checkedBefore): a later match that opens
// a finding of the line (a CVE added since) is about the data, not the lapse. "" when the line has no such value.
func replacedNote(a Asset, sw Software) string {
	r := sw.Replaced
	if r == nil || r.Reads == "" || r.Entered == "" || !r.At.After(a.checkedBefore) {
		return ""
	}
	return clipBytes(oneLine(replacedWho(r.Source)+" reports "+r.Reads+", replacing "+r.Entered+" entered by "+cmp.Or(r.EnteredBy, "a person")+".", 500), 500)
}

// replacedWho names the source class of a replacing reading in a sentence.
func replacedWho(source string) string {
	switch source {
	case "agent":
		return "The agent"
	case "snmp":
		return "The device's SNMP answer"
	case "nmap":
		return "A network scan"
	case "scan":
		return "The vulnerability scan"
	case "passive":
		return "The device's own announcement"
	}
	return "A source"
}

// withNote joins two history notes ("" when both are empty).
func withNote(a, b string) string {
	switch {
	case a == "":
		return b
	case b == "":
		return a
	}
	return strings.TrimSpace(a + " " + b)
}

// lastChecked is when the device was matched before (fnd_device_check), zero when never; read in the match's write before noteChecked.
func lastChecked(ctx context.Context, tx *sql.Tx, deviceID string) (time.Time, error) {
	var at string
	err := tx.QueryRowContext(ctx, `SELECT checked_at FROM fnd_device_check WHERE device_id = ?`, deviceID).Scan(&at)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, nil
	}
	if err != nil {
		return time.Time{}, fmt.Errorf("findings: reading when a device was checked: %w", err)
	}
	t, err := time.Parse(time.RFC3339Nano, at)
	if err != nil {
		return time.Time{}, nil // an unreadable time is no match before: the note may show
	}
	return t, nil
}
