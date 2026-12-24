package findings

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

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
	// ReasonNotMatched: a version is known (every software line has one, or with no line the OS the device or a person states), but no
	// entry of the vulnerability data names what it is of, so nothing could be compared: the product is missing, not the version.
	ReasonNotMatched = "not_matched"
)

// What a match read of a device (fnd_device_check.known): nothing names what it runs, something does but no version, or a version
// that reached no entry of the data. Kept in the integer column known as it was (0 and 1 before), so no migration: a row written before
// reads as knownSome until the device's next match, which every device gets in the first pass after a start.
const (
	knownNothing = iota
	knownSome
	knownVersioned
)

// CheckLateAfter is how long a device may wait for its match before its state says the check is late: two passes.
const CheckLateAfter = 2 * ReconcileEvery

// DeviceCheck is where one device stands (contract.ts DeviceCheck).
type DeviceCheck struct {
	State     string  `json:"state"`
	CheckedAt *string `json:"checked_at"`
	Late      bool    `json:"late"`
	Muted     bool    `json:"muted"`
	// MissingData names the vulnerability sources (feed ids) behind the state (a checked device: also the distribution feeds some of its
	// packages wait for): the ones a waiting_data device still waits for, or the
	// ones a checked device was checked without because the box gave up on them. A new device that waits for the older CVEs of its
	// software (olderwait.go) is waiting_data naming olderCVEs. Empty otherwise.
	MissingData []string `json:"missing_data"`
	Reason      *string  `json:"reason"`
	// Pairs is what the vulnerability data says of the device's software, as the last match pass stored it (fnd_verdict): read for the
	// device page only (one device asked), nil in the lists and for a device the pass never counted.
	Pairs *PairCounts `json:"pairs,omitempty"`
}

// PairCounts is the device's stored pairs read by CVE (contract.ts DevicePairs): Named the CVEs the data relates to its software; of
// them Undecided, with a line whose pair is undecided (the coverage's possible, unproved included: never "affected", which the findings
// list says), and OutsideWindow, every pair of it older than the reporting window; the rest are decided, so the three add up to Named.
// Causes the three causes most undecided CVEs have (each CVE by its first undecided line). AsOf is when the last full match pass
// counted the device (the coverage's time; a row written later, by a pass that could not count every device, moves it on): an event's
// match writes no row, and a pass writes only the rows that changed, so a row's own time says nothing of when it was last checked.
type PairCounts struct {
	Named         int          `json:"named"`
	Undecided     int          `json:"undecided"`
	OutsideWindow int          `json:"outside_window"`
	Causes        []CauseCount `json:"causes"`
	AsOf          string       `json:"as_of"`
}

// CauseCount is how many undecided CVEs of a device have one cause.
type CauseCount struct {
	Cause string `json:"cause"`
	Count int    `json:"count"`
}

// pairCountsOf is PairCounts of device id from its stored rows, as of the last complete pass at passAt (zero: none); nil when it has
// none.
func pairCountsOf(ctx context.Context, q querier, id string, passAt time.Time) (*PairCounts, error) {
	have, err := storedVerdicts(ctx, q, id)
	if err != nil || len(have) == 0 {
		return nil, err
	}
	var asOf string
	if err := q.QueryRowContext(ctx, `SELECT max(updated_at) FROM fnd_verdict WHERE asset_id = ?`, id).Scan(&asOf); err != nil {
		return nil, fmt.Errorf("findings: reading the stored pair states of a device: %w", err)
	}
	if at := store.FormatTS(passAt); !passAt.IsZero() && at > asOf {
		asOf = at
	}
	keys := slices.SortedFunc(maps.Keys(have), func(a, b verdictKey) int {
		return cmp.Or(strings.Compare(a.cve, b.cve), strings.Compare(a.line, b.line))
	})
	type perCVE struct {
		cause   string // the first undecided line's cause
		outside bool   // every line's pair is outside the reporting window
	}
	byCVE := map[string]*perCVE{}
	for _, k := range keys {
		st := have[k]
		c := byCVE[k.cve]
		if c == nil {
			c = &perCVE{outside: true}
			byCVE[k.cve] = c
		}
		why := ""
		switch {
		case st.by != "" && !st.affected:
			if unproved(st) != "" {
				why = CoverageUnproved
			}
		case st.by == "" && st.cause != CoverageOutsideWindow:
			why = st.cause
		}
		c.outside = c.outside && st.by == "" && st.cause == CoverageOutsideWindow
		if why != "" && c.cause == "" {
			c.cause = why
		}
	}
	out := &PairCounts{Named: len(byCVE), Causes: []CauseCount{}, AsOf: asOf}
	causes := map[string]int{}
	for _, c := range byCVE {
		switch {
		case c.cause != "":
			out.Undecided++
			causes[c.cause]++
		case c.outside:
			out.OutsideWindow++
		}
	}
	for cause, n := range causes {
		out.Causes = append(out.Causes, CauseCount{Cause: cause, Count: n})
	}
	slices.SortFunc(out.Causes, func(a, b CauseCount) int { return cmp.Or(b.Count-a.Count, strings.Compare(a.Cause, b.Cause)) })
	if len(out.Causes) > 3 {
		out.Causes = out.Causes[:3]
	}
	return out, nil
}

// checkReading is what a match could read of a device: readable says a software line with a version reached the catalogue (the match's
// Reached: something could be compared) or is one the data relates to a CVE (Related: its pairs are stored, undecided or older than
// the reporting window, so the device was checked even when every one of them stays undecided); known says whether something names what it runs or is (knownSome), and whether a version
// was read of it (knownVersioned): every software line has one, or, with no line, an OS the device, its agent, SNMP or a person states
// has one (never a fingerprint's guess, which a.OS may be).
func checkReading(a Asset, m MatchResult) (readable bool, known int) {
	readable = len(m.Reached) > 0 || len(m.Related) > 0
	if len(a.Software) == 0 && strings.TrimSpace(a.OS) == "" && strings.TrimSpace(a.AgentOS) == "" && strings.TrimSpace(a.SNMPOS) == "" &&
		strings.TrimSpace(a.ManualOS) == "" && len(a.StatedOS) == 0 && len(a.AskedOS) == 0 && strings.TrimSpace(a.Model) == "" && strings.TrimSpace(a.SNMPModel) == "" {
		return readable, knownNothing
	}
	versioned := func(v string) bool { return strings.ContainsAny(v, "0123456789") }
	// with no software line, the name of a computer's system is no version of anything the match compares
	osVersioned := func(v string) bool { return versioned(v) && !computerOS(v) }
	if len(a.Software) > 0 {
		// a Windows build without its update revision is a version still missing (winBuildOnly)
		if !slices.ContainsFunc(a.Software, func(s Software) bool { return !versioned(s.Version) || winBuildOnlyRow(s) }) {
			return readable, knownVersioned
		}
		return readable, knownSome
	}
	if osVersioned(a.AgentOS) || osVersioned(a.SNMPOS) || osVersioned(a.ManualOS) || slices.ContainsFunc(a.StatedOS, func(x Announcement) bool { return osVersioned(x.OS) }) ||
		slices.ContainsFunc(a.AskedOS, func(x Announcement) bool { return osVersioned(x.OS) }) {
		return readable, knownVersioned
	}
	return readable, knownSome
}

// computerOS says text names a general-purpose computer system (Windows, a Linux distribution or kernel, macOS, BSD). Its name alone
// gives the match nothing to compare: the "11" of "Windows 11" is the product, and a system's release says nothing of the software
// installed on it, so such a device still waits for a version.
func computerOS(text string) bool {
	switch familyOf(text) {
	case "windows", "linux", "macos":
		return true
	}
	return slices.Contains(platformsIn(text), "bsd")
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// noteChecked records that the device was matched now, in the match's own transaction (every path that matches a device writes
// through it), with what the match read of it. A person's hiding of the "can't check" marker ends here when the device now has a
// version the match could read, or another software line.
func noteChecked(ctx context.Context, tx *sql.Tx, a Asset, m MatchResult, now time.Time) error {
	readable, known := checkReading(a, m)
	_, err := tx.ExecContext(ctx, `INSERT INTO fnd_device_check (device_id, checked_at, readable, known, lines) VALUES (?1, ?2, ?3, ?4, ?5)
		ON CONFLICT (device_id) DO UPDATE SET checked_at = excluded.checked_at, readable = excluded.readable, known = excluded.known,
		lines = excluded.lines, failed_at = NULL,
		muted_lines = CASE WHEN excluded.readable = 1 OR excluded.lines > ifnull(muted_lines, excluded.lines) THEN NULL ELSE muted_lines END`,
		a.ID, store.FormatTS(now), b2i(readable), known, len(a.Software))
	if err != nil {
		return fmt.Errorf("findings: recording when a device was checked: %w", err)
	}
	return nil
}

// checkRow is one fnd_device_check row.
type checkRow struct {
	at       time.Time
	readable bool
	known    int // knownNothing, knownSome or knownVersioned
	muted    bool
	failed   bool // the last match of the device failed, after its last good one
}

// checkOf is the one rule of a device's check state. older: it waits for the older CVEs of its software (olderwait.go). row is nil for a device never matched; waiting is when the oldest match still
// asked of it was queued (zero when none is); passes is how many passes ended since the service started. A device the match could
// read a line of is checked, whatever its other lines: a line that waits for its version is an item to review (the device's badge
// counts it, DeviceStatusOf), never "cannot check" of a device whose other software was matched.
func checkOf(row *checkRow, waiting time.Time, passes int, dataReady, older bool, now time.Time) DeviceCheck {
	c := DeviceCheck{State: CheckChecked}
	if row != nil {
		at := store.FormatTS(row.at)
		c.CheckedAt = &at
	}
	switch {
	case row == nil && !dataReady: // nothing can be matched before the first load of the vulnerability data
		c.State = CheckWaitingData
	case older && (row == nil || !row.readable): // a device a match read something of shows that, whatever is still to come
		c.State = CheckWaitingData
	case !dataReady && waiting.IsZero() && !row.failed && row.readable:
		// matched against data that was not all there yet: "no CVE found" proves nothing until the feeds loaded once
		c.State = CheckWaitingData
	case !waiting.IsZero():
		c.State = CheckChecking
		c.Late = now.Sub(waiting) > CheckLateAfter
	case row != nil && row.failed: // its last match failed: not checked now, late when the last good one is two passes old
		c.State = CheckChecking
		c.Late = now.Sub(row.at) > CheckLateAfter
	case row == nil:
		c.State = CheckChecking
		c.Late = passes >= 2 // the passes match every device: a device still unmatched after two of them is late
	case !row.readable:
		c.State = CheckCannotCheck
		r := ReasonNothingKnown
		switch row.known {
		case knownSome:
			r = ReasonVersionUnknown
		case knownVersioned:
			r = ReasonNotMatched
		}
		c.Reason = &r
		c.Muted = row.muted
	}
	return c
}

// DeviceChecks is the check state of every device a person added and did not ignore (the Vedette box and the public targets have
// none): the one rule the Devices list, the device page and Home read.
func (s *Service) DeviceChecks(ctx context.Context) (map[string]DeviceCheck, error) {
	return s.deviceChecks(ctx, nil)
}

// deviceChecks is DeviceChecks of the devices in only (every one when nil): the device page reads its own device alone.
func (s *Service) deviceChecks(ctx context.Context, only []string) (map[string]DeviceCheck, error) {
	ids := only
	var err error
	if only == nil {
		if ids, err = s.cfg.Inventory.AssetIDs(ctx); err != nil {
			return nil, fmt.Errorf("findings: reading the devices for their check state: %w", err)
		}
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
	list, _ := json.Marshal(nonNilStrings(only))
	rows, err := s.cfg.DB.Reader().QueryContext(ctx, `SELECT device_id, checked_at, readable, known, muted_lines IS NOT NULL, failed_at IS NOT NULL AND failed_at > checked_at
		FROM fnd_device_check WHERE ?1 IS NULL OR device_id IN (SELECT value FROM json_each(?2))`, nullIfNil(only), string(list))
	if err != nil {
		return nil, fmt.Errorf("findings: reading when devices were checked: %w", err)
	}
	defer func() { _ = rows.Close() }()
	have := map[string]*checkRow{}
	for rows.Next() {
		var id, at string
		var r checkRow
		if err := rows.Scan(&id, &at, &r.readable, &r.known, &r.muted, &r.failed); err != nil {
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
	dataReady := true // no source of the data to wait for, or it cannot be read: never "waiting" for good
	var dataWaiting, dataGaveUp []string
	if s.cfg.DataLoad != nil {
		if w, g, err := s.cfg.DataLoad(ctx); err == nil {
			dataReady, dataWaiting, dataGaveUp = len(w) == 0, w, g
		}
	} else if s.cfg.DataReady != nil {
		if ok, err := s.cfg.DataReady(ctx); err == nil {
			dataReady = ok
		}
	}
	distroWaiting, err := distroWaitingFeeds(ctx, s.cfg.DB.Reader(), only)
	if err != nil {
		return nil, err
	}
	now, passes := s.now(), int(s.passes.Load())
	out := make(map[string]DeviceCheck, len(mine))
	for _, id := range mine {
		c := checkOf(have[id], waiting[id], passes, dataReady, s.olderWait.waits(id), now)
		switch c.State {
		case CheckWaitingData:
			c.MissingData = dataWaiting
			if dataReady {
				c.MissingData = []string{olderCVEs}
			}
		case CheckChecked:
			c.MissingData = dataGaveUp
			if d := distroWaiting[id]; len(d) > 0 { // some of its packages wait for their distribution's data (coverage.go)
				c.MissingData = slices.Compact(slices.Sorted(slices.Values(slices.Concat(dataGaveUp, d))))
			}
		}
		if c.MissingData == nil {
			c.MissingData = []string{}
		}
		if len(only) == 1 { // the device page: what the data says of its software
			var passAt time.Time
			if cov, ok, err := s.lastCoverage(ctx); err == nil && ok {
				passAt = cov.At
			}
			if c.Pairs, err = pairCountsOf(ctx, s.cfg.DB.Reader(), id, passAt); err != nil {
				return nil, err
			}
		}
		out[id] = c
	}
	return out, nil
}

// distroWaitingFeeds are, per device of only (every one when nil), the distribution feeds its stored pairs wait for
// (CoverageDistroLoading, whose detail names them).
func distroWaitingFeeds(ctx context.Context, q querier, only []string) (map[string][]string, error) {
	list, err := json.Marshal(nonNilStrings(only))
	if err != nil {
		return nil, fmt.Errorf("findings: reading the data devices wait for: %w", err)
	}
	rows, err := q.QueryContext(ctx, `SELECT DISTINCT asset_id, detail FROM fnd_verdict
		WHERE cause = ?1 AND (?2 IS NULL OR asset_id IN (SELECT value FROM json_each(?3)))`, CoverageDistroLoading, nullIfNil(only), string(list))
	if err != nil {
		return nil, fmt.Errorf("findings: reading the data devices wait for: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string][]string{}
	for rows.Next() {
		var id, feeds string
		if err := rows.Scan(&id, &feeds); err != nil {
			return nil, fmt.Errorf("findings: reading the data devices wait for: %w", err)
		}
		if feeds != "" {
			out[id] = append(out[id], strings.Split(feeds, ",")...)
		}
	}
	return out, rows.Err()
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

// noteChecks records what a pass found out about devices it did not write: the devices it skipped as unchanged were checked by it
// now (their match would write nothing: nothing it reads moved), and the devices whose match failed were not. Rows only: a device never
// matched has none.
func (s *Service) noteChecks(ctx context.Context, unchanged, failed []string) error {
	if len(unchanged) == 0 && len(failed) == 0 {
		return nil
	}
	return s.write(ctx, func(tx *sql.Tx, now time.Time, _ func(string, any)) error {
		for _, c := range []struct {
			ids   []string
			query string
		}{
			{unchanged, `UPDATE fnd_device_check SET checked_at = ?1, failed_at = NULL WHERE device_id IN (SELECT value FROM json_each(?2))`},
			{failed, `UPDATE fnd_device_check SET failed_at = ?1 WHERE device_id IN (SELECT value FROM json_each(?2))`},
		} {
			if len(c.ids) == 0 {
				continue
			}
			list, err := json.Marshal(c.ids)
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, c.query, store.FormatTS(now), string(list)); err != nil {
				return fmt.Errorf("findings: recording the check times of a pass: %w", err)
			}
		}
		return nil
	})
}

func nullIfNil(ids []string) any {
	if ids == nil {
		return nil
	}
	return "set"
}
