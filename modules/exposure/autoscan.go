package exposure

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	corerun "github.com/knt048/vedette/core/run"
	"github.com/knt048/vedette/core/schedule"
	"github.com/knt048/vedette/core/store"
)

// The automatic scans of a target as its page shows and sets them (contract.ts AutoScan, AutoScanEdit): the shared schedule
// ScheduleKey(id) and the checks of exp_schedule_setting, saved together by an administrator and read back as one status.

// AutoChecks are the groups of a target's automatic scans (contract.ts AutoChecks).
type AutoChecks struct {
	DoS        bool `json:"dos"`
	Logins     bool `json:"logins"`
	WebActive  bool `json:"web_active"`
	DataChange bool `json:"data_change"`
	OpenVAS    bool `json:"openvas"`
}

func (c AutoChecks) groups() Groups {
	return DeepSettings{DoS: c.DoS, Logins: c.Logins, WebActive: c.WebActive, DataChange: c.DataChange, OpenVAS: c.OpenVAS}.Groups()
}

func checksOf(a AutoSettings) AutoChecks {
	return AutoChecks{DoS: a.Has && a.DoS, Logins: a.Has && a.Logins, WebActive: a.Has && a.WebActive, DataChange: a.Has && a.DataChange, OpenVAS: a.Has && a.OpenVAS}
}

// AutoRunView is the newest run a target's schedule started (contract.ts AutoScan.last_run).
type AutoRunView struct {
	ID      string  `json:"id"`
	Status  string  `json:"status"`
	EndedAt *string `json:"ended_at"`
	Error   *string `json:"error"`
	queued  string  // when it was queued (store.FormatTS): a skip after it is newer
}

// AutoScanView is the status of a target's automatic scans (contract.ts AutoScan).
type AutoScanView struct {
	State       string       `json:"state"`
	Light       *string      `json:"light"`
	Reason      *string      `json:"reason"`
	NextAt      *string      `json:"next_at"`
	LastRun     *AutoRunView `json:"last_run"`
	PausedUntil *string      `json:"paused_until"`
	Checks      *AutoChecks  `json:"checks"`
	Risky       bool         `json:"risky"`
	RiskAck     *RiskAck     `json:"risk_ack"`
	UpdatedBy   *string      `json:"updated_by"`
	UpdatedAt   *string      `json:"updated_at"`
}

// The states and lights of AutoScanView.
const (
	AutoNone = "none"
	AutoOn   = "on"
	AutoOff  = "off"

	LightOK     = "ok"
	LightWarn   = "warn"
	LightFailed = "failed"
	LightOff    = "off"
)

// The reasons of the status that are not a skip of the schedule.
const (
	autoNoCommitment = "Waits for an administrator's first Deep scan now."
	autoAckChanged   = "Confirm the risky checks again: the confirmation changed."
	autoNoNext       = "No automatic scan is coming: the schedule has no next start."
	autoFailedNoText = "The newest automatic scan failed."
)

// RiskAckNotice is the sentence an administrator ticks before dos, logins or data_change run in automatic scans (contract.ts
// RiskAckNotice), with the target in it.
type RiskAckNotice struct {
	Version string `json:"version"`
	Text    string `json:"text"`
}

// riskAckText is the sentence of RiskAckVersion; riskAckDomain is added for a domain, whose names a provider may serve.
const (
	riskAckText   = "I understand these checks run while nobody is watching and may crash services, lock accounts, or delete or change data on {value}. In one test, a data-changing check deleted a whole application database."
	riskAckDomain = " If a provider serves a name under {value}, its testing policy applies (for example, Cloudflare and AWS forbid denial-of-service tests)."
)

// riskAckOf is the sentence of t's confirmation; a domain or an IP has no braces, so the value cannot substitute again.
func riskAckOf(t Target) RiskAckNotice {
	text := riskAckText
	if t.Kind == KindDomain {
		text += riskAckDomain
	}
	return RiskAckNotice{Version: RiskAckVersion, Text: strings.ReplaceAll(text, "{value}", t.Value)}
}

// autoInput is what the status of a target's automatic scans is decided from, all read before (autoStatus is pure).
type autoInput struct {
	t            Target
	view         *schedule.View // its saved schedule; nil when none is saved
	lastRun      *AutoRunView   // the newest run its schedule started; nil when none
	block        string         // scheduledBlock: why the next due time would be skipped; "" when it would run
	noCommitment bool           // the block is the missing scan confirmation of the target (the status says so in its own words)
	now          time.Time
	stamp        func(time.Time) string // a moment in the box's words (Service.momentText)
}

// autoStatus decides the status of a target's automatic scans, in this order: none (no saved schedule); off (turned off); failed
// (the newest run its schedule started failed, after the last skip); warn (the next start will not run or not as set: the reason
// startScheduled would skip with, a pause, no next start, the proof running out before it with its last check failing, a risky group
// whose confirmation is not current); ok. risky is a risky group that will run (confirmed); risk_ack the confirmation when current.
func autoStatus(in autoInput) AutoScanView {
	out := AutoScanView{State: AutoNone}
	v := in.view
	if v == nil || !v.Saved {
		return out
	}
	t := in.t
	checks := checksOf(t.Auto)
	eff, _ := autoEffective(t.Deep, t.Auto)
	out.Checks, out.LastRun, out.UpdatedBy, out.UpdatedAt = &checks, in.lastRun, t.Auto.UpdatedBy, t.Auto.UpdatedAt
	out.Risky = eff.Groups()&(ackGroups|GroupWebActive) != 0
	if t.Auto.AckCurrent() && checks.groups()&ackGroups != 0 {
		out.RiskAck = t.Auto.Ack
	}
	if v.PausedUntil != nil {
		out.PausedUntil = new(store.FormatTS(*v.PausedUntil))
	}
	light := func(l, reason string) AutoScanView {
		out.Light = &l
		if reason != "" {
			out.Reason = &reason
		}
		return out
	}
	if !v.Enabled {
		out.State = AutoOff
		return light(LightOff, "")
	}
	out.State = AutoOn
	var next *time.Time
	if len(v.Upcoming) > 0 {
		next = &v.Upcoming[0]
		out.NextAt = new(store.FormatTS(*next))
	}
	if r := in.lastRun; r != nil && r.Status == string(corerun.Failed) && (v.LastSkipAt == nil || store.FormatTS(*v.LastSkipAt) < r.queued) {
		why := autoFailedNoText
		if r.Error != nil && *r.Error != "" {
			why = *r.Error
		}
		return light(LightFailed, why)
	}
	exp := t.expiresAt(in.now)
	switch {
	case in.noCommitment:
		return light(LightWarn, autoNoCommitment)
	case in.block != "":
		return light(LightWarn, in.block)
	case v.PausedUntil != nil:
		return light(LightWarn, "Paused until "+in.stamp(*v.PausedUntil)+".")
	case next == nil:
		return light(LightWarn, autoNoNext)
	case !exp.IsZero() && exp.Before(*next) && t.LastCheck != nil && !t.LastCheck.OK:
		return light(LightWarn, "The ownership proof of "+t.Value+" runs out before the next automatic scan, and its last check did not find it. Check it again on the Ownership tab.")
	case checks.groups()&ackGroups != 0 && !t.Auto.AckCurrent():
		return light(LightWarn, autoAckChanged)
	}
	return light(LightOK, "")
}

// autoScanOf reads and decides the status of t's automatic scans. Without a schedule service, or for a schedule nobody saved, it is
// none. A schedule that cannot be read is logged and shown as none; a newest run that cannot be read is logged and left out.
func (s *Service) autoScanOf(ctx context.Context, t Target) AutoScanView {
	if s.cfg.Schedules == nil {
		return AutoScanView{State: AutoNone}
	}
	v, err := s.cfg.Schedules.Get(ctx, ScheduleKey(t.ID))
	if err != nil {
		s.cfg.Log.ErrorContext(ctx, "exposure: reading the schedule of a target", "target", t.Value, "error", err)
		return AutoScanView{State: AutoNone}
	}
	return s.autoScanFrom(ctx, t, &v)
}

// autoScanFrom is autoScanOf with its schedule read (nil: none saved).
func (s *Service) autoScanFrom(ctx context.Context, t Target, v *schedule.View) AutoScanView {
	if v == nil || !v.Saved {
		return AutoScanView{State: AutoNone}
	}
	now := s.clock()
	in := autoInput{t: t, view: v, now: now, stamp: s.momentText}
	if v.LastRunID != nil {
		r, err := lastAutoRun(ctx, s.cfg.DB.Reader(), *v.LastRunID)
		if err != nil {
			s.cfg.Log.ErrorContext(ctx, "exposure: reading the newest automatic scan of a target", "target", t.Value, "error", err)
		}
		in.lastRun = r
	}
	reason, why := s.scheduledBlockOf(ctx, t, now)
	in.block, in.noCommitment = why, reason == BlockedNoCommitment
	return autoStatus(in)
}

// lastAutoRun reads run id (nil when it is gone).
func lastAutoRun(ctx context.Context, q querier, id string) (*AutoRunView, error) {
	var r AutoRunView
	var ended, errText sql.NullString
	err := q.QueryRowContext(ctx, `SELECT id, status, ended_at, error, queued_at FROM core_run WHERE id = ?`, id).Scan(&r.ID, &r.Status, &ended, &errText, &r.queued)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil //nolint:nilnil // the run was removed with its history: no newest run
	}
	if err != nil {
		return nil, err
	}
	r.EndedAt, r.Error = optText(ended), optText(errText)
	return &r, nil
}

// ---- saving ----

// AutoScanEdit is the body of PUT /exposure/tree/{id}/auto-scan.
type AutoScanEdit struct {
	Enabled        bool
	PausedUntil    *time.Time
	Rule           schedule.Rule
	Checks         AutoChecks
	RiskAckVersion string
}

func errRiskAck() *APIError {
	return apiErr(400, "risk_ack_required", "Tick the confirmation of the risky checks (it changed or was not given) before they run in automatic scans.")
}

func errRiskAckTwoStep() *APIError {
	return apiErr(403, "twofa_required", "Turn on two-step sign-in for your account first (My account), then turn the risky checks of automatic scans on again.")
}

// PutAutoScan is PUT /exposure/tree/{id}/auto-scan (admin): it saves the schedule of the target's automatic scans (core/schedule
// SaveTx: a rule the schedule refuses is a *schedule.RuleError) and their checks in one write, with an exposure.auto_scan audit row
// (before and after, and the confirmation when one is given). dos, logins and data_change turned on, or kept on without a current
// confirmation, need the current RiskAckVersion and two-step sign-in, unless the save turns the automatic scans off (nothing runs:
// turning them on again asks for it); the sentence is stored as shown. With none of them on the
// stored confirmation is cleared. Nothing here records the scan confirmation of the target (INV-7: a person's first Scan now does).
func (s *Service) PutAutoScan(ctx context.Context, who Actor, id string, e AutoScanEdit) error {
	if !who.Admin {
		return apiErr(403, "forbidden", "Only an administrator can change the automatic scans.")
	}
	if s.cfg.Schedules == nil {
		return ErrNotImplemented
	}
	t, err := loadTarget(ctx, s.cfg.DB.Reader(), id)
	if err != nil {
		return err
	}
	risky := e.Checks.groups()&ackGroups != 0
	if e.RiskAckVersion != "" && e.RiskAckVersion != RiskAckVersion {
		return errRiskAck()
	}
	confirm := risky && e.RiskAckVersion == RiskAckVersion
	if e.Enabled && risky && !confirm && ackNeeded(t.Auto, e.Checks) { // turning them off never needs it
		return errRiskAck()
	}
	method := ""
	if confirm { // the confirmation is the one change that adds risk: two-step sign-in, as for the denial-of-service checks
		if s.cfg.TwoStep == nil {
			return errRiskAckTwoStep()
		}
		if method, err = s.cfg.TwoStep(ctx, who.ID); err != nil {
			return fmt.Errorf("checking two-step sign-in: %w", err)
		}
		if method == "" {
			return errRiskAckTwoStep()
		}
	}
	notice := riskAckOf(t)
	return s.write(ctx, func(tx *sql.Tx, _ func(string, any)) error {
		t, err := loadTarget(ctx, tx, id)
		if err != nil {
			return err
		}
		if e.Enabled && risky && !confirm && ackNeeded(t.Auto, e.Checks) { // the stored confirmation changed meanwhile
			return errRiskAck()
		}
		before, hadSchedule, err := s.autoWords(ctx, tx, t)
		if err != nil {
			return err
		}
		key := ScheduleKey(id)
		if err := s.cfg.Schedules.SaveTx(ctx, tx, key, schedule.Setting{Enabled: e.Enabled, PausedUntil: e.PausedUntil, Rule: e.Rule}, who.Email); err != nil {
			return err
		}
		now := store.FormatTS(s.clock())
		var ack *RiskAck
		switch {
		case confirm:
			ack = &RiskAck{Version: RiskAckVersion, Text: notice.Text, By: who.Email, At: now}
		case risky && !ackNeeded(t.Auto, e.Checks):
			ack = t.Auto.Ack // kept on with the current confirmation
		case risky: // saved off with a group the stored confirmation does not cover: turning them on again asks for it
			ack = nil
		}
		if err := upsertAuto(ctx, tx, id, e.Checks, ack, now, who.Email); err != nil {
			return fmt.Errorf("storing the automatic scan checks of %s: %w", t.Value, err)
		}
		after := autoSettingWords(e.Enabled, e.PausedUntil, e.Rule, e.Checks)
		detail := "after: " + after
		if hadSchedule {
			detail = "before: " + before + "; " + detail
		} else {
			detail = "set up: " + after
		}
		if confirm {
			detail += fmt.Sprintf(" (risky checks confirmed with two-step sign-in: %s, user %s; version %s: %q)", method, who.ID, RiskAckVersion, notice.Text)
		}
		return s.audit(ctx, tx, who.Email, "exposure.auto_scan", t.Value, auditClip(detail))
	})
}

// ackNeeded says the checks of an edit need a confirmation given now: a group that needs one turned on, or kept on without a
// current one.
func ackNeeded(cur AutoSettings, c AutoChecks) bool {
	want := c.groups() & ackGroups
	if want == 0 {
		return false
	}
	return !cur.AckCurrent() || want&^(cur.Groups()&ackGroups) != 0
}

// DeleteAutoScan is DELETE /exposure/tree/{id}/auto-scan (admin): the schedule and the checks of the target's automatic scans go
// (its runs stay), with an exposure.auto_scan audit row. The automatic runs still queued for it are stopped right after that write
// (the audit row says how many); one that starts meanwhile is still an automatic run (exp_scan.auto), now with every group off.
// Removing automatic scans a target does not have is no error.
func (s *Service) DeleteAutoScan(ctx context.Context, who Actor, id string) error {
	if !who.Admin {
		return apiErr(403, "forbidden", "Only an administrator can change the automatic scans.")
	}
	if s.cfg.Schedules == nil {
		return ErrNotImplemented
	}
	var queued []string
	var value string
	err := s.write(ctx, func(tx *sql.Tx, _ func(string, any)) error {
		t, err := loadTarget(ctx, tx, id)
		if err != nil {
			return err
		}
		value = t.Value
		before, had, err := s.autoWords(ctx, tx, t)
		if err != nil {
			return err
		}
		if !had && !t.Auto.Has {
			return nil
		}
		if queued, err = idsOf(ctx, tx, `SELECT x.run_id FROM exp_scan x JOIN core_run r ON r.id = x.run_id
			WHERE x.target_id = ? AND x.auto IS NOT 0 AND r.status IN ('queued', 'waiting')`, id); err != nil {
			return fmt.Errorf("reading the queued automatic scans of %s: %w", t.Value, err)
		}
		if err := s.dropSchedule(ctx, tx, id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM exp_schedule_setting WHERE target_id = ?`, id); err != nil {
			return fmt.Errorf("removing the automatic scan checks of %s: %w", t.Value, err)
		}
		detail := "removed; before: " + before
		if len(queued) > 0 {
			detail += "; " + plural(len(queued), "queued automatic scan") + " stopped"
		}
		return s.audit(ctx, tx, who.Email, "exposure.auto_scan", t.Value, auditClip(detail))
	})
	if err != nil {
		return err
	}
	for _, runID := range queued { // a run that started or ended meanwhile has no schedule's checks left to run
		if err := s.cfg.Runs.Stop(ctx, runID, corerun.System, "The automatic scans of "+value+" were removed."); err != nil && !errors.Is(err, corerun.ErrEnded) {
			s.cfg.Log.WarnContext(ctx, "exposure: stopping a queued automatic scan", "target", value, "run", runID, "error", err)
		}
	}
	return nil
}

// upsertAuto writes the checks of target id's automatic scans with their confirmation (nil: none).
func upsertAuto(ctx context.Context, tx *sql.Tx, id string, c AutoChecks, ack *RiskAck, at, by string) error {
	var ver, text, ackBy, ackAt any
	if ack != nil {
		ver, text, ackBy, ackAt = ack.Version, ack.Text, ack.By, ack.At
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO exp_schedule_setting (target_id, dos, logins, web_active, data_change, openvas, risk_ack_version, risk_ack_text, risk_ack_by, risk_ack_at, updated_at, updated_by)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (target_id) DO UPDATE SET dos = excluded.dos, logins = excluded.logins, web_active = excluded.web_active, data_change = excluded.data_change,
		openvas = excluded.openvas, risk_ack_version = excluded.risk_ack_version, risk_ack_text = excluded.risk_ack_text, risk_ack_by = excluded.risk_ack_by,
		risk_ack_at = excluded.risk_ack_at, updated_at = excluded.updated_at, updated_by = excluded.updated_by`,
		id, boolInt(c.DoS), boolInt(c.Logins), boolInt(c.WebActive), boolInt(c.DataChange), boolInt(c.OpenVAS), ver, text, ackBy, ackAt, at, clip320(by))
	return err
}

func clip320(s string) string { return clipText(s, 320) }

// autoWords is t's automatic scans in words, for the audit trail, and whether a schedule is saved.
func (s *Service) autoWords(ctx context.Context, q querier, t Target) (string, bool, error) {
	e, ok, err := schedule.Lookup(ctx, q, ScheduleKey(t.ID))
	if err != nil {
		return "", false, fmt.Errorf("reading the schedule of %s: %w", t.Value, err)
	}
	if !ok {
		return "none", false, nil
	}
	return autoSettingWords(e.Enabled, e.PausedUntil, e.Rule, checksOf(t.Auto)), true, nil
}

// autoSettingWords is a schedule and its checks in words.
func autoSettingWords(on bool, paused *time.Time, r schedule.Rule, c AutoChecks) string {
	onOff := func(b bool) string { return map[bool]string{true: "on", false: "off"}[b] }
	w := onOff(on) + ", " + ruleWords(r)
	if paused != nil {
		w += ", paused until " + store.FormatTS(*paused)
	}
	return w + fmt.Sprintf("; denial of service %s, logins %s, active web scan %s, data change %s, OpenVAS %s",
		onOff(c.DoS), onOff(c.Logins), onOff(c.WebActive), onOff(c.DataChange), onOff(c.OpenVAS))
}

// ruleWords is a rule in short words for the audit trail.
func ruleWords(r schedule.Rule) string {
	w := string(r.Freq)
	if r.EveryMinutes != nil {
		w += " every " + strconv.Itoa(*r.EveryMinutes) + " minutes"
	}
	if len(r.Weekdays) > 0 {
		days := make([]string, len(r.Weekdays))
		for i, d := range r.Weekdays {
			days[i] = strconv.Itoa(d)
		}
		w += " on days " + strings.Join(days, " ")
	}
	if r.MonthDay != nil {
		w += " on day " + strconv.Itoa(*r.MonthDay)
	}
	if r.At != nil {
		w += " at " + *r.At
	}
	if r.OnceAt != nil {
		w += " at " + store.FormatTS(*r.OnceAt)
	}
	return w + ", window " + string(r.Window)
}

// ---- the box's IP changes ----

// carryAutoScan gives nt, a box IP target the detection adds, the automatic scans of the box's earlier IP target (the one seen most
// recently that has a saved schedule), in the detection's transaction: the same rule, on or off and paused as it was, and its safe
// checks only (OpenVAS as that target had it, no risky group, no confirmation), audited exposure.auto_scan "carried over from <ip>".
// An administrator's choice of automatic scans for "the box's IP" goes on when the provider gives the box a new address; nothing is
// set up for a box that had none.
//
// The earlier IP target keeps its schedule, but when the box no longer goes out through it (current: the addresses this detection
// saw) its risky checks are turned off and their confirmation cleared, audited: the provider may give that address to someone else
// while its proof still holds.
func (s *Service) carryAutoScan(ctx context.Context, tx *sql.Tx, nt Target, current map[string]bool) error {
	if s.cfg.Schedules == nil {
		return nil
	}
	saved, err := schedule.LookupAll(ctx, tx, ScheduleOwner+":")
	if err != nil {
		return fmt.Errorf("reading the targets' schedules: %w", err)
	}
	if len(saved) == 0 {
		return nil
	}
	ts, err := listTargets(ctx, tx)
	if err != nil {
		return err
	}
	var from *Target
	var entry schedule.Entry
	for i, t := range ts {
		e, ok := saved[ScheduleKey(t.ID)]
		if !ok || t.ID == nt.ID || t.Kind != KindIP || t.Origin != OriginBox {
			continue
		}
		if from == nil || t.VerifiedAt.After(from.VerifiedAt) {
			from, entry = &ts[i], e
		}
	}
	if from == nil {
		return nil
	}
	err = s.cfg.Schedules.SaveTx(ctx, tx, ScheduleKey(nt.ID), schedule.Setting{Enabled: entry.Enabled, PausedUntil: entry.PausedUntil, Rule: entry.Rule}, SystemUser)
	var re *schedule.RuleError
	if errors.As(err, &re) { // a rule that cannot be saved again (a one-time scan whose time has passed): the detection goes on without it
		s.cfg.Log.WarnContext(ctx, "exposure: the automatic scans of the box's earlier IP were not carried over", "from", from.Value, "to", nt.Value, "error", err)
		return s.dropLeftRisky(ctx, tx, *from, entry, current)
	}
	if err != nil {
		return fmt.Errorf("carrying the automatic scans of %s over to %s: %w", from.Value, nt.Value, err)
	}
	c := AutoChecks{OpenVAS: from.Auto.Has && from.Auto.OpenVAS}
	if err := upsertAuto(ctx, tx, nt.ID, c, nil, store.FormatTS(s.clock()), SystemUser); err != nil {
		return fmt.Errorf("carrying the automatic scan checks of %s over to %s: %w", from.Value, nt.Value, err)
	}
	if err := s.audit(ctx, tx, SystemUser, "exposure.auto_scan", nt.Value,
		auditClip("carried over from "+from.Value+" (the box's public IP changed): "+autoSettingWords(entry.Enabled, entry.PausedUntil, entry.Rule, c))); err != nil {
		return err
	}
	return s.dropLeftRisky(ctx, tx, *from, entry, current)
}

// dropLeftRisky turns the risky checks of the box's earlier IP target from off, with their confirmation, when the box no longer
// goes out through it (not in current), audited.
func (s *Service) dropLeftRisky(ctx context.Context, tx *sql.Tx, from Target, entry schedule.Entry, current map[string]bool) error {
	risky := from.Auto.Groups() & (ackGroups | GroupWebActive)
	if current[from.Value] || (risky == 0 && from.Auto.Ack == nil) {
		return nil
	}
	safe := AutoChecks{OpenVAS: from.Auto.Has && from.Auto.OpenVAS}
	if err := upsertAuto(ctx, tx, from.ID, safe, nil, store.FormatTS(s.clock()), SystemUser); err != nil {
		return fmt.Errorf("turning the risky checks of %s off: %w", from.Value, err)
	}
	return s.audit(ctx, tx, SystemUser, "exposure.auto_scan", from.Value,
		auditClip("risky checks turned off: the box no longer goes out through "+from.Value+"; before: "+autoSettingWords(entry.Enabled, entry.PausedUntil, entry.Rule, checksOf(from.Auto))))
}
