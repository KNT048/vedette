package exposure

import (
	"database/sql"
)

// The checks of a target's automatic scans (exp_schedule_setting). A run its schedule started (core_run.schedule_id set: a due
// time, or "Run once now" of the schedule) uses them; a scan a person starts uses the deep-scan settings (exp_deep_setting). The
// speed and the ports and web paths to skip are the target's and apply to both (they come from exp_deep_setting). No row, or a
// value the box cannot read, is every group off: an automatic scan then sends the safe checks only, without OpenVAS. dos, logins
// and data_change run in an automatic scan only with a stored confirmation of the current RiskAckVersion, checked when it is saved
// and again when the run starts (autoEffective).

// ScanSet is which settings a run uses: a person's scan (manual) or a run its schedule started (automatic).
type ScanSet uint8

// The sets. The zero value is a person's scan.
const (
	SetManual ScanSet = iota
	SetAutomatic
)

// String is the set as exp_scan.summary records it.
func (s ScanSet) String() string {
	if s == SetAutomatic {
		return "automatic"
	}
	return "manual"
}

// RiskAckVersion is the version of the sentence an administrator ticks before dos, logins or data_change run in automatic scans
// (riskAckOf). A stored confirmation of another version counts as none: the groups are dropped from the runs and the status asks
// for it again.
const RiskAckVersion = "2026-12-11"

// ackGroups are the groups that need the confirmation in automatic scans: they can crash a service, lock accounts or change data
// while nobody watches.
const ackGroups = GroupDoS | GroupLogins | GroupChange

// RiskAck is a stored confirmation of the risky groups of automatic scans: the version and the sentence as shown, who and when.
type RiskAck struct {
	Version string `json:"-"`
	By      string `json:"by"`
	At      string `json:"at"`
	Text    string `json:"text"`
}

// AutoSettings are the checks of a target's automatic scans. Has is false without a row (every group off).
type AutoSettings struct {
	Has        bool
	DoS        bool
	Logins     bool
	WebActive  bool
	DataChange bool
	OpenVAS    bool
	Ack        *RiskAck
	UpdatedAt  *string
	UpdatedBy  *string
}

// Groups are the groups the row turns on (none without a row).
func (a AutoSettings) Groups() Groups {
	if !a.Has {
		return 0
	}
	return DeepSettings{DoS: a.DoS, Logins: a.Logins, WebActive: a.WebActive, DataChange: a.DataChange, OpenVAS: a.OpenVAS}.Groups()
}

// AckCurrent says the stored confirmation is of the current version.
func (a AutoSettings) AckCurrent() bool { return a.Ack != nil && a.Ack.Version == RiskAckVersion }

// autoColumns are the columns of exp_schedule_setting a as scanAuto reads them, in forms that cannot fail to scan: a toggle is on
// only when the stored value is exactly 1.
const autoColumns = `a.target_id IS NOT NULL, a.dos IS 1, a.logins IS 1, a.web_active IS 1, a.data_change IS 1, a.openvas IS 1,
	CAST(a.risk_ack_version AS TEXT), CAST(a.risk_ack_text AS TEXT), CAST(a.risk_ack_by AS TEXT), CAST(a.risk_ack_at AS TEXT),
	CAST(a.updated_at AS TEXT), CAST(a.updated_by AS TEXT)`

// autoRow is one read of autoColumns.
type autoRow struct {
	has, dos, logins, web, change, openvas bool
	ackVer, ackText, ackBy, ackAt, at, by  sql.NullString
}

func (r *autoRow) dest() []any {
	return []any{&r.has, &r.dos, &r.logins, &r.web, &r.change, &r.openvas, &r.ackVer, &r.ackText, &r.ackBy, &r.ackAt, &r.at, &r.by}
}

// settings is the row as settings: a confirmation counts only whole.
func (r autoRow) settings() AutoSettings {
	if !r.has {
		return AutoSettings{}
	}
	a := AutoSettings{Has: true, DoS: r.dos, Logins: r.logins, WebActive: r.web, DataChange: r.change, OpenVAS: r.openvas,
		UpdatedAt: optText(r.at), UpdatedBy: optText(r.by)}
	if r.ackVer.Valid && r.ackText.Valid && r.ackBy.Valid && r.ackAt.Valid {
		a.Ack = &RiskAck{Version: r.ackVer.String, Text: r.ackText.String, By: r.ackBy.String, At: r.ackAt.String}
	}
	return a
}

// settingsFor are the settings a run of set uses on t: a person's scan its deep-scan settings; an automatic scan the groups of its
// automatic scans (the confirmation gate applied) with the target's speed, exclusions and problem. unconfirmed are the groups the
// automatic settings turn on that do not run because their confirmation is not current.
func (t Target) settingsFor(set ScanSet) (d DeepSettings, unconfirmed Groups) {
	if set != SetAutomatic {
		return t.Deep, 0
	}
	return autoEffective(t.Deep, t.Auto)
}

// autoEffective is the settings of an automatic scan: the groups of a (dos, logins and data_change only with the current
// confirmation), the rest of d.
func autoEffective(d DeepSettings, a AutoSettings) (DeepSettings, Groups) {
	g := a.Groups()
	var unconfirmed Groups
	if !a.AckCurrent() {
		unconfirmed = g & ackGroups
		g &^= ackGroups
	}
	d.DoS, d.Logins, d.DataChange, d.WebActive, d.OpenVAS = g.Has(GroupDoS), g.Has(GroupLogins), g.Has(GroupChange), g.Has(GroupWebActive), g.Has(GroupOpenVAS)
	return d, unconfirmed
}

// settingsAs are the settings a run of set on another target uses on an address that is IP target it too (a domain's run reaching
// it): a person's scan that target's deep-scan settings; an automatic scan its automatic settings when it has them, else its
// deep-scan settings without the groups that need a confirmation (what an automatic scan took there before each target had its
// own automatic checks).
func (t Target) settingsAs(set ScanSet) DeepSettings {
	if set != SetAutomatic {
		return t.Deep
	}
	if t.Auto.Has {
		d, _ := autoEffective(t.Deep, t.Auto)
		return d
	}
	d := t.Deep
	d.DoS, d.Logins, d.DataChange = false, false, false
	return d
}

// notUnconfirmed is the line of a run whose automatic settings turn on a risky group without a current confirmation.
const notUnconfirmed = "Risky checks were not confirmed for automatic scans, so they did not run."
