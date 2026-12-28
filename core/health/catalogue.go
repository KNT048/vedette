package health

import (
	"slices"
	"time"
)

// Parent is a wider failure that explains a condition: while it lasts the condition does not open and sends nothing.
type Parent string

// The parents.
const (
	ParentBox      Parent = "box"      // the host of the box does not answer (host.unreachable)
	ParentInternet Parent = "internet" // the box has no internet (internet.down)
	ParentModule   Parent = "module"   // the check's module did not start (module.start_failed)
)

// Step is one level a condition can have.
type Step struct {
	Level Level
	When  string // which case has this level; empty when the condition has one level
	// After, when set, makes the engine raise an episode to this level once it has lasted that long.
	After time.Duration
}

// Entry is one condition of the catalogue.
type Entry struct {
	Code Code
	Area Area
	// Levels has the default level first.
	Levels []Step
	// Title, Meaning and Action are what a person reads: what happened, what it costs them, what to do.
	Title, Meaning, Action string
	// Counts is the rule the check applies before it reports the problem (counts over past runs, thresholds). Empty: the check
	// reports what is so now.
	Counts string
	// Grace is how long the engine must see the problem without a break before the episode opens.
	Grace time.Duration
	// Alert: the episode is told through the alert channels. Otherwise it is only in the log.
	Alert bool
	// Parents silence the condition.
	Parents []Parent
	// SelfEnds: the episode ends when its check stops reporting the problem. Otherwise it stays until a person closes the
	// incident, also when the check says nothing more. A condition that neither alerts nor ends by itself is a note: its episode
	// ends as it is written.
	SelfEnds bool
	// EndsWhen says what ends it.
	EndsWhen string
}

// Level is the level of a problem of this condition that names none.
func (e Entry) Level() Level { return e.Levels[0].Level }

// Allows reports whether the condition can have level l.
func (e Entry) Allows(l Level) bool {
	return slices.ContainsFunc(e.Levels, func(s Step) bool { return s.Level == l })
}

// Catalogue returns every condition.
func Catalogue() []Entry { return slices.Clone(catalogue) }

// Lookup returns the condition of a code.
func Lookup(code Code) (Entry, bool) {
	i := slices.IndexFunc(catalogue, func(e Entry) bool { return e.Code == code })
	if i < 0 {
		return Entry{}, false
	}
	return catalogue[i], true
}

const day = 24 * time.Hour

func one(l Level) []Step { return []Step{{Level: l}} }

var (
	internet = []Parent{ParentInternet}
	boxDown  = []Parent{ParentBox}
	module   = []Parent{ParentModule}
)

var catalogue = []Entry{
	// The box.
	{Code: "storage.failing", Area: AreaBox, Levels: one(Critical), Grace: 5 * time.Minute, Alert: true, SelfEnds: true,
		Title:    "Vedette cannot save data",
		Meaning:  "Writing to the database fails, so new devices, findings and alerts may be lost.",
		Action:   "Check the box's disk for space and errors, then restart the box. If it goes on, restore the last backup.",
		Counts:   "writes fail with a real error, not a busy database",
		EndsWhen: "A write succeeds again."},
	{Code: "disk.low", Area: AreaBox, Grace: 10 * time.Minute, Alert: true, SelfEnds: true,
		Levels:   []Step{{Level: High, When: "free space below half of the space kept free"}, {Level: Critical, When: "below a quarter of it, or below 1 GB"}},
		Title:    "The disk is nearly full",
		Meaning:  "When it fills, logs are no longer kept and the box can stop working.",
		Action:   "Delete old backups or files you added to the box, or give it a larger disk.",
		EndsWhen: "Free space is back above the limit."},
	{Code: "box.restarting", Area: AreaBox, Levels: one(High), Alert: true, SelfEnds: true,
		Title:    "Vedette keeps restarting",
		Meaning:  "Checks and scans are cut off before they finish.",
		Action:   "Check the box's power and memory. The technical lines of the system log show what failed before each restart.",
		Counts:   "3 starts within an hour that no update or restore asked for",
		EndsWhen: "It has run for an hour without restarting."},
	{Code: "checks.stalled", Area: AreaBox, Levels: one(Critical), Alert: true, SelfEnds: true,
		Title:    "Vedette stopped checking itself",
		Meaning:  "Until this is over, a part that fails is not reported.",
		Action:   "Restart the box.",
		Counts:   "no pass of the checks for 10 minutes",
		EndsWhen: "The checks run again."},
	{Code: "check.unknown", Area: AreaBox, Levels: one(Medium), Grace: 30 * time.Minute, Alert: true, SelfEnds: true,
		Title:    "A part of Vedette cannot be checked",
		Meaning:  "If it fails, you will not be told.",
		Action:   "Restart the box. If it stays, export the system log and report the problem.",
		EndsWhen: "The check reads again."},
	{Code: "internet.down", Area: AreaBox, Levels: one(High), Grace: 30 * time.Minute, Alert: true, SelfEnds: true,
		Title:    "The box cannot reach the internet",
		Meaning:  "Threat data, updates, outside checks and messages wait until it is back.",
		Action:   "Check the box's gateway, DNS server and firewall rules.",
		Counts:   "the downloads the box already makes fail for two unrelated hosts",
		EndsWhen: "A download succeeds."},
	{Code: "host.unreachable", Area: AreaBox, Levels: one(High), Grace: 10 * time.Minute, Alert: true, SelfEnds: true,
		Title:    "The host service does not answer",
		Meaning:  "Updates, network settings and traps cannot be managed.",
		Action:   "Restart the box.",
		EndsWhen: "The host service answers."},
	{Code: "job.failing", Area: AreaBox, Levels: one(Medium), Alert: true, SelfEnds: true, Parents: module,
		Title:    "A background task keeps failing",
		Meaning:  "The work it does is not being done.",
		Action:   "Open the task's error in the system log. If it names a connection or a key, check that one.",
		Counts:   "5 failed runs in a row spanning at least an hour; cancelled runs do not count; not for a task another condition covers",
		EndsWhen: "A run succeeds."},
	{Code: "job.stuck", Area: AreaBox, Levels: one(High), Alert: true, SelfEnds: true,
		Title:    "A background task is stuck",
		Meaning:  "It has run far longer than it should, and will not run again until it ends.",
		Action:   "Restart the box.",
		Counts:   "a run past its limit",
		EndsWhen: "The run ends."},
	{Code: "events.stuck", Area: AreaBox, Levels: one(High), Grace: time.Hour, Alert: true, SelfEnds: true,
		Title:    "Changes are not being processed",
		Meaning:  "A part of Vedette no longer acts on what happens, so findings or alerts may be missing.",
		Action:   "Restart the box.",
		Counts:   "one reader of the event log fails on the same entry",
		EndsWhen: "The reader moves on."},
	{Code: "events.dropped", Area: AreaBox, Levels: one(High), Alert: true,
		Title:    "Some changes were skipped",
		Meaning:  "A part of Vedette gave up on them, so a finding or an alert may be missing.",
		Action:   "Run a check of your devices again.",
		EndsWhen: "A person closes it: skipped changes are not replayed."},
	{Code: "module.start_failed", Area: AreaBox, Levels: one(High), Grace: 10 * time.Minute, Alert: true, SelfEnds: true,
		Title:    "A module did not start",
		Meaning:  "What it does is not running, although it is turned on.",
		Action:   "Turn the module off and on again. If it fails again, restart the box.",
		EndsWhen: "The module starts or is turned off."},
	{Code: "audit.broken", Area: AreaBox, Levels: one(Critical), Alert: true,
		Title:    "A protected log was changed",
		Meaning:  "Records were edited or removed outside Vedette.",
		Action:   "Keep a copy of the log, then find out who had access to the box.",
		Counts:   "the daily check of the audit log or the AI log fails",
		EndsWhen: "A person closes it: a broken log stays broken."},
	{Code: "secret.lost", Area: AreaBox, Levels: one(High), Alert: true, SelfEnds: true,
		Title:    "Stored keys cannot be read",
		Meaning:  "The connections that use them do not work.",
		Action:   "Enter the listed passwords and keys again.",
		EndsWhen: "Each is entered again or removed."},

	// Backup.
	{Code: "backup.failed", Area: AreaBackup, Levels: one(High), Alert: true, SelfEnds: true,
		Title:    "The backup failed",
		Meaning:  "What changed since the last good backup would be lost with the box.",
		Action:   "Check the backup destination and its free space, then run the backup again.",
		EndsWhen: "A backup succeeds."},
	{Code: "backup.late", Area: AreaBackup, Levels: one(High), Alert: true, SelfEnds: true,
		Title:    "The backup is overdue",
		Meaning:  "No backup has run when one should have.",
		Action:   "Check the backup schedule and run a backup now.",
		Counts:   "no good backup for 1.5 times the schedule, after the run that catches up",
		EndsWhen: "A backup succeeds."},
	{Code: "restore.incomplete", Area: AreaBackup, Levels: one(Critical), Alert: true, SelfEnds: true,
		Title:    "The restore did not finish",
		Meaning:  "The box may hold only part of the backup.",
		Action:   "Run the restore again from the same file.",
		EndsWhen: "A restore finishes."},

	// Updates and certificates.
	{Code: "update.failed", Area: AreaUpdates, Levels: one(High), Alert: true, SelfEnds: true,
		Title:    "The update failed",
		Meaning:  "The box still runs the previous version.",
		Action:   "Read the reason under Settings, Updates, then try again.",
		EndsWhen: "An update succeeds."},
	{Code: "update.not_restored", Area: AreaUpdates, Levels: one(Critical), Alert: true, SelfEnds: true,
		Title:    "The update failed and was not undone",
		Meaning:  "The box may not work correctly.",
		Action:   "Restore the last backup or install Vedette again.",
		EndsWhen: "An update or a restore succeeds."},
	{Code: "release.withdrawn", Area: AreaUpdates, Levels: one(High), Alert: true, SelfEnds: true, Parents: internet,
		Title:    "Your version was withdrawn",
		Meaning:  "The publisher found a serious fault in it.",
		Action:   "Update now.",
		EndsWhen: "The box runs another version."},
	{Code: "release.advisory", Area: AreaUpdates, Levels: one(High), Alert: true, SelfEnds: true, Parents: internet,
		Title:    "A security fix for Vedette is out",
		Meaning:  "Your version has a known weakness.",
		Action:   "Update Vedette.",
		EndsWhen: "The box runs a fixed version."},
	{Code: "os.security_updates", Area: AreaUpdates, Levels: one(High), Grace: 7 * day, Alert: true, SelfEnds: true, Parents: boxDown,
		Title:    "Security updates of the box are waiting",
		Meaning:  "The operating system under Vedette has known weaknesses.",
		Action:   "Install the updates, or turn on automatic updates.",
		Counts:   "only updates that can be installed, with automatic updates off",
		EndsWhen: "They are installed."},
	{Code: "os.support_ended", Area: AreaUpdates, Levels: one(High), Alert: true, SelfEnds: true, Parents: boxDown,
		Title:    "The box's operating system is no longer supported",
		Meaning:  "It gets no more security fixes.",
		Action:   "Move to a supported system: back up, reinstall, restore.",
		EndsWhen: "The box runs a supported system."},
	// The grace is five days: with the 48 hours the check itself waits, a week.
	{Code: "os.check_stale", Area: AreaUpdates, Levels: one(Medium), Grace: 5 * day, Alert: true, SelfEnds: true, Parents: []Parent{ParentBox, ParentInternet},
		Title:    "The box cannot check for system updates",
		Meaning:  "Security updates may be waiting without you knowing.",
		Action:   "Check that the box can reach its package servers.",
		EndsWhen: "A check succeeds."},
	{Code: "net.revert_failed", Area: AreaUpdates, Levels: one(Critical), Alert: true, SelfEnds: true,
		Title:    "The old network settings did not come back",
		Meaning:  "The box may be on a wrong address or lose the network at its next start.",
		Action:   "Open the box's console and correct its network settings.",
		EndsWhen: "New network settings are applied."},
	{Code: "cert.owner_expiring", Area: AreaUpdates, Alert: true, SelfEnds: true,
		Levels:   []Step{{Level: Medium, When: "30 days left"}, {Level: High, When: "14 days left"}, {Level: Critical, When: "3 days left or expired"}},
		Title:    "Your certificate is about to expire",
		Meaning:  "Browsers and devices will refuse it.",
		Action:   "Upload a new certificate.",
		Counts:   "one problem for each certificate",
		EndsWhen: "A certificate with a later date is in place."},
	{Code: "cert.renew_failed", Area: AreaUpdates, Levels: one(High), Alert: true, SelfEnds: true,
		Title:    "A certificate could not be renewed",
		Meaning:  "When it expires, the connection it protects stops.",
		Action:   "Restart the box, or enrol the sensor again.",
		Counts:   "2 renewals in a row failed",
		EndsWhen: "It is renewed."},

	// Threat data and matching.
	{Code: "threatdata.stale", Area: AreaThreatData, Levels: one(Critical), Alert: true, SelfEnds: true,
		Title:    "The list of exploited vulnerabilities is out of date",
		Meaning:  "A vulnerability attackers started using may not be matched to your devices.",
		Action:   "Check that the box can reach the CISA site, then pull the source again.",
		Counts:   "the age limit of the CISA list",
		EndsWhen: "The list is pulled."},
	{Code: "feed.failing", Area: AreaThreatData, Alert: true, SelfEnds: true, Parents: internet,
		Levels:   []Step{{Level: High, When: "a source that decides findings"}, {Level: Low, When: "another source"}},
		Title:    "A data source is failing",
		Meaning:  "Its information is getting old.",
		Action:   "Check the source's address and that the box can reach it.",
		Counts:   "no success for 24 hours and 3 failures; not the CISA list",
		EndsWhen: "A pull succeeds."},
	{Code: "feed.key_refused", Area: AreaThreatData, Levels: one(High), Alert: true, SelfEnds: true, Parents: internet,
		Title:    "A data source refuses your key",
		Meaning:  "Nothing new comes from it.",
		Action:   "Enter a valid key for the source.",
		Counts:   "2 refusals in a row; a rate limit is not a refusal",
		EndsWhen: "A pull succeeds or the key is removed."},
	{Code: "matching.stopped", Area: AreaThreatData, Levels: one(Critical), Alert: true, SelfEnds: true,
		Title:    "Vulnerabilities are no longer matched to devices",
		Meaning:  "The findings you see do not include anything new.",
		Action:   "Restart the box. If it goes on, export the system log and report the problem.",
		Counts:   "no finished pass for 3 hours, with the box up that long and the first load done",
		EndsWhen: "A pass finishes."},

	// Sensors and agents.
	{Code: "sensor.offline", Area: AreaSensors, Levels: one(Critical), Grace: 10 * time.Minute, Alert: true, SelfEnds: true, Parents: module,
		Title:    "A sensor is not working",
		Meaning:  "Devices and traffic on its network are not seen.",
		Action:   "Check the sensor machine is on and connected, then restart it.",
		Counts:   "no heartbeat, did not start, or cannot capture",
		EndsWhen: "The sensor reports again."},
	{Code: "mirror.silent", Area: AreaSensors, Grace: 4 * time.Hour, Alert: true, SelfEnds: true, Parents: module,
		Levels:   []Step{{Level: Medium, When: "silent for 4 hours"}, {Level: High, When: "silent for 24 hours", After: 24 * time.Hour}},
		Title:    "The mirror port receives no traffic",
		Meaning:  "Attacks between your devices are not seen.",
		Action:   "Check the cable and the mirror setting of the switch.",
		Counts:   "no link, no traffic or only the box's own; not while the sensor is offline",
		EndsWhen: "Traffic arrives."},
	{Code: "agent.quiet", Area: AreaAgents, Alert: true, SelfEnds: true,
		Levels:   []Step{{Level: High, When: "a server, an hour past its usual interval"}, {Level: Low, When: "a computer or an unknown kind, after 14 days"}},
		Title:    "An agent stopped reporting",
		Meaning:  "The software list and findings of its device are getting old.",
		Action:   "Check the device is on and the agent service is running.",
		Counts:   "not while the Wazuh server is down",
		EndsWhen: "The agent reports again."},
	{Code: "wazuh.down", Area: AreaAgents, Levels: one(High), Grace: time.Hour, Alert: true, SelfEnds: true,
		Title:    "The Wazuh server cannot be read",
		Meaning:  "Software and findings of its agents are getting old.",
		Action:   "Check the server's address and account in Settings.",
		EndsWhen: "The server answers."},
	{Code: "wazuh.refused", Area: AreaAgents, Levels: one(High), Alert: true, SelfEnds: true,
		Title:    "The Wazuh server refuses the sign-in",
		Meaning:  "Software and findings of its agents are getting old.",
		Action:   "Correct the user name and password of the connection.",
		EndsWhen: "The server accepts the account."},

	// Logs.
	{Code: "logs.listener_down", Area: AreaLogs, Levels: one(High), Grace: 5 * time.Minute, Alert: true, SelfEnds: true,
		Title:    "Vedette is not receiving logs on a port",
		Meaning:  "Lines sent there are lost.",
		Action:   "Check that nothing else uses the port, then turn log collection off and on.",
		EndsWhen: "The port listens."},
	{Code: "logs.source_silent", Area: AreaLogs, Alert: true, SelfEnds: true,
		Levels:   []Step{{Level: High, When: "a firewall"}, {Level: Medium, When: "another source"}},
		Title:    "A log source went silent",
		Meaning:  "What happens on it is not seen.",
		Action:   "Check the device is on and still sends its logs to this box.",
		Counts:   "a source that sends all day (lines in 90% of 48 hours of the last three days; a new one, 20 hours in a row): firewall 1 hour, other 4 hours; any other source 72 hours",
		EndsWhen: "A line arrives."},
	{Code: "logs.source_never_sent", Area: AreaLogs, Levels: one(Medium), Alert: true, SelfEnds: true,
		Title:    "A new log source has sent nothing",
		Meaning:  "It is not monitored yet.",
		Action:   "Point the device's syslog setting at this box, or remove the source.",
		Counts:   "24 hours after it was added",
		EndsWhen: "A line arrives."},
	{Code: "logs.storage_paused", Area: AreaLogs, Levels: one(High), Alert: true, SelfEnds: true,
		Title:    "Logs are not being stored",
		Meaning:  "The disk has too little free space, so arriving lines are dropped.",
		Action:   "Free disk space or give the box a larger disk.",
		EndsWhen: "Lines are stored again."},
	{Code: "logs.deleted_early", Area: AreaLogs, Levels: one(High), Alert: true, SelfEnds: true,
		Title:    "Logs are deleted sooner than you set",
		Meaning:  "The disk cannot hold the period you chose.",
		Action:   "Give the box a larger disk, or keep logs for fewer days.",
		EndsWhen: "The chosen period fits again."},
	{Code: "logs.lines_dropped", Area: AreaLogs, Levels: one(Medium), Grace: 15 * time.Minute, Alert: true, SelfEnds: true,
		Title:    "Log lines are being lost",
		Meaning:  "They arrive faster than the box can take them.",
		Action:   "Send fewer kinds of events from the busiest source.",
		EndsWhen: "No more lines are dropped."},
	{Code: "logs.threat_match_off", Area: AreaLogs, Levels: one(Medium), Grace: 15 * time.Minute, Alert: true, SelfEnds: true,
		Title:    "Logs are not checked against known bad addresses",
		Meaning:  "A connection to an attacker's address would pass unnoticed.",
		Action:   "Check the threat lists under data sources.",
		EndsWhen: "Lines are checked again."},
	{Code: "siem.not_delivering", Area: AreaLogs, Levels: one(High), Grace: time.Hour, Alert: true, SelfEnds: true, Parents: internet,
		Title:    "Your SIEM is not receiving",
		Meaning:  "Records are waiting on the box or being lost.",
		Action:   "Check the SIEM's address, certificate and that it accepts connections.",
		Counts:   "nothing delivered, or lines lost",
		EndsWhen: "Delivery succeeds."},

	// Traps.
	{Code: "honeypot.down", Area: AreaTraps, Levels: one(High), Grace: 10 * time.Minute, Alert: true, SelfEnds: true, Parents: boxDown,
		Title:    "A trap is not running",
		Meaning:  "An intruder touching it is not noticed.",
		Action:   "Turn the trap off and on. If it stays down, restart the box.",
		EndsWhen: "The trap answers."},
	{Code: "honeypot.degraded", Area: AreaTraps, Levels: one(Medium), Grace: 10 * time.Minute, Alert: true, SelfEnds: true, Parents: boxDown,
		Title:    "A trap works only partly",
		Meaning:  "Some of its services or its address are not available.",
		Action:   "Check that no other device has the trap's address, and give the trap a free one.",
		EndsWhen: "Every service answers."},

	// Scanning.
	{Code: "scan.worker_down", Area: AreaScanning, Levels: one(High), Grace: 15 * time.Minute, Alert: true, SelfEnds: true, Parents: module,
		Title:    "The scanner is not running",
		Meaning:  "Vulnerability checks do not happen.",
		Action:   "Restart the box.",
		EndsWhen: "The scanner answers."},
	{Code: "scan.templates_unusable", Area: AreaScanning, Levels: one(High), Grace: 15 * time.Minute, Alert: true, SelfEnds: true,
		Title:    "The check definitions cannot be used",
		Meaning:  "Scans find nothing that needs them.",
		Action:   "Update Vedette, or pull the definitions again.",
		EndsWhen: "The definitions load."},
	{Code: "scan.failed", Area: AreaScanning, Levels: one(High), Alert: true, SelfEnds: true, Parents: module,
		Title:    "A scheduled scan keeps failing",
		Meaning:  "Your devices are not being checked.",
		Action:   "Open the last run to see why, then run it again.",
		Counts:   "3 scheduled runs in a row failed or were skipped for a fault; stopped and overlapping runs neither count nor reset",
		EndsWhen: "A run succeeds or the schedule is turned off."},
	{Code: "scan.partial", Area: AreaScanning, Levels: one(Medium), Alert: true, SelfEnds: true,
		Title:    "A scheduled scan only partly succeeds",
		Meaning:  "Some devices are not being checked.",
		Action:   "Open the last run and fix what it lists as not checked.",
		Counts:   "2 scheduled runs in a row",
		EndsWhen: "A run checks everything."},
	{Code: "scan.empty", Area: AreaScanning, Levels: one(Medium), Alert: true, SelfEnds: true,
		Title:    "A network sweep found almost nothing",
		Meaning:  "The sensor may be cut off from the network.",
		Action:   "Check the sensor's network port and the ranges to sweep.",
		Counts:   "fewer than 20% of the usual number of devices",
		EndsWhen: "A sweep finds the usual devices."},
	{Code: "scan.kev_missed", Area: AreaScanning, Levels: one(High), Alert: true, SelfEnds: true,
		Title:    "A check for an exploited vulnerability never ran",
		Meaning:  "You do not know whether your devices have it.",
		Action:   "Run a vulnerability check now.",
		EndsWhen: "A later check covers it."},
	{Code: "scan.truncated", Area: AreaScanning, Levels: one(Medium), SelfEnds: true,
		Title:    "A scan left devices out",
		Meaning:  "It had more devices than one run takes.",
		Action:   "Split the ranges between schedules.",
		EndsWhen: "A run takes every device."},
	{Code: "snmp.refused", Area: AreaScanning, Levels: one(High), Alert: true, SelfEnds: true,
		Title:    "A device refuses the SNMP account",
		Meaning:  "Its firmware and ports are not read.",
		Action:   "Correct the SNMP account for the device.",
		EndsWhen: "The device answers."},
	{Code: "snmp.no_answer", Area: AreaScanning, Levels: one(Medium), Alert: true, SelfEnds: true,
		Title:    "A device stopped answering SNMP",
		Meaning:  "Its information is getting old.",
		Action:   "Check the device is on and SNMP is still enabled on it.",
		Counts:   "3 working days, for a device that answered before",
		EndsWhen: "The device answers."},
	{Code: "openvas.failing", Area: AreaScanning, Levels: one(Medium), Grace: time.Hour, Alert: true, SelfEnds: true,
		Title:    "The deep scan engine is failing",
		Meaning:  "Deep scans do not run.",
		Action:   "Check the engine under Settings and restart it.",
		EndsWhen: "The engine answers."},

	// Exposure.
	{Code: "exposure.failed", Area: AreaExposure, Levels: one(High), Alert: true, SelfEnds: true, Parents: internet,
		Title:    "An internet exposure check keeps failing",
		Meaning:  "You do not know what that target shows to the internet.",
		Action:   "Open the last run to see why.",
		Counts:   "2 runs in a row, at least 6 hours apart",
		EndsWhen: "A run succeeds."},
	{Code: "exposure.partial", Area: AreaExposure, Levels: one(Medium), Alert: true, SelfEnds: true, Parents: internet,
		Title:    "An internet exposure check is incomplete",
		Meaning:  "Part of the target is not looked at.",
		Action:   "Open the last run to see what was left out.",
		Counts:   "2 runs in a row, at least 6 hours apart",
		EndsWhen: "A run covers the whole target."},
	{Code: "exposure.blocked", Area: AreaExposure, Levels: one(High), Alert: true, SelfEnds: true,
		Title:    "An internet target can no longer be scanned",
		Meaning:  "Your proof of ownership or your consent no longer holds, or its address changed.",
		Action:   "Open the target and verify it again.",
		EndsWhen: "The target is verified or removed."},

	// Messages and reports.
	{Code: "channel.failing", Area: AreaNotifications, Levels: one(High), Alert: true, SelfEnds: true, Parents: internet,
		Title:    "An alert channel is failing",
		Meaning:  "Alerts sent there do not arrive.",
		Action:   "Check the channel's settings and send a test message.",
		Counts:   "2 messages in a row failed, or the sign-in was refused",
		EndsWhen: "A message arrives or the channel is turned off."},
	{Code: "report.not_sent", Area: AreaNotifications, Levels: one(High), Alert: true, SelfEnds: true, Parents: internet,
		Title:    "A scheduled report was not sent",
		Meaning:  "The people it is for did not get it.",
		Action:   "Check email settings, then send the report by hand.",
		EndsWhen: "The next report is sent."},

	// AI.
	{Code: "ai.failing", Area: AreaAI, Levels: one(Medium), Alert: true, SelfEnds: true, Parents: internet,
		Title:    "The AI model is failing",
		Meaning:  "AI answers and checks are not produced.",
		Action:   "Check the model's address and key under AI settings.",
		EndsWhen: "A call succeeds."},
	{Code: "ai.paused", Area: AreaAI, Levels: one(High), Alert: true, SelfEnds: true,
		Title:    "AI is paused",
		Meaning:  "Vedette stopped calling the model to protect you.",
		Action:   "Read the reason under AI settings, then turn it on again.",
		EndsWhen: "AI is turned on again."},
	{Code: "ai.budget", Area: AreaAI, Alert: true, SelfEnds: true,
		Levels:   []Step{{Level: Medium, When: "80% of a monthly budget used"}, {Level: High, When: "used up"}},
		Title:    "The AI budget is running out",
		Meaning:  "Once it is used up, AI work waits until the next month.",
		Action:   "Raise the budget if you want it to continue.",
		EndsWhen: "The budget allows calls again."},

	{Code: "ai.watch_off", Area: AreaAI, Levels: one(Medium), Grace: 30 * time.Minute, Alert: true, SelfEnds: true,
		Title:    "The AI is not watching the logs",
		Meaning:  "New things in the logs are not looked at by the AI. The box's own rules go on.",
		Action:   "Open Logs, AI watch, and do what it says.",
		EndsWhen: "The AI watches the logs again."},

	{Code: "ai.watch_held", Area: AreaAI, Levels: one(Medium), SelfEnds: true,
		Title:    "Serious things the AI noticed opened no incident",
		Meaning:  "Enough incidents were opened on what the AI noticed today, so nobody was told of these.",
		Action:   "Open Logs, AI watch, and read the notes of today.",
		EndsWhen: "The day is over."},

	// Response.
	{Code: "response.failed", Area: AreaResponse, Levels: one(High), Alert: true, SelfEnds: true,
		Title:    "A block was not applied",
		Meaning:  "The address or device is still not blocked.",
		Action:   "Open the request, fix what it reports and run it again, or block it by hand.",
		EndsWhen: "It is applied or cancelled."},
	{Code: "response.blocklist_unavailable", Area: AreaResponse, Levels: one(High), Grace: 10 * time.Minute, Alert: true, SelfEnds: true,
		Title:    "The block list cannot be read",
		Meaning:  "Your firewall may stop blocking the listed addresses.",
		Action:   "Check the block list's settings and that the firewall can reach the box.",
		EndsWhen: "The list is served again."},
	{Code: "response.breaker", Area: AreaResponse, Levels: one(High), SelfEnds: true,
		Title:    "Automatic blocking stopped itself",
		Meaning:  "Too many blocks were asked for at once; new ones wait for a person.",
		Action:   "Review the waiting requests, then turn automatic blocking on again.",
		EndsWhen: "It is turned on again."},

	// Accounts.
	{Code: "sso.failing", Area: AreaAccounts, Levels: one(High), Alert: true, SelfEnds: true, Parents: internet,
		Title:    "Single sign-on is failing",
		Meaning:  "People who use it cannot sign in.",
		Action:   "Check the provider's settings and whether its client secret expired.",
		Counts:   "3 sign-ins in a row failed at the provider",
		EndsWhen: "A sign-in succeeds or single sign-on is turned off."},
	{Code: "signin.failures", Area: AreaAccounts, Levels: one(High), Alert: true, SelfEnds: true,
		Title:    "Many failed sign-ins from one address",
		Meaning:  "Someone may be guessing passwords.",
		Action:   "Find the device at that address. If you do not know it, block it.",
		Counts:   "10 within 10 minutes, attempts turned away while blocked included; an IPv6 /64 counts as one address",
		EndsWhen: "Six hours pass without a failure from the address. No message says so."},
	{Code: "signin.new_address", Area: AreaAccounts, Levels: one(Low),
		Title:    "A sign-in from a new address",
		Meaning:  "This account has not signed in from there before.",
		Action:   "If it was not you, change the password.",
		Counts:   "the first time for that user",
		EndsWhen: "It is a note in the log."},
}
