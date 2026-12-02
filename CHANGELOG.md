# Changelog

All notable changes to Vedette are recorded here. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow [Semantic Versioning](https://semver.org/). Releases and their git tags are made by a maintainer; each release page on GitHub carries the same notes.

## [Unreleased]

## [1.0.0] - 2026-12-02

First stable release, published on the stable channel. Install on Ubuntu 24.04, Ubuntu 26.04 or Debian 13 (amd64 or arm64) with the `install.sh` of the release; a box installed from it follows the stable channel.

### Upgrade notes
- Boxes on 0.1.1 to 0.1.10 that follow the beta channel are not offered 1.0.0. To update in place, choose Settings → Updates → Settings → Software channel → Stable, then Check for Vedette releases on the Vedette tab.
- Rolling back from 1.0.0 to the previous release restores the database backup taken just before the update: what changed after the update is lost.
- A box whose shared research switch was never set, which is every 0.1.x box, shares what its own AI research finds after the update (see Changed). To stop it, switch sharing off under Settings → Privacy.

### Added
- CVEs the box's own data cannot decide are listed as Not decided, apart from open findings. With an AI profile, one click checks them: the box reads each CVE's vendor advisory first, and only what that cannot decide goes to your AI, once per CVE and release line. An affected answer opens a finding only when the box found the quoted sentence; a not affected answer waits for a person to confirm it.
- Shared research: a box can share what the public pages its AI research read state about a product, and use what other boxes shared, through a feed the Vedette project reviews and signs. Shared research never closes a finding by itself; a finding that only shared research opened says it comes from other Vedette boxes and closes when the feed withdraws that research.
- Scheduled backups: the box backs itself up every day at 03:00 by default (daily or weekly, at any hour) and keeps the last 7 copies on its own disk. Each copy holds the decryption key, so it restores whole on that box; a failed backup is sent to the alert channels.
- A report for each external scan, at the head of its run page and, when the target's deep scan settings turn it on, by email after the scan.
- First-run setup ends with an optional step that adds a VulnCheck key, an AI profile and an alert channel.
- Ask your data works as conversations: a follow-up question refers to the earlier answers. Conversations are personal, searchable and can be removed.
- AI safety limits that hold whatever the monthly budget is: per run, per conversation, a background job repeating the same input, and an hourly limit that pauses background jobs until an administrator resumes them. Every action that spends AI tokens carries the same mark.
- Incidents: Kinds in All chooses which kinds the All kinds view shows; new devices are left out by default.
- Findings: Confirm product for a package that no catalogue names but whose own metadata points at a vendor, so the vendor's data can decide its CVEs on that device.
- Logs: a storage limit for the kept logs of every source together (2 to 32 GB, a custom size, or no limit) on the Retention tab, which now says how many days are really kept and why. Whatever the limit, the logs leave 10% of the disk free (at least 5 GB, at most 20 GB). When the disk is nearly full for other reasons, the box keeps the newest 0.5 GB of logs, stops storing new log lines until disk space is freed, and tells the administrators once.

### Changed
- Alerts are sent at once only for what is exploited in the wild (a finding or an external exposure issue whose CVE is on an exploited list or has an exploited signal) and for the box's own attack incidents. Everything else goes into one optional daily summary per alert channel, which also says what the alert triggers held back.
- A finding the match no longer detects closes only when the box can prove the fix for the version's own release line (from the vendor's CVE record, a distribution's statement, or a vendor's CSAF or OpenVEX document); otherwise it stays open. An advisory's text can open a finding, never close one.
- The box reports CVEs published in the last 12 months, and older ones while they are exploited in the wild.
- Undecided CVEs of a software line that already needs an update are grouped under that update instead of being checked one by one, unless they are on an exploited list.
- Every installation of a product is its own software line: two builds of one product on a device each get their own findings and fix.
- External targets: adding a target accepts its testing terms, and withdrawing the terms removes the target. Ownership is checked once, when a scan starts (the proof must have passed within the last 90 days), and shown as Proven or Not proven.
- External targets: OpenVAS is on by default. It starts with the first accepted testing terms, on a box with at least 6 GB of memory, and downloads nothing before that. An administrator's choice wins either way.
- Findings lists and Home answer from results the box computes in the background.
- `POST /auth/login`: the right password of a two-step account sent without its code now answers 200 `{"ok": false, "twofa": {"method": ...}}` (for the email method also `sent_to` and `resend_after`) instead of 401 `twofa_required`, so a normal two-step sign-in no longer logs an error in the browser console. A script that signs in with two-step should read `ok` and send the code when it is false. A successful sign-in answers `{"ok": true}` as before.
- Shared research uses a new format (vedette.research.v2): a box sends claims about a product as the cited public page states them (affected or unaffected versions, each bound named by the quote, in the product's version scheme), never its installed version or its own verdict. From its own research it shares one affected range per reading: it starts at the release the quote names, or at the start of the fix's own release line when the quote lists the fixes of several lines, so a list of fixes is no longer sent as "every release before" one of them; a "not affected" answer, an answer inferred from another product and a quote that only repeats a row of the CVE record are not sent. A receiving box judges all the shared affected ranges of a product together, the ranges of the installed version's own release line first, so a wrong range never calls a version past its own line's fix affected; a version past a shared fix is only a proposal for a person, and only when two boxes agree or the box found the quote on the vendor's own site itself; and a shared "not affected" no longer replaces the box's own research. The feed's aggregator reads this format only, accepts an unaffected range with two boxes or the vendor's page and a default status with the vendor's page only, and groups its review summary by CVE and product. A box of an earlier version shares and receives nothing until it is updated.
- Shared research: while sharing is on, the CVE research also asks your AI for every release train its sources state for the product (at most 16 ranges, affected or not affected, each with its own sentence) and what a page says of the versions it does not list. The box keeps each one whose sentence it found in what the research already read, with no extra page fetch, and shares it with the reading's own range, whatever the research decided for its own version. A receiving box reads a shared not-affected range, and a page's default together with that page's ranges when no shared range ends on the version's release line: affected opens a finding, not affected is only a proposal in Review AI answers beside the box's own research. A daily submission cut for size now sends the reading it cut in again whole the next day.
- Shared research: a box sends only the product facts its own research settled. It no longer sends the CVEs it could not settle, and the Privacy page and first-run setup say so; the relay and the feed's aggregator ignore such a list from an older box.
- Shared research: a box whose sharing switch was never set (including a box installed before the setup checkbox existed) and a box whose administrator had cleared the relay address now send to the Vedette project's relay built into the release, at most once a day, after the update and with no new step. To stop it, switch sharing off under Settings → Privacy. Settings → Privacy shows the address and whether it is the built-in one, and first-run setup names it next to the sharing box.
- Logs: the log database of an existing box is converted once, at the first start after the update, so that it gives the space of deleted logs back to the disk. The start waits for the conversion at most a minute; a log database too large to convert in that time keeps its old file format. When the disk has no room for the copy the conversion makes, it waits for a later start.

### Removed
- The Shodan outside view.
- Research deeper on a CVE.

## [0.1.10] - 2026-11-27

Beta. Boxes on 0.1.x update in place from Settings → Updates.

### Added
- Exploited CVEs the box cannot decide are shown as Possible findings, per device and per fix, counted apart from open findings. One click checks them, first against the vendor's own advisory and only then, for what is left, with your configured AI provider, whose proposals wait on an AI proposals tab until you confirm or reject them. "Not affected" is taken only from the vendor, and an exploited CVE is never settled "not affected" in bulk. A finding confirmed from an AI proposal carries an AI checked badge with its sources. The Needs your input tab is gone.
- Deep scan settings per target: web paths to skip, and denial-of-service checks (off by default).
- External targets: a Scan now of a target whose testing terms are accepted runs ZAP's active web scan after the passive one, on the same pages: SQL injection, cross-site scripting, path traversal and other attack checks, bounded in time and rate, with the disruptive rules only on the box's own IP. Scheduled scans keep the passive web scan and say so. Issues show ZAP's risk and confidence; the active web scan is a step of the run page.

### Changed
- Distribution packages: a kernel finding closes once the running kernel is fixed, a fix that only Ubuntu Pro ships says so, and the package release is shown instead of the upstream version.
- Versions you enter are checked against what the device reports, and older release lines are read from the vendor's ranges.
- Deep scan: nmap identifies services only on open ports; nuclei keeps checking a host that drops some requests, and paths to skip hold for every request of a template; a domain reuses a fresh scan of its own address when that scan ran the same checks; OpenVAS runs shorter, reports configuration facts as Low issues, and reports TRACE only when the server echoes it.
- Page titles follow one pattern.
- External targets: before ZAP's disruptive web rules run on the box's own IP, the box's host helper checks for itself that a person pressed Scan now (or Run once now) for that address within the last 6 hours (one active pass of at most 4 pages), and reads the box's gateway itself (not carrier-grade NAT, and readable). When either check fails, the page gets the active web scan without the disruptive rules and the scan says why.
- External targets: a deep scan runs its light checks first and nmap's password-guessing and crash scripts last, after OpenVAS, on the ports it found open, so a firewall that blocks the box during them costs only that step.
- External targets: before each step a scan checks that the ports it saw open still answer; when the target stops answering (for example a router that loses its NAT loopback), the later steps say so, the run ends partly done instead of done, and the scan does not count as a miss of any port.
- External targets: the ZAP image is downloaded when the External exposure module is turned on and when the box starts with it on, so the first scan does not skip the web checks; a scan that finds an engine image still downloading says so and ends partly done.
- External targets: one button accepts the testing terms, disruptive checks included (they run only in a scan a person starts, never on the schedule). The box's own IP it does not go out through now can be accepted while its proof holds. Acceptances made before the update stay valid; one made without the disruptive checks keeps the deep scan only until the terms are accepted again. A refused acceptance is logged with its reason.

### Fixed
- External targets: a port that the box's own network answers for any address (for example a firewall's SIP or SCCP helper on 5060 or 2000) is no longer shown as an open service of every target. Before a port found open counts, the box checks it against never-routed documentation addresses; such a port is left out, neither opened nor closed, and the target says so in one line.
- External targets: a firewall or WAF that blocks the box's public IP no longer closes the target's ports. A port open before that a scan did not see is connected to once more before the results are saved: a reset closes it as before, no answer at all keeps it open until three scans over at least a day find it silent.
- External targets: service rows that earlier scans stored for a port the box's own network answers (for example 2000 or 5060) are no longer listed as open once a scan's check flags that port on that address; they are not counted as closed by the target, their issues go, and the run says why.
- External targets: a scan to which no port of a target with open ports answered (for example a WAF that blocks the box's public IP) no longer ends done with nothing open: the run ends partly done and says to allow the box's public IP in the site's WAF or firewall during scans. The ports stay as they were.
- External targets: the OpenVAS step of a scan in which OpenVAS had nothing to scan (no open port to check) is shown as skipped with the reason, not done with no note. OpenVAS that was due and never started scanning (for example a task that stayed queued for 90 minutes) shows its step failed and ends the run partly done.
- External targets: the deep scan of a domain no longer says "Disruptive checks are included" when they cannot run there. The dialog and the run say they run only on the domain's addresses that are this box's own public IP; a typed-in IP says they are not included.

## [0.1.9] - 2026-11-26

First public beta, for everyday use in a real office while feedback is collected before 1.0. Boxes on 0.1.x update in place from Settings → Updates. Rolling back to 0.1.8 restores the database backup taken just before the update (this release changes the alert settings table).

### Added
- Alerts: choose which kinds of event send an alert, and from which severity: decoy touched, exploited vulnerability, intrusion, known-bad address, log anomaly, new device. The defaults keep the alerts you must act on and stop floods of "new device" mails from phones with random MAC addresses. What a rule holds back is still recorded on Incidents, with the reason.

### Changed
- Alert channels are split into Channels and Settings tabs; the delivery history has its own page with filters.
- One intruder session on a decoy is one incident and one message. Ready-made decoys switch on and off in one click.
- Far fewer questions: install details NVD pins (edition, architecture, language) are derived from what the box already knows.
- Menu badges count devices to handle, not findings.
- External scans: the testing terms of the box's own public IP can be accepted while its ownership proof holds, even when the box currently goes out another way.
- External scans: a nuclei run whose host stopped answering keeps its results and marks the rest inconclusive instead of failing.
- Turning OpenVAS on for the first time says it can take 1 to 3 hours.
- Settings → Updates is split into Vedette, Operating system, Packages managed and Settings tabs.

### Fixed
- The VulnCheck KEV list is read completely, whatever its length.
- The incidents table and long titles fit their columns.

## [0.1.8] - 2026-11-25

Eighth test release of the 0.1 line, for a lab or spare box. Boxes on 0.1.1 to 0.1.7 update in place from Settings → Updates.

### Changed
- Needs your input is grouped by device, then by software line, so one answer covers every CVE of a line, with Not affected and Accept the risk (reason and end date) per CVE, software line or device.
- A version a person entered counts as their word, the plain edition counts as one of the editions, and the vendor's own CVE record (per-branch fix lists, explicit unaffected statements) decides when it can, so far fewer questions are asked.
- Findings By device and the device Findings tab are collapsed groups.
- Email can be sent through Microsoft Graph with an app and client secret, the provider list shows the tested ones, and two-step sign-in by email needs a working email channel.
- An ownership proof for external scanning holds 90 days, and a lookup glitch no longer blocks scans.
- The incidents table, the external target page and the menus are tidier.

### Fixed
- A scan that reached nothing while offline is reported incomplete and keeps the last results.
- After a reinstall the box stops its own stale agent and says so on the device.
- The decoy file token says where it really fires.
- The scan and honeypot images carry the Debian libzstd security update.

## [0.1.7] - 2026-11-24

Seventh test release of the 0.1 line, for a lab or spare box. Boxes on 0.1.1 to 0.1.6 update in place from Settings → Updates.

### Changed
- The fix plan gives one step per device line when one release clears all its CVEs (VMware ESXi security patches are read correctly).
- Every Run vulnerability checks button says how many findings it will check and runs only where a safe check exists.
- An attack that repeats after a person resolved its incident opens a new incident and alerts (intrusion, bad-address, failed sign-in and honeypot alerts alike).
- Restoring a backup file says plainly when its password is wrong, and the page takes you to sign in when the restore is done.
- Audit lines name times in the box's time zone.

## [0.1.6] - 2026-11-24

Sixth test release of the 0.1 line, for a lab or spare box. Boxes on 0.1.1 to 0.1.5 update in place from Settings → Updates.

### Added
- One time zone for the box, set in Settings → General; it also sets the operating system and every schedule.
- A downloaded backup can be restored on a box that is already set up, and the restore is recorded with the backup's date.
- A backup downloaded with a password carries the box's decryption key inside its encryption, so restoring it on a new box keeps every saved secret and two-step sign-in, with no separate key file. A backup downloaded without a password still never holds the key.
- A user cookbook under Help.

### Changed
- A person's LAN scan starts at once and goes on after a restart.
- The fix plan is numbered, with one answer per device and counts that add up.
- The finding page has one firewall rule.
- Devices not added yet appear in Needs your input.

### Fixed
- A local-only flaw is never shown as under attack from network traffic.
- A target that rate-limits a scan is marked incomplete instead of closed.
- An update or rollback follows the module a person switched when it starts or stops a service, and an automatic install that waits for a restart says so.
- A network card that answers on two addresses has one main address in the inventory.
- VMware ESXi fixed builds are read from the wording of VMware's CVE records.
- Missing CVE records of catalogue CVEs are read by ID; a CVE named only by a custom feed and without a record makes the box read the whole CVE list early.
- Incidents and other features' screens show a device's current name.
- Confirmed recommendation packs carry example values, a Linux host firewall step, check commands and vendor links.

## [0.1.5] - 2026-11-24

Fifth test release of the 0.1 line, for a lab or spare box. Boxes on 0.1.1 to 0.1.4 update in place from Settings → Updates.

### Changed
- A distribution kernel is judged once, on the running kernel, with a restart offered.
- Each finding has one "What to do", with the fix first, then the workaround and a firewall step from confirmed packs for sixteen exploited CVEs.
- Questions are asked only when an answer can change something.
- Alerts and lists state each finding's status once; device names, versions and last-seen times are consistent across screens.
- Updates and backups say what will happen and what did.
- Downloaded backups can be protected with a password.
- Runs cut off by a restart end cleanly.

## [0.1.4] - 2026-11-24

Fourth test release of the 0.1 line. Boxes on 0.1.1 to 0.1.3 update in place from Settings → Updates.

### Changed
- Automatic updates install on a box that never checked for operating system updates.
- Run pages show the true order, progress and stop reasons.
- Alert lines say why they were sent, with Send now for alerts not sent.
- Home shows the first-run summary.
- Findings follow a device when it is split in two.
- A version change names the person who made it.

## [0.1.3] - 2026-11-23

Third test release of the 0.1 line. Boxes on 0.1.1 or 0.1.2 update in place from Settings → Updates. Rolling back to 0.1.2 restores the database backup taken just before the update.

### Changed
- Declared and scanned software get the CVEs their record names: precise vendor versions, distribution builds, one catalogue entry per product.
- Every finding that enters the urgent layers is alerted once; alert mails carry the reasons and the verification lines; the report mail carries the report.
- Scans and device checks queue instead of being refused, and show their place in line.
- One consistent status on every findings screen; search on every list; one scan-scope editor that shows its cost.
- Empty lists no longer fail; an update asks before it starts.
- A new box installed from a beta release follows the beta channel.

## [0.1.2] - 2026-11-23

Second test release of the 0.1 line. Boxes on 0.1.1 update in place from Settings → Updates; boxes on 0.1.0-beta.1 still need a fresh install (see 0.1.1). Rolling back to 0.1.1 restores the database backup taken just before the update.

### Changed
- Stored software lines are identified again when an update brings a new product catalogue, so devices without an agent and hand-entered software no longer keep an outdated answer.
- The advisory banner says how to get the fix that is really offered.

## [0.1.1] - 2026-11-23

First release of the 0.1 line, for testing on a lab or spare box. Install on Ubuntu 24.04, Ubuntu 26.04 or Debian 13 (amd64 or arm64) with the `install.sh` of the release. After install, choose Settings → Updates → Software channel → Beta to receive the next test releases.

### Upgrade notes
- Boxes on 0.1.0-beta.1 cannot update to this release in place because the database format changed: uninstall with `sh install.sh --uninstall --yes`, then install this release.

### Added
- SNMP credentials take an optional UDP port (1 to 65535; empty means 161) for devices that answer SNMP on another port; Test, Read now and the scan window's reads use it, and the answer names the port tried.

## [0.1.0-beta.1] - 2026-11-13

First public beta, for testing on a lab or spare box, not for production. Install on Ubuntu 24.04, Ubuntu 26.04 or Debian 13 (amd64 or arm64) with the `install.sh` of the release.

### Known limits
- SPAN capture and the offline update bundle are not in this beta.
- Zalo personal is experimental.

[Unreleased]: https://github.com/KNT048/vedette/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/KNT048/vedette/releases/tag/v1.0.0
[0.1.10]: https://github.com/KNT048/vedette/releases/tag/v0.1.10
[0.1.9]: https://github.com/KNT048/vedette/releases/tag/v0.1.9
[0.1.8]: https://github.com/KNT048/vedette/releases/tag/v0.1.8
[0.1.7]: https://github.com/KNT048/vedette/releases/tag/v0.1.7
[0.1.6]: https://github.com/KNT048/vedette/releases/tag/v0.1.6
[0.1.5]: https://github.com/KNT048/vedette/releases/tag/v0.1.5
[0.1.4]: https://github.com/KNT048/vedette/releases/tag/v0.1.4
[0.1.3]: https://github.com/KNT048/vedette/releases/tag/v0.1.3
[0.1.2]: https://github.com/KNT048/vedette/releases/tag/v0.1.2
[0.1.1]: https://github.com/KNT048/vedette/releases/tag/v0.1.1
[0.1.0-beta.1]: https://github.com/KNT048/vedette/releases/tag/v0.1.0-beta.1
