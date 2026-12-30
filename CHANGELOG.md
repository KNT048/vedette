# Changelog

All notable changes to Vedette are recorded here. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow [Semantic Versioning](https://semver.org/). Releases and their git tags are made by a maintainer; each release page on GitHub carries the same notes.

## [Unreleased]

### Upgrade notes
- The uninstall of 1.3.0 and older leaves OpenVAS behind. Use the `install.sh` of this release or a newer one to uninstall, also on a box that runs an older version. If you already uninstalled, `docs/RUNBOOK.md`, section 1, has the commands that delete what is left.

### Fixed
- `install.sh --uninstall --yes` now removes the OpenVAS that Vedette installed: its containers, over 10 GB of data, its images, and the docker-compose package Vedette added for it. Podman then goes too when nothing else uses it. An OpenVAS that was on the machine before Vedette stays, and so does all of it whenever the script cannot tell; the script says so and prints the commands to delete it. `--keep-data` keeps OpenVAS for the next install.
- On Debian 13, `install.sh --uninstall --yes` deleted a container of somebody else that ran on one of Vedette's own images. It stays now, with that image and a warning, as on the other systems.

## [1.3.0] - 2026-12-30

Published on the stable channel. Vedette reads sign-ins and changes in the logs of your devices and makes one incident of what one person did, learns to read a device of a maker it does not know, and, with an AI model, watches the logs for what fixed rules cannot see. Far more programs, packages and network devices are compared with their vulnerabilities, and far fewer questions wait for a person. Vedette lists its own problems in a system log, works behind a company proxy, writes reports with a page for management, and is faster from the first hours on. Boxes on 1.0.0 or later update in place from Settings → Updates.

### Upgrade notes
- Boxes on 1.0.0, 1.1.1, 1.1.2, 1.2.0, 1.2.1, 1.2.2 and 1.2.4 are offered 1.3.0 under Settings → Updates. Boxes that follow the beta channel move to Stable first (Settings → Updates → Settings → Software channel → Stable).
- New data leaves the box, unless sharing is switched off. Shared research, which is on by default, now also sends the project the names of installed programs Vedette cannot place, and the public names of known products whose version it cannot compare: each once, 72 hours after it was first found, sealed so that only the project's daily run can read them. That run asks an AI model of Anthropic which product each unplaced name is. Some may be programs only you run. To send nothing, switch sharing off under Settings → Privacy (`PRIVACY.md`, flow 17).
- The terms of use have a new paragraph (version 2026-12-25): an AI model you give Vedette reads lines of your logs, by itself, until you switch that off; with a model outside your network those lines leave it. Please read it before you update a box that has both.
- Rolling back from 1.3.0 to 1.2.4 restores the database backup taken just before the update: what changed after the update is lost.
- Vedette now reads sign-ins and changes in the logs of your devices. A device sends only what its settings tell it to: open Logs, Settings, Device setup of each source once and compare. The steps for Cisco IOS, Juniper SRX, EdgeRouter, pfSense and OPNsense are new: with the earlier ones these devices do not send their sign-ins or their changes. Windows machines set up with the earlier NXLog block keep sending sign-ins, new accounts, group changes and a cleared security log; the new block adds passwords set by somebody else, deleted accounts, new services and scheduled tasks, changes of the audit policy and deleted backups.
- The first 14 days after the update are for learning who usually signs in from where. Somebody who guesses a password, or changes something from the internet, is told from the first day.
- A box that has an AI model and receives logs: the model now reads lines of the logs by itself, names and addresses included, to watch for break-ins. Passwords, keys and tokens are masked first, as well as the box can. A notice says so once, with a button to turn it off; the switch stays in Settings, AI. Before it watches, the box tests the model on nine made-up cases; one that misses them does not watch, and Settings, AI says what to do. What the box does of this by itself (watching, checking and testing) stays within 60% of the monthly budget; what you start yourself is on top. The default monthly AI budget is now 12,000,000 tokens; a box that already had a model keeps 6,000,000 unless an administrator set another number.
- The AI log digest and its three levels are gone, and with them `GET` and `POST /ai/logs/digest`. The AI watch takes their place.
- After the update the box reads its Ubuntu, Debian and Alpine files, its vendor lists and the release dates once more in full, at its first start, and matches every device again. On one test box's data no finding opened or closed, and "Needs review" went from 230 rows to 16 that need a person.
- The source package's version of Ubuntu and Debian packages comes with the next report of each device; until then a package whose program has a version of its own can still show as undecided.
- Running the containers alone on your own Docker or Podman is no longer supported or tested. The supported install is `install.sh` on Ubuntu 24.04, Ubuntu 26.04 or Debian 13. Nothing is switched off on a box that already runs this way, but a release can break it: copy its data volume before an update, and move to a supported install when you can.
- Vedette now knows programs, vendors' packages and network devices by many more of the names the vulnerability lists use. It also reads the affected versions of far more CVE records. After the update a box reads its stored vulnerability data once more, and each device can show more findings than before: they were there, unseen. Many questions it asked are answered and leave "Needs review"; the newly known programs bring some new ones. A finding the new reading no longer supports closes where the data proves the version is not affected; where the data only says nothing of it, it stays open with the reason, for you to close.
- A FortiMail, FortiWeb or FortiSandbox device, a SonicWall SMA 1000 or a Sophos Cyberoam that you added by hand has an entry of its own in the list now. If you picked the entry it shared before ("FortiMail / FortiWeb / FortiManager", "SMA remote access", "XG / XGS"), choose its product again on the device's page: the shared entry now means the FortiManager, the SMA 100 or the XG firewall alone.
- If you followed the earlier advice to put a proxy into `/etc/containers/containers.conf`, set the proxy in Settings, Internet access and remove those lines: podman passes them, the password included, to every container. The proxy variables of the environment are no longer used for AI models.
- .NET: which parts of .NET a computer has (the runtime, the Windows Desktop runtime, the SDK) comes with the next report of its agent, within the hour. Until then a flaw of a part Vedette cannot place yet stays as it was.

### Added
- The Software tab of a device says, per program, how many CVEs name it without a version Vedette can compare, with the list one press away.
- Vulnerabilities whose record names the affected versions only in words are now compared too: the project's daily run has an AI model read them, and a device at such a version gets a finding marked "Read by AI". It never says a device is not affected.
- Vedette learns which product many programs are from a list the project's daily run shares, so your AI model is not asked about those names. With shared research on, the names Vedette cannot place are sent once, sealed so that only that run can read them (Privacy, flow 17). A finding opened this way says so and offers Not this product.
- Microsoft 365 and Office are checked by their build number, from Microsoft's update notes. Windows Server 2012, 2012 R2, 8.1, 7 and 2008 R2 are checked by their update revision, and a Windows computer whose agent gives no revision is asked about once instead of showing nothing.
- With an AI model that reads your logs: Ask AI, the AI watch and the AI check can now compute over log lines (how often something repeats, the first time an account appears, how long a device was silent), with the statement they ran shown in the details of an answer.
- Sign-ins and changes: Vedette reads in the logs of 37 kinds of device who signed in and from where, for 30 of them also which settings and accounts were changed, and makes what one person did one incident: what happened in order, what to do now, and at most one question that you answer with a click ("was this you?"). Somebody who gets in after guessing passwords, adds an administrator, deletes backups or switches logging off is told at once; ordinary work only goes into a list.
- Logs → Activity: who signed in, who was refused and what was changed, one sentence each, with the log line behind it. An operator can say "This was not us" about any of them, and see and remove the sign-ins people said are theirs.
- Vedette learns to read a device of a maker it does not know. Its AI model looks at a few of the device's own lines and points at the sign-ins in them; Vedette works out how to read such lines, tests that on the lines it has, and shows you real ones: who, from where, accepted or refused. One click puts it to use, and sign-ins and new accounts of that device show in Activity and in incidents like those of a known one; another click takes it back. When the lines look like those of a device type Vedette knows, it says so first and needs no AI.
- Each log source says what Vedette reads from it and when it last saw a sign-in and a change, and can be tested by typing a wrong password on the device.
- AI watch (Logs): your AI model reads what is new in the logs, such as a message never seen before, a first sign-in from outside or an account that comes back after weeks, and looks for the break-ins that fixed rules cannot see. What looks like one becomes an incident with the lines behind it and the question whether you expected it. Every look is listed with what it read, what it thought and what came of it. It only reads: it never acts, closes, lowers or silences anything, and never says that something is fine.
- AI check: an incident of sign-ins and changes gets a second opinion on its page, attack, probably an attack or cannot tell, with the lines it rests on and what it could not check.
- Ask AI answers questions about the logs from the lines themselves, such as who signed in to the firewall from outside this week, and shows the lines it used.
- Settings, AI: one switch for reading log lines, the models the lines go to, the test of each of them and what watching takes in a month.
- Programs that stayed silent because their installer writes their name in another way than the vulnerability lists are now compared with their vulnerabilities, for any maker: a version, an edition, a channel or a company word in the name, a project the lists file under its own name, a former owner or name. On a list of 2,033 Windows programs at their newest version, those with known vulnerabilities went from 193 to 520. A program no list names under any of these stays silent.
- A program installed on Linux from its maker's own repository (databases, web servers, monitoring, development tools) is matched as its maker's product, on every supported distribution, without the AI.
- Network devices that state their system over SNMP are compared with its vulnerabilities for many more makers, among them Check Point, Palo Alto Networks, Sophos, SonicWall, F5, Juniper, Aruba, Dell, HPE, Zyxel, Ruckus, QNAP, TrueNAS and Teltonika, and a maker's firmware for its models.
- When you add a device you can pick the SonicWall SMA 1000 series, Sophos Cyberoam and FortiManager by themselves.
- Vedette reports its own problems: what worked and has stopped (a silent log source, a failed backup, update or scan, a full disk, a sensor, trap, agent or channel in trouble, and more) is listed in Settings, System log, with since when and what to do, and told through your alert channels from the level you choose. It says when it works again. The same problem is told once.
- The audit log records the address and the way each action came in, and refused requests. It is now a tab of System log, beside the warnings and errors of the box.
- Vedette looks for operating system updates once a day while update checks are on, and retries a scheduled report that reached nobody.
- The search in the top bar (⌘K or Ctrl+K) also opens pages, settings and common actions such as "Add a device", and lists the pages opened last. A product, an address or a CVE is looked up as before.
- Reports open with a page for management that fits one A4 sheet: how many devices run software attackers are known to exploit, what has to be decided and why, what nobody has explained, and what the plan removes. A work plan for IT follows, one row per update under its device. Each recipient gets the full report or the management page alone, and an operator can leave a decision out or add a note before the report goes.
- Alerts that did not arrive can be marked as seen, in the status at the top right or in Delivery history: the warning leaves Home and the top bar, the message stays listed with who marked it, and a new failure warns again.
- Findings → Needs review: a program whose release line its vendor no longer supports is one item, "move to a supported release", with the day support ended, its undecided CVEs behind their number and a Skip, instead of a list of CVEs nobody will answer. So is a build of Java by any maker once no maker supports its release (Java 18, 19, 20 and other short-term ones). Its fix says so too: install this update, then move to a supported release.
- AI answers can be accepted when they say "affected" as well (administrators), for one CVE or for a program at once. An answer with a sentence the box found on the vendor's page or in the CVE record, which Vedette's own rules could not use, is shown with the reason for you to accept or reject instead of being dropped.
- Administrators are told once when a source that decides findings has been out of date for days, with its error, and once when it is up to date again.
- A box in a network that reaches the Internet only through a proxy works: set the proxy in Settings, Internet access, or while installing with `install.sh --proxy`. Threat data, updates, container images, operating system packages, AI models in the cloud and messages to services on the Internet go through it, with a user name and password and your company's certificate when the proxy needs them. Test asks every site the box needs and says what is wrong: the address, the sign-in, a site the proxy blocks, or a certificate.
- When a box cannot reach the Internet at all, Vedette says so once, with the cause, in Settings, Threat data, in the system log and wherever data is still missing, instead of an error on every source.

### Changed
- The menu shows no numbers beside Findings and Incidents any more: an amber mark appears when something urgent is new since you last opened the list, and goes away when you open it.
- Adding a network to the scan policy stores it at once and asks for no confirmation: only internal ranges are accepted, and Vedette records who added it and when. The same in setup and wherever a network can be added; in setup, scanning the networks you enter is on unless you switch it off. Turning on network discovery is one press.
- In the API, `PUT /scanning/safety` no longer takes `scope.confirmed`, `POST /scanning/safety/ranges` takes only `range`, and `PUT /inventory/settings` no longer takes `scope_confirmed`.
- Failed sign-ins no longer open an incident for each address that tries. Guessing at a sign-in page that is open to the internet is told once in 30 days for each device, and again, as high or critical, when somebody gets in.
- New kinds of log message, and far more of one kind than usual, open an incident only for devices whose changes Vedette cannot read: one of low severity for each device. They are listed in Logs for every device, as before.
- The list of open incidents is in two parts: what needs you now (critical, high, or a question for you) and what to check when you can. Long titles are shown in full on two lines.
- A webhook gets `incident.updated` with the incident's own id when more happens in it, instead of a second `incident.created`: a ticket system can keep one ticket.
- An incident someone acknowledged no longer counts as urgent on Home, which counts new high and critical incidents.
- The notice of a used-up AI budget can be skipped until the budget renews. The 80 % warning and the used-up notice are skipped separately.
- The menu opens one group at a time and answers at once; each group has its icon, and the group of the page shown can be closed. The top bar names the page, the logo leads Home, and a page carries its menu icon beside its title. The button that folds the menu is in the menu, beside the logo, instead of in the top bar.
- The small moves (a page settling in, a menu, a part that opens) are shown on every computer; one that asks for less motion still gets panels that fade instead of sliding.
- The message that says what came of an action is shown at the top right instead of over the bottom of the page, a little see-through, and its ✕ takes it away at once.
- What a tab, a filter button or a section of Settings opens settles in like a page, and the settings menu stays still while you move between sections.
- Pages settle in from the top and are read ahead when the pointer rests on a link, so they open faster. Placeholders no longer flash grey for a quick answer, and the findings list says when it still shows the previous filter.
- A device you add is scanned automatically by default, however it is added: by hand, by CSV or SNMP, from the found devices, by an operator, without an address yet, inside or outside your networks. Before, one added from the found devices outside your networks, or by an operator, stayed off until an administrator turned it on. Devices already in the list follow the same rule after the upgrade, including those added by hand with the box unticked: turn **Scan automatically** off on a device's page to keep it out. Exclusions, never scan, the scan window and the gentle scan of fragile devices still apply.
- The list of what can reach the project (Settings → Privacy, `PRIVACY.md`) names the downloads of the daily CVE pack too; they were listed under feed pulls only. The guides and their screenshots match the current screens.
- Settings → Updates no longer says that stable builds ran 7 days on the beta channel first: releases are published on the stable channel directly. It says that a box on Beta is not offered the stable releases.
- Incidents and intrusion alerts read themselves again every minute and say when they were last updated; rows never move while you work on them. Logs say how old they are too, with a refresh button.
- Home: press a severity to see exactly those findings. Intrusion alerts can be narrowed by severity.
- Logs: press a source, host or program to narrow the list; open a line to read and copy it in full.
- Tables show which columns can be sorted, and dim while the answer to a new filter is on its way.
- Closing a form over unsaved typing asks first, also with the browser's Back button: alert channels, connections, devices, log sources, your own feeds, users, public targets and the notes on a finding.
- The keys and tokens you give Vedette for channels, connections, feeds, SIEM, AI, single sign-on, SNMP and Wazuh can be shown while you type them, and a generated webhook key can be copied.
- Turning off or removing the email channel or a connection names what stops working.
- Wrong IP addresses, ports, email addresses and URLs are pointed out when you leave the field.
- "Copy from another device" can be searched, and a device's IP and MAC addresses can be copied.
- Findings → Needs review says who moves each CVE next: Needs you, AI answers, AI is reading, Waiting (the distribution or NVD has not finished with it) and No answer yet (Vedette found no published answer for your version). The number on the tab, on a device and on Home counts only what needs a person. CVEs of a program that needs an update anyway are folded under the list and checked again after it. This replaces "Waiting for data".
- Not affected, Accept risk and Mitigated answer the CVEs you see (the chosen group and search), and the button says how many.
- An outage of the internet or of a source for hours or a few days changes no finding: a distribution's data is trusted by its age (5 days), whatever the number of failed downloads, and a source that could not be reached is asked again within 30 minutes. A new box waits up to 48 hours for a distribution's list of fixes instead of 3, and says on each device which data it waits for.

### Fixed
- Settings pages fit a small laptop window and a tablet. Beside the two menus the text and controls of a page were squeezed to a few letters or stood past their frame; now they go under their title there, and a table without room for its columns shows its rows as a list.
- A web site that Chrome, Edge or another Chromium browser installed as an app is no longer taken as a program of release 1.0. A pinned Zoom, Jenkins or Grafana page could open dozens of findings of the program of that name. It stays in the software list, is compared with nothing, and its findings close as a corrected match, not as patched.
- What a threat data source brings while your devices are being matched is used right after that match, no longer up to an hour later.
- A CVE record that lists only the fixed releases as "unaffected" is no longer read as "no version is affected": such a CVE could be called not affected on every device.
- Versions written as build strings or revisions (for example "R13", "r2117") are now compared for CVEs whose versions were read by AI.
- Programs whose CVE record writes trademark marks in letters ("Intel(R)", "Ryzen(TM)") are now matched to a device that reports the name without them.
- More CVE records are read from their own fields, so more devices are compared with a vulnerability, or asked about it, before NVD has analyzed it.
- A device that only looked up a listed name is no longer said to have connected to it, in Incidents, Logs, Activity, Ask AI and the records sent to a SIEM (they have the new field `looked_up`, and their title is "Known-bad address"). The DNS lines of a FortiGate are read the same way; before, such a line also hid a connection that followed within a day. When a device goes further than a lookup, the incident says so and is new again for whoever acknowledged it; for a connection the alert channels are told once more. A lookup after a blocked attempt joins the incident of that attempt instead of opening a second one.
- What an AI model wrote is cut at the end of a sentence where it is too long, no longer inside a word.
- Shared research: a page that lists the fix of one release branch as "not affected" is no longer read as "every earlier release is affected". Shared claims made that way leave the feed by themselves, and a box ignores them.
- Saving the scan policy, or any other settings page, could be refused with the reason out of sight: the page looked as if nothing had happened, and the change was gone after a reload. The reason now shows beside the Save button, a message or a wrong field outside the window is scrolled to, and leaving a page with unsaved changes asks first.
- Some actions failed without a word (saving a data source, signing out, dismissing a notice, checking a device just added), and some buttons were grey without saying why. They say it now, on the page.
- A restart or an update of a box that is loading or matching its vulnerability data ends at once. Before, the box needed longer than the ten seconds it is given to stop and was ended by force, mostly in the first minutes after a start.
- An exploited CVE no longer warns for a fixed release when the exploited list and the CVE record name the product or its maker in two ways (Veeam Backup & Replication, XWiki, MongoDB, Grafana and others): the record's versions are read.
- A version is read past what only says which build it is (a commit, a date, a distribution's or packager's words), and a release past the fix of its own line is no longer asked about because a later line has one too.
- The edition a program's name states decides which of a CVE's entries are its own (GitLab Community or Enterprise, SharePoint Subscription Edition), and the version says which release channel it is on (Jenkins LTS or weekly, MikroTik long-term or stable), so these are answered instead of asked or missed.
- CVE records whose maker writes the affected versions in words ("All versions prior to 591.59", "2025.2.1 and earlier", "6.1.x") are read; before, the whole product of such a record was left out. One version nobody can read no longer hides the others of its record.
- Each fixed release closes its own release line: a device on Node.js 20.20.2, Python 3.12.10 or another older line its maker still patches is no longer called affected, or asked about, because the record also names the fix of a newer line. So does each hotfix of a PAN-OS release.
- Firefox and Thunderbird are judged by the fixed releases Mozilla itself lists for the normal release and for each ESR line. Records of 2025 and later list only those and were left out: hundreds of vulnerabilities of an outdated Firefox or Thunderbird did not show, while an up-to-date ESR was called affected.
- A release that came after the early builds a list names (.NET 11, MongoDB 9.0, Linux 7.0) is no longer asked about, nor is an early build that is past the fix (Visual Studio Code Insiders). An early build a list names itself (.NET 11 Preview 7) is a finding. Firefox Developer Edition is read as the normal release it is.
- A version its installer writes with a package count or a note ("16.16-4", "2021.2.1 (build 99602)") is compared with the CVEs of its release.
- FortiClient EMS is no longer read as the FortiClient endpoint, nor Veeam Agent for Linux as Backup & Replication.
- Every maker's build of Java is compared at the Java release it is, whatever number its installer writes.
- Home no longer says "9 of 8 devices": the number counts the affected devices of your Devices list, and devices not added yet and public addresses with findings are said beside it, each with a link to where they are listed. Home is also ready right after an update; before, the first person to open it waited while it was counted.
- The audit log fits a laptop screen: the address and the way in stand under the name, what was acted on under the action, and a detail shows two lines, with "Show all" for the rest and for the text as the box stored it. The Devices list fits a small laptop again when a type has a long name.
- A new box stays fast while its vulnerability data loads: pages no longer wait for the sources that write for hours after the installation, a device with many programs is no longer matched again and again while the AI names them (saving could fail meanwhile because the database was busy), and only the devices a change concerns are matched again.
- Matching a device and showing its findings read only what can concern the device: about a quarter of a second less each time on a small box, a PC with hundreds of programs is matched up to 3 times faster and a change saved on it no longer waits for its match, and the pages are ready sooner after a change of a device.
- Findings opens at once again, also right after a restart: the list it opens on (the most urgent status with something in it) is kept ready like the rest of the page.
- After an update that reads the stored CVE records again, only the records that now read differently are written and matched again, and the re-read takes about 40 % less time.
- The database's write-ahead log file no longer stays at its largest size, which was hundreds of MB on a new box: it goes back to 64 MB once its content is in the database.
- A box of 4 GB with many devices no longer has Vedette stopped by the system for its memory while every device is matched, again after each restart: the program leaves room for the database's own memory and copies far less of the database into it.
- After a reboot Vedette answers sooner: it reads its database file once in order before checking it. The check alone took about 20 seconds on a SATA SSD and many minutes on a hard disk. The first pages after a start no longer wait until what each data source holds is counted.
- When one person changes a finding, the others no longer wait for the lists to be computed again: they see the list they have, marked as being updated, and only the person who made the change waits. Requests for the same list share one computation.
- Memory no longer grows with every pull that changes many CVEs until the twice-daily rebuild.
- A check of possible CVEs started on one device now also updates the other devices with the same product and version at once; they could get their finding up to a day later.
- A product a person typed on a device and then removed no longer counts as patched by Vedette: its findings close as that person's word that it is not installed.
- The report says again when Vedette began keeping findings inside its period, instead of counting everything it found as new.
- Copy buttons work on plain http and say when the browser refuses.
- "Add a log source" opens the form also from the list of sources itself, and the next fixes on Home have their dividing lines again.
- Ubuntu and Debian packages whose program has a version of its own (util-linux, dhcpcd, mawk) are compared by their source package's version, as the distribution's data writes it.
- Oracle's products that list the last affected release of each release line (VirtualBox) are read that way: that release and the ones before it are affected, a later one is not. VirtualBox 7.1 and later is recognised on Windows.
- An old CVE is no longer asked about on a release line that came out long after it (Java 21, .NET 10, SQL Server 2022, Tomcat 11).
- An update no longer claims to cover CVEs published after it: .NET 6 showed 81 CVEs as covered by 6.0.35.
- What vendors state about a CVE is kept even when the box learns of the CVE later.
- A finding your AI opened names the release that fixes it when the vendor's own release list does (.NET).
- .NET: a flaw counts for a computer only when it is in a part of .NET the computer has, and on its operating system. The vulnerability lists file the runtime, ASP.NET Core, the Windows Desktop runtime and the SDK under the one name ".NET"; Vedette now reads Microsoft's security announcements, which tell them apart. Flaws of ASP.NET Core that the lists call ".NET" show on ASP.NET Core, and new .NET flaws show on the day Microsoft announces them. Each finding links the announcement. While a device runs .NET the box asks GitHub (api.github.com) for them once a day.
- A finding of an older version installed beside a newer one is no longer recorded as "moved to the newer version" when it closes while the older version is still installed.

## [1.2.4] - 2026-12-23

Published on the stable channel. Devices are found and named from what they say about themselves: the box asks the local discovery groups who is there, reads what devices announce and, once a day, the firmware version of printers and UPnP devices, and shows maker, model and type as "not confirmed" until a person confirms them. Every device says whether it was checked or cannot be checked yet. Older CVEs of the software your devices run are reported for an affected version. A new box matches once its vulnerability data has loaded, then reports everything at once. Boxes on 1.0.0 or later update in place from Settings → Updates.

### Upgrade notes
- Boxes on 1.0.0, 1.1.1, 1.1.2, 1.2.0, 1.2.1 and 1.2.2 are offered 1.2.4 under Settings → Updates. There is no 1.2.3 release: that number belongs to a build that was not published. Boxes that follow the beta channel move to Stable first (Settings → Updates → Settings → Software channel → Stable).
- A new box matches no device until its vulnerability data has loaded once: an exploited list and the first full pull of every enabled NVD and CVE record source. Until then each device shows "Waiting for data", a change you make is saved and matched when the load ends, and Rematch now is queued. The load uses NVD's copy on GitHub; an earlier check refused that copy after a quiet day at NVD, and the box then read NVD's API, which took 77 and 107 minutes on test installs. The sources the box waits for now go before its other large downloads, and a paused pull of them goes on at once. Devices are now checked about 13 minutes after the start on a test box (about 25 minutes when NVD slows its answers). Then every device is matched at once, and what the first load finds arrives as one first-run summary, not one notice per finding. The CVE Program's whole list keeps loading in the background and adds findings later. An updated box that has held its data for more than a day is not held back. (#1947, #1957, #1964, #1966, #1968)
- At the first start the box identifies its stored software lines again (its list of products changed) and hands the SNMP answers it already holds, up to 30 days old, to the new suggestions; matching waits for the identification, at most 10 minutes, and then matches every device in full. (#1861, #1871, #1878, #1911, #1965)
- After the update every box reads its stored CVE records again once, from the copies it keeps (no download, unless a record has no usable copy). This takes a few minutes at most (about 100 seconds for 135,724 records on a test box) and matching keeps going meanwhile. Every record still holding an earlier release's reading is read again. (#1961, #1965, #1966)
- Versions are compared without regard to letter case: one release written two ways (CISA writes Juniper's 21.2R3-S8 as 21.2r3-s8) is one fix step with the vendor's spelling, and the update rewrites the stored fix keys. On two test boxes this joined 4 split fix groups each, all Junos OS, and closed no finding. (#1961, #1965)
- A switch known only from its LLDP announcement is now named with its maker in findings, notices and reports ("Juniper EX4200-48T"), and its page shows maker, model and OS as "Announced by the device (LLDP)". (#1965)
- Right after that first match has counted every device, the box reads the CVE Program's whole list again (about 670 MB) and NVD's copy on GitHub (about 120 MB; NVD's own API when the copy cannot be used) to keep the older CVEs that name a product your devices run; it does not wait for the next scheduled pull and goes before the box's other large downloads, but keeps each source's rate rules. On an updated test box the first older CVEs arrived about 21 minutes after the update. It reads them again when a release adds a matching rule, when your devices gain a product (at most once a day) or after a long gap in its data. The new findings start at the lowest urgency and arrive as one first-run summary, not one notice per finding. On two test boxes this added about 240 and 250 findings, nearly all on one router running an old Junos OS release, none of them exploited, and no new questions. Older CVEs of the Linux kernel and of the Linux distributions are not kept: the distribution's own data decides those. (#1900, #1904, #1950, #1957, #1966)
- Earlier releases closed a finding as not relevant when its CVE turned older than 12 months, even when the device was still affected. These findings are judged again: a device that is still affected has its finding open again with a note saying why, and one the box can no longer decide comes back open and held, without a notice. On one test box's data, 31 findings of 9 CVEs on 4 devices had been closed this way. (#1891, #1896)
- Expect many devices to show that Vedette cannot check them yet, where they used to show "–" and "No open findings": on two test boxes that was 38 of 44 and 29 of 52 devices. Nothing changed on them; the box now says that it knows no software or firmware version to compare, and how to give it one. A device whose software has versions that match no data says "Can't match yet" instead. (#1911, #1931)
- On a box that ran an earlier release, the update gives Vedette consent to keep its network cards (such as the SPAN card) set up by itself and to put its settings back when something removes them, also where NetworkManager or `/etc/network/interfaces` manages the card. A one-time notice in the app says so (no email); Box network → Stop managing undoes it for a card. (#1901, #1910)
- If you updated a box whose network was handed over to Vedette by reinstalling it with `--keep-data`, check its network settings: see the `--keep-data` item under Fixed. (#1916)
- What the box now sends on your local network (nothing of it leaves the LAN, and Settings → Privacy describes each): every 30 minutes, and shortly after the sensor starts, a round of fixed discovery questions to the local multicast groups (SSDP, WS-Discovery, mDNS and the Hikvision SADP inquiry; twelve small datagrams, never addressed to one device and never sent on the SPAN card); once a day, one plain HTTP request per device that announces a UPnP description and one IPP request to port 631 per printer (encrypted only when the printer asks for it), fragile devices and devices added by hand on the box's own network included; for a device you set SNMP up for, one more read-only SNMP request of at most 3 of its maker's version or model objects; and during a LAN scan, one more `GET /` without credentials per web port, to read its sign-in prompt. An intrusion detection system on the LAN may report a discovery round as a burst. (#1863, #1868, #1872, #1875, #1877, #1895, #1951)
- New data that leaves the box: while sharing is on under Settings → Privacy (on by default) and an AI provider is set up, the box also shares, at most once a day, the software identifications your AI made: the program's publisher and name as the box cleans them (sent only when every word is a word of the chosen product's own name or a generic word, so a person's or an internal program's name stays on the box), the product's name as the public CVE data writes it, one public CVE ID tied to it, the model family and the day, never the version, the device or anything about its users. Each identification waits 72 hours on the box first, and never goes once a person chose Not this product. With receiving on, the box downloads the signed identity feed (`identity.json`) every 6 hours. (#1890)
- If you set up an AI provider, it now also reads the short texts a device states about itself (an mDNS record, an SNMP description, a UPnP description, a web server's Server line, a phone's SIP user agent), redacted of addresses, host names and serial numbers, for devices that no other source names. Settings → Privacy says so. (#1902)
- If you set up an AI provider, its automatic reads are spread over the day instead of being spent right after midnight: software identification keeps at least a fifth of the day's reads, CVE research gets its reads in four parts (from 00:00, 06:00, 12:00 and 18:00; an unused part carries over), and CVEs added to an exploited list in the last 7 days are researched first, the same day. (#1953)
- New source: a box loads NVD's data from the copy that fkie-cad publishes on GitHub (`github.com/fkie-cad/nvd-json-data-feeds`, about 120 MB, redirected to `release-assets.githubusercontent.com`), checked against NVD, instead of hundreds of NVD API requests. A plain download that sends nothing from the box; used only with NVD's default address. (#1856)
- New source: the CVE pack, the NVD's and the CVE Program's records in two signed files that the project publishes each day at `github.com/KNT048/vedette-feed` (redirected to `release-assets.githubusercontent.com`). A new box downloads both (about 145 MB); a box that already has its data downloads only the second (about 81 MB), when it needs the older CVEs of software it has not seen before. The download sends nothing about your box or devices. Where these notes say that a box reads the CVE Program's and NVD's whole lists for its first load or for older CVEs, it now does so only when no usable pack is available; a new box waits at most 90 seconds for a pack it cannot reach. Nothing to do on your side.
- Rolling back from 1.2.4 to 1.2.2 restores the database backup taken just before the update: what changed after the update is lost. The update records for every device which network card confirmed its address, and the database keeps that record current by itself, so the change is not add-only and the older release cannot keep the database as it is. (#1859)
- Each log source keeps its own logs now. The retention you had chosen is given to every source you have, and the 4 GB storage limit every box got by default is replaced by an automatic one: all sources together take at most 70% of the space there is for logs, and always leave 10% of the disk free (5 to 20 GB). So a busy firewall may now use much more than 4 GB, up to its days. To keep a smaller size, set a storage limit for the source, or a lower shared limit, under Logs → Settings. A limit you had chosen yourself stays as the shared limit.

### Added
- The passive sensor asks who is there instead of only waiting: an SSDP search, WS-Discovery probes and an mDNS query on the box's own network card, so devices that announce themselves rarely or only at start (an HP iLO, Windows and Samba hosts, printers, cameras with ONVIF on) answer within seconds of a round. It also sends the inquiry Hikvision's own tool sends, so a Hikvision camera with ONVIF off comes with its model and firmware, and it listens to the announcements UniFi access points broadcast, which give their model and firmware. (#1863, #1868, #1872)
- Devices keep the address and identity they state on the network: an LLDP management address, CDP, MikroTik's MNDP, Windows browse announcements and an HP iLO's announcement. Replaying a 30-minute capture of a test network, a MikroTik router went from a device without an address, model or OS to its address, RB760iGS and RouterOS 7.25.2, a Grandstream phone and Windows PCs got their model, firmware or name, and an iLO 4 that was missing appeared. A claim never moves an address another device holds. A device without an address stays in To review, and its row says why. (#1859)
- The box reads the UPnP description a device announces (maker, model, model number, device type and firmware, which the announcement itself does not carry), with one plain HTTP request to the device's own announced address, at most once a day. Fragile devices are read too; excluded and ignored devices, devices whose network scan is off or set never to be scanned, and devices an administrator turned the firmware read off for are not. The sensor's card shows what it sent and what it left out. (#1895, #1951)
- A device page offers suggestions read from what the device says about itself: its SNMP description and object id, LLDP, CDP, mDNS, DHCP and UPnP announcements, the Server line of its web page or video stream, its web sign-in prompt and, on a SPAN port, a phone's SIP user agent, an on-network web server's Server line and the system family of web browsers. A person confirms a field with one click, edits it first or dismisses it, and can now set a device's maker and model. The texts the box keeps are kept at most 30 days, with addresses, MAC addresses, host names and serial numbers taken out; a sign-in prompt is read and never kept. Settings → Privacy has a switch for them, and the SPAN settings have a "Device software headers" switch (on by default). (#1871, #1877, #1882, #1887)
- A device's maker, model and type are set from its own texts without a click once the reading has proved reliable: the device page, the list, its search and the CSV export show them as "<value> · from its <source>, not confirmed", with Not this and Undo. When people mark a field wrong often enough (at least 3 times, and at least 5 % of the values set in 30 days), that field goes back to being a suggestion until an administrator resets it. For devices that no other source names, the AI provider you set up reads the same texts, and its maker and model apply the same way; its OS stays a suggestion. Findings, matching, scans and the assistant never read these values. (#1899, #1902, #1905)
- For a device you set SNMP up for, the box reads the maker's own version and model objects, so a FortiGate states its FortiOS version (its system description is the administrator's own text) and Palo Alto PAN-OS, NetScaler, Synology DSM and TP-Link versions are read in their maker's own form. (#1875)
- A device's own firmware, when the box knows its maker, model and version (from a phone's CDP frame, a camera's discovery answer, an access point's announcement), is compared with every CVE that names that model, for every maker. A Grandstream GXP1610 on firmware 1.0.4.152 now meets CVE-2026-2329. The maker must agree, the model must be exact and the version must come from the device itself. (#1881)
- A network device's own announcement of its OS (LLDP, CDP, MNDP) counts for MikroTik RouterOS, Cisco IOS XE and IOS XR, and Arista EOS, not only Junos. An announcement can only add what is checked: it counts only from the maker's own network card, at the lowest version announced in the last day, and never removes a software line, a version or a CVE, so a forged frame cannot close a finding. Cisco ASA and NX-OS read over SNMP now become software lines too, ASA compared in its own release order. (#1861, #1867)
- Older CVEs of the software your devices run (published more than 12 months ago, with no sign of exploitation) open a finding for an affected version, never on a product name alone and never as a question. Their rows carry an "Older CVE" tag, and a fix card says how many of its rows are older CVEs and names the most urgent one. (#1900, #1904, #1955)
- CVE records whose third-party containers (from Siemens, CISA and others) name products that neither NVD nor the CVE's own author names now reach those products: about 700 CVEs, 82 of them exploited. Such a row can only say a version is affected; it never closes a finding. (#1878)
- Every device has a check state: checking (with a small spinner beside its badge, and late when it waits longer than two passes), checked, cannot check (saying whether a version or anything at all is missing, with the ways to add one), or waiting for the vulnerability data. A device with at least one software line that has a version is checked; a line that still waits for its version counts as one item to review on the device's badge. The note of a device that cannot be checked sits in its Findings tab, and Don't ask hides it until the device gains software. A newly found device is matched at once instead of at the next hourly pass. (#1911, #1980, #1982)
- A device's page says how many CVEs name the device's software and what became of them: decided, not decided (with the most common reasons), or older than the reporting window and not checked. Every pair of a software line and a CVE that the data relates now ends a match pass with a stored state and a reason from a fixed list, so none is dropped without a trace. The counts are those of the last full match; the first one after the update fills them. (#1977, #1981)
- Settings → System → Device matching has a Rematch now button for administrators: it identifies every device's software again and then matches every device in full. A press during a pass queues one more. (#1889, #1892, #1911)
- On a box whose network is set outside Vedette (an address typed at install, a cloud image, NetworkManager, the owner's own netplan), Box network says where the network is set, greys out what it cannot change and still saves the time servers, and a SPAN port can still be chosen: the box sets up only that card, with one systemd-networkd file, and puts the change back if the management side moves. (#1854, #1857)
- The box keeps its SPAN card set up by itself on boxes where NetworkManager or `/etc/network/interfaces` manages the card, or where no tool does, not only on systemd-networkd boxes, and puts the setting back within about a minute when something removes it. It never writes for a card that ever carried a default route or a global address, refuses a card a virtual machine or a container network is built on unless a person chooses it anyway, and Box network → Stop managing removes everything it wrote for the card. (#1901, #1910)
- Vedette manages the box's network from the install on, and the uninstall gives it back. The installer shows what that means before it changes anything and records the consent; installing and updating change no network file, and it does not wait for a key, so a piped install stays non-interactive. The `--network-handover` option is no longer needed. (#1916, #1936)
- Box network shows how the box's network is set up and says plainly what Vedette can change on that setup. Once the box has agreed, it records the box's network files and keeps a copy; if they change outside Vedette, Box network says so and offers Keep these settings or Restore (a copy of each replaced file is kept). A machine an administrator marked to keep its own network is never touched, and Box network says so in plain words ("Network kept as it is"); where the management address cannot be changed, the form says why. (#1923, #1933, #1934, #1936, #1958, #1961)
- The address of the management card can now be changed from Box network on boxes whose network is set by `/etc/network/interfaces` or NetworkManager, through the same confirm window that puts the old address back when the new one is not confirmed. The uninstall puts a waiting change back and returns the files exactly as they were. (#1945)
- Makers and products match loosely wherever a maker is compared ("Fortinet, Inc." is Fortinet; whole words of the maker are dropped from a product name), so devices are no longer missed on the CVE page and in matching. Closing a finding stays strict. (#1945)
- An exploited CVE whose product is end of life (CISA's own wording) opens a finding that says to replace the device, also on a line whose version is unknown. (#1945)
- Vendor advisories are read when the feed is built and shipped as signed facts: CSAF 2.0 providers through one reader, and HPE's bulletins, honouring robots.txt and fetching politely. The box only raises findings from them and never closes one. By default the facts of exploited and publicly exploitable CVEs are kept. (#1920, #1924, #1945)
- Vendor bulletins are read by code: fix sentences with version lists, "before X" bounds and changelog version headings, for every maker. A page with no fix found is shown in the release review. (#1946)
- Makers' version notations are data (D-Link `1.14B06`, Brother firmware letters and others), one row per notation with its source and tests; one comparator orders versions for the matcher, the closing gate and every other reader. (#1939, #1945)
- A device's model short name ("iLO 4") now meets the CVEs of the product NVD writes in full, from names made out of NVD's product dictionary, for every maker. An HPE iLO 4 on firmware 2.77 opens the iLO 4 CVEs fixed later. (#1937, #1942)
- The product picker finds a device product by the short model name NVD's dictionary gives it ("iLO 4", "iDRAC 9"), for every maker, and shows each maker as its titles write it, without repeating the maker in the product's title. (#1950, #1955)
- Windows builds: build-only lines join the one "version needed" item, the gentle scan reads the build over RDP on port 3389, and a full build typed by a person is read as its release. (#1945)
- A device line whose first version match finds no CVE gets one AI check per product and version line; the names must exist in NVD's product dictionary and the CVEs it names go through the normal matcher. A line whose check failed says why (the provider refused the request, the answer was unusable, ...), what holds the next try and when the box asks again. (#1945, #1955)
- The box reads each printer's firmware version over IPP (port 631, no sign-in) by default, at most once a day, fragile printers included, and also reads a printer added by hand on the box's own network, taking its MAC address from the box's address table. An administrator turns the read off for a device on its Sources tab ("Firmware read"); a device set never to be scanned is not read, and nothing is read while network discovery is off. The printer's check card says which firmware it stated and when, and the Sources row says when the next read is due and whether a printer the box asked did not answer or answered without a readable version. (#1945, #1951, #1955, #1958, #1962)
- When a newer reading replaces a version or an OS a person entered, the box says so once: a note on the software or OS row for 30 days ("Your version 9.6p1 (set 2 Dec 2026) was replaced on 18 Dec 2026: the agent reports 10.2p1.", with Set a version and a hide button), a line in the history of each finding the next match opens or closes because of it, and one line in the next daily summary. No other notice or email is sent for it. (#1963)
- Passive discovery keeps devices heard only once on a quiet link and reads IPv6 neighbour and MLD messages. (#1945)
- The weekly report counts the devices that cannot be checked yet, and Rematch requests made during a pass wait for it. (#1945)
- The community feed is built, reviewed, signed and published once a day. Its files can be signed by a feed-only key, which is never accepted for the index, a manifest or a pack. (#1946)
- The AI page says when a model passes its connection test but fails its real calls, and Needs review says when the possible-findings check is paused, pointing at the model to fix. (#1883)
- A project page on GitHub Pages (https://knt048.github.io/vedette/) with the read-only demo below it, and issue forms that ask for the version, the install type and the system. The demo shows the release it was built from and no module that release does not offer. Nothing on a box changes. (#1853, #1864, #1866)
- Ask AI gives commands and configuration to run by hand, for Windows, Linux, firewalls, routers and other products: where to run them, what they change, how to undo them and how to check. The box reads each block first, sends risky lines (a script downloaded and run at once, a rule that allows anyone, a registry key that would lose its values) back to the AI once, and marks what is left on its line. Vedette runs nothing itself.
- Ask AI also reads incidents, vulnerability scans, External exposure, honeypot touches, the day's log digest and the vulnerabilities exploited in the last 7 days, and answers in the language of the question.
- An answer of Ask AI can offer what to do next: check a device, add it, close a finding or resolve an incident. Nothing happens until you press, and it is done with your own role and in the audit log.
- Ask AI from the page of a device or an incident, see what the AI is reading while it works, and stop a question.
- An administrator can skip the "No alert channel yet" reminder on Home and the release upgrade notice under Settings → Updates, and bring them back. The upgrade notice cannot be skipped once support for the running release has ended.
- Logs: an administrator can ignore an address listed under "Syslog from an address that is not a source", and show it again. Its messages are still dropped.
- Logs → Settings: every log source has its own storage. Turn saving off and the box still reads the lines for bad destinations, new log types and alerts, and keeps none, not even an example of a new log type (for logs you already store elsewhere). Turn it on and choose how long lines are kept (24 hours, or 7, 30, 90 or 180 days) and, if you want, how much space they may take; whichever comes first deletes the oldest lines of that source only. When all sources together pass the shared limit, the source that keeps the most loses its oldest lines first, so one noisy device no longer pushes out the logs of the others.
- The mirror (SPAN) port is listed as a log source, with its state. Saving its logs is off by default: turned on, the box keeps which device looked up or connected to what, never the content of the traffic, and you can search it under All lines. `PRIVACY.md` and Settings → Privacy describe it.
- AI calls use the provider's prompt cache: the instructions every call of a job shares come first, so OpenAI, Gemini, DeepSeek and local servers reuse them by themselves, and Claude (also through OpenRouter) is asked to. On a CVE research with Claude Sonnet 5.5, 3,780 of about 7,200 input tokens are read from the cache.
- Devices of unknown type: your AI now reads what kind of device each one most likely is, from the maker, model, system and open ports the box holds, never its name or address. The type shows as not confirmed, with Not this. When neither the AI nor Vedette's own rules see a printer, camera, access point, industrial or other fragile device in it, the scanner also reads the versions of its services, which such devices never had read before, so their CVEs can be matched.
- Needs review: an "Add version" prompt can be skipped. It comes back by itself when an exploited CVE that was not on the line at the time of the skip reaches it, and "Show skipped" with "Undo skip" brings it back at any time. (#1989)
- Coverage shows a tile for each sensor: its state, what it detected in the last 7 days with a bar per day, its last input, its incidents and one action. (#1994)
- Help has a recipe for getting a free VulnCheck key, linked from the key form and from Settings → Threat data. (#1998)

### Changed
- A new box starts with the project's signed daily CVE pack (the records of the NVD and the CVE Program) instead of reading both lists itself, so its devices are checked much sooner. When a device brings new software, on any box, the older CVEs of it come from the same pack instead of a 790 MB read. Without a usable pack Vedette loads the data as before. `PRIVACY.md` and Settings → Privacy describe the download.
- A new device's first list of findings includes the older CVEs of its software. While they load, the device says it is waiting for data.
- Every software line of a device is one fix step. What the step's release does not fix is said on the same row ("Not known to be fixed by this update: 9 CVEs name no fixed release · 1 CVE is fixed in 15.1R7-S7"), and the card says how many it clears ("This update clears 208 of 389"). A release later than every affected release a CVE lists now counts as clearing it, across release trains. A step whose release is on another release line than the device runs says so, on By fix and in Home's first step, and Home's first step names the CVE it does not fix in a plain sentence. (#1858, #1874, #1912, #1965)
- Lists put evidence first and age second: inside a fix block, rows sort by urgency, then exploit likelihood (EPSS), then the newer CVE; severity only breaks a tie. A critical finding on an edge device first seen more than a year after its CVE was published needs evidence to rank above the lowest urgency. (#1900)
- A finding's page opens on a short Summary (what to do, why it matters, are you affected), with the steps, the evidence, Have I been hit?, Ask AI and the history in their own tabs. The vendor's full solution text is behind one click. (#1876)
- What a device states about itself outranks a network scan's guess for its type, so a Juniper EX switch is no longer shown as a router. An LLDP frame that says both bridge and router is decided by a role word in the device's description or name (MikroTik routers were shown as switches). A factory host name that holds the MAC address gives way to the stated maker and model, and the list no longer puts the network card's maker before a model or an OS. A type a device announced counts for 30 days after it was last heard, and its expiry never makes a scan less careful. (#1913, #1919)
- First-run setup starts on Custom with every module this install can run, Load data has one button that always lets you in while data loads, and a fix that covers a device not added yet says "Not added" on Findings, Home and the report, with the device's Add and Ignore. A feed turned on or given a new API key is pulled at once, and a feed waiting for its source's next allowed download after a good pull shows OK. (#1855)
- A new box loads NVD's data from its checked copy on GitHub instead of hundreds of NVD API requests: its first load took 20 to 75 minutes, plus up to an hour more, and NVD refused requests whenever two boxes shared a public address. (#1856)
- The automatic research of CVEs no longer uses up the day's automatic AI reads before software and device identification get theirs (see Upgrade notes). Reasoning models get room and time for their answer, and explaining a finding with no workaround in the data may give the vendor's known mitigation from general knowledge, labelled as such. (#1885, #1907, #1953)
- The CVE page counts a device as not affected only when the box decided that CVE on the device's own version; the others stay under Maybe. (#1930)
- Home never says all clear while a device is unchecked, and Home, Devices and a device's page give the same check state and the same counts. A device can be added with only its maker. (#1925, #1931)
- A device whose DHCP request or browse announcement shows Windows is typed as a PC or a server, and LAN scans no longer keep the NetBIOS names they read. (#1929)
- The Not added tab heading also counts the devices seen briefly ("8 new devices not added · 11 seen briefly"), and that count opens their list. The Seen briefly group says what it holds: devices with a private (random) hardware address, such as a phone's private Wi-Fi address, no open service, and less than a day between first and last sighting. (#1958, #1961)
- Findings, the rows of a fix, Devices and a device's page open faster on a box with many findings: the lists read each device's rows once. On a copy of a test box's data, Findings opened in about 0.15 s where 1.2.2 took about 0.4 s. (#1980)
- For self-hosters and contributors: the architecture and module docs match the code again, with new pages on the first data load, device identification and the box's network under `docs/architecture/`. (#1960)
- The Ask AI page is one column: the answer first, how it was answered folded away, earlier conversations behind History. A question can be 2,000 characters long.
- Logs has one Settings button; it replaces the Sources and Kept buttons, and the sources and their storage are on one page. The button shows how many sources are not sending.
- The logs of a deleted source keep its name, and stay as long as the source kept them.
- Connections to bad destinations are kept for 180 days, whatever the log sources keep.
- API: `PUT /logs/retention` is replaced by `PUT /logs/sources/{id}/storage`, and `GET /logs/sources` no longer has `retention_days`; each source carries its own.
- CVE research of what the box already read asks for medium effort instead of high: the same verdicts on 50 of 52 real questions, about a fifth cheaper and a third faster.
- During a CVE research run a device is matched again for several CVEs at once instead of after each one, so a long run no longer waits for the matching of a large computer. An exploited CVE found to affect a device is still matched at once.
- A session ends after 24 hours without a request instead of 4; the limit of 7 days from sign-in is unchanged. (#1985)
- Pages that show findings open faster: on a small box (Intel N150, 62 devices, 5,900 findings) the Devices list answers in 61 ms instead of 362, the findings of one CVE in 59 ms instead of 1,037 and the report in 1.5 s instead of 4.1. (#1993)
- Saving a change on a device with thousands of findings answers in about 1.5 s at most (it took up to 10 s, and other saves could answer "busy" meanwhile); a result that takes longer is shown when it is in, on whatever page you are. (#1999)
- Settings sections open without a grey flash, search, CVE, finding, Findings, Reports and Home pages move much less while answers arrive, and everything that opens inside a page opens the same smooth way. A menu group stays open until you close it. (#2000, #2001, #2002)
- The AI log digest is a view of its own in Logs, and the connections to bad addresses seen on the mirror port are listed in Logs instead of Coverage. (#1994, #1997)
- API: `GET /detection/overview` no longer has `mirror_port_hits`; each sensor has `daily_7d`, and `bad_addresses` is new. (#1994)

### Fixed
- A program whose name carries a release year, an edition or a language after the product's name ("Microsoft SharePoint Server 2019"), or one word more or less than the exploited list writes ("Zimbra Collaboration" for "Zimbra Collaboration Suite"), is now matched with the list's product. Before, such a program showed nothing for its exploited CVEs. A finding found this way stays open after an update until you mark it handled.
- When the CVE Program published no release for the last hour of a day (20 December 2026), a box that was to read that day's whole list asked for the missing file again and again for up to 3 days; a new box without the CVE pack matched no device meanwhile. The same list is now taken from the day's first release.
- Every Windows 11 24H2 computer was asked about flaws Microsoft had fixed years before, because one vulnerability entry could hide which monthly update its build carries. The month now comes from Microsoft's own release information. On a test box's data 127 such questions went away and one finding that applies only to Windows Server closed. (#2006)
- An entry just added to an exploited list no longer opens a finding on the product's name before any record of the CVE exists. It is a question until then.
- The older CVEs of a software that was gone from every device for more than a week are loaded again when it comes back.
- On a new box, devices no longer show as checked with part of their findings while the vulnerability data is still loading (a FortiGate showed 7 findings for about 9 minutes before its full 99), and an exploited CVE no longer opens a finding on a product name alone before NVD's affected versions arrive (such findings stayed open after the versions ruled the device out). A source that keeps failing (5 pulls in a row, or nothing after 6 hours) is no longer waited for, and the device page names what is missing. Once loaded, a later failed pull does not take a box back. (#1947, #1957)
- A new box checked its devices about 38 minutes after start although NVD's copy was in after 13: NVD's catch-up and the other sources it waits for queued behind larger downloads it does not need. They now go first, ahead of everything but a person's own request (Fetch all, a feed turned on or given a new key), and an updated box's older-CVE fill no longer waits behind them between its pulls. After an update, every CVE record still read by an older release's reader is read again (on a test box, 120 records had been left). (#1966, #1968)
- A device page no longer keeps naming a data source as missing after that source has loaded or was turned off. (#1961)
- The Feeds page no longer says the data is ready while devices still wait for NVD's data: both follow the same rule. (#1964)
- Reading the CVE Program's whole list, which the older-CVE fill needs, takes about 5 to 10 minutes on a box with 2 CPU cores and used to fail there when a pull's time ran out, then start again from the beginning. It now stops in time, keeps what it read and goes on where it stopped at the next pull. (#1961)
- One release written in two letter cases (21.2R3-S8 and 21.2r3-s8) no longer splits into two fix steps for the same release; see Upgrade notes. (#1961, #1965)
- A CVE record that names a product by the words of its NVD CPE name (Juniper's "Junos" for Junos OS) is now read for that product, for every maker; on a test box this gave CVE-2024-30410 its rows for the EX4300 switches. (#1965)
- History's count of new vulnerabilities that matched none of your devices no longer counts older exploited claims the box takes in while its data loads (it read 57 on a new box with no findings). (#1964)
- A finding whose version is the device's own word (an agent, SNMP, the printer's answer, passive identification) is no longer closed by a scan's banner guess. (#1947)
- Home's first steps and the report's "Do these first" are now one list and give the same first advice for a device (a Junos switch read "Update to 23.2R2-S7.7" on Home and "Update to 15.1R7-S11" in the report). When the step's release is not known to fix the CVE it comes first for, the report and its mail say so and name that CVE's fix, and Home's "After that" rows now say it in the same words. Home's headline reads "It clears 1,337 of its 1,338 CVEs" when some of the step's CVEs are left to another fix, so it counts as the report does. (#1967, #1969)
- Numbers on Home, Findings, Reports, on tab and menu counts, and in every mail and notice are written with thousands separators ("1,338", not "1338"). (#1969, #1970, #1973)
- The report's "Still open" lists each device once per software line, under the same release Home and "Do these first" advise; it used to list a Junos switch twice, under 23.2R2-S7.7 and 15.1R7-S11. The CVEs that release is not known to fix are named once, with their own fix, and every open CVE is still listed. (#1974)
- A new box no longer logs a warning in its first seconds, before any vulnerability data has been pulled. (#1972)
- The report's Coverage no longer shows a distribution feed no device needs (Debian, Red Hat, AlmaLinux, OpenJDK on a box with none of them) as out of date or never updated: it lists it last, as "Not needed: no device runs it", on the page and in the mail. (#1969)
- A device identified by the box's firmware read showed a raw source code ("ask"); it reads "Firmware read" everywhere, and no screen shows a raw source code any more. The Devices list's Sources column and its source filter now list the firmware read too and use the device page's words ("Listening", "Network scan", "Firmware read"). (#1967, #1969)
- Box network opens without waiting on NetworkManager, and the box runs no program to show it. (#1947)
- The dialog for turning network discovery off under Engines now says that the daily firmware reads stop too. (#1962)
- The box asks its AI each question once for the same input, where it used to repeat questions in a loop and spend the day's reads. A question is asked again only when its input changes, when a person asks, after a failure's wait, or when an administrator routes another model to the job. (#1944)
- A software line linked to a product by the first-match check was asked about again by the software identification, lost its link and disappeared from the device page. The two checks now give one answer per line, the older answer stands, a line the identification placed is shown once as linked to its product, and a placement a person rejected with Not this product no longer leaves the first-match check waiting for ever. (#1959)
- With some AI providers, every first-match check and every remediation plan failed (the provider refused the answer format, HTTP 400); the box now leaves out the limits such providers refuse and applies them itself, and each answer format was accepted when sent to a live provider in testing. A request the provider refuses, including a moderation refusal of its content, is tried again after 1 hour and 6 hours and then stops for that question only, instead of being sent on every pass or holding the whole AI job. An outage, a credit or quota problem, or an account, key or model error holds the job and tries again later (from 15 minutes up to a day apart), and never fails a question. The page says when the provider refused the request, and saving the job's AI profile or routing asks again. (#1953, #1962)
- The box holds a feed release that would close an abnormal number of open findings, or that changes a file it already applied; it keeps the applied data, tells the administrator once and accepts the release when "Use the shared feed" is turned off and on. (#1946)
- A word such as "firmware" or "software" in a product's name no longer splits one product in two, and a version the device states itself counts as a stated version. (#1937)
- A device with no version, and one matched only by its maker's name, is reported as one "version needed" item instead of dozens of "maybe affected" CVEs; the CVE page counts a device as not affected only after a real comparison (a PC with only FortiClient stays under Maybe on Fortinet's "Multiple Products" CVEs). (#1930, #1940)
- The check card on a device page says the same about SNMP as the Sources card: on, no read yet, not read now, not answering or no version named. (#1938)
- A device whose product the box reads only through older CVEs, all fixed below its version, now shows as checked instead of "Can't match yet" (an HPE iLO 4 on firmware 2.77). (#1950)
- A third party's rows in a CVE record (CISA's, for example) no longer widen the hardware the vendor limited the CVE to: Juniper limits CVE-2024-30410 to the EX4300, and an EX4200 now shows it under "only on other hardware" instead of as an ordinary finding. Such findings are kept, never closed; for an exploited CVE the limit applies only when the model comes from the device's own SNMP answer or a person, and never on a stack or Virtual Chassis. On two test boxes 3 findings moved to that group and none closed. (#1967)
- The CVEs a maker's signed advisory facts state for a product your devices run now reach the device the maker names, also when NVD records the CVE only for a component (CVE-2022-0778, OpenSSL); they can open a finding, never close one. (#1950)
- After adding a device, the message counts the items you see (a line waiting for its version is one item, not one per CVE). (#1950)
- Reports and Home now agree: Reports counts devices as Home and the Devices page do (added devices, and devices waiting to be added; it used to say 49 where Home said 29), and on a box that began keeping findings during the report's period, the report says so ("Vedette began keeping findings on 16 Dec 2026, so everything it found in this period is new"), while Home's trend counts from zero from the day the box was set up. (#1950, #1958, #1961)
- Updating a box whose network was handed over to Vedette by reinstalling with `--keep-data` put the previous netplan back, so after the next reboot the box used its old network settings. The in-app update was not affected. If you updated that way, open Box network and check the management settings; if they are the old ones, set them again there. A reinstall with `--keep-data` also no longer removes the box's SPAN settings, and the box puts its SPAN card setting back by itself after a reinstall. (#1886, #1894, #1916)
- On a box whose network cards are set by `/etc/network/interfaces` or by NetworkManager, Vedette no longer adds its own netplan file beside that tool (which gave the card two addresses): Box network says where the card is set and changes it through that tool; time servers and the SPAN port still work. (#1932, #1933, #1945)
- On an `/etc/network/interfaces` box whose `/etc/resolv.conf` sets the DNS servers (the Debian 13 default), Box network shows those servers read-only and says why; a static change with other servers is refused at once instead of failing later. A DHCP client that empties `/etc/resolv.conf` when it stops (dhcpcd) no longer leaves the box without DNS after a change to a static address: the box puts the file back. (#1952)
- Profiles NetworkManager makes by itself at run time (loopback, "Wired connection 1") and netplan's NetworkManager copies of its own settings no longer show as a change to the network files in Box network. (#1952)
- On Ubuntu 26.04, a confirmed static address on a NetworkManager card, and the SPAN card's setting of no address, now survive a restart (on Ubuntu 26.04 Server the start-up takes an address by DHCP, and NetworkManager used to keep that address). The box writes one NetworkManager setting for the management card and one for the SPAN card (under `/etc/NetworkManager/conf.d/`, removed at uninstall); if the confirmed settings still do not hold, the change is undone and an earlier confirmed change stays. (#1952, #1954)
- The automatic CVE research asked your AI again, every 15 minutes, about lines it had already answered, using up the day's automatic reads; an answered line is asked again only when its CVE record changes. (#1935)
- A finding is no longer closed because its CVE grew older than the 12-month reporting window while the device was still affected; the window decides only what may open. A person's own "not affected" answer to the question about exactly that finding closes a held finding at once, and stays reversible. (#1891, #1896, #1898)
- A finding held open on an advisory reading that no longer stands closes as data corrected: Apache HTTP Server 2.4.58 showed CVE-2021-41773 and CVE-2021-42013, which affect only 2.4.49 and 2.4.50. (#1915)
- A CVE that lists every version as affected no longer opens a finding on a product name alone. It counts for every version only when no source states a limit, and on a software line whose version the box cannot read, those CVEs become one "version needed" item for the line, shown in Needs review and on the device page, never a notice. (#1908, #1930)
- Junos OS ranges that list a fixed release per maintenance branch ("18.4R1-S7, 18.4R3-S2") are read branch by branch, so a device between two fixes stays affected and one past its own branch's fix is not. Ranges written in words ("22.2*", "15.1 versions prior to 15.1R2") can now report an affected device but never close a finding, and a record limited to a long list of models keeps each model, so a device of another model is not asked about it. (#1917, #1921)
- A device's own firmware written as one number or a date code (an HP printer's "20170728") is no longer compared with a dotted release bound ("4.11.2.1"), so the device no longer shows as checked with no findings while it may be affected; such a row now leaves the CVE undecided and holds the other rows from closing it. (#1927)
- A Linux kernel range bound written as a release candidate (for example 7.4-rc2, about 1,400 rows of the CVE Program's list) is read, so CVEs of devices that run an upstream kernel are decided. (#1914)
- Devices that announce themselves only to the discovery group now reach inventory behind switches with IGMP snooping (the default on most managed switches), with or without a SPAN port. (#1862)
- A box whose network address is on a bridge, a bond, a team, a VLAN or an Open vSwitch port gets discovery; it used to have none, silently. (#1865)
- Maker suggestions name today's maker of a company that was bought (NetScreen, Force10, Aerohive, Compaq and others), never an operating system's vendor (a Windows or ESXi host is no longer "Microsoft" or "VMware"); RouterOS and Arista EOS versions are read; and a one-word description is taken as a model only when it looks like one. (#1873)
- A version a person confirmed for a device's OS now lapses when the device reports a newer one, also for products whose version text the old order could not read (PAN-OS hotfixes, DSM updates, NetScaler and TP-Link builds). (#1875)
- The Devices list showed a device by its factory host name while its own page named the maker and model; both now show the same. (#1919)
- A switch that forwarded a PC's Windows browse announcement took that PC's name and OS (a Juniper switch shown as a Windows host). A browse announcement now names only the computer that sent it on its own wire, and a switch, router or access point that already holds such a name loses it, with that OS and type, once the computer is heard announcing it an hour or more after the switch last passed it on. Two PCs that share a name, a laptop's two cards and a replaced PC keep their names. (#1958, #1961)
- A correct SPAN change on a box whose network is set outside Vedette was sometimes undone as a loss of the management address (2 of 30 changes on Ubuntu 24.04); only a loss that lasts undoes it now. (#1879)
- An AI provider behind a gateway that cuts slow answers (such as Cloudflare's 100-second limit) failed every CVE research while passing its connection test; calls are streamed now. (#1880)
- A device or account named after a common product word ("linux", "server") no longer masks that word in program names sent to your AI, so "Windows Subsystem for Linux" can be identified. (#1897)
- CVEs your AI found to affect a device, with the vendor's own sentence, stayed "Can't match yet" when the AI wrote the product instead of the version in one field. The box now reads the release line from the sentence itself, and the answers it already holds count, with no new AI call: a test box with Office LTSC 2024 opened 543 findings, one of them on CISA's exploited list.
- CVE research works with Claude models that take no effort setting, such as Claude Haiku 4.5: the provider refused every request.
- An answer the provider reports as not matching the required format is asked again later instead of counting as the question's failure.
- A computer known only as "Microsoft Windows 11" asked for a product to pick, which could not help: it now asks for what would check it (the agent, or the full Windows build), and a build typed as `winver` shows it (26100.7092) is accepted. (#1986)
- A device with a second network card never got its agent: the reports arrived, while its Agent row said that no agent was enrolled. It is bound at the agent's next report. (#1988)
- The instructions link of the two Microsoft email providers opens Vedette's own setup steps, which also work offline. (#1987)

### Security
- The scan and honeypot images carry the fixed shadow packages (`login.defs`, `passwd` 1:4.17.5-0+deb13u1) for CVE-2026-150246. (#1909)

## [1.2.2] - 2026-12-16

Published on the stable channel. A person can scan any device they pick, with consent, and the automatic scan scope holds devices as well as networks. Removing a device deletes it, a host name suggests the same machine for a device added by hand, and Java builds are no longer asked about CVEs in parts they do not ship. Boxes on 1.0.0 or later update in place from Settings → Updates.

### Upgrade notes
- Boxes on 1.0.0, 1.1.1, 1.1.2, 1.2.0 and 1.2.1 are offered 1.2.2 under Settings → Updates. Boxes that follow the beta channel move to Stable first (Settings → Updates → Settings → Software channel → Stable).
- The update drops the hidden list of removed devices. A device removed earlier that is still on the network comes back once, under To review; Ignore it there to keep it out. (#1849)
- A device whose network scan was turned on is now scanned automatically wherever its address is, outside the scan networks too; exclusions still win. Devices left at the default keep the scope they had. (#1841)
- Rolling back from 1.2.2 to 1.2.1 restores the database backup taken just before the update: what changed after the update is lost. 1.2.1 still expects the list of removed devices that 1.2.2 drops, so the older release cannot keep the database as it is.

### Added
- The automatic scan scope is the scan networks plus the devices included one by one, minus the exclusions. A device's network-scan switch is its row in Scans › Policy › Devices, and the inclusion follows the device (its card or its agent), not an address. Networks are optional in the setup wizard and the scan policy; with none, nothing is swept while included devices and SNMP keep working. Add device and CSV import have a "scan" box for administrators (an import never takes "on" from the file). (#1841)
- A person's pick acts at once: Scan selected, Check this device now, I updated it and the vulnerability-check selection scan every ticked device. Devices outside the automatic scope (turned off, added by hand, outside the networks, an address only an agent reported, an address in doubt) are listed in one dialog: Scan once, Scan and include in automatic scans, or Don't scan these. The consent is per device and bound to its address, for administrators only, and written to the audit log before any packet is sent. Exclusions, the box and its decoys, ignored devices, "Regular scans: Never", addresses that are not local and active scanning turned off are never crossed. A device known only by its address is paused when two different network cards answered there within 72 hours. (#1841)
- Saving a device's SNMP settings reads the device at once, and the dialog shows the answer or the reason. (#1838)
- A host name suggests the same machine for a device added by hand and the one found on the network under that name. It never joins two devices on its own, and devices of different stated kinds (a phone and a laptop) are kept apart. (#1850)
- A read-only demo of the interface on its sample data, as static files for GitHub Pages. Nothing on a box changes. (#1837)

### Changed
- Removing a device deletes it and everything known about it, and nothing keeps it out any more: seen again, it is a new device under To review with the new-device notice. Ignore is the one way to keep a known device out, and the delete dialog suggests it for a device seen in the last 24 hours. A device added by hand at the address of a removed machine can now take that machine's network card, so a device check's software list lands on it. (#1849)

### Fixed
- A Java build that does not ship the part a CVE is in is no longer asked about it: JavaFX in Eclipse Temurin (and Amazon Corretto 11 and later), and Oracle's own installer, Java plugin, Java Web Start, deployment and Usage Tracker in the Temurin, Zulu, Corretto, Microsoft, Liberica, Semeru and Red Hat builds. The box reads the component Oracle's advisory names; another source that states the build affected still wins, and a build not known to leave the part out is still asked. (#1842)
- An ESXi host whose line a person added by hand without a version is compared by the build its own reading states (for example "VMware ESXi 8.0 Update 3 (build 24022510)"), so the vendor's fixed builds decide it instead of an "add a version" question. (#1847)
- A machine whose agent enrols again under a new token: the dead agent is replaced by the live one, and the device page and "report now" follow it. (#1848)
- A device check that ran but identified no software ends done instead of failed, and its words say only what that scan saw, not a claim about the whole device. (#1845)
- A device check that ended without a result says why in words instead of a raw code, and a refusal says what to do. The automatic gentle scans no longer queue checks for devices outside the scope that would only fail. (#1844)
- On the Devices pages the toolbar stays in one place while rows are ticked or a Scan selected run goes on: the run shows in its button, Scan network now leaves the selection's actions, and turning SNMP off for a device no longer shows a warning. (#1843)
- The honeypot takes the box's network from the host's own network card instead of the scan ranges, so Trap IPs are no longer refused or misplaced when the ranges are single addresses or empty. The Logs page reads it the same way. (#1839)
- A Trap IP whose address cannot be used shows its real reason (outside the box's network, refused by the host) instead of always reading as a clash with a device. (#1840)

## [1.2.1] - 2026-12-15

Published on the stable channel. Findings follow more of each vendor's own word: CVE records are read the way the CVE format states each version, and Red Hat's VEX statements, Microsoft's .NET release data, the Go vulnerability database, the OpenJDK Vulnerability Group's advisories and Ubuntu Pro's own streams decide the builds they speak for. Devices are asked far less about CVEs that do not apply to what they run, and the public targets of External exposure count as findings everywhere. Boxes on 1.0.0 or later update in place from Settings → Updates.

### Upgrade notes
- Boxes on 1.0.0, 1.1.1, 1.1.2 and 1.2.0 are offered 1.2.1 under Settings → Updates. Boxes that follow the beta channel move to Stable first (Settings → Updates → Settings → Software channel → Stable).
- At the update the box reads its stored CVE records again from its own copies (no download), and its first pull of the Ubuntu and Debian data reads their files in full once (a few minutes longer than a daily pull). The first match after that can open many findings at once: records are now read the way the CVE format states them, and a record whose CNA names the product in its own words (Microsoft's Windows release builds, Chrome, glibc and others) now reaches the device. A Windows device without the latest monthly update, a Chrome install behind the latest release, or a Linux kernel on a release line for which the kernel's own record gives no fix shows the CVEs it is missing. On a test box with about 50 devices this added about 1,000 findings, most of them from one Windows 11 and one Chrome install one update behind. Findings at versions a CVE record states not affected close, and questions about CVEs that no source places in a device's range go away.
- On a box with a Red Hat Enterprise Linux, Rocky Linux or AlmaLinux device, the new Red Hat source downloads a few thousand documents the first time (about 2,900 on a test box, 90 to 180 MB compressed), at most 1,000 per feed check. Findings are not held back while it loads.
- While a device runs Java, the box downloads the OpenJDK facts (openjdk.json, about 50 KB, and its signature) from the project's signed feed release on GitHub; it never contacts openjdk.org. Settings → Privacy lists it.
- If you set up an AI provider, the assistant (Explain, Ask your data, the CVE record tool) now also reads the public IP addresses and domain names of External exposure that have an open finding, as it reads device names. Settings → Privacy says so.
- Rolling back from 1.2.1 to 1.2.0 restores the database backup taken just before the update: what changed after the update is lost. 1.2.0 would misread the Microsoft .NET release data that 1.2.1 stores, so the older release cannot keep the database as it is.

### Added
- Red Hat's VEX statements decide the Red Hat family's own builds (Red Hat Enterprise Linux, Rocky Linux and AlmaLinux 8 and 9). A package Red Hat states not affected is no longer asked about or matched by NVD's upstream ranges; "affected, will not fix" and "affected, no fix yet" decide the package affected (a finding for an exploited CVE only); "under investigation" waits for Red Hat. Module streams, extended-support and layered products are not read. (#1815)
- GitHub's reviewed advisories and the Go vulnerability database state the fixed release of Go products such as Caddy, fetched once a day only while a device needs them. Every source of affected versions is read in one order of authority: the vendor, reviewed databases, NVD, a third party, then research. When a higher source says not affected and a lower one says affected, nothing closes and the evidence names both. (#1814)
- Microsoft's .NET release data settles .NET and ASP.NET Core release lines: a runtime at or past the release that lists a CVE is fixed by the vendor's word, and a channel Microsoft did not list on the day it fixed a CVE elsewhere is no longer asked about (while that channel was still supported). (#1819)
- Builds of Java other than Oracle's own (Eclipse Temurin, Azul Zulu, Microsoft, Liberica, IBM Semeru, Red Hat on Windows; Amazon Corretto for "affected" only) are decided by the OpenJDK Vulnerability Group's advisories: a build past its release train's last affected release is no longer asked about, and a train the advisory leaves unmarked is not affected. The facts come in the project's signed feed release (openjdk.json), downloaded only while a device runs Java. (#1830)
- Ubuntu Pro's FIPS, FIPS-updates, FIPS-preview, Real-time and BlueField builds (FIPS OpenSSL, OpenSSH, GnuTLS and libgcrypt, real-time and BlueField kernels) are judged by their own stream's data from Ubuntu's OSV and VEX feeds, never by the plain package's, and a stream's "not affected" never applies to the plain package. (#1832)
- CVE records that name a product in their CNA's own words (glibc, libexpat, libxml2, GnuTLS, util-linux, CPython, BIND 9, VLC, KeePassXC, rsync and others) now reach the product, and the Red Hat VEX source downloads their documents. Catalogue entries for libarchive, libevent, OpenLDAP, MIT Kerberos 5, GLib, PCRE2, APR-util and RPM. (#1829)
- An exact release that a CVE record's CNA lists as affected opens a finding for an upstream build at that release when a numbered fix on the same release train is known (for example BusyBox in device firmware). (#1827)
- Exploited CVEs of WordPress plugins and themes that NVD has not analysed reach a site's plugin or theme by its folder name and are compared with its version, and a plugin's records no longer share a name with unrelated software. (#1831)
- A device page lists the rows that need review in their own Needs review tab right after Findings, under the same name the Findings page gives them. (#1799)

### Changed
- A public target of External exposure (an IP address or a domain) counts as a device in the findings: each exploited CVE a confirmed issue names at one place is an open finding in Home's and the lists' totals, ranks with the devices by urgency, and shares its fix with the same product and fix on your network. The periodic report, the PDPL assessment, the assistant and the MCP tools give the same open count as Home. (#1802, #1804)
- What a distribution has not assessed yet is one count line per distribution and release ("Ubuntu has not assessed 601 CVEs for 26.04 yet"), naming the software with the most of them and up to ten devices, instead of hundreds of rows. An exploited CVE among them stays a row of its own. (#1817)
- When your AI model researches whether an installed release line is before or after a CVE's fix, it gets the facts the box holds: the CVE's publication day (as the record's day, not the fix's), the first release day of the installed line, the fixed releases NVD or the vendor states, and CISA's exploited-list entry. It is told to compare versions within one release train. (#1817)
- The daily update of release-line data no longer makes the next match of a large device start from scratch: only the entries that read a changed product's lines are built again. (#1800)

### Fixed
- A device is no longer asked about, or given findings for, CVEs that no source places in the affected range of what it runs (a current kernel asked about a 2010 kernel CVE, a current Java runtime about Java 6 CVEs). A distribution's own build (Ubuntu, Debian) is judged by its distribution's fresh data alone; an upstream product later than every affected version, with a known fix, is not matched; an exploited CVE whose latest evidence of exploitation is more than ten years old opens nothing. None of these rules closes an open finding: it is held, with the reason. (#1811)
- CVE records are read the way the CVE JSON 5 format states each version's status, including the ranges a vendor states unaffected and what the unlisted versions are. Devices were asked about, or kept findings for, versions the vendor itself states not affected, and missed findings the record states. A third party's unaffected range never closes anything. (#1813)
- CVE records that state a fix inside a range (CVE JSON 5 `changes`, used by Patchstack, Hitachi, the Erlang Ecosystem Foundation, HashiCorp and Palo Alto Networks) are read; WordPress add-on records keep the previous reading. When the reader cannot read a vendor's statement about a product, it keeps which operating systems the statement was about, so NVD's "running on" condition no longer overrides it on the device's own system and no longer keeps an unrelated system's row. (#1827)
- Findings no longer flag software for flaws that NVD lists only for builds running on other operating systems (for example Chrome on Android on a Windows PC), unless the CVE is exploited or the vendor's own record says otherwise. (#1822)
- Packages installed from a mirror or a caching proxy of Ubuntu or Debian are judged by the distribution's own security data: the archive's Origin label decides who built a package, whichever host served it. (#1823)
- On Ubuntu, a vendor's own .deb with a plain version (for example Eclipse Temurin's `temurin-17-jre`) is matched as the vendor's product instead of waiting for Ubuntu's data, which never covers it, and Ubuntu's unchanged backports (`openjdk-17 …-1~24.04.1`) are decided by Ubuntu's fixed releases for exactly that build. A finding Ubuntu's data opened stays open while the same package release is installed. (#1824)
- Red Hat family packages (RHEL, Rocky Linux, AlmaLinux 8 and 9) are no longer asked about a CVE when Red Hat's VEX document for it names other releases of Red Hat Enterprise Linux but not the device's and the CVE predates that release; Red Hat's "under investigation" shows as waiting for Red Hat. (#1825)
- On Red Hat Enterprise Linux, Rocky Linux and AlmaLinux, the binary packages built from one source rpm (rpm and rpm-libs, httpd and httpd-core) are one finding instead of one per package; the agent reports each rpm's source package, and its log line limit is raised so a large package list still arrives. (#1820)
- A Java runtime or other product past every release its vendor's CVE record lists for its own release line is no longer asked about when the vendor's record links its fix: the vendor's own fix references count after NVD has analysed a CVE, a release line is no longer held by the listed releases of later lines, and a vendor advisory alone counts only beside a listed release of the installed line. (#1826)
- A finding opened from a CNA's list of exact releases names the update to install instead of an unknown fix. (#1829)
- A question about a release that the CVE lists as affected, with no fixed release known, says exactly that; it used to say the release was not among those listed. (#1828)
- An exposure issue for an exploited CVE on a port, a header's version or a WordPress component no longer closes when the comparison could not decide the CVE (for example a version NVD lists only exact releases for, or a name-only match); it closes only when the comparison proves the CVE does not apply or it no longer relates to what runs there, and the run's Not checked line says why. (#1795)
- An external scan step left out by the scan's settings says which settings left it out, instead of reading like a step that could not run, and a run page shows which settings (automatic or manual) it used. (#1801)
- The web scan no longer follows links or submits forms whose label or address says they delete, reset or sign out; issues it could not look at again stay open, and a page whose link guard did not keep working closes nothing. (#1821)
- A deep scan gives every deep check of the nuclei pack a way to a web port: panel, exposure and misconfiguration checks of products nothing detects run as generic checks, `tech-detect` is back, and the checks every web port gets run in a second pass after every port's own plan, so a long second pass never costs a port the templates of its exploited CVEs. (#1808)
- The web scan's time-based SQL injection checks for MySQL, PostgreSQL, Oracle and Hypersonic run only with the denial-of-service checks: their delay runs once per row a query reads, so one request could hold a database query for over an hour. (#1812)
- Home's Newly exploited list for the last 24 hours shows only what CISA added in that window: last week's questions no longer come back as rows of their own, and a product found on a device stays under On your devices. (#1810)
- The Needs review badge on Findings and on a device page counts every row the tab lists: possible CVEs, CVEs reported only for an older build, those waiting for the distribution and those an update already covers. (#1806)
- A public target's rows carry the External tag again, and every exploited CVE row known to be used by ransomware campaigns carries the Ransomware tag, in the lists and on Home. (#1807)
- The report, the assistant and the MCP tools no longer read a public target's CVE to review (a weak issue) as a finding: the assistant answered it as an open finding, and the report counted one closed from Needs review as open before the period. (#1805)
- A proof of concept on GitHub that qualifies by its stars keeps the day the box first saw it qualify; a later pull no longer moves that day back. (#1798)

## [1.2.0] - 2026-12-11

Published on the stable channel. A new design for every page, exploited vulnerabilities on your public addresses on Home and in Findings, scans that say what they will do and when, and every change you make says what came of it for your findings. Boxes on 1.0.0, 1.1.1 or 1.1.2 update in place from Settings → Updates.

### Upgrade notes
- External exposure: targets you already have keep their weekly automatic scan with the safe checks and OpenVAS, as before, minus nmap's login and data-changing scripts (see Fixed). Targets added from now on are scanned automatically only after an administrator sets it up. The testing terms (TERMS.md) have a new version, so Settings → General says the terms changed; nothing needs to be accepted again.
- Boxes on 1.0.0, 1.1.1 and 1.1.2 are offered 1.2.0 under Settings → Updates. Boxes that follow the beta channel move to Stable first (Settings → Updates → Settings → Software channel → Stable).
- Rolling back from 1.2.0 to 1.1.2 restores the database backup taken just before the update: what changed after the update is lost. The update rewrites the history of earlier runs (see Fixed), so the older release cannot keep the database as it is.
- A sensor on another machine keeps working while it runs 1.0.0 or later. Until it is updated to 1.2.0 it runs one scan of each engine at a time.
- At the update the box reads its stored CVE records again from its own copies (no download), with the corrections under Fixed. Some findings at patched versions close after the first match.
- Every page has a new design and some places moved: Scans is in the main menu (scan policy, runs and advanced settings left Settings; old links still lead there), AI usage is a page of its own, two-step sign-in is under My account, and Search opens with Ctrl+K.
- Machines that report through the Vedette package reporter (Alpine, Arch and other Linux systems where osquery does not run) keep reporting, but only hourly and without being asked, until the install command is run on them again. Settings → Sensor and agents → Agents names each such machine and shows the command.
- After the update, each device's first match can change some findings: the binaries of one source package that the catalogue does not name share one finding per flaw (duplicates are folded, none is closed); new catalogue entries and readings open findings that were missed before (see Fixed); a Junos switch that states its model over SNMP loses findings for CVEs its vendor lists only for other hardware, unless the CVE is exploited.

### Added
- External exposure: Set up automatic scans on a target, in two steps: which checks, then when (inside the scan window by default). Automatic scans run the safe checks and OpenVAS unless an administrator turns on the risky checks one group at a time; denial of service, password guessing and data-changing checks also need a written confirmation with two-step sign-in, and a scan without a current confirmation leaves them out. The target page shows whether the next automatic scan will run, and why not, with a link to a failed one.
- External exposure: Deep scan now opens a Scan panel with the checks of the last scan of that target; a running scan can be stopped from the target page. Turning scanning off and removing a target are at the end of its Ownership tab.
- API: `PUT` and `DELETE /exposure/tree/{id}/auto-scan`; target nodes carry `auto_scan` and `risk_ack_notice`.
- Exploited vulnerabilities found on your public addresses (External exposure) show on Home and in Findings. Home counts them in a Public addresses tile and can lead with one, as an action ("Update wp-file-manager to 6.9 or later on www.example.com:443"). Findings → Open lists each public target as its own External group, beside the devices and the fixes. The count stays apart from the findings on your devices. Before, such a CVE raised an alert but was shown only on its target's page.
- The external scan reads the version of WordPress and of the WordPress plugins and themes named on an exploited-vulnerability list, on a verified target whose home page is a WordPress site, and matches them with the exploited CVEs. It only requests public files, slowly, and every request is in the request log.
- Before you press a "… now" scan button (Scan network now, Check this device now, Deep scan now, SNMP Check now, a device's vulnerability check), a line under it says whether the scan would start after another run and about when, or wait for the scan window. A press the box would refuse is disabled, with the reason.
- A device page says whether the device is being checked now or waiting, when its next check runs and when its weekly scan of every port runs.
- Scans → Overview shows what the next scan window will run, in order, with each step's expected start, length and size, and warns when the work does not fit the window.
- Scans → Overview, Scanners now: what each scan engine is running, who started it, about how long it has left, and what waits.
- A step that did not run says why (Out of time, Scanner not available, Waited over 4 hours, …). A partly done run names those steps and offers Run the remaining steps; an external scan that cannot be resumed offers Scan again.
- Each alert channel shows its last delivery. The web checks (ZAP) and OpenVAS cards under Scans show their next scheduled run.
- Every role sees disk space, the last scheduled backup and the last match pass, in Settings → System health and in the top bar.
- API: a person's write that changes what findings read of a device answers with `outcome`; agent nodes carry `program`, `outdated` and `replaced_by`; possible-finding questions carry their platform answers.
- API: `GET /core/status`, `GET /exposure/issues/exploited` and `GET /runs/forecast`; `GET /runs/engines`, `GET /findings/overview` and `GET /notify/channels` carry new fields.
- Every change you make that affects a device's findings (its OS or type, a software version, software added, removed or marked not installed, a product confirmed or rejected, an AI reading rejected, a question answered, a device ignored, merged or split) says what came of it: what closed, opened or opened again, which questions were added or removed, or why nothing changed. A result still being worked out is shown later on the device page as "Your last change".
- Mitigated is an answer of its own for a flaw you cannot patch yet: it records the measure and a review day (90 days by default), asks which open ports the measure closes, and says what Vedette will watch ("Vedette will tell you if port 443 answers again"). A later scan that still reaches the flaw marks it "Mitigation not seen" and notifies once. A mitigated finding is never counted as closed, and on its review day Vedette reminds you.
- Questions about a CVE that affects a product only on some systems offer those systems and "Another system", each with what Vedette decides once it is given. The answer is about that software, never the device's OS, and when the device states its system (over SNMP or its agent) that answer is selected for you to confirm.
- The device page shows where its operating system comes from (SNMP, the agent, a scan or a person) and lets you correct it from a list or put it back.
- A Junos finding for a CVE that Juniper lists only for other hardware says so, names that hardware and the model the device states, and offers Not relevant. When only the model keeps such findings open, they can be set aside all at once for the device; that never includes an exploited CVE or one under attack.
- A finding kept open after the device was updated says what the device runs now, what the CVE record states and why Vedette still keeps it open, and offers Confirm patched.
- Settings → Sensor and agents → Agents lists each machine with its agent, which program reports (osquery or the Vedette package reporter) and when the reporter needs an update. Tokens that no machine has used yet wait at the top. Revoke is now Remove, and its confirmation names the machines that stop reporting.
- The Vedette package reporter now sends what osquery sends (hardware, running kernel, listening ports) and answers Ask the agent now.
- The deep web check runs ZAP's AJAX spider on single-page apps when you allowed checks that may change data, the target is not set to gentle and the box has the memory for it.

### Changed
- External exposure: a new target, and a new public IP the box finds for itself, no longer gets a weekly scan by itself. When the box's public IP changes, the new address keeps the automatic scans of the earlier one with its safe checks only, and the earlier address loses its risky checks.
- External exposure: the Deep scan settings dialog is replaced by the checks of the Scan panel (manual scans) and of Set up automatic scans; the speed and the ports and paths to skip apply to every scan of a target.
- A new design for every page: one design system with dark and light themes, a slim sidebar, settings in groups with a search, and every page fits a phone without sideways scrolling. Every action of the previous screens is still there.
- Alerts, digests, report emails and the Devices CSV use the status names of the screens: Active attack, Exploited, Public exploit, Critical on edge, No known exploit.
- Home reads its figures (severity bands, fixes waiting, the sources of exploited findings) from the box. Before, a large box could show lower counts.
- The scan container runs two scans of each engine (nmap and nuclei) at once. A scan you start gets the second place at once, beside the background work, instead of waiting for it; background work still runs one at a time.
- Scans that wait for an engine wait in its queue, in order: scans a person started first, then scheduled ones, then background work. A waiting scan says where it is in line and about when it starts, and a step of a scan that waits shows the same line.
- A second Scan now on the vulnerability checks, or one asked while the scanner finishes a stopped scan, is queued behind it instead of refused, and the scan list shows it as Queued.
- An external scan asked while OpenVAS updates its feed is queued and runs when the update ends, instead of being refused.
- The engines' total memory limit is an information line, no longer a notice or a To review item: the box already refuses an engine that the memory cannot hold.
- On a CVE page, the latest news is fetched when Include latest news is ticked and Ask AI is pressed.
- SIEM forwarding and Declared software follow the layout of the other settings pages.
- The page's security policy allows `data:` images, which some browser extensions draw; remote images stay blocked.
- A large device is matched again in under 5 seconds through a day of feed updates (before, up to 23 seconds), with the same results. A daily pull of the public exploit lists no longer makes the next matches rebuild what they match against.
- A research reading of the box's own AI waits 72 hours before community sharing may send it, so you have time to reject it in Review AI answers.
- The deep web check sends the generic read-only attack checks (cross-site scripting, file inclusion, SQL injection) to every web port when the run allows data-changing checks, and still reports exposed database consoles.

### Fixed
- External exposure: scheduled scans ran nmap's login and data-changing scripts (for example brute-force, shellshock and path-traversal checks) when the target's deep-scan settings allowed them for manual scans, although the testing terms and the privacy notice said scheduled scans never run the risky checks. Automatic scans now run only the groups chosen for them.
- A device export imports back whole. A row naming a device by its MAC alone says why it is not imported.
- The Devices search matches the operating system the row shows.
- A device's exploited count is its open findings, the same unit as every list.
- A CVE record range that spans release lines no longer marks a version already fixed on its own line (for example WordPress 5.5.25 or Redis 7.2.14).
- The CVE record reader no longer treats every row of a record as unreadable because of one entry it could not read, and reads `defaultStatus: affected` beside ranges that end at a version as those ranges. Fixed releases of such CVEs no longer get findings.
- Needs review accepts only the AI suggestions it shows, and the confirmation lists them.
- A scan you start no longer waits behind, or is skipped because of, the first checks of newly found devices. Before, an external scan could report every step finished while service identification had given up after a fixed wait.
- A run with a step that could not run (the scanner unavailable, no time left, too long in the queue) ends Partly done and the step says why. Before, such a run could end Done. Earlier runs are corrected the same way.
- The time limit of a step, or of a device in a vulnerability check, counts from when its scanner starts it, never the time it waited in the queue.
- A device's identification in Scan now, and SNMP Check now during the scan window, wait for their turn instead of answering busy.
- A device check queued while a network pass runs takes its turn after the pass's current batch, not after the whole pass.
- After Delete all data, the list of what could not be deleted stays on screen until you continue to setup.
- A vulnerability check's run page links each device to the finding it confirmed; messages name the Scans pages where those settings now live.
- An open issue no longer closes as gone when the scan step that should have checked it did not really read the place: a web page ZAP found no page at, a port nuclei gave up on, scripts cut short or on ports lost mid-run, a certificate or admin page not read this run, a CVE comparison without the version it needs, or OpenVAS results beyond its 200-row cap. Such places stay open and the scan lists them as not checked.
- External exposure: a CVE that stands on two ports of one address is listed on each port. Before, only one port was listed and the other port's open issue closed as gone while that port still ran an affected version. Such issues open again on the first scan after the update.
- The passive web scan (ZAP) no longer follows links into database consoles (such as phpMyAdmin), version-control folders or a target's paths to skip: every ZAP run now uses Vedette's own scan plan with these exclusions, and a page ZAP cannot reach is reported as not scanned instead of as scanned with nothing found.
- The deep web check never sends ZAP into database web consoles or version-control folders. Before, its spider could submit an admin console's forms and delete a test application's database.
- One flaw of a source package is one finding, whatever number of its unnamed binaries the device lists (on an Alpine router, one ppp flaw was eleven findings).
- Linux kernel CVEs are matched on Alpine and Arch machines.
- Ask the agent now reaches a machine that enrolled again under another token, and a reinstalled machine shows as one row.
- The install command a token's Show setup gives runs as shown, and explains the token placeholder when it is pasted as is.
- Research that finds every reading still standing no longer matches its devices again (one device could be matched 47 times after a restart), and a person's rejection keeps covering a reading after its CVE record is read again.
- Community sharing never sends a reading a person rejected or that their rejection covers.
- A mitigation is checked on the ports the measure closes, so a switch whose SSH was turned off is no longer flagged because its web admin still answers.
- Distribution packages that the catalogue did not name (64 daemons and tools, for example iperf3 and suricata on Alpine) are matched with their upstream CVEs.
- A release written with a patch level (for example sudo 1.9.17p2) is matched with the NVD rows that name it, instead of being left as a question.
- A CVE record that lists one range per release line in the vendor's own notation opens a finding for a device on that line.
- A CVE record whose platform names an operating system release ("Windows Server 2019", "Ubuntu 24.04 LTS") is read as that system's family instead of being left unread.
- A Junos switch whose model comes from its own SNMP answer no longer gets findings for CVEs Juniper lists only for other hardware, unless the CVE is exploited.
- A platform answer's result names only what the answer decides.
- Home's next fixes show their titles on a laptop screen.

### Security
- Built with Go 1.26.12 and golang.org/x/net 0.64.0, which fix vulnerabilities in the HTTP client and server that the feeds fetcher, the single sign-on client and the compressed responses use (GO-2026-7049, GO-2026-7051, GO-2026-7052).
- The scan and honeypot images carry the GNU C Library 2.41-12+deb13u6 from Debian security (DSA-6693-1), which fixes CVE-2026-136270.

## [1.1.2] - 2026-12-07

Published on the stable channel. A reliability and speed release: no new screens. Boxes on 1.0.0 or 1.1.1 update in place from Settings → Updates.

### Upgrade notes
- Boxes on 1.0.0 and 1.1.1 are offered 1.1.2 under Settings → Updates. Boxes that follow the beta channel move to Stable first (Settings → Updates → Settings → Software channel → Stable).
- The update only adds tables to the database. Rolling back from 1.1.2 to 1.1.1 keeps the data written after the update; a rollback to 1.0.0 restores the database backup taken just before the update.

### Changed
- Events that have a lasting effect (an exploited-vulnerability alert, a To review item, a device match, a response trigger, a SIEM record) are written to the database with the change that caused them, and each reader works through them from its own saved place. A busy database, a slow reader or a stop at the wrong moment no longer loses an alert, and a restart does not send a notice twice.
- Matching a device reuses the vulnerability data it shares with every other device instead of reading it again for each device. On a 54-device box the full match after a feed refresh went from about 106 s to 33 s, and the full match at startup from 67 s to 46 s.
- OpenVAS is sized from measurements: it asks for 30 GB of free disk, allows about 45 minutes for its first test load, and gvmd's memory limit is 3.5 GB (at 2 GB it was stopped for lack of memory while reloading its tests).
- ZAP findings from a rule written for one CVE carry that CVE when ZAP's confidence is medium or higher, so they raise the exploited-vulnerability alert.
- The Sensors page shows packets the kernel dropped before the passive sensor read them, and the sensor no longer copies the box's own outgoing traffic.
- Deleting a device deletes its software history as well.

### Removed
- API routes the web interface no longer used: 13 older exposure target and scan routes, `GET /findings/input` and `POST /findings/possible/confirm`.

### Fixed
- A failed restore or a failed core update puts back the exact database core was stopped with. Before, a copy taken minutes earlier could be put back, losing the writes made since and sending alerts again.
- A run (scan, feed pull, match) always records how it really ended, so a lane is never left held by a run that nothing executes.
- A scan exclusion added in its dialog is stored at once.
- The comparison of the box's public services with the vulnerability data always uses the current data; before, it could use data from before the last feed refresh.
- A product's first version range from a feed refresh is seen at once; before, it was missed until the exploited-vulnerability list next changed.

## [1.1.1] - 2026-12-04

Published on the stable channel. Boxes on 1.0.0 update in place from Settings → Updates. 1.1.0 was tagged but never published: its build stopped at the vulnerability check of the release images, so 1.1.1 is the first release of the 1.1 line and carries everything below.

### Upgrade notes
- Boxes on 1.0.0 are offered 1.1.1 under Settings → Updates. Boxes on 0.1.1 to 0.1.10 that follow the beta channel move to Stable first (Settings → Updates → Settings → Software channel → Stable) and then update straight to 1.1.1.
- Rolling back from 1.1.1 to the previous release restores the database backup taken just before the update: what changed after the update is lost.
- Spamhaus DROP is now on by default. On a box where it was never turned on and never fetched, the update turns it on: the box then fetches the list from spamhaus.org once a day. Turn it off under Settings → Feeds.
- Checks that read "affected" from the text of an advisory page are dropped once at the update and read again, by the box alone, with the reading that keeps to what the page says of that CVE (see Fixed). Some findings and Not decided CVEs can change after the first match.

### Added
- Red Hat Enterprise Linux, Rocky Linux and AlmaLinux 8 and 9 devices reporting through the agent have their rpm packages judged by the distribution's own data (Red Hat's records and AlmaLinux's errata, read from OSV.dev, only while such a device is enrolled) instead of NVD version ranges, which do not see the fixes Red Hat backports. When that data says nothing about a package, the device gets a question, never a finding from NVD's ranges.
- First-run setup ends with a Load data step that shows the first load of the vulnerability data as it runs, and Home and Findings show the same panel until the data findings need is in.
- Settings → Feeds: Fetch all, and the state of each feed (waiting, fetching, next pull).

### Changed
- Feeds are pulled in two lanes: the large sources (NVD, the CVE Program archive) no longer hold back the other feeds, which on a fresh install now arrive within minutes instead of half an hour.
- A package that a distribution built waits for that distribution's security data: no finding opens from upstream ranges before it is loaded, and an open finding is not closed for lack of it.
- rpm packages keep their full version (for example `2.34-60.el9_2.7`) and, on an rpm distribution whose data the box does not read, are asked about instead of judged by upstream ranges.
- The core service's memory limit follows the machine's memory: 4 GB on machines with at least 6.5 GB of memory, 2 GB below that (appliance install).
- Feed requests carry the project's address in their User-Agent, so a source can contact the project; every place a Spamhaus DROP listing is shown credits it with the fetch time.
- An agent's software list is never built with a guessed running kernel: it waits for the machine's own report. A new kernel after a restart or a monthly Windows update now asks the machine for its list again, instead of waiting for the next hourly list.
- A new list that changes anything findings reads of a package (who built it, its source package, CPE, display name or confidence) matches the device again.

### Fixed
- A CVE no longer takes the version range another CVE has on the same advisory page (a project's list of every vulnerability, a quarterly patch table, release notes). The same applies to the quote an AI answer or the shared feed relies on.
- Rocky Linux and AlmaLinux packages are recorded as the distribution's builds, not third-party software.
- A Windows machine's first report through the agent is stored whole; before, the device approval was asked again at each request during its first hour.
- The match of a large device (hundreds of programs, more than a thousand open findings) no longer runs out of time.
- A device that has to close thousands of findings in one match (for example after its running kernel was first reported) closes them instead of failing at every try.

### Security
- The scan and honeypot images carry OpenSSL 3.5.10 (Debian 3.5.10-1~deb13u1), which fixes CVE-2026-107494 and CVE-2026-124709. The Debian base image the release is built on did not carry it yet, so the update is laid over the base, checked by version and SHA-256.

## [1.0.0] - 2026-12-02

First stable release, published on the stable channel. Install on Ubuntu 24.04, Ubuntu 26.04 or Debian 13 (amd64 or arm64) with the `install.sh` of the release; a box installed from it follows the stable channel.

### Upgrade notes
- Boxes on 0.1.1 to 0.1.10 that follow the beta channel are not offered 1.0.0. To update in place, choose Settings → Updates → Settings → Software channel → Stable, then Check for Vedette releases on the Vedette tab. On 0.1.1 to 0.1.8 the page has no tabs: Software channel is under Channel and update method.
- Rolling back from 1.0.0 to the previous release restores the database backup taken just before the update: what changed after the update is lost.
- A box whose shared research switch was never set, which is every 0.1.x box, shares what its own AI research finds after the update (see Added). To stop it, switch sharing off under Settings → Privacy.

### Added
- Shared research: while sharing is on, at most once a day a box sends to the Vedette project's relay built into the release (or to another relay an administrator sets) what the public pages its own AI research read state about a product: the affected or unaffected versions as the cited page states them, each bound named by the quote, in the product's version scheme (with up to 16 release trains per reading, each with the sentence the box found in what the research already read), or what a page says of the versions it does not list, with the page's address and a short quote. It never sends the installed version, the box's own verdict, the CVEs it could not settle, or anything about its devices. A box whose sharing switch was never set shares; first-run setup names the relay next to the sharing box, and Settings → Privacy shows its address and the switch. Every 6 hours the box downloads the shared feed, which the project reviews and signs, and judges all the shared ranges of a product together, the installed version's own release line first. Shared research never closes a finding by itself: a version past a shared fix, inside a shared unaffected range or under a page's unaffected default is at most a proposal for a person, beside the box's own research, and a finding that only shared research opened says it comes from other Vedette boxes and closes when the feed withdraws that research.
- Scheduled backups (appliance install; a container-only install has none): the box backs itself up every day at 03:00 by default (daily or weekly, at any hour) and keeps the last 7 copies on its own disk. Each copy holds the decryption key, so it restores whole on that box; a failed backup is sent to the alert channels.
- A report for each external scan, at the head of its run page and, when the target's deep scan settings turn it on, by email after the scan.
- First-run setup ends with an optional step that adds a VulnCheck key, an AI profile and an alert channel.
- Ask your data works as conversations: a follow-up question refers to the earlier answers. Conversations are personal, searchable and can be removed.
- AI safety limits that hold whatever the monthly budget is: per run, per conversation, a background job repeating the same input, and an hourly limit that pauses background jobs until an administrator resumes them. Every action that spends AI tokens carries the same mark.
- Incidents: Kinds in All chooses which kinds the All kinds view shows; new devices are left out by default.
- Findings: Confirm product for a package that no catalogue names but whose own metadata points at a vendor, so the vendor's data can decide its CVEs on that device.
- Logs: a storage limit for the kept logs of every source together (2 to 32 GB, a custom size, or no limit) on the Retention tab, which now says how many days are really kept and why. Whatever the limit, the logs leave 10% of the disk free (at least 5 GB, at most 20 GB). When the disk is nearly full for other reasons, the box keeps the newest 0.5 GB of logs, stops storing new log lines until disk space is freed, and tells the administrators once.

### Changed
- CVEs the box's own data cannot decide are listed as Not decided (Possible findings in 0.1.10), apart from open findings. With an AI profile, one click checks them: the box reads each CVE's vendor advisory first, and only what that cannot decide goes to your AI, once per CVE and release line. An affected answer opens a finding only when the box found the quoted sentence; a not affected answer waits for a person to confirm it.
- Alerts are sent at once only for what is exploited in the wild (a finding or an external exposure issue whose CVE is on an exploited list or has an exploited signal) and for the box's own attack incidents. Everything else goes into one optional daily summary per alert channel, which also says what the alert triggers held back.
- A finding the match no longer detects closes only when the box can prove the fix for the version's own release line (from the vendor's CVE record, a distribution's statement, or a vendor's CSAF or OpenVEX document); otherwise it stays open. An advisory's text can open a finding, never close one.
- The box reports CVEs published in the last 12 months, and older ones while they are exploited in the wild.
- Undecided CVEs of a software line that already needs an update are grouped under that update instead of being checked one by one, unless they are on an exploited list.
- Every installation of a product is its own software line: two builds of one product on a device each get their own findings and fix.
- External targets: adding a target accepts its testing terms, and withdrawing the terms removes the target. Ownership is checked once, when a scan starts (the proof must have passed within the last 90 days), and shown as Proven or Not proven.
- External targets: OpenVAS is on by default. It starts once a first target's ownership is proven, on a box with at least 6 GB of memory (and 2 GB of swap below 8 GB) and 60 GB free, and downloads nothing before that. An administrator's choice wins either way.
- Findings lists and Home answer from results the box computes in the background.
- `POST /auth/login`: the right password of a two-step account sent without its code now answers 200 `{"ok": false, "twofa": {"method": ...}}` (for the email method also `sent_to` and `resend_after`) instead of 401 `twofa_required`, so a normal two-step sign-in no longer logs an error in the browser console. A script that signs in with two-step should read `ok` and send the code when it is false. A successful sign-in answers `{"ok": true}` as before.
- Logs: the log database of an existing box is converted once, at the first start after the update, so that it gives the space of deleted logs back to the disk. The start waits for the conversion at most a minute; a log database too large to convert in that time keeps its old file format. When the disk has no room for the copy the conversion makes, it waits for a later start.

### Removed
- The Shodan outside view.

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

[Unreleased]: https://github.com/KNT048/vedette/compare/v1.3.0...HEAD
[1.3.0]: https://github.com/KNT048/vedette/releases/tag/v1.3.0
[1.2.4]: https://github.com/KNT048/vedette/releases/tag/v1.2.4
[1.2.2]: https://github.com/KNT048/vedette/releases/tag/v1.2.2
[1.2.1]: https://github.com/KNT048/vedette/releases/tag/v1.2.1
[1.2.0]: https://github.com/KNT048/vedette/releases/tag/v1.2.0
[1.1.2]: https://github.com/KNT048/vedette/releases/tag/v1.1.2
[1.1.1]: https://github.com/KNT048/vedette/releases/tag/v1.1.1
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
