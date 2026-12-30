// API contract of the findings module. The UI types are derived from the schema here (types.ts), so UI ↔ mock ↔ OpenAPI cannot drift.
import { z } from 'zod'
import { defineEndpoints } from '@/lib/contract'
import { TYPE_IDS } from '@/lib/deviceTypes'
import { DEVICE_STATUSES, FINDING_RESOLUTIONS, FINDING_STATUSES, OPEN_FINDING_STATUSES } from '@/lib/statusCodes'
import { Outcome, withOutcome } from '@/lib/outcome'

const iso = z.iso.datetime()
const findingId = z.string().min(1).max(200).describe('A finding: an id of the box, or ext:<target>:<place>:<CVE> for a public target\'s finding (External exposure keeps it)')

export const FindingStatus = z.enum(['confirmed', 'suspected', 'mitigated', 'patched', 'false_positive', 'not_relevant', 'risk_accepted'])
export const Severity = z.enum(['critical', 'high', 'medium', 'low', 'info'])
export const AssetKind = z.enum(TYPE_IDS) // the inventory's device types
export const FirewallVendor = z.enum(['fortigate', 'mikrotik', 'generic'])
export const ApplyItem = z.enum(['patch', 'workaround', 'fortigate', 'mikrotik', 'generic'])
/** How far ahead a risk can be accepted. */
export const MAX_ACCEPT_DAYS = 365
/** How far ahead a mitigation's review day is when none is given. */
export const MITIGATION_REVIEW_DAYS = 90

export const Finding = z.object({
  id: z.string(),
  asset_id: z.string(),
  cve: z.string().regex(/^CVE-\d{4}-\d{4,}$/),
  status: FindingStatus,
  severity: Severity,
  confidence: z.number().min(0).max(1).describe('How sure the match is, 0 to 1. A finding its evidence confirms (a scan, the version the device itself reports, or a person) is at least 0.95 in any status, never below a scan\'s confirmation'),
  basis: z.enum(['scan', 'version', 'product', 'person']).describe('scan = confirmed by a scan template; person = confirmed by a person (an admin, with a note); version = the version is inside the affected range (confirmed when evidence.source says the device itself stated it, suspected otherwise); product = only the product matches'),
  evidence: z.object({
    summary: z.string(), template: z.string().optional(), request: z.string().optional(), response: z.string().optional(), checked_at: iso,
    agent: z.boolean().optional().describe('the version compared is the one the device\'s own agent (osquery, Wazuh) reports installed: a detection, shown as "Detected by the agent", with nothing for the person to look up'),
    agent_row: z.boolean().optional().describe('a product-only match on a software row the device\'s own agent reported with its installed version: Vedette could not compare that version with NVD\'s data, so the page does not ask to add the version'),
    source: z.enum(['snmp', 'agent']).optional().describe('basis version only: the device itself stated the exact version (snmp: its answer to Vedette\'s SNMP read; agent: its own agent\'s OS or package list) and it is inside an affected range with an end, so the finding is confirmed by the version the device reports. Absent for a banner, an OS guess or a version a person typed'),
  }).nullable(),
  first_seen: iso.describe('When Vedette first matched this vulnerability to the device'),
  last_seen: iso.describe('When Vedette last matched it: each re-match (after a change to the device\'s software, and every hour) or scan that still finds it moves it. Not when the device or its software was last seen; known_version.seen_at says when the version was reported'),
  resolved_by: z.string().nullable(),
  resolved_at: iso.nullable(),
  resolution_note: z.string().nullable(),
  accepted_until: z.iso.date().nullable().describe('risk_accepted only: the last day of the acceptance (UTC); the finding reopens by itself after it'),
  history: z.array(z.object({ ts: iso, user: z.string(), action: z.string(), note: z.string().optional() })),
})

export const KevInfo = z.object({
  name: z.string(), vendor: z.string(), product: z.string(), display: z.string(), required_action: z.string(), links: z.array(z.string()),
  date_added: z.string(), due_date: z.string().nullable(), ransomware: z.boolean(), epss: z.number().nullable(), has_template: z.boolean().describe('A safe vulnerability check exists for the CVE: the template pack the scan itself plans with has one (not the nuclei-templates feed flag), so a vulnerability check can confirm or rule it out'),
  source: z.enum(['cisa-kev', 'vulncheck-kev']).optional().describe('Which list the entry is on: texts and the source badge name it; an entry of VulnCheck KEV is never called CISA\'s'),
  published: z.iso.date().nullable().describe('the day the CVE was published (NVD `published`), never the day CISA added it; null when NVD has not answered for it (then it counts as recent: an older CVE is not a finding on a product-only match, and a missing date never closes a finding)'),
})
export const FindingAsset = z.object({
  id: z.string(), name: z.string().describe('The name the Devices page shows: hostname, else vendor and model, else the IP, else the software; never the internal id'),
  hostname: z.string().nullable(), ip: z.string().describe('"—" when the device has no IP address'), kind: AssetKind, display: z.string(),
  approved: z.boolean().describe('false = "Device not added yet": nobody approved the device; its findings offer Add device (approve) and Ignore'),
  ignored: z.boolean().describe('a person ignored the device: its findings are hidden from the other tabs and listed under Ignored, with Restore'),
})
export const Cvss = z.object({
  score: z.number().min(0).max(10).describe('The CVSS base score (0.0 to 10.0, one decimal); its band follows from FIRST\'s table (3.x, 4.0) or NVD\'s v2 table (2.0: Low, Medium, High; no Critical)'),
  version: z.enum(['4.0', '3.1', '3.0', '2.0']).describe('The newest CVSS version NVD lists for the CVE with a usable score and vector (2.0 only when NVD has nothing newer)'),
  source: z.enum(['nvd', 'cna']).describe('nvd = NVD\'s own score ("Primary"); cna = another scorer NVD lists as "Secondary" (the CVE Numbering Authority or CISA\'s ADP), used only when NVD gives none for that version'),
  vector: z.string().min(1).max(200).describe('NVD\'s vector string of the score ("CVSS:3.1/AV:N/AC:L/…"; 2.0: "AV:N/AC:L/Au:N/…"): FIRST asks that a score be shown with its vector, so a score without a valid one is not shown'),
}).describe('#825 (findings INV-22, feeds INV-28): the CVSS base score from the same NVD records feeds already reads (nvd-kev, else nvd-recent). Shown next to the exploited status, never instead of it')
export const FindingRow = Finding.extend({
  urgency: z.number().int().min(1).max(5).describe('Why the finding matters now, most urgent first: 1 under attack here (an intrusion alert on this network named it), 2 exploited in the wild, 3 public exploit available, 4 critical on a device attackers target first, 5 update recommended (no sign of exploitation). Only 1 and 2 are "exploited"'),
  asset: FindingAsset.nullable(), kev: KevInfo.nullable().describe('Read from KEV, not from the project recommendation pack'),
  cvss: Cvss.nullable().describe('null = no CVSS score known: the pages say "No score", never 0'),
  resolution_reason: z.string().nullable().describe('not_affected_version when Vedette closed the finding by itself (a matcher proof, or one of its rules that compares no version); null for a person\'s own action and for open findings. A string, not an enum: a new reason must not break the list'),
  proved_version: z.string().nullable().describe('A finding closed by proof (resolution_reason set): the version or package release the matcher compared to rule it out, as the device row gives it; null when the closure compared none (name only, age, an open platform question, another platform) or it is not closed by Vedette. An entry a person typed closed it only when this equals the entry'),
  software_id: z.string().describe('The device\'s software row the matcher matched the finding on, stored when it opens, touches or closes the finding; "" until the next match reaches an older finding. Never guessed from the product'),
})

export const CodeWarning = z.object({
  line: z.number().int().min(1).describe('The line of the block, 1 for the first'),
  kind: z.enum(['broad_allow', 'new_credential', 'logging_off', 'auth_off', 'protection_off', 'management_exposed']),
  text: z.string().describe('What the line does, in the box\'s own words'),
})
export const CodeStep = z.object({
  title: z.string(), code: z.string(), note: z.string().optional(),
  side_effect: z.string().optional().describe('Side effect that must be stated before the user pastes the command'),
  check: z.array(z.string()).optional().describe('#897 r2, AI config blocks only: the IP addresses the block names that are not the device\'s or a sent firewall\'s (netmasks, wildcards, 0.0.0.0 and :: aside), as written; the page shows "Check these addresses" above the block. Nothing is left out for an address'),
  warnings: z.array(CodeWarning).optional().describe('AI config blocks only: the risky lines as the box read them by the syntax of the device (a broad allow, a new user or credential, logging or sign-in checks off, a protection off, management opened to any address or the internet side); the page marks each line. Nothing is removed for a warning'),
})
export const FirewallGuide = z.object({
  vendor: FirewallVendor, label: z.string(), detected: z.boolean().describe('The user declared a device of this vendor in the inventory'),
  intro: z.string(), steps: z.array(CodeStep),
  alternative: z.object({ title: z.string(), intro: z.string(), steps: z.array(CodeStep) }).optional(),
  verify: z.array(CodeStep), undo: z.array(CodeStep), plain: z.array(z.string()).optional(),
})
export const MitigationPack = z.object({
  cve: z.string(), confirmed_by: z.string(), confirmed_at: iso, drafted_with: z.string(),
  sources: z.array(z.object({ title: z.string(), url: z.string() })),
  patch: z.object({ summary: z.string(), fixed: z.string(), steps: z.array(z.string()), side_effect: z.string(), url: z.string() }),
  workaround: z.object({ summary: z.string(), steps: z.array(z.string()), side_effect: z.string() }),
  firewall: z.array(FirewallGuide), checklist: z.array(z.string()),
})
export const Indicator = z.object({
  kind: z.enum(['file', 'web', 'log', 'process']), title: z.string(), detail: z.string(),
  commands: z.array(z.object({ label: z.string(), code: z.string() })).optional(),
})
export const CompromiseCheck = z.object({ summary: z.string(), indicators: z.array(Indicator), if_found: z.array(z.string()) })
export const GeneralHardening = z.object({
  software: z.string().describe('The software the checks are for, as the page names it'),
  family: z.string().describe('The family the checks are written for ("Linux", "Network device", "General")'),
  checks: CompromiseCheck.nullable().describe('General "Have I been hit?" checks for the software family'),
}).describe('Mitigation INV-8: general compromise checks written by reviewed code, not a recommendation for the CVE: never shown as "Vedette confirmed", never run by Vedette. The generated firewall configs and the admin network field are gone')
export const AiAnswerKey = z.enum(['affected', 'fix', 'workaround', 'urgency'])
  .describe('affected = Am I affected? (yes, no or needs a check, with the evidence: version, who or what confirmed it, a condition from the record); fix = How do I fix it? (the exact fixed release with a direct link); workaround = What if I cannot patch yet? (the workaround with its link, or "none published"); urgency = How urgent? (the status reasons, attack vector, privileges)')
export const AiAnswer = z.object({
  key: AiAnswerKey,
  text: z.string().max(1200).describe('A few short sentences; no heading'),
  links: z.array(z.object({ title: z.string().max(200), url: z.string().regex(/^https?:\/\//) })).max(8).describe('The references the answer rests on, from the brief; http(s) only'),
})
export const AiResult = z.object({
  skill: z.enum(['explain', 'mitigation-config']), ts: iso, model: z.string(),
  profile: z.string().optional().describe('Name of the AI profile that answered'),
  tokens: z.object({ input: z.number(), output: z.number() }),
  paragraphs: z.array(z.string()), steps: z.array(z.string()),
  citations: z.array(z.object({ title: z.string(), url: z.string().optional() })),
  configs: z.array(CodeStep).optional().describe('mitigation-config: config blocks to paste as they are, the device\'s own workaround first, then a rule for each firewall vendor in Devices (nftables when none); `note` says what the change is based on, `side_effect` what it can break. Absent for explain and for answers stored before'),
  no_config_reason: z.string().optional().describe('#897 r1 H1, mitigation-config: why no configuration, or no firewall rule, helps for this finding (the attack is local or needs a user, or no open port serves the vulnerable part), in the AI\'s words; the page shows it where the configuration would be'),
  shortened: z.boolean().optional().describe('A part of the answer was longer than Vedette keeps: a text was cut at the end of a sentence (never in the middle of one) or a config block was left out whole'),
  answers: z.array(AiAnswer).max(4).optional().describe('explain and mitigation-config: the four short answers, in the order of AiAnswerKey, each rephrasing only the CVE brief and the finding, every claim that has a reference with its link; the page gives each its heading. When present, the page shows them instead of paragraphs and steps. Absent for answers stored before'),
})
export const AppliedEntry = z.object({ item: z.string(), ts: iso, user: z.string() })

export const FixedIn = z.object({
  kind: z.enum(['fixed', 'up_to', 'end_listed', 'branches', 'distro', 'feature_update', 'esu']).describe('fixed = the device version is inside a range that ends before `fixed`, and `fixed` is outside every range that applies; up_to = inside a range whose end `fixed` is itself affected (no fixed release named); end_listed = inside a range that ends before `fixed`, but NVD lists releases of `fixed` itself as affected (Junos: "before 20.4", then 20.4R1 … one by one): `fixed` is not a fix, the vendor advisory names it; branches = the version is unknown or unreadable, `branches` lists the fix of each release line; distro = a package of the distribution, whose security updates carry the fix under their own numbers: an agent read it from the device\'s package database (deb, rpm or apk), a person gave its package release (an apk, Debian or RPM release, or any release on a device that runs a Linux distribution), or the version carries a marker such as ubuntu, +deb12, .el9; feature_update = a Windows release NVD does not list for the fix, which only a later release of its line (`branches[0].branch`, from build `fixed`) has: Microsoft no longer updates it, so it needs a feature update; esu = the fixing Windows build `fixed` comes only with Extended Security Updates for `branches[0].branch`'),
  version: z.string().describe("The device's version; for branches empty when it has none, else the text Vedette cannot read"),
  fixed: z.string().describe('The fixed release (fixed), the last affected release (up_to), the upstream fixed release as a reference when NVD names one (distro: the backport may keep the package\'s number below it); empty for branches'),
  branches: z.array(z.object({ branch: z.string().describe('Release line such as 7.4; empty when it cannot be told'), fixed: z.string() })).describe('At most 5, newest first'),
  more: z.number().int().min(0).describe('Release lines with a fix left out of branches'),
  no_fix: z.number().int().min(0).describe('Release lines NVD gives no fixed release for (a range that ends at an affected version)'),
  distro: z.string().describe('"Ubuntu", "Debian" or "Alpine Linux" when the device runs one, empty otherwise. distro: whose security updates to install (empty = the distribution). Other kinds: set only when the software is not known to come from the package database (typed by a person, read by a scan, or an agent row stored before inventory kept the flag); the page adds "if you installed it from the distribution\'s packages, install its security updates instead"'),
  distro_fixed: z.string().describe('Kind distro only: the version of the distribution\'s package that fixes the CVE on the device\'s release (Ubuntu security data, Debian Security Tracker, Alpine Linux security database); `version` is then the device\'s full package version. Empty when the distribution\'s data does not say'),
  distro_release: z.string().describe('The device\'s release with distro_fixed ("24.04", "12", "3.23"); empty otherwise'),
  distro_pro: z.boolean().describe('distro_fixed is in Ubuntu Pro (ESM) only'),
  source_package: z.string().optional().describe('Kind distro with distro_fixed only: the source package the device\'s package was built from, when its version differs from `version` (the two are numbered apart); distro_fixed is then a version of the source package. Absent otherwise'),
  source_version: z.string().optional().describe('With source_package: the installed version of the source package, the one compared with distro_fixed'),
  restart_into: z.string().optional().describe('Kind distro on a Linux kernel only: the installed kernel (package release, at or above distro_fixed) the device runs after a restart, so a restart alone fixes it; absent otherwise'),
  source: z.string().describe('Where the versions come from: "NVD affected versions", "CVE.org affected versions (from the CVE record\'s CNA)" when NVD has none, or with distro_fixed "Ubuntu security data" / "Debian Security Tracker" / "Alpine Linux security database"'),
})
export const KnownVersion = z.object({
  software: z.string().describe('Display name of the software the finding was matched on'),
  version: z.string(),
  source: z.enum(['agent', 'snmp', 'stated', 'scan', 'manual']).describe('Who gave the version: the device\'s agent, its answer to Vedette\'s SNMP read, its own statement (on the network over LLDP, or its answer to the box\'s IPP question), a network scan, or a person on the Devices page'),
  seen_at: iso.nullable().describe('When that source last gave the version: the agent\'s last list, the last scan or SNMP read that returned it, or when a person entered it; null when not known. Not the same as the finding\'s last_seen'),
}).describe('The version the box has for the matched software; the page says it and how a newer one reaches Vedette, never "find which version"')
export const FindingDetail = FindingRow.extend({
  known_version: KnownVersion.nullable().describe('Null when the matched software has no version or its source is not known'),
  suspected_why: z.string().nullable().describe('A suspected finding only: why it is not confirmed and what would confirm it, in words (who stated the version, whether a vulnerability check exists for the CVE and whether the scan reaches the device); null for any other status'),
  fixed_in: FixedIn.nullable().describe('The release that fixes this finding on this device, from the NVD affected versions; null = NVD gives none, the page shows CISA and the vendor advisory only'),
  pack: MitigationPack.nullable().describe('null = no recommendation confirmed by Vedette maintainers yet'),
  compromise: CompromiseCheck.nullable(),
  recheck: z.object({ steps: z.array(z.string()), code: z.string().optional() }),
  ai: z.object({ explain: AiResult.nullable(), config: AiResult.nullable() }),
  ai_available: z.object({ explain: z.boolean(), config: z.boolean() }).describe('Whether an AI profile is assigned and allowed for each job'),
  applied: z.array(AppliedEntry),
  hardening: GeneralHardening.nullable().describe('null when the confirmed pack has its own compromise signs, or mitigation is off'),
})
export const PlatformAnswer = z.object({
  is: z.string().max(100).optional().describe('The system the software line runs on ("Alpine Linux 3.23")'),
  not: z.array(z.string().max(20)).max(16).optional().describe('The systems it does not run on: the answer "Another system" (platform ids: "alpine", "linux", "windows")'),
}).describe('What an answer says of the line\'s system: PATCH /inventory/devices/{asset_id}/software/{software_id} {platform} with it (inventory INV-60), a correction of the line, never of the device\'s OS')
export const AnswerOutcome = z.enum(['affected', 'not_affected', 'package', 'version', 'unknown'])
export const UncheckedAnswer = z.object({
  label: z.string().describe('The button: "Alpine Linux 3.23", "Another system", "Enter the package release"'),
  platform: PlatformAnswer.optional().describe('One click: the line\'s system, PATCH /inventory/devices/{asset_id}/software/{software_id} {platform: this}. An answer never sets the device\'s OS'),
  ask: z.array(z.enum(['pkg_version'])).optional().describe('What the person types: pkg_version → PATCH /inventory/devices/{asset_id}/software/{software_id} {pkg_version} (the bare release or the line `apk info -e -v openssh-server` prints, "openssh-server-10.2_p1-r1")'),
  outcome: AnswerOutcome.optional().describe('What Vedette decides once this answer is given, computed before the click: affected (a finding opens), not_affected (the question closes, no finding), package (it then asks the package release), version (it then asks the version), unknown (the question stays). Absent on a question stored before the outcome was computed'),
  says: z.string().optional().describe('The outcome in words, for the button\'s line'),
  chosen: z.boolean().optional().describe('true: what the box trusts about the line\'s system names this answer (the device\'s OS its agent or SNMP states, a Junos statement, the package database): show it selected; it still takes the person\'s click'),
  evidence: z.string().optional().describe('chosen: what the box read ("The device states JUNOS 15.1R7.9 over SNMP.")'),
})
export const FindingList = z.object({ items: z.array(FindingRow) })

/** FIRST's EPSS probability from which a CVE is "likely to be exploited"; feeds.EPSSLikely on the box. */
export const EPSS_LIKELY = 0.1

/** Home's "Fix first" list and trend (#825): how many items and days the summary carries. */
export const SUMMARY_TOP = 5
export const SUMMARY_DAYS = 30
export const SummaryItem = z.object({
  id: z.string(), cve: z.string(), status: z.enum(['confirmed', 'suspected']).describe('Open findings only'), severity: Severity,
  urgency: z.number().int().min(1).max(5).describe('The finding\'s urgency layer, as FindingRow.urgency'),
  asset: FindingAsset.nullable().describe('null when the device was removed'),
  product: z.string().describe('The product as the findings list names it (the KEV display name, else "<vendor> <product>"; empty when the CVE is on no exploited list)'),
  software: z.string().describe('The device\'s software the exploited-list entry is keyed to, as the finding\'s page names it (e.g. "Windows Server 2025"); empty when not known. Home leads with it and keeps `product` as context'),
  ransomware: z.boolean().describe('The exploited list says ransomware campaigns use it'),
  source: z.enum(['cisa-kev', 'vulncheck-kev']).nullable().describe('Which exploited list names it; null when the CVE is on no list'),
  cvss: Cvss.nullable().describe('null = no score known: "No score", never 0'),
  first_seen: iso,
})
export const HomeSummary = z.object({
  open: z.object({
    total: z.number().int().describe('Open findings (confirmed + suspected): a device runs software a known vulnerability affects'),
    confirmed: z.number().int().describe('Of them, confirmed: by a scan, a person or the version the device itself reports'),
    devices: z.number().int().describe('Devices with at least one open finding'),
    ransomware: z.number().int().describe('Open findings whose CVE ransomware campaigns use'),
  }),
  top: z.array(SummaryItem).max(SUMMARY_TOP).describe('The open findings to fix first: the most urgent layer, then confirmed before suspected, then ransomware, then the highest CVSS (no score last), then the newest'),
  trend: z.array(z.number().int()).length(SUMMARY_DAYS).describe('Open findings at the end of each of the last 30 days of the organization time zone, oldest first; the last is now'),
  devices: z.object({ total: z.number().int().describe('Devices on the Devices page'), pending: z.number().int().describe('Devices waiting for review') }),
  alerts: z.object({ sent: z.number().int(), failed: z.number().int(), days: z.number().int(),
    seen: z.number().int().describe('Failed ones a person marked as seen; `failed` does not hold them'), last_failed_at: iso.nullable().describe('When the newest of `failed` was tried: what POST /notify/history/seen takes as `until`') }).nullable().describe('Alert messages (incidents, vulnerabilities; not approval requests) sent and failed in the last `days` days; a failure resent later with success to the same channel is not counted as failed; null when Notifications is off'),
  incidents: z.object({ open: z.number().int().describe('Open incidents (new or acknowledged)'), urgent: z.number().int().describe('Of them, high or critical and still new: an acknowledged one no longer counts'),
    news_at: iso.nullable().describe('When the newest of `urgent` became one (opened, raised, or made new again); null for none. The menu marks Incidents when it is later than the person\'s last look') }).nullable().describe('null when Notifications is off'),
  unchecked: z.object({ cves: z.number().int().describe('Distinct exploited CVEs in the Findings "could not be checked" list'), devices: z.number().int() }).describe('#910 phase 1'),
  generated_at: iso.describe('When the box computed this summary (it keeps it up to 60 s, and drops it at every finding change)'),
})

// ---------- The findings model: one row per (device, CVE, software line); one status per finding, computed on the server ----------
// Detection (whether and how we know), handling (what was done, by whom, how) and urgency (why it matters now) are three separate
// facts; the status code below is derived from them by one function on the server and rendered by one component in the GUI.

const cve = z.string().regex(/^CVE-\d{4}-\d{4,}$/)
/** The finding vocabulary lives in lib/statusCodes.ts so other contracts import the same lists. */
export const StatusCode = z.enum(FINDING_STATUSES).describe('under_attack = someone on your network sent this exploit and this device is affected (layer 1); exploited = attackers use it in real attacks (layer 2); public_exploit = working exploit code is public (layer 3); critical_edge = critical, no login needed, on a device class attackers target first (layer 4); update_recommended = a known flaw, no sign of exploitation yet (layer 5); patched, mitigated, accepted, not_relevant, false_positive = handled, as the handling resolution says')
export const OpenStatus = z.enum(OPEN_FINDING_STATUSES).describe('The open statuses: OPEN_FINDING_STATUSES[layer - 1]')
export const Resolution = z.enum(FINDING_RESOLUTIONS)
  .describe('patched = the fixed version is installed or the software is gone; mitigated = a workaround is in place, the flaw is still in the software; accepted = a person decided to live with it until a day; not_relevant = it does not apply to this device; false_positive = the match was wrong')
export const Via = z.enum(['person', 'version_moved', 'software_removed', 'distro_fixed', 'scan_clear', 'data_corrected', 'not_installed', 'outside_window', 'shared_research_withdrawn'])
  .describe('How it was handled: person = a person marked it; version_moved = the software moved past the affected version (from_version, to_version); software_removed = the software is gone; distro_fixed = the distribution says the installed package is fixed; scan_clear = a safe check that had matched came back clear; data_corrected = no longer detected while nothing on the device changed (the match was corrected: never patch credit); not_installed = a person said the software is not installed; outside_window = an earlier release closed it when the CVE left the reporting window (older than 12 months, not exploited in the wild: never patch credit); no longer made, and it opens again while the device is still affected; shared_research_withdrawn = only research other Vedette boxes shared found it, and a later shared feed corrected or removed that research (or the feed was switched off); or it rested on a software identification another box shared, which the identity feed withdrew: the CVE is undecided again on the line, never a claim that it is not affected, never patch credit')
export const Verified = z.enum(['no', 'device', 'scan', 'person'])
  .describe('no = not confirmed yet; device = the device itself reports the affected version (agent, SNMP, package list); scan = a safe check confirmed it; person = a person confirmed it')
export const Basis = z.enum(['scan', 'device_version', 'package', 'banner_version', 'statement', 'person'])
  .describe('What the match rests on: scan = a safe check; device_version = a version the device itself reports; package = a distribution package release; banner_version = a version read from a network banner; statement = a version a person typed for the device; person = a person said it is affected')
export const FixKind = z.enum(['update', 'distro_update', 'os_update', 'feature_update', 'restart', 'none_yet', 'end_of_life', 'unknown'])
  .describe('update = install `version` of the software or later; distro_update = install the distribution\'s package release `version` or later; os_update = install the operating system update `ref` (a KB number) or build `version`; feature_update = no update of this release fixes it, move to release `version`; restart = the fixed Linux kernel (package release `version`) is installed but the device still runs an older one: restart the device; none_yet = the vendor has no fix yet (`url` is the advisory); end_of_life = the CVE\'s exploited list states the product at its end of life, so no fix will come: replace it; unknown = no fix data')
export const FixChannel = z.enum(['public', 'ubuntu_pro', 'esu'])
  .describe('Where the fix is published: public = the vendor\'s or the distribution\'s ordinary updates; ubuntu_pro = only Ubuntu Pro (ESM) has the fixed package (`sudo pro attach`, free for personal use on a few machines); esu = the fixing Windows build comes only with Extended Security Updates. A fix of another channel is its own "By fix" group')
export const SeverityBand = z.enum(['critical', 'high', 'medium', 'low', 'none'])
export const DeviceStatusCode = z.enum(DEVICE_STATUSES)
export const QuestionKind = z.enum(['version_needed', 'platform', 'package_release', 'not_comparable', 'no_range_data', 'older_line'])
  .describe('version_needed = the software has no version Vedette can read; platform = the CVE affects only some platforms and nothing says which this is; package_release = the distribution\'s package release decides; not_comparable = the version cannot be compared with the affected ranges; no_range_data = the CVE names the product but gives no versions that decide this one ("Possibly affected: check the version"; versions_listed says whether it lists any); older_line = the vendor names fixes for these CVEs only on newer release lines (fixes) and says nothing about the device\'s line (line): one question for all of them (cve_list)')
export const EventKind = z.enum(['created', 'confirmed', 'unconfirmed', 'handled', 'reopened', 'urgency_changed', 'fix_changed', 'redetected', 'no_longer_detected', 'acceptance_expired', 'held',
  'mitigation_not_seen', 'review_due'])
  .describe('held = the data no longer detects the finding and nothing proves it gone: it stays open (note: why); mitigation_not_seen = a network reading after a person\'s mitigation still reached the flaw (note: what saw it), the finding stays mitigated; review_due = a mitigation\'s review day came, the finding stays mitigated')
/** Most findings one handle request may touch. */
export const MAX_HANDLE = 500
/** How many open questions one bulk answer can name (the rows of one device a person sees at once). */
export const MAX_QUESTIONS = 5000
/** Cards (By device, By fix) or rows (Needs your input, Handled) of one page: the default and the largest. */
export const PAGE_DEFAULT = 20
export const PAGE_MAX = 100
/** Home's "Fix first" list and its trend. */
export const FIRST_TOP = 5
export const TREND_DAYS = 30

export const DeviceRef = z.object({
  id: z.string(),
  name: z.string().describe('The name the Devices page shows; never the internal id'),
  ip: z.string().nullable().describe('null when the device has no IP address'),
  kind: AssetKind,
  added: z.boolean().describe('false = "Not added yet": nobody added this device; its card offers Add device and Ignore'),
  ignored: z.boolean().describe('A person ignored the device: its findings are left out of every list and count except the Ignored devices tab'),
  public: z.object({
    target_id: z.string().describe('The External exposure target (its page: /exposure/<target_id>)'),
    kind: z.enum(['ip', 'domain']),
    parent: z.string().nullable().describe('The domain a discovered name sits under ("under example.com"); null for a target a person added'),
  }).nullable().describe('A public target of External exposure (its id is ext:<target_id>), one device of the lists: its findings are the exploited CVEs External exposure proved there, one per place (port) and CVE; closed and reopened from Findings, kept by External exposure. Never added, ignored or checked by the box. null for a device of the inventory'),
})
export const SoftwareRef = z.object({
  id: z.string().describe('The software line of the device (inventory)'),
  name: z.string().describe('Display name, as on the device page'),
  version: z.string().nullable().describe('The version the match compared'),
})
export const CveSeverity = z.object({
  band: SeverityBand,
  score: z.number().min(0).max(10),
  version: z.enum(['4.0', '3.1', '3.0', '2.0']),
  vector: z.string().min(1).max(200),
}).describe('The CVSS base score of the CVE and its band (the score the catalogue picks for it). Never changes the status. null = "Not scored yet", never 0')
export const Reason = z.object({
  layer: z.number().int().min(1).max(4),
  source: z.string().regex(/^[a-z0-9-]{1,40}$/).describe('The signal source: cisa-kev, msrc, chrome, cisco, fortinet, apple, android, rapid7, gti, nuclei, metasploit, exploit-db, github-poc; ids for an attack seen here (layer 1); cvss for layer 4 (computed)'),
  name: z.string().describe('The source as people name it: "CISA KEV", "Rapid7", "GitHub"'),
  date: z.iso.date().describe('When the source said so (or the box first saw it say so); layer 1: the newest alert; layer 4: since when the rule holds'),
  url: z.url().nullable(),
  detail: z.string().max(120).nullable().describe('A short fact of the signal: "244 stars" for a public exploit, the attacker address for layer 1; null when none'),
  due: z.iso.date().nullable().describe('Layer 2: the day the list asks for the fix (CISA KEV due date); null otherwise'),
}).describe('One urgency layer that applies, with its evidence')
export const Urgency = z.object({
  layer: z.number().int().min(1).max(5).describe('The most urgent layer that applies; the open status is OPEN_FINDING_STATUSES[layer - 1]'),
  since: iso.describe('When the finding entered this layer'),
  reasons: z.array(Reason).describe('Every layer 1 to 4 that applies, most urgent first, each source its own entry; empty for layer 5. The GUI says "not yet in CISA KEV" for a layer 2 without a cisa-kev entry'),
  internet: z.iso.date().nullable().describe('"Reachable from the Internet (seen <date>)": the day an exposure scan last saw the affected service from outside; raises the order inside a layer, never the layer'),
})
export const Verification = z.object({
  verified: Verified,
  basis: Basis,
  by: z.string().nullable().describe('verified person: who confirmed it, or whose entered version confirmed it (entered)'),
  entered: z.boolean().optional().describe('verified person: true when Vedette confirmed it because the version that person entered is affected, not a Confirm the person pressed ("Confirmed: the version <user> entered")'),
  at: iso.nullable().describe('When it was confirmed; null while not confirmed'),
  read_by_ai: z.boolean().optional().describe('The affected versions were read by AI, from the CVE\'s own text or the maker\'s page it names, where NVD and the CVE record give none (range origin reading): rows and the finding page show the chip "Read by AI". Absent otherwise'),
}).describe('The second line under the status: "Confirmed by a safe check", "Confirmed: the device reports this version", "Confirmed by <user>", "Confirmed: the version <user> entered", "Not confirmed yet: based on a scan banner"')
export const MitigationSeen = z.object({
  at: iso.describe('When the reading was taken: the newest one after the mark'),
  what: z.string().max(300).describe('What reached the flaw, in words: "a network scan still saw OpenSSH 9.6p1 answering", "a safe check still found the flaw"'),
}).describe('Mitigation not seen: a network reading newer than the mark still reached the flaw (the service the measure should have closed still answers). The finding stays mitigated: a person decides')
export const Handled = z.object({
  resolution: Resolution,
  via: Via,
  by: z.string().describe('"system" when Vedette handled it; else the person (via version_moved too: a person changed the version they had entered)'),
  at: iso,
  note: z.string().nullable(),
  accepted_until: z.iso.date().nullable().describe('accepted: the last day; the finding reopens by itself after it. null otherwise'),
  from_version: z.string().nullable().describe('via version_moved: the version that was affected'),
  to_version: z.string().nullable().describe('via version_moved: the version now installed'),
  review_at: z.iso.date().nullable().describe('mitigated: the day the measure is due for review (UTC). null otherwise'),
  review_due: z.boolean().describe('mitigated: the review day came; Vedette reminded once and the finding stays mitigated until a person marks it again or reopens it'),
  mitigation_seen: MitigationSeen.nullable().describe('mitigated: a network reading after the mark still reached the flaw; null when none has'),
  watched_ports: z.array(z.number().int().min(1).max(65535)).nullable().describe('mitigated: the TCP ports Vedette checks the measure on, lowest first ("Watching port 443"); [] when the mark names none: any network reading of the software after the mark counts. null for any other handling'),
}).describe('Who and how, from stored fields: "Patched by Vedette: version moved 6.24 → 7.23 (18 Nov)", "Mitigated by <user> (17 Nov): <note>". A mitigation is not a close: the flaw is still there, Vedette keeps checking it and reminds on its review day')
export const Reopened = z.object({
  why: z.enum(['still_detected', 'detected_again', 'acceptance_expired']).describe('still_detected = a person marked it patched and a newer reading still shows the affected version; detected_again = it came back after Vedette closed it; acceptance_expired = the accepted risk reached its last day'),
  at: iso.describe('still_detected, detected_again: the time of the reading; acceptance_expired: when it reopened'),
  by: z.string().nullable().describe('detected_again: the person whose version entry made it detected again (they set the version back); null when a source\'s reading did, and for the other reasons'),
}).describe('An open finding that was handled before: the line that says why it is open again')
export const HeldCause = z.enum(['other_installation', 'conflict_may_cover', 'lost_row', 'row_unread', 'distro_triage', 'record_conflict', 'product_unproved',
  'origin_other_build', 'pre_release_channel', 'line_not_stated', 'scheme_mismatch', 'platform_unknown', 'version_unreadable', 'kind_not_allowed', 'exploited_kind', 'no_proof', 'identity_rule', 'others_named',
  'community_only', 'hardware_unproved', 'distro_unlisted', 'line_after_fix', 'evidence_aged'])
  .describe('Why the closing gate does not prove a finding gone: other_installation = the only statement is about another installation of the product; conflict_may_cover = a statement still says this version may be affected; lost_row, row_unread = a statement about the product could not be read; distro_triage = the distribution is still assessing the CVE for the package; record_conflict = two records disagree; product_unproved = the statement names a product the software is not identified as; origin_other_build = the statement is about another build (the vendor\'s or a distribution\'s); pre_release_channel = the software is a pre-release channel\'s build (beta, dev, canary), which no stated version places in a fixed release; line_not_stated = no statement names this release line; scheme_mismatch = the statement numbers versions differently; platform_unknown = the statement is limited to platforms the device does not state; hardware_unproved = the vendor lists it only on other hardware than the model the device states, which is not proof (on Junos OS, the finding\'s other_hardware says what and why); version_unreadable = the installed version cannot be compared; kind_not_allowed, exploited_kind = the source cannot state this kind of proof (for an exploited CVE); no_proof = no statement says this version is not affected; identity_rule = only a naming rule says the CVE is about another product; others_named = the affected list of a vendor-wide exploited-list entry names only other products of the vendor, which does not prove this one unaffected (the held event names them); community_only = only research other Vedette boxes shared says this version is not affected, which never closes a finding: a person decides; distro_unlisted = the distribution\'s fresh security data lists the CVE for no build of the device\'s release, so Vedette no longer matches it, which is no proof; line_after_fix = the version is later than every version the CVE lists as affected and a fix is known, so Vedette no longer matches it, which is no proof; evidence_aged = the latest evidence that the CVE is exploited is more than ten years old, so Vedette no longer matches it, which is no proof. A person closes a finding held by one of the last three: no later data decides it')
export const Held = z.object({
  cause: HeldCause,
  at: iso.describe('When it was held, or its cause or note last changed'),
  note: z.string().max(500).nullable().describe('What changed and what the data states, when the cause alone does not say it: after an update, "The device now runs FRRouting 10.5.7, past 10.5.6, the release the CVE record states fixes the 10.5 line (Vedette found 10.5.3 affected). The record lists one range per release line, not every affected release …"; the products a record names only (others_named); the hardware a vendor lists (hardware_unproved). null when none'),
  version: z.string().max(200).nullable().describe('The version the device runs now, when it moved since the finding was found: the page offers to confirm the finding patched. null otherwise'),
}).describe('An open finding the data no longer detects that nothing proves gone: Vedette keeps it open (only a stated fix or a person closes it) and says why')
export const Fix = z.object({
  key: z.string().min(1).max(400).describe('The "By fix" group (the same key on every device the same fix applies to); opaque'),
  kind: FixKind,
  product: z.string().describe('The product the fix is for, as people name it ("OpenSSH")'),
  version: z.string().nullable().describe('update, distro_update, feature_update: the version or release to install; os_update: the build when known; restart: the installed kernel\'s package release the device runs after the restart'),
  ref: z.string().nullable().describe('os_update: the KB number; none_yet: the advisory id when known'),
  channel: FixChannel,
  url: z.url().nullable().describe('The vendor advisory or release notes'),
})
export const OtherHardware = z.object({
  vendor: z.string().max(200).describe('Who lists the CVE: the product\'s vendor ("Juniper"); "" when the catalogue names none'),
  listed: z.array(z.string().max(200)).min(1).max(32).describe('The hardware the vendor\'s own CVE record lists the CVE on ("SRX Series", "MX Series"), as the record names it'),
  model: z.string().max(200).describe('The model the device states ("EX4200-48T")'),
  kept: z.enum(['shared_hardware', 'nvd_may_cover', 'exploited', 'exploit_signal', 'hybrid_model', 'unverified', 'same_series', 'nvd_unread']).describe('Why Vedette keeps the finding open, the first that holds. The device may be affected: shared_hardware = a line listed shares the model\'s hardware (EX4600 and EX4650 with QFX5100 and QFX5120, EX9200 and EX9250 with MX line cards), so a flaw listed for it may be in this device; nvd_may_cover = NVD lists this version as affected on every device or on hardware this model may be (these two come first and are never offered to close, whatever the exploitation: the status says it); exploited = the CVE is on an exploited list or the finding is exploited or under attack here (one finding at a time, never in bulk); exploit_signal = a public exploit or another exploitation signal names the CVE, or the finding has a public exploit since its note was written (one at a time). The model alone keeps it open: hybrid_model = the model\'s line is built on another line\'s hardware, so Vedette does not rule hardware out by its name (one at a time); unverified = Vedette takes a model as proof only from a recent SNMP answer of one chassis that also states this OS version, and this one is not (a network announcement such as LLDP, an older answer, a Virtual Chassis or stack, an OS a person set); same_series = some hardware listed has the model\'s letters ("EX4100 Series" for an EX4200-48T), which Vedette does not tell apart by name; nvd_unread = NVD\'s rows of this version were read before Vedette kept their hardware, and the next full read of NVD decides. Only unverified, same_series and nvd_unread are offered in bulk, and never on a finding exploited, under attack or with a public exploit'),
}).describe('The vendor\'s own CVE record lists the CVE for the device\'s operating system (Junos OS) only on other hardware than the model the device states. Vedette keeps the finding open (kept) and offers a person "Not relevant" with this evidence: a person\'s handling, never a proof')
export const CveRow = z.object({
  id: z.string().describe('The finding'),
  cve,
  status: StatusCode,
  severity: CveSeverity.nullable(),
  verified: Verified,
  safe_check: z.boolean().describe('A safe check exists for the CVE and can reach the device: a vulnerability check of the device can confirm it, rule it out, or see whether a fix holds'),
  urgency: Urgency.describe('The same urgency and reasons as the finding\'s View: the reasons line under the status'),
  verification: Verification.describe('The same verification as the finding\'s View: the confirmation line under the status'),
  held: Held.nullable().describe('The same as the finding\'s View: the held line under the status'),
  ai: z.boolean().describe('The finding rests on the AI\'s reading of the vendor\'s statement (range origin ai_read): its View carries ai_check with the reading, and the list marks it "Found by your AI" with the source and "Not right?". Not set for an AI proposal a person confirmed'),
  community: z.boolean().describe('The reading behind this finding was shared by other Vedette boxes (research mode community), not made by this box\'s own AI; ai is true too. The list marks it "From the community" instead of "Found by your AI", with the source and "Not right?"'),
  other_hardware: OtherHardware.nullable().describe('The same as the finding\'s View: the vendor lists the CVE only on other hardware than the device\'s model. The device\'s list offers "Not relevant" for all such findings at once, but for an exploited CVE (kept exploited), one at a time. null otherwise and once handled'),
  ransomware: z.boolean().describe('The exploited list says ransomware campaigns use the CVE (KevInfo.ransomware): the row carries the Ransomware tag, on a device or a public target alike'),
  rest_fix: Fix.nullable().describe('The CVE\'s own fix when the step it is listed under names a release not known to fix it (part of the step\'s rest): the row says its own fix instead ("fixed in 15.1R7-S7", "no fixed release named"): the vendor\'s data says nothing of the step\'s release for it, so it is not known to be fixed by it. null when the step\'s release fixes it'),
  older: z.boolean().describe('An older CVE with no evidence of exploitation: published more than 12 months ago (outside the reporting window by its age) and rated at a status that needs no evidence (critical_edge or update_recommended). The row carries the "Older CVE" tag (the rows are ranked by their evidence of exploitation first, then their age); it says nothing about how the finding was found. Computed by the server from the CVE\'s publication day and the finding\'s status'),
  epss: z.number().min(0).max(1).nullable().describe('FIRST\'s EPSS score of the CVE; null when none. Orders the rows of one status: the highest first (none last)'),
  published: z.iso.date().nullable().describe('The day NVD published the CVE (YYYY-MM-DD); null when not known. After EPSS, the newer CVE comes first. Rows are ordered by status, then epss, then published, then severity, then the CVE id, on the server and wherever the page puts several blocks\' rows together'),
}).describe('One CVE of a list, a link to its finding, with the status lines its finding\'s page shows')
export const StepRest = z.object({
  fix: Fix.describe('Their own fix: another release, a fixed release not named (unknown), no fix yet, the upstream release of a distribution\'s package, or a package only a subscription carries'),
  findings: z.number().int().min(1).describe('How many of the step\'s findings the list shows need it'),
}).describe('Findings of a step whose release is not known to fix them. Every software line of a device is in one step; what that step\'s release does not fix is said on its row, never as another step')
export const SeverityCounts = z.object({
  critical: z.number().int().min(0), high: z.number().int().min(0), medium: z.number().int().min(0), low: z.number().int().min(0),
  none: z.number().int().min(0), unscored: z.number().int().min(0).describe('No CVSS score yet'),
}).describe('Findings by severity band: "2 Critical · 18 High · 5 Medium"')
export const StatusCounts = z.object({
  under_attack: z.number().int().min(0), exploited: z.number().int().min(0), public_exploit: z.number().int().min(0),
  critical_edge: z.number().int().min(0), update_recommended: z.number().int().min(0),
}).describe('Open findings by status')
export const DevicePairs = z.object({
  named: z.number().int().min(0).describe('CVEs the vulnerability data relates to the device\'s software (a pair of a software line and a CVE, as the last full match pass stored it)'),
  undecided: z.number().int().min(0).describe('Of them, CVEs with a line still undecided (a possible CVE, a pair the match leaves with nothing and its cause, or a "not affected" the closing gate does not prove); never an affected count: the findings list says that'),
  outside_window: z.number().int().min(0).describe('CVEs older than the reporting window on every line: checked for an affected version only, asked nothing. The rest of named (named - undecided - outside_window) are decided'),
  causes: z.array(z.object({ cause: z.string().max(64).describe('A cause of Coverage.possible'), count: z.number().int().min(0) })).max(3).describe('The three causes most undecided CVEs have, the most first'),
  as_of: z.iso.datetime().describe('When the last full match pass counted the device (a match of one device stores no pair state, so the counts are those of that pass)'),
}).describe('What the vulnerability data says of one device\'s software')
export const DeviceCheck = z.object({
  state: z.enum(['checking', 'checked', 'cannot_check', 'waiting_data']).describe('checking = its match has not finished (an event waits, or it has never been checked); checked = matched, with or without findings; cannot_check = matched and nothing has a version to match; waiting_data = the vulnerability data has not loaded once yet (missing_data names what is awaited). The only source of the badge: late and muted never change it'),
  checked_at: z.iso.datetime().nullable().describe('When the device was last matched; null = never'),
  late: z.boolean().describe('Checking for longer than two passes: "Check is late"'),
  muted: z.boolean().describe('cannot_check only: a person hid the marker and the Home count; clears itself when a version or software line arrives'),
  reason: z.enum(['version_unknown', 'nothing_known', 'not_matched']).nullable().describe('cannot_check only: version_unknown = maker and model or a product is known, only the version is missing (amber); not_matched = a version is known (every software line has one, or with no line the OS the device or a person states), but no entry of the vulnerability data names that product (amber); nothing_known = nothing is known about what runs on it (grey)'),
  missing_data: z.array(z.string()).optional().describe('Feed ids behind the state: waiting_data = the vulnerability sources still being loaded for the first time; checked = sources the box gave up on (failing or silent too long), the device was checked without them, and the feeds of its distribution ("ubuntu-osv") whose data for its packages has not arrived yet: those packages wait, undecided, and are decided when it does; empty otherwise'),
  pairs: DevicePairs.optional().describe('The device page only (absent in the lists, and for a device no match pass counted yet): what the vulnerability data says of its software'),
}).describe('Where one device stands: derived when read from the last check time and the match queue, not stored as an outcome. The Devices list, the device page and Home read the same value')
export const FirstMatchCheck = z.object({
  line: z.string().max(400).describe('The line as the device states it ("Grandstream Desk Phone Firmware")'),
  version: z.string().max(200).describe('Its version'),
  state: z.enum(['waiting', 'asking', 'failed', 'linked', 'compared', 'unknown', 'not_in_dictionary', 'already_linked']).describe('waiting = the AI will be asked once (only while an AI profile can run the automatic reading); asking = a call about it runs now; failed = its last call gave nothing Vedette could keep (why says what; next_at, wait and final say when it is asked again); linked = the AI\'s NVD product name is in NVD\'s CPE dictionary and is kept for the product: every line of it is compared under that name too (only opens findings, labelled as the AI\'s, undone by Not this product); compared = the AI named a name Vedette already compared the line under; unknown = the AI named no product; not_in_dictionary = NVD\'s CPE dictionary has no product of the name the AI gave, so nothing was kept; already_linked = the AI linked this version to the name in said, but an earlier check already linked the product to the name in name, which stays: a later answer never replaces or closes what the first link opened'),
  name: z.string().max(301).nullable().describe('linked, compared, already_linked: the NVD name kept (vendor:product as a CPE writes them); null otherwise'),
  said: z.string().max(301).nullable().describe('not_in_dictionary, already_linked: the name the AI gave; null otherwise'),
  cves: z.array(z.object({
    cve,
    state: z.enum(['listed', 'not_held', 'other_product']).describe('listed = the catalogue holds it and its record names the product: Vedette\'s normal check compares the version with its ranges; not_held = the catalogue does not hold it (yet); other_product = its record names other products only, so it was dropped'),
  })).max(20).describe('The CVEs the AI named for this version, with what Vedette made of each; the AI never opens a finding itself'),
  at: z.iso.datetime().nullable().describe('When the AI answered; null while it has not'),
  why: z.enum(['request_refused', 'bad_format', 'answer_unusable', 'hook_refused', 'hooks_late', 'repeat_limit', 'ai_failed']).nullable().describe('failed only: what went wrong with the last call. request_refused = the AI provider refused the request Vedette sent (the AI gave no answer); bad_format = the answer was not in the format Vedette asked for; answer_unusable = the answer was cut off, over a limit, declined by the model, not kept or lost; hook_refused = a hook in Settings, AI stopped the question; hooks_late = the hooks did not finish in time; repeat_limit = Vedette\'s own repeat limit stopped the call and nothing was sent; ai_failed = the provider did not answer in time or failed. null otherwise'),
  wait: z.enum(['provider_held', 'reads_used', 'share_used', 'budget_paused']).nullable().describe('waiting or failed: what holds the next call now, the one that ends last. provider_held = the AI provider refused a background call before it answered, so they wait until next_at; reads_used = today\'s automatic AI reads are all used, back at next_at; share_used = the reads set aside today for identifying products are used, back at next_at; budget_paused = this month\'s AI budget holds background jobs (no time, and it wins over any other wait). null when nothing holds it but its own wait after a failure'),
  next_at: z.iso.datetime().nullable().describe('waiting or failed: the earliest time Vedette asks again, the later of its own wait after a failure and wait\'s end. null when it asks at its next pass, when wait has no time, or when final'),
  final: z.boolean().describe('failed only: Vedette does not ask again by itself. request_refused and bad_format are asked once more after the next Vedette update; request_refused also when an administrator saves the AI profile the Explain findings task runs on or routes the task; any failure when an administrator routes the task to another AI profile'),
}).describe('The one AI check of a product and version line a device states whose first match found no CVE: asked once per product and release line, shared by every device with the same pair (a device that joins a line reads the state of that one question, whichever device it was asked for), never again for a feed update')
export const DeviceStatus = z.object({
  code: DeviceStatusCode,
  count: z.number().int().min(0).describe('checking, cannot_check: 0 (no count). An open status: open findings of the device at that status ("2 exploited"; one CVE on two software lines is two findings); possible: the possible CVEs of the device (CVEs Vedette cannot decide), those reported only for an older build included'),
  older_build: z.number().int().min(1).optional().describe('possible: how many of count are reported only for an older build ("3 possible · 2 older build"); absent when none'),
}).nullable().describe('The device badge: the most urgent open status of its findings with a count, else possible when only possible CVEs wait, else null. A link to the device\'s findings with that status. The Devices list, the device page and Home show the same value')
export const FixBlock = z.object({
  fix: Fix,
  software: SoftwareRef.nullable().describe('The software line the fix is for; null only for a safe-check finding on a device with no row for that product'),
  status: OpenStatus.describe('The most urgent status inside the block'),
  cause: cve.describe('The CVE that gives the block its status'),
  severity: SeverityCounts,
  findings: z.array(CveRow).min(1).describe('Every open finding of the block: the most urgent status first, then the highest EPSS (none last), then the newer CVE, then the most severe (no score last), then the CVE id. cause is the first'),
  ai_found: z.number().int().min(0).describe('How many of its findings the AI found (CveRow.ai): the block says "Found by your AI" without opening it'),
  community_found: z.number().int().min(0).describe('How many of ai_found rest on research other Vedette boxes shared (CveRow.community): the block says "N found by your AI" for the rest and "From the community" for these'),
  read_by_ai: z.number().int().min(0).optional().describe('How many of its findings rest on affected versions read by AI (CveRow.verification.read_by_ai): the block says so without opening it. Absent when none'),
  older: z.number().int().min(0).describe('How many of its findings are older CVEs (CveRow.older): the block says "N of these are older CVEs, published before <day>" without opening it'),
  rest: z.array(StepRest).describe('What the block\'s release is not known to fix among its findings, the most findings first (their rows carry rest_fix). Empty when it fixes all'),
  line_change: z.boolean().describe('The block\'s release is on another release line than the device runs (Junos OS 15.1 → 23.2): the row says to check the device can run it, else protect it another way or plan to replace it'),
  cause_rest: z.boolean().describe('cause is part of rest: the block is as urgent as its most urgent finding (an exploited CVE with no fix yet is never buried), and its release does not fix that CVE, which the row says'),
}).describe('The one step of one software line on one device: "Update OpenSSH 10.2p1 → 10.6: fixes 25 CVEs"; "No fix known yet" when fix.kind is none_yet')
export const DeviceCard = z.object({
  device: DeviceRef,
  status: DeviceStatus,
  counts: StatusCounts,
  findings: z.number().int().min(1).describe('Open findings of the device'),
  cves: z.number().int().min(1).describe('Distinct CVEs among them (a CVE on two software lines is two findings, one CVE)'),
  blocks: z.array(FixBlock).min(1).describe('The most urgent first, then the most findings'),
})
export const DeviceCards = z.object({
  items: z.array(DeviceCard),
  total: z.number().int().min(0).describe('Devices that match, every page'),
  findings: z.number().int().min(0).describe('Open findings of those devices, every page: equals the sum over By fix and Overview.open.findings for the same filter'),
  stale: z.boolean().optional().describe('The findings or the feeds changed since this answer was computed and a newer one is being computed in the background: ask again in a few seconds. Absent: current'),
})
export const FixDevice = z.object({
  device: DeviceRef,
  software: SoftwareRef.nullable(),
  status: OpenStatus,
  severity: SeverityCounts,
  findings: z.number().int().min(1),
  rest: z.array(StepRest).describe('What the card\'s release is not known to fix among this device\'s findings of the card, the most findings first. Empty when it fixes all'),
  line_change: z.boolean().describe('The card\'s release is on another release line than this device runs'),
})
export const FixCard = z.object({
  fix: Fix,
  status: OpenStatus.describe('The most urgent status inside the card'),
  cause: cve,
  cause_rest: z.boolean().describe('cause is part of a device\'s rest: the card\'s release does not fix the CVE that makes it this urgent, which the row says'),
  devices: z.number().int().min(1),
  findings: z.number().int().min(1),
  severity: SeverityCounts,
  ai_found: z.number().int().min(0).describe('How many of its findings the AI found (CveRow.ai), on every device'),
  community_found: z.number().int().min(0).describe('How many of ai_found rest on research other Vedette boxes shared (CveRow.community), on every device'),
  read_by_ai: z.number().int().min(0).optional().describe('How many of its findings rest on affected versions read by AI, on every device. Absent when none'),
  older: z.number().int().min(0).describe('How many of its findings are older CVEs (CveRow.older), on every device'),
  items: z.array(FixDevice).min(1).describe('Every device the fix applies to, the most urgent first. A device\'s CVEs: its card in GET /findings/devices?device=<id> (the block with the same fix key)'),
}).describe('One fix across devices: "Update OpenSSH to 10.6: 3 devices, 61 findings"')
export const FixCards = z.object({
  items: z.array(FixCard),
  total: z.number().int().min(0).describe('Fixes that match, every page'),
  findings: z.number().int().min(0).describe('Open findings of those fixes, every page'),
  stale: z.boolean().optional().describe('The findings or the feeds changed since this answer was computed and a newer one is being computed in the background: ask again in a few seconds. Absent: current'),
})
export const InputUnchecked = z.object({
  kind: z.literal('device_unchecked'),
  id: z.string().describe('The item'),
  device: DeviceRef,
}).describe('A device a person added that Vedette cannot check (an entry of a device card): it knows no software, firmware or OS the device runs, so no finding can appear for it. Answered by saying what runs there: its firmware version (POST /inventory/devices/{id}/software), SNMP read access (Sources), or an agent')
export const InputUnconfirmed = z.object({
  kind: z.literal('unconfirmed'),
  id: z.string().describe('The finding'),
  cve,
  device: DeviceRef,
  software: SoftwareRef.nullable(),
  status: z.enum(['under_attack', 'exploited', 'public_exploit', 'critical_edge']).describe('Only layers 1 to 4 ask for confirmation; update_recommended never does'),
  severity: CveSeverity.nullable(),
  basis: Basis,
  safe_check: z.boolean().describe('A safe check exists for the CVE and can reach the device: "Run the safe check" (POST /scans/runs) comes first'),
}).describe('An urgent finding not confirmed yet: Run the safe check, Confirm vulnerability (POST /findings/{id}/verify) or Not affected (POST /findings/handle)')
export const InputQuestion = z.object({
  kind: z.literal('question'),
  id: z.string().describe('The question'),
  question: QuestionKind,
  device: DeviceRef,
  software: SoftwareRef.nullable(),
  cve: cve.nullable().describe('The CVE the question is about; null when it decides several (version_needed, not_comparable)'),
  cves: z.number().int().min(1).describe('CVEs that wait on the answer'),
  asked_at: iso,
  url: z.url().nullable().describe('The advisory to read'),
  command: z.string().nullable().describe('What prints the answer on the device ("apk info -e -v openssh-server"); null when none'),
  choices: z.array(UncheckedAnswer).describe('platform, package_release, and not_comparable of attribute platform: the answers, each an inventory correction of the line with what it decides; empty for the other kinds (version_needed, not_comparable: type the version on the software line; no_range_data, older_line: POST /findings/questions/{id}/answer)'),
  cve_list: z.array(cve).describe('older_line, version_needed: the CVEs that wait on the answer; empty when the question is about one CVE (cve)'),
  fixes: z.array(z.string()).describe('older_line: the newest release the vendor names as fixed on each newer line, oldest line first ("7.3.2-86009 Update 5"); empty for the other kinds'),
  line: z.string().nullable().describe('older_line: the release line the device runs ("7.2.1"); null for the other kinds'),
  versions_listed: z.boolean().describe('no_range_data: true when the CVE lists affected versions of the software but none that decides this one (only exact releases, or no end); false when it lists none. false for the other kinds'),
  attribute: z.enum(['edition', 'architecture', 'platform', 'unlisted_line']).nullable().describe('not_comparable: the build attribute NVD pins that decides the CVE and Vedette could not derive from what it knows (edition: ESR or the normal release; architecture: the 64-bit or 32-bit build; platform: the system the build is for), or unlisted_line: the edition of a Mozilla build is known and the CVE\'s rows do not name its line (an ESR line no ESR row lists, or the normal release when the rows name the ESR alone), so whether that line is affected is unknown. The question asks for it, not for the version, and is answered per CVE (POST /findings/questions/{id}/answer). null when the version is what cannot be compared, and for the other kinds'),
}).describe('What Vedette cannot decide without a person')
export const InputSoftwareGroup = z.object({
  kind: z.literal('software_group'),
  id: z.string().describe('"sw:<software line id>"'),
  software: SoftwareRef.nullable(),
  cves: z.number().int().min(1).describe('CVEs that wait on this software line, each counted once'),
  questions: z.array(InputQuestion).min(1).describe('The line\'s questions, one per (CVE, kind): the one whose action fixes the most first (version_needed, not_comparable, platform, package_release, older_line, no_range_data), then by CVEs waiting. The version or edition a person enters lives on the line, so one entry fixes every CVE of it at the next match; each CVE\'s Affected / Not affected is its own question'),
}).describe('One software line of a device inside its card: "Thunderbird 115.9.0: 196 CVEs waiting" with its one action; the per-CVE detail is behind a click')
export const InputItem = z.discriminatedUnion('kind', [
  z.object({
    kind: z.literal('device_not_added'),
    id: z.string().describe('The item: "device:<device id>"'),
    device: DeviceRef,
    status: DeviceStatus,
    findings: z.number().int().min(1),
  }).describe('A device nobody added has open findings: Add device (POST /inventory/devices/{id}/approve) or Ignore (POST /inventory/devices/{id}/ignore)'),
  z.object({
    kind: z.literal('devices_not_added'),
    id: z.literal('devices_not_added').describe('The item'),
    count: z.number().int().min(1).describe('Devices in the Devices list\'s To review that have no open finding'),
  }).describe('One card for every device nobody added yet that has no open finding, after the unconfirmed findings and the questions; it counts as one item. Review opens the Devices list\'s To review (/devices?tab=review), where each is added or ignored. Not in a queue read for one device or by a search'),
  z.object({
    kind: z.literal('device_needs'),
    id: z.string().describe('The card: "needs:<device id>"'),
    device: DeviceRef,
    entries: z.array(z.discriminatedUnion('kind', [InputUnchecked, InputUnconfirmed, InputSoftwareGroup])).min(1).describe('What Vedette needs to know about the device: what runs there (device_unchecked), urgent findings not confirmed yet (unconfirmed), then its software lines by CVEs waiting (software_group)'),
  }).describe('One card per added device: everything Vedette needs from a person about it, the questions grouped by software line. Ignore for the whole device: POST /findings/questions/ignore'),
])
export const CheckSource = z.object({
  url: z.string(), title: z.string().optional(), status: z.enum(['ok', 'failed', 'skipped']), note: z.string().optional().describe('Why it was not read'),
  cited: z.boolean().optional().describe('The verdict\'s quote is from this page'),
}).describe('One reference page a check read or tried to')
export const AiResearchStep = z.object({
  layer: z.enum(['quick', 'strong']).describe('quick: the research job\'s first profile; strong: its second profile, which the quick answer escalated to (or the only layer in thorough mode)'),
  model: z.string(), profile: z.string(),
  web: z.enum(['none', 'provider', 'box']).describe('none: the digest and the excerpts the box cut from the pages it read, no tools; provider: the AI provider\'s own web search and page fetch (the queries went to the provider); box: the box fetched the pages the AI named itself, public addresses only, no search'),
  excerpt_chars: z.number().int().min(0).describe('Characters of excerpts the call carried'),
  tokens_in: z.number().int().min(0), tokens_out: z.number().int().min(0),
  searches: z.number().int().min(0).describe('Web searches the provider ran'),
  pages: z.array(z.string()).max(20).describe('The pages the layer read'),
  verdict: z.string().describe('The layer\'s own answer: affected, not_affected, unsure, or "" when it gave none'),
  confidence: z.string().describe('The layer\'s own confidence: high, medium, low, or ""'),
  quote_check: z.string().describe('Where the box found the layer\'s quote (QuoteCheck), or "" when it gave no answer'),
  error: z.string().optional().describe('Why the layer gave no answer, in the box\'s words'),
  refused: z.array(z.string()).max(20).optional().describe('Addresses the AI asked the box to open that were not in the data for this job (the CVE record, its references, the excerpts, or a link on a page read from them): not opened'),
}).describe('One layer of a research: how it ran, what it read, what it answered, its tokens (never money)')
export const AiResearch = z.object({
  layer: z.enum(['quick', 'strong']).describe('The layer whose answer stands'),
  quote_check: z.enum(['tool', 'digest', 'live', 'not_found', 'none', 'person']).describe('Where the box found the quote: tool (in text the AI\'s tools returned), digest (in what the box read itself: a reference page it fetched, then the reading\'s host is that page, else the CVE record, then the host is null and the quote reads "found in the CVE record", never the page the AI cited), live (on the box\'s own fetch of the cited page), not_found (nowhere: it decides nothing), none (no quote), person (a reading from the shared research feed whose quote the feed\'s maintainer read on the page by eye, a page no program can read)'),
  tokens: z.number().int().min(0).describe('Tokens of every layer of the research'),
  detail: z.object({
    mode: z.string().describe('economy, balanced, thorough, or deeper (kept on older records: a person asked the strong layer); community: read from the shared research feed of other boxes, labelled "From the community"'),
    verdict: z.string().describe('The AI\'s own answer before the box\'s checks of the reading'),
    confidence: z.string().describe('The AI\'s own confidence: high, medium or low'),
    basis: z.string().describe('stated: the page states it for this product; inferred: from a product sharing its code'),
    fixed_in: z.string(), trap: z.string().describe('The trap of the checklist the AI says it checked'),
    note: z.string().describe('What the research could not do ("" when nothing): escalation needs a second AI profile'),
    steps: z.array(AiResearchStep),
    reader: z.number().int().min(0).describe('The research version: 2 reads the box\'s excerpts first and the web only as a fallback; 3 also reads http references as https and keeps a record the vendor wrote off the web; a line read by an older version is researched again once'),
    fallback: z.boolean().describe('A call with web tools ran: the excerpts named nothing and the record has no rows by the vendor, or the answer was unsure and no vendor page was read'),
    fetch: z.object({
      pages: z.number().int().min(0).describe('Reference pages the box read for the research'),
      bytes: z.number().int().min(0).describe('Their bytes as received'),
      excerpt_chars: z.number().int().min(0).describe('Characters of excerpts the box cut from them'),
    }),
    released_after_fix: z.object({
      line: z.string().describe('The installed release train as the release sentence names it ("9")'),
      released: z.string().describe('The earliest day the release sentence\'s date allows (YYYY-MM-DD)'),
      published: z.string().describe('The day the CVE was published (YYYY-MM-DD)'),
      after: z.string().describe('The latest of the publication day, the dates the vendor\'s statement gives and the fix\'s day (YYYY-MM-DD): the line was first released after it'),
      fix: z.string().describe('The fixed or last affected release the vendor\'s statement names'),
      quote: z.string().describe('The sentence that dates the line\'s first release, as the box found it word for word'),
      url: z.string().describe('Its page; "" when it is from the CVE record or a reference page the box read'),
      host: z.string(),
      quote_check: z.enum(['tool', 'digest', 'live']).describe('Where the box found the release sentence'),
      fix_day: z.string().optional().describe('An exploited CVE only: the latest day the sentence dating the vendor\'s fix allows (YYYY-MM-DD)'),
      fix_quote: z.string().optional().describe('An exploited CVE only: the sentence dating the vendor\'s fix, naming the fixed release or the CVE, as the box found it word for word'),
      fix_url: z.string().optional().describe('Its page; "" when it is from the CVE record or a reference page the box read'),
      fix_host: z.string().optional(),
      fix_check: z.enum(['tool', 'digest', 'live']).optional().describe('Where the box found the sentence dating the fix'),
    }).optional().describe('Present when the "not affected" rests on a line the vendor\'s list leaves out being first released after this CVE was published, on a later line than every release the list names, and, for an exploited CVE, after the day a found sentence dates the vendor\'s fix: the box checked the vendor\'s quote, the dated sentences and the dates; a proposal a person confirms'),
    community: z.object({
      contributors: z.number().int().min(1).describe('How many other Vedette boxes had shared this research at the time this box read it (the feed\'s count; shown, never weighed)'),
      vendor_domain: z.boolean().describe('The quote is on a page of a registrable domain the product vendor\'s own CNA gives in the CVE Program\'s list, as this box computed it (never the feed\'s word); false for a quote from the CVE record, from another site, or when the list could not be read'),
    }).optional().describe('Present only on a reading of the shared research feed (mode community): who shared it and where its quote is'),
  }),
}).describe('How the customer\'s AI researched a CVE Vedette cannot decide for one release line, shared by every device and version on the line')
export const AiReading = z.object({
  status: z.enum(['affected', 'fixed', 'not_affected', 'unsure']).describe('What the AI read the vendor states for the release line: affected, fixed (in fixed_in), not affected, or unsure'),
  line: z.string().describe('The release line the reading is keyed by (the product\'s scheme line, else the version)'),
  stated_line: z.string().nullable().describe('The release line as the AI wrote it; it extends the reading to other versions of that line only when the quote names it'),
  introduced: z.string().nullable().describe('The first affected release; null unless the quote names it'),
  fixed_in: z.string().nullable().describe('The release that fixes it; null unless the quote names it (only then is it the finding\'s fix)'),
  last_affected: z.string().nullable().describe('The last affected release; null unless the quote names it'),
  host: z.string().nullable().describe('The host of the page the quote is from; null when it is from the CVE record'),
  vendor_page: z.boolean().describe('The page is the vendor\'s own advisory: only then may "not affected" settle the CVE (never an exploited one)'),
  quote_found: z.boolean().describe('The box found the quote word for word in the page text it fetched itself; a reading whose quote was not found decides nothing'),
  research: AiResearch.nullable().describe('How the AI researched the line; null for a reading of the pages the box fetched'),
}).describe('The AI\'s reading of the vendor\'s statement for one release line, as the box checked it; applied to every device and version on that line')
export const PossibleCause = z.enum(['vendor_silent', 'page_unreadable', 'needs_reading', 'ai_unsure', 'ai_budget', 'identity_unproven', 'version_needed', 'pending_nvd', 'needs_person', 'distro_silent'])
  .describe('Why the CVE is still possible and what would decide it: vendor_silent (no vendor page states more than the record), page_unreadable (the pages could not be read), needs_reading (the vendor\'s advisory must be read: no AI set up, or the reading is still to come), ai_unsure (the AI could not tell, or its quote was not in the page), ai_budget (the AI\'s reading waits for the budget), identity_unproven (the software is not tied to a product the records name), version_needed (the version, build, edition, system or package release is needed), pending_nvd (NVD has not listed the affected versions yet), needs_person (a person decides: an exploited CVE read not affected, or a rejected reading), distro_silent (a distribution\'s package is judged by the distribution\'s word alone, and its security data has no word on the package for the CVE; the undecided reason says why)')
export const PossibleCheck = z.object({
  key: z.string().describe('The evidence identity the check is stored under (reject: POST /findings/possible/checks/{key}/reject)'),
  decided_by: z.enum(['structured', 'advisory', 'ai']).describe('advisory: the box read the vendor\'s advisory and its ranges decided (applied without a person); ai: the AI read the pages, a proposal a person confirms or rejects'),
  verdict: z.enum(['affected', 'not_affected', 'unsure']),
  confidence: z.enum(['confident', 'likely']).nullable().describe('ai only: confident when the AI\'s quote is in the page word for word and names a release range of this version\'s line; likely otherwise. null for the box\'s own verdicts and for unsure'),
  reason: z.string(), quote: z.string().describe('The sentence the verdict rests on, as the page writes it; "" when none'),
  sources: z.array(CheckSource), model: z.string().nullable().describe('ai only: the model'), checked_by: z.string(), checked_at: iso,
  rejected: z.boolean().describe('A person rejected this AI proposal or reading: the CVE is possible again'),
  reading: AiReading.nullable().describe('The AI\'s reading of the vendor\'s statement for the line this check shows (key: the reading); null for a check of one version'),
}).describe('A check of a possible CVE\'s advisories')
export const AnsweredQuestion = z.object({
  id: z.string().describe('The question'),
  question: QuestionKind,
  device: DeviceRef,
  software: SoftwareRef.nullable(),
  cve: cve.nullable(),
  cves: z.number().int().min(1),
  answer: z.literal('not_affected'),
  by: z.string().describe('Who answered'),
  at: iso,
  check: PossibleCheck.nullable().describe('The check of its evidence stored by the time of the answer (a later one, made for another device sharing the evidence, is not what the person answered): decided_by ai when the answer is a confirmed AI proposal (its pages and model); null when none'),
}).describe('A question a person answered "not affected": no finding records it, so it is listed here and can be asked again')
export const AnsweredList = z.object({
  items: z.array(AnsweredQuestion).describe('The newest answer first'),
  total: z.number().int().min(0),
})
export const HandledRow = z.object({
  id: z.string(),
  cve,
  device: DeviceRef,
  software: SoftwareRef.nullable(),
  status: Resolution,
  severity: CveSeverity.nullable(),
  handled: Handled,
})
export const HandledList = z.object({
  items: z.array(HandledRow).describe('The newest handling first'),
  total: z.number().int().min(0),
  corrections: z.number().int().min(0).describe('Findings Vedette closed itself because it corrected its own match (via data_corrected or shared_research_withdrawn, by Vedette) that the same filters select: left out unless corrections=true, counted here either way'),
})
export const FindingEvent = z.object({
  ts: iso,
  actor: z.string().describe('"system" or the person'),
  kind: EventKind,
  layer: z.number().int().min(1).max(5).nullable().describe('urgency_changed: the new layer'),
  resolution: Resolution.nullable().describe('handled: the resolution'),
  via: Via.nullable().describe('handled: how'),
  note: z.string().nullable(),
})
export const AiIdentity = z.object({
  method: z.enum(['ai', 'ai_shared', 'ai_listed', 'metadata']).describe('ai: the customer\'s AI chose the product among candidates; ai_shared: another Vedette box\'s AI chose it, shared through the signed community feed (Privacy flow 17), and it is used here only because this box\'s AI has not answered for the software\'s name (its own answer always wins; no reason or model is shared); ai_listed: the project\'s daily feed run read the software\'s name with an AI model and placed it under the product, shared as a salted hash of the name in the signed names file (Privacy flow 17); the box looks a name up there before asking the customer\'s AI, whose own product answer stands over it; no reason or model is shown; metadata: the package\'s own metadata (its maintainer address, homepage or repository domain) points at one vendor in the CVE Program\'s list of numbering authorities, and the package name spells one of that vendor\'s products'),
  title: z.string().describe('The readable name of the chosen product ("Identified by AI as <title>", "Identified from package metadata as <title>")'),
  vendor: z.string(),
  product: z.string().describe('The catalogue product as the CVE data writes it (vendor and product of a CPE, or a CVE record\'s product key)'),
  reason: z.string().max(300).describe('The AI\'s reason ("" when the choice is no longer stored); for metadata, which of the package\'s fields pointed at the vendor'),
  model: z.string().describe('The model that chose; "" when the choice is no longer stored and for metadata'),
  confirmed: z.object({ by: z.string(), at: iso }).nullable().describe('metadata only: a person confirmed the product for this software line (POST /findings/{id}/identity/confirm), and the package\'s metadata still reads as it did then; the product is then the line\'s own and the vendor\'s data decides its CVEs both ways. null otherwise'),
}).describe('The software of the finding is named by no standard data; its product was chosen for it (by the customer\'s AI among candidates the box generated, or from the package\'s own metadata), and the version is inside that product\'s affected range. Such a choice only opens findings, never decides "not affected", unless a person confirms a metadata identity for the line (confirmed). A person can say "Not this product" (POST /findings/{id}/identity/reject)')
export const PublicFacts = z.object({
  target_id: z.string(),
  host: z.string().describe('The address the issue was found on (the service\'s IP, else the target\'s name)'),
  port: z.number().int().min(1).max(65535).nullable(),
  issues: z.array(z.string()).min(1).describe('The External exposure issues that name the CVE at this place: closing the finding closes them'),
  others: z.array(cve).describe('The other CVEs those issues name: closing this finding closes their findings at this place too ("this also closes the scan result that names CVE-…")'),
  basis: z.enum(['version', 'product', 'js_library', 'template', 'openvas']).describe('How the scan found it: a version compared, the product alone, a library\'s version, a check that saw the flaw answer, an OpenVAS result'),
  backport: z.boolean().describe('basis version: the distribution may have backported the fix, so the version alone does not prove it'),
  qod: z.number().int().min(0).max(100).nullable().describe('basis openvas: its quality of detection'),
  strong: z.boolean().describe('The evidence proves the flaw: an open finding. false: listed in Needs review, never counted open'),
  gone: z.boolean().describe('Closed because a later scan no longer found it (handled.via scan_clear); the next scan that finds it opens it again'),
}).describe('What External exposure states of a public target\'s finding')
export const PublicReviewRow = z.object({
  id: findingId,
  cve,
  device: DeviceRef,
  software: SoftwareRef.nullable(),
  status: StatusCode,
  severity: CveSeverity.nullable(),
  public: PublicFacts,
  first_seen: iso,
}).describe('A public target\'s exploited CVE whose evidence does not prove the flaw: its finding\'s View says why (public.basis, public.backport); closed from there like any public finding')
export const PublicReview = z.object({
  items: z.array(PublicReviewRow).describe('The most urgent first, then the most severe, then the target and the CVE'),
  total: z.number().int().min(0),
})
export const View = z.object({
  id: z.string(),
  cve,
  device: DeviceRef,
  software: SoftwareRef.nullable(),
  status: StatusCode,
  urgency: Urgency.describe('Kept while handled: the layer the finding had'),
  severity: CveSeverity.nullable(),
  verification: Verification,
  handled: Handled.nullable().describe('null while open'),
  reopened: Reopened.nullable().describe('null unless the finding is open again after a handling'),
  held: Held.nullable().describe('null unless the finding is open and held: the data no longer detects it and nothing proves it gone'),
  fix: Fix,
  same_cve: z.array(z.object({ id: z.string(), software: SoftwareRef.nullable(), status: StatusCode })).describe('The other findings of this CVE on this device (another software line, as Java 8 beside Java 21): handling the CVE from this page acts on them too and says how many'),
  first_seen: iso,
  last_seen: iso.describe('The last match that still detected it'),
  events: z.array(FindingEvent).describe('Oldest first, append-only'),
  ai_check: PossibleCheck.nullable().describe('A finding a person confirmed from an AI proposal, or one the AI\'s reading of the vendor\'s statement opened (range origin ai_read, reading set: labelled "Read by AI from <host>", rejected in one click): the AI\'s check it rests on (the pages it read, its quote, the model; its confirmation level still comes from how the version is known). null for any other finding'),
  identity: AiIdentity.nullable().describe('A finding opened through a product chosen for its software: labelled "Identified by AI as <title>", "Identified by AI on another Vedette box as <title>" or "Identified from package metadata as <title>", with "Not this product". null for any other finding'),
  other_hardware: OtherHardware.nullable().describe('An open finding whose CVE the vendor\'s own record lists only on other hardware than the model the device states: the page says so and why Vedette keeps it open, and offers "Not relevant" with that evidence as its note. null otherwise and once handled'),
  public: PublicFacts.nullable().describe('A public target\'s finding: what External exposure states of it. null for a finding of the box'),
}).describe('A finding as every place shows it: lists, the finding page, the device page, Home, reports, notices and the AI read the same fields')
export const FirstItem = z.object({ device: DeviceRef, block: FixBlock })
export const Undecided = z.object({
  reason: z.enum(['no_version', 'every_version', 'platform_unknown', 'package_unknown', 'attribute_unknown', 'version_scheme_mismatch', 'nvd_pending', 'no_ranges', 'product_not_named',
    'named_as_platform_only', 'exact_releases_only', 'listed_release_no_fix', 'ranges_do_not_decide', 'ranges_of_other_cves', 'ranges_start_at_branch_only', 'eol_line_unlisted', 'third_party_tested_build', 'no_reference_page', 'fetch_failed', 'unparsed_vendor_text', 'ai_unsure',
    'version_from_network', 'windows_patch_level', 'distro_not_listed', 'distro_other_packages', 'distro_other_releases', 'distro_other_build', 'distro_no_data', 'distro_triage'])
    .describe('Why Vedette could not decide the CVE, machine-readable: an audit groups the undecided cases by it. every_version: the line has no version Vedette can read and the CVE\'s rows list every version of the product as affected, so only whether it runs there is missing (an affected answer confirms it; a version typed on the line decides it). version_from_network: only a version read from the network, which a CVE on no exploited list is not compared with. windows_patch_level: a Windows line read from the network with its build and no monthly update revision ("10.0.26100"), which no Windows fix is stated without: never a finding or a proof, counted in its line\'s version_waiting entry (reason windows_revision) instead of listed. ranges_of_other_cves: the advisory page is about several CVEs and states ranges only under other CVEs, none in what it says of this one. The distribution\'s silence on its own package (cause distro_silent): distro_not_listed (no row of the CVE), distro_triage (the distribution states it is still triaging the CVE for this package and release), distro_other_packages (rows for other packages only), distro_other_releases (rows for other releases only), distro_other_build (its row is about another build), distro_no_data (no security data of that distribution)'),
  ranges: z.array(z.string()).optional().describe('The range rows that were read and did not decide it ("<cpe> [start, end)"), at most 20'),
  text: z.string().optional().describe('Up to 500 characters of advisory text the box could not read as ranges'),
  url: z.string().optional().describe('The page text is from'),
}).describe('Why a CVE stays possible and what blocked the decision')
export const PossibleHeld = z.object({
  until: iso.nullable().describe('The automatic reading reads it again after this time; null: it does not read it again by itself (its tries are used up), until the input changes or another AI model is routed; a person\'s check reads it at once'),
  reason: z.enum(['hook_refused', 'request_refused', 'answer_unusable', 'ai_failed'])
    .describe('Why its last AI call gave no reading: hook_refused (a hook stopped the text sent), request_refused (the AI provider refused the request the box sent; it is tried again after the wait, and once after the next update when the tries are used up), answer_unusable (the answer was outside the format or cut off), ai_failed (the AI provider failed, or the hooks could not finish in time)'),
}).describe('The automatic AI reading leaves this CVE until a time, and why')
export const PossibleOlderBuild = z.object({
  tested: z.array(z.string()).min(1).describe('The builds the third party reported, as its rows write them ("5.4.0"); each older than the release the device runs'),
  year: z.number().int().describe('The year of the report: the year of the CVE id'),
}).describe('Reported only for an older build: a third party lists the builds it tested, every one older than the installed release; the CVE is on no exploited list and its record gives no fix, workaround or reference from the vendor. It stays possible and is listed and counted apart')
export const PossibleDeferred = z.object({
  anchor: z.string().describe('The open finding whose fix the row waits behind: one of the same line Vedette decided from data or a person decided (never the AI\'s)'),
  anchor_cve: cve.describe('The CVE of the anchor'),
  fix_key: z.string().min(1).max(400).nullable().describe('The anchor\'s fix key, the "By fix" group the row is listed under; null when the anchor has none'),
  kind: FixKind.describe('The action for the line: the anchor\'s fix kind (update, distro_update, ...; unknown or none_yet when the line has no fix)'),
  version: z.string().nullable().describe('The release to install, when the action names one: the anchor\'s fix, or a later release (raised); null otherwise'),
  raised: z.boolean().describe('The anchor\'s fix does not leave every grouped CVE\'s stated range: version is the lowest later release the data names that leaves them, computed by the box. A CVE whose stated range the target still holds is never grouped'),
}).describe('An update the line already needs covers this CVE: it is on no exploited list, no exploitation signal of any age names it, and no range it states for the line holds the target, so it is grouped under that action instead of being checked one by one. It stays undecided (never closed or proved not affected) and is not researched by the automatic AI research. Once the anchor closes (the version moved, a person handled it) it is an ordinary possible CVE again and research resumes by itself')
export const PossibleDistro = z.object({
  distribution: z.string().describe('The distribution, as the lists name it ("Ubuntu", "Debian")'),
  release: z.string().describe('The release of the device, as the distribution\'s data names it ("26.04", "12")'),
}).describe('The distribution a possible CVE waits for, and the device\'s release')
export const ReviewGroup = z.enum(['you', 'confirm', 'checking', 'waiting', 'undecided', 'update'])
  .describe('The one group of Needs review a possible CVE is in, computed by the server: you = only a person moves it (a version, system or package release to give, an exploited CVE no source decides, an AI answer a person rejected); confirm = an AI answer, affected or not affected, a person accepts or rejects; checking = the AI reads its pages by itself, soon or once its budget renews (never when no AI can run); waiting = a named party is still working on it and Vedette decides it by itself then (the distribution is triaging it or has not listed it yet, NVD has not listed the versions); undecided = Vedette found no published answer for this version and nothing is under way; update = the program needs an update already, and the CVE is judged again once it is installed (deferred)')
export const PossibleRow = z.object({
  id: z.string().describe('The question (confirm: POST /findings/possible/{id}/confirm; answer: POST /findings/questions/{id}/answer)'),
  cve, kind: QuestionKind, device: DeviceRef, software: SoftwareRef.nullable(), severity: CveSeverity.nullable(),
  exploited: z.boolean().describe('The CVE is on an exploited list'),
  group: ReviewGroup.nullable().describe('null for a settled row, and for one of a program out of support (counts.support_ended)'),
  state: z.enum(['possible', 'proposal', 'settled']).describe('possible: undecided; proposal: an AI proposal waits for a person; settled: the box settled it not affected from the vendor\'s advisory (not counted)'),
  undecided: Undecided, line: z.string().nullable().describe('older_line: the device\'s release line'), fixes: z.array(z.string()).describe('older_line: the newest fixed release of each newer line'),
  check: PossibleCheck.nullable(), checkable: z.boolean().describe('A check of its advisories can still run for it'),
  bulk: z.boolean().describe('proposal: may be confirmed with its class in one step; false for an exploited CVE proposed not affected (one by one)'),
  cause: PossibleCause.nullable().describe('Why it is still possible; null for a settled row'),
  held: PossibleHeld.nullable().describe('The automatic AI reading leaves it for now (its last call was refused or failed); null when not held, settled, or while the automatic reading cannot run (switched off, today\'s reads used up, no AI profile)'),
  older_build: PossibleOlderBuild.nullable().describe('Reported only for an older build: listed apart, counted in counts.older_build, not in counts.possible; null otherwise'),
  finding: z.string().optional().describe('Review AI answers only: the open finding an older AI reading of the line opened, which this newer "not affected" answer would close. The AI never closes it; a person\'s confirmation does (an exploited CVE only when named). Absent otherwise'),
  distro_pending: z.boolean().describe('Waiting for the distribution\'s word on its own package: listed apart in its own group, counted in counts.distro_pending, not in counts.possible, Needs your input or the device badge (the server\'s one definition of the group)'),
  deferred: PossibleDeferred.nullable().describe('Covered by an update its line already needs: grouped under that action, counted in counts.deferred, not in counts.possible, its causes or the device badge; null otherwise. Never set on an exploited CVE'),
  choices: z.array(UncheckedAnswer).optional().describe('kind platform, or not_comparable of attribute platform: the answers, each with what it decides (outcome, says) and the one the box\'s trusted evidence names (chosen, evidence), computed by the match that asked; an answer is PATCH /inventory/devices/{device.id}/software/{software.id} {platform}. Absent for every other question, and for one stored before its answers were computed'),
  distro: PossibleDistro.nullable().describe('Waiting for the distribution\'s word on its own package (distro_pending): the distribution and the device\'s release it waits for ("Ubuntu is still assessing this CVE for 26.04"); null otherwise, and on a question asked before the distribution was recorded on it (the next match records it)'),
}).describe('One possible CVE of one software line of one device')
export const DistroWaiting = z.object({
  distribution: z.string().describe('The distribution, as the lists name it ("Ubuntu", "Debian")'),
  release: z.string().describe('The release of the devices, as the distribution\'s data names it ("26.04", "12")'),
  count: z.number().int().min(1).describe('The CVEs the distribution states it is still triaging for its packages of this release on the devices, each once'),
  exploited: z.number().int().min(0).describe('How many of count are on an exploited list'),
  device_count: z.number().int().min(1).describe('The devices with one of them'),
  rows: z.number().int().min(0).describe('The items (a device, a software line, a CVE: what distro_pending counts) the count line stands for: those of CVEs not on an exploited list'),
  exploited_rows: z.number().int().min(0).describe('The items of the exploited CVEs, listed one by one instead of in the count line'),
  devices: z.array(z.object({ id: z.string(), name: z.string().describe('The name the Devices page shows') })).max(10)
    .describe('The devices with one of them, by name, at most 10: where to look for the rows the device lists leave out'),
  devices_more: z.number().int().min(0).describe('How many devices more than the ones named'),
  packages: z.array(z.object({ name: z.string().describe('The software, as the device pages name its lines ("Linux kernel", "BusyBox"): the name most of the questions of its source package give; source packages whose lines go by one name are one software'), count: z.number().int().min(1).describe('Its CVEs of count'), exploited: z.number().int().min(0).describe('How many of its count are on an exploited list (each CVE once)') }))
    .max(10).describe('The software with the most of them, at most 10, the most first'),
  packages_total: z.number().int().min(1).describe('How many software names have one of them'),
}).describe('What one distribution has not assessed yet for one release: "Ubuntu has not assessed 603 CVEs for 26.04 yet"')
export const VersionWaiting = z.object({
  device: DeviceRef,
  software: SoftwareRef.nullable().describe('The line with no version (version null); null for the device\'s own firmware, whose version is set on the device'),
  reason: z.enum(['version', 'windows_revision']).describe('What the line waits for: version, it has none; windows_revision, a Windows line whose build a network read gave without its monthly update revision ("10.0.26100"): every Windows fix is stated by that revision, so no CVE that reaches the line is decided either way until the agent or a person gives the full build'),
  build: z.string().describe('windows_revision: the build the line states ("10.0.26100"); empty otherwise'),
  releases: z.array(z.string()).max(2).describe('windows_revision: the release the build is ("Windows 11 24H2"), or its client and its server release when the read cannot tell them apart; empty otherwise or when Vedette knows none'),
  count: z.number().int().min(1).describe('The CVEs the line\'s version would decide, each once: none of them is a possible CVE of its own (not in possible, its causes, the device badge or the audit)'),
  exploited: z.number().int().min(0).describe('How many of count are on an exploited list'),
  every_version: z.array(cve).describe('Of count, the exploited CVEs whose rows list every version of the product as affected (windows_revision: every exploited CVE of count, which the revision decides): CISA KEV\'s first, then VulnCheck KEV\'s, each by id; empty when none'),
  skipped: z.boolean().describe('A person skipped the prompt (POST /findings/version-skip): it counts nowhere and the list shows it only on request. false again once an exploited CVE reaches the line that was not there at the skip'),
}).describe('One software line waiting for its version (or a Windows line for its monthly update revision): one item ("add its version"), never one possible CVE per CVE its version would decide. Derived when read, nothing stored')
export const SupportEnded = z.object({
  software: z.string().describe('The program, as the lists name it'),
  line: z.string().describe('Its release line, as the source that dates it writes it ("6.0"); empty when the CVE record says so for the installed release (cve)'),
  ended: z.iso.date().nullable().describe('The day the last support of the line ended; null when only the CVE record says it is unsupported'),
  cve: cve.nullable().describe('The CVE whose record states the line unsupported by its vendor; null when the release dates say it (ended)'),
  cves: z.array(cve).min(1).describe('The CVEs nothing decides for this line, each once, the newest first: none of them is a possible CVE of its own (not in possible, its causes or the groups; the device badge counts the program as one). The list has their rows only for a search by the whole CVE ID'),
  devices: z.array(z.object({ device: DeviceRef, software: SoftwareRef, count: z.number().int().min(1).describe('The CVEs nothing decides on this device'),
    skipped: z.boolean().describe('A person skipped it (POST /findings/version-skip); false again once an exploited CVE reaches the line that was not there at the skip') })).min(1).describe('The installations, the most CVEs first'),
  skipped: z.boolean().describe('Every installation is skipped: it counts nowhere and the list shows it only on request'),
}).describe('One program on a release line its vendor no longer supports: nobody says any more whether new CVEs affect it, so its undecided CVEs are one item, "move to a supported release", over every device that runs it. Exploited CVEs keep their own rows. Derived when read')
const ReviewCount = z.number().int().min(0)
export const ReviewGroups = z.object({ you: ReviewCount, confirm: ReviewCount, checking: ReviewCount, waiting: ReviewCount, undecided: ReviewCount, update: ReviewCount })
  .describe('What Needs review lists in each group: a row per CVE and software line of a device; the CVEs a distribution is still triaging are one per release (their exploited CVEs one by one). Under you, what a person does once counts once: the CVEs of a software line that wait for the same input (its version, system or package release), a line with no version and a program out of support (support_ended) are one each, a skipped one none. confirm counts every answer GET /findings/review lists. What needs a person, the number of the Needs review tab, is you and confirm together')
export const PossibleCounts = z.object({
  groups: ReviewGroups,
  support_ended: z.array(SupportEnded).describe('The programs on a release line out of support with CVEs nothing decides, the most CVEs first; the skipped ones last'),
  possible: z.number().int().min(0).describe('Possible CVEs, proposals included (each (device, line, CVE) once), but those reported only for an older build, those waiting for the distribution, those an update their line needs covers (deferred) and those of a line with no version (version_waiting)'),
  older_build: z.number().int().min(0).describe('Possible CVEs reported only for an older build (PossibleRow.older_build), counted apart from possible'),
  distro_pending: z.number().int().min(0).describe('Possible CVEs waiting for the distribution\'s word on its own package (PossibleRow.cause distro_silent), counted apart from possible and its causes and left out of the device badge'),
  distro_pending_exploited: z.number().int().min(0).describe('How many of distro_pending are on an exploited list'),
  version_waiting: z.array(VersionWaiting).describe('The lines with no version, one entry each, the most exploited first: their CVEs are in none of the counts here. Each is one item to review on its device badge (possible); a device nothing else can be matched of cannot be checked (DeviceCheck reason version_unknown)'),
  distro_waiting: z.array(DistroWaiting).describe('Of distro_pending, those the distribution states it is still triaging (reason distro_triage), one entry per (distribution, release), the most CVEs first; empty when none. A question asked before the distribution was recorded on it waits for the next match to be counted here'),
  deferred: z.number().int().min(0).describe('Possible CVEs an update their line already needs covers (PossibleRow.deferred), counted apart from possible and its causes: Home\'s "still unknown" leaves them out. Never exploited'),
  proposals: z.number().int().min(0).describe('AI proposals waiting for a person'),
  researched: z.number().int().min(0).describe('Undecided pairs (any group, settled ones not) the customer\'s AI researched, whatever the verdict: a proposal, unsure, or a reading that keeps the CVE possible. Home\'s "researched by your AI" adds the answers a person confirmed'),
  unchecked: z.number().int().min(0).describe('Possible CVEs a check can still look at, those reported only for an older build included, the deferred ones not (a check leaves a line every device\'s row of which is deferred): what the "Check possible with AI" button counts'),
  settled: z.number().int().min(0).describe('Settled not affected by the box from a vendor\'s advisory'),
  causes: z.object(Object.fromEntries(PossibleCause.options.map((c) => [c, z.number().int().min(0)])) as Record<z.infer<typeof PossibleCause>, z.ZodNumber>)
    .describe('The possible CVEs of possible by cause; every cause of the list is present'),
})
export const PossibleCheckRun = z.object({
  running: z.boolean(), total: z.number().int().min(0), done: z.number().int().min(0),
  lines_total: z.number().int().min(0).describe('Release lines of the possible CVEs the AI may research'),
  lines_done: z.number().int().min(0).describe('Of them, the lines with an answer, read by an earlier run or by this one; a pass that stopped leaves the rest to the next one'),
  advisory: z.number().int().min(0).describe('Decided by the box from a vendor\'s advisory, no AI'),
  proposals: z.number().int().min(0).describe('AI proposals made'),
  readings: z.number().int().min(0).describe('AI readings of a vendor\'s statement stored, one per release line'), undecided: z.number().int().min(0), failed: z.number().int().min(0).describe('Not checked: a page or AI call failed; the next check asks again'),
  stopped: z.string().nullable().describe('Why the check stopped before the end (the AI unavailable, the budget reached)'),
  by: z.string(), started_at: iso, finished_at: iso.nullable(),
})
export const PossibleCheckState = z.object({
  ready: z.boolean().describe('A check can run now (the AI assistant on, a profile for explaining findings)'),
  reason: z.string().nullable().describe('Why not, when ready is false'),
  run: PossibleCheckRun.nullable().describe('The last check since the box started; null when none'),
  last_failure: z.object({ at: iso, reason: z.string().describe("The box's own sentence for the failed AI call: the profile, the kind of failure, the HTTP status, and the provider's error message scrubbed of keys when it gave one") }).nullable()
    .describe('The last AI call of a check that failed since the box started and since the AI last answered: its items wait for their retry. Shown only, it decides nothing; null when none failed or the AI answered since'),
  paused_until: iso.nullable().describe('The research worker rests until then after a stop (AI calls failed in a row, a budget reached); a person\'s check still runs. null when it does not rest'),
})
export const ReviewList = z.object({
  items: z.array(PossibleRow).describe('The AI\'s answers waiting for a person (state proposal, verdict affected or not_affected), exploited CVEs first'),
  total: z.number().int().min(0),
  exploited: z.number().int().min(0).describe('Rows of the filter whose CVE is exploited: a bulk confirmation includes them only when it names their CVE'),
  stale: z.boolean().optional().describe('The findings or the feeds changed since this answer was computed and a newer one is being computed in the background: ask again in a few seconds. Absent: current'),
})
export const ReviewConfirmed = z.object({
  confirmed: z.number().int().min(0).describe('AI answers confirmed: each question answered as the AI read it (not affected: listed under Handled, can be reopened; affected: an open finding)'),
  findings: z.number().int().min(0).describe('Of them, the affected ones: the findings recorded'),
  skipped: z.array(z.object({ id: z.string(), cve: z.string(), reason: z.enum(['not_waiting', 'exploited', 'needs_admin']).describe('not_waiting: no such AI answer waits (answered, rejected, the evidence changed); exploited: not affected, its CVE is exploited and the request did not name it; needs_admin: affected, and the person is not an admin') })),
})
export const PossibleList = z.object({
  items: z.array(PossibleRow).describe('Grouped by device, then software line, exploited CVEs first'),
  total: z.number().int().min(0).describe('Rows that match, every page'),
  counts: PossibleCounts.describe('Of the device, or of every device; not narrowed by the search or the state'),
  stale: z.boolean().optional().describe('The findings or the feeds changed since this answer was computed and a newer one is being computed in the background: ask again in a few seconds. Absent: current'),
})
export const UndecidedGroup = z.object({
  reason: Undecided.shape.reason, count: z.number().int().min(0),
  examples: z.array(z.string()).describe('Distinct blocking rows or advisory snippets (with their address), at most 20'),
})
export const NotCompared = z.object({
  items: z.array(z.object({
    software: z.string().max(96).describe('The software line ("os:<device>" for an operating system the device states)'),
    count: z.number().int().min(1).describe('The CVEs'),
    cves: z.array(z.string().max(30)).describe('Them, the newest first, at most 500'),
  })).describe('One entry per line, the most CVEs first; empty when every CVE that names a program of the device was compared'),
})
const coverageCount = z.number().int().min(0)
export const Coverage = z.object({
  at: iso.nullable().describe('When the match pass ended; null when no pass was counted yet (every count 0)'),
  devices: coverageCount.describe('Devices the pass matched (a device the pass found unchanged keeps the counts of its last full match)'),
  lines: coverageCount.describe('Their software lines, and the network OS a device states without one'),
  pairs: coverageCount.describe('(software line, CVE) pairs the catalogue relates on them'),
  outside_window: coverageCount.describe('Older CVEs naming a product the devices run (outside the reporting window: published before the last 12 months, no evidence of exploitation in the wild, no public exploit in that time) that the pass checked only for an affected version and that opened nothing: a line that runs an affected version gets a finding, any other line is asked nothing, so they are neither decided nor undecided and not in pairs. 0 while CVEs of every age are reported'),
  outside_window_pairs: coverageCount.describe('The (software line, CVE) pairs of those older CVEs that the data relates to a line: each is stored with the cause outside_window (no question, no finding) and counted here, not in pairs'),
  older_loading: z.boolean().describe('The first fill of the older CVEs of the devices\' software (published before the reporting window) is owed or under way, so findings of them are still to come: true until the box has read the CVE Program\'s and NVD\'s whole lists once for the products the devices run, and again for a product it gains'),
  decided: z.array(z.object({
    by: z.string().max(64).describe('The source whose data decided: a range origin (nvd, cna, adp, distro, vendor_line, reviewed_database, advisory, ai_confirmed, person, scan) or platform_list (the hand list of platform limits), or distro_no_fix (the distribution lists the package affected with no fix yet for a CVE no exploitation signal names: affected, no finding until the fix or a signal comes; no_fix counts them by reason), or released_after_fix (not affected: the device\'s release of the distribution was published after the distribution fixed the CVE in every release its data lists for the package, and the data does not list the device\'s release; the distribution\'s own build only)'),
    affected: coverageCount, not_affected: coverageCount,
  })).describe('Decided pairs by source, the most first'),
  possible: z.array(z.object({
    cause: z.string().max(64).describe('The cause of a possible CVE (PossibleCause: vendor_silent, page_unreadable, needs_reading, ai_unsure, ai_budget, identity_unproven, version_needed, pending_nvd, needs_person, distro_silent), why a distribution\'s package its distribution\'s data has no word on stays undecided with no question (distro_other_packages, distro_other_releases: the distribution lists the CVE for other packages or releases only; distro_other_build: its row is about another build; distro_not_listed: no row of the CVE; distro_triage: the distribution states it is still triaging the CVE for this package; distro_no_data: no data of that distribution; distro_loading: the distribution\'s data for the package has not arrived on the box yet (details: the feeds waited for), its CVEs are decided when it does; version_needed: the agent gave no package release), or unproved: the matcher decided the pair not affected (or ruled it out) and the closing gate does not prove it (details: the gate\'s cause, such as no_proof, line_not_stated, origin_other_build, pre_release_channel, kind_not_allowed, product_unproved, identity_rule or others_named; affected_stated: the gate reads a statement that it is affected; vendor_advisory: settled from the vendor\'s advisory text, which the gate takes no proof from), or why the matcher left a pair it relates with no outcome (reading_untrusted: the version was read from the network and the CVE is on no exploited list; list_incomplete: a third party\'s list, or one that does not state every version\'s status, and the version is outside it; rows_name_other_release, rows_name_other_hardware, rows_name_other_product: the rows name other releases, hardware or products only; every_version_row: the row that names the line holds every version; exact_version_row: the data lists exactly this version as affected and no fixed release is known; vendor_rows_elsewhere: the vendor\'s rows place no release of the line; version_missing: the line has no version; windows_revision_missing: a Windows build without its update revision; version_not_comparable: the version cannot be compared with the rows; platform_unknown: the CVE affects some systems only and nothing tells which one the line runs on; no_proof: the version is outside the rows, with nothing that proves it not affected; guess: a sensor\'s guess, never matched), or an unnamed class: pairs the matcher reached and neither decided nor asked about, so nobody is told why (other_distro_silent: a distribution\'s package its data has no word on; other_record_unread: the rows name the product and give nothing the matcher compares; other_dropped: matched on the name alone or an old entry, not listed). A pass counted before causes were kept names an undecided reason (Undecided.reason), ai_proposal or other here'),
    count: coverageCount,
    details: z.array(z.object({
      detail: z.string().max(64).describe('The matcher\'s own reason: an undecided reason (Undecided.reason, such as version_scheme_mismatch or exact_releases_only), else the question\'s kind'),
      count: coverageCount,
    })).describe('The same pairs by the matcher\'s own reason, the most first; empty for an unnamed class and for a pass counted before details were kept'),
  })).describe('Undecided pairs by cause, the most first'),
  identity: z.array(z.object({
    method: z.enum(['stated', 'catalogue', 'record', 'confirmed', 'metadata', 'ai', 'ai_family', 'none']).describe('stated: the source states the product (a CPE, a distribution package); catalogue: the product catalogue names it; record: its own name reaches a CVE record or NVD row; confirmed: a person confirmed the product its package metadata names for this line, and the metadata still reads as it did then; metadata: its package metadata points at one vendor whose own product its package name spells (a vendor repository\'s package; only opens findings); ai: the customer\'s AI chose its product among the catalogue\'s; ai_family: the AI said it is only a part of a catalogue product\'s family (an agent, a client), which opens no finding; none: nothing in the catalogue is matched to it'),
    lines: coverageCount,
  })).describe('Software lines by how the box knows what product they are'),
  no_fix: z.array(z.object({
    reason: z.enum(['none_stated', 'postponed', 'minor', 'ignored', 'end_of_life', 'unimportant', 'negligible']).describe('Why the distribution has no fixed package: none_stated (Ubuntu needed, deferred or pending, which its data does not tell apart; Debian open with a security update expected); Debian: postponed (a later point release fixes it), minor (no security advisory), ignored (not fixed in this release), end_of_life (no security support for the package any more); the lowest priorities, last: unimportant (Debian) and negligible (Ubuntu)'),
    pairs: coverageCount,
    kernel: coverageCount.describe('Of pairs, those of a device\'s running kernel'),
  })).describe('The pairs of decided by distro_no_fix (affected, no fix from the distribution yet, no finding) by the distribution\'s reason, in that order; a reason with no pair is left out'),
  unjudged: z.object({
    installations: coverageCount.describe('Installations the pass counted: the readings of a software line that are one installation (the same version and package) count once'),
    causes: z.array(z.object({
      cause: z.enum(['origin_unknown', 'distro_no_data', 'distro_native', 'identity_pending', 'identity_none', 'version_missing']).describe('Why nothing can judge them: origin_unknown = a package with the distribution\'s marks whose builder the box cannot tell; distro_no_data = a distribution\'s package whose security data the box does not hold (a distribution Vedette reads no data of, its feed off or not pulled yet); distro_native = a package the distribution\'s own archive lists whose release has no package revision (a native package or metapackage): read as its upstream product, which nothing names; identity_pending = nothing names its product yet and the AI assistant has not answered for its name; identity_none = nothing names its product (no CPE, catalogue alias, CVE record, package metadata or AI choice); version_missing = its product is known and no source states its version'),
      installations: coverageCount,
      exploited: coverageCount.describe('Of them, those whose name carries the vendor\'s and product\'s name of an exploited-list entry: a hint of exposure nothing ties to that product'),
    })).describe('By cause, those with an exploited product\'s name first, then the most; a cause with none is left out'),
    named: z.array(z.object({
      software: z.string().max(200).describe('The installation\'s software name (no device)'),
      exploited: z.string().max(400).describe('The exploited-list entry it is named like: its vendor and product as the list writes them'),
      installations: coverageCount,
    })).describe('The installations counted under exploited, by software name and entry, the most first, at most 20: a word-match hint for ordering, never a match'),
  }).nullable().describe('Installations nothing on the box can judge: no Ubuntu or Debian own build with that distribution\'s data loaded (Alpine\'s data lists fixed CVEs only, so its packages need a product too), and no product identity of any method with a version. Their CVEs are never paired, so the pair counts do not show them. null in a pass counted before this was kept'),
  distro_missed: z.object({
    pairs: coverageCount.describe('(software line, CVE) pairs a loaded row of a distribution\'s data states anything about (any status) for the line\'s own-build package (release, source package), within the reporting window, that the pass never paired. 0 by construction: more means a source of pairs skips the distribution\'s rows'),
    exploited: coverageCount.describe('Of pairs, those of a CVE on an exploited list'),
    packages: z.array(z.object({ distro: z.string().max(32), release: z.string().max(32), package: z.string().max(200), pairs: coverageCount }))
      .describe('By source package of one distribution release, the most first, at most 20'),
  }).nullable().describe('The distribution\'s completeness (Ubuntu and Debian; Alpine\'s data lists fixed releases only and is not counted). null in a pass counted before this was kept'),
}).describe('Decision coverage of the last match pass: what decided each related (line, CVE) pair, why the rest is undecided, and how each line is identified. Counts only, no device data')
export const Overview = z.object({
  open: z.object({
    findings: z.number().int().min(0).describe('Open findings on devices that are not ignored, the public targets\' included (DeviceRef.public)'),
    by_status: StatusCounts,
    by_severity: SeverityCounts.optional().describe('The same open findings by the band of their CVE\'s score, as By fix counts each card; the bands add up to findings'),
    news_at: iso.nullable().describe('When an open finding of the first four statuses last became news: it was made at one, rose there as alerts tell it, or opened again; null for none. The menu marks Findings when it is later than the person\'s last look at the list'),
  }),
  fixes: z.object({
    total: z.number().int().min(0).describe('Cards of By fix with no filter (FixCards.total): one per fix with open findings'),
    exploited: z.number().int().min(0).describe('Of them, the cards whose status is under_attack or exploited'),
  }).optional().describe('The fixes that clear the open findings'),
  exploited: z.object({
    findings: z.number().int().min(0).describe('Open findings under attack or exploited (by_status.under_attack + exploited)'),
    by_source: z.array(z.object({
      name: z.string().describe('The source as the reasons line names it ("CISA KEV", "Intrusion alert")'),
      findings: z.number().int().min(1).describe('Of those findings, how many the source names: each source counts once per finding'),
    })).describe('The sources of their reasons of layer 1 or 2, as their rows show them, the most findings first, then the name in any case'),
    newest: z.object({
      finding_id: findingId,
      cve,
      device: DeviceRef,
      source: z.string().describe('The reason\'s name, as by_source names it'),
      date: z.iso.date().describe('The reason\'s date, as the reasons line gives it'),
    }).nullable().describe('The newest reason of layer 1 or 2 among those findings, and its finding; null when none has one'),
  }).optional().describe('The evidence behind the open findings under attack or exploited (devices not ignored)'),
  devices: z.object({
    total: z.number().int().min(0).describe('Devices on the Devices page: the added ones'),
    not_added: z.number().int().min(0).describe('Devices nobody added yet'),
    by_status: z.object({
      under_attack: z.number().int().min(0), exploited: z.number().int().min(0), public_exploit: z.number().int().min(0),
      critical_edge: z.number().int().min(0), update_recommended: z.number().int().min(0), possible: z.number().int().min(0),
      checking: z.number().int().min(0), cannot_check: z.number().int().min(0),
    }).describe('Devices by their badge (DeviceStatus.code)'),
    check: z.object({
      checked: z.number().int().min(0), checking: z.number().int().min(0), cannot_check: z.number().int().min(0).describe('Not muted'), muted: z.number().int().min(0),
    }).describe('Approved devices that are not ignored, by DeviceCheck.state: the four add up to their number. Home: "6 of 44 devices checked"'),
    affected: StatusCounts.describe('Devices with an open finding by their most urgent status, the Vedette box included (it carries no badge, but its findings count like any device\'s): "3 open findings on 1 device"'),
    affected_not_added: z.number().int().min(0).describe('Of affected, the devices nobody added yet: By device lists them, the Devices page (total) does not'),
    affected_public: z.number().int().min(0).describe('Of affected, the public targets (DeviceRef.public): in By device, not in total. "8 of 8 devices" is affected less these two, of total'),
  }),
  possible: PossibleCounts.describe('Possible CVEs (Vedette cannot decide them), counted apart from the open findings: "158 open findings · 16 possible"'),
  public_review: z.number().int().min(0).describe('The public targets\' exploited CVEs whose evidence does not prove the flaw (a version that does not compare, a possible backport, a library\'s version): Needs review lists them (GET /findings/public-review), counted apart from the open findings, like possible'),
  held: z.array(z.object({ cause: HeldCause, count: z.number().int().min(1) })).describe('Of the open findings (devices not ignored), those held open because nothing proves them gone, by cause, the most first; empty when none'),
  mitigations: z.object({
    total: z.number().int().min(0).describe('Findings a person marked mitigated (devices not ignored): still affected, never counted as closed'),
    not_seen: z.number().int().min(0).describe('Of them, those a network reading after the mark still reached'),
    review_due: z.number().int().min(0).describe('Of them, those whose review day came'),
    check: z.number().int().min(0).describe('Of them, those that need a look: not seen or due for review (a finding with both counts once)'),
  }).describe('Mitigations: a measure blocks the attack, the flaw is still there; Home lists those to check'),
  input: z.number().int().min(0).describe('Devices that wait for an answer in Needs your input: one per device card or device not added that has findings; the one card of devices not added with no finding is a review and is not counted'),
  first: z.array(FirstItem).max(FIRST_TOP).describe('Fix first: the most urgent fix blocks across devices, then the most findings'),
  trend: z.array(z.number().int().min(0)).length(TREND_DAYS).describe('Open findings at the end of each of the last 30 days of the organization time zone, oldest first; the last is now'),
  trend_start: z.iso.date().describe('The first day of the trend that holds data, in the organization time zone: the first of the 30 days, or the day this box began keeping findings when that is later. The days before it are not drawn or compared'),
  alerts: HomeSummary.shape.alerts,
  incidents: HomeSummary.shape.incidents,
  generated_at: iso.describe('When the box counted this answer. The box keeps its last answer, across a restart too, and answers with it at once while it counts the next one (incidents are read at every call)'),
  stale: z.boolean().describe('A newer answer is being counted (the findings or notify changed, or nobody looked at Home for a while): these counts are those of generated_at; ask again in a few seconds'),
}).describe('Home at a glance, from the same status function as the lists')

// Query parameters of the paged lists (API_CONVENTIONS section 4: offset and limit, a numbered pager).
const offset = z.string().regex(/^[0-9]{1,6}$/).optional().describe('Items to skip (default 0)')
const limit = z.string().regex(/^[0-9]{1,3}$/).optional().describe(`Items of the page, 1 to ${PAGE_MAX} (default ${PAGE_DEFAULT}; above: ${PAGE_MAX})`)
const q = z.string().max(200).optional().describe('Search: device name or address, software, CVE id')
const statusFilter = z.string().max(200).optional().describe('Comma-separated open statuses (OpenStatus); an unknown value: 400 bad_filter')
const severityFilter = z.string().max(20).optional().describe('Only the findings Home\'s "By severity" counts in one band: critical, high, medium, low, or unscored (no score, and a score of 0.0); an unknown value: 400 bad_filter. A list narrowed by it is computed on the request')
const deviceFilter = z.string().max(96).optional().describe('One device')
const handleNote = z.string().max(500).describe('Required (at least 3 characters) for false_positive, not_relevant and accepted')

const idParams = z.object({ id: findingId })
/** The answer of a write that changes what findings matches on: what came of it (web/src/lib/outcome.ts). */
const okOutcome = z.object({ ok: z.literal(true), ...withOutcome })

export const endpoints = defineEndpoints([
  // The findings model: lists grouped on the server, the finding's View, handling, Home.
  { method: 'get', path: '/findings/devices', summary: 'By device: one card per device with open findings (devices not added yet included, ignored ones only with ignored=true), the most urgent first; inside, one block per fix with its CVEs. The first page with no filter (and the limit=1 counts, and Not decided and Review read whole) is answered from a kept answer computed in the background: stale while a newer one is computed; on a box that never computed it, 503 findings_preparing with error.done and error.total (lists ready). Any other list state is computed on the request', stories: ['S-MIT-1', 'S-TIER-1'], role: 'viewer',
    query: z.object({ q, status: statusFilter, severity: severityFilter, device: deviceFilter.describe('One device: its Findings tab'),
      devices: z.string().max(PAGE_MAX * 97).regex(/^[^,]{1,96}(,[^,]{1,96})*$/).optional().describe(`Comma-separated device ids, at most ${PAGE_MAX}: only these devices (more: 400 bad_filter)`),
      cve: cve.optional().describe('Only the open findings of exactly this CVE, in the blocks the list shows without it'),
      ignored: z.enum(['true', 'false']).optional().describe('true: only ignored devices (the Ignored devices tab); default false: none of them'), offset, limit }),
    response: DeviceCards, example: { query: {} } },
  { method: 'get', path: '/findings/fixes', summary: 'By fix: one card per fix across devices (ignored devices left out), the most urgent first, each with the devices it applies to. The limit=1 count is answered from a kept answer computed in the background, and so is the first page, narrowed by status or not, once it was asked for: stale while a newer one is computed; on a box that never computed the count, 503 findings_preparing with error.done and error.total (lists ready). Any other list state is computed on the request', stories: ['S-MIT-1', 'S-TIER-1'], role: 'viewer',
    query: z.object({ q, status: statusFilter, severity: severityFilter, offset, limit }), response: FixCards, example: { query: {} } },
  { method: 'get', path: '/findings/possible', summary: 'Possible findings: CVEs of software the devices run that Vedette cannot decide (ignored devices left out), each with why it is undecided and any check of its advisories; never part of the open totals. A finding of the same device, CVE and line wins. The first page with no filter (and the limit=1 counts, and Not decided and Review read whole) is answered from a kept answer computed in the background: stale while a newer one is computed; on a box that never computed it, 503 findings_preparing with error.done and error.total (lists ready). Any other list state is computed on the request', stories: ['S-MIT-1'], role: 'viewer',
    query: z.object({ q, device: deviceFilter, state: z.enum(['possible', 'proposal', 'settled']).optional().describe('One state; absent: every row but the settled ones'), offset, limit }),
    response: PossibleList, example: { query: {} } },
  { method: 'get', path: '/findings/possible/audit', summary: 'Every possible CVE grouped by why it is undecided, with the rows or advisory text that blocked the decision: what to teach the box to decide by itself', stories: ['S-MIT-1'], role: 'viewer',
    response: z.object({ groups: z.array(UndecidedGroup) }) },
  { method: 'get', path: '/findings/coverage', summary: 'Decision coverage of the last match pass: pairs decided by source, undecided by cause, lines by identity method', stories: ['S-MIT-1'], role: 'admin',
    response: Coverage, example: { query: {} } },
  { method: 'get', path: '/findings/devices/{id}/not-compared', summary: 'Per software line of a device, the CVEs that name its program without a version Vedette can compare: in no list of findings and no count of them, since nobody can act on one there', stories: ['S-MIT-1'], role: 'viewer',
    params: z.object({ id: z.string().min(1).max(96) }), response: NotCompared, example: { params: { id: 'a-1' } } },
  { method: 'get', path: '/findings/possible/check', summary: 'Whether a check of possible findings can run, and how the last one stands', stories: ['S-MIT-1'], role: 'viewer', response: PossibleCheckState },
  { method: 'post', path: '/findings/possible/check', summary: 'Check possible findings (of one device, or all): queued in front of the research worker, which checks them at once beside what is due, each possible CVE with no check yet (at most 40 evidence identities), once per evidence: the box reads the CVE\'s reference pages itself and decides when the vendor\'s ranges do; only the rest goes to the AI. 409 ai_unavailable, nothing_to_check. Audit findings.possible_checked', stories: ['S-MIT-1'], role: 'operator',
    body: z.object({ device: z.string().max(96).optional() }), response: PossibleCheckRun },
  { method: 'post', path: '/findings/rematch', summary: 'Identify and match every device again now instead of at the next hourly pass: the inventory first identifies every device\'s software again (audit inventory.software_identified_again), then the pass matches every device in full (no device keeps its match), started at once; it answers while the pass runs on (running true). While a pass runs the request is queued (queued true, estimate_seconds the length of the last pass, 0 when none ran since the start) and runs right after it; one request waits at most, a second one is the first. While the first load of the vulnerability data has not ended the pass is kept for its end (waiting_data true). 409 not_started when the box cannot start it. Audit findings.rematch_requested', stories: ['S-CORE-1'], role: 'admin', response: z.object({ running: z.boolean(), queued: z.boolean().describe('A pass was running: this request waits for it and runs right after'), estimate_seconds: z.number().int().min(0).describe('queued: how long the last pass took, as the estimate of the wait; 0 when none ran since the start or not queued'), waiting_data: z.boolean().describe('The first load of the vulnerability data has not ended: nothing is matched yet; the pass runs, as asked, once it has (running false)') }) },
  { method: 'get', path: '/findings/devices/{id}/first-match', summary: 'The AI check of each product line of the device whose last match found no CVE (FirstMatchCheck): what the AI was asked once per product and version, what Vedette kept of its answer. Empty when no such line, and for a line not checked yet while no AI profile can run the automatic reading or it is off (the check is skipped then)', stories: ['S-MIT-1', 'S-INV-1'], role: 'viewer',
    params: z.object({ id: z.string().min(1).max(96) }), response: z.object({ checks: z.array(FirstMatchCheck).max(3) }) },
  { method: 'post', path: '/findings/devices/{id}/check-mute', summary: 'Hide (muted true) or show again the "can\'t check yet" marker of a device, and its count on Home. A light mute: matching is untouched, it is never ignore; it clears itself when a version or another software line arrives. 409 not_applicable when the device is not in that state. Audit findings.check_muted / findings.check_unmuted', stories: ['S-INV-1'], role: 'operator',
    params: z.object({ id: z.string().min(1).max(96) }), body: z.object({ muted: z.boolean() }), response: z.object({ muted: z.boolean() }) },
  { method: 'post', path: '/findings/version-skip', summary: 'Skip (skip true) or bring back the prompt of software lines: the version a line waits for, or the move of a program out of support (support_ended). Matching is untouched; an exploited CVE that reaches a line later brings its prompt back. 409 not_applicable when a line has neither prompt; nothing is written then. One audit row per line: findings.version_skipped / findings.version_unskipped', stories: ['S-MIT-1'], role: 'operator',
    body: z.object({ lines: z.array(z.object({ device: z.string().min(1).max(96), software: z.string().max(96).describe('Empty: the device\'s firmware') })).min(1).max(MAX_HANDLE), skip: z.boolean() }), response: z.object({ skipped: z.boolean() }) },
  { method: 'post', path: '/findings/possible/{id}/confirm', summary: 'Confirm the AI proposal of one possible CVE (the question): affected records the finding, its confirmation from who stated the version, never from the AI (admin, as answering affected); not affected answers the question not affected (operator). 404 not_found when there is no waiting proposal. Audit findings.proposal_confirmed', stories: ['S-MIT-1'], role: 'operator',
    params: z.object({ id: z.string().min(1).max(96) }), response: z.object({ finding: z.string().nullable().describe('affected: the finding'), ...withOutcome }) },
  { method: 'get', path: '/findings/review', summary: 'Review AI answers: the AI\'s answers for possible CVEs, affected and not affected, which open and close nothing by themselves and wait for a person (ignored devices left out), exploited first, with how the AI researched each. The first page with no filter (and the limit=1 counts, and Not decided and Review read whole) is answered from a kept answer computed in the background: stale while a newer one is computed; on a box that never computed it, 503 findings_preparing with error.done and error.total (lists ready). Any other list state is computed on the request', stories: ['S-MIT-1', 'S-AI-6'], role: 'viewer',
    query: z.object({ q, device: deviceFilter, software: z.string().max(96).optional().describe('One software line'),
      confidence: z.enum(['high', 'medium', 'low']).optional().describe('The AI\'s own confidence'),
      evidence: z.enum(['checked', 'unchecked']).optional().describe('checked: the box found the quote; unchecked: it did not'), offset, limit }),
    response: ReviewList, example: { query: {} } },
  { method: 'post', path: '/findings/review/confirm', summary: `Confirm AI answers at once, at most ${MAX_HANDLE}, in one transaction: not affected answers the question not affected (Handled, reopenable); affected records the finding, as confirming one proposal does, and needs an admin (an operator\'s request leaves those rows waiting: skipped needs_admin). A not affected row whose CVE is exploited is confirmed only when include_exploited names its CVE; an exploited list that cannot be read confirms nothing. Audit findings.proposal_confirmed`, stories: ['S-MIT-1'], role: 'operator',
    body: z.object({ ids: z.array(z.string().min(1).max(96)).min(1).max(MAX_HANDLE).describe('The questions (PossibleRow.id)'),
      include_exploited: z.array(cve).max(MAX_HANDLE).optional().describe('The exploited CVEs the person ticked by name; absent: no exploited CVE is confirmed') }),
    response: ReviewConfirmed.extend(withOutcome) },
  { method: 'post', path: '/findings/possible/checks/{key}/reject', summary: 'Reject an AI proposal, or the AI\'s reading of a vendor\'s statement (the key of a check or of a reading): it stays stored (the same evidence or page is never applied again) and the CVE is possible again on every device that shares it; a finding the reading opened closes at once (every device on the line is matched again). Audit findings.proposal_rejected or findings.ai_reading_rejected', stories: ['S-MIT-1'], role: 'operator',
    params: z.object({ key: z.string().regex(/^[0-9a-f]{64}$/) }), response: okOutcome },
  { method: 'get', path: '/findings/answered', summary: 'The questions a person answered "not affected" (ignored devices left out), the newest first: each can be asked again', stories: ['S-MIT-1'], role: 'viewer',
    query: z.object({ device: deviceFilter, offset, limit }), response: AnsweredList, example: { query: {} } },
  { method: 'get', path: '/findings/handled', summary: 'Handled: findings by handling, the newest first, each with who and how', stories: ['S-MIT-1'], role: 'viewer',
    query: z.object({ q, resolution: z.string().max(200).optional().describe('Comma-separated resolutions; an unknown value: 400 bad_filter'), device: deviceFilter,
      from: iso.optional().describe('Handled at or after'), to: iso.optional().describe('Handled at or before'),
      corrections: z.enum(['true', 'false']).optional().describe('true: also list the findings Vedette closed because it corrected its own match (never a flaw that was handled); default false: leave them out, as the report does'),
      offset, limit }),
    response: HandledList, example: { query: {} } },
  { method: 'get', path: '/findings/public-review', summary: 'Needs review\'s public group: the exploited CVEs External exposure found on the public targets with evidence that does not prove the flaw (a version that does not compare, a possible backport, a library\'s version, a weak OpenVAS result); never part of the open findings. Read whole; empty while External exposure is off', stories: ['S-EXP-2', 'S-MIT-1'], role: 'viewer',
    response: PublicReview, example: { query: {} } },
  { method: 'get', path: '/findings/overview', summary: 'Home: open findings and devices by status, the queue length, the fixes to do first and the 30-day trend', stories: ['S-MIT-1', 'S-UI-1'], role: 'viewer',
    response: Overview },
  { method: 'get', path: '/findings/{id}/view', summary: 'One finding as every place shows it: status, urgency with reasons, severity, verification, handling, fix and history', stories: ['S-MIT-1', 'S-MIT-3'], role: 'viewer',
    params: idParams, response: View, example: { params: { id: 'fv-fw01-ssh-1' } } },
  { method: 'post', path: '/findings/handle', summary: `Mark findings of one device as handled, with one note: by ids (at most ${MAX_HANDLE}) or every open finding of one fix on one device; findings that already have this handling are skipped; one history and audit row per finding, all or nothing. 409 still_reported: patched on a finding the device's latest reading still shows inside the affected versions (the message names the reading); nothing is written, and the same request with confirm keeps the mark`, stories: ['S-MIT-1'], role: 'operator',
    body: z.object({
      ids: z.array(findingId).min(1).max(MAX_HANDLE).optional().describe('These findings; all of one device (else 400 many_devices). Not with device and fix'),
      device: z.string().max(96).optional().describe('With fix: that device'),
      fix: z.string().max(400).optional().describe('With device: the Fix.key whose open findings on the device are handled'),
      software: z.string().max(96).optional().describe('With device and fix: the software line of the block (FixBlock.software.id, FixDevice.software.id); absent: the block on no software line. Two lines of one product never share a handle'),
      resolution: Resolution, note: handleNote,
      until: z.iso.date().optional().describe('accepted only: the last day, from tomorrow to 365 days ahead (else 400 bad_until)'),
      review: z.iso.date().optional().describe(`mitigated only: the day to review the measure, from tomorrow to 365 days ahead (else 400 bad_review); ${MITIGATION_REVIEW_DAYS} days ahead when left out. The note is the measure and is required for mitigated (400 measure_required)`),
      confirm: z.boolean().optional().describe('true: keep "patched" although the latest reading still shows an affected version (after 409 still_reported); the finding opens again if the next reading still shows it'),
      ports: z.array(z.number().int().min(1).max(65535)).max(256).optional().describe('mitigated only (else 400 bad_ports): the TCP ports the measure closes, each an open port of these findings\' software lines as POST /findings/mitigation-ports lists them (else 400 bad_ports); each finding keeps those of its own line, and Vedette says when one of them answers a network scan again. [] = none chosen: any network reading of the software after the mark counts (noisier, never silent). Absent: every open port of each line, as read at the mark'),
      exclude_exploited: z.boolean().optional().describe('true: leave out, when the request is written, the findings that are exploited or under attack here (urgency layer 1 or 2), counted in exploited: a bulk offer made before the finding became exploited never closes it. Each is decided one at a time'),
    }),
    response: z.object({ handled: z.number().int().min(0), skipped: z.number().int().min(0).describe('Already handled this way, or left out as exploited'),
      exploited: z.number().int().min(0).describe('Of skipped: left out because exploited or under attack here (exclude_exploited)'),
      ports: z.array(z.number().int().min(1).max(65535)).optional().describe('mitigated: the TCP ports the handled findings are checked on, lowest first ("Vedette will tell you if port 22 answers again"); [] when none is: any network sighting of their software counts. Absent for any other resolution') }) },
  { method: 'post', path: '/findings/mitigation-ports', summary: `The open TCP ports the software lines of these findings (one device, at most ${MAX_HANDLE}) were read on over the network, for the Close dialog's Mitigated: the person picks the ones the measure closes (POST /findings/handle ports). Reads only`, stories: ['S-MIT-1'], role: 'operator',
    body: z.object({ ids: z.array(findingId).min(1).max(MAX_HANDLE).describe('The findings; all of one device (else 400 many_devices)') }),
    response: z.object({
      read: z.boolean().describe('false: the device could not be read now; ports is empty and a mark takes no port (any network sighting counts)'),
      remark: z.boolean().describe('true: every one of the findings is already marked mitigated and its mark names the ports it watches (each port\'s marked): marking it again offers the same choice, and a port not marked is new since'),
      ports: z.array(z.object({
        port: z.number().int().min(1).max(65535),
        software: z.string().max(200).describe('The software read on it ("OpenSSH 9.6p1"); the line of the first finding that has it'),
        findings: z.number().int().min(1).describe('How many of the findings have their line on this port'),
        seen_at: iso.describe('The newest network reading of the port'),
        marked: z.boolean().describe('remark: the mark of one of the findings watches this port; false otherwise'),
      })).max(256).describe('Lowest first'),
    }) },
  { method: 'post', path: '/findings/{id}/reopen', summary: 'Open a handled finding again (a person\'s handling was a mistake); history and audit', stories: ['S-MIT-1'], role: 'operator',
    params: idParams, body: z.object({ note: z.string().max(500) }), response: View },
  { method: 'post', path: '/findings/{id}/verify', summary: 'Confirm vulnerability on your own word: verified by a person; the note says what makes you sure; history and audit', stories: ['S-MIT-1'], role: 'admin',
    params: idParams, body: z.object({ note: z.string().max(500).describe('At least 3 characters') }), response: View },
  { method: 'post', path: '/findings/{id}/identity/reject', summary: 'Not this product: the software of a finding opened through a chosen product (the AI\'s identification, or the package\'s metadata) is not that product. Stored for the software\'s name (every device with it; for metadata, per package name and vendor), it wins: that product is never chosen for the name again, and every finding resting on the choice closes at once (matched again). A second click changes nothing. 404 not_found when the finding does not rest on a chosen product. Audit findings.ai_identity_rejected or findings.metadata_identity_rejected', stories: ['S-MIT-1'], role: 'operator',
    params: idParams, response: okOutcome },
  { method: 'post', path: '/findings/{id}/identity/confirm', summary: 'Confirm product: the software line of a finding its package metadata opened is the product the metadata names. Stored for that one line, pinned to what its package metadata says now (any later change of it and the confirmation no longer applies); the product is then the line\'s own, so the vendor\'s data decides its CVEs both ways (an exploited CVE whose affected releases start above the version still closes only on a person\'s answer). The device is matched again at once. A second click changes nothing. 404 not_found when the finding does not rest on a metadata identity (the AI\'s choice is never confirmed); 409 identity_changed when the line no longer gives that product. Audit findings.metadata_identity_confirmed', stories: ['S-MIT-1'], role: 'operator',
    params: idParams, response: okOutcome },
  { method: 'post', path: '/findings/{id}/identity/unconfirm', summary: 'Undo Confirm product: the confirmation of the finding\'s software line is removed and the device is matched again at once; the metadata identity is weak again. A line with no confirmation changes nothing. 404 not_found when the finding does not rest on a metadata identity. Audit findings.metadata_identity_unconfirmed', stories: ['S-MIT-1'], role: 'operator',
    params: idParams, response: okOutcome },
  { method: 'post', path: '/findings/{id}/unverify', summary: 'Undo Confirm vulnerability: a finding a person confirmed is not confirmed again (one a scan or the device confirmed is refused, 409 not_confirmed_by_person); history and audit', stories: ['S-MIT-1'], role: 'admin',
    params: idParams, response: View },
  { method: 'post', path: '/findings/questions/{id}/answer', summary: 'Answer a question about one CVE on one device: affected records a finding confirmed by the person and needs an admin, as Confirm vulnerability does (an operator gets 403 forbidden); not affected closes the question (operator); history and audit', stories: ['S-MIT-1'], role: 'operator',
    params: z.object({ id: z.string().min(1).max(96) }), body: z.object({ answer: z.enum(['affected', 'not_affected']), note: z.string().max(500) }),
    response: z.object({ finding: z.string().nullable().describe('affected: the finding'), ...withOutcome }) },
  { method: 'post', path: '/findings/questions/ignore', summary: 'Ignore (bypass) every open question of one device, or of one software line of it: each is answered "not affected" in one transaction with one audit row; each is listed under Answered and can be asked again one by one. "Vedette cannot check this device" is left (operator)', stories: ['S-MIT-1'], role: 'operator',
    body: z.object({ device: z.string().min(1).max(96), software: z.string().max(96).optional().describe('One software line of the device; every open question of the device when left out'),
      questions: z.array(z.string().min(1).max(96)).min(1).max(MAX_QUESTIONS).optional().describe('Only these open questions of the scope (PossibleRow.id): the ones the person saw. An action on a list that hides or folds some of a line\'s questions always names them'), note: z.string().max(500) }),
    response: z.object({ answered: z.number().int().min(1).describe('Questions answered'), ...withOutcome }) },
  { method: 'post', path: '/findings/questions/accept-risk', summary: 'Accept the risk of one device, or of one software line of it, until a day, on your word: every open question there is answered "affected", the finding of each CVE it asks about is recorded and accepted until the day, and so is every open finding of the same scope, confirmed or suspected; one transaction, one summary audit row plus one history row per finding. The findings open again after the day; a CVE that matches later is a new question. "Vedette cannot check this device" is left. It records "affected" on your word, so it needs an admin as answering affected does (an operator gets 403 forbidden)', stories: ['S-MIT-1'], role: 'operator',
    body: z.object({ device: z.string().min(1).max(96), software: z.string().max(96).optional().describe('One software line of the device; the whole device when left out'),
      questions: z.array(z.string().min(1).max(96)).min(1).max(MAX_QUESTIONS).optional().describe('Only these open questions of the scope (PossibleRow.id): the ones the person saw. An action on a list that hides or folds some of a line\'s questions always names them. With it only their CVEs are accepted, no other finding'), note: z.string().max(500).describe('Why you accept it: at least 3 characters'),
      until: z.iso.date().describe('The last day of the acceptance, from tomorrow to 365 days ahead (else 400 bad_until)') }),
    response: z.object({ questions: z.number().int().min(0).describe('Questions answered affected'), findings: z.number().int().min(1).describe('Findings accepted until the day'), ...withOutcome }) },
  { method: 'post', path: '/findings/questions/mitigate', summary: `Mark one software line of a device, or one question, mitigated, on your word, with the measure that blocks the attack ("SSH turned off, managed from the console only"): every open question there is answered "affected", the finding of each CVE it asks about is recorded and handled as mitigated, and so is every open finding of a line scope; one transaction, one summary audit row (findings.mitigated_in_bulk) plus one history row per finding. A mitigation is not a close: the findings stay detected, a network reading newer than the mark that still reaches the flaw marks them "mitigation not seen" (notified once), and the review day reminds (notified once); nothing reopens or closes them by itself. It records "affected" on your word, so it needs an admin (an operator gets 403 forbidden). A whole device is refused (400 invalid: a measure blocks one service; name a line or a question). 404 not_found when nothing is open there`, stories: ['S-MIT-1'], role: 'operator',
    body: z.object({ device: z.string().min(1).max(96), software: z.string().max(96).optional().describe('One software line of the device: its open questions and open findings (software or questions is required)'),
      questions: z.array(z.string().min(1).max(96)).min(1).max(MAX_QUESTIONS).optional().describe('Only these open questions of the scope (PossibleRow.id): the ones the person saw. An action on a list that hides or folds some of a line\'s questions always names them. With it only their CVEs are marked, no other finding'),
      note: z.string().max(500).describe('The measure that blocks the attack: at least 3 characters (else 400 measure_required)'),
      review: z.iso.date().optional().describe(`The day to review the measure, from tomorrow to 365 days ahead (else 400 bad_review); ${MITIGATION_REVIEW_DAYS} days ahead when left out`) }),
    response: z.object({ questions: z.number().int().min(0).describe('Questions answered affected'), findings: z.number().int().min(1).describe('Findings marked mitigated'),
      review: z.iso.date().describe('The review day the findings were given'), ...withOutcome }) },
  { method: 'post', path: '/findings/questions/{id}/unanswer', summary: 'Take back a "not affected" answer: the question is asked again in Needs your input (an "affected" answer made a finding and is changed on its page: 409 not_answered); audit', stories: ['S-MIT-1'], role: 'operator',
    params: z.object({ id: z.string().min(1).max(96) }), response: z.object({ id: z.string().describe('The question, open again'), ...withOutcome }) },
  { method: 'get', path: '/findings/outcome', summary: 'What came of a person\'s write for one device, read later (an answer whose outcome was pending): the findings Vedette opened, closed and opened again on the device since `since` (from their history, whoever made them), the questions open now and those asked since then (removed is null: not known later), and whether a match of the device still runs (pending) or the findings.match reader is not past `after` yet. other_changes: someone other than the reader changed the device\'s software since then. 400 bad_request: since not a time. 404 not_found: no such device', stories: ['S-INV-1', 'S-MIT-1'], role: 'viewer',
    query: z.object({ device: z.string().min(1).max(96), since: z.iso.datetime().describe('Outcome.since of the write'),
      after: z.string().regex(/^[0-9]{1,18}$/).optional().describe('Outcome.follow.after of the write; absent: 0'),
      others: z.enum(['true', 'false']).optional().describe('Outcome.follow.other_changes of the write: its answer already included other changes (old news the reader matched, a match running then); the read says so too') }),
    response: Outcome, example: { query: { device: 'a-bn340', since: '2026-01-01T00:00:00.000Z' } } },
  { method: 'get', path: '/findings', summary: 'The findings of one device in every state, newest first, each with its history: what a version entry, "I updated it" or "Not installed" changed on the device', stories: ['S-MIT-1', 'S-SCAN-3'], role: 'viewer',
    query: z.object({ asset: z.string().min(1).max(96) }), response: FindingList, example: { query: { asset: 'a-bn340' } } },
  { method: 'get', path: '/findings/{id}', summary: 'One finding: evidence, recommendation, compromise indicators, AI results', stories: ['S-MIT-1', 'S-MIT-3', 'S-SCAN-3', 'S-AI-2'], role: 'viewer',
    params: idParams, response: FindingDetail, example: { params: { id: 'f-1' } } },
  { method: 'post', path: '/findings/{id}/applied', summary: 'Log "Applied" for one recommendation item; does not change the status by itself', stories: ['S-MIT-1'], role: 'operator',
    params: idParams, body: z.object({ item: ApplyItem }), response: FindingDetail },
  { method: 'post', path: '/findings/{id}/ai', summary: 'Explain or draft a recommendation with the customer AI key (BYOK); fails if AI is off', stories: ['S-AI-2', 'S-MIT-1'], role: 'operator',
    params: idParams, body: z.object({ skill: z.enum(['explain', 'mitigation-config']) }), response: FindingDetail },
])
