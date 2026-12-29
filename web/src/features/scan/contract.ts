// API contract of the scan module. UI types are derived from the schema here (types.ts).
import { z } from 'zod'
import { defineEndpoints } from '@/lib/contract'
import { TYPE_IDS } from '@/lib/deviceTypes'
import { JobProgress } from '@/lib/progress'

const iso = z.iso.datetime()
const hhmm = z.string().regex(/^([01]\d|2[0-3]):[0-5]\d$/).describe('HH:MM')
const day = z.number().int().min(1).max(7).describe('1 = Monday … 7 = Sunday')

export const ScanTarget = z.object({
  id: z.string().describe('device id (a-nas02) or ext:<target id> for a verified external target'),
  kind: z.enum(['internal', 'external']), device_kind: z.enum(TYPE_IDS).nullable().describe('Device type in the inventory; null for external targets'), label: z.string(), ip: z.string(),
  fragile: z.boolean().describe('Fragile, or not yet classified (kind unknown): only scanned when picked by hand, at a quarter of the speed'), findings: z.number().int(),
  pick_only: z.boolean().describe('Fragile, unclassified or added by hand: scanned only when a person ticks it in Scan now. The page never ticks it for you: not by default, not with Select all, not from a link'),
  selectable: z.boolean().describe('true when picking the target is enough (reason null); false otherwise, also for needs_consent'),
  reason: z.enum(['unapproved', 'excluded', 'out_of_scope', 'no_ip', 'regular_scan_never', 'unverified', 'expired', 'not_supported', 'needs_consent', 'not_local', 'ignored']).nullable()
    .describe('null when the target can be scanned by picking it. needs_consent: outside the automatic scope (its network scan turned off, added by hand and never turned on, its address outside the networks or reported only by its agent, or its address in doubt): it can be scanned only when POST /scans/runs also lists it in override, the person\'s consent for this run; the device\'s scan_scope (GET /inventory/devices) says which. no_ip: the device has no IP address in the inventory. regular_scan_never: a person set "never scan" on the device. not_local: the device\'s address is not a local address. ignored: a person ignored the device. not_supported: external targets are not scanned by this version yet'),
  box: z.boolean().describe('The Vedette box itself: pick_only, so it is scanned only when a person ticks it; sweeps, schedules, KEV rescans and Select all never include it'),
  mac: z.string().nullable().describe('For the picker search; null when unknown and for external targets'),
  vendor: z.string().nullable().describe('For the picker search; null when unknown and for external targets'),
  approved: z.boolean().describe('Approved in the inventory (picker filter); false for external targets'),
  last_seen: iso.nullable().describe('When the inventory last saw the device (picker filter); null for external targets'),
  suspected: z.number().int().min(0).describe('Open findings of the device not confirmed yet (distinct CVEs, closed ones left out); 0 for external targets'),
  checkable: z.number().int().min(0).describe('How many of the suspected findings have a safe check in the installed template pack: what a vulnerability check can confirm or rule out'),
  again: z.number().int().min(0).describe('Confirmed or mitigated findings with a safe check: a vulnerability check runs it again to see whether a fix holds. A device whose checkable and again are both 0 has nothing to check: POST /scans/runs leaves it out (400 nothing_to_check when no picked device has anything) and the schedule skips it'),
})
export const ScanScope = z.object({ networks: z.array(z.string()), commitment: z.object({ confirmed_at: iso, by: z.string() }).nullable().describe('Who allowed scanning the scope, and when (inventory scope_confirmed_at)') })
export const ScanConfig = z.object({
  window: z.object({ days: z.array(day).min(1), from: hhmm, to: hhmm }),
  rate: z.number().int().min(1).max(20).describe('requests per second'),
  exclusions: z.array(z.string()).max(200).describe('IP or CIDR'),
  stop_on_unresponsive: z.boolean(),
  unresponsive_after: z.number().int().min(2).max(20),
  auto_rescan: z.boolean(),
})
export const ScanConfigPatch = z.object({
  window: ScanConfig.shape.window.partial(), rate: ScanConfig.shape.rate, exclusions: ScanConfig.shape.exclusions,
  stop_on_unresponsive: z.boolean(), unresponsive_after: ScanConfig.shape.unresponsive_after, auto_rescan: z.boolean(),
  dangerous_checks: z.literal(false).describe('Rejected when true: no exploitation, no DoS'),
  version: z.string().max(64).describe('The version of the shared safety block this page read (version of GET /scans/config). Given and not the stored one: 409 safety_changed, nothing stored (#860). Left out: no check, so an exclusion added since the page loaded is replaced when exclusions are sent; this page is being replaced by Settings › Scanning (#850)'),
}).partial()
export const ScanConfigResponse = z.object({
  config: ScanConfig, scope: ScanScope,
  can_scan: z.boolean().describe('false while nobody allowed scanning on the box, or while the scanner in the scan container is not available'), block_reason: z.string().nullable(), dangerous_checks: z.literal(false),
  version: z.string().describe('Version of the shared safety block (window, rate, exclusions live in inventory INV-32; the same as GET /scanning safety.version); "" when this module keeps its own copy'),
})

export const RunStatus = z.enum(['queued', 'running', 'stopping', 'done', 'stopped', 'auto_stopped']).describe('queued: waits for the scan before it to end (a second Scan now queues behind it, never refused); running; stopping: Stop now was asked and the scan is ending; done; stopped; auto_stopped: ended early (a window that closed, an unresponsive device)')
export const RunResultKind = z.enum(['matched', 'not_matched', 'not_applicable', 'no_template', 'no_response', 'skipped'])
export const RunResultRow = z.object({
  target_id: z.string(), label: z.string(), ip: z.string(), template: z.string().nullable(), result: RunResultKind, finding_id: z.string().nullable(), note: z.string(),
})
export const IdentReason = z.enum(['host_down', 'extra_only', 'no_open_ports', 'filtered', 'no_version', 'os_unconfirmed', 'os_no_patch_level', 'os_low_confidence', 'gentle_only', 'timed_out', 'busy', 'unavailable', 'declared_by_hand', 'scanning_off', 'not_approved', 'out_of_scope', 'scope_not_confirmed', 'box', 'regular_scan_never', 'no_ip', 'not_scanned'])
export const RunIdentRow = z.object({
  target_id: z.string(), label: z.string(), ip: z.string(),
  found: z.array(z.string()).max(20).describe('What the identification recorded, in words: "Operating system: …", "Type: …", "Software: …". The OS line keeps the OS only when it is the one the device page shows now; otherwise it reads "Operating system: scan guess not used now"'),
  reason: IdentReason.nullable().describe('null: software with a version was recorded and compared with the KEV list. Otherwise why nothing was: host_down (no answer), extra_only (only the scan of its extra ports saw it, not the scan of its 1000 most used ports), no_open_ports (all closed), filtered (scan incomplete: the device answered but no port it was asked about did; the device or a firewall dropped or slowed the probes; never shown as a fact that it filters), no_version (services gave no product or version), os_unconfirmed (only an OS guess: shown, never matched; software added by a person or reported by an agent or SNMP is matched as always), os_no_patch_level (the device named its Windows release and build in its NTLM answer, not its monthly update level: shown, never matched; a full version added by a person or reported by an agent is), os_low_confidence (OS guess under 85%), scope_not_confirmed, box (the box or a decoy), regular_scan_never, gentle_only (fragile: gentle scan only), timed_out (scan incomplete: nmap gave up on the host), busy (older runs only: discovery was running nmap; identification now waits for it), unavailable (nmap not available or Active discovery off), declared_by_hand, scanning_off, not_approved, out_of_scope, no_ip, not_scanned'),
  note: z.string().describe("The box's sentence for the reason, shown as is"),
})
export const ScanRun = z.object({
  id: z.string(), trigger: z.enum(['manual', 'schedule', 'new_kev']), trigger_note: z.string().nullable(),
  started_at: iso, started_by: z.string(), ended_at: iso.nullable(), status: RunStatus,
  total: z.number().int(), done: z.number().int(), current: z.object({ label: z.string(), ip: z.string() }).nullable(),
  progress: JobProgress.nullable().describe('How far the current device is (#830): its phase, how far into it, an estimate of its end. Set while the run is running or stopping in this process; null otherwise'),
  results: z.array(RunResultRow), matched: z.number().int(), stop_reason: z.string().nullable(),
  identification: z.array(RunIdentRow).describe('One row per device of a Scan now run: what nmap identified first, or exactly why nothing was. Empty for scheduled scans and KEV rescans, and while the run is going'),
})
export const ProbeEntry = z.object({
  id: z.string(), ts: iso, run_id: z.string().nullable(), ip: z.string(), label: z.string(), template: z.string(), request: z.string(),
  result: z.enum(['matched', 'not_matched', 'no_response', 'banner', 'stopped', 'not_run', 'refused']).describe('stopped: the request was on its way when the scan was stopped; not_run: handed to nuclei, which printed nothing for it, so it did not run; refused: the scan worker refused the job (its own-IP check), nothing was sent'),
})
export const RescanEvent = z.object({
  id: z.string(), ts: iso, cve: z.string(), product: z.string(), devices: z.array(z.string()), latency_min: z.number().nullable(), run_id: z.string().nullable(),
  result: z.enum(['matched', 'clear', 'skipped_off', 'no_match', 'pick_only', 'stopped', 'expired_no_template', 'expired_scanner', 'expired_zone']).describe('clear: no match reported, never "not affected"; pick_only: every device that matches may only be scanned by a hand pick, devices names them; stopped: the run stopped before every device was done; expired_*: the rescan waited 7 days and was dropped, for no template in the installed pack, the scanner not ready, or the organization time zone unreadable; devices is empty, no run'),
})
export const CredTarget = z.object({
  id: z.string(), asset_id: z.string(), label: z.string(), host: z.string(), port: z.number().int(), username: z.string(),
  key_last4: z.string().describe('Last 4 characters only. The private key is stored encrypted on the box (SYS-4) and never shown or returned again'), created_at: iso,
  last_test: z.object({ ok: z.boolean(), ts: iso, message: z.string() }).nullable(),
})

export const endpoints = defineEndpoints([
  { method: 'get', path: '/scans/config', summary: 'Scan settings: time window, rate, exclusions, schedule, scope and who allowed scanning it', stories: ['S-SCAN-1', 'S-SCAN-4'], role: 'viewer', response: ScanConfigResponse },
  { method: 'put', path: '/scans/config', summary: 'Save scan settings (partial update); dangerous checks are always rejected. 409 safety_changed when the version sent is not the stored one', stories: ['S-SCAN-2', 'S-SCAN-4'], role: 'admin', body: ScanConfigPatch, response: ScanConfigResponse },
  { method: 'get', path: '/scans/targets', summary: 'Scannable targets and why others are not (unapproved device, out of scope, external IP the box has not seen for 30 days)', stories: ['S-SCAN-1'], role: 'viewer', response: z.object({ items: z.array(ScanTarget) }) },
  { method: 'get', path: '/scans/runs', summary: 'Scan history and the running scan, with per-device results: the newest 100 runs', stories: ['S-SCAN-1', 'S-SCAN-3', 'S-SCAN-4'], role: 'viewer', query: z.object({ asset: z.string().max(96).optional().describe('A device id (the device page\'s Last checks): only the runs that had this device among their targets, the newest 100 of them, however many runs of other devices came after') }), response: z.object({ items: z.array(ScanRun), engine_busy: z.boolean().describe('true while the scanner still works on a run that already shows stopped; a new scan is queued and sends nothing until it is free') }) },
  { method: 'post', path: '/scans/runs', status: 201, summary: 'Scan the chosen targets now (inside the automatic scope, or with the person\'s consent for a target whose reason is needs_consent, once scanning was allowed on the box); a chosen device with nothing to check (checkable and again both 0) is left out, and 400 nothing_to_check when none has anything. 400 needs_consent: a target needs consent and override does not list it; 400 bad_override: an override id targets does not list; 400 out_of_scope: a target that cannot be picked (its reason in the message). 403 forbidden: override from a role other than administrator. A check already queued or running is no refusal: this one is queued after it', stories: ['S-SCAN-1'], role: 'operator',
    body: z.object({
      targets: z.array(z.string()).min(1).max(200),
      override: z.array(z.string().max(96)).max(200).optional().describe('Device ids of targets whose reason is needs_consent that the person consented to scan in this run (the consent dialog): each must also be in targets (400 bad_override otherwise). The consent covers this run only, at the address the device has now (it is identified first, then checked; an address change stops it), and is audited per device (scan.pick). Nothing is stored on the device. It never crosses another reason. Schedules and KEV rescans never carry it. Administrators only: a non-empty override from another role is 403 forbidden, nothing started'),
    }), response: ScanRun },
  { method: 'post', path: '/scans/runs/{id}/stop', summary: 'Stop a scan now (takes effect within 5 seconds)', stories: ['S-SCAN-4'], role: 'operator', params: z.object({ id: z.string() }), response: ScanRun },
  { method: 'get', path: '/scans/probes.csv', summary: 'Download the probe log (target, time, template) as CSV', stories: ['S-SCAN-4'], role: 'viewer', response: 'file' },
  { method: 'get', path: '/scans/probes', summary: 'Probe log, kept at least 90 days', stories: ['S-SCAN-4'], role: 'viewer', response: z.object({ items: z.array(ProbeEntry), retention_days: z.number().int() }) },
  { method: 'get', path: '/scans/events', summary: 'Log of automatic rescans when a new KEV entry has a scan template', stories: ['S-SCAN-2'], role: 'viewer', response: z.object({ items: z.array(RescanEvent), auto_rescan: z.boolean() }) },
  { method: 'get', path: '/scans/credentialed', summary: 'Servers scanned with an SSH account, and the state of the scan-credentialed module', stories: ['S-SCAN-5'], role: 'viewer', response: z.object({ items: z.array(CredTarget), enabled: z.boolean() }) },
  { method: 'post', path: '/scans/credentialed', status: 201, summary: 'Add a server for account-based scanning with an SSH private key (stored encrypted on the box, never shown again; only the last 4 characters are displayed)', stories: ['S-SCAN-5'], role: 'admin',
    body: z.object({ asset_id: z.string(), port: z.number().int().min(1).max(65535), username: z.string().regex(/^[a-z_][a-z0-9_-]{0,31}$/), private_key: z.string().max(16384) }), response: CredTarget },
  { method: 'delete', path: '/scans/credentialed/{id}', summary: 'Remove the scan account of a server', stories: ['S-SCAN-5'], role: 'admin', params: z.object({ id: z.string() }), response: null },
  { method: 'post', path: '/scans/credentialed/{id}/test', summary: 'Test the SSH connection with the stored key', stories: ['S-SCAN-5'], role: 'operator', params: z.object({ id: z.string() }), response: CredTarget },
])
