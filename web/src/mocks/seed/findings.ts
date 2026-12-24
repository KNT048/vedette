// 3 sample findings tied to real KEV CVEs. Fixed ids: f-1 (NAS, confirmed), f-2 (WordPress, suspected), f-3 (Windows Server 2016, suspected).
// The findings module owns this file (it may add findings); other modules only read through findingsStore.
import type { Finding } from '@/lib/types'
import type { AiIdentity, Basis, CveSeverity, EventKind, FindingEvent, FixKind, Held, OtherHardware, PossibleCheck, PossibleDeferred, Reason, Resolution, UndecidedReason, Verified, Via, QuestionKind } from '@/features/findings/types'

const D = (days: number, h = 0) => new Date(Date.now() - days * 864e5 - h * 36e5).toISOString()

export function seedFindings(): Finding[] {
  return [
    {
      id: 'f-1', asset_id: 'a-nas02', cve: 'CVE-2022-27593', status: 'confirmed', severity: 'critical', confidence: 0.95, basis: 'scan',
      evidence: {
        summary: 'The nuclei-templates safe scan template for CVE-2022-27593 matched both conditions on the Photo Station of NAS-PHOTOS.',
        template: 'http/cves/2022/CVE-2022-27593.yaml',
        request: 'GET http://192.168.10.21/photo/… HTTP/1.1 (shortened)',
        response: 'HTTP/1.1 200 OK, the response body matches the template signature (shortened)',
        checked_at: D(0, 3),
      },
      first_seen: D(2), last_seen: D(0, 3), resolved_by: null, resolved_at: null, resolution_note: null,
      history: [{ ts: D(2), user: 'system', action: 'created', note: 'Matched product QNAP Photo Station' }, { ts: D(0, 3), user: 'system', action: 'confirmed', note: 'Confirmed by scan match' }],
    },
    {
      id: 'f-2', asset_id: 'a-web01', cve: 'CVE-2026-119977', status: 'suspected', severity: 'high', confidence: 0.5, basis: 'product',
      evidence: { summary: 'WEB01 runs WordPress (read from the generator tag, medium confidence). It is not yet known whether the version is in the affected range.', checked_at: D(0, 6) },
      first_seen: D(3), last_seen: D(0, 6), resolved_by: null, resolved_at: null, resolution_note: null,
      history: [{ ts: D(3), user: 'system', action: 'created', note: 'New KEV entry matches product WordPress Core' }],
    },
    {
      id: 'f-3', asset_id: 'a-srvad', cve: 'CVE-2026-96951', status: 'suspected', severity: 'high', confidence: 0.6, basis: 'version',
      evidence: { summary: 'SRV-AD runs Windows Server 2016 (identified by active scan). There is no installed-patch data to rule it out yet.', checked_at: D(1) },
      first_seen: D(24), last_seen: D(1), resolved_by: null, resolved_at: null, resolution_note: null,
      history: [{ ts: D(24), user: 'system', action: 'created', note: 'KEV entry matches Microsoft Windows' }],
    },
  ]
}

// ---------- The findings model (one row per device, CVE and software line), read by GET /findings/devices, /fixes, /input,
// /handled, /overview and /findings/{id}/view. Sample data only: invented host names, addresses of the sample network.

/** A stored finding, as the box keeps it: detection, handling and urgency are separate fields. */
export interface FindingRecord {
  id: string
  asset_id: string
  cve: string
  /** The software line; null only for a safe-check hit on a device with no row for the product. */
  software: { id: string; name: string; version: string | null } | null
  verified: Verified
  basis: Basis
  verified_by: string | null
  verified_at: string | null
  fix: { key: string; kind: FixKind; product: string; version: string | null; ref: string | null; url: string | null; channel?: 'public' | 'ubuntu_pro' | 'esu' }
  state: 'open' | 'handled'
  resolution: Resolution | null
  via: Via | null
  resolved_by: string | null
  resolved_at: string | null
  note: string | null
  accepted_until: string | null
  from_version: string | null
  to_version: string | null
  layer: 1 | 2 | 3 | 4 | 5
  urgency_at: string
  reasons: Reason[]
  internet: string | null
  first_seen: string
  last_seen: string
  reopened: { why: 'still_detected' | 'detected_again' | 'acceptance_expired'; at: string; by?: string | null } | null
  /** Open, and the data no longer detects it while nothing proves it gone: why it is held open (note and version: null when left out). */
  held?: (Omit<Held, 'note' | 'version'> & Partial<Pick<Held, 'note' | 'version'>>) | null
  /** Mitigated: the day the measure is due for review, whether that day came, and a network reading after the mark that still
   *  reached the flaw. */
  review_at?: string | null
  review_told?: boolean
  mitigation_seen?: { at: string; what: string } | null
  /** Mitigated: the ports the mark watches ([] none named: any network reading counts). */
  mitigation_ports?: number[] | null
  events: FindingEvent[]
  /** A finding a person confirmed from an AI proposal: the AI's check it rests on. */
  ai_check?: PossibleCheck
  /** A finding opened through the AI's identification of its software (no standard data names it). */
  identity?: AiIdentity
  /** Open: the vendor's own CVE record lists the CVE only on other hardware than the model the device states (the backend's
   *  Evidence.Hardware), and why Vedette keeps it open. */
  other_hardware?: OtherHardware | null
  /** Its CVE was published more than 12 months ago (the backend reads the day from the catalogue): at layer 4 or 5, an older CVE. */
  older?: boolean
  /** The CVE's EPSS score and publication day (YYYY-MM-DD), which order a list's rows; none when not set. */
  epss?: number | null
  published?: string | null
}

/** A question only a person can answer (not a finding). */
export interface QuestionRecord {
  id: string
  kind: QuestionKind
  asset_id: string
  software: { id: string; name: string; version: string | null } | null
  cve: string | null
  cves: number
  asked_at: string
  url: string | null
  command: string | null
  /** platform questions: the answers with what each decides, as the box computed them (contract.ts UncheckedAnswer). */
  choices: { label: string; platform?: { is?: string; not?: string[] }; ask?: 'pkg_version'[]; outcome?: 'affected' | 'not_affected' | 'package' | 'version' | 'unknown'; says?: string; chosen?: boolean; evidence?: string }[]
  /** older_line: the CVEs, the device's line and the newest fix of each newer line; no_range_data: whether the CVE lists versions. */
  cve_list?: string[]
  fixes?: string[]
  line?: string | null
  versions_listed?: boolean
  /** not_comparable: the build attribute NVD pins that decides it (edition, architecture, platform). */
  attribute?: 'edition' | 'architecture' | 'platform' | 'unlisted_line' | null
  /** A "not affected" answer, kept so it can be taken back; absent while the question waits. */
  answered?: { by: string; at: string }
  /** Why the CVE is undecided (a possible finding's reason); absent: the usual reason of its kind. */
  undecided?: { reason: UndecidedReason; ranges?: string[]; text?: string; url?: string }
  /** third_party_tested_build: the CVE record gives a fix, a workaround or the vendor's advisory (absent: it gives nothing from the vendor). */
  vendor_word?: boolean
  /** The update the line already needs covers this CVE: it is grouped under that action, not checked one by one. */
  deferred?: PossibleDeferred
  /** The program's release line is out of support: its undecided CVEs are one item (the server's SupportEnded). */
  ended?: { line: string; ended: string | null; cve: string | null }
}

const day = (days: number) => D(days).slice(0, 10)
const ahead = (days: number) => new Date(Date.now() + days * 864e5).toISOString().slice(0, 10)

/** The CVSS of the sample CVEs (null = no score). */
export const SAMPLE_SEVERITY: Record<string, CveSeverity | null> = {
  'CVE-2024-21762': { band: 'critical', score: 9.8, version: '3.1', vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' },
  'CVE-2024-23113': { band: 'critical', score: 9.8, version: '3.1', vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' },
  'CVE-2026-123158': { band: 'medium', score: 5.3, version: '3.1', vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N' },
  'CVE-2026-123159': { band: 'high', score: 7.5, version: '3.1', vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H' },
  'CVE-2026-123160': { band: 'low', score: 3.7, version: '3.1', vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N' },
  'CVE-2026-123890': { band: 'high', score: 8.1, version: '3.1', vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H' },
  'CVE-2026-119977': { band: 'high', score: 8.5, version: '4.0', vector: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N' },
  'CVE-2024-4577': { band: 'critical', score: 9.8, version: '3.1', vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' },
  'CVE-2025-29824': { band: 'high', score: 7.8, version: '3.1', vector: 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H' },
  'CVE-2026-21589': { band: 'high', score: 7.5, version: '3.1', vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N' },
  'CVE-2022-27593': { band: 'critical', score: 9.8, version: '3.1', vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' },
  'CVE-2026-114938': { band: 'high', score: 8.1, version: '3.1', vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H' },
  'CVE-2026-131402': null,
  'CVE-2025-21333': { band: 'high', score: 7.8, version: '3.1', vector: 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H' },
  'CVE-2024-49112': { band: 'critical', score: 9.8, version: '3.1', vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' },
  'CVE-2025-21418': { band: 'high', score: 7.8, version: '3.1', vector: 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H' },
  'CVE-2026-117730': { band: 'medium', score: 6.1, version: '3.1', vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N' },
  'CVE-2026-126041': { band: 'medium', score: 5.5, version: '3.1', vector: 'CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H' },
  'CVE-2026-109112': { band: 'medium', score: 4.3, version: '3.1', vector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N' },
  'CVE-2026-133790': { band: 'high', score: 7.5, version: '3.1', vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H' },
  'CVE-2026-133791': { band: 'medium', score: 6.5, version: '3.1', vector: 'CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H' },
  'CVE-2026-133792': { band: 'high', score: 7.5, version: '3.1', vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H' },
  'CVE-2026-133793': { band: 'medium', score: 5.9, version: '3.1', vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H' },
  'CVE-2026-133794': { band: 'medium', score: 6.5, version: '3.1', vector: 'CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H' },
  'CVE-2026-133795': { band: 'medium', score: 5.3, version: '3.1', vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N' },
}

const fixOf = (productKey: string, product: string, kind: FixKind, version: string | null, ref: string | null = null, url: string | null = null) =>
  ({ key: `${productKey}|${kind}|${version ?? ref ?? ''}`, kind, product, version, ref, url })
const ev = (days: number, kind: EventKind, extra: Partial<FindingEvent> = {}): FindingEvent =>
  ({ ts: D(days), actor: 'system', kind, layer: null, resolution: null, via: null, note: null, ...extra })
const kev = (added: number, due: number): Reason => ({ layer: 2, source: 'cisa-kev', name: 'CISA KEV', date: day(added), url: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog', detail: null, due: day(due) })
const edge = (since: number): Reason => ({ layer: 4, source: 'cvss', name: 'Critical on an edge device', date: day(since), url: null, detail: 'CVSS 9.8, network, no login', due: null })

type Open = Pick<FindingRecord, 'id' | 'asset_id' | 'cve' | 'software' | 'verified' | 'basis' | 'fix' | 'layer' | 'reasons'> & Partial<FindingRecord>
function open(f: Open, seen: number): FindingRecord {
  return {
    verified_by: null, verified_at: f.verified === 'no' ? null : D(seen), state: 'open', resolution: null, via: null, resolved_by: null, resolved_at: null, note: null,
    accepted_until: null, from_version: null, to_version: null, urgency_at: D(seen), internet: null, first_seen: D(seen), last_seen: D(0, 2), reopened: null,
    events: [ev(seen, 'created'), ...(f.layer < 5 ? [ev(seen, 'urgency_changed', { layer: f.layer })] : [])], ...f,
  }
}
function handled(f: Open & Pick<FindingRecord, 'resolution' | 'via' | 'resolved_by'> & Partial<FindingRecord>, seen: number, at: number): FindingRecord {
  const base = open(f, seen)
  return { ...base, ...f, state: 'handled', resolved_at: D(at), events: [...base.events, ev(at, 'handled', { actor: f.resolved_by!, resolution: f.resolution, via: f.via, note: f.note ?? null })] }
}

const OPENSSH = 'openbsd:openssh'
const ssh = { id: 's-fw01-ssh-agent', name: 'OpenSSH', version: '10.2p1' }
const fortios = { id: 's-fw01', name: 'FortiGate firewall', version: '7.2' }
const winSrv16 = { id: 's-srvad', name: 'Windows Server 2016', version: 'Server 2016 (1607)' }

/** SW-FLOOR3 (a-sw03, an EX4200-48T switch, the preview only): Junos OS CVEs Juniper's own records list only on other hardware.
 *  The switch states its model in an LLDP announcement, never in its SNMP answer, so Vedette keeps them open: two can be marked
 *  not relevant at once; one exploited and one with a public exploit are decided one at a time; NVD lists one more on every device,
 *  so the switch may be affected by it. One more Junos OS CVE is the switch's own. */
function otherHardwareSample(): FindingRecord[] {
  const junos = { id: 's-sw03', name: 'Junos OS', version: '12.3R12.4' }
  const fix = fixOf('juniper:junos', 'Junos OS', 'unknown', null, null, 'https://supportportal.juniper.example.com/s/security-advisories')
  const hw = (listed: string[], kept: OtherHardware['kept'] = 'unverified'): OtherHardware => ({ vendor: 'Juniper', listed, model: 'EX4200-48T', kept })
  const row = (n: number, layer: FindingRecord['layer'], reasons: Reason[], other: OtherHardware | null, extra: Partial<FindingRecord> = {}) =>
    open({ id: `fv-sw03-junos-${n}`, asset_id: 'a-sw03', cve: `CVE-2026-13379${n}`, software: junos, verified: 'device', basis: 'device_version', fix, layer, reasons, other_hardware: other, ...extra }, 6)
  return [
    row(0, 2, [kev(20, 1)], hw(['SRX Series'], 'exploited')),
    row(1, 5, [], hw(['SRX Series', 'vSRX'])),
    row(2, 5, [], hw(['MX Series', 'PTX Series'], 'nvd_may_cover')),
    row(3, 5, [], hw(['QFX5000 Series', 'QFX10000 Series', 'ACX Series']), { held: { cause: 'hardware_unproved', at: D(1) } }),
    row(4, 3, [{ layer: 3, source: 'github-poc', name: 'GitHub', date: day(4), url: 'https://github.example.com/sample/junos-poc', detail: '3 independent authors', due: null }],
      hw(['SRX Series'], 'exploit_signal')),
    row(5, 5, [], null),
  ]
}

export function seedFindingRecords(): FindingRecord[] {
  return [
    // FW-HQ: an exploited FortiOS flaw, critical on an edge device and seen from the Internet; OpenSSH updates from the agent's version.
    open({ id: 'fv-fw01-fos-1', asset_id: 'a-fw01', cve: 'CVE-2024-21762', software: fortios, verified: 'device', basis: 'device_version',
      fix: fixOf('fortinet:fortios', 'FortiOS', 'update', '7.2.7', null, 'https://fortiguard.example.com/psirt/FG-IR-24-015'), layer: 2,
      reasons: [kev(300, 293), edge(320)], internet: day(1) }, 30),
    open({ id: 'fv-fw01-fos-2', asset_id: 'a-fw01', cve: 'CVE-2024-23113', software: fortios, verified: 'device', basis: 'device_version',
      fix: fixOf('fortinet:fortios', 'FortiOS', 'update', '7.2.7', null, 'https://fortiguard.example.com/psirt/FG-IR-24-029'), layer: 4, reasons: [edge(280)] }, 30),
    open({ id: 'fv-fw01-ssh-1', asset_id: 'a-fw01', cve: 'CVE-2026-123159', software: ssh, verified: 'device', basis: 'package', fix: fixOf(OPENSSH, 'OpenSSH', 'update', '10.6'), layer: 5, reasons: [] }, 12),
    open({ id: 'fv-fw01-ssh-2', asset_id: 'a-fw01', cve: 'CVE-2026-123158', software: ssh, verified: 'device', basis: 'package', fix: fixOf(OPENSSH, 'OpenSSH', 'update', '10.6'), layer: 5, reasons: [], older: true, epss: 0.31, published: '2025-08-02' }, 12),
    open({ id: 'fv-fw01-ssh-3', asset_id: 'a-fw01', cve: 'CVE-2026-123160', software: ssh, verified: 'device', basis: 'package', fix: fixOf(OPENSSH, 'OpenSSH', 'update', '10.6'), layer: 5, reasons: [], epss: 0.02, published: '2026-09-14' }, 12),
    // RT-BACKUP: updated past the fix the CVE record states for the 7.13 line; a range per line is no proof, so it stays open until confirmed.
    open({ id: 'fv-rt02-ros-1', asset_id: 'a-rt02', cve: 'CVE-2026-124310', software: { id: 's-rt02-ros', name: 'RouterOS', version: '7.14' }, verified: 'device',
      basis: 'device_version', fix: fixOf('mikrotik:routeros', 'RouterOS', 'update', '7.13.5'), layer: 5, reasons: [],
      held: { cause: 'no_proof', at: D(1), version: '7.14', note: 'The device now runs RouterOS 7.14, past 7.13.5, the release the CVE record states fixes the 7.13 line (Vedette found 7.12.1 affected). The record lists one range per release line, not every affected release, so Vedette does not take it as proof and keeps the finding open until you confirm it is patched.' } }, 20),
    // BN340: exploited per Rapid7 (not in CISA KEV), read from a scan banner only: not confirmed yet, no safe check.
    open({ id: 'fv-bn340-ssh-1', asset_id: 'a-bn340', cve: 'CVE-2026-123890', software: { id: 's-bn340-ssh', name: 'OpenSSH', version: '10.2' }, verified: 'no', basis: 'banner_version',
      fix: fixOf(OPENSSH, 'OpenSSH', 'update', '10.6'), layer: 2,
      reasons: [{ layer: 2, source: 'rapid7', name: 'Rapid7', date: day(1), url: 'https://www.rapid7.example.com/blog/post/sample', detail: null, due: null }] }, 1),
    open({ id: 'fv-bn340-ssh-2', asset_id: 'a-bn340', cve: 'CVE-2026-123159', software: { id: 's-bn340-ssh', name: 'OpenSSH', version: '10.2' }, verified: 'no', basis: 'banner_version',
      fix: fixOf(OPENSSH, 'OpenSSH', 'update', '10.6'), layer: 5, reasons: [] }, 12),
    // WEB01: a public exploit on WordPress confirmed by a safe check; PHP exploited, from a banner, a safe check exists.
    open({ id: 'fv-web01-wp-1', asset_id: 'a-web01', cve: 'CVE-2026-119977', software: { id: 's-web01-wp', name: 'WordPress website', version: '7.1.x' }, verified: 'scan', basis: 'scan',
      fix: fixOf('wordpress:wordpress', 'WordPress', 'update', '7.1.5'), layer: 3,
      reasons: [{ layer: 3, source: 'nuclei', name: 'Nuclei templates', date: day(3), url: 'https://github.com/projectdiscovery/nuclei-templates', detail: null, due: null },
        { layer: 3, source: 'github-poc', name: 'GitHub', date: day(2), url: 'https://github.example.com/sample/poc', detail: '244 stars', due: null }], internet: day(2) }, 3),
    open({ id: 'fv-web01-php-1', asset_id: 'a-web01', cve: 'CVE-2024-4577', software: { id: 's-web01-php', name: 'PHP', version: '8.1' }, verified: 'no', basis: 'banner_version',
      fix: fixOf('php:php', 'PHP', 'update', '8.1.29'), layer: 2, reasons: [kev(360, 339)] }, 20),
    // SRV-AD: the monthly update fixes an exploited flaw; another was marked patched and a newer reading still shows it.
    open({ id: 'fv-srvad-win-1', asset_id: 'a-srvad', cve: 'CVE-2025-29824', software: winSrv16, verified: 'device', basis: 'device_version',
      fix: fixOf('microsoft:windows_server_2016', 'Windows Server 2016', 'os_update', '14393.7969', 'KB5055521', 'https://msrc.example.com/update-guide'), layer: 2,
      reasons: [{ layer: 2, source: 'msrc', name: 'Microsoft', date: day(200), url: 'https://msrc.example.com/update-guide/vulnerability/CVE-2025-29824', detail: null, due: null }, kev(200, 179)] }, 40),
    { ...open({ id: 'fv-srvad-win-2', asset_id: 'a-srvad', cve: 'CVE-2026-21589', software: winSrv16, verified: 'device', basis: 'device_version',
      fix: fixOf('microsoft:windows_server_2016', 'Windows Server 2016', 'os_update', '14393.7969', 'KB5055521', 'https://msrc.example.com/update-guide'), layer: 5, reasons: [] }, 40),
      reopened: { why: 'still_detected', at: D(0, 5), by: null },
      events: [ev(40, 'created'), ev(3, 'handled', { actor: 'it@acme.example', resolution: 'patched', via: 'person', note: 'Updated over the weekend' }), ev(0, 'reopened', { note: 'Still detected after it was marked patched' })] },
    // NAS-PHOTOS: an exploited flaw a safe check confirmed.
    open({ id: 'fv-nas02-ps-1', asset_id: 'a-nas02', cve: 'CVE-2022-27593', software: { id: 's-nas02-ps', name: 'QNAP Photo Station', version: '6.0.20' }, verified: 'scan', basis: 'scan',
      fix: fixOf('qnap:photo_station', 'Photo Station', 'update', '6.0.22', null, 'https://www.qnap.example.com/en/security-advisory/qsa-22-24'), layer: 2, reasons: [kev(1500, 1479)] }, 2),
    // A printer nobody added yet, with a flaw the vendor has not fixed.
    open({ id: 'fv-prn03-fw-1', asset_id: 'a-prn03', cve: 'CVE-2026-131402', software: { id: 's-prn03-fw', name: 'Brother printer firmware', version: '1.05' }, verified: 'device', basis: 'device_version',
      fix: fixOf('brother:printer_firmware', 'Brother printer firmware', 'none_yet', null, 'BR-2026-07', 'https://support.brother.example.com/security'), layer: 5, reasons: [] }, 1),
    // PC-ACCOUNTS-01: one CVE on two Java lines side by side: two findings, each with its own fix.
    open({ id: 'fv-pc01-java8-1', asset_id: 'a-pc01', cve: 'CVE-2026-114938', software: { id: 's-pc01-java8', name: 'Eclipse Temurin JRE 8', version: '8u462' }, verified: 'device', basis: 'device_version',
      fix: fixOf('eclipse:temurin-8', 'Java 8', 'update', '8u501'), layer: 3,
      reasons: [{ layer: 3, source: 'github-poc', name: 'GitHub', date: day(3), url: 'https://github.example.com/sample/java-poc', detail: '5 independent authors', due: null }] }, 5),
    open({ id: 'fv-pc01-java21-1', asset_id: 'a-pc01', cve: 'CVE-2026-114938', software: { id: 's-pc01-java21', name: 'Eclipse Temurin JDK 21', version: '21.0.7' }, verified: 'device', basis: 'device_version',
      fix: fixOf('eclipse:temurin-21', 'Java 21', 'update', '21.0.9'), layer: 3,
      reasons: [{ layer: 3, source: 'github-poc', name: 'GitHub', date: day(3), url: 'https://github.example.com/sample/java-poc', detail: '5 independent authors', due: null }] }, 5),
    open({ id: 'fv-pc01-java21-2', asset_id: 'a-pc01', cve: 'CVE-2026-117730', software: { id: 's-pc01-java21', name: 'Eclipse Temurin JDK 21', version: '21.0.7' }, verified: 'device', basis: 'device_version',
      fix: fixOf('eclipse:temurin-21', 'Java 21', 'update', '21.0.9'), layer: 5, reasons: [] }, 5),
    // PC-ACCOUNTS-01: a program no standard data names; the customer's AI chose its product among the catalogue's, and the version is
    // inside that product's affected range: suspected, never confirmed, since only the version is the device's word.
    { ...open({ id: 'fv-pc01-ptracer-1', asset_id: 'a-pc01', cve: 'CVE-2026-126041', software: { id: 's-pc01-ptracer', name: 'Cisco Packet Tracer 8.2.1 64Bit', version: '8.2.1.118' },
      verified: 'no', basis: 'device_version', fix: fixOf('cisco:packet_tracer', 'Cisco Packet Tracer', 'update', '8.2.2'), layer: 5, reasons: [] }, 2),
      identity: { method: 'ai', title: 'Cisco Packet Tracer', vendor: 'cisco', product: 'packet_tracer', reason: 'The publisher is Cisco and the display name is Packet Tracer with its version.', model: 'gpt-5-mini', confirmed: null } },
    // WEB01: a database server from the vendor's own apt repository, which no catalogue names; its package metadata (maintainer address,
    // repository) points at the vendor, whose CVE records name the product: suspected until a person confirms the product.
    { ...open({ id: 'fv-web01-mongo-1', asset_id: 'a-web01', cve: 'CVE-2026-127310', software: { id: 's-web01-mongo', name: 'mongodb-org-server', version: '7.0.14' },
      verified: 'no', basis: 'device_version', fix: fixOf('mongodb:mongodb', 'MongoDB Server', 'update', '7.0.16'), layer: 5, reasons: [] }, 2),
      identity: { method: 'metadata', title: 'MongoDB Server', vendor: 'mongodb', product: 'mongodb', model: '', confirmed: null,
        reason: 'The package\'s maintainer address (mongodb.com) and repository (repo.mongodb.org) point at MongoDB, Inc., whose CVE records name this product.' } },

    // PC-ACCOUNTS-01: findings the customer's AI opened from the vendor's statement for the release line; one names the fix, one does not.
    ...AI_FOUND.map((f) => ({ ...open({ id: `fv-pc01-ai-${f.n}`, asset_id: 'a-pc01', cve: pcCve(f.n), software: JAVA, verified: 'no', basis: 'device_version',
      fix: { key: `temurin:jdk-21|update|${f.fixed ?? ''}`, kind: 'update' as const, product: 'Eclipse Temurin JDK 21', version: f.fixed, ref: null, url: ADVISORY }, layer: 5, reasons: [] }, 1),
      ai_check: aiFoundCheck(f.n) })),

    // Handled, each with who and how.
    handled({ id: 'fv-pc02-win-1', asset_id: 'a-pc02', cve: 'CVE-2025-21333', software: { id: 's-pc1', name: 'Windows', version: '11 Pro 23H2' }, verified: 'device', basis: 'device_version',
      fix: fixOf('microsoft:windows_11_23h2', 'Windows 11 23H2', 'os_update', '22631.4751', 'KB5050021'), layer: 2, reasons: [kev(300, 279)],
      resolution: 'patched', via: 'version_moved', resolved_by: 'system', from_version: '22631.4602', to_version: '22631.4751' }, 60, 2),
    handled({ id: 'fv-srvacc-sql-1', asset_id: 'a-srvacc', cve: 'CVE-2024-49112', software: { id: 's-srvacc-sql', name: 'Microsoft SQL Server', version: '2019' }, verified: 'device', basis: 'device_version',
      fix: fixOf('microsoft:sql_server_2019', 'SQL Server 2019', 'update', '15.0.4415.2'), layer: 4, reasons: [edge(120)],
      resolution: 'mitigated', via: 'person', resolved_by: 'it@acme.example', note: 'Port 1433 closed at the firewall until the update window',
      // a scan after the mark still reached the port, and the review day came: both wait for a person
      review_at: day(1), review_told: true, mitigation_seen: { at: D(0, 5), what: 'a network scan still saw Microsoft SQL Server 2019 answering on port 1433' } }, 30, 4),
    handled({ id: 'fv-pc03-win-1', asset_id: 'a-pc03', cve: 'CVE-2025-21418', software: { id: 's-pc2', name: 'Windows', version: '10 Pro 22H2' }, verified: 'device', basis: 'device_version',
      fix: fixOf('microsoft:windows_10_22h2', 'Windows 10 22H2', 'os_update', '19045.5487', 'KB5051974'), layer: 5, reasons: [],
      resolution: 'accepted', via: 'person', resolved_by: 'admin@acme.example', note: 'Replaced next month', accepted_until: ahead(30) }, 20, 6),
    handled({ id: 'fv-web01-wp-2', asset_id: 'a-web01', cve: 'CVE-2026-109112', software: { id: 's-web01-wp', name: 'WordPress website', version: '7.1.x' }, verified: 'no', basis: 'banner_version',
      fix: fixOf('wordpress:wordpress', 'WordPress', 'update', '7.1.5'), layer: 5, reasons: [],
      resolution: 'not_relevant', via: 'data_corrected', resolved_by: 'system' }, 9, 1),
    // the preview only: the unit tests count the sample's findings without this switch (seed/assets.ts adds it the same way)
    ...(import.meta.env.MODE === 'test' ? [] : otherHardwareSample()),
  ]
}

/** "Another system" on an OpenSSH line, as the box words it for CVE-2026-123158 (Alpine only). */
const ANOTHER_SSH = 'Not affected: CVE-2026-123158 affects only Alpine Linux, and the question closes. Vedette asks again if what it reads of OpenSSH changes (another port, another source).'

export function seedQuestions(): QuestionRecord[] {
  const line = (n: number, cve: string): QuestionRecord => ({ id: `fq-nas01-line-${n}`, kind: 'older_line', asset_id: 'a-nas01', software: { id: 's-nas01', name: 'Synology NAS (DSM)', version: '7.2' },
    cve, cves: 1, asked_at: D(1), url: null, command: null, choices: [], fixes: ['7.3.2-86009 Update 5', '7.4.1-90080 Update 1'], line: '7.2' })
  return [
    { id: 'fq-srvfile-sql', kind: 'version_needed', asset_id: 'a-srvfile', software: { id: 's-srvfile-sql', name: 'Microsoft SQL Server', version: null }, cve: null, cves: 4,
      asked_at: D(5), url: null, command: 'SELECT @@VERSION', choices: [], cve_list: ['CVE-2026-131810', 'CVE-2026-131811', 'CVE-2026-131812', 'CVE-2026-131813'] },
    { id: 'fq-bn340-platform', kind: 'platform', asset_id: 'a-bn340', software: { id: 's-bn340-ssh', name: 'OpenSSH', version: '10.2' }, cve: 'CVE-2026-123158', cves: 1,
      asked_at: D(2), url: 'https://security.alpinelinux.example.com/vuln/CVE-2026-123158', command: 'cat /etc/alpine-release',
      choices: [
        { label: 'Alpine Linux 3.23', platform: { is: 'Alpine Linux 3.23' }, outcome: 'package', says: 'Vedette then asks for the openssh package release (apk info -e -v openssh-server prints it).' },
        { label: 'Another system', platform: { not: ['alpine'] }, outcome: 'not_affected', says: ANOTHER_SSH },
      ] },
    // the Junos switch: OpenSSH 6.9 read from a scan banner; the device states JUNOS over SNMP, so "Another system" is suggested
    { id: 'fq-sw02-platform', kind: 'platform', asset_id: 'a-sw02', software: { id: 's-sw02-ssh', name: 'OpenSSH', version: '6.9' }, cve: 'CVE-2026-123158', cves: 1,
      asked_at: D(1), url: 'https://security.alpinelinux.example.com/vuln/CVE-2026-123158', command: null,
      choices: [
        ...['3.19', '3.20', '3.21', '3.22', '3.23'].map((b) => ({ label: `Alpine Linux ${b}`, platform: { is: `Alpine Linux ${b}` }, outcome: 'affected' as const, says: 'Affected: Vedette opens a finding of CVE-2026-123158 on OpenSSH.' })),
        { label: 'Another system', platform: { not: ['alpine'] }, outcome: 'not_affected', says: ANOTHER_SSH, chosen: true, evidence: 'The device states JUNOS 15.1R7.9 over SNMP.' },
      ] },
    { id: 'fq-nas01-range', kind: 'no_range_data', asset_id: 'a-nas01', software: { id: 's-nas01', name: 'Synology NAS (DSM)', version: '7.2' }, cve: 'CVE-2026-118204', cves: 1,
      asked_at: D(1), url: 'https://www.synology.example.com/en-global/security/advisory', command: null, choices: [] },
    // the vendor names fixes only on newer lines: one question per CVE
    line(1, 'CVE-2026-118210'), line(2, 'CVE-2026-118211'), line(3, 'CVE-2026-118212'),
    { id: 'fq-unk02-fgt', kind: 'not_comparable', asset_id: 'a-unk02', software: { id: 's-unk02-fgt', name: 'FortiGate', version: 'latest' }, cve: null, cves: 3,
      asked_at: D(1), url: null, command: 'get system status', choices: [], cve_list: ['CVE-2026-124401', 'CVE-2026-124402', 'CVE-2026-124403'] },
    ...routerQuestions(),
    ...researchQuestions(),
    ...sqlQuestions(),
    ...olderBuildQuestions(),
    ...distroQuestions(),
    ...deferredQuestions(),
  ]
}

/** CVEs a distribution has no word on yet for its own packages on the web server (waiting for the distribution, listed apart): one
 *  exploited CVE it lists for older releases only. */
function distroQuestions(): QuestionRecord[] {
  const curl = { id: 's-web01-curl', name: 'curl', version: '8.18.0' }
  const q = (n: number, cve: string, reason: 'distro_not_listed' | 'distro_other_releases'): QuestionRecord => ({
    id: `fq-web01-distro-${n}`, kind: 'no_range_data', asset_id: 'a-web01', software: curl, cve, cves: 1, asked_at: D(1), url: null, command: null, choices: [],
    undecided: { reason, ranges: ['cpe:2.3:a:haxx:curl:*:*:*:*:*:*:*:* [, 8.19.0)'] },
  })
  return [q(1, 'CVE-2026-900201', 'distro_not_listed'), q(2, 'CVE-2026-900202', 'distro_not_listed'), q(3, 'CVE-2023-900203', 'distro_other_releases')]
}

/** CVEs a third party reported for an older build it tested, on two lines of the accounting server: three the vendor never spoke
 *  about (reported only for an older build) and one whose record gives the vendor's fix (it stays in the main list); and one on the
 *  recorder, its only possible CVE. */
function olderBuildQuestions(): QuestionRecord[] {
  const remote = { id: 's-srvacc-remote', name: 'Remote Support Client', version: '6.4.2' }
  const ftp = { id: 's-srvacc-ftp', name: 'FTP Client', version: '2.18.0' }
  const q = (n: number, software: typeof remote, cve: string, builds: string[], extra: Partial<QuestionRecord> = {}): QuestionRecord => ({
    id: `fq-srvacc-old-${n}`, kind: 'no_range_data', asset_id: 'a-srvacc', software, cve, cves: 1, asked_at: D(4), url: null, command: null, choices: [],
    versions_listed: true, undecided: { reason: 'third_party_tested_build', ranges: builds.map((b) => `cpe:2.3:a:example:${software.id.slice(9)}:${b}:*:*:*:*:*:*:*`) }, ...extra,
  })
  return [
    q(1, remote, 'CVE-2016-900101', ['1.2.0']),
    q(2, remote, 'CVE-2019-900102', ['3.1.0']),
    q(3, remote, 'CVE-2025-900103', ['4.0.3', '5.9.1']),
    q(4, ftp, 'CVE-2019-900104', ['1.40.0']),
    q(5, ftp, 'CVE-2026-900105', ['2.11.0'], { vendor_word: true }),
    // a recorder whose only possible CVE is one of these: its badge and links still say so
    { ...q(6, { id: 's-nvr01-fw', name: 'Video Recorder Firmware', version: '4.2.0' }, 'CVE-2020-900106', ['2.0.1']), id: 'fq-nvr01-old-1', asset_id: 'a-nvr01' },
  ]
}

/** CVEs an update their line already needs covers: five on the web server's WordPress (the update to 7.1.5 is By fix's step, the
 *  finding behind it is the anchor) and three on the recorder, whose finding is fixed only by moving to another release. And the CVEs of
 *  a program whose release line is out of support, on two computers. */
function deferredQuestions(): QuestionRecord[] {
  const wp = { id: 's-web01-wp', name: 'WordPress website', version: '7.1.x' }
  const fw = { id: 's-nvr01-fw', name: 'Video Recorder Firmware', version: '4.2.0' }
  const q = (id: string, asset_id: string, software: QuestionRecord['software'], cve: string, over: Partial<QuestionRecord>): QuestionRecord => ({
    id, kind: 'no_range_data', asset_id, software, cve, cves: 1, asked_at: D(1), url: null, command: null, choices: [], undecided: { reason: 'no_ranges' }, ...over,
  })
  const update: PossibleDeferred = { anchor: 'fv-web01-wp-1', anchor_cve: 'CVE-2026-119977', fix_key: 'wordpress:wordpress|update|7.1.5', kind: 'update', version: '7.1.5', raised: false }
  const move: PossibleDeferred = { anchor: 'fv-nvr01-fw-1', anchor_cve: 'CVE-2020-900106', fix_key: null, kind: 'feature_update', version: null, raised: false }
  const net = (id: string) => ({ id, name: '.NET Runtime', version: '6.0.25' })
  const ended = { line: '6', ended: '2024-11-12', cve: null }
  return [
    ...[1, 2, 3, 4, 5].map((n) => q(`fq-web01-wp-${n}`, 'a-web01', wp, `CVE-2026-9003${String(n).padStart(2, '0')}`, { deferred: update })),
    ...[1, 2, 3].map((n) => q(`fq-nvr01-fw-${n}`, 'a-nvr01', fw, `CVE-2021-9004${String(n).padStart(2, '0')}`, { deferred: move })),
    ...[1, 2, 3, 4].map((n) => q(`fq-pc01-net-${n}`, 'a-pc01', net('s-pc01-net'), `CVE-2026-9005${String(n).padStart(2, '0')}`, { ended })),
    ...[1, 2].map((n) => q(`fq-srvad-net-${n}`, 'a-srvad', net('s-srvad-net'), `CVE-2026-9005${String(n).padStart(2, '0')}`, { ended })),
  ]
}

/** CVEs of the possible findings that are on an exploited list. */
export const POSSIBLE_EXPLOITED = new Set(['CVE-2026-250211', 'CVE-2026-250218', 'CVE-2026-250219', 'CVE-2026-240101', 'CVE-2026-240104', 'CVE-2026-240107', 'CVE-2026-240111', 'CVE-2026-240118', 'CVE-2026-240125', 'CVE-2026-240131',
  'CVE-2026-240133', 'CVE-2026-118204', 'CVE-2026-245502', 'CVE-2023-900203'])

/** The reasons the router's 30 possible CVEs are undecided, in turn: what a real record of a network OS often looks like. */
const ROUTER_REASONS: QuestionRecord['undecided'][] = [
  { reason: 'no_ranges' },
  { reason: 'exact_releases_only', ranges: ['cpe:2.3:o:mikrotik:routeros:7.15:*:*:*:*:*:*:* [7.15, 7.15]', 'cpe:2.3:o:mikrotik:routeros:7.16:*:*:*:*:*:*:* [7.16, 7.16]'] },
  { reason: 'ranges_start_at_branch_only', ranges: ['cpe:2.3:o:mikrotik:routeros:*:*:*:*:*:*:*:* [7.16, 7.16.2)'] },
  { reason: 'unparsed_vendor_text', text: 'RouterOS long-term releases are affected until the fix is published; stable 7.16.2 and later are not affected.', url: 'https://mikrotik.example.com/security/advisories' },
  { reason: 'eol_line_unlisted' },
  { reason: 'nvd_pending' },
]

/** A MikroTik router with 30 possible CVEs (exploited ones among them), some already checked: the realistic large case. */
function routerQuestions(): QuestionRecord[] {
  return Array.from({ length: 32 }, (_, i): QuestionRecord => {
    const cve = `CVE-2026-2401${String(i + 1).padStart(2, '0')}`
    const u = ROUTER_REASONS[i % ROUTER_REASONS.length]!
    return {
      id: `fq-rt02-${i + 1}`, kind: u.reason === 'eol_line_unlisted' ? 'older_line' : 'no_range_data', asset_id: 'a-rt02',
      software: { id: 's-rt02', name: 'MikroTik RouterOS', version: '7.14' }, cve, cves: 1, asked_at: D(3), url: 'https://mikrotik.example.com/security/advisories',
      command: null, choices: [], versions_listed: u.reason !== 'no_ranges', undecided: u, ...(u.reason === 'eol_line_unlisted' ? { line: '7.14', fixes: ['7.16.2 (stable)', '7.15.3 (long-term)'] } : {}),
    }
  })
}

/** A software line with a very long name on a server, three possible CVEs. */
function sqlQuestions(): QuestionRecord[] {
  const sw = { id: 's-srvacc-sql', name: 'Microsoft SQL Server 2019 Enterprise Edition (64-bit) with Reporting Services and Integration Services', version: '15.0.4385.2' }
  return [
    { id: 'fq-srvacc-1', kind: 'no_range_data', asset_id: 'a-srvacc', software: sw, cve: 'CVE-2026-245501', cves: 1, asked_at: D(2), url: null, command: null, choices: [], undecided: { reason: 'no_ranges' } },
    { id: 'fq-srvacc-2', kind: 'no_range_data', asset_id: 'a-srvacc', software: sw, cve: 'CVE-2026-245502', cves: 1, asked_at: D(2), url: null, command: null, choices: [], versions_listed: true,
      undecided: { reason: 'exact_releases_only', ranges: ['cpe:2.3:a:microsoft:sql_server_2019:15.0.4360.2:*:*:*:*:*:x64:* [15.0.4360.2, 15.0.4360.2]'] } },
    { id: 'fq-srvacc-3', kind: 'no_range_data', asset_id: 'a-srvacc', software: sw, cve: 'CVE-2026-245503', cves: 1, asked_at: D(2), url: null, command: null, choices: [], undecided: { reason: 'fetch_failed' } },
  ]
}

/** The evidence identity of one possible CVE (64 hex), as the match computes it from the CVE, the line and the version. */
export function checkKeyOf(q: Pick<QuestionRecord, 'id' | 'kind' | 'software' | 'undecided'>, cve: string): string {
  const reason = q.undecided?.reason
  // nothing a check can read decides these: the person's input does (the version, the system, the package release, the edition)
  if (q.kind === 'version_needed' || q.kind === 'platform' || q.kind === 'package_release' || reason === 'nvd_pending' || !q.software?.version) return ''
  // the distribution's word or a version only the device states decides these, not the vendor's advisory
  if (reason === 'version_from_network' || reason === 'package_unknown' || reason?.startsWith('distro_')) return ''
  let h = 2166136261
  let out = ''
  for (let round = 0; round < 8; round++) {
    for (const c of `${round}|${cve}|${q.software.id}|${q.software.version}`) h = Math.imul(h ^ c.charCodeAt(0), 16777619) >>> 0
    out += h.toString(16).padStart(8, '0')
  }
  return out
}

type Research = NonNullable<NonNullable<CheckRecord['reading']>['research']>
/** How the customer's AI researched one release line, as the box stores it: the layers that ran, the pages they read, the tokens. */
function researchOf(o: { tokens: number; pages: string[]; quote?: Research['quote_check']; inferred?: boolean; community?: boolean; confidence?: 'high' | 'medium' | 'low'; verdict?: string; fixedIn?: string; strong?: boolean; refused?: string[];
  later?: Research['detail']['released_after_fix'] }): Research {
  const verdict = o.verdict ?? 'not_affected'
  const confidence = o.confidence ?? 'high'
  const quote = o.quote ?? 'digest'
  const step = (layer: 'quick' | 'strong', model: string, profile: string, web: 'none' | 'provider', share: number) => ({
    layer, model, profile, web, excerpt_chars: 6200, tokens_in: Math.round(o.tokens * share * 0.8), tokens_out: Math.round(o.tokens * share * 0.2),
    searches: web === 'provider' ? 2 : 0, pages: o.pages, verdict, confidence, quote_check: quote, ...(o.refused ? { refused: o.refused } : {}),
  })
  return {
    layer: o.strong ? 'strong' : 'quick', quote_check: quote, tokens: o.tokens,
    detail: {
      mode: o.community ? 'community' : 'balanced', verdict, confidence: o.community ? '' : confidence, basis: o.inferred ? 'inferred' : 'stated', fixed_in: o.fixedIn ?? '', trap: '',
      note: o.community ? 'Shared by other Vedette boxes; this box found the quote in the CVE record.' : '',
      steps: o.community ? [] : o.strong ? [step('quick', 'qwen3:8b', 'Local quick', 'none', 0.3), step('strong', 'claude-sonnet-5', 'Strong cloud', 'provider', 0.7)] : [step('quick', 'qwen3:8b', 'Local quick', 'none', 1)],
      reader: 4, fallback: !!o.strong, fetch: { pages: o.pages.length, bytes: 48_000 * o.pages.length, excerpt_chars: 6200 },
      ...(o.later ? { released_after_fix: o.later } : {}),
      ...(o.community ? { community: { contributors: 3, vendor_domain: true } } : {}),
    },
  }
}
const ADVISORY = 'https://mikrotik.example.com/security/advisories/routeros-2026-07'
const JAVA = { id: 's-pc01-java21', name: 'Eclipse Temurin JDK 21', version: '21.0.7' }
const SUITE = { id: 's-pc01-suite', name: 'Microsoft 365 Apps for enterprise - en-us (Click-to-Run, Current Channel, 64-bit)', version: '16.0.18227.20162' }
/** The question about CVE n of the researched lines of PC-ACCOUNTS-01 (1 to 16 on the JDK, 17 and up on the long-named suite). */
const pcCve = (n: number) => `CVE-2026-2502${String(n).padStart(2, '0')}`
const pcq = (n: number) => ({ id: `fq-pc01-r-${n}`, kind: 'no_range_data' as const, software: n >= 17 ? SUITE : JAVA, undecided: { reason: 'no_ranges' as const } })
function researchQuestions(): QuestionRecord[] {
  return Array.from({ length: 22 }, (_, i): QuestionRecord => {
    const q = pcq(i + 1)
    return { id: q.id, kind: q.kind, asset_id: 'a-pc01', software: q.software, cve: pcCve(i + 1), cves: 1, asked_at: D(2), url: null, command: null, choices: [], undecided: q.undecided }
  })
}

/** The CVEs of the router the AI's reading opened a finding for: one names the release that fixes it, one (inferred) names none. */
const AI_FOUND = [
  { n: 15, fixed: '21.0.9', inferred: false, quote: 'JDK 21 releases through 21.0.8 are affected; fixed in 21.0.9.' },
  { n: 16, fixed: null, inferred: true, quote: 'The container package shares this code; every release of the package is affected.' },
] as const
export function aiFoundCheck(n: number): CheckRecord {
  const f = AI_FOUND.find((x) => x.n === n)!
  const cve = pcCve(n)
  const key = checkKeyOf(pcq(n), cve)
  return {
    key, decided_by: 'ai', verdict: 'affected', confidence: 'confident', reason: 'The vendor states that this release line is affected.', quote: f.quote,
    sources: [{ url: ADVISORY, title: 'MikroTik security advisory: RouterOS WinBox and WebFig', status: 'ok', cited: true }], model: 'qwen3:8b', checked_by: 'it@example.com', checked_at: D(0, 3), rejected: false,
    reading: { status: f.fixed ? 'fixed' : 'affected', line: '21', stated_line: '21', introduced: null, fixed_in: f.fixed, last_affected: null, host: 'mikrotik.example.com', vendor_page: true, quote_found: true,
      research: researchOf({ tokens: f.inferred ? 21_800 : 9_400, pages: [ADVISORY], verdict: 'affected', inferred: f.inferred, fixedIn: f.fixed ?? '', strong: f.inferred, confidence: f.inferred ? 'medium' : 'high' }) },
  }
}

/** A stored check of a possible CVE, keyed by its evidence identity. */
export type CheckRecord = PossibleCheck
const AI_SOURCES = [
  { url: 'https://mikrotik.example.com/security/advisories/routeros-2026-07', title: 'MikroTik security advisory: RouterOS WinBox and WebFig', status: 'ok' as const, cited: true },
  { url: 'https://nvd.example.org/vuln/detail', status: 'ok' as const },
  { url: 'https://blog.example.net/routeros-analysis', status: 'failed' as const, note: 'the page answered 403' },
]

/** The checks already made: AI proposals waiting (one exploited "not affected", confirmed one by one), an unsure one, a rejected one
 *  and two the box settled from the vendor's advisory. */
export function seedPossibleChecks(): Record<string, CheckRecord> {
  const rt = (i: number) => ({ id: `fq-rt02-${i}`, kind: 'no_range_data' as const, software: { id: 's-rt02', name: 'MikroTik RouterOS', version: '7.14' }, undecided: ROUTER_REASONS[(i - 1) % ROUTER_REASONS.length] })
  const at = D(0, 3)
  const ai = (q: ReturnType<typeof rt>, cve: string, verdict: CheckRecord['verdict'], confidence: CheckRecord['confidence'], quote: string, reason: string, extra: Partial<CheckRecord> = {}): [string, CheckRecord] => {
    const key = checkKeyOf(q, cve)
    return [key, { key, decided_by: 'ai', verdict, confidence, reason, quote, sources: AI_SOURCES, model: 'qwen3:8b', checked_by: 'it@example.com', checked_at: at, rejected: false, reading: null, ...extra }]
  }
  // the AI's reading of the vendor's statement for the release line (stored once per line, applied to every device on it)
  const reading = (host: string, status: NonNullable<CheckRecord['reading']>['status'], vendor: boolean, found = true, statedLine: string | null = '7.15') =>
    ({ reading: { status, line: '7.14', stated_line: statedLine, introduced: null, fixed_in: null, last_affected: null, host, vendor_page: vendor, quote_found: found, research: null } })
  const advisory = (q: ReturnType<typeof rt>, cve: string, quote: string): [string, CheckRecord] => {
    const key = checkKeyOf(q, cve)
    return [key, { key, decided_by: 'advisory', verdict: 'not_affected', confidence: null, reason: 'The vendor lists the affected releases from 7.15 on; 7.14 is older than the first affected release.',
      quote, sources: [AI_SOURCES[0]!], model: null, checked_by: 'it@example.com', checked_at: at, rejected: false, reading: null }]
  }
  const sql = { id: 'fq-srvacc-1', kind: 'no_range_data' as const, software: { id: 's-srvacc-sql', name: 'Microsoft SQL Server 2019 Enterprise Edition (64-bit) with Reporting Services and Integration Services', version: '15.0.4385.2' }, undecided: { reason: 'no_ranges' as const } }
  // the AI's "not affected" answers from its research of a release line, which wait for a person: varied confidence, pages, tokens and
  // evidence (one inferred, one whose quote was not found, one with no quote, one exploited, one from two layers)
  type Answer = { pages?: string[]; tokens: number; quote: string; confidence?: 'high' | 'medium' | 'low'; found?: boolean; inferred?: boolean; strong?: boolean; community?: boolean; reason?: string;
    later?: Research['detail']['released_after_fix'] }
  const answer = (q: ReturnType<typeof pcq>, cve: string, o: Answer): [string, CheckRecord] => {
    const found = o.found ?? o.quote !== ''
    const quote = !o.quote ? 'none' as const : found ? 'digest' as const : 'not_found' as const
    return ai(q, cve, 'not_affected', found && !o.later ? 'confident' : 'likely', o.quote, o.reason ?? 'The vendor names the releases this affects; this version is not among them.',
      { reading: { status: 'not_affected', line: '21', stated_line: '21', introduced: null, fixed_in: null, last_affected: null, host: 'vendor.example.com', vendor_page: true, quote_found: found,
        research: researchOf({ tokens: o.tokens, pages: o.pages ?? [ADVISORY], quote, confidence: o.confidence, inferred: o.inferred || !!o.later, strong: o.strong, community: o.community, later: o.later }) } })
  }
  // a line the vendor's 2018 list leaves out, first released in 2023: proposed not affected on the line's dated release sentence
  const HISTORY = 'https://vendor.example.com/java/release-history'
  const laterLine = answer(pcq(11), pcCve(11), { tokens: 16_400, pages: [ADVISORY, HISTORY], strong: true, confidence: 'medium',
    quote: 'Java SE 8u181, 10.0.2 and earlier are affected; fixed in 8u191 and 11.0.1.',
    reason: 'Java SE 21 was first released on 19 Sep 2023, as the release sentence below says: after this CVE was published on 16 Oct 2018 and after the fix shipped on 16 Oct 2018, and on a later line than every release the vendor\'s statement names (the latest: 11.0.1), which leaves the line out. The fix\'s day is from the sentence dating the fix, and the vendor does not name this line: confirm it, or reject it if the line is affected.',
    later: { line: '21', released: '2023-09-19', published: '2018-10-16', after: '2018-10-16', fix: '11.0.1', quote: 'Java SE 21 (LTS) | General availability: 19 September 2023', url: HISTORY,
      host: 'vendor.example.com', quote_check: 'live', fix_day: '2018-10-16',
      fix_quote: 'Java SE 11.0.1 and 8u191 were released on October 16, 2018 with the October Critical Patch Update.',
      fix_url: 'https://vendor.example.com/security-alerts/cpuoct2018', fix_host: 'vendor.example.com', fix_check: 'live' } })
  const PAGES = [ADVISORY, 'https://mikrotik.example.com/security/advisories', 'https://nvd.example.org/vuln/detail', 'https://cve.example.org/record']
  const answers: [string, CheckRecord][] = [
    answer(pcq(1), pcCve(1), { tokens: 8_200, quote: 'Only JDK 21.0.9 and later contain the affected parser; 21.0.7 is not affected.' }),
    answer(pcq(2), pcCve(2), { tokens: 11_900, pages: PAGES.slice(0, 2), quote: 'The flaw is in the new HTTP client added in 21.0.9; earlier updates do not contain it.' }),
    answer(pcq(3), pcCve(3), { tokens: 7_400, confidence: 'medium', quote: 'Updates before 21.0.9 do not ship the affected module.' }),
    answer(pcq(4), pcCve(4), { tokens: 9_100, pages: PAGES.slice(0, 3), quote: 'The long-term line 21 is not affected by this issue.' }),
    answer(pcq(5), pcCve(5), { tokens: 6_300, confidence: 'low', found: false, quote: 'We could not reproduce the issue on JDK 21.' }),
    answer(pcq(6), pcCve(6), { tokens: 14_600, pages: PAGES, confidence: 'medium', strong: true, quote: 'JDK 21.0.7 is outside the affected range 21.0.9 to 21.0.10.' }),
    answer(pcq(7), pcCve(7), { tokens: 18_300, pages: PAGES.slice(0, 2), confidence: 'medium', inferred: true, strong: true, quote: 'The same code ships in JDK 17 and is not affected below 17.0.15; JDK 21.0.7 predates it.' }),
    answer(pcq(8), pcCve(8), { tokens: 5_200, confidence: 'low', quote: '', reason: 'No page names this release line; the AI concluded it from the release notes.' }),
    answer(pcq(9), pcCve(9), { tokens: 9_800, quote: 'This issue was introduced in 21.0.9.' }),
    answer(pcq(10), pcCve(10), { tokens: 0, community: true, quote: 'Not affected: JDK 21.0.8 and earlier.' }), // shared by other boxes (flow 17)
    laterLine,
    answer(pcq(12), pcCve(12), { tokens: 7_700, quote: 'Releases below 21.0.9 are unaffected.' }),
    answer(pcq(13), pcCve(13), { tokens: 12_300, pages: PAGES.slice(0, 3), quote: 'Only the Windows installer of 21.0.10 is affected.' }),
    answer(pcq(14), pcCve(14), { tokens: 6_900, confidence: 'medium', quote: 'The vulnerable module is not built into this update.' }),
    answer(pcq(17), pcCve(17), { tokens: 8_100, quote: 'Only builds from 16.0.18400 are affected.' }),
    answer(pcq(18), pcCve(18), { tokens: 10_200, pages: PAGES.slice(0, 2), quote: 'The Current Channel build 16.0.18227 is not affected.' }),
    answer(pcq(19), pcCve(19), { tokens: 9_600, quote: 'Builds before 16.0.18300 do not include the component.' }),
    answer(pcq(22), pcCve(22), { tokens: 13_700, pages: PAGES.slice(0, 3), quote: 'Current Channel builds before 16.0.18300 do not include the affected component.' }),
    [aiFoundCheck(15).key, aiFoundCheck(15)], [aiFoundCheck(16).key, aiFoundCheck(16)],
  ]
  return Object.fromEntries([
    ...answers,
    ai(rt(1), 'CVE-2026-240101', 'affected', 'confident', 'RouterOS versions 7.10 through 7.15.2 are affected; upgrade to 7.15.3 or 7.16.2.',
      'The advisory names the range 7.10 through 7.15.2, which covers 7.14.'),
    ai(rt(2), 'CVE-2026-240102', 'not_affected', 'likely', 'Only devices running the container package are affected.', 'The advisory limits it to the container package; nothing says it is installed.'),
    ai(rt(8), 'CVE-2026-240108', 'unsure', null, 'RouterOS 7.14 is not affected by this issue.', 'A third-party analysis says 7.14 is not affected; the vendor\'s page says nothing about it.',
      { ...reading('blog.example.net', 'not_affected', false, true, '7.14'), sources: [{ url: 'https://blog.example.net/routeros-analysis', status: 'ok' as const, cited: true }] }),
    ai(rt(7), 'CVE-2026-240107', 'not_affected', 'confident', 'This issue affects RouterOS 7.15 and later releases only; 7.14 is not affected.', 'The vendor names 7.15 and later; 7.14 is older.',
      { reading: { ...reading('mikrotik.example.com', 'not_affected', true, true, '7.14').reading, research: researchOf({ tokens: 10_400, pages: PAGES.slice(0, 2), quote: 'digest', refused: ['https://cdn.example.net/mirror/routeros-advisory.html', 'https://paste.example.org/raw/7f3a'] }) } }),
    // unsure after both layers: what the AI tried is said on the Maybe affected row
    ai(rt(9), 'CVE-2026-240109', 'unsure', null, '', 'The pages do not name RouterOS versions.', {
      reading: { ...reading('mikrotik.example.com', 'unsure', true, false, null).reading, research: researchOf({ tokens: 15_200, pages: PAGES.slice(0, 3), verdict: 'unsure', confidence: 'low', quote: 'none', strong: true }) },
    }),
    ai(rt(10), 'CVE-2026-240110', 'unsure', null, 'All RouterOS v7 releases before 7.16 are affected.', 'The advisory says all v7 releases before 7.16.',
      { rejected: true, ...reading('mikrotik.example.com', 'fixed', true) }),
    [checkKeyOf(rt(19), 'CVE-2026-240119'), { key: checkKeyOf(rt(19), 'CVE-2026-240119'), decided_by: 'structured' as const, verdict: 'unsure' as const, confidence: null,
      reason: 'The CVE\'s reference pages have no advisory text the box can read (they may need a browser).', quote: '',
      sources: [{ url: 'https://portal.example.com/kb/A1190', status: 'failed' as const, note: 'the page has no advisory text the box can read (it may need a browser)' }],
      model: null, checked_by: 'system', checked_at: at, rejected: false, reading: null }],
    ai(rt(13), 'CVE-2026-240113', 'affected', 'likely', 'Versions up to 7.15 are vulnerable when WebFig is enabled.', 'The advisory says up to 7.15 with WebFig on.'),
    ai(sql, 'CVE-2026-245501', 'affected', 'likely', 'SQL Server 2019 CU28 and earlier are affected.', 'The bulletin lists SQL Server 2019 up to CU28; 15.0.4385.2 is CU28.'),
    advisory(rt(31), 'CVE-2026-240131', '7.15 versions from 7.15rc1 before 7.15.3'),
    advisory(rt(32), 'CVE-2026-240132', '7.16 versions before 7.16.2'),
  ])
}
