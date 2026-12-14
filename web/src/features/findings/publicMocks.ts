// The sample's public targets of External exposure as the findings model reads them (contract.ts DeviceRef.public, View.public,
// GET /findings/public-review): each target is one device of the lists (id ext:<target>), each exploited CVE a scan found at one place
// a finding (ext:<target>:<service>:<CVE>). The box reads them from External exposure on every answer; the sample keeps them as rows of
// the findings model (modelMocks.ts), with the facts External exposure states of each here.
//   198.51.100.2 (the box's own address, a public IP): FortiOS SSL VPN on 10443, proved by a check (a strong finding: open, in every
//     count, sharing "Update FortiOS to 7.2.7" with FW-HQ), its scan result naming one CVE more; GitLab on 10443 by its product name only
//     (weak: Needs review's public group, never counted open).
//   git.example.com (a name under example.com): Apache httpd on 443, closed because a later scan no longer found it.
import { daysAgo } from '@/mocks/db'
import type { Asset } from '@/lib/types'
import type { FindingRecord } from '@/mocks/seed/findings'
import { TREE_BOX_IP } from '@/features/exposure/treeSeed'
import type { CveSeverity, DeviceRef, PublicFacts } from './types'

/** The prefix of a public target's device id and of its findings' ids. */
export const PUBLIC_PREFIX = 'ext:'
export const isPublicId = (id: string) => id.startsWith(PUBLIC_PREFIX)

type Target = { id: string; value: string; kind: 'ip' | 'domain'; parent: string | null }
const TARGETS: Target[] = [
  { id: 'xt-14', value: TREE_BOX_IP, kind: 'ip', parent: null },
  { id: 'xt-12', value: 'git.example.com', kind: 'domain', parent: 'example.com' },
]
const targetOf = (assetId: string) => TARGETS.find((t) => PUBLIC_PREFIX + t.id === assetId)

/** The targets as the findings model joins its rows to devices (never devices of the inventory: no page, no badge, no count there). */
export function publicAssets(): Asset[] {
  return TARGETS.map((t) => ({
    id: PUBLIC_PREFIX + t.id, site: 'default', ip: t.kind === 'ip' ? t.value : '—', mac: null, hostname: t.value, kind: 'unknown', vendor: null, model: null, os: null,
    software: [], services: [], first_seen: daysAgo(60), last_seen: daysAgo(0), approved: true, fragile: false, origin: 'discovered',
  }))
}

/** A public target as the lists name it; null for a device of the inventory. */
export function publicRef(assetId: string): DeviceRef | null {
  const t = targetOf(assetId)
  if (!t) return null
  return { id: assetId, name: t.value, ip: t.kind === 'ip' ? t.value : null, kind: 'unknown', added: true, ignored: false, public: { target_id: t.id, kind: t.kind, parent: t.parent } }
}

/** What External exposure states of each sample finding, by its id (gone is read from the row: closed by a scan, scan_clear). */
const FACTS: Record<string, Omit<PublicFacts, 'gone'>> = {
  'ext:xt-14:xs-14-6:CVE-2024-21762': { target_id: 'xt-14', host: TREE_BOX_IP, port: 10443, issues: ['xi-26'], others: ['CVE-2024-23113'], basis: 'template', backport: false, qod: null, strong: true },
  'ext:xt-14:xs-14-4:CVE-2021-22205': { target_id: 'xt-14', host: TREE_BOX_IP, port: 10443, issues: ['xi-23'], others: [], basis: 'product', backport: false, qod: null, strong: false },
  'ext:xt-12:xs-12-1:CVE-2021-41773': { target_id: 'xt-12', host: 'git.example.com', port: 443, issues: ['xi-27'], others: [], basis: 'template', backport: false, qod: null, strong: true },
}
export function publicFacts(r: Pick<FindingRecord, 'id' | 'via'>): PublicFacts | null {
  const f = FACTS[r.id]
  return f ? { ...f, gone: r.via === 'scan_clear' } : null
}
/** The evidence does not prove the flaw: Needs review's public group, never an open finding. */
export const isWeak = (id: string) => FACTS[id]?.strong === false

/** The CVSS of the public CVEs the sample's severities leave out. */
export const PUBLIC_SEVERITY: Record<string, CveSeverity> = {
  'CVE-2021-22205': { band: 'critical', score: 10, version: '3.1', vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H' },
  'CVE-2021-41773': { band: 'high', score: 7.5, version: '3.1', vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N' },
}

const day = (n: number) => daysAgo(n).slice(0, 10)
const kev = (added: number) => ({ layer: 2 as const, source: 'cisa-kev', name: 'CISA KEV', date: day(added), url: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog', detail: null, due: null })
const base = { verified_by: null, from_version: null, to_version: null, reopened: null, note: null, accepted_until: null }

/** The rows of the findings model, seeded with the box's own (modelMocks.ts records). */
export function seedPublicRecords(): FindingRecord[] {
  return [
    {
      ...base, id: 'ext:xt-14:xs-14-6:CVE-2024-21762', asset_id: 'ext:xt-14', cve: 'CVE-2024-21762',
      software: { id: 'ext:xt-14:xs-14-6:fortinet:fortios', name: 'FortiOS', version: '7.2.5' }, verified: 'scan', basis: 'scan', verified_at: daysAgo(1),
      fix: { key: 'fortinet:fortios|update|7.2.7', kind: 'update', product: 'FortiOS', version: '7.2.7', ref: null, url: 'https://fortiguard.example.com/psirt/FG-IR-24-015' },
      state: 'open', resolution: null, via: null, resolved_by: null, resolved_at: null, layer: 2, urgency_at: daysAgo(9), reasons: [kev(300)], internet: day(0),
      first_seen: daysAgo(9), last_seen: daysAgo(0, 3), events: [],
    },
    {
      ...base, id: 'ext:xt-14:xs-14-4:CVE-2021-22205', asset_id: 'ext:xt-14', cve: 'CVE-2021-22205',
      software: { id: 'ext:xt-14:xs-14-4:gitlab:gitlab', name: 'GitLab', version: null }, verified: 'no', basis: 'banner_version', verified_at: null,
      fix: { key: 'gitlab:gitlab|unknown|', kind: 'unknown', product: 'GitLab', version: null, ref: null, url: null },
      state: 'open', resolution: null, via: null, resolved_by: null, resolved_at: null, layer: 2, urgency_at: daysAgo(30), reasons: [kev(1500)], internet: day(0),
      first_seen: daysAgo(30), last_seen: daysAgo(0, 3), events: [],
    },
    {
      ...base, id: 'ext:xt-12:xs-12-1:CVE-2021-41773', asset_id: 'ext:xt-12', cve: 'CVE-2021-41773',
      software: { id: 'ext:xt-12:xs-12-1:apache:http_server', name: 'Apache HTTP Server', version: '2.4.49' }, verified: 'scan', basis: 'scan', verified_at: daysAgo(20),
      fix: { key: 'apache:http_server|update|2.4.51', kind: 'update', product: 'Apache HTTP Server', version: '2.4.51', ref: null, url: null },
      state: 'handled', resolution: 'patched', via: 'scan_clear', resolved_by: 'system', resolved_at: daysAgo(3), layer: 2, urgency_at: daysAgo(20), reasons: [kev(1400)], internet: day(3),
      first_seen: daysAgo(20), last_seen: daysAgo(3), events: [],
    },
  ]
}
