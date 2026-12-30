// Mock of the findings model API (contract.ts, "The findings model"): lists grouped by device and by fix, the possible findings
// (possibleMocks.ts), the older Needs your input queue,
// Handled, a finding's View, handling and Home. Rows live in fnd_finding_model and fnd_question, apart from findingsStore, which the
// finding page's detail (GET /findings/{id}) and the per-device list (GET /findings?asset=) read; a write on an id of findingsStore
// passes through to mocks.ts. The public targets of External exposure are devices of the lists while that module is on, their findings
// rows here too (publicMocks.ts). Every string shown is English.
import { http, HttpResponse, type JsonBodyType } from 'msw'
import { API, audit, body, currentUser, fail, guard } from '@/mocks/http'
import { collection, newId, nowIso } from '@/mocks/db'
import { dayOf } from '@/lib/format'
import type { Outcome } from '@/lib/outcome'
import type { DeviceStatusCode } from '@/lib/statusCodes'
import { startOutcome } from '@/mocks/outcome'
import { assetsStore, isOn } from '@/mocks/stores'
import { matchedVia } from '@/mocks/match'
import kev from '@/mocks/fixtures/kev.json'
import { rowOrder } from './order'
import { SAMPLE_SEVERITY, seedFindingRecords, seedQuestions, type FindingRecord, type QuestionRecord } from '@/mocks/seed/findings'
import type { Asset, Finding } from '@/lib/types'
import { displayName } from '@/features/inventory/nameOf'
import { BOX_ID, isQuiet, metaStore, stateOf } from '@/features/inventory/mocks'
import { openIncidents, sentSince } from '@/features/notify/mocks'
import { dayAfter, untilOk } from './accept'
import { checkOfQuestion, possibleCounts, versionWaiting } from './possibleMocks'
import { deviceCheck } from './checkMocks'
import { SEVERITY_BANDS } from './StatusFilter'
import { OPEN_FINDING_STATUSES as OPEN_STATUSES, FINDING_RESOLUTIONS } from '@/lib/statusCodes'
import { FIRST_TOP, MAX_HANDLE, MITIGATION_REVIEW_DAYS, PAGE_DEFAULT, PAGE_MAX, TREND_DAYS } from './contract'
import { isPublicId, isWeak, PUBLIC_SEVERITY, publicAssets, publicFacts, publicRef, seedPublicRecords } from './publicMocks'
import type {
  Coverage, CveRow, CveSeverity, DeviceCard, DeviceCards, DeviceRef, DeviceStatus, FixBlock, FixCard, FixCards, FixDevice, StepRest, HandledList, HandledRow, Held, HeldCause,
  AnsweredList, AnsweredQuestion, InputGroupItem, InputItem, InputQuestionItem, InputUncheckedItem, InputUnconfirmedItem, OpenStatus, Overview, PublicReview, Resolution, SeverityCounts, StatusCode, StatusCounts, View, PossibleCheckState, PossibleList,
} from './types'

export const records = collection<FindingRecord[]>('fnd_finding_model', () => [...seedFindingRecords(), ...seedPublicRecords()], () => [])
export const questions = collection<QuestionRecord[]>('fnd_question', seedQuestions, () => [])

/** What a line's answer about its system (inventory INV-60) settled, by line id: the questions it closed and the findings it opened, so
 *  a later answer or Undo ({} clears it) asks them again first. */
const platformTaken = collection<Record<string, { questions: QuestionRecord[]; findings: string[] }>>('fnd_platform_taken', () => ({}))

/**
 * A person's answer about the system software line `lineId` of device `assetId` runs on (null clears it), as the box applies it: the
 * line is matched again with it. Each open question of the line whose answers name it is decided as that answer said beforehand:
 * not affected closes the question; affected closes it and opens the finding. A "not" answer settles every question whose "Another
 * system" names only systems it rules out. What the line's previous answer settled is asked again first.
 */
export function applyPlatform(assetId: string, lineId: string, p: { is?: string; not?: string[] } | null) {
  const before = platformTaken.get()[lineId]
  if (before) {
    questions.update((l) => [...l, ...before.questions.filter((q) => !l.some((x) => x.id === q.id))])
    records.update((l) => l.filter((r) => !before.findings.includes(r.id)))
  }
  const took = { questions: [] as QuestionRecord[], findings: [] as string[] }
  if (p) {
    const at = nowIso()
    for (const q of questions.get()) {
      if (q.asset_id !== assetId || q.software?.id !== lineId || q.answered || !q.cve) continue
      const c = q.choices.find((x) => x.platform && (p.is ? x.platform.is === p.is : !!p.not?.length && !!x.platform.not?.length && x.platform.not.every((id) => p.not!.includes(id))))
      if (!c || (c.outcome !== 'not_affected' && c.outcome !== 'affected')) continue
      took.questions.push(q)
      if (c.outcome === 'affected') {
        const id = newId('fv')
        took.findings.push(id)
        records.update((l) => [...l, {
          id, asset_id: assetId, cve: q.cve!, software: q.software, verified: 'no', basis: 'banner_version', verified_by: null, verified_at: null,
          fix: { key: `${q.software?.name.toLowerCase() ?? 'unknown'}|unknown|`, kind: 'unknown', product: q.software?.name ?? q.cve!, version: null, ref: null, channel: 'public', url: q.url },
          ...unhandled, layer: 5 as const, urgency_at: at, reasons: [], internet: null, first_seen: at, last_seen: at, reopened: null,
          events: [event('system', 'created', { note: `${p.is} is affected` })],
        }])
      }
    }
    questions.update((l) => l.filter((q) => !took.questions.some((x) => x.id === q.id)))
  }
  platformTaken.update((m) => ({ ...m, [lineId]: took }))
}

/** CVEs the scan's safe checks cover (the sample ones). */
const SAFE_CHECKS = new Set(['CVE-2024-4577', 'CVE-2022-27593', 'CVE-2026-119977'])
/** What a vulnerability check of the device can do (the box's scan checkCount, read by GET /scans/targets): its open findings not
 *  confirmed yet (distinct CVEs), how many of those have a safe check, and how many confirmed ones have one to run again. */
export function checkCounts(assetId: string): { suspected: number; checkable: number; again: number } {
  const seen = new Set<string>()
  const c = { suspected: 0, checkable: 0, again: 0 }
  for (const r of records.get()) {
    if (r.asset_id !== assetId || r.state !== 'open' || seen.has(r.cve)) continue
    seen.add(r.cve)
    const safe = SAFE_CHECKS.has(r.cve)
    if (r.verified === 'no') { c.suspected++; if (safe) c.checkable++ } else if (safe) c.again++
  }
  return c
}
const RESOLUTIONS: readonly Resolution[] = FINDING_RESOLUTIONS
const NOTE_NEEDED: Resolution[] = ['false_positive', 'not_relevant', 'accepted']

// ---- reading the rows

export const assetOf = (id: string): Asset | undefined => assetsStore.get().find((a) => a.id === id)
export const isIgnored = (id: string) => !!metaStore.get()[id]?.ignored_at
export function deviceRef(a: Asset): DeviceRef {
  return publicRef(a.id) ?? { id: a.id, name: displayName(a) || a.software[0]?.display || a.ip || a.kind, ip: a.ip || null, kind: a.kind, added: a.approved, ignored: isIgnored(a.id), public: null }
}
export const severityOf = (cve: string): CveSeverity | null => SAMPLE_SEVERITY[cve] ?? PUBLIC_SEVERITY[cve] ?? null
const statusOf = (r: FindingRecord): StatusCode => (r.state === 'open' ? OPEN_STATUSES[r.layer - 1]! : r.resolution!)
const layerOf = (s: OpenStatus) => OPEN_STATUSES.indexOf(s) + 1
const SEV_RANK: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, none: 4 }
const sevRank = (cve: string) => SEV_RANK[severityOf(cve)?.band ?? ''] ?? 5
/** Today on the calendar the last day of an accepted risk was chosen on (accept.ts). */
const today = () => dayAfter(new Date(), 0)

/** The box reopens an accepted risk the day after its last day. */
function expireAccepted() {
  const t = today()
  if (!records.get().some((r) => r.resolution === 'accepted' && r.accepted_until! < t)) return
  records.update((l) => l.map((r) => (r.resolution === 'accepted' && r.accepted_until! < t
    ? { ...r, ...unhandled, reopened: { why: 'acceptance_expired', at: nowIso(), by: null }, events: [...r.events, event('system', 'acceptance_expired')] } : r)))
}
export const unhandled = { state: 'open' as const, resolution: null, via: null, resolved_by: null, resolved_at: null, note: null, accepted_until: null, from_version: null, to_version: null }
export const event = (actor: string, kind: FindingRecord['events'][number]['kind'], extra: Partial<FindingRecord['events'][number]> = {}) =>
  ({ ts: nowIso(), actor, kind, layer: null, resolution: null, via: null, note: null, ...extra })

/** Findings the matcher just opened for a device (S-INV-2; findingsStore) become rows of the model, as on the box where both are one
 *  table: every list shows them, and the finding page reads such a row like any other (the matcher's row only lends its evidence text).
 *  The box's own device is left out: the sample's counts and the box notice are built on the matcher adding nothing there. */
export function addMatched(found: Finding[]) {
  const rows = found.flatMap((f) => {
    const a = assetOf(f.asset_id)
    const via = a && a.id !== BOX_ID ? matchedVia(a, f.cve) : null
    if (!via) return []
    const sw = via.software
    return [{
      id: newId('fv'), asset_id: f.asset_id, cve: f.cve, software: { id: sw.id, name: sw.display, version: sw.version },
      verified: 'no', basis: sw.source === 'manual' ? 'statement' : 'device_version', verified_by: null, verified_at: null,
      fix: { key: `${sw.vendor.toLowerCase()}:${sw.product.toLowerCase()}|unknown|`, kind: 'unknown', product: sw.display, version: null, ref: null, url: null },
      ...unhandled, layer: 2, urgency_at: f.first_seen,
      reasons: [{ layer: 2, source: 'cisa-kev', name: 'CISA KEV', date: via.added, url: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog', detail: null, due: null }],
      internet: null, first_seen: f.first_seen, last_seen: f.last_seen, reopened: null, events: [event('system', 'created', { ts: f.first_seen })],
    } satisfies FindingRecord]
  })
  if (rows.length) records.update((l) => [...rows, ...l])
}

/** The rows on devices that still exist (a removed device takes its findings with it), and on the public targets while External
 *  exposure is on. */
function rows(): (FindingRecord & { asset: Asset })[] {
  expireAccepted()
  const byId = new Map([...assetsStore.get(), ...(isOn('exposure') ? publicAssets() : [])].map((a) => [a.id, a]))
  const out = records.get().flatMap((r) => { const asset = byId.get(r.asset_id); return asset ? [{ ...r, asset }] : [] })
  return bigMode() ? [...out, ...bigRows(out)] : out
}

/** A preview switch for real-box shapes on the sample data: open the app once with `?mock=big` (kept for the browser tab, `?mock=` turns
 *  it off): a device with a very long name whose one fix clears 421 CVEs, and 36 more devices, so the counts have four digits. The
 *  extra rows are read-only copies of the sample's open rows. */
function bigMode(): boolean {
  if (typeof window === 'undefined' || typeof sessionStorage === 'undefined') return false
  const asked = new URLSearchParams(window.location.search).get('mock')
  if (asked !== null) sessionStorage.setItem('vedette.mock', asked)
  return sessionStorage.getItem('vedette.mock') === 'big'
}
let big: (FindingRecord & { asset: Asset })[] | null = null
function bigRows(base: (FindingRecord & { asset: Asset })[]): (FindingRecord & { asset: Asset })[] {
  if (big) return big
  const open = base.filter((r) => r.state === 'open')
  const java = open.find((r) => /jdk|java/i.test(r.fix.product)) ?? open[0]
  if (!java) return (big = [])
  const long: Asset = { ...java.asset, id: 'mock-big-long', hostname: 'ACCOUNTING-FLOOR-3-WORKSTATION-WITH-A-VERY-LONG-HOSTNAME-0042', ip: '10.20.30.240' }
  const out: (FindingRecord & { asset: Asset })[] = []
  for (let i = 0; i < 421; i++) out.push({ ...java, id: `mock-big-long-${i}`, asset_id: long.id, asset: long, cve: `CVE-2025-${String(20000 + i)}`, layer: i % 50 === 0 ? 3 : 5, events: [] })
  for (let d = 0; d < 36; d++) {
    const asset: Asset = { ...java.asset, id: `mock-big-${d}`, hostname: `PC-FLOOR-${String(d + 1).padStart(2, '0')}`, ip: `10.20.31.${d + 10}` }
    for (let j = 0; j < 33; j++) {
      const r = open[(d + j) % open.length]!
      out.push({ ...r, id: `mock-big-${d}-${j}`, asset_id: asset.id, asset, cve: `${r.cve.slice(0, 9)}${String(30000 + d * 40 + j)}`, events: [] })
    }
  }
  return (big = out)
}
// a public CVE whose evidence does not prove the flaw is no open finding: Needs review lists it (GET /findings/public-review)
const openRows = (ignored = false) => rows().filter((r) => r.state === 'open' && !isWeak(r.id) && isIgnored(r.asset_id) === ignored)

/** The CVEs the sample exploited list says ransomware campaigns use (KevInfo.ransomware), as the backend marks a list's rows. */
const RANSOMWARE = new Set((kev as { vulns: { cve: string; ransomware: boolean }[] }).vulns.filter((v) => v.ransomware).map((v) => v.cve))
/** An older CVE with no evidence of exploitation (the backend's markOlder): the sample marks it on the record; layers 4 and 5 only. */
const olderOf = (r: FindingRecord) => !!r.older && r.layer >= 4
const olderCount = (l: FindingRecord[]) => l.filter(olderOf).length
const cveRow = (r: FindingRecord, step?: FindingRecord['fix']): CveRow => ({ id: r.id, cve: r.cve, status: statusOf(r), severity: severityOf(r.cve), verified: r.verified, safe_check: SAFE_CHECKS.has(r.cve),
  urgency: { layer: r.layer, since: r.urgency_at, reasons: r.reasons, internet: r.internet },
  verification: { verified: r.verified, basis: r.basis, by: r.verified_by, at: r.verified_at }, held: heldOf(r), ai: aiFound(r), community: communityFound(r),
  other_hardware: otherHardwareOf(r), ransomware: RANSOMWARE.has(r.cve), rest_fix: step && !sameFix(r.fix, step) ? { channel: 'public' as const, ...r.fix } : null, older: olderOf(r),
  epss: r.epss ?? null, published: r.published ?? null })
/** The held line of an open finding the data no longer detects (the backend's Evidence.Held). */
const heldOf = (r: FindingRecord): Held | null => (r.state === 'open' && r.held ? { note: null, version: null, ...r.held } : null)
/** The vendor lists the CVE only on other hardware than the device's model (the backend's Evidence.Hardware): open findings only. */
const otherHardwareOf = (r: FindingRecord) => (r.state === 'open' ? r.other_hardware ?? null : null)
/** The finding rests on the AI's reading (the backend's range origin ai_read or ai_confirmed): the sample data seeds its check. */
const aiFound = (r: FindingRecord) => !!r.ai_check?.reading && !r.ai_check.rejected
const aiCount = (l: FindingRecord[]) => l.filter(aiFound).length
/** The reading is research other Vedette boxes shared (the backend's Evidence.Community): the lists say "From the community". */
const communityFound = (r: FindingRecord) => aiFound(r) && r.ai_check?.reading?.research?.detail.mode === 'community'
const communityCount = (l: FindingRecord[]) => l.filter(communityFound).length
const bySeverity = (a: FindingRecord, b: FindingRecord) => sevRank(a.cve) - sevRank(b.cve) || a.layer - b.layer || a.cve.localeCompare(b.cve)
function severityCounts(l: FindingRecord[]): SeverityCounts {
  const c: SeverityCounts = { critical: 0, high: 0, medium: 0, low: 0, none: 0, unscored: 0 }
  for (const r of l) c[severityOf(r.cve)?.band ?? 'unscored'] += 1
  return c
}
/** Home's held findings by cause, the most first. */
function heldCounts(l: FindingRecord[]): Overview['held'] {
  const by = new Map<HeldCause, number>()
  for (const r of l) if (r.held) by.set(r.held.cause, (by.get(r.held.cause) ?? 0) + 1)
  return [...by].map(([cause, count]) => ({ cause, count })).sort((a, b) => b.count - a.count || a.cause.localeCompare(b.cause))
}
function statusCounts(l: FindingRecord[]): StatusCounts {
  const c = Object.fromEntries(OPEN_STATUSES.map((s) => [s, 0])) as StatusCounts
  for (const r of l) c[OPEN_STATUSES[r.layer - 1]!] += 1
  return c
}
/** The worst band a set of counts holds (4 critical … 0 none, -1 unscored only): By fix orders a layer's cards by it. */
const worstRank = (c: SeverityCounts) => (c.critical ? 4 : c.high ? 3 : c.medium ? 2 : c.low ? 1 : c.none ? 0 : -1)
const mostUrgent = (l: FindingRecord[]) => [...l].sort((a, b) => a.layer - b.layer || bySeverity(a, b))[0]!

/** The step of a row: every (device, software line) is in one step, its main fix (the backend's assignSteps): a versioned package fix,
 *  else a versioned release, else the others; the most findings, then the key. Read from every open row, so it does not change with the
 *  tab. A row on no line is its own fix's step. */
function stepOf(r: FindingRecord): FindingRecord['fix'] {
  if (!r.software) return r.fix
  const line = openRows(isIgnored(r.asset_id)).filter((x) => x.asset_id === r.asset_id && x.software?.id === r.software!.id)
  const rank = (f: FindingRecord['fix']) => (!f.version ? 2 : f.kind === 'distro_update' || f.kind === 'restart' ? 0 : f.kind === 'none_yet' || f.kind === 'unknown' ? 2 : 1)
  // one release named two ways (two product names of one catalogue product) is one block, as the backend's
  const groups = [...groupBy(line, (x) => `${x.fix.kind}|${x.fix.version ?? ''}|${x.fix.channel ?? 'public'}`).values()].map((g) => [...g].sort((a, b) => a.fix.key.localeCompare(b.fix.key)))
  groups.sort((a, b) => rank(a[0]!.fix) - rank(b[0]!.fix) || b.length - a.length || a[0]!.fix.key.localeCompare(b[0]!.fix.key))
  return groups[0]?.[0]?.fix ?? r.fix
}
/** A row's fix is the step's own release: the same kind, version and channel (the backend keys a block by the catalogue's product, so
 *  two names of one product, "Java 21" and "Eclipse Temurin JDK 21", are one block). */
const sameFix = (a: FindingRecord['fix'], b: FindingRecord['fix']) => a.kind === b.kind && a.version === b.version && (a.channel ?? 'public') === (b.channel ?? 'public')
/** What a step's release is not known to fix among rows l (StepRest): their own fixes, the most findings first. */
function restOf(l: FindingRecord[], step: FindingRecord['fix']): StepRest[] {
  return [...groupBy(l.filter((r) => !sameFix(r.fix, step)), (r) => r.fix.key).values()]
    .sort((a, b) => b.length - a.length || a[0]!.fix.key.localeCompare(b[0]!.fix.key))
    .map((x) => ({ fix: { channel: 'public' as const, ...x[0]!.fix }, findings: x.length }))
}

function block(l: FindingRecord[]): FixBlock {
  const step = stepOf(l[0]!)
  const top = mostUrgent(l)
  return { fix: { channel: 'public' as const, ...step }, software: top.software, status: OPEN_STATUSES[top.layer - 1]!, cause: top.cve, severity: severityCounts(l), findings: l.map((r) => cveRow(r, step)).sort(rowOrder), ai_found: aiCount(l), community_found: communityCount(l), older: olderCount(l),
    rest: restOf(l, step), line_change: false, cause_rest: !sameFix(top.fix, step) }
}
const groupBy = <T>(l: T[], key: (x: T) => string) => { const m = new Map<string, T[]>(); for (const x of l) m.set(key(x), [...(m.get(key(x)) ?? []), x]); return m }
/** Urgency first, then the most findings, then the name: the order of cards and blocks. */
const byUrgency = (a: { layer: number; n: number; name: string }, b: { layer: number; n: number; name: string }) => a.layer - b.layer || b.n - a.n || a.name.localeCompare(b.name)

/** The device badge: the most urgent open status with its open findings at it (one CVE on two software lines is two), else possible with its
 *  possible CVEs. */
export function deviceStatus(assetId: string): DeviceStatus {
  const open = rows().filter((r) => r.asset_id === assetId && r.state === 'open' && !isWeak(r.id))
  if (open.length) {
    const layer = Math.min(...open.map((r) => r.layer))
    return { code: OPEN_STATUSES[layer - 1]!, count: open.filter((r) => r.layer === layer).length }
  }
  const c = possibleCounts(assetId)
  const n = c.possible + c.older_build
  return n ? { code: 'possible', count: n, ...(c.older_build ? { older_build: c.older_build } : {}) } : null
}

/** The badge the Devices list, the device page and Home show (DeviceStatusOf): the findings layer, else checking (its match is still to
 *  come: waiting for the data counts), else possible, else cannot_check when a person did not hide it, else null (checked and clean). */
export function deviceBadge(assetId: string): DeviceStatus {
  const s = deviceStatus(assetId)
  if (s && s.code !== 'possible') return s
  const c = deviceCheck(assetsStore.get().find((a) => a.id === assetId))
  if (c && (c.state === 'checking' || c.state === 'waiting_data')) return { code: 'checking', count: 0 }
  // a line waiting for its version is one item to review beside the possible CVEs (the server's DeviceStatusOf); on a device nothing
  // can be matched of it is the reason of its check state instead. A program out of support is one too
  const waiting = (c?.state === 'cannot_check' ? 0 : versionWaiting(assetId).length) + possibleCounts(assetId).support_ended.filter((e) => !e.skipped).length
  if (s || waiting) return { ...(s ?? { code: 'possible' as const }), count: (s?.count ?? 0) + waiting }
  return c?.state === 'cannot_check' && !c.muted ? { code: 'cannot_check', count: 0 } : null
}

/** The open findings of these devices that are exploited or under attack (layers 1 and 2), ignored devices included: what a merge carries. */
export const exploitedFindings = (ids: string[]) => rows().filter((r) => ids.includes(r.asset_id) && r.state === 'open' && r.layer <= 2).length

// They live here, not in mocks.ts: the Devices mocks read them, and mocks.ts (which spreads this file's handlers) must not be imported back by what it spreads.
/** A device's badge as the box computes it (findings' device status, through inventory). null when it has none, and while the
 *  findings module is off. */
export type Risk = { code: DeviceStatusCode; count: number }
/** The box (inventory's BOX_ID) is marked like any device. */
export function deviceRisk(assetId: string): Risk | null {
  if (!isOn('findings')) return null
  return deviceBadge(assetId)
}

/** The open findings of these devices exploited or under attack, as a merge preview counts them; 0 while the findings module is off. */
export const exploitedFindingsOf = (ids: string[]): number => (isOn('findings') ? exploitedFindings(ids) : 0)

function card(asset: Asset, l: FindingRecord[]): DeviceCard {
  // one block per software line, its step, as the box: a device with Java 8 and Java 21 has two blocks, even of the same fix
  const blocks = [...groupBy(l, (r) => `${stepOf(r).key}\n${r.software?.id ?? ''}`).values()].map(block)
    .sort((a, b) => byUrgency({ layer: layerOf(a.status), n: a.findings.length, name: a.fix.product }, { layer: layerOf(b.status), n: b.findings.length, name: b.fix.product }))
  return { device: deviceRef(asset), status: deviceStatus(asset.id), counts: statusCounts(l), findings: l.length, cves: new Set(l.map((r) => r.cve)).size, blocks }
}

function inputItems(): InputItem[] {
  const all = rows()
  const visible = (id: string) => !isIgnored(id)
  const notAdded = [...groupBy(all.filter((r) => r.state === 'open' && !r.asset.approved && visible(r.asset_id)), (r) => r.asset_id).values()]
    .map((l): InputItem => {
      const layer = Math.min(...l.map((r) => r.layer))
      return { kind: 'device_not_added', id: `device:${l[0]!.asset_id}`, device: deviceRef(l[0]!.asset), status: { code: OPEN_STATUSES[layer - 1]!, count: l.filter((r) => r.layer === layer).length }, findings: l.length }
    })
  // the devices of To review with no open finding: one card for all of them, last, as the server lists it
  const withFindings = new Set(all.filter((r) => r.state === 'open').map((r) => r.asset_id))
  const rest = assetsStore.get().filter((a) => !a.approved && a.id !== BOX_ID && visible(a.id) && !isQuiet(a) && !withFindings.has(a.id)).length
  const group: InputItem[] = rest > 0 ? [{ kind: 'devices_not_added', id: 'devices_not_added', count: rest }] : []
  const unconfirmed = all.filter((r) => r.state === 'open' && r.layer <= 4 && r.verified === 'no' && visible(r.asset_id)).sort((a, b) => a.layer - b.layer || bySeverity(a, b))
    .map((r): InputUnconfirmedItem => ({ kind: 'unconfirmed', id: r.id, cve: r.cve, device: deviceRef(r.asset), software: r.software, status: OPEN_STATUSES[r.layer - 1] as 'exploited',
      severity: severityOf(r.cve), basis: r.basis, safe_check: SAFE_CHECKS.has(r.cve) }))
  const assets = new Map(assetsStore.get().map((a) => [a.id, a]))
  // the CVEs waiting for the distribution live in their own group, not here (the server's distroPendingQuestion)
  const asked = questions.get().filter((x) => !x.answered && assets.has(x.asset_id) && visible(x.asset_id) && !x.undecided?.reason.startsWith('distro_')).sort((a, b) => b.cves - a.cves || a.asked_at.localeCompare(b.asked_at))
    .map((x): InputQuestionItem => ({ kind: 'question', id: x.id, question: x.kind, device: deviceRef(assets.get(x.asset_id)!), software: x.software, cve: x.cve, cves: x.cves,
      asked_at: x.asked_at, url: x.url, command: x.command, choices: x.choices, cve_list: x.cve_list ?? [], fixes: x.fixes ?? [], line: x.line ?? null,
      versions_listed: x.versions_listed ?? false, attribute: x.attribute ?? null }))
  // a device a person added that Vedette knows nothing to check by: no installed software line and no OS beyond a scan's fingerprint guess
  const unchecked = assetsStore.get().filter((a) => a.approved && a.id !== BOX_ID && visible(a.id) && !(a.origin === 'manual' && !a.hostname && !a.ip) &&
    !a.software.some((s) => !s.not_installed) && (!a.os || (a.os.source === 'nmap' && !a.os.value.includes('(build '))))
    .map((a): InputUncheckedItem => ({ kind: 'device_unchecked', id: `unchecked:${a.id}`, device: deviceRef(a) }))
  return [...notAdded, ...groupNeeds([...unchecked, ...unconfirmed, ...asked]), ...group]
}

/** One card per device: its questions grouped by software line (the CVEs of a line counted once), with its unconfirmed findings and its
 *  "cannot check" item, as the server groups the queue. */
function groupNeeds(items: (InputQuestionItem | InputUnconfirmedItem | InputUncheckedItem)[]): InputItem[] {
  const cards = new Map<string, Extract<InputItem, { kind: 'device_needs' }>>()
  const lines = new Map<string, { g: InputGroupItem; cves: Set<string> }>()
  const card = (d: DeviceRef) => {
    let c = cards.get(d.id)
    if (!c) { c = { kind: 'device_needs', id: `needs:${d.id}`, device: d, entries: [] }; cards.set(d.id, c) }
    return c
  }
  for (const it of items) {
    const c = card(it.device)
    if (it.kind !== 'question') { c.entries.push(it); continue }
    const key = it.software ? `${it.device.id}|${it.software.id}` : it.id
    let l = lines.get(key)
    if (!l) {
      l = { g: { kind: 'software_group', id: `sw:${it.software?.id ?? it.id}`, software: it.software, cves: 0, questions: [] }, cves: new Set() }
      lines.set(key, l)
      c.entries.push(l.g)
    }
    if (it.cve) l.cves.add(it.cve)
    for (const v of it.cve_list) l.cves.add(v)
    if (!it.cve && !it.cve_list.length) l.g.cves += Math.max(it.cves, 1)
    l.g.questions.push(it)
  }
  for (const l of lines.values()) l.g.cves = Math.max(l.g.cves + l.cves.size, 1)
  const order = ['version_needed', 'not_comparable', 'platform', 'package_release', 'older_line', 'no_range_data']
  for (const l of lines.values()) l.g.questions.sort((a, b) => order.indexOf(a.question) - order.indexOf(b.question) || b.cves - a.cves)
  return [...cards.values()]
}

function view(r: FindingRecord & { asset: Asset }): View {
  const same = rows().filter((x) => x.asset_id === r.asset_id && x.cve === r.cve && x.id !== r.id)
  return {
    id: r.id, cve: r.cve, device: deviceRef(r.asset), software: r.software, status: statusOf(r),
    urgency: { layer: r.layer, since: r.urgency_at, reasons: r.reasons, internet: r.internet },
    severity: severityOf(r.cve),
    verification: { verified: r.verified, basis: r.basis, by: r.verified_by, at: r.verified_at },
    handled: r.state === 'handled' ? { resolution: r.resolution!, via: r.via!, by: r.resolved_by!, at: r.resolved_at!, note: r.note, accepted_until: r.accepted_until, from_version: r.from_version, to_version: r.to_version,
      review_at: r.resolution === 'mitigated' ? r.review_at ?? null : null, review_due: r.resolution === 'mitigated' && !!r.review_told,
      mitigation_seen: r.resolution === 'mitigated' ? r.mitigation_seen ?? null : null,
      watched_ports: r.resolution === 'mitigated' ? r.mitigation_ports ?? [] : null } : null,
    reopened: r.state === 'open' && r.reopened ? { by: null, ...r.reopened } : null,
    held: heldOf(r),
    fix: { channel: 'public' as const, ...r.fix },
    same_cve: same.map((x) => ({ id: x.id, software: x.software, status: statusOf(x) })),
    first_seen: r.first_seen, last_seen: r.last_seen, events: r.events, ai_check: r.ai_check ?? null, identity: r.identity ?? null,
    other_hardware: otherHardwareOf(r),
    public: publicFacts(r),
  }
}

// ---- query parameters

class Bad { readonly res: Response; constructor(res: Response) { this.res = res } }
function page(p: URLSearchParams) {
  const o = p.get('offset'), l = p.get('limit')
  if (o !== null && !/^[0-9]{1,6}$/.test(o)) throw new Bad(fail(400, 'invalid', 'offset must be a whole number.'))
  if (l !== null && !/^[0-9]{1,3}$/.test(l)) throw new Bad(fail(400, 'invalid', 'limit must be a whole number.'))
  const limit = l === null ? PAGE_DEFAULT : Math.min(Math.max(Number(l), 1), PAGE_MAX)
  return <T>(items: T[]) => items.slice(Number(o ?? 0), Number(o ?? 0) + limit)
}
function list<T extends string>(p: URLSearchParams, name: string, allowed: readonly T[]): T[] | null {
  const v = p.get(name)
  if (v === null || v === '') return null
  const parts = v.split(',').map((x) => x.trim())
  const bad = parts.find((x) => !allowed.includes(x as T))
  if (bad !== undefined) throw new Bad(fail(400, 'bad_filter', `"${bad}" is not a ${name} Vedette knows.`))
  return parts as T[]
}
const matches = (r: FindingRecord & { asset: Asset }, q: string) => !q || [deviceRef(r.asset).name, r.asset.ip, r.software?.name, r.cve, r.fix.product].some((x) => x?.toLowerCase().includes(q))
const query = (req: Request) => new URL(req.url).searchParams
/** The band Home counts a finding of `cve` in, as its "By severity" shows it: no score and a score of 0.0 are one band there. */
function countBand(cve: string) {
  const c = severityCounts([{ cve } as FindingRecord])
  return c.critical ? 'critical' : c.high ? 'high' : c.medium ? 'medium' : c.low ? 'low' : 'unscored'
}
/** The open rows the By device and By fix lists group, after the search and the status and severity filters: both lists and Home
 *  count the same rows. */
function filtered(p: URLSearchParams, ignored = false) {
  const q = (p.get('q') ?? '').trim().toLowerCase()
  const status = list(p, 'status', OPEN_STATUSES)
  const severity = p.get('severity')
  if (severity && !(SEVERITY_BANDS as readonly string[]).includes(severity)) throw new Bad(fail(400, 'bad_filter', `"${severity}" is not a severity Vedette knows.`))
  return openRows(ignored).filter((r) => matches(r, q) && (!status || status.includes(OPEN_STATUSES[r.layer - 1]!)) && (!severity || countBand(r.cve) === severity))
}
function read(fn: () => JsonBodyType) {
  const denied = guard('viewer'); if (denied) return denied
  try { return HttpResponse.json(fn()) } catch (e) { if (e instanceof Bad) return e.res; throw e }
}

export function deviceCards(p: URLSearchParams): DeviceCards {
  const slice = page(p)
  const device = p.get('device'), cve = p.get('cve'), devices = p.get('devices')?.split(',')
  if (devices && devices.length > PAGE_MAX) throw new Bad(fail(400, 'bad_filter', 'The filter has a value the list does not know.'))
  const l = filtered(p, p.get('ignored') === 'true').filter((r) => (!device || r.asset_id === device) && (!cve || r.cve === cve) && (!devices || devices.includes(r.asset_id)))
  const cards = [...groupBy(l, (r) => r.asset_id).values()].map((g) => card(g[0]!.asset, g))
    .sort((a, b) => byUrgency({ layer: Math.min(...a.blocks.map((x) => layerOf(x.status))), n: a.findings, name: a.device.name }, { layer: Math.min(...b.blocks.map((x) => layerOf(x.status))), n: b.findings, name: b.device.name }))
  return { items: slice(cards), total: cards.length, findings: l.length }
}

export function fixCards(p: URLSearchParams): FixCards {
  const slice = page(p)
  const l = filtered(p)
  const cards = [...groupBy(l, (r) => stepOf(r).key).values()].map((g): FixCard => {
    const step = stepOf(g[0]!)
    const top = mostUrgent(g)
    const items = [...groupBy(g, (r) => `${r.asset_id}\n${r.software?.id ?? ''}`).values()].map((d): FixDevice => ({ device: deviceRef(d[0]!.asset), software: mostUrgent(d).software, status: OPEN_STATUSES[mostUrgent(d).layer - 1]!, severity: severityCounts(d), findings: d.length, rest: restOf(d, step), line_change: false }))
      .sort((a, b) => byUrgency({ layer: layerOf(a.status), n: a.findings, name: a.device.name }, { layer: layerOf(b.status), n: b.findings, name: b.device.name }))
    return { fix: { channel: 'public' as const, ...step }, status: OPEN_STATUSES[top.layer - 1]!, cause: top.cve, cause_rest: !sameFix(top.fix, step), devices: new Set(items.map((x) => x.device.id)).size, findings: g.length, severity: severityCounts(g), ai_found: aiCount(g), community_found: communityCount(g), older: olderCount(g), items }
  }).sort((a, b) => layerOf(a.status) - layerOf(b.status) || worstRank(b.severity) - worstRank(a.severity) || b.findings - a.findings || a.fix.product.localeCompare(b.fix.product))
  return { items: slice(cards), total: cards.length, findings: l.length }
}

function handledList(p: URLSearchParams): HandledList {
  const slice = page(p)
  const q = (p.get('q') ?? '').trim().toLowerCase()
  const res = list(p, 'resolution', RESOLUTIONS)
  const device = p.get('device'), from = p.get('from'), to = p.get('to')
  const utc = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$/
  if (from !== null && !utc.test(from)) throw new Bad(fail(400, 'bad_from', 'Give the start as a time in UTC, like 2026-11-20T00:00:00Z.'))
  if (to !== null && !utc.test(to)) throw new Bad(fail(400, 'bad_to', 'Give the end as a time in UTC, like 2026-11-20T23:59:59Z.'))
  // a public CVE a scan no longer found is closed only when its evidence proved it (a weak one simply leaves Needs review)
  const l = rows().filter((r) => r.state === 'handled' && !(isWeak(r.id) && r.via === 'scan_clear') && !isIgnored(r.asset_id) && matches(r, q) && (!res || res.includes(r.resolution!)) && (!device || r.asset_id === device)
    && (!from || r.resolved_at! >= from) && (!to || r.resolved_at! <= to))
    .sort((a, b) => b.resolved_at!.localeCompare(a.resolved_at!) || a.id.localeCompare(b.id))
  // Vedette's corrections of its own match are left out unless asked for, and counted either way (the backend's HandledFilter.Corrections)
  const correction = (r: (typeof l)[number]) => r.via === 'data_corrected' && r.resolved_by === 'system'
  const corrections = l.filter(correction).length
  const shown = p.get('corrections') === 'true' ? l : l.filter((r) => !correction(r))
  return { items: slice(shown.map((r): HandledRow => ({ id: r.id, cve: r.cve, device: deviceRef(r.asset), software: r.software, status: r.resolution!, severity: severityOf(r.cve), handled: view(r).handled! }))), total: shown.length, corrections }
}

/** The mitigations of devices nobody ignored: still affected, never counted as closed; those a scan still reached or due for review. */
function mitigationCounts(): Overview['mitigations'] {
  const l = rows().filter((r) => r.state === 'handled' && r.resolution === 'mitigated' && !isIgnored(r.asset_id))
  const seen = (r: (typeof l)[number]) => !!r.mitigation_seen, due = (r: (typeof l)[number]) => !!r.review_told
  return { total: l.length, not_seen: l.filter(seen).length, review_due: l.filter(due).length, check: l.filter((r) => seen(r) || due(r)).length }
}

/** The evidence behind the exploited open findings: how many, which sources name them (once per finding), and the newest reason. */
function exploitedEvidence(open: ReturnType<typeof openRows>): NonNullable<Overview['exploited']> {
  const hits = open.filter((r) => r.layer <= 2)
  const counts = new Map<string, number>()
  let newest: NonNullable<Overview['exploited']>['newest'] = null
  for (const r of hits) {
    const reasons = r.reasons.filter((x) => x.layer <= 2)
    for (const name of new Set(reasons.map((x) => x.name))) counts.set(name, (counts.get(name) ?? 0) + 1)
    for (const x of reasons) if (!newest || x.date > newest.date) newest = { finding_id: r.id, cve: r.cve, device: deviceRef(r.asset), source: x.name, date: x.date }
  }
  return { findings: hits.length, by_source: [...counts].map(([name, findings]) => ({ name, findings })).sort((a, b) => b.findings - a.findings || a.name.localeCompare(b.name)), newest }
}

/** Needs review's public group: the public CVEs whose evidence does not prove the flaw, open, the most urgent first. */
function publicReview(): PublicReview {
  const items = rows().filter((r) => r.state === 'open' && isWeak(r.id) && !isIgnored(r.asset_id))
    .sort((a, b) => a.layer - b.layer || bySeverity(a, b) || deviceRef(a.asset).name.localeCompare(deviceRef(b.asset).name))
    .map((r) => ({ id: r.id, cve: r.cve, device: deviceRef(r.asset), software: r.software, status: statusOf(r), severity: severityOf(r.cve), public: publicFacts(r)!, first_seen: r.first_seen }))
  return { items, total: items.length }
}

export function overview(): Overview {
  const open = openRows()
  const assets = assetsStore.get().filter((a) => !isIgnored(a.id))
  const byStatus = { under_attack: 0, exploited: 0, public_exploit: 0, critical_edge: 0, update_recommended: 0, possible: 0, checking: 0, cannot_check: 0 }
  for (const a of assets) { const s = deviceBadge(a.id); if (s) byStatus[s.code] += 1 }
  // the added, watched devices by their check state (the four add up to their number): Home's "6 of 44 devices checked"
  const check = { checked: 0, checking: 0, cannot_check: 0, muted: 0 }
  for (const a of assets) {
    const c = deviceCheck(a)
    if (!c) continue
    if (c.state === 'checking' || c.state === 'waiting_data') check.checking += 1
    else if (c.state === 'cannot_check') check[c.muted ? 'muted' : 'cannot_check'] += 1
    else check.checked += 1
  }
  // devices with open findings by their most urgent status, the box included (it carries no badge on the real box)
  const affected = statusCounts([...groupBy(open, (r) => r.asset_id).values()].map(mostUrgent))
  const hit = [...new Set(open.map((r) => r.asset_id))]
  const added = new Set(assets.filter((a) => stateOf(a) === 'added').map((a) => a.id))
  const first = [...groupBy(open, (r) => `${r.asset_id}\n${r.fix.key}`).values()].map((g) => ({ device: deviceRef(g[0]!.asset), block: block(g) }))
    .sort((a, b) => byUrgency({ layer: layerOf(a.block.status), n: a.block.findings.length, name: a.device.name }, { layer: layerOf(b.block.status), n: b.block.findings.length, name: b.device.name }))
    .slice(0, FIRST_TOP)
  // Open at the end of each day: opened by then and not handled by then (the sample keeps no older reopenings).
  const all = rows().filter((r) => !isIgnored(r.asset_id))
  const trend = Array.from({ length: TREND_DAYS }, (_, i) => {
    if (i === TREND_DAYS - 1) return open.length
    const end = new Date(Date.now() - (TREND_DAYS - 1 - i) * 864e5).toISOString()
    return all.filter((r) => r.first_seen <= end && (r.state === 'open' || r.resolved_at! > end)).length
  })
  const notifyOn = isOn('notify')
  const fixes = [...groupBy(open, (r) => stepOf(r).key).values()] // one By fix card per step
  return {
    open: { findings: open.length, by_status: statusCounts(open), by_severity: severityCounts(open),
      news_at: open.filter((r) => r.layer < 5).map((r) => r.first_seen).sort().at(-1) ?? null },
    fixes: { total: fixes.length, exploited: fixes.filter((g) => mostUrgent(g).layer <= 2).length },
    exploited: exploitedEvidence(open),
    // the state rule (inventory DeviceCounts): the added devices the Devices list holds, and the To review count; the devices with open
    // findings that list does not hold are counted apart
    devices: { total: added.size, not_added: assets.filter((a) => stateOf(a) === 'review').length, by_status: byStatus, check, affected,
      affected_not_added: hit.filter((id) => !isPublicId(id) && !added.has(id)).length, affected_public: hit.filter(isPublicId).length },
    input: inputItems().filter((i) => i.kind !== 'devices_not_added').length,
    possible: possibleCounts(),
    public_review: publicReview().total,
    held: heldCounts(open),
    mitigations: mitigationCounts(),
    first, trend, trend_start: dayOf(new Date(Date.now() - (TREND_DAYS - 1) * 864e5).toISOString()),
    alerts: notifyOn ? { ...sentSince(new Date(Date.now() - 7 * 864e5).toISOString()), days: 7 } : null,
    incidents: notifyOn ? openIncidents() : null,
    generated_at: nowIso(),
    stale: false,
  }
}

// ---- writes

const who = () => currentUser()!.email
function patch(ids: string[], fn: (r: FindingRecord) => FindingRecord) {
  records.update((l) => l.map((r) => (ids.includes(r.id) ? fn(r) : r)))
}
const one = (id: string) => rows().find((r) => r.id === id)

interface HandleBody { ids: string[]; device: string; fix: string; software?: string; resolution: Resolution; note: string; until: string; review?: string; exclude_exploited?: boolean; ports?: unknown }

/** The open TCP ports a network scan read a software line on, by its name (the mock's stand-in for inventory's line ports). */
const LINE_PORTS: Record<string, number[]> = { OpenSSH: [22], 'Junos OS': [22, 443], FortiOS: [443, 8443], nginx: [80, 443], 'Photo Station': [80, 443], 'Microsoft SQL Server': [1433] }
/** The open ports of a finding's line, lowest first; none for a line no scan read. */
export const linePortsOf = (r: Pick<FindingRecord, 'software'>) => (r.software ? LINE_PORTS[r.software.name] ?? [] : [])

/** What a public target's finding refuses (the box's ErrPublicOnly). */
const PUBLIC_ONLY = 'This finding is on a public target of External exposure: it can be closed or reopened here, nothing more.'
/** A mitigation's measure is required; its review day is tomorrow up to a year ahead, 90 days ahead when not given. */
export const MEASURE_REQUIRED = 'Write the measure that blocks the attack (at least 3 characters), for example "SSH turned off, managed from the console only".'
export const BAD_REVIEW = 'Set the review date from tomorrow up to one year from today.'
/** The fields of a mitigation marked now (none for any other handling). */
const mitigation = (resolution: Resolution, review: string | null, ports: number[] | null) => resolution === 'mitigated'
  ? { review_at: review, review_told: false, mitigation_seen: null, mitigation_ports: ports } : { review_at: null, review_told: false, mitigation_seen: null, mitigation_ports: null }

/** Handlers of the findings model; listed before the older /findings/:id routes so that /findings/devices and the rest are not read as ids. */
export const modelHandlers = [
  http.get(`${API}/findings/devices`, ({ request }) => read(() => deviceCards(query(request)))),
  http.get(`${API}/findings/fixes`, ({ request }) => read(() => fixCards(query(request)))),
  http.get(`${API}/findings/handled`, ({ request }) => read(() => handledList(query(request)))),
  http.get(`${API}/findings/overview`, () => read(overview)),
  http.get(`${API}/findings/public-review`, () => read(publicReview)),
  // possible findings: the sample box has none yet, and no AI model to check them with
  http.get(`${API}/findings/possible`, () => read(() => ({ items: [], total: 0, counts: { possible: 0, older_build: 0, distro_pending: 0, distro_pending_exploited: 0, version_waiting: [], distro_waiting: [], support_ended: [], groups: { you: 0, confirm: 0, checking: 0, waiting: 0, undecided: 0, update: 0 }, deferred: 0, proposals: 0, researched: 0, unchecked: 0, settled: 0, causes: { vendor_silent: 0, page_unreadable: 0, needs_reading: 0, ai_unsure: 0, ai_budget: 0, identity_unproven: 0, version_needed: 0, pending_nvd: 0, needs_person: 0, distro_silent: 0 } } }) satisfies PossibleList)),
  http.get(`${API}/findings/possible/audit`, () => read(() => ({ groups: [] }))),
  // Settings → Diagnostics: the coverage of the sample box's last match pass (illustrative counts)
  http.get(`${API}/findings/coverage`, () => guard('admin') ?? HttpResponse.json({
    at: nowIso(), devices: 12, lines: 2140, pairs: 47940, outside_window: 3, outside_window_pairs: 41, older_loading: false,
    decided: [{ by: 'distro', affected: 412, not_affected: 39870 }, { by: 'nvd', affected: 96, not_affected: 5310 }, { by: 'cna', affected: 21, not_affected: 1288 },
      { by: 'vendor_line', affected: 6, not_affected: 64 }, { by: 'person', affected: 2, not_affected: 11 }, { by: 'ai_confirmed', affected: 1, not_affected: 9 }],
    possible: [
      { cause: 'needs_reading', count: 402, details: [{ detail: 'version_scheme_mismatch', count: 211 }, { detail: 'exact_releases_only', count: 117 }, { detail: 'product_not_named', count: 74 }] },
      { cause: 'version_needed', count: 322, details: [{ detail: 'no_version', count: 306 }, { detail: 'platform_unknown', count: 16 }] },
      { cause: 'unproved', count: 105, details: [{ detail: 'line_not_stated', count: 61 }, { detail: 'no_proof', count: 44 }] },
      { cause: 'other_distro_silent', count: 31, details: [] },
    ],
    identity: [{ method: 'stated', lines: 1795 }, { method: 'catalogue', lines: 61 }, { method: 'record', lines: 23 }, { method: 'confirmed', lines: 2 }, { method: 'metadata', lines: 4 }, { method: 'ai', lines: 49 }, { method: 'ai_family', lines: 5 }, { method: 'none', lines: 207 }],
    no_fix: [],
    unjudged: { installations: 2207, causes: [{ cause: 'identity_none', installations: 188, exploited: 3 }, { cause: 'version_missing', installations: 14, exploited: 0 }, { cause: 'origin_unknown', installations: 5, exploited: 0 }],
      named: [{ software: 'GrafanaOSS', exploited: 'Grafana Labs Grafana', installations: 2 }, { software: 'PHP 8.4 - Non-thread safe', exploited: 'PHP Group PHP', installations: 1 }] },
    distro_missed: { pairs: 0, exploited: 0, packages: [] },
  } satisfies Coverage)),
  http.get(`${API}/findings/possible/check`, () => read(() => ({ ready: false, reason: 'The preview has no AI model to check maybe-affected CVEs with.', run: null, last_failure: null, paused_until: null }) satisfies PossibleCheckState)),
  http.post(`${API}/findings/possible/check`, () => guard('operator') ?? fail(409, 'ai_unavailable', 'The preview has no AI model to check maybe-affected CVEs with.')),
  http.post(`${API}/findings/possible/:id/confirm`, () => guard('operator') ?? fail(404, 'not_found', 'No such proposal: it was answered, rejected or the evidence changed.')),
  http.post(`${API}/findings/possible/checks/:key/reject`, () => guard('operator') ?? fail(404, 'not_found', 'No such proposal: it was answered, rejected or the evidence changed.')),
  http.get(`${API}/findings/:id/view`, ({ params }) => {
    const denied = guard('viewer'); if (denied) return denied
    const r = one(String(params.id))
    return r ? HttpResponse.json(view(r)) : fail(404, 'not_found', 'This finding does not exist.')
  }),

  http.post(`${API}/findings/handle`, async ({ request }) => {
    const denied = guard('operator'); if (denied) return denied
    const b = await body<HandleBody>(request.clone())
    if (Array.isArray(b.ids) && b.ids.length && !b.ids.some((id) => records.get().some((r) => r.id === id))) return undefined // the finding page's older ids: mocks.ts
    if (!RESOLUTIONS.includes(b.resolution as Resolution) || (b.note !== undefined && (typeof b.note !== 'string' || b.note.length > 500))
      || (b.exclude_exploited !== undefined && typeof b.exclude_exploited !== 'boolean')) return fail(400, 'invalid', 'The request is not valid.')
    const byIds = b.ids !== undefined, byFix = b.device !== undefined || b.fix !== undefined
    if (byIds === byFix || (byFix && (!b.device || !b.fix)) || (byIds && (!Array.isArray(b.ids) || b.ids.length < 1 || b.ids.length > MAX_HANDLE)))
      return fail(400, 'bad_target', `Choose the findings: up to ${MAX_HANDLE} ids, or a device and one of its fixes.`)
    const all = rows()
    const target = byIds ? b.ids!.map((id) => all.find((r) => r.id === id)) : all.filter((r) => r.asset_id === b.device && r.fix.key === b.fix && (r.software?.id ?? undefined) === (b.software || undefined) && r.state === 'open')
    if (!target.length || target.some((r) => !r)) return fail(404, 'not_found', byIds ? 'A finding in the list does not exist.' : 'This device has no open finding for this fix.')
    const found = target as (FindingRecord & { asset: Asset })[]
    if (new Set(found.map((r) => r.asset_id)).size > 1) return fail(400, 'many_devices', 'Mark findings of one device at a time.')
    // a public target's findings are External exposure's: it keeps no ports to watch and no review day
    if (isPublicId(found[0]!.asset_id) && (b.ports !== undefined || b.review !== undefined)) return fail(400, 'public_finding', PUBLIC_ONLY)
    const note = (b.note ?? '').trim()
    const resolution = b.resolution!
    // ports: on a mitigation, the ones the measure closes, each an open port of the lines; [] none; absent, every open port of each line
    const open = [...new Set(found.flatMap((r) => linePortsOf(r)))]
    if (b.ports !== undefined && (resolution !== 'mitigated' || !Array.isArray(b.ports) || b.ports.some((p) => typeof p !== 'number' || !open.includes(p))))
      return fail(400, 'bad_ports', resolution !== 'mitigated' ? 'Ports go with Mitigated only: they are the ones the measure closes.' : 'Choose among the open ports the software of these findings answers on, or none.')
    const chosen = Array.isArray(b.ports) ? (b.ports as number[]) : null
    if (resolution === 'mitigated' && note.length < 3) return fail(400, 'measure_required', MEASURE_REQUIRED)
    if (NOTE_NEEDED.includes(resolution) && note.length < 3) return fail(400, 'note_required', 'Write why this is a false positive, not relevant or an accepted risk (at least 3 characters) so the next person understands.')
    if (resolution === 'accepted' ? !untilOk(String(b.until ?? '')) || b.review !== undefined : b.until !== undefined || (resolution !== 'mitigated' && b.review !== undefined))
      return fail(400, 'bad_until', 'Accept the risk until a date from tomorrow up to one year from today.')
    if (resolution === 'mitigated' && b.review !== undefined && !untilOk(String(b.review))) return fail(400, 'bad_review', BAD_REVIEW)
    const until = resolution === 'accepted' ? b.until! : null
    const review = resolution === 'mitigated' && !isPublicId(found[0]!.asset_id) ? b.review ?? dayAfter(new Date(), MITIGATION_REVIEW_DAYS) : null
    // the ports a finding's mark keeps: those of its line the person chose, or all of them
    const portsFor = (r: FindingRecord) => linePortsOf(r).filter((p) => !chosen || chosen.includes(p))
    // marking a mitigation again (another measure, day or choice of ports, or after its review came or a scan still reached it) is the
    // person's renewed word; a request that names no port is no word on them
    const same = (r: FindingRecord) => r.state === 'handled' && r.resolution === resolution && r.accepted_until === until
      && (resolution !== 'mitigated' || (r.review_at === review && r.note === note && !r.review_told && !r.mitigation_seen
        && (!chosen || (r.mitigation_ports ?? []).join() === portsFor(r).join())))
    // a bulk offer made before a finding became exploited or under attack here (layer 1 or 2) never closes it: left out, counted
    const exploited = b.exclude_exploited ? found.filter((r) => !same(r) && r.layer <= 2) : []
    const change = found.filter((r) => !same(r) && !exploited.includes(r))
    const user = who(), at = nowIso()
    patch(change.map((r) => r.id), (r) => ({ ...r, state: 'handled', resolution, via: 'person', resolved_by: user, resolved_at: at, note: note || null, accepted_until: until,
      ...mitigation(resolution, review, resolution === 'mitigated' ? portsFor(r) : null),
      from_version: null, to_version: null, reopened: null, events: [...r.events, event(user, 'handled', { resolution, via: 'person', note: note || null })] }))
    for (const r of change) audit('findings.handle', r.id, `${r.cve} ${resolution}${until ? ` until ${until}` : ''}${review ? ` review on ${review}` : ''}${note ? `: ${note}` : ''}`)
    const watched = resolution === 'mitigated' ? [...new Set(change.flatMap(portsFor))].sort((x, y) => x - y) : undefined
    return HttpResponse.json({ handled: change.length, skipped: found.length - change.length, exploited: exploited.length, ...(watched ? { ports: watched } : {}) })
  }),

  // The open ports of the findings' lines, for Mitigated's "Ports the measure closes"
  http.post(`${API}/findings/mitigation-ports`, async ({ request }) => {
    const denied = guard('operator'); if (denied) return denied
    const b = await body<{ ids?: string[] }>(request)
    if (!Array.isArray(b.ids) || b.ids.length < 1 || b.ids.length > MAX_HANDLE) return fail(400, 'invalid', 'The request is not valid.')
    const found = b.ids.flatMap((id) => records.get().filter((r) => r.id === id))
    if (new Set(found.map((r) => r.asset_id)).size > 1) return fail(400, 'many_devices', 'Mark findings of one device at a time.')
    if (found.some((r) => isPublicId(r.asset_id))) return fail(400, 'public_finding', PUBLIC_ONLY)
    // marking them again: each is mitigated with a mark that names its ports, and each port says whether a mark watches it
    const remark = found.length > 0 && found.every((r) => r.state === 'handled' && r.resolution === 'mitigated' && Array.isArray(r.mitigation_ports))
    const byPort = new Map<number, { port: number; software: string; findings: number; seen_at: string; marked: boolean }>()
    for (const r of found) for (const p of linePortsOf(r)) {
      const cur = byPort.get(p) ?? { port: p, software: `${r.software!.name}${r.software!.version ? ` ${r.software!.version}` : ''}`, findings: 0, seen_at: r.last_seen, marked: false }
      cur.findings++
      cur.marked ||= remark && !!r.mitigation_ports?.includes(p)
      byPort.set(p, cur)
    }
    return HttpResponse.json({ read: true, remark, ports: [...byPort.values()].sort((x, y) => x.port - y.port) })
  }),

  // Not this product: every open finding resting on the same AI identification of the same software closes as the person's correction
  http.post(`${API}/findings/:id/identity/reject`, ({ params }) => {
    const denied = guard('operator'); if (denied) return denied
    const r = one(String(params.id))
    if (!r?.identity) return fail(404, 'not_found', 'This finding does not rest on the AI\'s identification of its software.')
    const same = (x: FindingRecord) => x.state === 'open' && x.identity?.product === r.identity!.product && x.identity.vendor === r.identity!.vendor && x.software?.name === r.software?.name
    const ids = rows().filter(same).map((x) => x.id)
    const done = startOutcome([r.asset_id])
    const user = who(), at = nowIso()
    patch(ids, (x) => ({ ...x, state: 'handled', resolution: 'not_relevant', via: 'data_corrected', resolved_by: user, resolved_at: at,
      events: [...x.events, event(user, 'handled', { note: `A person said this software is not ${r.identity!.title}.` })] }))
    if (ids.length) audit('findings.ai_identity_rejected', r.id, `${r.cve}: the software "${r.software?.name ?? ''}" is not ${r.identity.title} (${r.identity.vendor}:${r.identity.product}), as the AI chose; applies to every device with it`)
    return HttpResponse.json({ ok: true, outcome: done() })
  }),
  // Confirm product: a person says the finding's software line is the product its package metadata names (this line only)
  http.post(`${API}/findings/:id/identity/confirm`, ({ params }) => {
    const denied = guard('operator'); if (denied) return denied
    const r = one(String(params.id))
    if (r?.identity?.method !== 'metadata') return fail(404, 'not_found', 'This finding does not rest on the product its package metadata names.')
    const done = startOutcome([r.asset_id])
    if (r.identity.confirmed) return HttpResponse.json({ ok: true, outcome: done() })
    const user = who(), at = nowIso(), id = r.identity
    patch([r.id], (x) => ({ ...x, identity: { ...id, confirmed: { by: user, at } } }))
    audit('findings.metadata_identity_confirmed', r.id, `${r.cve}: the software "${r.software?.name ?? ''}" on this device is ${id.title} (${id.vendor}:${id.product}), as its package metadata pointed at; applies to this software line while its package metadata stays the same`)
    return HttpResponse.json({ ok: true, outcome: done() })
  }),
  http.post(`${API}/findings/:id/identity/unconfirm`, ({ params }) => {
    const denied = guard('operator'); if (denied) return denied
    const r = one(String(params.id))
    if (r?.identity?.method !== 'metadata') return fail(404, 'not_found', 'This finding does not rest on the product its package metadata names.')
    const done = startOutcome([r.asset_id])
    if (!r.identity.confirmed) return HttpResponse.json({ ok: true, outcome: done() })
    const id = r.identity
    patch([r.id], (x) => ({ ...x, identity: { ...id, confirmed: null } }))
    audit('findings.metadata_identity_unconfirmed', r.id, `${r.cve}: the software "${r.software?.name ?? ''}" on this device is no longer confirmed as ${id.title} (${id.vendor}:${id.product}); its package metadata alone identifies it again`)
    return HttpResponse.json({ ok: true, outcome: done() })
  }),
  http.post(`${API}/findings/:id/reopen`, async ({ params, request }) => {
    const denied = guard('operator'); if (denied) return denied
    const r = one(String(params.id))
    if (!r) return undefined // not a row of this store: mocks.ts answers (the finding page's older ids, or 404)
    const b = await body<{ note: string }>(request)
    if (b.note !== undefined && (typeof b.note !== 'string' || b.note.length > 500)) return fail(400, 'invalid', 'The request is not valid.')
    if (r.state === 'open') return fail(409, 'already_open', 'This finding is already open.')
    if (isPublicId(r.asset_id) && r.via === 'scan_clear') return fail(409, 'no_longer_found', 'A later scan no longer found this on the public target: the next scan that finds it opens it again.')
    const note = (b.note ?? '').trim() || null
    patch([r.id], (x) => ({ ...x, ...unhandled, reopened: null, events: [...x.events, event(who(), 'reopened', { note })] }))
    audit('findings.reopen', r.id, `${r.cve}${note ? `: ${note}` : ''}`)
    return HttpResponse.json(view(one(r.id)!))
  }),

  http.post(`${API}/findings/:id/verify`, async ({ params, request }) => {
    const denied = guard('admin'); if (denied) return denied
    const r = one(String(params.id))
    if (!r) return undefined // not a row of this store: mocks.ts answers (the finding page's older ids, or 404)
    if (isPublicId(r.asset_id)) return fail(400, 'public_finding', PUBLIC_ONLY)
    const b = await body<{ note: string }>(request)
    if (typeof b.note !== 'string' || b.note.length > 500) return fail(400, 'invalid', 'The request is not valid.')
    const note = b.note.trim()
    if (note.length < 3) return fail(400, 'confirm_note_required', 'Write what makes you sure (at least 3 characters) so the next person understands.')
    if (r.verified !== 'no') return fail(409, 'already_verified', 'This finding is already confirmed.')
    const user = who()
    patch([r.id], (x) => ({ ...x, verified: 'person', verified_by: user, verified_at: nowIso(), events: [...x.events, event(user, 'confirmed', { note })] }))
    audit('findings.verify', r.id, `${r.cve}: ${note}`)
    return HttpResponse.json(view(one(r.id)!))
  }),

  http.post(`${API}/findings/:id/unverify`, ({ params }) => {
    const denied = guard('admin'); if (denied) return denied
    const r = one(String(params.id))
    if (!r) return undefined // not a row of this store: mocks.ts answers (the finding page's older ids, or 404)
    if (r.verified !== 'person') return fail(409, 'not_confirmed_by_person', 'Only a confirmation a person made can be undone; a scan or the device itself confirmed this one.')
    const user = who()
    patch([r.id], (x) => ({ ...x, verified: 'no', verified_by: null, verified_at: null, events: [...x.events, event(user, 'unconfirmed')] }))
    audit('findings.unconfirm', r.id, `${r.cve}: confirmation undone by ${user}`)
    return HttpResponse.json(view(one(r.id)!))
  }),

  http.post(`${API}/findings/questions/:id/answer`, async ({ params, request }) => {
    const denied = guard('operator'); if (denied) return denied
    const x = questions.get().find((q) => q.id === String(params.id))
    const asset = x && assetOf(x.asset_id)
    if (!x || !asset) return fail(404, 'not_found', 'This question does not exist or was already answered.')
    const b = await body<{ answer: string; note: string }>(request)
    if ((b.answer !== 'affected' && b.answer !== 'not_affected') || typeof b.note !== 'string' || b.note.length > 500) return fail(400, 'invalid', 'The request is not valid.')
    // affected records a finding confirmed by a person: the same role as Confirm affected
    if (b.answer === 'affected') { const admin = guard('admin'); if (admin) return admin }
    if (!x.cve && (b.answer === 'affected' || x.kind !== 'older_line')) return fail(409, 'not_one_cve', 'This question decides several CVEs: correct the software on the device (its version) instead.')
    const note = b.note.trim()
    if (b.answer === 'not_affected' && note.length < 3) return fail(400, 'note_required', 'Write why this device is not affected (at least 3 characters) so the next person understands.')
    const user = who(), at = nowIso()
    const done = startOutcome([x.asset_id])
    let finding: string | null = null
    if (b.answer === 'affected') {
      finding = newId('fv')
      const id = finding
      records.update((l) => [...l, {
        id, asset_id: x.asset_id, cve: x.cve!, software: x.software, verified: 'person', basis: 'person', verified_by: user, verified_at: at,
        fix: { key: `${x.software?.name.toLowerCase() ?? 'unknown'}|unknown|`, kind: 'unknown', product: x.software?.name ?? x.cve!, version: null, ref: null, channel: 'public', url: x.url },
        ...unhandled, layer: 5 as const, urgency_at: at, reasons: [], internet: null, first_seen: at, last_seen: at, reopened: null,
        events: [event(user, 'created', { note: note || null }), event(user, 'confirmed', { note: note || null })],
      }])
    }
    // a "not affected" answer is kept so it can be taken back; an "affected" one made a finding
    questions.update((l) => b.answer === 'not_affected' ? l.map((q) => (q.id === x.id ? { ...q, answered: { by: user, at } } : q)) : l.filter((q) => q.id !== x.id))
    audit('findings.question_answered', x.id, `${x.cve ?? x.software?.name ?? ''} ${b.answer}${note ? `: ${note}` : ''}`)
    return HttpResponse.json({ finding, outcome: done() })
  }),

  http.get(`${API}/findings/answered`, ({ request }) => read(() => {
    const p = query(request)
    const device = p.get('device') ?? ''
    const assets = new Map(assetsStore.get().map((a) => [a.id, a]))
    const l = questions.get().filter((x) => x.answered && assets.has(x.asset_id) && !isIgnored(x.asset_id) && (!device || x.asset_id === device))
      .sort((a, b) => b.answered!.at.localeCompare(a.answered!.at))
    const items: AnsweredQuestion[] = page(p)(l).map((x) => ({ id: x.id, question: x.kind, device: deviceRef(assets.get(x.asset_id)!), software: x.software,
      cve: x.cve, cves: x.cves, answer: 'not_affected', by: x.answered!.by, at: x.answered!.at, check: checkOfQuestion(x) }))
    return { items, total: l.length } satisfies AnsweredList
  })),

  // What came of a person's write for one device, read later (core/outcome): the findings opened since `since`, the questions open now.
  http.get(`${API}/findings/outcome`, ({ request }) => read(() => {
    const p = query(request)
    const device = p.get('device') ?? '', at = Date.parse(p.get('since') ?? '')
    if (Number.isNaN(at)) return fail(400, 'bad_request', 'since is the time of the write\'s outcome.')
    if (!assetsStore.get().some((a) => a.id === device)) return fail(404, 'not_found', 'No such device.')
    const since = new Date(at).toISOString()
    const opened = records.get().filter((r) => r.asset_id === device && r.state === 'open' && r.first_seen >= since).map((r) => r.cve).sort()
    const open = questions.get().filter((q) => q.asset_id === device && !q.answered)
    const none = { count: 0, cves: [] }
    return {
      state: 'settled', since, devices: [device], opened: { count: opened.length, cves: opened.slice(0, 5) }, closed: none, handled: none, reopened: none,
      questions: { open: open.length, added: 0, removed: null, asked_again: 0, reason: '' }, other_changes: false,
      ...(opened.length ? {} : { unchanged_why: 'No finding or question of the device changed since then.' }),
    } satisfies Outcome
  })),

  http.post(`${API}/findings/questions/ignore`, async ({ request }) => {
    const denied = guard('operator'); if (denied) return denied
    const b = await body<{ device: string; software?: string; questions?: string[]; note: string }>(request)
    if (typeof b.device !== 'string' || !b.device || typeof b.note !== 'string' || b.note.length > 500) return fail(400, 'invalid', 'The request is not valid.')
    const user = who(), at = nowIso()
    const hit = (q: { id: string; asset_id: string; answered?: unknown; kind: string; software: { id: string } | null }) =>
      !q.answered && q.kind !== 'nothing_to_check' && q.asset_id === b.device && (!b.software || q.software?.id === b.software) && (!b.questions || b.questions.includes(q.id))
    const n = questions.get().filter(hit).length
    if (!n) return fail(404, 'not_found', 'This device has no open question to ignore.')
    const done = startOutcome([b.device])
    questions.update((l) => l.map((q) => (hit(q) ? { ...q, answered: { by: user, at } } : q)))
    audit('findings.questions_ignored', b.software ?? b.device, `${n} questions on ${b.device} answered not affected${b.note.trim() ? `: ${b.note.trim()}` : ''}`)
    return HttpResponse.json({ answered: n, outcome: done() })
  }),

  http.post(`${API}/findings/questions/accept-risk`, ({ request }) => affectedAndHandled(request, 'accepted')),
  http.post(`${API}/findings/questions/mitigate`, ({ request }) => affectedAndHandled(request, 'mitigated')),

  http.post(`${API}/findings/questions/:id/unanswer`, ({ params }) => {
    const denied = guard('operator'); if (denied) return denied
    const x = questions.get().find((q) => q.id === String(params.id))
    if (!x) return fail(404, 'not_found', 'No such question.')
    if (!x.answered) return fail(409, 'not_answered', 'This question has no "not affected" answer to take back. An "affected" answer is changed on its finding\'s page.')
    const done = startOutcome([x.asset_id])
    questions.update((l) => l.map((q) => (q.id === x.id ? { ...q, answered: undefined } : q)))
    audit('findings.question_unanswered', x.id, `${x.cve ?? x.kind}: asked again`)
    return HttpResponse.json({ id: x.id, outcome: done() })
  }),
]

/** Accept the risk of, or mark mitigated, one device, a line of it or the named questions there: each open question there is answered
 *  affected, its findings are recorded on the person's word and handled that way, with the open findings of a device or line scope when
 *  no question is named. */
async function affectedAndHandled(request: Request, resolution: 'accepted' | 'mitigated') {
  const denied = guard('admin'); if (denied) return denied
  const b = await body<{ device: string; software?: string; questions?: string[]; note: string; until?: string; review?: string }>(request)
  if (typeof b.device !== 'string' || !b.device || typeof b.note !== 'string' || b.note.length > 500) return fail(400, 'invalid', 'The request is not valid.')
  const note = b.note.trim()
  const mitigated = resolution === 'mitigated'
  if (note.length < 3) return mitigated ? fail(400, 'measure_required', MEASURE_REQUIRED) : fail(400, 'note_required', 'Write why this is a false positive, not relevant or an accepted risk (at least 3 characters) so the next person understands.')
  if (!mitigated && !untilOk(String(b.until ?? ''))) return fail(400, 'bad_until', 'Accept the risk until a date from tomorrow up to one year from today.')
  if (mitigated && b.review !== undefined && !untilOk(String(b.review))) return fail(400, 'bad_review', BAD_REVIEW)
  if (mitigated && !b.software && !b.questions) return fail(400, 'invalid', 'Mark one software line or one CVE mitigated: a measure blocks the way into one service, not a whole device.')
  const until = mitigated ? null : b.until!
  const review = mitigated ? b.review ?? dayAfter(new Date(), MITIGATION_REVIEW_DAYS) : null
  const user = who(), at = nowIso()
  const hit = (q: { id: string; asset_id: string; answered?: unknown; kind: string; software: { id: string } | null }) =>
    !q.answered && q.kind !== 'nothing_to_check' && q.asset_id === b.device && (!b.software || q.software?.id === b.software) && (!b.questions || b.questions.includes(q.id))
  const qs = questions.get().filter(hit)
  if (!qs.length) return fail(404, 'not_found', mitigated ? 'Nothing is open on this device or software to mark mitigated.' : 'Nothing is open on this device or software to accept the risk of.')
  const done = startOutcome([b.device])
  const handling = { state: 'handled' as const, resolution, via: 'person' as const, resolved_by: user, resolved_at: at, note, accepted_until: until, ...mitigation(resolution, review, null) }
  const made = qs.filter((q) => q.cve).map((q) => ({
    id: newId('fv'), asset_id: q.asset_id, cve: q.cve!, software: q.software, verified: 'person' as const, basis: 'person' as const, verified_by: user, verified_at: at,
    fix: { key: `${q.software?.name.toLowerCase() ?? 'unknown'}|unknown|`, kind: 'unknown' as const, product: q.software?.name ?? q.cve!, version: null, ref: null, channel: 'public' as const, url: q.url },
    ...unhandled, layer: 5 as const, urgency_at: at, reasons: [], internet: null, first_seen: at, last_seen: at, reopened: null,
    ...handling,
    events: [event(user, 'created', { note }), event(user, 'confirmed', { note }), event(user, 'handled', { resolution, via: 'person', note })],
  }))
  // a device or line scope also takes the open findings already there, confirmed or suspected
  const swept = (r: { state: string; asset_id: string; software: { id: string } | null }) =>
    !b.questions && r.state === 'open' && r.asset_id === b.device && (!b.software || r.software?.id === b.software)
  const nSwept = records.get().filter(swept).length
  records.update((l) => [...l.map((r) => (swept(r) ? { ...r, ...handling, events: [...r.events, event(user, 'handled', { resolution, via: 'person', note })] } : r)), ...made])
  questions.update((l) => l.filter((q) => !hit(q)))
  const total = made.length + nSwept
  if (mitigated) {
    audit('findings.mitigated_in_bulk', b.software ?? b.device, `mitigated on ${b.device}, review on ${review}: ${qs.length} questions answered affected, ${total} findings mitigated: ${note}`)
    return HttpResponse.json({ questions: qs.length, findings: total, review: review!, outcome: done() })
  }
  audit('findings.risk_accepted_in_bulk', b.software ?? b.device, `risk accepted on ${b.device} until ${b.until}: ${qs.length} questions answered affected, ${total} findings accepted: ${note}`)
  return HttpResponse.json({ questions: qs.length, findings: total, outcome: done() })
}
