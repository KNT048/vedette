// One rule for what a person's pick does to a device: "Check this device now", "Scan selected", the finding page's "Check this device
// now", the Sources row and the vulnerability checks all read it, so none offers a scan the box refuses and none hides one the box
// takes with the person's consent. The device's place in the automatic scope comes from the server (scan_scope, the one function
// every automatic scan reads); this file only sorts it into what a pick does: go, ask first (needs_consent), or never (the box, no
// address, ignored, not local, excluded, "never scan"). The web rule is a preview: the server decides every press.
import { useTargets } from '@/features/scan/api'
import type { ScanTarget } from '@/features/scan/types'
import type { DeviceRow } from '@/features/inventory/types'
import { observedName } from '@/features/inventory/nameOf'
import { kindLabel } from '@/lib/deviceTypes'
import { useModuleEnabled } from '@/lib/modules'
import type { Scanning } from './types'

export type ScanScope = NonNullable<DeviceRow['scan_scope']>
export type ScopeReason = ScanScope['reason']

/** What a device brings to the rule: the device page's read or a Devices list row (inventory DeviceRow). `scan_scope` absent: a
 *  read that does not carry it, so the server decides (and asks through its needs_consent answer). */
export type ScanFacts = {
  id: string
  is_box: boolean
  ip: string
  regular_scan: 'follow' | 'allow' | 'never'
  scan_scope?: ScanScope
  ignored_at?: string | null
  fragile?: boolean
  kind?: string
  /** The device's name, for the consent dialog. */
  label?: string
}

/** The facts of a Devices list row or the device page's read, with the device's name. */
export function factsOf(d: Pick<DeviceRow, 'id' | 'is_box' | 'ip' | 'regular_scan' | 'scan_scope' | 'ignored_at' | 'fragile' | 'kind' | 'hostname' | 'vendor' | 'model' | 'name' | 'origin' | 'os'> & { product?: DeviceRow['product']; mac?: DeviceRow['mac']; applied?: DeviceRow['applied'] }): ScanFacts {
  return { id: d.id, is_box: d.is_box, ip: d.ip, regular_scan: d.regular_scan, scan_scope: d.scan_scope, ignored_at: d.ignored_at, fragile: d.fragile, kind: d.kind, label: observedName(d, kindLabel(d.kind)) }
}

/** The scope reasons a person's consent crosses (inventory ScanDecision.Consentable): outside the networks, added by hand and
 *  never included, turned off, or included but paused (address only reported by its agent, or in doubt). */
export const CONSENT_REASONS = ['outside_networks', 'by_hand', 'turned_off', 'agent_address', 'address_doubt'] as const
export type ConsentReason = (typeof CONSENT_REASONS)[number]
const isConsent = (r: string | undefined): r is ConsentReason => !!r && (CONSENT_REASONS as readonly string[]).includes(r)

/** Why a pick never reaches the device, whatever the person says. */
export type Blocked = 'box' | 'no_ip' | 'ignored' | 'not_local' | 'excluded' | 'never'

export type PickOutcome = { kind: 'go' } | { kind: 'consent'; reason: ConsentReason } | { kind: 'blocked'; reason: Blocked }

const hasIp = (ip: string) => !!ip && ip !== '—'

/** What a person's network check (nmap) does to this device: in the order the server checks (box, ignored, no address, not local,
 *  excluded, never scan, then the scope). */
export function pickOf(d: ScanFacts): PickOutcome {
  const r = d.scan_scope?.reason
  if (d.is_box || r === 'box') return { kind: 'blocked', reason: 'box' }
  if (d.ignored_at || r === 'ignored') return { kind: 'blocked', reason: 'ignored' }
  if (!hasIp(d.ip) || r === 'no_ip') return { kind: 'blocked', reason: 'no_ip' }
  if (r === 'not_local') return { kind: 'blocked', reason: 'not_local' }
  if (r === 'excluded') return { kind: 'blocked', reason: 'excluded' }
  if (d.regular_scan === 'never') return { kind: 'blocked', reason: 'never' }
  if (isConsent(r)) return { kind: 'consent', reason: r }
  return { kind: 'go' }
}

/** What the box itself lacks for any active packet: the commitment (the tick of Scans › Policy), or network discovery on. */
export type BoxLevel = 'scope' | 'discovery_off'
export function boxLevel(s?: Scanning): BoxLevel | null {
  if (!s) return null
  if (!s.safety.scope.confirmed_at) return 'scope'
  const disc = s.engines.find((e) => e.id === 'nmap-discovery')
  if (disc && !disc.enabled) return 'discovery_off'
  return null
}

/** Why "Check this device now" is not offered (the device: it can never be picked) or cannot start (the box); null: it is offered,
 *  maybe after the consent dialog. */
export type ScanRefusal = Blocked | BoxLevel
export function scanRefusal(d: ScanFacts, s?: Scanning): ScanRefusal | null {
  const p = pickOf(d)
  if (p.kind === 'blocked') return p.reason
  return boxLevel(s)
}

/** The sorted pick of several devices: go as they are, need consent, never. A device the page has no facts for goes: the server
 *  decides, and a needs_consent answer opens the same dialog. */
export type PickPlan = { go: string[]; consent: { id: string; reason: ConsentReason }[]; blocked: { id: string; reason: Blocked }[] }
export function planPick(ids: string[], facts: Map<string, ScanFacts>): PickPlan {
  const plan: PickPlan = { go: [], consent: [], blocked: [] }
  for (const id of ids) {
    const d = facts.get(id)
    const p = d ? pickOf(d) : ({ kind: 'go' } as const)
    if (p.kind === 'go') plan.go.push(id)
    else if (p.kind === 'consent') plan.consent.push({ id, reason: p.reason })
    else plan.blocked.push({ id, reason: p.reason })
  }
  return plan
}

/** Whether a consented device gets the gentle scan (a fragile device: rate 1; kind unknown: a quarter of the speed). */
export const staysGentle = (d?: ScanFacts) => !!d && (!!d.fragile || d.kind === 'unknown')

/** Which of the device page's two check buttons the device gets: identify is why "Check this device now" gives way to a reason (null:
 *  the button is shown, the dialog asks when the device needs consent); vuln is 'off' (the vulnerability checks are off: neither button
 *  nor reason), the scan list's reason shown instead of "Run vulnerability checks now", or null (the button is shown; needs_consent too,
 *  since the dialog asks). Last checks reads the same answer, so its hints name only a button that is on the page. pending: the scan
 *  list has not answered yet. */
export function useDeviceButtons(assetId: string, d?: ScanFacts) {
  const on = useModuleEnabled('scan')
  const targets = useTargets(on === true)
  const x = targets.data?.items.find((i) => i.id === assetId)
  const vuln: VulnButton = on !== true ? 'off' : x && !x.selectable && x.reason !== 'needs_consent' ? (x.reason ?? 'out_of_scope') : null
  const p = d ? pickOf(d) : null
  return { identify: p?.kind === 'blocked' ? p.reason : null, vuln, pending: on === true && targets.isPending }
}
export type VulnButton = 'off' | NonNullable<ScanTarget['reason']> | null
