// Mock of a device's check state (findings devicecheck.go checkOf, contract DeviceCheck): derived when read, never stored as an outcome.
// The mock box has no match queue: a change of what a device runs (its software lines, versions, OS or model) makes it "checking" for
// a moment, then "checked" at the time that moment ended, so the pages show Checking → Checked just now without a reload.
import { collection } from '@/mocks/db'
import { assetsStore, isOn } from '@/mocks/stores'
import { BOX_ID, metaStore } from '@/features/inventory/mocks'
import { kevStatus } from '@/features/feeds/sourcesMock'
import { namesComputerOs } from '@/features/inventory/osChoices'
import { windowsBuildOnly } from '@/features/inventory/validate'
import type { Asset } from '@/lib/types'
import type { DeviceCheck } from './types'

/** How long a changed device stays "checking" in the mock (a test sets it). */
export const checkWindow = { ms: import.meta.env.MODE === 'test' ? 0 : 2500 }

/** The devices a person hid the "can't check" marker of (POST /findings/devices/{id}/check-mute), with what they ran then: the mute
 *  clears itself when a version or another software line arrives (INV-65). */
export const checkMuted = collection<Record<string, number>>('fnd_check_muted', () => ({}), () => ({}))

// When the sample's match pass last ran: every unchanged device was checked then.
const PASS_AT = Date.now() - 12 * 60_000
// The sample's late device: its match has waited for more than two passes (the dev sample only; tests build their own).
const LATE: Record<string, number> = import.meta.env.MODE === 'test' ? {} : { 'a-ap02': Date.now() - 3 * 3_600_000 }
// The sample's device whose check is running: on a box a match ends within a second or so, so "Checking" is rarely seen there; the dev
// sample keeps one so the state can be looked at (the dev sample only).
const RUNNING = new Set(import.meta.env.MODE === 'test' ? [] : ['a-sw04'])
/** Products the mock's vulnerability data does not name (as the box's catalogue has no entry for a "Ubiquiti firmware" line): a version
 *  read of them reaches nothing, so the device cannot be checked although its version is known. */
const UNNAMED = /\bubiquiti (unifi ap )?firmware\b/i

/** What the matcher reads of a device: a change of it asks for a match. */
const printOf = (a: Asset) => JSON.stringify([a.software.map((s) => [s.display, s.version ?? '', !!s.not_installed]), a.os?.value ?? '', a.model?.value ?? ''])
const seen = new Map<string, { print: string; at: number }>()

/** As checkReading: readable when a software line with a version that compares (digits: "latest" does not) or an OS that names its
 *  version (not a scan's guess) can be compared; known when anything names what it runs or is (a maker alone is not). */
function reading(a: Asset) {
  const lines = a.software.filter((s) => !s.not_installed)
  const osVersion = !!a.os && /\d/.test(a.os.value) && !namesComputerOs(a.os.value) && a.os.source !== 'nmap' && !UNNAMED.test(a.os.value)
  // a version was read (every line has one, or with no line the OS a source states with one) but nothing reached the data: not_matched
  // (a computer's system name is no version: "11" is part of "Windows 11")
  // a Windows build without its update revision is a version still missing
  const compares = (s: (typeof lines)[number]) => /\d/.test(s.version ?? '') && !windowsBuildOnly(s.display, s.version ?? '')
  const versioned = lines.length ? lines.every(compares) : !!a.os && /\d/.test(a.os.value) && !namesComputerOs(a.os.value) && a.os.source !== 'nmap'
  return { readable: lines.some((s) => compares(s) && !UNNAMED.test(s.display)) || osVersion, known: lines.length > 0 || !!a.os || !!a.model, versioned, lines: lines.length }
}

/** The check state of an added, watched device; null for the box, a device not added yet or ignored, and while findings is off. */
export function deviceCheck(a: Asset | undefined, now = Date.now()): DeviceCheck | null {
  if (!a || !isOn('findings') || a.id === BOX_ID || !a.approved || metaStore.get()[a.id]?.ignored_at) return null
  const print = printOf(a)
  let s = seen.get(a.id)
  if (!s) { s = { print, at: Math.max(PASS_AT, new Date(a.first_seen).getTime() || PASS_AT) - checkWindow.ms }; seen.set(a.id, s) }
  else if (s.print !== print) { s = { print, at: now }; seen.set(a.id, s) }
  const kev = kevStatus()
  const checkedAt = new Date(s.at + checkWindow.ms).toISOString()
  if (kev?.state === 'never_loaded') return { state: 'waiting_data', checked_at: null, late: false, muted: false, reason: null }
  if (LATE[a.id]) return { state: 'checking', checked_at: new Date(LATE[a.id]!).toISOString(), late: true, muted: false, reason: null }
  if (RUNNING.has(a.id)) return { state: 'checking', checked_at: checkedAt, late: false, muted: false, reason: null }
  if (now < s.at + checkWindow.ms) return { state: 'checking', checked_at: null, late: false, muted: false, reason: null }
  const r = reading(a)
  if (r.readable) return { state: 'checked', checked_at: checkedAt, late: false, muted: false, reason: null }
  const mutedAt = checkMuted.get()[a.id]
  // a hide clears itself once another software line arrives (a version arriving makes the device readable above)
  const muted = mutedAt !== undefined && r.lines <= mutedAt
  return { state: 'cannot_check', checked_at: checkedAt, late: false, muted, reason: !r.known ? 'nothing_known' : r.versioned ? 'not_matched' : 'version_unknown' }
}

/** The check state of device `id`, as GET /inventory/devices and the device page send it. */
export const deviceCheckOf = (id: string) => deviceCheck(assetsStore.get().find((a) => a.id === id))

/** POST /findings/devices/{id}/check-mute: a device not in the can't-check state answers 409 not_applicable. */
export function setCheckMuted(id: string, muted: boolean): boolean {
  const a = assetsStore.get().find((x) => x.id === id)
  const c = deviceCheck(a)
  if (!a || !c || c.state !== 'cannot_check') return false
  checkMuted.update((m) => {
    const n = { ...m }
    if (muted) n[id] = reading(a).lines
    else delete n[id]
    return n
  })
  return true
}
