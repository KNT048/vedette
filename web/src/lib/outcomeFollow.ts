// A person's write whose result was still coming when the box answered (`outcome.state` pending: the device's match went on past the
// request's wait; or failed while another device still matched): the device page reads it later (GET /findings/outcome, with the
// write's `since` and `follow.after`) and says "Your last change (09:21): …" until it settled. Every write that answers `outcome`
// passes its answer through `follow` (web/src/test/outcomeGuard.test.ts holds it), so no page has to remember to.
// Kept for the browser tab (sessionStorage), so a reload of the device page still says what came of the change.
import { useSyncExternalStore } from 'react'
import type { Outcome } from './outcome'

/** The answer of a write that says what came of it (`outcome`, absent from an older box). */
export type WithOutcome<T = object> = T & { outcome?: Outcome }

/** One device a write's result is read for later: the write's `since` and `follow.after`, and when the page noted it. */
export type Followed = { device: string; since: string; after: number; at: number }

const KEY = 'vedette.outcome.follow'
/** A change older than this is no longer "your last change". */
export const FOLLOW_MS = 60 * 60_000

const valid = (f: unknown): f is Followed => !!f && typeof f === 'object' && typeof (f as Followed).device === 'string'
  && typeof (f as Followed).since === 'string' && typeof (f as Followed).after === 'number' && typeof (f as Followed).at === 'number'

/** What was noted for this tab, without what is too old to be "your last change" (FOLLOW_MS). */
function load(): Followed[] {
  try {
    const v: unknown = JSON.parse(sessionStorage.getItem(KEY) ?? '[]')
    const now = Date.now()
    return Array.isArray(v) ? v.filter(valid).filter((f) => now - f.at < FOLLOW_MS) : []
  } catch {
    return []
  }
}

let items: Followed[] | null = null
const listeners = new Set<() => void>()
const all = () => (items ??= load())

function save(next: Followed[]) {
  items = next
  try { sessionStorage.setItem(KEY, JSON.stringify(next)) } catch { /* private mode or full: kept for this page only */ }
  for (const l of listeners) l()
}

/** Passes a write's answer through, noting its outcome when its result is still coming: each device it names is then read later on
 *  its page. A settled answer drops what was noted for its devices (their match ran after the earlier change too). */
export function follow<R>(res: R): R {
  const o = res && typeof res === 'object' ? (res as { outcome?: Outcome }).outcome : undefined
  if (!o) return res
  const at = Date.now()
  const rest = all().filter((f) => !o.devices.includes(f.device) && at - f.at < FOLLOW_MS)
  const later = o.follow && (o.state === 'pending' || o.state === 'failed')
  save(later ? [...rest, ...o.devices.map((device) => ({ device, since: o.since, after: o.follow!.after, at }))] : rest)
  return res
}

/** The person dismissed the result of their change on the device (or it is too old to say). */
export function forget(device: string) {
  if (all().some((f) => f.device === device)) save(all().filter((f) => f.device !== device))
}

const subscribe = (l: () => void) => { listeners.add(l); return () => { listeners.delete(l) } }

/** The change of a device whose result the page reads later, if any. */
export function useFollowed(device: string): Followed | undefined {
  return useSyncExternalStore(subscribe, all, all).find((x) => x.device === device)
}

/** How often the device page reads a pending result: every 2 s for the first minute, then every 10 s (a match of a large device
 *  takes minutes). A test shortens it. */
export const FOLLOW_POLL = { fast: 2_000, slow: 10_000, fastFor: 60_000 }

/** Tests start from nothing noted. */
export function resetFollowed() {
  items = []
  try { sessionStorage.removeItem(KEY) } catch { /* nothing kept */ }
  for (const l of listeners) l()
}
