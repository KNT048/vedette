// A person's write whose result was still coming when the box answered (`outcome.state` pending: the device's match went on past the
// request's wait; or failed while another device still matched): the device page reads it later (GET /findings/outcome, with the
// write's `since`, `follow.after` and `follow.other_changes`) and says "Your last change (09:21): …" until it settled; on any other page
// the shell reads it (components/common/OutcomeFollower), refreshes the lists and says it once. Every write that
// answers `outcome` passes its answer through `follow` (web/src/test/outcomeGuard.test.ts holds it), so no page has to remember to.
// Kept for the browser tab (sessionStorage), so a reload of the device page still says what came of the change. The later read is one
// query per (device, write) (useLaterOutcome): every line that says the result of that write reads the same answer.
import { useSyncExternalStore } from 'react'
import { useQuery } from '@tanstack/react-query'
import { api, ApiError } from './api'
import type { Outcome } from './outcome'

/** The answer of a write that says what came of it (`outcome`, absent from an older box). */
export type WithOutcome<T = object> = T & { outcome?: Outcome }

/** What reads a write's result later (GET /findings/outcome): its `since`, `follow.after` and `follow.other_changes`, and when the
 *  page got the answer (`at`: the reads are quick at first, then slower). */
export type Later = { since: string; after: number; others: boolean; at: number }

/** One device a write's result is read for later. `ended`: it is not read any more (the result is in, or the box refused to say);
 *  `result`: what came of it. */
export type Followed = Later & { device: string; ended?: boolean; result?: Outcome }

const KEY = 'vedette.outcome.follow'
const OWNER = 'vedette.outcome.owner'
/** A change older than this is no longer "your last change". */
export const FOLLOW_MS = 60 * 60_000

const valid = (f: unknown): f is Followed => !!f && typeof f === 'object' && typeof (f as Followed).device === 'string'
  && typeof (f as Followed).since === 'string' && typeof (f as Followed).after === 'number' && typeof (f as Followed).at === 'number'

/** What was noted for this tab, without what is too old to be "your last change" (FOLLOW_MS). */
function load(): Followed[] {
  try {
    const v: unknown = JSON.parse(sessionStorage.getItem(KEY) ?? '[]')
    const now = Date.now()
    // `others` is absent from what an older page noted: not known, so not claimed
    return Array.isArray(v) ? v.filter(valid).filter((f) => now - f.at < FOLLOW_MS).map((f) => ({ ...f, others: f.others === true })) : []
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
  const l = laterOf(o, at)
  save(l ? [...rest, ...o.devices.map((device) => ({ device, ...l }))] : rest)
  return res
}

/** How a write's result is read later, when it was still coming in the answer (pending, or failed while another device still
 *  matched); undefined when the answer is the result. `at`: when the page got the answer. */
export function laterOf(o: Outcome | undefined, at: number): Later | undefined {
  return o?.follow && (o.state === 'pending' || o.state === 'failed') ? { since: o.since, after: o.follow.after, others: o.follow.other_changes, at } : undefined
}

/** The person dismissed the result of their change on the device (or it is too old to say). */
export function forget(device: string) {
  if (all().some((f) => f.device === device)) save(all().filter((f) => f.device !== device))
}

/** The result of a change is in (or, without one, the box refused to say): it is not read again, and its device's page still says it. */
export function endFollow(f: Followed, result?: Outcome) {
  save(all().map((x) => (x.device === f.device && x.since === f.since && x.after === f.after ? { ...x, ended: true, ...(result ? { result } : {}) } : x)))
}

let owner: string | null = null
const ownerOf = () => {
  try { return owner ??= sessionStorage.getItem(OWNER) } catch { return owner }
}

/** The changes noted in this tab are the signed-in person's: another person signing in starts with none. */
export function followFor(user: string) {
  const was = ownerOf()
  if (was === user) return
  owner = user
  try { sessionStorage.setItem(OWNER, user) } catch { /* kept for this page only */ }
  save(was === null ? all() : [])
}

/** The box's last word: the device is gone, or this person may not read it. Any other failure (no network, a restart) is read past. */
export const isFinalError = (e: unknown) => e instanceof ApiError && [400, 403, 404].includes(e.status)

const subscribe = (l: () => void) => { listeners.add(l); return () => { listeners.delete(l) } }

/** The change of a device whose result the page reads later, if any. */
export function useFollowed(device: string): Followed | undefined {
  return useSyncExternalStore(subscribe, all, all).find((x) => x.device === device)
}

const NONE: Followed[] = []

/** Every change of the person noted in this tab (OutcomeFollower); none until followFor said they are theirs. */
export function useAllFollowed(user: string): Followed[] {
  const read = () => (ownerOf() === user ? all() : NONE)
  return useSyncExternalStore(subscribe, read, read)
}

/** How often the shell reads a pending result: every 2 s for the first minute, then every 10 s (a match of a large device
 *  takes minutes). A test shortens it. */
export const FOLLOW_POLL = { fast: 2_000, slow: 10_000, fastFor: 60_000 }

/** The result of a write read later, until it settled: one query per (device, write), so the device page's "Your last change" and the
 *  line under the field that made the change say the same thing. `poll`: this caller reads it again while it is pending (one caller
 *  is enough; the others see the same answer). Nothing is read without `later`. */
export function useLaterOutcome(device: string, later: Later | undefined, poll = true) {
  return useQuery({
    // not under 'findings': a write that reads the findings again leaves the result of an earlier one as it was read
    queryKey: ['outcome-later', device, later?.since ?? '', later?.after ?? 0, later?.others ?? false],
    queryFn: () => api.get<Outcome>(`/findings/outcome?device=${encodeURIComponent(device)}&since=${encodeURIComponent(later!.since)}${
      later!.after ? `&after=${later!.after}` : ''}${later!.others ? '&others=true' : ''}`),
    enabled: !!later, retry: false,
    // a result that settled stays as it was read (a later read would count what changed after it too)
    staleTime: Infinity,
    refetchInterval: (x) => (!poll || !later || Date.now() - later.at > FOLLOW_MS || isFinalError(x.state.error) || (x.state.data && x.state.data.state !== 'pending') ? false
      : Date.now() - later.at < FOLLOW_POLL.fastFor ? FOLLOW_POLL.fast : FOLLOW_POLL.slow),
  })
}

/** Tests start from nothing noted. */
export function resetFollowed() {
  items = []
  owner = null
  try { sessionStorage.removeItem(KEY); sessionStorage.removeItem(OWNER) } catch { /* nothing kept */ }
  for (const l of listeners) l()
}
