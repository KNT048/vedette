import { useMemo, useSyncExternalStore } from 'react'

/**
 * Which incident kinds the "All kinds" view of Incidents leaves out, chosen by the viewer and kept per browser. A new device is left out
 * by default: on a network where phones use private, random MAC addresses a busy office sees many a day, and they would bury the attacks
 * (its alert trigger is off by default for the same reason). The left-out kinds are kept, not the shown ones, so a kind a newer build adds
 * shows in All kinds until the viewer leaves it out. Each kind's own filter still lists all of its incidents.
 */
export const ALL_KINDS_KEY = 'vedette.incidents.allKindsHidden'
export const DEFAULT_HIDDEN: readonly string[] = ['unknown_device']

const listeners = new Set<() => void>()
// The choice when the browser will not store it (storage blocked or full): kept for as long as the page is open.
let memory: string | null = null

function readRaw(): string {
  if (memory !== null) return memory
  try { return localStorage.getItem(ALL_KINDS_KEY) ?? '' } catch { return '' }
}
function writeRaw(v: string) {
  try { localStorage.setItem(ALL_KINDS_KEY, v); memory = null } catch { memory = v }
}
function subscribe(fn: () => void) {
  listeners.add(fn)
  window.addEventListener('storage', fn)
  return () => { listeners.delete(fn); window.removeEventListener('storage', fn) }
}

/** The stored choice; nothing stored (or something unreadable) is the default. */
export function parseHidden(raw: string): ReadonlySet<string> {
  if (!raw) return new Set(DEFAULT_HIDDEN)
  try {
    const v: unknown = JSON.parse(raw)
    if (Array.isArray(v) && v.every((k) => typeof k === 'string')) return new Set(v as string[])
  } catch { /* the default below */ }
  return new Set(DEFAULT_HIDDEN)
}

/** The kinds All kinds leaves out, and the setter of one kind's place in it. */
export function useAllKindsHidden(): [ReadonlySet<string>, (kind: string, shown: boolean) => void] {
  const raw = useSyncExternalStore(subscribe, readRaw, () => '')
  const hidden = useMemo(() => parseHidden(raw), [raw])
  const set = (kind: string, shown: boolean) => {
    const next = new Set(parseHidden(readRaw()))
    if (shown) next.delete(kind)
    else next.add(kind)
    writeRaw(JSON.stringify([...next].sort()))
    for (const l of listeners) l()
  }
  return [hidden, set]
}
