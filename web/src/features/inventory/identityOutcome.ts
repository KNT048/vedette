// What a change to the device's identity (its OS, its type, a detected value used instead of a person's) did to its findings. The box
// matches the device again after such a change; this reads the device's findings before the write and after it, until the match shows,
// and says what it closed and opened. Past its bound it says the match is still running, never a result it does not have. A change
// that does not match the device again (a type that leaves the OS as it was, a host name) says only that it was saved.
import { useEffect, useRef, useState } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { api } from '@/lib/api'
import { useModuleEnabled } from '@/lib/modules'
import { isOpen } from '@/features/findings/basis'
import type { FindingRow } from '@/features/findings/types'
import type { DeviceDetail } from './types'

/** Reads of the findings after the save and the pause between them: about 9 s in all (a test shortens them). */
export const outcomePoll = { reads: 12, ms: 750 }

export type FindingsChange = { closed: number; opened: number }

/** closed: open before and closed or gone now; opened: open now and new or closed before. */
export function findingsChange(before: FindingRow[], after: FindingRow[]): FindingsChange {
  const was = new Map(before.map((f) => [f.id, f]))
  const now = new Map(after.map((f) => [f.id, f]))
  const openIn = (m: Map<string, FindingRow>, id: string) => { const f = m.get(id); return !!f && isOpen(f.status) }
  return {
    closed: before.filter((f) => isOpen(f.status) && !openIn(now, f.id)).length,
    opened: after.filter((f) => isOpen(f.status) && !openIn(was, f.id)).length,
  }
}

/** Whether a match of the device ran after the save (`since`): one of its findings is new, gone or changed (status, last match), or
 *  the newest last match is later than any before and not before the save (every finding a match still makes gets that match's time). */
export function matchedSince(before: FindingRow[], after: FindingRow[], since: number): boolean {
  const old = new Map(before.map((f) => [f.id, f]))
  if (before.length !== after.length || after.some((f) => { const b = old.get(f.id); return !b || b.status !== f.status || b.last_seen !== f.last_seen })) return true
  const last = (l: FindingRow[]) => l.reduce((m, f) => (f.last_seen > m ? f.last_seen : m), '')
  const newest = last(after)
  return newest !== '' && newest > last(before) && Date.parse(newest) >= since
}

/** The line under the field a person changed. plain: saved, nothing was matched again; checking: the match has not shown yet;
 *  done: the match ran (change says what it did); late: past the bound the match has still not shown. */
export type IdentityResult = { field: string; seq: number; lead: string; state: 'plain' | 'checking' | 'done' | 'late'; change?: FindingsChange }

export type IdentityWrite = {
  /** The row the result shows under (os, kind, vendor, model, hostname). */
  field: string
  /** The sentence that says what was saved ("Saved.", "Type changed to Switch."); the result follows it. */
  lead: string
  write: () => Promise<unknown>
  /** Whether the box matches the device again: true, false, or a test on the device as it reads after the save. */
  rematch: boolean | ((after: DeviceDetail) => boolean)
}

const wait = (ms: number) => new Promise((r) => setTimeout(r, ms))

/** One result line for the identity block. run() resolves once the write is saved (its failure rejects, for the dialog to show); the
 *  reading of the findings goes on behind it and only the last run sets the line. */
export function useIdentityOutcome(assetId: string) {
  const qc = useQueryClient()
  const findingsOn = useModuleEnabled('findings') === true
  const [result, setResult] = useState<IdentityResult | null>(null)
  const seq = useRef(0)
  const alive = useRef(true)
  useEffect(() => { alive.current = true; return () => { alive.current = false } }, [])
  const path = `/inventory/devices/${encodeURIComponent(assetId)}`
  const list = () => api.get<{ items: FindingRow[] }>(`/findings?asset=${encodeURIComponent(assetId)}`).then((d) => d.items)
  const refresh = () => {
    void qc.invalidateQueries({ queryKey: ['inventory'] })
    void qc.invalidateQueries({ queryKey: ['findings'] })
    void qc.invalidateQueries({ queryKey: ['feeds'] })
  }

  async function run(w: IdentityWrite): Promise<void> {
    const mine = ++seq.current
    const current = () => alive.current && seq.current === mine
    const since = Date.now()
    // a findings list that cannot be read only means nothing is claimed about the findings
    const before = findingsOn && w.rematch !== false ? await list().catch(() => null) : null
    await w.write()
    let rematch = before !== null
    if (rematch && typeof w.rematch === 'function') rematch = await api.get<DeviceDetail>(path).then(w.rematch, () => true)
    refresh()
    if (!current()) return
    const base = { field: w.field, seq: mine, lead: w.lead }
    setResult({ ...base, state: rematch ? 'checking' : 'plain' })
    if (!rematch || !before) return
    void (async () => {
      for (let i = 0; i < outcomePoll.reads; i++) {
        await wait(outcomePoll.ms)
        if (!current()) return
        const after = await list().catch(() => null)
        if (!current()) return
        if (after && matchedSince(before, after, since)) {
          setResult({ ...base, state: 'done', change: findingsChange(before, after) })
          refresh()
          return
        }
      }
      if (current()) setResult({ ...base, state: 'late' })
    })()
  }

  return { result, run, clear: () => { seq.current++; setResult(null) } }
}
export type IdentityOutcome = ReturnType<typeof useIdentityOutcome>

/** Whether a type change matches the device again: the box does so only when the OS it matches on changed with it (a scan's OS guess
 *  the new type rules out, or allows again). */
export const osMoved = (before: DeviceDetail) => (after: DeviceDetail) =>
  (after.asset.os?.value ?? '') !== (before.asset.os?.value ?? '') || (after.asset.os?.source ?? '') !== (before.asset.os?.source ?? '')

