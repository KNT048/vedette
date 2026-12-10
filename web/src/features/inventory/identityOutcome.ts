// What a change to the device's identity (its OS, its type, a detected value used instead of a person's) did to its findings. The box
// matches the device again after such a change; this reads the device's findings before the write and after it, until the match shows,
// and says what it closed and opened. A match that changes no finding leaves no trace in them, so past its bound it says only that
// Vedette has not shown what the change did, never a result it does not have. A change that does not match the device again (a type
// that leaves the OS as it was, a host name, Keep mine) says only that it was saved.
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

/** Whether a match of the device shows since the save: one of its findings is new, gone or changed (status, last match). A match
 *  that changes nothing leaves the findings as they were (their last match moves on at most once a day), so it does not show. */
export function matchedSince(before: FindingRow[], after: FindingRow[]): boolean {
  const old = new Map(before.map((f) => [f.id, f]))
  return before.length !== after.length || after.some((f) => { const b = old.get(f.id); return !b || b.status !== f.status || b.last_seen !== f.last_seen })
}

/** The result of a change. plain: saved, nothing was matched again; checking: the match has not shown yet; done: the match showed
 *  (change says what it did); late: past the bound nothing has shown, so nothing is said about the findings. */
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

/** The result of the identity block's last change. run() resolves once the write is saved, with the number of its result (its
 *  failure rejects, for the dialog to show, and leaves the result of an earlier save as it was); the reading of the findings goes on
 *  behind it and only the last saved change sets the result. */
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

  async function run(w: IdentityWrite): Promise<number> {
    // a findings list that cannot be read only means nothing is claimed about the findings
    const before = findingsOn && w.rematch !== false ? await list().catch(() => null) : null
    await w.write()
    const mine = ++seq.current // only a saved change takes the result over
    const current = () => alive.current && seq.current === mine
    let rematch = before !== null
    if (rematch && typeof w.rematch === 'function') rematch = await api.get<DeviceDetail>(path).then(w.rematch, () => true)
    refresh()
    if (!current()) return mine
    const base = { field: w.field, seq: mine, lead: w.lead }
    setResult({ ...base, state: rematch ? 'checking' : 'plain' })
    if (!rematch || !before) return mine
    void (async () => {
      for (let i = 0; i < outcomePoll.reads; i++) {
        await wait(outcomePoll.ms)
        if (!current()) return
        const after = await list().catch(() => null)
        if (!current()) return
        if (after && matchedSince(before, after)) {
          setResult({ ...base, state: 'done', change: findingsChange(before, after) })
          refresh()
          return
        }
      }
      if (current()) setResult({ ...base, state: 'late' })
    })()
    return mine
  }

  return { result, run }
}
export type IdentityOutcome = ReturnType<typeof useIdentityOutcome>

/** Whether a type change matches the device again: the box does so only when the OS it matches on changed with it (a scan's OS guess
 *  the new type rules out, or allows again). */
export const osMoved = (before: DeviceDetail) => (after: DeviceDetail) => (after.asset.os?.value ?? '') !== (before.asset.os?.value ?? '')

type T = (k: string, o?: Record<string, unknown>) => string

/** The sentence of a result: what was saved, then what the match did to the findings, or that it has not shown yet. */
export function resultText(t: T, r: IdentityResult): string {
  let tail = ''
  if (r.state === 'checking') tail = t('identity.result.checking')
  else if (r.state === 'late') tail = t('identity.result.late')
  else if (r.state === 'done' && r.change) {
    const { closed, opened } = r.change
    tail = closed + opened === 0 ? t('identity.result.none')
      : `${[closed ? t('identity.result.closed', { count: closed }) : '', opened ? t(closed ? 'identity.result.openedToo' : 'identity.result.opened', { count: opened }) : ''].filter(Boolean).join(', ')}.`
  }
  return [r.lead, tail].filter(Boolean).join(' ')
}
/** The result changed a finding: the line links to them. */
export const changedFindings = (r: IdentityResult) => r.state === 'done' && !!r.change && r.change.closed + r.change.opened > 0

/** Where a one-click action on a field says what came of it (ResultLine): after it, focus goes to this line (the button that ran it
 *  is gone). */
export const focusResult = (field: string) => requestAnimationFrame(() => document.getElementById(`identity-result-${field}`)?.focus())
