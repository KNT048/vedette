import { useEffect, useRef, useState } from 'react'
import { useQueryClient, type QueryKey } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { RefreshCw } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { fmtDateTime, fmtRelative, fmtWhen } from '@/lib/format'
import { useNow } from '@/lib/useNow'

/** How old a list may grow in a visible tab before it is read again (the nav badge's pace, app/nav.ts). */
export const LIVE_MS = 60_000
/** A pointer or key that has not moved over the rows for this long no longer holds the list still. */
export const STILL_MS = 120_000
const CHECK_MS = 5_000
/** A press is answered for at least this long, however quick the box is. */
export const SPIN_MS = 500

const ROWS = 'tbody, ul[aria-label] > li'
const OPEN = '[role="dialog"], [role="alertdialog"], [role="menu"], [role="listbox"]'

type Read = { data: unknown; dataUpdatedAt: number; errorUpdatedAt: number; isFetching: boolean; refetch: (o: { cancelRefetch: boolean }) => Promise<unknown> }

/** A list's query as QueryState reads it, with a failed re-read left to the Fresh line: rows already on screen stay. */
export function keepRows<T>(q: { data: T | undefined; error: unknown; isPending: boolean; refetch: () => unknown }) {
  return { data: q.data, error: q.data === undefined ? q.error : null, isPending: q.isPending, refetch: q.refetch }
}

/**
 * Reads an open list again about every minute while its tab is visible, but never under the person's hands: not while `busy`
 * (rows selected), a dialog or menu is open, text is selected in the rows, or the pointer or keyboard is at work on them. A
 * read already on its way when they start is dropped, so rows never move under a click; the next one follows once they are done.
 * The query itself must not refetch on reconnect. Put the returned ref on an element around the rows.
 */
export function useLiveRead(query: Read, queryKey: QueryKey, busy = false) {
  const client = useQueryClient()
  const [el, setEl] = useState<HTMLElement | null>(null)
  const now = useRef({ query, queryKey, busy })
  const touch = useRef({ pointer: 0, key: 0 })
  const reading = useRef<QueryKey | null>(null)
  const engaged = useRef((): boolean => false)
  useEffect(() => {
    now.current = { query, queryKey, busy }
    engaged.current = () => {
      const recent = (at: number) => at > 0 && Date.now() - at < STILL_MS
      const picked = window.getSelection?.()
      return now.current.busy || recent(touch.current.pointer) || recent(touch.current.key) || !!document.querySelector(OPEN)
        || (!!picked?.toString() && !!el?.contains(picked.anchorNode))
    }
  })
  const drop = useRef(() => {
    if (reading.current && engaged.current()) void client.cancelQueries({ queryKey: reading.current, exact: true })
  })
  useEffect(() => { if (busy) drop.current() }, [busy])

  useEffect(() => {
    const check = () => {
      const { query: q, queryKey: key } = now.current
      if (document.visibilityState !== 'visible' || q.data === undefined || q.isFetching || reading.current) return
      if (Date.now() - Math.max(q.dataUpdatedAt, q.errorUpdatedAt) < LIVE_MS || engaged.current()) return
      reading.current = key
      void q.refetch({ cancelRefetch: false }).finally(() => { reading.current = null })
    }
    const id = window.setInterval(check, CHECK_MS)
    document.addEventListener('visibilitychange', check)
    return () => { window.clearInterval(id); document.removeEventListener('visibilitychange', check) }
  }, [])

  useEffect(() => {
    if (!el) return undefined
    const inRows = (e: Event) => e.target instanceof Element && !!e.target.closest(ROWS)
    const pointer = (e: Event) => { touch.current.pointer = inRows(e) ? Date.now() : 0; drop.current() }
    const key = (e: Event) => { touch.current.key = inRows(e) ? Date.now() : 0; drop.current() }
    const left = () => { touch.current.pointer = 0 }
    const blurred = (e: FocusEvent) => { if (!(e.relatedTarget instanceof Node) || !el.contains(e.relatedTarget)) touch.current.key = 0 }
    el.addEventListener('pointermove', pointer)
    el.addEventListener('pointerdown', pointer)
    el.addEventListener('pointerleave', left)
    el.addEventListener('keyup', key)
    el.addEventListener('focusout', blurred)
    return () => {
      el.removeEventListener('pointermove', pointer)
      el.removeEventListener('pointerdown', pointer)
      el.removeEventListener('pointerleave', left)
      el.removeEventListener('keyup', key)
      el.removeEventListener('focusout', blurred)
      touch.current = { pointer: 0, key: 0 }
    }
  }, [el])
  return setEl
}

/**
 * "Updated 20 seconds ago" with a refresh button, beside a list. `at` is the query's dataUpdatedAt. The age ticks on its own
 * and is not a live region, so a screen reader hears only a failed read and the answer to its own press.
 */
export function Fresh({ at, failed = false, onRefresh }: { at: number; failed?: boolean; onRefresh: () => unknown }) {
  const { t } = useTranslation()
  const now = useNow(CHECK_MS)
  // a new filter's query has no time yet: the last one stays, so the line never blinks away
  const [shown, setShown] = useState(at)
  if (at && at !== shown) setShown(at)
  const [busy, setBusy] = useState(false)
  const [pressed, setPressed] = useState(false)
  // nothing read yet, or another filter's first read failed (the list itself says that): no time to tell
  if (!shown || (failed && !at)) return null
  const press = () => {
    setBusy(true)
    setPressed(false)
    const least = new Promise((done) => setTimeout(done, SPIN_MS))
    void Promise.allSettled([onRefresh(), least]).then(() => { setBusy(false); setPressed(true) })
  }
  const age = Math.max(0, now - shown)
  // under a minute in steps of ten seconds: a number that changes every second would only draw the eye
  const time = age < 60_000 ? fmtRelative(new Date(now - Math.floor(age / 10_000) * 10_000).toISOString(), now) : fmtRelative(new Date(shown).toISOString(), now)
  const stale = t('fresh.failed', { time: fmtWhen(new Date(shown).toISOString(), new Date(now)) })
  return (
    <span className="inline-flex flex-wrap items-center justify-end gap-x-1 text-meta text-faint tabular-nums">
      {failed ? <span aria-hidden className="text-warn">{stale}</span>
        : <span title={fmtDateTime(new Date(shown).toISOString())}>{age < 10_000 ? t('fresh.justNow') : t('fresh.updated', { time })}</span>}
      <span role="status" className="sr-only">{failed ? stale : pressed ? t('fresh.done') : ''}</span>
      <Button size="sm" variant="ghost" busy={busy} aria-label={t('fresh.refresh')} title={t('fresh.refresh')} onClick={press}><RefreshCw aria-hidden /></Button>
    </span>
  )
}
