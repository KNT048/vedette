// Reads the result of every change whose match was still running when the box answered (web/src/lib/outcomeFollow.ts), on whatever page
// the person is (the shell draws it once): when the result is in, the findings and devices on screen are read again, and it is said in a
// toast unless the person is on the device's own page, whose "Your last change" says it (LastChange). It draws nothing itself.
import { useCallback, useEffect, useRef, useState } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { useLocation } from 'react-router'
import { fmtWhen } from '@/lib/format'
import { useAllFollowed, useLaterOutcome, type Followed } from '@/lib/outcomeFollow'
import { useOutcomeWords } from './ActionResult'

/** How many results are read at a time (a change of many devices is read a few devices after the other). */
const AT_ONCE = 4
/** When the app was opened: a change noted before a reload has been said already, or is said on its device's page. */
const openedAt = Date.now()

const keyOf = (f: Followed) => `${f.device} ${f.since} ${f.after}`

export function OutcomeFollower() {
  const all = useAllFollowed()
  const { pathname } = useLocation()
  const [done, setDone] = useState<ReadonlySet<string>>(new Set())
  const onDone = useCallback((key: string) => setDone((d) => new Set(d).add(key)), [])
  const here = (f: Followed) => pathname === `/devices/${encodeURIComponent(f.device)}`
  const waiting = all.filter((f) => !done.has(keyOf(f)))
  const next = [...waiting.filter(here), ...waiting.filter((f) => !here(f))].slice(0, AT_ONCE)
  return next.map((f) => (
    <Follow key={keyOf(f)} change={f} say={f.at >= openedAt && !here(f) && all.filter((x) => x.since === f.since).length === 1} onDone={onDone} />
  ))
}

function Follow({ change, say, onDone }: { change: Followed; say: boolean; onDone: (key: string) => void }) {
  const { t } = useTranslation('common')
  const qc = useQueryClient()
  const words = useOutcomeWords()
  const q = useLaterOutcome(change.device, change)
  const settled = q.isError || (!!q.data && q.data.state !== 'pending')
  const told = useRef(false)
  useEffect(() => {
    if (!settled || told.current) return
    told.current = true
    void qc.invalidateQueries({ queryKey: ['findings'] })
    void qc.invalidateQueries({ queryKey: ['inventory'] })
    if (say && q.data) words.toast(q.data, { said: `${t('outcome.lastChange', { time: fmtWhen(change.since) })}:` })
    onDone(keyOf(change))
  }, [settled, say, q.data, qc, words, t, change, onDone])
  return null
}
