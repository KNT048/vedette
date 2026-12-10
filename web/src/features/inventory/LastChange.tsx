// "Your last change (09:21): …" on the device page: a person's change whose match was still running when the box answered (outcome
// pending) is read again (GET /findings/outcome with the write's since and follow.after) until it settled, then says what came of it
// until the person dismisses it. Nothing when no change of this device is waiting (web/src/lib/outcomeFollow.ts).
import { useEffect, useRef } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { Notice } from '@/components/common/PageHeader'
import { outcomeResult } from '@/components/common/ActionResult'
import { Button } from '@/components/ui/button'
import { api } from '@/lib/api'
import { errorText } from '@/lib/errorText'
import { fmtWhen } from '@/lib/format'
import type { Outcome } from '@/lib/outcome'
import { forget, useFollowed } from '@/lib/outcomeFollow'

/** How often a pending result is read: every 2 s for the first minute, then every 10 s (a match of a large device takes minutes). */
export const LAST_CHANGE_POLL = { fast: 2_000, slow: 10_000, fastFor: 60_000 }

export function LastChange({ device }: { device: { id: string; name: string } }) {
  const { t } = useTranslation('common')
  const f = useFollowed(device.id)
  const qc = useQueryClient()
  const q = useQuery({
    queryKey: ['findings', 'outcome', device.id, f?.since ?? '', f?.after ?? 0],
    queryFn: () => api.get<Outcome>(`/findings/outcome?device=${encodeURIComponent(device.id)}&since=${encodeURIComponent(f!.since)}${f!.after ? `&after=${f!.after}` : ''}`),
    enabled: !!f, retry: false,
    refetchInterval: (x) => (!f || x.state.status === 'error' || (x.state.data && x.state.data.state !== 'pending') ? false
      : Date.now() - f.at < LAST_CHANGE_POLL.fastFor ? LAST_CHANGE_POLL.fast : LAST_CHANGE_POLL.slow),
  })
  // once it settled, the page reads the device and its findings again so the lists show what the result says
  const state = q.data?.state
  const was = useRef(state)
  useEffect(() => {
    if (state && state !== 'pending' && was.current !== state) {
      void qc.invalidateQueries({ queryKey: ['inventory', 'device', device.id] })
      void qc.invalidateQueries({ queryKey: ['findings'], predicate: (x) => x.queryKey[1] !== 'outcome' })
    }
    was.current = state
  }, [state, qc, device.id])
  if (!f) return null
  const title = t('outcome.lastChange', { time: fmtWhen(f.since) })
  const dismiss = (
    <Button size="sm" variant="ghost" aria-label={t('outcome.dismissLabel')} onClick={() => forget(device.id)}>{t('outcome.dismiss')}</Button>
  )
  if (q.isError) return <Notice tone="warn" role="status" data-testid="last-change" title={title} actions={dismiss}>{errorText(q.error)}</Notice>
  // before the first read: the write's own answer said it was still matching
  const o = q.data ?? null
  const words = outcomeResult(t, o ?? undefined, { device, here: true })
  const pending = !o || o.state === 'pending'
  return (
    <Notice tone={pending || words.tone === 'ok' ? 'accent' : 'warn'} role="status" data-testid="last-change" title={title} actions={pending ? undefined : dismiss}>
      {o ? words.text : t('outcome.stillHere', { count: 1 })}
    </Notice>
  )
}
