// "Your last change (09:21): …" on the device page: a person's change whose match was still running when the box answered (outcome
// pending) is read again (GET /findings/outcome with the write's since and follow, useLaterOutcome) until it settled, then says what
// came of it until the person dismisses it. Nothing when no change of this device is waiting (web/src/lib/outcomeFollow.ts).
import { useEffect, useRef } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { Notice } from '@/components/common/PageHeader'
import { outcomeResult } from '@/components/common/ActionResult'
import { Button } from '@/components/ui/button'
import { errorText } from '@/lib/errorText'
import { fmtWhen } from '@/lib/format'
import { forget, useFollowed, useLaterOutcome } from '@/lib/outcomeFollow'

export function LastChange({ device }: { device: { id: string; name: string } }) {
  const { t } = useTranslation('common')
  const f = useFollowed(device.id)
  const qc = useQueryClient()
  const q = useLaterOutcome(device.id, f)
  // once it settled, the page reads the device and its findings again so the lists show what the result says
  const state = q.data?.state
  const was = useRef(state)
  useEffect(() => {
    if (state && state !== 'pending' && was.current !== state) {
      void qc.invalidateQueries({ queryKey: ['inventory', 'device', device.id] })
      void qc.invalidateQueries({ queryKey: ['findings'] })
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
