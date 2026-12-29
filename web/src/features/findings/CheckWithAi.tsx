// "Check with AI" for one device (S-MIT-1): the one action that checks a device's CVEs Vedette could not decide, wherever a device is
// shown with some (Findings › Needs review, the finding drawer, the device page). POST /findings/possible/check with the device: the box
// reads the vendor advisories itself first and asks the AI only about the rest. Operator; while a check runs, it says so instead.
import { toast } from 'sonner'
import { useTranslation } from 'react-i18next'
import { Button } from '@/components/ui/button'
import { useCan } from '@/lib/session'
import { usePossibleCheck, usePossibleCounts, useStartPossibleCheck } from './api'
import { errorText } from '@/lib/errorText'

/** `count`: the device's CVEs a check can still look at, when the caller knows it; otherwise it is read for the device. Nothing when
 *  the device has none. `label`: the shorter "Check now" of a row. */
export function CheckWithAiButton({ device, count, size = 'sm', label }: { device: string; count?: number; size?: 'sm'; label?: string }) {
  const { t } = useTranslation('findings')
  const can = useCan('operator')
  const state = usePossibleCheck().data
  const own = usePossibleCounts(device, count === undefined).data?.unchecked
  const start = useStartPossibleCheck()
  const n = count ?? own ?? 0
  if (!n) return null
  const running = !!state?.run?.running
  // why a press would start nothing: said on the press, the button itself stays in reach
  const why = !can ? t('common:needRole', { role: t('common:role.operator') })
    : state && !state.ready ? (state.reason ?? t('possible.check.notReady'))
    : running ? t('nr.check.busy') : null
  return (
    <Button ai size={size} disabled={!state} title={why ?? t('nr.check.how', { count: n })} busy={start.isPending} busyLabel={t('common:busy.starting')}
      onClick={(e) => { e.stopPropagation(); if (why) { toast.info(why); return } start.mutate({ device }, { onSuccess: () => toast.info(t('possible.check.started')), onError: (err) => toast.error(errorText(err)) }) }}>
      {label ?? t('nr.check.button')}
    </Button>
  )
}
