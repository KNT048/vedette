// What the vulnerability data says of a device's software (findings DevicePairs), one line under the page header: how many CVEs name
// it, split into parts that add up to it (decided, not decided with a click that lists why, older than the reporting window), and when
// the last full check counted them (a change of one device is matched at once but counted at the next full check). Never an
// "affected" count: the findings say it.
import { Fragment, useState, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { Dialog, DialogContent } from '@/components/ui/dialog'
import { fmtDateTime, fmtRelative } from '@/lib/format'
import type { DeviceCheckValue } from './RiskMarker'

export type DevicePairsValue = NonNullable<NonNullable<DeviceCheckValue>['pairs']>

export function PairsLine({ pairs }: { pairs: DevicePairsValue | undefined }) {
  const { t } = useTranslation('inventory')
  const { t: tf } = useTranslation('findings')
  const [open, setOpen] = useState(false)
  if (!pairs || pairs.named === 0) return null
  // the parts add up to the whole: decided, not decided, older than the reporting window; each only when there is one
  const decided = pairs.named - pairs.undecided - pairs.outside_window
  const parts: ReactNode[] = []
  if (decided > 0) parts.push(t('pairs.decided', { count: decided }))
  if (pairs.undecided > 0) {
    parts.push(<button key="u" type="button" className="underline decoration-dotted underline-offset-2 hover:text-ink" onClick={() => setOpen(true)}>{t('pairs.undecided', { count: pairs.undecided })}</button>)
  }
  if (pairs.outside_window > 0) parts.push(t('pairs.outside', { count: pairs.outside_window }))
  return (
    <div className="text-meta text-muted" data-testid="pairs-line">
      {t('pairs.named', { count: pairs.named })}{' '}
      {parts.map((p, i) => <Fragment key={i}>{i > 0 ? ', ' : ''}{p}</Fragment>)}.{' '}
      <span title={fmtDateTime(pairs.as_of)}>{t('pairs.asOf', { when: fmtRelative(pairs.as_of) })}</span>
      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent title={t('pairs.causesTitle')} description={t('pairs.causesBody')}>
          <dl className="grid grid-cols-[minmax(0,1fr)_auto] gap-x-6 gap-y-1 text-sm" data-testid="pairs-causes">
            {pairs.causes.map((c) => [
              <dt key={`${c.cause}-k`}>{tf(`coverage.cause.${c.cause}`, { defaultValue: c.cause })}</dt>,
              <dd key={`${c.cause}-v`} className="text-right tabular-nums">{c.count}</dd>,
            ])}
          </dl>
        </DialogContent>
      </Dialog>
    </div>
  )
}
