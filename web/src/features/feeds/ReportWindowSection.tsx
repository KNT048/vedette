import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { SettingsGroup } from '@/components/common/SettingsLayout'
import { QueryState } from '@/components/common/States'
import { Button } from '@/components/ui/button'
import { Dialog, DialogClose, DialogContent, DialogFooter } from '@/components/ui/dialog'
import { Label } from '@/components/ui/input'
import { Switch } from '@/components/ui/switch'
import { fmtAgo } from '@/lib/format'
import { useCan } from '@/lib/session'
import { useReportWindow, useSetReportWindow } from './api'

/** Settings → Feeds (S-FEED-4): which CVEs the box reports, as one settings group. The last 12 months and older ones exploited (the
 * default), or every age. Either change asks first: every age costs downloads and disk, back to the default closes the findings it brought. */
export function ReportWindowSection() {
  const { t } = useTranslation('feeds')
  const admin = useCan('admin')
  const win = useReportWindow()
  const set = useSetReportWindow()
  const [ask, setAsk] = useState<boolean | null>(null) // the value an admin is about to set
  const reason = admin ? undefined : t('common:needRole', { role: t('common:role.admin') })
  return (
    <SettingsGroup id="feeds-window" title={t('window.title')} description={t('window.description')} info={t('window.descriptionInfo')}>
      <QueryState query={win}>
        {(w) => (
          <div className="grid gap-1">
            <div className="flex items-start gap-3">
              <Switch id="feeds-every-age" checked={w.every_age} disabled={!admin} pending={set.isPending} failed={set.isError} title={reason} onCheckedChange={(v) => setAsk(v)} className="mt-0.5" />
              <div className="grid gap-0.5">
                <Label htmlFor="feeds-every-age">{t('window.everyAge')}</Label>
                <p className="text-meta text-muted">{t(w.every_age ? 'window.onHelp' : 'window.offHelp')}</p>
                {w.changed_at ? <p className="text-caption text-faint">{t('window.changed', { who: w.changed_by ?? '', when: fmtAgo(w.changed_at) })}</p> : null}
              </div>
            </div>
          </div>
        )}
      </QueryState>
      {ask !== null ? (
        <Dialog open onOpenChange={(o) => { if (!o) setAsk(null) }}>
          <DialogContent title={t(ask ? 'window.onTitle' : 'window.offTitle')} description={t(ask ? 'window.onBody' : 'window.offBody')}>
            {set.error ? <p role="alert" className="text-sm text-danger">{(set.error as Error).message}</p> : null}
            <DialogFooter>
              <DialogClose asChild><Button type="button">{t('common:cancel')}</Button></DialogClose>
              <Button type="button" variant="primary" busy={set.isPending} busyLabel={t('common:busy.saving')} onClick={() => set.mutate(ask, { onSuccess: () => { toast.success(t(ask ? 'window.nowOn' : 'window.nowOff')); setAsk(null) } })}>
                {t(ask ? 'window.onConfirm' : 'window.offConfirm')}
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>
      ) : null}
    </SettingsGroup>
  )
}
