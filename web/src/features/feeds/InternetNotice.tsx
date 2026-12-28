import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Notice } from '@/components/common/PageHeader'
import { QueryState } from '@/components/common/States'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent } from '@/components/ui/dialog'
import { InternetForm, useInternet } from '@/features/core/InternetForm'
import { fmtDateTime } from '@/lib/format'
import { useCan } from '@/lib/session'
import type { Readiness } from './types'

/** The box cannot reach the Internet: said once, with the one cause, in place of the same error on every source. An administrator sets
 *  or corrects the proxy right here. */
export function InternetNotice({ down, className }: { down: Readiness['internet']; className?: string }) {
  const { t } = useTranslation('internet')
  const admin = useCan('admin')
  const access = useInternet(admin && !!down)
  const [open, setOpen] = useState(false)
  if (!down) return null
  return (
    <>
      <Notice tone="danger" role="alert" className={className} title={t('notice.title')}
        actions={admin && access.data?.available ? <Button onClick={() => setOpen(true)}>{t(access.data.on ? 'notice.check' : 'notice.set')}</Button> : undefined}>
        <p>{down.cause}{admin ? '' : ` ${t('notice.ask')}`}</p>
        <p className="text-meta">{t('notice.since', { when: fmtDateTime(down.since) })}</p>
      </Notice>
      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent wide title={t('title')} description={t('meta')}>
          <QueryState query={access}>{(d) => <InternetForm initial={d} startOn onSaved={() => setOpen(false)} />}</QueryState>
        </DialogContent>
      </Dialog>
    </>
  )
}
