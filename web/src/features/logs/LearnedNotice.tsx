// One notice for what the box learned about a source and a person has to look at: above the sources, on the empty Activity page
// and on Home. For administrators, who can decide about it. A file of its own, so that Home loads none of the Logs page.
import { Link } from 'react-router'
import { useTranslation } from 'react-i18next'
import { Notice } from '@/components/common/PageHeader'
import { Button } from '@/components/ui/button'
import { useModuleEnabled } from '@/lib/modules'
import { useCan } from '@/lib/session'
import { useLearnedWaiting } from './api'
import { shortName } from './catalog'
import { readsPlace } from './places'

export default function LearnedNotice({ className }: { className?: string }) {
  const { t } = useTranslation('logs')
  const admin = useCan('admin')
  const on = useModuleEnabled('logs') === true
  const q = useLearnedWaiting(admin && on)
  const items = admin && on ? q.data?.items : undefined
  const first = items?.[0]
  if (!items || !first) return null
  const like = first.state === 'like' && first.kind
  return (
    <Notice tone="accent" role="status" className={className}
      title={like ? t('learned.notice.like', { name: first.name, kind: shortName(like) }) : t('learned.notice.ready', { name: first.name })}
      actions={<Button asChild size="sm" variant="primary"><Link to={readsPlace(first.source_id)}>{t('learned.notice.check')}<span className="sr-only"> ({first.name})</span></Link></Button>}>
      {items.length > 1 ? t('learned.notice.more', { count: items.length - 1 }) : null}
    </Notice>
  )
}
