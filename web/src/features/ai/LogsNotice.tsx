// Once after an update, for an administrator of a box that already had a model: the AI now reads log lines, and where they go.
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { Notice } from '@/components/common/PageHeader'
import { Button } from '@/components/ui/button'
import { errorText } from '@/lib/errorText'
import { useCan } from '@/lib/session'
import { useAiConfig, useAssignments, useCloseLogsNotice, useProfiles } from './api'
import { logReaders } from './logReads'

const list = new Intl.ListFormat('en', { type: 'conjunction' })
const or = new Intl.ListFormat('en', { type: 'disjunction' })

export function LogsNotice({ className = 'mb-6' }: { className?: string }) {
  const admin = useCan('admin')
  const cfg = useAiConfig(admin)
  return admin && cfg.data?.logs_ai_notice ? <NoticeText className={className} /> : null
}

function NoticeText({ className }: { className: string }) {
  const { t } = useTranslation('ai')
  const profiles = useProfiles()
  const assign = useAssignments()
  const close = useCloseLogsNotice()
  if (!profiles.data || !assign.data) return null
  const { primary, fallback, ask } = logReaders(profiles.data.items, assign.data)
  const models = primary.length ? list.format(primary.map((p) => p.name)) : t('logAi.notice.yours')
  const press = (turnOff: boolean) => close.mutate(turnOff, { onError: (e) => toast.error(errorText(e)) })
  return (
    <Notice tone="accent" role="status" className={className} title={t('logAi.notice.title')}
      actions={<>
        <Button size="sm" busy={close.isPending && close.variables === true} busyLabel={t('common:busy.saving')} onClick={() => press(true)}>{t('logAi.notice.off')}</Button>
        <Button size="sm" variant="primary" busy={close.isPending && close.variables === false} busyLabel={t('common:busy.saving')} onClick={() => press(false)}>{t('logAi.notice.ok')}</Button>
      </>}>
      {fallback.length ? t('logAi.notice.bodyElse', { models, others: or.format(fallback.map((p) => p.name)) }) : t('logAi.notice.body', { models })}
      {ask.length ? ` ${t('logAi.notice.ask', { models: list.format(ask.map((p) => p.name)) })}` : ''}
    </Notice>
  )
}
