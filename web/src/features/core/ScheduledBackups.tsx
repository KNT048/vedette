import { Link } from 'react-router'
import { useTranslation } from 'react-i18next'
import { Notice } from '@/components/common/PageHeader'
import { InfoLine } from '@/components/common/InfoLine'
import { Button } from '@/components/ui/button'
import { ScheduleEditor } from '@/components/schedule/ScheduleEditor'
import { fmtDateTime } from '@/lib/format'
import { useBoxBackups } from './api'

/** The core/schedule owner key of the scheduled backup (core BackupScheduleOwner): its switch, its days and time, and Run now. */
export const BACKUP_SCHEDULE = 'core.backup'

/**
 * Settings › Data › Scheduled backups (S-CORE-1): the box backs itself up on the shared schedule editor (every day at 03:00 by
 * default), the copies land in the Restore list below as Scheduled. One line says the latest scheduled backup; when the latest run
 * failed, a notice says when and why, with its run. Run now opens the run it started. They stay on this box (same disk as the data,
 * and they carry the key, so the host never lets them leave): the last line says so and points to Download backup above.
 */
export function ScheduledBackups() {
  const { t } = useTranslation('core')
  const list = useBoxBackups()
  const s = list.data?.scheduled
  return (
    <div className="grid gap-3">
      <ScheduleEditor ownerKey={BACKUP_SCHEDULE} name={t('data.scheduled.name')} />
      {s?.failure ? (
        <Notice tone="danger" role="alert" className="mb-0" title={t('data.scheduled.failed', { when: fmtDateTime(s.failure.at) })} info={t('data.scheduled.failedInfo')}
          actions={<Link to={`/runs/${encodeURIComponent(s.failure.run_id)}`} className="text-accent underline-offset-4 hover:underline">{t('data.scheduled.openRun')}</Link>}>
          {s.failure.reason}
        </Notice>
      ) : null}
      {list.isSuccess ? (
        <p className="text-meta text-muted">
          {s?.last ? t('data.scheduled.last', { when: fmtDateTime(s.last.created_at), size: (s.last.size / 1e6).toFixed(1) }) : t('data.scheduled.none')}
        </p>
      ) : null}
      <InfoLine className="text-meta" topic={t('data.scheduled.onBox')} info={t('data.scheduled.onBoxInfo')}>
        {t('data.scheduled.onBox')}{' '}
        <Button variant="link" size="sm" className="h-auto px-0 text-meta" onClick={toDownload}>{t('data.scheduled.offBox')}</Button>{' '}
        {t('data.scheduled.offBoxTail')}
      </InfoLine>
    </div>
  )
}

/** Brings the Download backup button of the Backup section into view and puts the focus on it. */
function toDownload() {
  const b = document.getElementById('backup-download')
  b?.scrollIntoView?.({ block: 'center' })
  b?.focus()
}
