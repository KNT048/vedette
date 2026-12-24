import { Link } from 'react-router'
import { useTranslation } from 'react-i18next'
import { Notice } from '@/components/common/PageHeader'
import { useSchedule } from '@/components/schedule/api'
import { useDefinition } from '@/features/reports/api'
import { useModules } from '@/lib/modules'
import { SUMMARY_SCHEDULE } from './AlertSettings'
import type { Channel } from './types'

export interface EmailUses {
  /** Something stops, may stop, or could not be checked: say so before the channel goes. */
  warn: boolean
  checking: boolean
  /** The report's recipients, and whether a schedule sends it (null: that could not be read). */
  report: { to: string[]; scheduled: boolean | null } | null
  reportUnknown: boolean
  /** Email is the only channel that is on. */
  lastChannel: boolean
  /** The daily summary is on and has nowhere else to go (null: its schedule could not be read). */
  summary: boolean | null
}

/** What stops when the email channel is turned off or removed: the report it carries, and what goes to every channel when email is
 *  the only one on. A read that fails is said as such, never as "nothing uses it". */
export function useEmailUses(channels: Channel[], active: boolean): EmailUses {
  const modules = useModules()
  const reports = modules.data?.modules.find((m) => m.id === 'reports')?.enabled
  const def = useDefinition(active && reports === true)
  const to = def.data?.recipients ?? []
  const sched = useSchedule(def.data?.schedule_key ?? '', active && reports === true && to.length > 0)
  const lastChannel = !channels.some((c) => c.type !== 'email' && c.configured && c.enabled)
  const summary = useSchedule(SUMMARY_SCHEDULE, active && lastChannel)
  const reportUnknown = (modules.isError && !modules.data) || (reports === true && def.isError && !def.data)
  const checking = active && ((modules.isPending && !modules.data) || (reports === true && (def.isPending || (to.length > 0 && sched.isPending))) || (lastChannel && summary.isPending))
  const report = reports === true && to.length ? { to, scheduled: sched.data ? sched.data.enabled : null } : null
  const summaryOn = !lastChannel ? false : summary.data ? summary.data.enabled : null
  return { warn: checking || reportUnknown || !!report || lastChannel, checking, report, reportUnknown, lastChannel, summary: summaryOn }
}

const link = 'font-medium text-accent underline underline-offset-4'

export function EmailUsesNote({ uses, onLeave }: { uses: EmailUses; onLeave: () => void }) {
  const { t, i18n } = useTranslation('notify')
  if (!uses.warn) return null
  if (uses.checking) return <p role="status" className="text-meta text-muted">{t('emailUses.checking')}</p>
  const to = uses.report ? new Intl.ListFormat(i18n.language).format(uses.report.to) : ''
  const report = <Link to="/reports?tab=settings" onClick={onLeave} className={link}>{t('emailUses.openReport')}</Link>
  return (
    <Notice tone="warn" role="status" className="mb-0" title={t('emailUses.title')}>
      <ul className="grid gap-1 [overflow-wrap:anywhere]">
        {uses.report ? <li>{t(uses.report.scheduled === null ? 'emailUses.reportMaybeScheduled' : uses.report.scheduled ? 'emailUses.reportScheduled' : 'emailUses.reportByHand', { to })} {report}</li> : null}
        {uses.reportUnknown ? <li>{t('emailUses.reportUnknown')} {report}</li> : null}
        {uses.lastChannel ? <li>{t('emailUses.lastChannel')}</li> : null}
        {uses.summary !== false && uses.lastChannel ? <li>{t(uses.summary ? 'emailUses.summary' : 'emailUses.summaryUnknown')} <Link to="/settings/channels#daily-summary" onClick={onLeave} className={link}>{t('emailUses.openSummary')}</Link></li> : null}
      </ul>
    </Notice>
  )
}
