// What the pages of the AI on the logs share: when a time was, why the AI does not look and the way out of it.
import { Link } from 'react-router'
import { useTranslation } from 'react-i18next'
import { useCan } from '@/lib/session'
import { fmtDate, fmtDateTime, fmtTime } from '@/lib/format'
import type { LogStop, LogStopped } from './types'

/** The time of today, the date and time of another day. */
export const when = (iso: string) => (fmtDate(iso) === fmtDate(new Date().toISOString()) ? fmtTime(iso) : fmtDateTime(iso))

/** A person may start a look or a check in these states; in the others nothing would answer. */
export const canStart = (stopped: LogStopped | null) => !stopped || stopped.code === 'budget' || stopped.code === 'model_failing'

/** Where each state is lifted: the page and the words of the link. */
const WAY: Record<LogStop, { to: string; key: string }> = {
  off: { to: '/settings/ai#ai-logs', key: 'turnOn' },
  no_model: { to: '/settings/ai#ai-profiles', key: 'addModel' },
  internal_only: { to: '/settings/ai#ai-internal-only', key: 'rule' },
  skill_off: { to: '/settings/ai?tab=advanced#ai-skills', key: 'skills' },
  logs_off: { to: '/settings/modules#module-logs', key: 'modules' },
  no_source: { to: '/logs?tab=sources', key: 'sources' },
  untested: { to: '/settings/ai#ai-logs', key: 'test' },
  not_good_enough: { to: '/settings/ai#ai-logs', key: 'test' },
  too_slow: { to: '/settings/ai#ai-logs', key: 'test' },
  reads_too_little: { to: '/settings/ai#ai-logs', key: 'test' },
  paused: { to: '/settings/ai#ai-safety', key: 'resume' },
  budget: { to: '/settings/ai#ai-cap', key: 'budget' },
  model_failing: { to: '/settings/ai#ai-profiles', key: 'model' },
}

/**
 * The box's sentence for why the AI does not read the logs now, and the way out: a link for an administrator, who can act on it;
 * for others who can. `lead` goes before the sentence.
 */
export function StopNote({ stopped, lead }: { stopped: LogStopped; lead?: string }) {
  const { t } = useTranslation('ai')
  const admin = useCan('admin')
  const way = WAY[stopped.code]
  const link = <Link to={way.to} className="link">{t(`logAi.way.${way.key}`)}</Link>
  // anyone may look at the log sources
  if (!admin && stopped.code !== 'no_source') {
    if (stopped.code === 'no_model') return <p>{lead ? `${lead} ` : ''}{t('logAi.askSetUp')}</p>
    return <p>{lead ? `${lead} ` : ''}{stopped.text}{stopped.code === 'untested' || stopped.code === 'model_failing' ? null : <> {t('logAi.askAdmin')}</>}</p>
  }
  return <p>{lead ? `${lead} ` : ''}{stopped.text} {link}</p>
}
