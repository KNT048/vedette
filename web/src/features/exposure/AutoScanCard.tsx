import { Link } from 'react-router'
import { useTranslation } from 'react-i18next'
import { CalendarClock, Pencil } from 'lucide-react'
import { Card } from '@/components/common/Card'
import { StateDot, type StateTone } from '@/components/common/StateDot'
import { Tag } from '@/components/common/Tag'
import { useSchedule } from '@/components/schedule/api'
import { describeRule } from '@/components/schedule/rule'
import { fmtInZone } from '@/components/schedule/ScheduleFields'
import { Button } from '@/components/ui/button'
import { fmtDate } from '@/lib/format'
import { useCan } from '@/lib/session'
import { fmtStart, runHref } from './node'
import type { AutoScan, TargetNode } from './types'

type Light = NonNullable<AutoScan['light']> | 'none'
const TONE: Record<Light, StateTone> = { ok: 'ok', warn: 'warn', failed: 'danger', off: 'off', none: 'off' }

/** The light of a node's automatic scans as a dot and its word (never the colour alone): Not set up, On, On hold, Failed, Off. */
export function AutoState({ auto }: { auto: AutoScan }) {
  const { t } = useTranslation('exposure')
  const k: Light = auto.state === 'none' ? 'none' : auto.light ?? 'off'
  return <StateDot tone={TONE[k]}>{t(`auto.state.${k}`)}</StateDot>
}

/** "Safe checks + OpenVAS" or "Safe checks only": what automatic scans run besides the risky groups (those are the amber tag). */
function checksText(a: AutoScan, t: (k: string) => string) {
  return t(a.checks?.openvas ? 'auto.checks.safeOpenvas' : 'auto.checks.safeOnly')
}

/**
 * The top of a target's Scans tab: whether the box scans it by itself. Not set up: one sentence on what that misses and Set up
 * automatic scans. Set up: the light with its word, when (the shared schedule's rule) and which checks (an amber tag while risky ones
 * run), then one line: the next start, why the next one will not run, the failure of the newest one with its run, or that they are
 * turned off; Edit opens the drawer.
 */
export function AutoScanCard({ node, onEdit, onScan }: { node: TargetNode; onEdit: () => void; onScan: () => void }) {
  const { t } = useTranslation('exposure')
  const { t: ts } = useTranslation('schedule')
  const admin = useCan('admin')
  const a = node.auto_scan
  const none = a.state === 'none'
  const sched = useSchedule(node.schedule_key, !none)
  const s = sched.data
  const needAdmin = admin ? undefined : t('common:needRole', { role: t('common:role.admin') })
  const title = <span className="flex flex-wrap items-center gap-x-3 gap-y-1">{t('auto.title')}<AutoState auto={a} /></span>
  if (none) {
    return (
      <Card id="auto-scan" title={title} info={t('auto.info')}
        actions={<Button variant="primary" disabled={!admin} title={needAdmin} onClick={onEdit}><CalendarClock />{t('auto.setUp')}</Button>}>
        <p className="max-w-3xl text-sm">{t('auto.none')}</p>
        {needAdmin ? <p className="mt-1 text-meta text-muted">{needAdmin}</p> : null}
      </Card>
    )
  }
  const rule = s ? describeRule(s.rule, ts, (iso) => fmtInZone(iso, s.zone)) : null
  return (
    <Card id="auto-scan" title={title} info={t('auto.info')}
      actions={<Button disabled={!admin} title={needAdmin} aria-label={t('auto.editLabel', { value: node.value })} onClick={onEdit}><Pencil />{t('auto.edit')}</Button>}>
      <div className="grid gap-1.5">
        <p className="flex flex-wrap items-center gap-x-2 gap-y-1 text-sm" data-testid="auto-summary">
          <span>{rule ?? '…'}</span>
          <span aria-hidden className="text-faint">·</span>
          <span>{checksText(a, t)}</span>
          {a.risky ? <Tag tone="warn">{t('auto.riskyOn')}</Tag> : null}
        </p>
        <AutoDetail node={node} onScan={onScan} />
        {a.updated_by && a.updated_at ? <p className="text-meta text-muted">{t('auto.changedBy', { who: a.updated_by, date: fmtDate(a.updated_at) })}</p> : null}
      </div>
    </Card>
  )
}

/** The one line under the summary, in the box's words: the next start, why the next one will not run, the failure with its run, or off. */
function AutoDetail({ node, onScan }: { node: TargetNode; onScan: () => void }) {
  const { t } = useTranslation('exposure')
  const admin = useCan('admin')
  const a = node.auto_scan
  if (a.light === 'off') return <p className="text-sm text-muted">{t('auto.offLine')}</p>
  if (a.light === 'failed') {
    return (
      <p className="text-sm text-danger" data-testid="auto-detail">
        {t('auto.failed', { reason: a.reason ?? a.last_run?.error ?? '' })}
        {a.last_run ? <> <Link className="link" to={runHref(a.last_run.id)}>{t('run.open')}</Link></> : null}
      </p>
    )
  }
  if (a.light === 'warn') {
    return (
      <p className="text-sm text-warn" data-testid="auto-detail">
        {a.reason}
        {/* the first Deep scan now records the confirmation automatic scans wait for: the way to it, from here */}
        {node.blocked === 'no_commitment' && admin ? <> <button type="button" className="link" onClick={onScan}>{t('scan.deepButton')}</button></> : null}
      </p>
    )
  }
  return a.next_at ? <p className="text-sm" data-testid="auto-detail">{t('auto.next', { time: fmtStart(a.next_at) })}</p> : null
}
