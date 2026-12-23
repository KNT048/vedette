import { Link } from 'react-router'
import { useTranslation } from 'react-i18next'
import { StaticGroup, StaticRow, StaticTable } from '@/components/common/StaticTable'
import { NotAddedChip } from '@/features/findings/NotAdded'
import { useFixTitle } from '@/features/findings/parts'
import { fmtDate, fmtNumber } from '@/lib/format'
import type { PlanDevice, ReportPlan } from './types'

/** The work plan for IT: one row per update, under its device, in Home's order. First what covers every flaw with known attacks, then
 *  what has public attack code. An update opens its finding. */
export function WorkPlan({ plan }: { plan: ReportPlan }) {
  const { t } = useTranslation('reports')
  return (
    <div className="grid gap-6">
      {plan.first_steps ? (
        <div className="grid gap-3">
          <p className="text-muted">{t('plan.lead', { count: plan.first_steps, flaws: t('brief.decisions.flaws', { count: plan.exploited }), covered: plan.first_findings, open: plan.open })}</p>
          <PlanTable label={t('plan.title')} devices={plan.first} />
          <Rest n={plan.first_more} />
        </div>
      ) : <p className="text-muted">{t('plan.none')}</p>}
      {plan.next_steps ? (
        <div className="grid gap-3">
          <div>
            <h3 className="text-sm font-semibold text-ink">{t('plan.next')}</h3>
            <p className="text-muted">{t('plan.nextLead')}{plan.next_no_fix ? ` ${t('plan.noFix', { count: plan.next_no_fix })}` : ''}</p>
          </div>
          <NextTable devices={plan.next} />
          <Rest n={plan.next_more} />
        </div>
      ) : null}
    </div>
  )
}

function Rest({ n }: { n: number }) {
  const { t } = useTranslation('reports')
  return n ? <p className="text-meta text-faint">{t('plan.more', { count: n })} <Link to="/findings" className="link no-print">{t('plan.all')}</Link></p> : null
}

/** The updates that come next, one row per device: a list to work through, not one to read out. */
function NextTable({ devices }: { devices: PlanDevice[] }) {
  const { t } = useTranslation('reports')
  const title = useFixTitle()
  return (
    <StaticTable caption={t('plan.next')} columns={[{ label: t('sr.col.device'), className: 'w-1/4' }, { label: t('plan.col.updates') }]}>
      <tbody>
        {devices.map((d) => (
          <StaticRow key={d.device.id} cells={[
            { content: <span className="flex flex-wrap items-center gap-2"><span className="font-semibold text-ink">{d.device.name}</span><NotAddedChip asset={{ approved: d.device.added }} /></span> },
            { content: <ul className="grid gap-x-6 gap-y-1 sm:grid-cols-2">{d.steps.map((s) => <li key={s.finding_id}><Link to={`/findings/${encodeURIComponent(s.finding_id)}`} className="text-ink no-underline hover:underline">{title(s.fix, s.version ? { id: '', name: s.product, version: s.version } : null)}</Link></li>)}</ul> },
          ]} />
        ))}
      </tbody>
    </StaticTable>
  )
}

function PlanTable({ label, devices }: { label: string; devices: PlanDevice[] }) {
  const { t } = useTranslation('reports')
  const title = useFixTitle()
  const num = 'w-20 text-right tabular-nums'
  return (
    <StaticTable caption={label} columns={[{ label: t('plan.col.update') }, { label: t('plan.col.attacks'), className: num }, { label: t('plan.col.flaws'), className: num },
      { label: t('plan.col.due'), className: 'w-36 max-sm:hidden' }]}>
      {devices.map((d) => (
        <StaticGroup key={d.device.id} span={4} label={<><span className="font-semibold text-ink">{d.device.name}</span><NotAddedChip asset={{ approved: d.device.added }} /></>}>
          {d.steps.map((s) => {
            const notes = [s.unproven && s.fix.version ? t('plan.unproven', { count: s.unproven }) : '', s.line_change ? t('plan.lineChange') : ''].filter(Boolean)
            return (
              <StaticRow key={s.finding_id} cells={[
                { content: <>
                  <Link to={`/findings/${encodeURIComponent(s.finding_id)}`} className="font-medium text-ink no-underline hover:underline">{title(s.fix, s.version ? { id: '', name: s.product, version: s.version } : null)}</Link>
                  {notes.map((n) => <span key={n} className="block text-meta text-warn">{n}</span>)}
                </> },
                { content: fmtNumber(s.exploited), className: `${num} font-semibold text-danger` },
                { content: fmtNumber(s.findings), className: num },
                { content: s.due ? fmtDate(s.due) : <span className="text-faint">{t('plan.noDue')}</span>, className: 'whitespace-nowrap max-sm:hidden' },
              ]} />
            )
          })}
        </StaticGroup>
      ))}
    </StaticTable>
  )
}
