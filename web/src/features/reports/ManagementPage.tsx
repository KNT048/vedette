import type { ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { Button } from '@/components/ui/button'
import { Stat, StatGroup } from '@/components/common/Stat'
import { fmtDate, fmtNumber } from '@/lib/format'
import { cn } from '@/lib/utils'
import { BarList } from './charts'
import type { Decision, DeviceRef, ReportBrief } from './types'

// The management page of the report: what a head of IT hands to the person above them. One verdict, four figures, what has to be decided
// and why, what nobody has explained, and what the plan removes. It fits one sheet of A4. The emails say the same in the same words
// (modules/reports/briefwords.go).

type T = (k: string, o?: Record<string, unknown>) => string
const list = new Intl.ListFormat('en', { type: 'conjunction' })
/** A device by what runs on it, then its own name: "FortiGate (edge-fw)". */
const systemName = (system: string | undefined, device: string) => (!system || device.toLowerCase().includes(system.toLowerCase()) ? device : `${system} (${device})`)
const names = (ds: DeviceRef[], systems: string[], total: number, t: T) =>
  list.format([...ds.map((d, i) => systemName(systems[i], d.name)), ...(total > ds.length ? [t('brief.decisions.more', { count: total - ds.length })] : [])])

/** A decision as a request and its reason. */
export function decisionWords(d: Decision, t: T): { ask: string; why: string } {
  const on = names(d.devices, d.systems, d.device_count, t)
  const flaws = t('brief.decisions.flaws', { count: d.findings })
  const k = `brief.decisions.${d.kind}`
  switch (d.kind) {
    case 'maintenance':
      return { ask: t(`${k}.ask`, { names: on }), why: `${t(d.ransomware ? `${k}.whyRansom` : `${k}.why`, { count: d.device_count, flaws, ransomware: d.ransomware })} ${t(`${k}.then`)}` }
    case 'replace': // the device is what goes, not the system on it
      return { ask: t(`${k}.ask`, { names: names(d.devices, [], d.device_count, t) }), why: d.end_of_life ? t(`${k}.eol`, { product: d.product, flaws })
        : [t(`${k}.why`, { flaws, from: d.from, to: d.to }), d.unfixed ? t(`${k}.unfixed`, { count: d.unfixed }) : ''].filter(Boolean).join(' ') }
    case 'retire':
      return { ask: t(`${k}.ask`, { product: d.product, names: names(d.devices, [], d.device_count, t) }), why: t(`${k}.why`, { flaws }) }
    case 'paid':
      return { ask: t(`${k}.ask`, { names: on }), why: t(`${k}.why`, { flaws }) }
    case 'coverage':
      return { ask: t(`${k}.ask`), why: `${t(`${k}.have`, { count: d.with_agent ?? 0 })} ${t(`${k}.why`, { count: d.device_count })}` }
  }
}

function headline(b: ReportBrief, t: T) {
  if (b.level === 'act') return t('brief.head.act', { count: b.at_risk + b.at_risk_other })
  if (b.level === 'plan') return b.next_steps ? t('brief.head.plan', { count: b.next_steps }) : t('brief.head.event')
  return t(`brief.head.${b.level}`)
}

const EDGE: Record<ReportBrief['level'], string> = { act: 'border-exploited', plan: 'border-warn-vivid', clear: 'border-ok-vivid', unknown: 'border-control' }

function Block({ title, children, className }: { title: string; children: ReactNode; className?: string }) {
  return <section aria-label={title} className={cn('report-block grid content-start gap-3', className)}><h3 className="text-sm font-semibold text-ink">{title}</h3>{children}</section>
}

/** What a person may change before the report goes: leave a decision out or put it back, and the button of the note; `busy` is the
 *  key of the decision being saved. Absent on a sent report, on the management page's preview and for a viewer. */
export type BriefEditor = { leaveOut: (key: string) => void; putBack: (key: string) => void; busy?: string; note: ReactNode }

export function ManagementPage({ b, charts, growth, editor }: { b: ReportBrief; charts: boolean; growth: boolean; editor?: BriefEditor }) {
  const { t } = useTranslation('reports')
  const asked = b.decisions.filter((d) => !d.hidden)
  const hidden = b.decisions.filter((d) => d.hidden)
  const rest = b.steps.at(-1)?.left ?? 0
  const flaws = b.steps[0]?.left ?? 0
  const pcs = b.plan_computers > 0 && b.plan_computers < b.plan_steps
  // What the plan leaves is said in the lead too: "covers it" would promise more than the updates are known to fix
  const plan = !b.plan_steps ? '' : rest && rest >= flaws ? t('brief.lead.stepsNone')
    : t(rest ? (pcs ? 'brief.lead.stepsPartPcs' : 'brief.lead.stepsPart') : (pcs ? 'brief.lead.stepsPcs' : 'brief.lead.steps'), { count: b.plan_steps, pcs: b.plan_computers, fixed: flaws - rest, flaws })
  const lead = [
    plan,
    asked.length ? t('brief.lead.decisions', { count: asked.length }) : '',
    b.mitigated ? t('brief.lead.mitigated', { count: b.mitigated }) : '',
  ].filter(Boolean).join(' ')
  const last = b.steps.length - 1
  return (
    <div className="report-sheet grid gap-7">
      <div className={cn('grid gap-1.5 border-l-4 pl-4', EDGE[b.level])}>
        <h2 id="sr-summary-title" className="page-title text-balance text-ink">{headline(b, t)}</h2>
        {lead ? <p className="text-base text-muted">{lead}</p> : null}
        {b.note ? <p className="mt-1 max-w-3xl whitespace-pre-line text-ink">{b.note}</p> : null}
        {editor?.note}
      </div>

      <StatGroup label={t('brief.kpi.label')} className="report-block max-sm:grid-cols-2 max-sm:[&>*+*]:border-t-0 max-sm:[&>*:nth-child(even)]:border-l max-sm:[&>*:nth-child(n+3)]:border-t sm:auto-cols-fr sm:grid-flow-col sm:[&>*+*]:border-t-0 sm:[&>*+*]:border-l">
        <Stat label={t('brief.kpi.risk')} value={fmtNumber(b.at_risk)} unit={t('brief.kpi.ofDevices', { total: b.devices })} tone={b.at_risk ? 'danger' : undefined}
          foot={[b.exploited ? t('brief.kpi.riskFoot', { count: b.exploited }) : t('brief.kpi.riskNone'), b.at_risk_other ? t('brief.kpi.riskOther', { count: b.at_risk_other }) : ''].filter(Boolean).join(', ')} />
        {b.exploited ? <Stat label={t('brief.kpi.overdue')} value={fmtNumber(b.overdue)} unit={t('brief.kpi.ofFlaws', { count: b.exploited })} tone={b.overdue ? 'danger' : undefined} foot={t('brief.kpi.overdueFoot')} /> : null}
        <Stat label={t('brief.kpi.updates')} value={fmtNumber(b.updates)}
          foot={b.updates_top ? t('brief.kpi.updatesFoot', { product: b.updates_top.product, device: b.updates_top.device.name, count: b.updates_top.findings }) : t('brief.kpi.updatesNone')} />
        <Stat label={t('brief.kpi.checked')} value={fmtNumber(b.checked)} unit={t('brief.kpi.ofDevices', { total: b.devices })} foot={b.unchecked ? t('brief.kpi.uncheckedFoot', { count: b.unchecked }) : undefined} />
      </StatGroup>

      {asked.length || (editor && hidden.length) ? (
        <Block title={t('brief.decisions.title')}>
          {asked.length ? (
            <ol className="border-t border-rule">
              {asked.map((d, i) => {
                const w = decisionWords(d, t)
                return (
                  <li key={d.key} className="grid grid-cols-[1.25rem_minmax(0,1fr)_auto] gap-x-3 border-b border-rule py-3">
                    <span aria-hidden className="font-semibold text-accent tabular-nums">{i + 1}</span>
                    <div className="grid gap-0.5"><p className="font-semibold text-ink">{w.ask}</p><p className="text-muted">{w.why}</p></div>
                    {editor ? <Button variant="link" size="sm" disabled={!!editor.busy} busy={editor.busy === d.key} busyLabel={t('common:busy.saving')} aria-label={t('brief.decisions.leaveOutLabel', { ask: w.ask })} onClick={() => editor.leaveOut(d.key)} className="no-print h-fit min-h-0 px-0 py-0 sm:h-fit">{t('brief.decisions.leaveOut')}</Button> : <span />}
                  </li>
                )
              })}
            </ol>
          ) : null}
          {b.decisions_more ? <p className="text-meta text-faint">{t('brief.decisions.rest', { count: b.decisions_more })}</p> : null}
          {editor && hidden.length ? (
            <div className="no-print grid gap-1 text-meta text-faint">
              <p>{t('brief.decisions.leftOut')}</p>
              <ul className="grid gap-1">
                {hidden.map((d) => {
                  const { ask } = decisionWords(d, t)
                  return <li key={d.key} className="flex flex-wrap items-baseline gap-x-3"><span className="min-w-0">{ask}</span><Button variant="link" size="sm" disabled={!!editor.busy} busy={editor.busy === d.key} busyLabel={t('common:busy.saving')} aria-label={t('brief.decisions.putBackLabel', { ask })} onClick={() => editor.putBack(d.key)} className="h-fit min-h-0 px-0 py-0 sm:h-fit">{t('brief.decisions.putBack')}</Button></li>
                })}
              </ul>
            </div>
          ) : null}
        </Block>
      ) : null}

      {(charts && last > 0) || b.unexplained.length ? (
        <div className="grid gap-7 sm:grid-cols-2 sm:gap-8">
          {charts && last > 0 ? (
            <Block title={t('brief.steps.title')}>
              <BarList label={t('brief.steps.title')} rows={b.steps.map((s, i) => ({ key: `${s.kind}-${i}`, label: t(`brief.steps.${s.kind}`, { name: s.device ? systemName(s.system, s.device.name) : '' }), n: s.left, bar: 'bg-exploited' }))} />
              <p className="text-meta text-faint">{t('brief.steps.foot')}{rest ? ` ${t('brief.steps.rest', { count: rest })}` : ''}</p>
            </Block>
          ) : null}
          {b.unexplained.length ? (
            <Block title={t('brief.events.title')}>
              <ul className="grid gap-3">
                {b.unexplained.map((u, i) => {
                  const day = u.at ? fmtDate(u.at) : ''
                  const [what, why] = u.kind === 'exposed' ? [t(day ? 'brief.events.exposed' : 'brief.events.exposedNoDay', { title: u.title, target: u.target, day }), t('brief.events.exposedWhy')]
                    : u.kind === 'trap' && u.device ? [t('brief.events.trap', { name: u.device.name, count: u.hits, day }), t('brief.events.trapWhy')]
                    : [t('brief.events.other', { title: u.title, day }), t('brief.events.otherWhy')]
                  return <li key={i} className="text-muted"><span className="font-medium text-ink">{what}</span> {why}</li>
                })}
              </ul>
              {b.unexplained_more ? <p className="text-meta text-faint">{t('brief.events.more', { count: b.unexplained_more })}</p> : null}
            </Block>
          ) : null}
        </div>
      ) : null}

      {growth ? <Block title={t('brief.growth.title')}><p className="max-w-3xl text-muted">{growthWords(b, t)}</p></Block> : null}
    </div>
  )
}

/** Why the number of open flaws moved, so a deeper check does not read as new danger. */
function growthWords(b: ReportBrief, t: T) {
  return [
    b.kept_since ? t('brief.growth.began', { day: fmtDate(b.kept_since), count: b.open_now }) : b.open_before === b.open_now ? t('brief.growth.same', { now: b.open_now }) : t('brief.growth.moved', { before: b.open_before, now: b.open_now }),
    b.published !== undefined && b.new_open ? t(b.published < b.new_open ? 'brief.growth.publishedRest' : 'brief.growth.published', { found: b.new_open, count: b.published }) : '',
    b.no_exploit ? t('brief.growth.noExploit', { n: b.no_exploit, now: b.open_now }) : '',
  ].filter(Boolean).join(' ')
}
