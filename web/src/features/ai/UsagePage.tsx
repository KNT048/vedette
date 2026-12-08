import { Link } from 'react-router'
import { useTranslation } from 'react-i18next'
import { Notice, PageHeader, Section } from '@/components/common/PageHeader'
import { DataTable } from '@/components/common/DataTable'
import { ModuleOff, QueryState } from '@/components/common/States'
import { Stat, StatGroup } from '@/components/common/Stat'
import { Chip } from '@/components/common/StatusChip'
import { fmtDate, fmtDateTime, fmtNumber } from '@/lib/format'
import { useCan } from '@/lib/session'
import { cn } from '@/lib/utils'
import { useAiConfig, useRuns, useUsage } from './api'
import ActivityPanel from './ActivityPanel'
import ResearchUsage from './ResearchUsage'
import { useAiGate } from './parts'
import { AiBudgetPrompt, budgetPct } from './Budget'
import type { AiRun, Usage } from './types'

/**
 * AI usage (S-AI-4, S-AI-8): what the customer's AI used this month against its budget, by task and by day, every call, and the
 * activity log. Its own page, one click from Ask AI, so the chat is only the chat. Read by everyone; the budget is the admin's
 * (Settings, AI).
 */
export default function UsagePage() {
  const { t } = useTranslation('ai')
  const gate = useAiGate('viewer')
  const on = gate.state !== 'off' && gate.state !== 'loading'
  const usage = useUsage(on)
  const cfg = useAiConfig(on)
  return (
    <>
      <PageHeader breadcrumbs={[{ label: t('common:shell.assistant'), to: '/assistant' }]} title={t('usage.title')} summary={t('meter.description')} stories={['S-AI-4', 'S-AI-8']} />
      {gate.state === 'off' ? <ModuleOff module="ai" page /> : (
        <>
          <Meter query={usage} renews={cfg.data?.renews_on} />
          <ResearchUsage />
          <RunLog />
          <ActivityPanel />
        </>
      )}
    </>
  )
}

function Meter({ query, renews }: { query: { data: Usage | undefined; error: unknown; isPending: boolean; refetch: () => unknown }; renews: string | undefined }) {
  const { t } = useTranslation('ai')
  const admin = useCan('admin') // the budget is the admin's (Settings, AI)
  return (
    <QueryState query={query}>
      {(u) => {
        // The bar is this month against the monthly budget (the box's count, rounded down like its 80 % and 100 % alerts); an unlimited
        // box has no bar, only its count and who limits it (the provider)
        const cap = u.monthly_budget
        const pct = cap == null ? 0 : Math.min(100, budgetPct(u.month.total, cap))
        const date = fmtDate(renews)
        const over = cap != null && u.month.total >= cap
        const tone = over ? 'bg-exploited' : pct >= 80 ? 'bg-warn-vivid' : 'bg-accent-vivid'
        const last = u.downgrades[0]
        return (
          <div className="mb-8 grid gap-5">
            {pct >= 80 ? (
              <Notice tone={over ? 'danger' : 'warn'} role="status" className="mb-0" title={over ? t('meter.over', { date }) : t('meter.near')}
                actions={admin ? <Link to="/settings/ai#ai-cap" className="link text-sm font-medium">{t('budget.home.raise')}</Link> : null} />
            ) : null}
            <AiBudgetPrompt only="profiles" className="" />
            <StatGroup label={t('meter.title')} className="md:grid-cols-[1.6fr_1fr_1fr]">
              <Stat label={t('meter.month')} value={fmtNumber(u.month.total)} unit={cap == null ? t('meter.noBudget') : t('meter.ofBudget', { cap: fmtNumber(cap) })}
                foot={cap == null ? t('meter.unlimited') : t('meter.renews', { date, pct })}>
                {cap == null ? null : (
                  <div role="progressbar" aria-label={t('meter.barLabel')} aria-valuemin={0} aria-valuemax={cap} aria-valuenow={Math.min(u.month.total, cap)} aria-valuetext={t('meter.percent', { pct })} className="h-2 overflow-hidden rounded-full bg-sunken">
                    <div className={cn('h-full rounded-full', tone)} style={{ width: `${pct}%` }} />
                  </div>
                )}
              </Stat>
              <Stat label={t('meter.todayLabel')} value={fmtNumber(u.today.input + u.today.output)} unit={t('meter.tokens')} foot={t('meter.inOut', { input: fmtNumber(u.today.input), output: fmtNumber(u.today.output) })} />
              <Stat label={t('meter.levelLabel')} value={t(`settings.tier.${u.tier}.name`)}
                foot={last ? null : t('meter.noDowngrades')}>
                {last ? (
                  <ul aria-label={t('meter.downgrades')} className="grid gap-1 text-meta text-faint">
                    {u.downgrades.map((d) => <li key={d.id}>{t('meter.downgrade', { time: fmtDateTime(d.ts), from: t(`settings.tier.${d.from}.name`), to: t(`settings.tier.${d.to}.name`), reason: d.reason })}</li>)}
                  </ul>
                ) : null}
              </Stat>
            </StatGroup>
            <Section title={t('meter.byTask')} info={<><p>{t('meter.callsNote')}</p><p>{t('meter.noDowngradesInfo')}</p></>}>
              <DataTable urlKey="ai-usage-skills" caption={t('meter.skillCaption')} data={u.by_skill} pageSize={20} search={u.by_skill.length > 10}
                columns={[
                  { id: 'skill', header: t('meter.col.skill'), accessorFn: (r: Usage['by_skill'][number]) => t(`skill.${r.skill}`, { defaultValue: r.skill }) },
                  { id: 'runs', header: t('meter.col.runs'), accessorKey: 'runs' },
                  { id: 'tokens', header: t('meter.col.tokens'), accessorKey: 'tokens', cell: ({ getValue }: { getValue: () => unknown }) => fmtNumber(getValue() as number) },
                ]} empty={t('meter.skillEmpty')} />
            </Section>
          </div>
        )
      }}
    </QueryState>
  )
}

function RunLog() {
  const { t } = useTranslation('ai')
  const runs = useRuns()
  const statusTone = { ok: 'ok', schema_error: 'warn', capped: 'warn', failed: 'danger' } as const
  const num = ({ getValue }: { getValue: () => unknown }) => fmtNumber(getValue() as number)
  return (
    <Section title={t('runs.title')} description={t('runs.description')} info={t('runs.descriptionInfo')} stories={['S-AI-4']}>
      <QueryState query={runs}>
        {(r) => (
          <DataTable<AiRun> urlKey="ai-runs" caption={t('runs.caption')} data={r.items} filterPlaceholder={t('runs.filter')} initialSort={[{ id: 'ts', desc: true }]} empty={t('runs.empty')}
            columns={[
              { id: 'ts', header: t('runs.col.time'), accessorKey: 'ts', cell: ({ getValue }: { getValue: () => unknown }) => fmtDateTime(getValue() as string) },
              { id: 'skill', header: t('runs.col.skill'), accessorFn: (x: AiRun) => t(`skill.${x.skill}`, { defaultValue: x.skill }) },
              { id: 'target', header: t('runs.col.target'), accessorFn: (x: AiRun) => x.target ?? '–' },
              { id: 'profile', header: t('runs.col.profile'), accessorFn: (x: AiRun) => x.profile ?? '–', cell: ({ row }: { row: { original: AiRun } }) => <span className="grid"><span>{row.original.profile ?? '–'}</span>{row.original.fallback ? <span className="text-caption text-warn">{t('runs.fallback')}</span> : null}</span> },
              { id: 'model', header: t('runs.col.model'), accessorKey: 'model', cell: ({ getValue }: { getValue: () => unknown }) => <span className="whitespace-nowrap">{String(getValue())}</span> },
              { id: 'tin', header: t('runs.col.in'), accessorKey: 'tokens_in', cell: num },
              { id: 'tout', header: t('runs.col.out'), accessorKey: 'tokens_out', cell: num },
              { id: 'status', header: t('runs.col.status'), accessorKey: 'status', cell: ({ row }: { row: { original: AiRun } }) => <Chip tone={statusTone[row.original.status]} title={row.original.status === 'failed' ? t('runs.status.failedInfo') : undefined}>{t(`runs.status.${row.original.status}`)}</Chip> },
            ]} />
        )}
      </QueryState>
    </Section>
  )
}
