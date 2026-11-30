import { useState } from 'react'
import { Link } from 'react-router'
import { useTranslation } from 'react-i18next'
import { Card } from '@/components/common/Card'
import { PageHeader, Section } from '@/components/common/PageHeader'
import { KpiStrip, PageTabs, type PageTab } from '@/components/common/PageFrame'
import { DataTable } from '@/components/common/DataTable'
import { QueryState } from '@/components/common/States'
import { Chip } from '@/components/common/StatusChip'
import { fmtDate, fmtDateTime, fmtNumber } from '@/lib/format'
import { useCan } from '@/lib/session'
import { useAiConfig, useRuns, useUsage } from './api'
import { AskChat } from './AskChat'
import ActivityPanel from './ActivityPanel'
import ResearchUsage from './ResearchUsage'
import { useAiGate } from './parts'
import { AiBudgetPrompt, budgetPct } from './Budget'
import type { AiRun, Usage } from './types'

export default function AssistantPage() {
  const { t } = useTranslation('ai')
  const gate = useAiGate('operator', 'ask-my-data')
  const on = gate.state !== 'off' && gate.state !== 'loading' // the module off: its routes are 404, nothing below is asked
  const usage = useUsage(on)
  const cfg = useAiConfig(on)
  const u = usage.data
  const [q, setQ] = useState('') // held here: switching tabs unmounts a tab, and a half-typed question must survive a look at History
  // Not connected, or the key lost: the empty screen of the Ask tab already says so, the header only names the page.
  const status = gate.state === 'off' ? t('page.titleOff')
    : gate.state === 'unconfigured' ? null
      : u ? (u.monthly_budget == null ? t('page.titleUnlimited', { used: fmtNumber(u.month.total) }) : t('page.title', { used: fmtNumber(u.month.total), cap: fmtNumber(u.monthly_budget) })) : null
  const tabs: PageTab[] = [{ id: 'ask', label: t('page.tabAsk'), panel: <AskChat q={q} setQ={setQ} /> }]
  // AI not connected and never run: a 0/cap gauge and an empty log only add noise; the empty screen in the Ask tab already says what to do.
  // While loading the Usage tab is still there: the tab count changing 1 → 2 would rebuild the Ask tab and lose what the user is typing.
  if (gate.state !== 'off' && !(gate.state === 'unconfigured' && u && u.month.total === 0)) {
    tabs.push({ id: 'usage', label: t('page.tabUsage'), panel: <><Meter query={usage} renews={cfg.data?.renews_on} /><ResearchUsage /><RunLog /><ActivityPanel /></> })
  }
  return (
    <>
      <PageHeader title={t('common:shell.assistant')} info={t('page.info')} meta={<>{status}{cfg.data?.configured ? ` ${t('page.meta', { tier: t(`settings.tier.${cfg.data.tier}.name`) })}` : ''}</>} stories={['S-AI-4', 'S-AI-5', 'S-AI-6', 'S-AI-8']} />
      {/* S-UI-1: the meter is a KPI only when a person acts on it (80 % of the month's budget or more); below that the title already says it. */}
      {on && u && u.monthly_budget != null && budgetPct(u.month.total, u.monthly_budget) >= 80 ? (
        <KpiStrip label={t('page.kpiLabel')} items={[{ value: `${fmtNumber(u.month.total)} / ${fmtNumber(u.monthly_budget)}`, label: t('page.kpiTokens'), to: '?tab=usage' }]} />
      ) : null}
      <PageTabs label={t('page.tabs')} tabs={tabs} />
    </>
  )
}

function Meter({ query, renews }: { query: { data: Usage | undefined; error: unknown; isPending: boolean; refetch: () => unknown }; renews: string | undefined }) {
  const { t } = useTranslation('ai')
  const admin = useCan('admin') // the budget is the administrator's (Settings, AI assistant)
  return (
    <Section title={t('meter.title')} description={t('meter.description')} info={<><p>{t('meter.callsNote')}</p><p>{t('meter.noDowngradesInfo')}</p></>} stories={['S-AI-4']}>
      <QueryState query={query}>
        {(u) => {
          // The bar is this month against the monthly budget (the box's count, rounded down like its 80 % and 100 % alerts); an unlimited
          // box has no bar, only its count and who limits it (the provider)
          const cap = u.monthly_budget
          const pct = cap == null ? 0 : Math.min(100, budgetPct(u.month.total, cap))
          const date = fmtDate(renews)
          const over = cap != null && u.month.total >= cap
          const tone = over ? 'bg-danger' : pct >= 80 ? 'bg-warn' : 'bg-accent'
          return (
            <div className="grid gap-5">
              <Card className="grid gap-3">
                <div className="flex flex-wrap items-baseline justify-between gap-2">
                  <p className="text-sm">{cap == null ? t('meter.todayUnlimited', { used: fmtNumber(u.month.total) }) : t('meter.today', { used: fmtNumber(u.month.total), cap: fmtNumber(cap) })}</p>
                  <p className="text-meta text-muted">{t('meter.tier', { tier: t(`settings.tier.${u.tier}.name`) })}</p>
                </div>
                {cap == null ? <p className="text-meta text-muted">{t('meter.unlimited')}</p> : (
                  <div role="progressbar" aria-label={t('meter.barLabel')} aria-valuemin={0} aria-valuemax={cap} aria-valuenow={Math.min(u.month.total, cap)} aria-valuetext={t('meter.percent', { pct })} className="h-2 overflow-hidden rounded-full bg-sunken">
                    <div className={`h-full ${tone}`} style={{ width: `${pct}%` }} />
                  </div>
                )}
                <p className="text-meta text-muted">{t('meter.split', { input: fmtNumber(u.today.input), output: fmtNumber(u.today.output), month: fmtNumber(u.month.total), date })}</p>
                {pct >= 80 ? <p className={`text-sm ${over ? 'text-danger' : 'text-warn'}`}>{over ? t('meter.over', { date }) : t('meter.near')}</p> : null}
                {pct >= 80 && admin ? <Link to="/settings/ai#ai-cap" className="text-sm font-medium text-accent underline underline-offset-4">{t('budget.home.raise')}</Link> : null}
              </Card>
              <AiBudgetPrompt only="profiles" className="" />
              <DataTable urlKey="ai-usage-skills" caption={t('meter.skillCaption')} data={u.by_skill} pageSize={20}
                columns={[
                  { id: 'skill', header: t('meter.col.skill'), accessorFn: (r: Usage['by_skill'][number]) => t(`skill.${r.skill}`, { defaultValue: r.skill }) },
                  { id: 'runs', header: t('meter.col.runs'), accessorKey: 'runs' },
                  { id: 'tokens', header: t('meter.col.tokens'), accessorKey: 'tokens', cell: ({ getValue }: { getValue: () => unknown }) => fmtNumber(getValue() as number) },
                ]} empty={t('meter.skillEmpty')} />
              <div>
                <h3 className="mb-1 text-sm font-medium">{t('meter.downgrades')}</h3>
                {u.downgrades.length === 0 ? <p className="text-sm text-muted">{t('meter.noDowngrades')}</p> : (
                  <ul className="grid gap-1 text-sm">
                    {u.downgrades.map((d) => <li key={d.id}>{t('meter.downgrade', { time: fmtDateTime(d.ts), from: t(`settings.tier.${d.from}.name`), to: t(`settings.tier.${d.to}.name`), reason: d.reason })}</li>)}
                  </ul>
                )}
              </div>
            </div>
          )
        }}
      </QueryState>
    </Section>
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
              { id: 'status', header: t('runs.col.status'), accessorKey: 'status', cell: ({ row }: { row: { original: AiRun } }) => <Chip tone={statusTone[row.original.status]}>{t(`runs.status.${row.original.status}`)}</Chip> },
            ]} />
        )}
      </QueryState>
    </Section>
  )
}
