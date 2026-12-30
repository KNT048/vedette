import { useState } from 'react'
import { Link } from 'react-router'
import { useTranslation } from 'react-i18next'
import { Download } from 'lucide-react'
import type { ColumnDef } from '@tanstack/react-table'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Select } from '@/components/ui/input'
import { DateField } from '@/components/ui/date-field'
import { DataTable } from '@/components/common/DataTable'
import { DownloadButton } from '@/components/common/DownloadButton'
import { ExpandToggle, ListSummary, ListToolbar } from '@/components/common/ListParts'
import { useListParams } from '@/components/common/listParams'
import { EmbeddedHeader, PageHeader, Section } from '@/components/common/PageHeader'
import { PageTabs, type PageTab } from '@/components/common/PageFrame'
import { StateDot } from '@/components/common/StateDot'
import { QueryState } from '@/components/common/States'
import { errorText } from '@/lib/errorText'
import { fmtAgo, fmtDateTime, fmtNumber } from '@/lib/format'
import { useCan } from '@/lib/session'
import AuditSection from './AuditSection'
import { healthExportPath, useHealthLines, useHealthProblems } from './api'
import { HEALTH_AREAS, HEALTH_LEVELS, levelTone } from './health'
import type { HealthFilter, HealthLine, HealthProblem } from './types'

// System log (S-CORE-2): what worked and turned bad. It opens with what is wrong now, the history below; the audit log (who did
// what) and the box's technical warnings are its other tabs. "Known" lives in the incident (Acknowledge), never here.

const HISTORY_PAGE = 25
const LINES_PAGE = 50
const NO_FILTER: HealthFilter = { level: '', area: '', from: '', to: '' }

/** One open problem: its level, what and where; what it costs and what to do open below it. */
function OpenProblem({ p }: { p: HealthProblem }) {
  const { t } = useTranslation('core')
  const [open, setOpen] = useState(false)
  const id = `problem-${p.id}`
  return (
    <li data-problem={p.code} className="grid gap-2 px-4 py-3 sm:px-5">
      <div className="flex items-start gap-2">
        <ExpandToggle open={open} onToggle={() => setOpen(!open)} controls={id} label={t('log.details', { title: p.title })} />
        <div className="grid min-w-0 flex-1 gap-0.5">
          <p className="text-sm font-medium text-ink [overflow-wrap:anywhere]">{p.title}{p.object ? <span className="text-muted">: {p.object}</span> : null}</p>
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-meta text-muted">
            <StateDot tone={levelTone(p.level)}>{t(`log.level.${p.level}`)}</StateDot>
            <span title={fmtDateTime(p.since)}>{t('log.since', { ago: fmtAgo(p.since) })}</span>
            {p.sent === 'failed' || p.sent === 'withheld' ? <span className={p.sent === 'failed' ? 'text-danger' : 'text-muted'}>{t(`log.sent.${p.sent}`)}</span> : null}
          </div>
        </div>
        <div className="flex shrink-0 flex-wrap items-center justify-end gap-x-3 gap-y-1 text-meta">
          {p.link ? <Link className="link" to={p.link} aria-label={t('log.openObject', { title: p.title })}>{t('log.open')}</Link> : null}
          {p.incident_id ? <Link className="link" to={`/incidents/${p.incident_id}`} aria-label={t('log.openIncident', { title: p.title })}>{t('log.incident')}</Link> : null}
        </div>
      </div>
      <div id={id} hidden={!open} className="grid max-w-3xl gap-1 pl-10 text-sm text-muted">
        <p>{p.meaning}{p.detail ? ` ${p.detail}` : ''}</p>
        <p className="text-ink">{p.action}</p>
        {p.devices.length ? (
          <p className="text-meta">{t('log.devices')} {p.devices.map((d, i) => <span key={d.id}>{i ? ', ' : ''}<Link className="link" to={`/devices/${d.id}`}>{d.name}</Link></span>)}</p>
        ) : null}
      </div>
    </li>
  )
}

function OpenNow() {
  const { t } = useTranslation('core')
  const q = useHealthProblems({ state: 'open' }, { offset: 0, limit: 200 })
  return (
    <Section title={t('log.now.title')}>
      <QueryState query={q}>
        {(d) => (d.items.length ? (
          <ul aria-label={t('log.now.title')} className="grid divide-y divide-rule overflow-hidden rounded-lg border border-rule bg-surface">
            {d.items.map((p) => <OpenProblem key={p.id} p={p} />)}
          </ul>
        ) : <p className="rounded-lg border border-rule bg-surface px-4 py-3 text-sm text-muted">{d.checked_at ? t('log.now.none') : t('log.now.notRun')}</p>)}
      </QueryState>
    </Section>
  )
}

function History() {
  const { t } = useTranslation('core')
  const admin = useCan('admin')
  const list = useListParams('history')
  const [filter, setFilter] = useState(NO_FILTER)
  const f: HealthFilter = { ...filter, q: list.q }
  const size = list.size ?? HISTORY_PAGE
  const q = useHealthProblems({ ...f, state: 'ended' }, { offset: list.page * size, limit: size })
  const set = (patch: Partial<HealthFilter>) => { setFilter({ ...filter, ...patch }); if (list.page) list.set({ page: 0 }) }
  const filtered = Object.values(f).some(Boolean)
  const clear = () => { setFilter(NO_FILTER); list.set({ q: '', page: 0 }) }
  const columns: ColumnDef<HealthProblem>[] = [
    { id: 'since', header: t('log.col.from'), accessorFn: (r) => r.since, cell: ({ row }) => <span className="whitespace-nowrap">{fmtDateTime(row.original.since)}</span> },
    { id: 'ended', header: t('log.col.until'), accessorFn: (r) => r.ended_at ?? '', cell: ({ row }) => <span className="whitespace-nowrap">{row.original.ended_at ? fmtDateTime(row.original.ended_at) : ''}</span> },
    { id: 'level', header: t('log.col.level'), accessorFn: (r) => r.level, cell: ({ row }) => <StateDot tone={levelTone(row.original.level)}>{t(`log.level.${row.original.level}`)}</StateDot> },
    { id: 'what', header: t('log.col.what'), accessorFn: (r) => r.title, cell: ({ row }) => (
      <span className="grid min-w-48">
        {row.original.link ? <Link className="link w-fit" to={row.original.link}>{row.original.title}</Link> : <span>{row.original.title}</span>}
        {row.original.object ? <span className="text-meta text-muted [overflow-wrap:anywhere]">{row.original.object}</span> : null}
      </span>
    ) },
    { id: 'end', header: t('log.col.end'), accessorFn: (r) => r.end_reason ?? '', cell: ({ row }) => (
      <span className="grid">
        <span>{row.original.end_reason ? t(`log.end.${row.original.end_reason}`) : ''}</span>
        {row.original.incident_id ? <Link className="link w-fit text-meta" to={`/incidents/${row.original.incident_id}`}>{t('log.incident')}</Link> : null}
      </span>
    ) },
  ]
  return (
    <Section title={t('log.history.title')}>
      <ListToolbar className="mb-3" label={t('log.filter.label')} search={{ value: list.q, onChange: (v) => list.set({ q: v, page: 0 }), label: t('log.filter.text') }}>
        <Select className="w-full sm:w-auto" aria-label={t('log.filter.level')} value={filter.level} onChange={(e) => set({ level: e.target.value as HealthFilter['level'] })}>
          <option value="">{t('log.filter.anyLevel')}</option>
          {HEALTH_LEVELS.map((l) => <option key={l} value={l}>{t(`log.level.${l}`)}</option>)}
        </Select>
        <Select className="w-full sm:w-auto" aria-label={t('log.filter.area')} value={filter.area} onChange={(e) => set({ area: e.target.value as HealthFilter['area'] })}>
          <option value="">{t('log.filter.anyArea')}</option>
          {HEALTH_AREAS.filter((a) => admin || a !== 'accounts').map((a) => <option key={a} value={a}>{t(`log.area.${a}`)}</option>)}
        </Select>
        <label className="flex items-center gap-1.5 text-meta text-muted">{t('log.filter.from')}<DateField className="w-40" placeholder={t('log.filter.anyDay')} value={filter.from ?? ''} max={filter.to || undefined} onChange={(v) => set({ from: v })} /></label>
        <label className="flex items-center gap-1.5 text-meta text-muted">{t('log.filter.to')}<DateField className="w-40" placeholder={t('log.filter.anyDay')} value={filter.to ?? ''} min={filter.from || undefined} onChange={(v) => set({ to: v })} /></label>
      </ListToolbar>
      <ListSummary id="history" className="mb-2"
        actions={admin ? <DownloadButton variant="ghost" path={healthExportPath(f)} filename="vedette-system-log.csv" onError={(e) => toast.error(errorText(e))}><Download />{t('log.export')}</DownloadButton> : undefined}>
        {q.data ? t('log.history.count', { count: q.data.total, n: fmtNumber(q.data.total) }) : ''}
      </ListSummary>
      <QueryState query={q}>
        {(d) => (
          <DataTable urlKey="history" settling={q.isPlaceholderData} data={d.items} columns={columns} caption={t('log.history.title')} pageSize={HISTORY_PAGE} server={{ total: d.total, list }} listBelow={44}
            mobileRow={(r) => (
              <div className="grid gap-0.5 text-meta">
                <span className="font-medium">{r.title}</span>
                {r.object ? <span className="break-words">{r.object}</span> : null}
                <span className="text-caption text-muted">{fmtDateTime(r.since)}{r.end_reason ? `, ${t(`log.end.${r.end_reason}`)}` : ''}</span>
              </div>
            )}
            empty={t('log.history.empty')} filtered={filtered} onClearFilters={clear}
            emptyFiltered={<span className="inline-flex flex-wrap items-center justify-center gap-x-2 gap-y-1">{t('log.history.emptyFiltered')}<Button size="sm" variant="link" onClick={clear}>{t('common:table.clearFilters')}</Button></span>} />
        )}
      </QueryState>
    </Section>
  )
}

function TechnicalLines() {
  const { t } = useTranslation('core')
  const list = useListParams('lines')
  const [level, setLevel] = useState<'' | 'WARN' | 'ERROR'>('')
  const size = list.size ?? LINES_PAGE
  const q = useHealthLines({ q: list.q, level }, { offset: list.page * size, limit: size })
  const filtered = !!list.q || !!level
  const clear = () => { setLevel(''); list.set({ q: '', page: 0 }) }
  const columns: ColumnDef<HealthLine>[] = [
    { id: 'last', header: t('log.lines.col.last'), accessorFn: (r) => r.last_at, cell: ({ row }) => <span className="whitespace-nowrap">{fmtDateTime(row.original.last_at)}</span> },
    { id: 'module', header: t('log.lines.col.module'), accessorFn: (r) => r.module },
    { id: 'level', header: t('log.col.level'), accessorFn: (r) => r.level, cell: ({ row }) => <StateDot tone={row.original.level === 'ERROR' ? 'danger' : 'warn'}>{t(`log.lines.level.${row.original.level}`, { defaultValue: row.original.level })}</StateDot> },
    { id: 'message', header: t('log.lines.col.message'), accessorFn: (r) => r.message, cell: ({ row }) => (
      <span className="grid min-w-64 [overflow-wrap:anywhere]"><span>{row.original.message}</span>{row.original.error ? <span className="font-mono text-caption text-muted">{row.original.error}</span> : null}</span>
    ) },
    { id: 'count', header: t('log.lines.col.count'), accessorFn: (r) => r.count, cell: ({ row }) => <span className="tabular-nums">{fmtNumber(row.original.count)}</span> },
  ]
  return (
    <Section label={t('log.tabs.lines')} description={t('log.lines.meta')} info={t('log.lines.info')}>
      <ListToolbar className="mb-3" label={t('log.lines.filter')} search={{ value: list.q, onChange: (v) => list.set({ q: v, page: 0 }), label: t('log.filter.text') }}>
        <Select className="w-full sm:w-auto" aria-label={t('log.filter.level')} value={level} onChange={(e) => { setLevel(e.target.value as typeof level); if (list.page) list.set({ page: 0 }) }}>
          <option value="">{t('log.filter.anyLevel')}</option>
          <option value="ERROR">{t('log.lines.level.ERROR')}</option>
          <option value="WARN">{t('log.lines.level.WARN')}</option>
        </Select>
      </ListToolbar>
      <ListSummary id="lines" className="mb-2">{q.data ? t('log.lines.count', { count: q.data.total, n: fmtNumber(q.data.total) }) : ''}</ListSummary>
      <QueryState query={q}>
        {(d) => (
          <DataTable urlKey="lines" settling={q.isPlaceholderData} data={d.items} columns={columns} caption={t('log.tabs.lines')} pageSize={LINES_PAGE} server={{ total: d.total, list }} listBelow={44}
            mobileRow={(r) => (
              <div className="grid gap-0.5 text-meta">
                <span className="font-medium break-words">{r.message}</span>
                {r.error ? <span className="break-words">{r.error}</span> : null}
                <span className="text-caption text-muted">{fmtDateTime(r.last_at)}, {r.module}, {fmtNumber(r.count)}</span>
              </div>
            )}
            empty={t('log.lines.empty')} filtered={filtered} onClearFilters={clear}
            emptyFiltered={<span className="inline-flex flex-wrap items-center justify-center gap-x-2 gap-y-1">{t('log.lines.emptyFiltered')}<Button size="sm" variant="link" onClick={clear}>{t('common:table.clearFilters')}</Button></span>} />
        )}
      </QueryState>
    </Section>
  )
}

export default function SystemLogSection() {
  const { t } = useTranslation('core')
  const admin = useCan('admin')
  const head = useHealthProblems({ state: 'open' }, { offset: 0, limit: 200 })
  const ran = head.data?.checked_at
  const tabs: PageTab[] = [{ id: 'problems', label: t('log.tabs.problems'), panel: <><OpenNow /><History /></> }]
  if (admin) {
    tabs.push({ id: 'audit', label: t('log.tabs.audit'), panel: <EmbeddedHeader value><AuditSection /></EmbeddedHeader> })
    tabs.push({ id: 'lines', label: t('log.tabs.lines'), panel: <TechnicalLines /> })
  }
  return (
    <>
      <PageHeader title={t('settings.log')} meta={head.data ? (ran ? <span title={fmtDateTime(ran)}>{t('log.meta.ran', { ago: fmtAgo(ran) })}</span> : t('log.meta.never')) : t('log.meta.loading')} stories={['S-CORE-2']} />
      <PageTabs label={t('settings.log')} tabs={tabs} />
    </>
  )
}
